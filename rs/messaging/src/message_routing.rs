use crate::canister_http_spent::CanisterHttpSpentMetrics;
use crate::state_machine::{StateMachine, StateMachineImpl};
use crate::{routing, scheduling};
use ic_config::execution_environment::{
    BitcoinConfig, Config as HypervisorConfig, DEFAULT_MAX_NUMBER_OF_CANISTERS,
};
use ic_config::message_routing::{MAX_STREAM_MESSAGES, TARGET_STREAM_SIZE_BYTES};
use ic_cycles_account_manager::CyclesAccountManager;
use ic_interfaces::execution_environment::{
    IngressHistoryWriter, RegistryExecutionSettings, Scheduler,
};
use ic_interfaces::messaging::{MessageRouting, MessageRoutingError};
use ic_interfaces::{crypto::ErrorReproducibility, execution_environment::ChainKeySettings};
use ic_interfaces_certified_stream_store::CertifiedStreamStore;
use ic_interfaces_registry::RegistryClient;
use ic_interfaces_state_manager::{CertificationScope, StateManager};
use ic_limits::{SMALL_APP_SUBNET_MAX_SIZE, SYSTEM_SUBNET_STREAM_MSG_LIMIT};
use ic_logger::{ReplicaLogger, debug, fatal, info, warn};
use ic_metrics::MetricsRegistry;
use ic_metrics::buckets::{add_bucket, decimal_buckets};
use ic_protobuf::proxy::{ProxyDecodeError, try_from_option_field};
use ic_protobuf::registry::subnet::v1::CanisterCyclesCostSchedule as CanisterCyclesCostScheduleProto;
use ic_query_stats::QueryStatsAggregatorMetrics;
use ic_registry_client_helpers::api_boundary_node::ApiBoundaryNodeRegistry;
use ic_registry_client_helpers::chain_keys::ChainKeysRegistry;
use ic_registry_client_helpers::crypto::CryptoRegistry;
use ic_registry_client_helpers::node::NodeRegistry;
use ic_registry_client_helpers::provisional_whitelist::ProvisionalWhitelistRegistry;
use ic_registry_client_helpers::routing_table::RoutingTableRegistry;
use ic_registry_client_helpers::subnet::{
    SubnetListRegistry, SubnetRegistry, get_node_ids_from_subnet_record,
};
use ic_registry_provisional_whitelist::ProvisionalWhitelist;
use ic_registry_subnet_features::{ChainKeyConfig, SubnetFeatures};
use ic_registry_subnet_type::SubnetType;
use ic_replicated_state::metadata_state::ApiBoundaryNodeEntry;
use ic_replicated_state::{
    DroppedMessageMetrics, NetworkTopology, OwnSubnetInfo, ReplicatedState, SubnetTopology,
    UpgradePermitMetrics,
};
use ic_types::batch::{Batch, BatchContent, BatchSummary};
use ic_types::crypto::{KeyPurpose, threshold_sig::ThresholdSigPublicKey};
use ic_types::ingress::IngressStatus;
use ic_types::malicious_flags::MaliciousFlags;
use ic_types::messages::MessageId;
use ic_types::registry::RegistryClientError;
use ic_types::state_manager::StateManagerError;
use ic_types::xnet::{StreamHeader, StreamIndex};
use ic_types::{
    ExecutionRound, Height, NodeId, NumBytes, PrincipalId, PrincipalIdBlobParseError,
    RegistryVersion, SubnetId, Time,
};
use ic_types_cycles::CanisterCyclesCostSchedule;
use ic_utils_thread::JoinOnDrop;
#[cfg(test)]
use mockall::automock;
use prometheus::{
    Gauge, Histogram, HistogramTimer, HistogramVec, IntCounter, IntCounterVec, IntGauge,
    IntGaugeVec,
};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::convert::{AsRef, TryFrom};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;
use std::sync::mpsc::{TrySendError, sync_channel};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::sleep;
use std::time::Instant;
use tracing::instrument;

#[cfg(test)]
mod tests;

// How many batches we allow in the execution queue before we start rejecting
// incoming batches.
const BATCH_QUEUE_BUFFER_SIZE: usize = 16;

const METRIC_DELIVER_BATCH_COUNT: &str = "mr_deliver_batch_count";
const METRIC_EXPECTED_BATCH_HEIGHT: &str = "mr_expected_batch_height";
const METRIC_REGISTRY_VERSION: &str = "mr_registry_version";
pub(crate) const METRIC_TIME_IN_BACKLOG: &str = "mr_time_in_backlog";
pub(crate) const METRIC_TIME_IN_STREAM: &str = "mr_time_in_stream";

const LABEL_STATUS: &str = "status";
pub(crate) const LABEL_REMOTE: &str = "remote";

const STATUS_IGNORED: &str = "ignored";
const STATUS_QUEUE_FULL: &str = "queue_full";
const STATUS_SUCCESS: &str = "success";

const PHASE_LOAD_STATE: &str = "load_state";
const PHASE_BLOCKMAKER_METRICS: &str = "blockmaker_metrics";
const PHASE_GARBAGE_COLLECT: &str = "garbage_collect";
const PHASE_COMMIT: &str = "commit";

/// Label for message kind: "request" or "response".
pub(crate) const LABEL_KIND: &str = "kind";
/// Label for message context" "inbound" (in an input queue) or "outbound" (in
/// an output queue).
pub(crate) const LABEL_CONTEXT: &str = "context";
/// Label for message class: "guaranteed response" or "best-effort".
pub(crate) const LABEL_CLASS: &str = "class";

const METRIC_RECEIVE_BATCH_LATENCY: &str = "mr_receive_batch_latency_seconds";
const METRIC_INDUCT_BATCH_LATENCY: &str = "mr_induct_batch_latency_seconds";
const METRIC_PROCESS_BATCH_DURATION: &str = "mr_process_batch_duration_seconds";
const METRIC_PROCESS_BATCH_PHASE_DURATION: &str = "mr_process_batch_phase_duration_seconds";
const METRIC_TIMED_OUT_MESSAGES_TOTAL: &str = "mr_timed_out_messages_total";
const METRIC_TIMED_OUT_CALLBACKS_TOTAL: &str = "mr_timed_out_callbacks_total";
const METRIC_SHED_MESSAGES_TOTAL: &str = "mr_shed_messages_total";
const METRIC_SHED_MESSAGE_BYTES_TOTAL: &str = "mr_shed_message_bytes_total";
const METRIC_UPGRADE_PERMIT_UNEXPECTED_RETURN_COUNT: &str =
    "mr_upgrade_permit_unexpected_return_count";
const METRIC_UPGRADE_PERMIT_EXPIRED_COUNT: &str = "mr_upgrade_permit_expired_count";
const METRIC_SUBNET_SPLIT_HEIGHT: &str = "mr_subnet_split_height";
const BLOCKS_PROPOSED_TOTAL: &str = "mr_blocks_proposed_total";
const BLOCKS_NOT_PROPOSED_TOTAL: &str = "mr_blocks_not_proposed_total";
const BLOCKS_NOT_PROPOSED_BY_BLOCKMAKER_TOTAL: &str = "mr_blocks_not_proposed_by_blockmaker_total";
const METRIC_NEXT_CHECKPOINT_HEIGHT: &str = "mr_next_checkpoint_height";

const METRIC_SUBNET_INFO: &str = "mr_subnet_info";
const METRIC_SUBNET_SIZE: &str = "mr_subnet_size";
const METRIC_MAX_CANISTERS: &str = "mr_subnet_max_canisters";
const METRIC_INITIAL_NOTARY_DELAY: &str = "mr_subnet_initial_notary_delay_seconds";
const METRIC_MAX_BLOCK_PAYLOAD_SIZE: &str = "mr_subnet_max_block_payload_size_bytes";
const METRIC_CANISTER_RANGES_COUNT: &str = "mr_canister_ranges_count";
const METRIC_SUBNET_FEATURES: &str = "mr_subnet_features";

const CRITICAL_ERROR_MISSING_SUBNET_SIZE: &str = "cycles_account_manager_missing_subnet_size_error";
const CRITICAL_ERROR_MISSING_OR_INVALID_NODE_PUBLIC_KEYS: &str =
    "mr_missing_or_invalid_node_public_keys";
const CRITICAL_ERROR_MISSING_OR_INVALID_API_BOUNDARY_NODES: &str =
    "mr_missing_or_invalid_api_boundary_nodes";
const CRITICAL_ERROR_NO_CANISTER_ALLOCATION_RANGE: &str = "mr_empty_canister_allocation_range";
const CRITICAL_ERROR_FAILED_TO_READ_REGISTRY: &str = "mr_failed_to_read_registry_error";
pub const CRITICAL_ERROR_NON_INCREASING_BATCH_TIME: &str = "mr_non_increasing_batch_time";
pub const CRITICAL_ERROR_INDUCT_RESPONSE_FAILED: &str = "mr_induct_response_failed";
pub const CRITICAL_ERROR_ILLEGAL_ENGINE_MESSAGE: &str = "mr_illegal_engine_message";
const CRITICAL_ERROR_ILLEGAL_NON_EMPTY_SUBNET_ADMINS: &str = "mr_illegal_non_empty_subnet_admins";
const CRITICAL_ERROR_UNEXPECTED_INGRESS_STATUS_AFTER_MERGE: &str =
    "mr_unexpected_ingress_status_after_merge";

/// Records the timestamp when all messages before the given index (down to the
/// previous `MessageTime`) were first added to / learned about in a stream.
struct MessageTime {
    index: StreamIndex,
    time: Instant,
}

impl MessageTime {
    fn new(index: StreamIndex) -> Self {
        MessageTime {
            index,
            time: Instant::now(),
        }
    }
}

/// A timeline consisting of the timestamps of messages in a stream (usually at
/// block boundaries) providing the base for computing the time spent in the
/// stream / backlog by each message; plus a histogram to record these
/// observations.
struct StreamTimeline {
    /// A [`MessageTime`] queue with strictly increasing `index` and `time`
    /// values.
    entries: VecDeque<MessageTime>,

    /// Histogram to record the duration spent by a message in a stream /
    /// backlog.
    histogram: Histogram,
}

impl StreamTimeline {
    /// Creates a timeline to record message durations in the given `Histogram`.
    fn new(histogram: Histogram) -> Self {
        StreamTimeline {
            entries: VecDeque::new(),
            histogram,
        }
    }

    /// Adds a [`MessageTime`] with the given index and the current wall time to
    /// `entries` iff `index > self.entries.back().index`.
    fn add_entry(&mut self, index: StreamIndex) {
        match self.entries.back() {
            None => self.entries.push_back(MessageTime::new(index)),
            Some(observation) if observation.index < index => {
                self.entries.push_back(MessageTime::new(index));
            }
            _ => { /* do nothing */ }
        };
    }

    /// Records one histogram observation for every message in the given index
    /// range, with the time elapsed since the matching `MessageTime` entry (the
    /// first one with `index >= message.index`).
    fn observe(&mut self, index_range: Range<StreamIndex>) {
        for index in index_range.start.get()..index_range.end.get() {
            let entry = loop {
                match self.entries.front() {
                    // Discard all timeline entries with indexes smaller than the
                    // observed index.
                    Some(entry) if entry.index <= index.into() => {
                        self.entries.pop_front();
                        continue;
                    }
                    Some(entry) => break entry,
                    _ => return,
                }
            };

            self.histogram.observe(entry.time.elapsed().as_secs_f64());
        }
    }
}

/// Bundle of message latency metrics for incoming or outgoing streams and the
/// corresponding [`StreamTimelines`](StreamTimeline) needed to compute them.
pub(crate) struct LatencyMetrics {
    /// Map of message timelines by remote subnet ID.
    timelines: BTreeMap<SubnetId, StreamTimeline>,

    /// Per-remote-subnet histograms of message durations.
    histograms: HistogramVec,
}

impl LatencyMetrics {
    fn new(metrics_registry: &MetricsRegistry, name: &str, description: &str) -> Self {
        let mut buckets = decimal_buckets(0, 2);
        buckets = add_bucket(7.5, buckets);
        buckets = add_bucket(12.5, buckets);
        buckets = add_bucket(15.0, buckets);
        buckets = add_bucket(17.5, buckets);

        Self {
            timelines: BTreeMap::new(),
            histograms: metrics_registry.histogram_vec(name, description, buckets, &[LABEL_REMOTE]),
        }
    }

    /// Creates the `LatencyMetrics` to record [`METRIC_TIME_IN_STREAM`]
    /// observations.
    pub(crate) fn new_time_in_stream(metrics_registry: &MetricsRegistry) -> LatencyMetrics {
        LatencyMetrics::new(
            metrics_registry,
            METRIC_TIME_IN_STREAM,
            "Per-destination-subnet histogram of wall time spent by messages in the stream \
                before they are garbage collected.",
        )
    }

    /// Creates the `LatencyMetrics` to record [`METRIC_TIME_IN_BACKLOG`]
    /// observations.
    pub(crate) fn new_time_in_backlog(metrics_registry: &MetricsRegistry) -> LatencyMetrics {
        LatencyMetrics::new(
            metrics_registry,
            METRIC_TIME_IN_BACKLOG,
            "Per-source-subnet histogram of wall time between finding out about the \
                existence of a message from an incoming stream header; and inducting it.",
        )
    }

    /// Helper function: invokes the given function on the [`StreamTimeline`]
    /// for the given remote subnet, creating one if it doesn't exist yet.
    fn with_timeline(&mut self, subnet_id: SubnetId, f: impl FnOnce(&mut StreamTimeline)) {
        use std::collections::btree_map::Entry;

        match self.timelines.entry(subnet_id) {
            Entry::Occupied(mut o) => f(o.get_mut()),
            Entry::Vacant(v) => {
                let backlog = self.histograms.with_label_values(&[&subnet_id.to_string()]);
                f(v.insert(StreamTimeline::new(backlog)))
            }
        }
    }

    /// Records a `MessageTime` entry for messages to/from `subnet_id` before
    /// `header.end` (if not already recorded).
    pub(crate) fn record_header(&mut self, subnet_id: SubnetId, header: &StreamHeader) {
        self.with_timeline(subnet_id, |t| t.add_entry(header.end()));
    }

    /// Observes message durations for all messages to/from `subnet_id` with
    /// indices in the given `index_range`, as the time elapsed since the
    /// respective matching timeline entries.
    pub(crate) fn observe_message_durations(
        &mut self,
        subnet_id: SubnetId,
        index_range: Range<StreamIndex>,
    ) {
        self.with_timeline(subnet_id, |t| t.observe(index_range));
    }
}

/// Metrics for [`MessageRoutingImpl`].
#[derive(Clone)]
pub(crate) struct MessageRoutingMetrics {
    /// Number of `deliver_batch()` calls, by status.
    deliver_batch_count: IntCounterVec,
    /// Expected batch height.
    expected_batch_height: IntGauge,
    /// Registry version referenced in the most recently executed batch.
    registry_version: IntGauge,
    /// How long Message Routing had to wait to receive the next batch.
    receive_batch_latency: Histogram,
    /// Wall time duration between making a block and inducting it.
    pub(crate) induct_batch_latency: Histogram,
    /// Batch processing durations.
    process_batch_duration: Histogram,
    /// Batch processing phase durations, by phase.
    process_batch_phase_duration: HistogramVec,
    /// Number of timed out messages.
    timed_out_messages_total: IntCounterVec,
    /// Number of timed out callbacks.
    pub(crate) timed_out_callbacks_total: IntCounter,
    /// Number of shed best-effort messages.
    shed_messages_total: IntCounterVec,
    /// Byte size of shed best-effort messages.
    shed_message_bytes_total: IntCounterVec,
    /// Number of upgrade permits that have been returned, without first being authorized.
    upgrade_permit_unexpected_return_count: IntCounter,
    /// Number of upgrade permits that have expired, either from membership
    /// changes, or for taking too long.
    upgrade_permit_expired_count: IntCounter,
    /// Height at which the subnet last split (if during the lifetime of this
    /// replica process; otherwise zero).
    subnet_split_height: IntGaugeVec,
    /// Number of blocks proposed.
    blocks_proposed_total: IntCounter,
    /// Number of blocks not proposed.
    blocks_not_proposed_total: IntCounter,
    /// Number of blocks not proposed by blockmaker ID.
    blocks_not_proposed_by_blockmaker_total: IntCounterVec,

    subnet_info: IntGaugeVec,
    subnet_size: IntGauge,
    max_canisters: IntGauge,
    initial_notary_delay: Gauge,
    max_block_payload_size: IntGauge,
    canister_ranges_count: IntGauge,
    subnet_features: IntGaugeVec,

    /// Critical error for not being able to calculate a subnet size.
    critical_error_missing_subnet_size: IntCounter,
    /// Critical error: public keys of own subnet nodes are missing
    /// or they are not valid Ed25519 public keys.
    critical_error_missing_or_invalid_node_public_keys: IntCounter,
    /// Critical error: information of api boundary nodes is broken or missing.
    critical_error_missing_or_invalid_api_boundary_nodes: IntCounter,
    /// Critical error: subnet has no canister allocation range to generate new
    /// canister IDs from.
    critical_error_no_canister_allocation_range: IntCounter,
    /// Critical error: reading from the registry failed during processing a batch.
    critical_error_failed_to_read_registry: IntCounter,
    /// Critical error: the batch times of successive batches were not strictly
    /// monotonically increasing.
    critical_error_non_increasing_batch_time: IntCounter,
    /// Critical error counter (see [`MetricsRegistry::error_counter`]) tracking
    /// failures to induct responses.
    pub critical_error_induct_response_failed: IntCounter,
    /// Critical error counter (see [`MetricsRegistry::error_counter`]) tracking
    /// messages to/from CloudEngine subnets that carried cycles or were
    /// guaranteed-response calls, which are not permitted on non-engine subnets.
    pub critical_error_engine_message: IntCounter,
    /// Critical error: a non-rental subnet has a non-empty subnet admins list.
    critical_error_illegal_non_empty_subnet_admins: IntCounter,
    /// Critical error: an in-progress ingress message had an ingress history entry
    /// with a status other than `Processing` in the first round after a subnet
    /// merge.
    critical_error_unexpected_ingress_status_after_merge: IntCounter,

    /// Metrics for query stats aggregator
    pub query_stats_metrics: QueryStatsAggregatorMetrics,

    /// Metrics for the accounting of HTTP outcall (cycles) spent reports and refunds.
    pub(crate) canister_http_spent_metrics: CanisterHttpSpentMetrics,

    /// Metrics for the `next_checkpoint_height` passed to `process_batch`.
    next_checkpoint_height: IntGauge,
}

impl MessageRoutingMetrics {
    pub(crate) fn new(metrics_registry: &MetricsRegistry) -> Self {
        let deliver_batch_count = metrics_registry.int_counter_vec(
            METRIC_DELIVER_BATCH_COUNT,
            "Number of `deliver_batch()` calls, by status.",
            &[LABEL_STATUS],
        );
        for status in &[STATUS_IGNORED, STATUS_QUEUE_FULL, STATUS_SUCCESS] {
            deliver_batch_count.with_label_values(&[status]);
        }
        Self {
            deliver_batch_count,
            process_batch_duration: metrics_registry.histogram(
                METRIC_PROCESS_BATCH_DURATION,
                "Batch processing durations.",
                // 1ms - 50s
                decimal_buckets(-3, 1),
            ),
            expected_batch_height: metrics_registry.int_gauge(
                METRIC_EXPECTED_BATCH_HEIGHT,
                "Height of the batch that MR expects to be delivered next.",
            ),
            registry_version: metrics_registry.int_gauge(
                METRIC_REGISTRY_VERSION,
                "Registry version referenced in the most recently executed batch.",
            ),
            receive_batch_latency: metrics_registry.histogram(
                METRIC_RECEIVE_BATCH_LATENCY,
                "How long Message Routing had to wait to receive the next batch.",
                // 0.1ms - 5s
                decimal_buckets(-4, 0),
            ),
            induct_batch_latency: metrics_registry.histogram(
                METRIC_INDUCT_BATCH_LATENCY,
                "Wall time duration between block making and block induction.",
                // 1ms - 50s
                decimal_buckets(-3, 2),
            ),
            process_batch_phase_duration: metrics_registry.histogram_vec(
                METRIC_PROCESS_BATCH_PHASE_DURATION,
                "Batch processing phase durations, by phase.",
                // 1ms - 50s
                decimal_buckets(-3, 1),
                &["phase"],
            ),
            timed_out_messages_total: metrics_registry.int_counter_vec(
                METRIC_TIMED_OUT_MESSAGES_TOTAL,
                "Count of timed out messages, by kind, context and class.",
                &[LABEL_KIND, LABEL_CONTEXT, LABEL_CLASS],
            ),
            timed_out_callbacks_total: metrics_registry.int_counter(
                METRIC_TIMED_OUT_CALLBACKS_TOTAL,
                "Count of expired best-effort callbacks.",
            ),
            shed_messages_total: metrics_registry.int_counter_vec(
                METRIC_SHED_MESSAGES_TOTAL,
                "Count of shed best-effort messages, by kind and context.",
                &[LABEL_KIND, LABEL_CONTEXT],
            ),
            shed_message_bytes_total: metrics_registry.int_counter_vec(
                METRIC_SHED_MESSAGE_BYTES_TOTAL,
                "Total byte size of shed best-effort messages, by kind and context.",
                &[LABEL_KIND, LABEL_CONTEXT],
            ),
            upgrade_permit_unexpected_return_count: metrics_registry.int_counter(
                METRIC_UPGRADE_PERMIT_UNEXPECTED_RETURN_COUNT,
                "Number of upgrade permits that have been returned, without first being authorized.",
            ),
            upgrade_permit_expired_count: metrics_registry.int_counter(
                METRIC_UPGRADE_PERMIT_EXPIRED_COUNT,
                "Number of upgrade permits that have expired, either from membership changes, or for taking too long.",
            ),
            subnet_split_height: metrics_registry.int_gauge_vec(
                METRIC_SUBNET_SPLIT_HEIGHT,
                "Height at which the subnet last split (if during the lifetime of this replica process).",
                &["split_from"],
            ),
            blocks_proposed_total: metrics_registry.int_counter(
                BLOCKS_PROPOSED_TOTAL,
                "Successfully proposed blocks (blocks that became part of the blockchain)."
            ),
            blocks_not_proposed_total: metrics_registry.int_counter(
                BLOCKS_NOT_PROPOSED_TOTAL,
                "Failures to propose a block (when the node was block maker rank R but the subnet accepted the block from the block maker with rank S > R)."
            ),
            blocks_not_proposed_by_blockmaker_total: metrics_registry.int_counter_vec(
                BLOCKS_NOT_PROPOSED_BY_BLOCKMAKER_TOTAL,
                "Failures to propose a block (when the node was block maker rank R but the subnet accepted the block from the block maker with rank S > R).",
                &["blockmaker_id"],
            ),

            subnet_info: metrics_registry.int_gauge_vec(
                METRIC_SUBNET_INFO,
                "Subnet ID and type, from the subnet record in the registry.",
                &["subnet_id", "subnet_type"],
            ),
            subnet_size: metrics_registry.int_gauge(
                METRIC_SUBNET_SIZE,
                "Number of nodes in the subnet, per the subnet record in the registry.",
            ),
            max_canisters: metrics_registry.int_gauge(
                METRIC_MAX_CANISTERS,
                "Maximum number of canisters that can be created on this subnet.",
            ),
            initial_notary_delay: metrics_registry.gauge(
                METRIC_INITIAL_NOTARY_DELAY,
                "Initial delay for notarization, in seconds.",
            ),
            max_block_payload_size: metrics_registry.int_gauge(
                METRIC_MAX_BLOCK_PAYLOAD_SIZE,
                "Maximum size of a block payload, in bytes.",
            ),
            canister_ranges_count: metrics_registry.int_gauge(
                METRIC_CANISTER_RANGES_COUNT,
                "Number of canister ranges for the own subnet.",
            ),
            subnet_features: metrics_registry.int_gauge_vec(
                METRIC_SUBNET_FEATURES,
                "Subnet features and their status (enabled or disabled).",
                &["feature"],
            ),

            critical_error_missing_subnet_size: metrics_registry
                .error_counter(CRITICAL_ERROR_MISSING_SUBNET_SIZE),
            critical_error_missing_or_invalid_node_public_keys: metrics_registry
                .error_counter(CRITICAL_ERROR_MISSING_OR_INVALID_NODE_PUBLIC_KEYS),
            critical_error_missing_or_invalid_api_boundary_nodes: metrics_registry
                .error_counter(CRITICAL_ERROR_MISSING_OR_INVALID_API_BOUNDARY_NODES),
            critical_error_no_canister_allocation_range: metrics_registry
                .error_counter(CRITICAL_ERROR_NO_CANISTER_ALLOCATION_RANGE),
            critical_error_failed_to_read_registry: metrics_registry
                .error_counter(CRITICAL_ERROR_FAILED_TO_READ_REGISTRY),
            critical_error_non_increasing_batch_time: metrics_registry
                .error_counter(CRITICAL_ERROR_NON_INCREASING_BATCH_TIME),
            critical_error_induct_response_failed: metrics_registry
                .error_counter(CRITICAL_ERROR_INDUCT_RESPONSE_FAILED),
            critical_error_engine_message: metrics_registry
                .error_counter(CRITICAL_ERROR_ILLEGAL_ENGINE_MESSAGE),
            critical_error_illegal_non_empty_subnet_admins: metrics_registry
                .error_counter(CRITICAL_ERROR_ILLEGAL_NON_EMPTY_SUBNET_ADMINS),
            critical_error_unexpected_ingress_status_after_merge: metrics_registry
                .error_counter(CRITICAL_ERROR_UNEXPECTED_INGRESS_STATUS_AFTER_MERGE),

            query_stats_metrics: QueryStatsAggregatorMetrics::new(metrics_registry),

            canister_http_spent_metrics: CanisterHttpSpentMetrics::new(metrics_registry),

            next_checkpoint_height: metrics_registry.int_gauge(
                METRIC_NEXT_CHECKPOINT_HEIGHT,
                "Next checkpoint height passed to process_batch."
            ),
        }
    }

    pub fn observe_no_canister_allocation_range(&self, log: &ReplicaLogger, message: String) {
        self.critical_error_no_canister_allocation_range.inc();
        warn!(
            log,
            "{}: Subnet is unable to generate new canister IDs: {}.",
            CRITICAL_ERROR_NO_CANISTER_ALLOCATION_RANGE,
            message
        );
    }

    pub fn observe_non_increasing_batch_time(
        &self,
        log: &ReplicaLogger,
        state_time: Time,
        batch_time: Time,
        batch_height: Height,
    ) {
        self.critical_error_non_increasing_batch_time.inc();
        warn!(
            log,
            "{}: Non-increasing batch time at height {}: state_time = {}, batch_time = {}.",
            CRITICAL_ERROR_NON_INCREASING_BATCH_TIME,
            batch_height,
            state_time,
            batch_time
        );
    }

    pub fn observe_unexpected_ingress_status_after_merge(
        &self,
        log: &ReplicaLogger,
        message_id: &MessageId,
        status: &IngressStatus,
    ) {
        self.critical_error_unexpected_ingress_status_after_merge
            .inc();
        warn!(
            log,
            "{}: In-progress ingress message {} has unexpected status {} after a subnet merge.",
            CRITICAL_ERROR_UNEXPECTED_INGRESS_STATUS_AFTER_MERGE,
            message_id,
            status.as_str()
        );
    }

    pub fn start_phase_timer(&self, phase: &str) -> HistogramTimer {
        self.process_batch_phase_duration
            .with_label_values(&[phase])
            .start_timer()
    }
}

impl DroppedMessageMetrics for MessageRoutingMetrics {
    fn observe_timed_out_message(&self, kind: &str, context: &str, class: &str) {
        self.timed_out_messages_total
            .with_label_values(&[kind, context, class])
            .inc();
    }

    fn observe_shed_message(&self, kind: &str, context: &str, size_bytes: usize) {
        self.shed_messages_total
            .with_label_values(&[kind, context])
            .inc();
        self.shed_message_bytes_total
            .with_label_values(&[kind, context])
            .inc_by(size_bytes as u64);
    }
}

impl UpgradePermitMetrics for MessageRoutingMetrics {
    fn observe_unexpected_permit_return(&self) {
        self.upgrade_permit_unexpected_return_count.inc();
    }

    fn observe_expired_permit(&self) {
        self.upgrade_permit_expired_count.inc();
    }
}

/// Implementation of the `MessageRouting` trait.
pub struct MessageRoutingImpl {
    last_seen_batch: RwLock<Height>,
    batch_sender: std::sync::mpsc::SyncSender<Batch>,
    state_manager: Arc<dyn StateManager<State = ReplicatedState>>,
    metrics: MessageRoutingMetrics,
    log: ReplicaLogger,
    // Handle to the batch processor thread.  Stored so that in `drop`, we can wait
    // for it to exit. It must be declared after `batch_sender` so that the
    // thread is joined after the channel is destroyed.
    _batch_processor_handle: JoinOnDrop<()>,
}

/// A component that executes Consensus [batches](Batch) sequentially, by
/// retrieving the matching state, applying the batch and committing the result.
#[cfg_attr(test, automock)]
trait BatchProcessor: Send {
    fn process_batch(&self, batch: Batch);
}

/// Implementation of [`BatchProcessor`].
struct BatchProcessorImpl {
    state_manager: Arc<dyn StateManager<State = ReplicatedState>>,
    state_machine: Box<dyn StateMachine>,
    metrics: MessageRoutingMetrics,
    log: ReplicaLogger,
    /// Soft limit on the memory footprint of the ingress history; used when
    /// recording in-progress ingress messages after a subnet merge.
    ingress_history_memory_capacity: NumBytes,
    #[allow(dead_code)]
    malicious_flags: MaliciousFlags,
}

/// Errors that can occur when reading from the registry.
#[derive(Debug)]
enum ReadRegistryError {
    /// Transient errors are errors that may be resolved in between attempts to read the registry, such
    /// as the registry at the requested version is not available (yet).
    Transient(String),
    /// Persistent errors are errors where repeated attempts do not make a difference such as reading a
    /// corrupted or missing record.
    Persistent(String),
}

/// Generates a `RegistryError` from a `RegistryClientError` including `what` failed to extracted
/// from the registry and possibly for which subnet id. This error is persistent iff the
/// `RegistryClientError` from which it is created is persistent.
fn registry_error(
    what: &str,
    subnet_id: Option<SubnetId>,
    err: RegistryClientError,
) -> ReadRegistryError {
    let errmsg = match subnet_id {
        Some(subnet_id) => format!("'{what} [for subnet {subnet_id}]', RegistryClientError: {err}"),
        None => format!("'{what}', RegistryClientError: {err}"),
    };
    if err.is_reproducible() {
        ReadRegistryError::Persistent(errmsg)
    } else {
        ReadRegistryError::Transient(errmsg)
    }
}

/// Generates a `RegistryError` to handle cases where a record in the registry was unexpectedly
/// absent. This error is always considered persistent.
fn not_found_error(what: &str, subnet_id: Option<SubnetId>) -> ReadRegistryError {
    let errmsg = match subnet_id {
        Some(subnet_id) => format!("'{what} for subnet {subnet_id}' not found"),
        None => format!("'{what}' not found"),
    };
    ReadRegistryError::Persistent(errmsg)
}

/// A mapping from node IDs to public keys.
/// The public key is a DER-encoded Ed25519 key.
pub(crate) type NodePublicKeys = BTreeMap<NodeId, Vec<u8>>;

/// A mapping from node IDs to ApiBoundaryNodeEntry.
pub(crate) type ApiBoundaryNodes = BTreeMap<NodeId, ApiBoundaryNodeEntry>;

impl BatchProcessorImpl {
    #[allow(clippy::too_many_arguments)]
    fn new(
        state_manager: Arc<dyn StateManager<State = ReplicatedState>>,
        certified_stream_store: Arc<dyn CertifiedStreamStore>,
        ingress_history_writer: Arc<impl IngressHistoryWriter<State = ReplicatedState> + 'static>,
        scheduler: Box<dyn Scheduler<State = ReplicatedState>>,
        hypervisor_config: HypervisorConfig,
        cycles_account_manager: Arc<CyclesAccountManager>,
        subnet_id: SubnetId,
        max_stream_messages: usize,
        target_stream_size_bytes: usize,
        metrics: MessageRoutingMetrics,
        metrics_registry: &MetricsRegistry,
        log: ReplicaLogger,
        registry: Arc<impl RegistryClient + 'static>,
        malicious_flags: MaliciousFlags,
    ) -> Self {
        let time_in_stream_metrics = Arc::new(Mutex::new(LatencyMetrics::new_time_in_stream(
            metrics_registry,
        )));
        let stream_handler = Box::new(routing::stream_handler::StreamHandlerImpl::new(
            subnet_id,
            metrics_registry,
            &metrics,
            Arc::clone(&time_in_stream_metrics),
            log.clone(),
        ));
        let vsr = Box::new(scheduling::valid_set_rule::ValidSetRuleImpl::new(
            ingress_history_writer,
            cycles_account_manager,
            metrics_registry,
            log.clone(),
        ));
        let demux = Box::new(routing::demux::DemuxImpl::new(
            vsr,
            stream_handler,
            certified_stream_store,
            log.clone(),
        ));
        let stream_builder = Box::new(routing::stream_builder::StreamBuilderImpl::new(
            subnet_id,
            max_stream_messages,
            target_stream_size_bytes,
            SYSTEM_SUBNET_STREAM_MSG_LIMIT,
            metrics_registry,
            &metrics,
            time_in_stream_metrics,
            log.clone(),
        ));
        let registry_reader = Box::new(RegistryReaderImpl::new(
            registry,
            hypervisor_config.bitcoin,
            metrics.clone(),
            log.clone(),
        ));
        let state_machine = Box::new(StateMachineImpl::new(
            scheduler,
            demux,
            stream_builder,
            registry_reader,
            log.clone(),
            metrics.clone(),
        ));

        let ingress_history_memory_capacity = hypervisor_config.ingress_history_memory_capacity;

        Self {
            state_manager,
            state_machine,
            metrics,
            log,
            ingress_history_memory_capacity,
            malicious_flags,
        }
    }
}

/// Reads the registry contents required to execute a round.
#[cfg_attr(test, automock)]
pub(crate) trait RegistryReader: Send {
    /// Reads the network topology (as seen by `own_subnet_id`), the registry
    /// records of `own_subnet_id` and the execution settings at `registry_version`.
    ///
    /// Returns `Arc` clones of the cached values if they were previously read at
    /// the same `registry_version` for the same `own_subnet_id`; otherwise reads
    /// the registry, caches the results and returns them.
    ///
    /// # Warning
    /// If the registry is unavailable, this method loops until it becomes
    /// available. If registry contents are invalid, the method loops forever.
    fn read_registry(
        &self,
        registry_version: RegistryVersion,
        own_subnet_id: SubnetId,
    ) -> (
        Arc<NetworkTopology>,
        Arc<OwnSubnetInfo>,
        Arc<RegistryExecutionSettings>,
    );
}

/// The registry-derived values read at a given registry version for a given subnet,
/// cached by [`RegistryReaderImpl`] so that repeated reads are cheap.
struct CachedRegistryData {
    registry_version: RegistryVersion,
    own_subnet_id: SubnetId,
    network_topology: Arc<NetworkTopology>,
    own_subnet_info: Arc<OwnSubnetInfo>,
    registry_execution_settings: Arc<RegistryExecutionSettings>,
}

/// Implementation of [`RegistryReader`].
///
/// Caches the values of the most recent read, so that a subsequent read at the
/// same registry version for the same subnet returns `Arc` clones of the cached
/// values instead of reading the registry again.
struct RegistryReaderImpl<RegistryClient_: RegistryClient> {
    registry: Arc<RegistryClient_>,
    bitcoin_config: BitcoinConfig,
    /// Cache holding the values of the most recent read.
    cache: RefCell<Option<CachedRegistryData>>,
    metrics: MessageRoutingMetrics,
    log: ReplicaLogger,
}

impl<RegistryClient_: RegistryClient> RegistryReaderImpl<RegistryClient_> {
    fn new(
        registry: Arc<RegistryClient_>,
        bitcoin_config: BitcoinConfig,
        metrics: MessageRoutingMetrics,
        log: ReplicaLogger,
    ) -> Self {
        Self {
            registry,
            bitcoin_config,
            cache: RefCell::new(None),
            metrics,
            log,
        }
    }
}

impl<RegistryClient_: RegistryClient> RegistryReader for RegistryReaderImpl<RegistryClient_> {
    fn read_registry(
        &self,
        registry_version: RegistryVersion,
        own_subnet_id: SubnetId,
    ) -> (
        Arc<NetworkTopology>,
        Arc<OwnSubnetInfo>,
        Arc<RegistryExecutionSettings>,
    ) {
        // Return the cached values if they were read at the requested version, for
        // the requested subnet.
        if let Some(cached) = self.cache.borrow().as_ref()
            && cached.registry_version == registry_version
            && cached.own_subnet_id == own_subnet_id
        {
            return (
                Arc::clone(&cached.network_topology),
                Arc::clone(&cached.own_subnet_info),
                Arc::clone(&cached.registry_execution_settings),
            );
        }

        let (network_topology, own_subnet_info, registry_execution_settings) = loop {
            match self.try_to_read_registry(registry_version, own_subnet_id) {
                Ok(result) => break result,
                Err(ReadRegistryError::Persistent(error_message)) => {
                    // Increment the critical error counter in case of a persistent error.
                    self.metrics.critical_error_failed_to_read_registry.inc();
                    warn!(
                        self.log,
                        "{}: Persistent error reading registry @ version {}: {:?}.",
                        CRITICAL_ERROR_FAILED_TO_READ_REGISTRY,
                        registry_version,
                        error_message
                    );
                }
                Err(ReadRegistryError::Transient(error_message)) => {
                    warn!(
                        self.log,
                        "Unable to read registry @ version {}: {:?}. Trying again...",
                        registry_version,
                        error_message
                    );
                }
            }
            sleep(std::time::Duration::from_millis(100));
        };

        let network_topology = Arc::new(network_topology);
        let own_subnet_info = Arc::new(own_subnet_info);
        let registry_execution_settings = Arc::new(registry_execution_settings);

        *self.cache.borrow_mut() = Some(CachedRegistryData {
            registry_version,
            own_subnet_id,
            network_topology: Arc::clone(&network_topology),
            own_subnet_info: Arc::clone(&own_subnet_info),
            registry_execution_settings: Arc::clone(&registry_execution_settings),
        });

        (
            network_topology,
            own_subnet_info,
            registry_execution_settings,
        )
    }
}

impl<RegistryClient_: RegistryClient> RegistryReaderImpl<RegistryClient_> {
    /// Loads the `NetworkTopology`, `OwnSubnetInfo` and execution settings from the
    /// registry.
    ///
    /// All of the above are required for deterministic processing, so if any
    /// entry is missing or cannot be decoded; or reading the registry fails; the
    /// call fails and returns an error.
    #[allow(clippy::type_complexity)]
    fn try_to_read_registry(
        &self,
        registry_version: RegistryVersion,
        own_subnet_id: SubnetId,
    ) -> Result<(NetworkTopology, OwnSubnetInfo, RegistryExecutionSettings), ReadRegistryError>
    {
        let subnet_record = self
            .registry
            .get_subnet_record(own_subnet_id, registry_version)
            .map_err(|err| registry_error("subnet record", Some(own_subnet_id), err))?
            .ok_or_else(|| not_found_error("subnet record", Some(own_subnet_id)))?;
        // In case of version mismatch the default is cloud engine, as this is the most restrictive.
        let own_subnet_type: SubnetType = subnet_record
            .subnet_type
            .try_into()
            .unwrap_or(SubnetType::CloudEngine);

        let network_topology = self.try_to_populate_network_topology(
            registry_version,
            own_subnet_id,
            own_subnet_type,
        )?;

        let provisional_whitelist = self
            .registry
            .get_provisional_whitelist(registry_version)
            .map_err(|err| registry_error("provisional_whitelist", None, err))?
            .unwrap_or_else(|| ProvisionalWhitelist::Set(BTreeSet::new()));

        let nodes = get_node_ids_from_subnet_record(&subnet_record)
            .map_err(|err| {
                ReadRegistryError::Persistent(format!(
                    "'nodes from subnet record for subnet {own_subnet_id}', err: {err}"
                ))
            })?
            .into_iter()
            .collect::<BTreeSet<_>>();

        let node_public_keys = self.try_to_populate_node_public_keys(&nodes, registry_version)?;

        let subnet_features = subnet_record.features.unwrap_or_default().into();
        let resource_limits = subnet_record.resource_limits.unwrap_or_default().into();
        let max_number_of_canisters = if subnet_record.max_number_of_canisters == 0 {
            DEFAULT_MAX_NUMBER_OF_CANISTERS
        } else {
            subnet_record.max_number_of_canisters
        };

        let chain_key_settings = if let Some(chain_key_config) = subnet_record.chain_key_config {
            let chain_key_config = ChainKeyConfig::try_from(chain_key_config).map_err(|err| {
                ReadRegistryError::Persistent(format!(
                    "'failed to read chain key config', err: {err:?}"
                ))
            })?;

            chain_key_config
                .key_configs
                .iter()
                .map(|key_config| {
                    (
                        key_config.key_id.clone(),
                        ChainKeySettings {
                            max_queue_size: key_config.max_queue_size,
                            pre_signatures_to_create_in_advance: key_config
                                .pre_signatures_to_create_in_advance,
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>()
        } else {
            BTreeMap::new()
        };

        let subnet_size = if subnet_record.membership.is_empty() {
            self.metrics.critical_error_missing_subnet_size.inc();
            warn!(
                self.log,
                "{}: [EXC-1168] Unable to get subnet size from network topology. Cycles accounting may no longer be accurate.",
                CRITICAL_ERROR_MISSING_SUBNET_SIZE
            );
            SMALL_APP_SUBNET_MAX_SIZE
        } else {
            subnet_record
                .membership
                .iter()
                .collect::<BTreeSet<_>>()
                .len()
        };

        self.metrics
            .subnet_info
            .with_label_values(&[own_subnet_id.to_string().as_str(), own_subnet_type.as_ref()])
            .set(1);
        self.metrics.subnet_size.set(subnet_size as i64);
        self.metrics
            .max_canisters
            .set(max_number_of_canisters as i64);
        self.metrics
            .initial_notary_delay
            .set(subnet_record.initial_notary_delay_millis as f64 * 1e-3);
        self.metrics
            .max_block_payload_size
            .set(subnet_record.max_block_payload_size as i64);
        self.metrics
            .canister_ranges_count
            .set(network_topology.routing_table().ranges(own_subnet_id).len() as i64);
        // Please export any new features via the `subnet_features` metric below.
        let SubnetFeatures {
            canister_sandboxing,
            http_requests,
            sev_enabled,
        } = &subnet_features;
        self.metrics
            .subnet_features
            .with_label_values(&["canister_sandboxing"])
            .set(*canister_sandboxing as i64);
        self.metrics
            .subnet_features
            .with_label_values(&["http_requests"])
            .set(*http_requests as i64);
        self.metrics
            .subnet_features
            .with_label_values(&["sev_enabled"])
            .set(*sev_enabled as i64);

        Ok((
            network_topology,
            OwnSubnetInfo {
                subnet_features,
                resource_limits,
                node_public_keys,
            },
            RegistryExecutionSettings {
                max_number_of_canisters,
                provisional_whitelist,
                chain_key_settings,
                subnet_size,
                node_ids: nodes,
                registry_version,
            },
        ))
    }

    /// Tries to populate a `NetworkTopology` from the registry at a specific version.
    fn try_to_populate_network_topology(
        &self,
        registry_version: RegistryVersion,
        own_subnet_id: SubnetId,
        own_subnet_type: SubnetType,
    ) -> Result<NetworkTopology, ReadRegistryError> {
        use ReadRegistryError::Persistent;

        // Return the list of subnets present in the registry. If no subnet list is
        // defined, as could be the case in tests, an empty `Vec` is returned.
        let subnet_ids_record = self
            .registry
            .get_subnet_ids(registry_version)
            .map_err(|err| registry_error("subnet IDs", None, err))?;
        let subnet_ids = subnet_ids_record.unwrap_or_default();

        // Populate subnet topologies for all subnets.
        let mut subnets = BTreeMap::new();

        for subnet_id in &subnet_ids {
            let public_key = self
                .registry
                .get_initial_dkg_transcripts(*subnet_id, registry_version)
                .map_err(|err| registry_error("public key in transcript", Some(*subnet_id), err))?
                .value
                .map(|transcripts| {
                    match ThresholdSigPublicKey::try_from(&transcripts.high_threshold) {
                        Ok(public_key) => ic_crypto_utils_threshold_sig_der::public_key_to_der(
                            &public_key.into_bytes(),
                        )
                        .map_err(|err: String| {
                            Persistent(format!(
                                "'public key to DER for subnet {}' failed, err: {}",
                                *subnet_id, err
                            ))
                        }),
                        Err(err) => Err(Persistent(format!(
                            "'public key from transcript for subnet {}' failed, err: {:?}",
                            *subnet_id, err
                        ))),
                    }
                })
                .transpose()?
                .ok_or_else(|| not_found_error("public key in transcript", Some(*subnet_id)))?;

            // Read the subnet record.
            let subnet_record = self
                .registry
                .get_subnet_record(*subnet_id, registry_version)
                .map_err(|err| registry_error("subnet record", Some(*subnet_id), err))?
                .ok_or_else(|| not_found_error("subnet record", Some(*subnet_id)))?;

            let nodes = get_node_ids_from_subnet_record(&subnet_record)
                .map_err(|err: PrincipalIdBlobParseError| {
                    Persistent(format!(
                        "'nodes from subnet record for subnet {}', err: {}",
                        *subnet_id, err
                    ))
                })?
                .into_iter()
                .collect::<BTreeSet<_>>();
            let subnet_type: SubnetType =
                subnet_record
                    .subnet_type
                    .try_into()
                    .map_err(|err: ProxyDecodeError| {
                        Persistent(format!(
                            "'subnet type from subnet record for subnet {}', err: {}",
                            *subnet_id, err
                        ))
                    })?;
            let subnet_features: SubnetFeatures = subnet_record.features.unwrap_or_default().into();
            let chain_keys_held = subnet_record
                .chain_key_config
                .map(|chain_key_config| {
                    chain_key_config
                        .key_configs
                        .into_iter()
                        .map(|chain_key_config| {
                            try_from_option_field(chain_key_config.key_id, "key_id").map_err(
                                |err: ProxyDecodeError| {
                                    Persistent(format!(
                                        "'Chain key ID from subnet record for subnet {}', err: {}",
                                        *subnet_id, err,
                                    ))
                                },
                            )
                        })
                        .collect::<Result<BTreeSet<_>, _>>()
                })
                .transpose()?
                .unwrap_or_default();
            let cost_schedule = CanisterCyclesCostSchedule::from(
                CanisterCyclesCostScheduleProto::try_from(
                    subnet_record.canister_cycles_cost_schedule,
                )
                .map_err(|err| {
                    Persistent(format!(
                        "'CanisterCyclesCostSchedule type from subnet record for subnet {}', err: {}",
                        *subnet_id, err
                    ))
                })?,
            );
            let mut subnet_admins = BTreeSet::new();
            // Only rented subnets, i.e., application subnets on a "free" cost
            // schedule, and cloud engines on a "free" cost schedule can have a non-empty subnet admins list. In this case,
            // parse the protobuf field to populate the list.
            #[allow(clippy::nonminimal_bool)]
            if (subnet_type == SubnetType::Application
                && cost_schedule == CanisterCyclesCostSchedule::Free)
                || (subnet_type == SubnetType::CloudEngine
                    && cost_schedule == CanisterCyclesCostSchedule::Free)
            {
                for p in subnet_record.subnet_admins.into_iter() {
                    let subnet_admin = PrincipalId::try_from(p).map_err(|err| {
                        ReadRegistryError::Persistent(format!(
                            "'failed to read subnet admins from subnet record', err: {err:?}"
                        ))
                    })?;
                    subnet_admins.insert(subnet_admin);
                }
            } else if !subnet_record.subnet_admins.is_empty() {
                // If the subnet is not rented and it has a non-empty subnet
                // admins list, it indicates a bug and a critical error is
                // raised. No admins are parsed out in that case and the list
                // remains empty.
                self.metrics
                    .critical_error_illegal_non_empty_subnet_admins
                    .inc();
                warn!(
                    self.log,
                    "{}: subnet {} is a non-rental subnet, but has a non-empty list of subnet admins {:?}.",
                    CRITICAL_ERROR_ILLEGAL_NON_EMPTY_SUBNET_ADMINS,
                    subnet_id,
                    subnet_admins,
                );
            }

            subnets.insert(
                *subnet_id,
                SubnetTopology {
                    public_key,
                    nodes,
                    subnet_type,
                    subnet_features,
                    chain_keys_held,
                    cost_schedule,
                    subnet_admins,
                    cooling_down: subnet_record.cooling_down,
                },
            );
        }

        let routing_table = self
            .registry
            .get_routing_table(registry_version)
            .map_err(|err| registry_error("routing table", None, err))?
            .unwrap_or_default();

        let canister_migrations = self
            .registry
            .get_canister_migrations(registry_version)
            .map_err(|err| registry_error("canister migrations", None, err))?
            .unwrap_or_default();

        let nns_subnet_id = self
            .registry
            .get_root_subnet_id(registry_version)
            .map_err(|err| registry_error("NNS subnet ID", None, err))?
            .ok_or_else(|| not_found_error("NNS subnet ID", None))?;

        // Look up the default subnet for `SetupInitialDKG`. The key may be
        // unset, in which case `SetupInitialDKG` requests fall back to the
        // calling subnet.
        let default_initial_dkg_subnet_id = self
            .registry
            .get_default_initial_dkg_subnet_id(registry_version)
            .map_err(|err| registry_error("default initial DKG subnet ID", None, err))?
            .filter(|subnet_id| subnets.contains_key(subnet_id));

        // A signing subnet is only usable from here if a chain-key request can
        // reach it without crossing the CloudEngine boundary: requests carrying
        // cycles or guaranteed-response calls are rejected at that boundary (see
        // `StreamBuilderImpl`/`StreamHandlerImpl`), and chain-key requests are
        // always both. The local subnet is always reachable (loopback); any other
        // subnet is reachable only if neither end is a CloudEngine. Pruning such
        // subnets here means routing returns a clean `ChainKeyError` (and the cost
        // API an `UnknownKey`) instead of routing a doomed request to the boundary.
        let chain_key_subnet_is_reachable = |id: &SubnetId| match subnets.get(id) {
            None => false,
            Some(topo) => {
                *id == own_subnet_id
                    || (own_subnet_type != SubnetType::CloudEngine
                        && topo.subnet_type != SubnetType::CloudEngine)
            }
        };
        let chain_key_enabled_subnets: BTreeMap<_, _> = self
            .registry
            .get_chain_key_enabled_subnets(registry_version)
            .map_err(|err| registry_error("chain key signing subnets", None, err))?
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(key, subnet_ids)| {
                let filtered: Vec<_> = subnet_ids
                    .into_iter()
                    .filter(&chain_key_subnet_is_reachable)
                    .collect();
                if filtered.is_empty() {
                    None
                } else {
                    Some((key, filtered))
                }
            })
            .collect();

        let api_boundary_nodes = self.try_to_populate_api_boundary_nodes(registry_version)?;

        Ok(NetworkTopology::new(
            subnets,
            Arc::new(routing_table),
            Arc::new(canister_migrations),
            nns_subnet_id,
            chain_key_enabled_subnets,
            self.bitcoin_config.testnet_canister_id,
            self.bitcoin_config.mainnet_canister_id,
            default_initial_dkg_subnet_id,
            api_boundary_nodes,
        ))
    }

    /// Tries to populate node public keys from the registry at a specific version.
    /// An error is returned if it fails to read the registry.
    /// This method skips missing or invalid node keys so that the `read_registry` method does not stall the subnet.
    fn try_to_populate_node_public_keys(
        &self,
        nodes: &BTreeSet<NodeId>,
        registry_version: RegistryVersion,
    ) -> Result<NodePublicKeys, ReadRegistryError> {
        let mut node_public_keys: NodePublicKeys = BTreeMap::new();
        for node_id in nodes {
            let optional_public_key_proto = self
                .registry
                .get_crypto_key_for_node(*node_id, KeyPurpose::NodeSigning, registry_version)
                .map_err(|err| {
                    registry_error(&format!("public key of node {node_id}"), None, err)
                })?;

            // If the public key is missing, we continue without stalling the subnet.
            match optional_public_key_proto {
                Some(public_key_proto) => {
                    // If the public key protobuf is invalid, we continue without stalling the subnet.
                    match ic_ed25519::PublicKey::convert_raw_to_der(&public_key_proto.key_value) {
                        Ok(pk_der) => {
                            node_public_keys.insert(*node_id, pk_der);
                        }
                        Err(err) => {
                            self.metrics
                                .critical_error_missing_or_invalid_node_public_keys
                                .inc();
                            warn!(
                                self.log,
                                "{}: the PublicKey protobuf of node {} stored in registry is not a valid Ed25519 public key, {:?}.",
                                CRITICAL_ERROR_MISSING_OR_INVALID_NODE_PUBLIC_KEYS,
                                node_id,
                                err
                            );
                        }
                    }
                }
                None => {
                    self.metrics
                        .critical_error_missing_or_invalid_node_public_keys
                        .inc();
                    warn!(
                        self.log,
                        "{}: the public key of node {} missing in registry.",
                        CRITICAL_ERROR_MISSING_OR_INVALID_NODE_PUBLIC_KEYS,
                        node_id,
                    );
                }
            }
        }
        Ok(node_public_keys)
    }

    fn try_to_populate_api_boundary_nodes(
        &self,
        registry_version: RegistryVersion,
    ) -> Result<ApiBoundaryNodes, ReadRegistryError> {
        let raise_critical_error_for_api_boundary_nodes = |err_msg: &str| {
            self.metrics
                .critical_error_missing_or_invalid_api_boundary_nodes
                .inc();
            warn!(
                &self.log,
                "{}: {}", CRITICAL_ERROR_MISSING_OR_INVALID_API_BOUNDARY_NODES, err_msg,
            );
        };

        // 1. Get all API Boundary Node IDs from the registry.
        // 2. For all obtained IDs, retrieve a corresponding NodeRecord from the registry. NOTE: If such NodeRecord doesn't exist, the registry is in a broken state.
        // 3. From the NodeRecord we form the ApiBoundaryNodeEntry to be saved in the ReplicatedState.
        let api_boundary_nodes_ids = self
            .registry
            .get_api_boundary_node_ids(registry_version)
            .map_err(|err| registry_error("api boundary nodes ids", None, err))?;

        let mut api_boundary_nodes: ApiBoundaryNodes = BTreeMap::new();

        for api_bn_id in api_boundary_nodes_ids {
            let node_record = self
                .registry
                .get_node_record(api_bn_id, registry_version)
                .map_err(|err| {
                    registry_error(&format!("NodeRecord for node_id {api_bn_id}"), None, err)
                })?;

            let Some(node_record) = node_record else {
                raise_critical_error_for_api_boundary_nodes(&format!(
                    "NodeRecord for node_id {api_bn_id} is missing in registry.",
                ));
                continue;
            };

            let Some(domain) = node_record.domain else {
                raise_critical_error_for_api_boundary_nodes(&format!(
                    "domain field in NodeRecord for node_id {api_bn_id} is None.",
                ));
                continue;
            };

            let Some(http) = node_record.http else {
                raise_critical_error_for_api_boundary_nodes(&format!(
                    "http field in NodeRecord for node_id {api_bn_id} is None.",
                ));
                continue;
            };

            let ipv6_address = http.ip_addr;
            if ipv6_address.parse::<Ipv6Addr>().is_err() {
                raise_critical_error_for_api_boundary_nodes(&format!(
                    "failed to parse ipv6 field in NodeRecord for node_id {api_bn_id}",
                ));
                continue;
            }

            // ipv4 is not mandatory for the node record. No critical errors need to be raised if it is `None`.
            let ipv4_address = node_record
                .public_ipv4_config
                .map(|ipv4_config| ipv4_config.ip_addr);
            if let Some(ref ipv4) = ipv4_address
                && ipv4.parse::<Ipv4Addr>().is_err()
            {
                raise_critical_error_for_api_boundary_nodes(&format!(
                    "failed to parse ipv4 address of node {api_bn_id}",
                ));
                continue;
            }

            api_boundary_nodes.insert(
                api_bn_id,
                ApiBoundaryNodeEntry {
                    domain,
                    ipv6_address,
                    ipv4_address,
                    pubkey: None,
                },
            );
        }
        Ok(api_boundary_nodes)
    }
}

impl BatchProcessor for BatchProcessorImpl {
    #[instrument(skip_all)]
    fn process_batch(&self, batch: Batch) {
        let since = Instant::now();
        let load_state_timer = self.metrics.start_phase_timer(PHASE_LOAD_STATE);

        // Fetch the mutable tip from StateManager
        let mut state = match self
            .state_manager
            .take_tip_at(batch.batch_number.decrement())
        {
            Ok(state) => state,
            Err(StateManagerError::StateRemoved(_)) => {
                info!(
                    self.log,
                    "Ignoring batch {} as we already have state {}",
                    batch.batch_number,
                    self.state_manager.latest_state_height()
                );
                return;
            }
            Err(StateManagerError::StateNotCommittedYet(_)) => fatal!(
                self.log,
                "Cannot apply batch {}, to state {}",
                batch.batch_number,
                self.state_manager.latest_state_height()
            ),
        };

        if let Some(BatchSummary {
            next_checkpoint_height,
            ..
        }) = batch.batch_summary
        {
            self.metrics
                .next_checkpoint_height
                .set(next_checkpoint_height.get() as i64);
        }

        // If the subnet is starting up after a split, execute splitting phase 2.
        //
        // TODO(DSM-57): Drop the `split_from` field and the `split()` and
        // `after_split()` methods once online splitting is fully rolled out.
        if let Some(split_from) = state.metadata.split_from {
            info!(
                self.log,
                "State has resulted from splitting subnet {}, running phase 2 of state splitting",
                split_from
            );
            self.metrics
                .subnet_split_height
                .with_label_values(&[&split_from.to_string()])
                .set(batch.batch_number.get() as i64);
            state.after_split();
        }
        // If this is the round after an online subnet split, record the split height.
        if let Some(split_from) = state.metadata.subnet_split_from {
            self.metrics
                .subnet_split_height
                .with_label_values(&[&split_from.to_string()])
                .set(batch.batch_number.get() as i64);
            state.metadata.subnet_split_from = None;
        }
        // If this is the first round after a subnet merge, make the necessary
        // adjustments to the state (see `ReplicatedState::after_merge()`).
        if state.metadata.subnet_merged {
            info!(
                self.log,
                "State has resulted from a subnet merge, making post-merge state adjustments"
            );
            state.after_merge(
                ExecutionRound::from(batch.batch_number.decrement().get()),
                batch.time,
                self.ingress_history_memory_capacity,
                |message_id, status| {
                    self.metrics.observe_unexpected_ingress_status_after_merge(
                        &self.log, message_id, status,
                    )
                },
            );
        }
        load_state_timer.observe_duration();

        debug!(self.log, "Processing batch {}", batch.batch_number);

        let certification_scope = if batch.requires_full_state_hash() {
            CertificationScope::Full
        } else {
            CertificationScope::Metadata
        };

        let blockmaker_metrics_timer = self.metrics.start_phase_timer(PHASE_BLOCKMAKER_METRICS);
        if let Some(blockmaker_metrics) = &batch.blockmaker_metrics {
            self.metrics.blocks_proposed_total.inc();
            self.metrics
                .blocks_not_proposed_total
                .inc_by(blockmaker_metrics.failed_blockmakers.len() as u64);
            for failed_blockmaker in &blockmaker_metrics.failed_blockmakers {
                self.metrics
                    .blocks_not_proposed_by_blockmaker_total
                    .with_label_values(&[&failed_blockmaker.to_string()])
                    .inc();
            }
            state
                .metadata
                .blockmaker_metrics_time_series
                .observe(batch.time, blockmaker_metrics);
        }
        blockmaker_metrics_timer.observe_duration();

        let registry_version = batch.registry_version;
        let batch_summary = batch.batch_summary.clone();
        let batch_number = batch.batch_number;
        let mut state_after_round = self.state_machine.execute_round(state, batch);

        let garbage_collect_timer = self.metrics.start_phase_timer(PHASE_GARBAGE_COLLECT);
        // Prune any orphaned canister priorities.
        state_after_round.garbage_collect_subnet_schedule();
        // Garbage collect empty canister queue pairs before checkpointing.
        if certification_scope == CertificationScope::Full {
            state_after_round.garbage_collect_canister_queues();
        }
        state_after_round.metadata.subnet_metrics.num_canisters =
            state_after_round.canister_states().len() as u64;

        // Calculating the total memory usage across all canisters is expensive and
        // we do not need it to be perfectly accurate. Only do it every 10 rounds.
        if batch_number.get().is_multiple_of(10) {
            let total_memory_usage = state_after_round.total_canister_memory_usage();
            state_after_round
                .metadata
                .subnet_metrics
                .canister_state_bytes = total_memory_usage;
        }

        #[cfg(feature = "malicious_code")]
        if let Some(delay) = self.malicious_flags.delay_execution(since) {
            info!(self.log, "[MALICIOUS]: Delayed execution by {:?}", delay);
        }
        garbage_collect_timer.observe_duration();

        let commit_timer = self.metrics.start_phase_timer(PHASE_COMMIT);
        self.state_manager.commit_and_certify(
            state_after_round,
            certification_scope,
            batch_summary,
        );
        commit_timer.observe_duration();

        self.metrics
            .process_batch_duration
            .observe(since.elapsed().as_secs_f64());
        self.metrics
            .registry_version
            .set(registry_version.get() as i64);
    }
}

pub(crate) struct FakeBatchProcessorImpl {
    stream_builder: Box<dyn routing::stream_builder::StreamBuilder>,
    state_manager: Arc<dyn StateManager<State = ReplicatedState>>,
    ingress_history_writer: Arc<dyn IngressHistoryWriter<State = ReplicatedState>>,
    log: ReplicaLogger,
}

impl FakeBatchProcessorImpl {
    pub fn new(
        log: ReplicaLogger,
        stream_builder: Box<dyn routing::stream_builder::StreamBuilder>,
        state_manager: Arc<dyn StateManager<State = ReplicatedState>>,
        ingress_history_writer: Arc<dyn IngressHistoryWriter<State = ReplicatedState>>,
    ) -> Self {
        Self {
            stream_builder,
            state_manager,
            ingress_history_writer,
            log,
        }
    }
}

impl BatchProcessor for FakeBatchProcessorImpl {
    fn process_batch(&self, batch: Batch) {
        // Fetch the mutable tip from StateManager
        let mut state = match self
            .state_manager
            .take_tip_at(batch.batch_number.decrement())
        {
            Ok(state) => state,
            Err(StateManagerError::StateRemoved(_)) => {
                info!(
                    self.log,
                    "Ignoring batch {} as we already have state {}",
                    batch.batch_number,
                    self.state_manager.latest_state_height()
                );
                return;
            }
            Err(StateManagerError::StateNotCommittedYet(_)) => fatal!(
                self.log,
                "Cannot apply batch {}, to state {}",
                batch.batch_number,
                self.state_manager.latest_state_height()
            ),
        };

        debug!(self.log, "Processing batch {}", batch.batch_number);

        let time = batch.time;
        state.metadata.batch_time = time;

        let certification_scope = if batch.requires_full_state_hash() {
            CertificationScope::Full
        } else {
            CertificationScope::Metadata
        };

        // Get only ingress out of the batch_messages
        let signed_ingress_msgs = match batch.content {
            BatchContent::Data { batch_messages, .. } => batch_messages.signed_ingress_msgs,
            BatchContent::CheckpointingWithoutExecution => {
                unimplemented!("Checkpointing without execution is not supported here")
            }
            BatchContent::Splitting { .. } => unimplemented!("Subnet splitting is not yet enabled"),
        };

        // Treat all ingress messages as already executed.
        let all_ingress_execution_results = signed_ingress_msgs.into_iter().map(|ingress| {
            // It is safe to assume valid expiry time here
            (
                ingress.id(),
                ic_types::ingress::IngressStatus::Known {
                    receiver: ingress.canister_id().get(),
                    user_id: ingress.sender(),
                    time,
                    state: ic_types::ingress::IngressState::Completed(
                        // The byte content mimics a good reply for the counter example
                        ic_types::ingress::WasmResult::Reply(vec![68, 73, 68, 76, 0, 0]),
                    ),
                },
            )
        });

        let current_round = ExecutionRound::from(batch.batch_number.get());
        for (msg_id, status) in all_ingress_execution_results {
            self.ingress_history_writer
                .set_status(&mut state, msg_id, status, current_round);
        }

        state.prune_ingress_history();

        // Postprocess the state and consolidate the Streams.
        let state_after_stream_builder = self.stream_builder.build_streams(state);

        self.state_manager.commit_and_certify(
            state_after_stream_builder,
            certification_scope,
            batch.batch_summary,
        );
    }
}

impl MessageRoutingImpl {
    fn from_batch_processor(
        state_manager: Arc<dyn StateManager<State = ReplicatedState>>,
        batch_processor: Box<dyn BatchProcessor>,
        metrics: MessageRoutingMetrics,
        log: ReplicaLogger,
    ) -> Self {
        let (batch_sender, batch_receiver) = sync_channel(BATCH_QUEUE_BUFFER_SIZE);

        let receive_batch_latency = metrics.receive_batch_latency.clone();
        let _batch_processor_handle = JoinOnDrop::new(
            std::thread::Builder::new()
                .name("MR Batch Processor".to_string())
                .spawn(move || {
                    let mut since = Instant::now();
                    while let Ok(batch) = batch_receiver.recv() {
                        receive_batch_latency.observe(since.elapsed().as_secs_f64());

                        batch_processor.process_batch(batch);

                        since = Instant::now();
                    }
                })
                .expect("Can spawn a batch processing thread in MR"),
        );

        Self {
            last_seen_batch: RwLock::new(Height::from(0)),
            batch_sender,
            state_manager,
            metrics,
            log,
            _batch_processor_handle,
        }
    }

    /// Creates a new `MessageRoutingImpl` for the given subnet using the
    /// provided `StateManager` and `ExecutionEnvironment`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        state_manager: Arc<dyn StateManager<State = ReplicatedState>>,
        certified_stream_store: Arc<dyn CertifiedStreamStore>,
        ingress_history_writer: Arc<impl IngressHistoryWriter<State = ReplicatedState> + 'static>,
        scheduler: Box<dyn Scheduler<State = ReplicatedState>>,
        hypervisor_config: HypervisorConfig,
        cycles_account_manager: Arc<CyclesAccountManager>,
        subnet_id: SubnetId,
        metrics_registry: &MetricsRegistry,
        log: ReplicaLogger,
        registry: Arc<impl RegistryClient + 'static>,
        malicious_flags: MaliciousFlags,
    ) -> Self {
        let metrics = MessageRoutingMetrics::new(metrics_registry);
        let batch_processor = Box::new(BatchProcessorImpl::new(
            state_manager.clone(),
            certified_stream_store,
            ingress_history_writer,
            scheduler,
            hypervisor_config,
            cycles_account_manager,
            subnet_id,
            // Do NOT replace these constants. Stream limits must remain constant on mainnet,
            // otherwise the payload builder might mistakenly identify subnets as dishonest.
            // Changes must be carefully considered.
            MAX_STREAM_MESSAGES,
            TARGET_STREAM_SIZE_BYTES,
            metrics.clone(),
            metrics_registry,
            log.clone(),
            registry,
            malicious_flags,
        ));

        Self::from_batch_processor(state_manager, batch_processor, metrics, log)
    }

    /// Creates a new `MessageRoutingImpl` for the given subnet using a fake
    /// `BatchProcessor` and the provided `StateManager`.
    pub fn new_fake(
        subnet_id: SubnetId,
        state_manager: Arc<dyn StateManager<State = ReplicatedState>>,
        ingress_history_writer: Arc<dyn IngressHistoryWriter<State = ReplicatedState> + 'static>,
        metrics_registry: &MetricsRegistry,
        log: ReplicaLogger,
    ) -> Self {
        let stream_builder = Box::new(routing::stream_builder::StreamBuilderImpl::new(
            subnet_id,
            MAX_STREAM_MESSAGES,
            TARGET_STREAM_SIZE_BYTES,
            SYSTEM_SUBNET_STREAM_MSG_LIMIT,
            metrics_registry,
            &MessageRoutingMetrics::new(metrics_registry),
            Arc::new(Mutex::new(LatencyMetrics::new_time_in_stream(
                metrics_registry,
            ))),
            log.clone(),
        ));

        let batch_processor = FakeBatchProcessorImpl::new(
            log.clone(),
            stream_builder,
            Arc::clone(&state_manager),
            ingress_history_writer,
        );
        let metrics = MessageRoutingMetrics::new(metrics_registry);

        Self::from_batch_processor(state_manager, Box::new(batch_processor), metrics, log)
    }

    fn inc_deliver_batch(&self, status: &str) {
        self.metrics
            .deliver_batch_count
            .with_label_values(&[status])
            .inc();
    }
}

impl MessageRouting for MessageRoutingImpl {
    #[instrument(skip_all)]
    fn deliver_batch(&self, batch: Batch) -> Result<(), MessageRoutingError> {
        let batch_number = batch.batch_number;
        let expected_number = self.expected_batch_height();
        self.metrics
            .expected_batch_height
            .set(expected_number.get() as i64);
        if batch_number != expected_number {
            self.inc_deliver_batch(STATUS_IGNORED);
            info!(
                self.log,
                "Ignoring batch {}, expected batch: {}", batch_number, expected_number,
            );
            return Err(MessageRoutingError::Ignored {
                expected_height: expected_number,
                actual_height: batch_number,
            });
        }

        match self.batch_sender.try_send(batch) {
            Ok(_) => {
                self.inc_deliver_batch(STATUS_SUCCESS);
                debug!(self.log, "Inserted batch {}", batch_number);
                *self.last_seen_batch.write().unwrap() = batch_number;
                Ok(())
            }
            // If the queue is already full, we pretend that we never received
            // the batch. It's important not to block Consensus, it will try to
            // resend the overflowing batches later.
            Err(TrySendError::Full(_)) => {
                self.inc_deliver_batch(STATUS_QUEUE_FULL);
                debug!(
                    self.log,
                    "Rejecting batch {}: execution queue overflow ({} batches queued)",
                    batch_number,
                    BATCH_QUEUE_BUFFER_SIZE
                );
                Err(MessageRoutingError::QueueIsFull)
            }
            Err(TrySendError::Disconnected(_)) => fatal!(
                self.log,
                "Failed to send batch {}: background worker is dead",
                batch_number,
            ),
        }
    }

    fn expected_batch_height(&self) -> Height {
        self.last_seen_batch
            .read()
            .unwrap()
            .increment()
            .max(self.state_manager.latest_state_height().increment())
    }
}

/// An MessageRouting implementation that processes batches synchronously. Used for state machine tests.
pub struct SyncMessageRouting {
    batch_processor: Arc<Mutex<dyn BatchProcessor>>,
    state_manager: Arc<dyn StateManager<State = ReplicatedState>>,
}

impl SyncMessageRouting {
    /// Creates a new `SyncMessageRoutingImpl` for the given subnet using the
    /// provided `StateManager` and `ExecutionEnvironment`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        state_manager: Arc<dyn StateManager<State = ReplicatedState>>,
        certified_stream_store: Arc<dyn CertifiedStreamStore>,
        ingress_history_writer: Arc<impl IngressHistoryWriter<State = ReplicatedState> + 'static>,
        scheduler: Box<dyn Scheduler<State = ReplicatedState>>,
        hypervisor_config: HypervisorConfig,
        cycles_account_manager: Arc<CyclesAccountManager>,
        subnet_id: SubnetId,
        max_stream_messages: usize,
        target_stream_size_bytes: usize,
        metrics_registry: &MetricsRegistry,
        log: ReplicaLogger,
        registry: Arc<impl RegistryClient + 'static>,
        malicious_flags: MaliciousFlags,
    ) -> Self {
        let metrics = MessageRoutingMetrics::new(metrics_registry);

        let batch_processor = BatchProcessorImpl::new(
            state_manager.clone(),
            certified_stream_store,
            ingress_history_writer,
            scheduler,
            hypervisor_config,
            cycles_account_manager,
            subnet_id,
            max_stream_messages,
            target_stream_size_bytes,
            metrics,
            metrics_registry,
            log.clone(),
            registry,
            malicious_flags,
        );
        let batch_processor = Arc::new(Mutex::new(batch_processor));

        Self {
            batch_processor,
            state_manager,
        }
    }

    /// Process a batch synchronously.
    ///
    /// This method blocks until the batch has been processed.
    ///
    /// An error is returned if the height of the given batch does not match the expected height.
    pub fn process_batch(&self, batch: Batch) -> Result<(), MessageRoutingError> {
        let batch_number = batch.batch_number;
        let batch_processor = self.batch_processor.lock().unwrap();
        let expected_number = self.expected_batch_height();
        if expected_number != batch_number {
            return Err(MessageRoutingError::Ignored {
                expected_height: expected_number,
                actual_height: batch_number,
            });
        }
        batch_processor.process_batch(batch);
        Ok(())
    }

    pub fn expected_batch_height(&self) -> Height {
        self.state_manager
            .latest_state_height()
            .increment()
            .max(self.state_manager.tip_height().increment())
    }
}
