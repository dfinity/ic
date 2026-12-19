use crate::canister_state::queues::{
    CanisterInput, CanisterQueuesLoopDetector, can_push, refunds::RefundPool,
};
use crate::canister_state::system_state::{
    CallOrigin, CanisterOutputQueuesIterator, ExecutionTask, push_input,
};
use crate::metadata_state::subnet_call_context_manager::{
    PreSignatureStash, ReshareChainKeyContext, SignWithThresholdContext,
};
use crate::metadata_state::{
    IngressHistoryState, Stream, StreamMap, SystemMetadata, can_have_subnet_admins,
};
use crate::{
    CanisterPriority, CanisterQueues, CanisterState, CanisterStates, DroppedMessageMetrics,
    SubnetSchedule,
};
use ic_base_types::PrincipalId;
use ic_btc_replica_types::BitcoinAdapterResponse;
use ic_error_types::{ErrorCode, UserError};
use ic_interfaces::messaging::{
    IngressInductionError, LABEL_VALUE_CANISTER_NOT_FOUND, LABEL_VALUE_CANISTER_STOPPED,
    LABEL_VALUE_CANISTER_STOPPING,
};
use ic_limits::SMALL_APP_SUBNET_MAX_SIZE;
use ic_management_canister_types_private::CanisterStatusType;
use ic_nns_delegation_reader::StateForDelegationVerification;
use ic_protobuf::state::queues::v1::canister_queues::NextInputQueue;
use ic_registry_resource_limits::ResourceLimits;
use ic_registry_routing_table::RoutingTable;
use ic_registry_subnet_features::SubnetFeatures;
use ic_registry_subnet_type::SubnetType;
use ic_types::{
    CanisterId, ExecutionRound, Height, NumBytes, SubnetId, Time,
    batch::{ConsensusResponse, RawQueryStats},
    consensus::idkg::IDkgMasterPublicKeyId,
    ingress::{IngressState, IngressStatus},
    messages::{
        CallbackId, CanisterMessage, CanisterMessageOrTask, Ingress,
        MAX_INTER_CANISTER_PAYLOAD_IN_BYTES, MessageId, Refund, Request, RequestOrResponse,
        Response, SubnetMessage,
    },
    time::CoarseTime,
};
use ic_types_cycles::{
    CanisterCyclesCostSchedule, CompoundCycles, Cycles, CyclesAccountManagerSubnetConfig,
    CyclesUseCaseKind, DroppedMessages,
};
use ic_validate_eq::ValidateEq;
use ic_validate_eq_derive::ValidateEq;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaChaRng;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use strum_macros::{EnumCount, EnumIter};

#[cfg(debug_assertions)]
use ic_types_cycles::{CyclesUseCase, NominalCycles};

/// Maximum message length of a synthetic reject response produced by message
/// routing.
pub const MR_SYNTHETIC_REJECT_MESSAGE_MAX_LEN: usize = 255;

/// Input queue type: local or remote subnet.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub enum InputQueueType {
    /// Local subnet input messages.
    LocalSubnet,
    /// Remote subnet input messages.
    RemoteSubnet,
}

/// Next input source: round-robin across local subnet canister messages;
/// ingress messages; and remote subnet canister messages.
#[derive(Copy, Clone, Eq, PartialEq, Debug, Default, EnumCount, EnumIter)]
pub enum InputSource {
    /// Local subnet input messages.
    #[default]
    LocalSubnet = 0,
    /// Ingress messages.
    Ingress = 1,
    /// Remote subnet input messages.
    RemoteSubnet = 2,
}

impl From<&InputSource> for NextInputQueue {
    fn from(next: &InputSource) -> Self {
        match next {
            // Encode `LocalSubnet` as `Unspecified` because it is decoded as such (and it
            // serializes to zero bytes).
            InputSource::LocalSubnet => NextInputQueue::Unspecified,
            InputSource::Ingress => NextInputQueue::Ingress,
            InputSource::RemoteSubnet => NextInputQueue::RemoteSubnet,
        }
    }
}

impl From<NextInputQueue> for InputSource {
    fn from(next: NextInputQueue) -> Self {
        match next {
            NextInputQueue::Unspecified | NextInputQueue::LocalSubnet => InputSource::LocalSubnet,
            NextInputQueue::Ingress => InputSource::Ingress,
            NextInputQueue::RemoteSubnet => InputSource::RemoteSubnet,
        }
    }
}

#[derive(Eq, PartialEq, Debug)]
pub enum StateError {
    /// Message enqueuing failed due to no matching canister ID.
    CanisterNotFound(CanisterId),

    /// Canister is stopped, not accepting any messages.
    CanisterStopped(CanisterId),

    /// Canister is stopping, only accepting responses.
    CanisterStopping(CanisterId),

    /// Request enqueuing failed due to full input / output queue.
    QueueFull { capacity: usize },

    /// Guaranteed response request enqueuing would have caused the subnet to exceed
    /// its guaranteed response memory limit.
    OutOfMemory { requested: NumBytes, available: i64 },

    /// Response enqueuing failed due to it not matching the callback.
    NonMatchingResponse {
        err_str: String,
        originator: CanisterId,
        callback_id: CallbackId,
        respondent: CanisterId,
        deadline: CoarseTime,
    },

    /// No corresponding request found when trying to push a response from the
    /// bitcoin adapter.
    BitcoinNonMatchingResponse { callback_id: u64 },
}

/// Circular iterator that consumes messages from all canisters' and the
/// subnet's output queues. All messages that have not been explicitly popped
/// will remain in the state.
///
/// The iterator loops over the canisters (plus subnet) consuming one output
/// message from each in a round robin fashion. For each canister and the subnet
/// a circular iterator again ensures that messages are consumed from output
/// queues in a round robin fashion.
///
/// Additional operations compared to a standard iterator:
///  * peeking (returning a reference to the next message without consuming it);
///    and
///  * excluding whole queues from iteration while retaining their messages
///    (e.g. in order to efficiently implement per destination limits).
#[derive(Debug)]
struct OutputIterator<'a> {
    /// Priority queue of non-empty canister iterators. The next message will be
    /// popped / peeked from the first iterator.
    canister_iterators: VecDeque<CanisterOutputQueuesIterator<'a>>,

    /// Number of (potentially stale) message references left in the iterator.
    size: usize,
}

impl<'a> OutputIterator<'a> {
    fn new(
        canisters: &'a mut CanisterStates,
        subnet_queues: &'a mut CanisterQueues,
        seed: u64,
    ) -> Self {
        let mut canister_iterators: VecDeque<_> = canisters
            .hot_values_mut()
            .filter_map(|canister| {
                if !canister.has_output() {
                    return None;
                }
                // TODO(DSM-102): Consider making `CanisterOutputQueuesIterator` initialize
                // lazily, from a `&mut Arc<_>`.
                let canister = Arc::make_mut(canister);
                Some(canister.system_state.output_into_iter())
            })
            .collect();

        let mut rng = ChaChaRng::seed_from_u64(seed);
        let rotation = rng.random_range(0..canister_iterators.len().max(1));
        canister_iterators.rotate_left(rotation);

        // Push the subnet queues in front in order to make sure that at least one
        // system message is always routed as long as there is space for it.
        if subnet_queues.has_output() {
            canister_iterators.push_front(subnet_queues.output_into_iter());
        }

        let size = canister_iterators.iter().map(|q| q.size()).sum();

        OutputIterator {
            canister_iterators,
            size,
        }
    }

    /// Computes the number of (potentially stale) message references left in
    /// `queue_handles`.
    ///
    /// Time complexity: O(N).
    fn compute_size(queue_handles: &VecDeque<CanisterOutputQueuesIterator<'a>>) -> usize {
        queue_handles.iter().map(|q| q.size()).sum()
    }
}

impl std::iter::Iterator for OutputIterator<'_> {
    type Item = RequestOrResponse;

    /// Pops a message from the next canister. If this was not the last message
    /// for that canister, the canister iterator is moved to the back of the
    /// iteration order.
    fn next(&mut self) -> Option<Self::Item> {
        while let Some(mut canister_iterator) = self.canister_iterators.pop_front() {
            // `next()` may consume an arbitrary number of stale references.
            self.size -= canister_iterator.size();
            let next = canister_iterator.next();
            self.size += canister_iterator.size();

            if next.is_some() {
                if !canister_iterator.is_empty() {
                    self.canister_iterators.push_back(canister_iterator);
                }

                debug_assert_eq!(Self::compute_size(&self.canister_iterators), self.size);
                return next;
            }
        }

        debug_assert_eq!(0, self.size);
        None
    }

    /// Returns the bounds on the number of messages remaining in the iterator.
    ///
    /// Since any message reference may or may not be stale (due to expiration /
    /// load shedding), there may be anywhere between 0 and `size` messages left in
    /// the iterator.
    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.size))
    }
}

pub trait PeekableOutputIterator: std::iter::Iterator<Item = RequestOrResponse> {
    /// Peeks into the iterator and returns a reference to the message that
    /// `next()` would return.
    fn peek(&self) -> Option<&RequestOrResponse>;

    /// Permanently filters out from iteration the next queue (i.e. all messages
    /// with the same sender and receiver as the next). The messages are retained
    /// in the output queue.
    fn exclude_queue(&mut self);

    /// Returns the number of (potentially stale) message references left in the
    /// iterator.
    fn size(&self) -> usize;
}

impl PeekableOutputIterator for OutputIterator<'_> {
    fn peek(&self) -> Option<&RequestOrResponse> {
        self.canister_iterators.front()?.peek()
    }

    fn exclude_queue(&mut self) {
        if let Some(mut canister_iterator) = self.canister_iterators.pop_front() {
            self.size -= canister_iterator.exclude_queue();
            if !canister_iterator.is_empty() {
                self.canister_iterators.push_front(canister_iterator);
            }
            debug_assert_eq!(Self::compute_size(&self.canister_iterators), self.size);
        }
    }

    fn size(&self) -> usize {
        self.size
    }
}

pub const LABEL_VALUE_QUEUE_FULL: &str = "QueueFull";
pub const LABEL_VALUE_OUT_OF_MEMORY: &str = "OutOfMemory";
pub const LABEL_VALUE_INVALID_RESPONSE: &str = "InvalidResponse";
pub const LABEL_VALUE_BITCOIN_NON_MATCHING_RESPONSE: &str = "BitcoinNonMatchingResponse";

impl StateError {
    /// Returns a string representation of the `StateError` variant name to be
    /// used as a metric label value (e.g. `"QueueFull"`).
    pub fn to_label_value(&self) -> &'static str {
        match self {
            StateError::CanisterNotFound(_) => LABEL_VALUE_CANISTER_NOT_FOUND,
            StateError::CanisterStopped(_) => LABEL_VALUE_CANISTER_STOPPED,
            StateError::CanisterStopping(_) => LABEL_VALUE_CANISTER_STOPPING,
            StateError::QueueFull { .. } => LABEL_VALUE_QUEUE_FULL,
            StateError::OutOfMemory { .. } => LABEL_VALUE_OUT_OF_MEMORY,
            StateError::NonMatchingResponse { .. } => LABEL_VALUE_INVALID_RESPONSE,
            StateError::BitcoinNonMatchingResponse { .. } => {
                LABEL_VALUE_BITCOIN_NON_MATCHING_RESPONSE
            }
        }
    }

    /// Creates a `StateError::CanisterNotFound` variant with the given error
    /// message for the given `Response`.
    pub fn non_matching_response(err_str: impl ToString, response: &Response) -> Self {
        Self::NonMatchingResponse {
            err_str: err_str.to_string(),
            originator: response.originator,
            callback_id: response.originator_reply_callback,
            respondent: response.respondent,
            deadline: response.deadline,
        }
    }
}

impl std::error::Error for StateError {}

impl std::fmt::Display for StateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StateError::CanisterNotFound(canister_id) => {
                write!(f, "Canister {canister_id} not found")
            }
            StateError::CanisterStopped(canister_id) => {
                write!(f, "Canister {canister_id} is stopped")
            }
            StateError::CanisterStopping(canister_id) => {
                write!(f, "Canister {canister_id} is stopping")
            }
            StateError::QueueFull { capacity } => {
                write!(f, "Maximum queue capacity {capacity} reached")
            }
            StateError::OutOfMemory {
                requested,
                available,
            } => write!(
                f,
                "Cannot enqueue message. Out of memory: requested {requested}, available {available}"
            ),
            StateError::NonMatchingResponse {
                err_str,
                originator,
                callback_id,
                respondent,
                deadline,
            } => write!(
                f,
                "Cannot enqueue response with callback ID {} due to {} : originator => {}, respondent => {}, deadline => {}",
                callback_id,
                err_str,
                originator,
                respondent,
                Time::from(*deadline)
            ),
            StateError::BitcoinNonMatchingResponse { callback_id } => {
                write!(
                    f,
                    "Bitcoin: Attempted to push a response for callback ID {callback_id} without an in-flight corresponding request"
                )
            }
        }
    }
}

/// Represents the memory taken in bytes by various resources.
///
/// Should be used in cases where the deterministic state machine needs to
/// compute how much available memory exists for canisters to use for the
/// various resources while respecting the relevant configured limits.
pub struct MemoryTaken {
    /// Execution memory accounts for canister memory reservation where
    /// specified and the actual canister memory usage (including
    /// Wasm custom sections) where no explicit memory reservation
    /// has been made.
    pub(crate) execution: NumBytes,
    /// Memory taken by guaranteed response canister messages or reservations.
    pub(crate) guaranteed_response_messages: NumBytes,
    /// Memory taken by best-effort canister messages.
    pub(crate) best_effort_messages: NumBytes,
    /// Memory taken by Wasm Custom Sections.
    pub(crate) wasm_custom_sections: NumBytes,
    /// Memory taken by canister history.
    pub(crate) canister_history: NumBytes,
}

impl MemoryTaken {
    /// Returns the amount of memory taken by execution state.
    pub fn execution(&self) -> NumBytes {
        self.execution
    }

    /// Returns the amount of memory taken by guaranteed response canister messages
    /// or reservations.
    pub fn guaranteed_response_messages(&self) -> NumBytes {
        self.guaranteed_response_messages
    }

    /// Returns the amount of memory taken by best-effort canister messages.
    pub fn best_effort_messages(&self) -> NumBytes {
        self.best_effort_messages
    }

    /// Returns the amount of memory taken by all canister messages (guaranteed
    /// response and best-effort).
    pub fn messages_total(&self) -> NumBytes {
        self.guaranteed_response_messages + self.best_effort_messages
    }

    /// Returns the amount of memory taken by Wasm Custom Sections.
    pub fn wasm_custom_sections(&self) -> NumBytes {
        self.wasm_custom_sections
    }

    /// Returns the amount of memory taken by canister history.
    pub fn canister_history(&self) -> NumBytes {
        self.canister_history
    }
}

/// ReplicatedState is the deterministic replicated state of the system.
/// Broadly speaking it consists of two parts:  CanisterState used for canister
/// execution and SystemMetadata used for message routing and history queries.
//
// * We don't derive `Serialize` and `Deserialize` because these are handled by
// our OP layer.
#[derive(Clone, PartialEq, Debug, ValidateEq)]
pub struct ReplicatedState {
    /// Canister states hosted on this subnet, partitioned into a "hot" pool of
    /// canisters that may require round-level attention and a "cold" pool of
    /// canisters that are definitely idle. See [`CanisterStates`] for details.
    #[validate_eq(CompareWithValidateEq)]
    canister_states: CanisterStates,

    /// Deterministic processing metadata.
    #[validate_eq(CompareWithValidateEq)]
    pub metadata: SystemMetadata,

    /// Queues for holding messages sent/received by the subnet.
    ///
    /// The Management Canister does not make outgoing calls as itself (it does so
    /// on behalf of canisters, but those messages are enqueued in the canister's
    /// output queue). Therefore, there's only a `push_subnet_output_response()`
    /// method (no equivalent for requests) and an explicit check against inducting
    /// responses into the subnet queues. This assumption is used in a number of
    /// places (e.g. when shedding or timing out messages), so adding support for
    /// outgoing calls in the future will likely require significant changes across
    /// `ReplicatedState` and `SystemState`.
    //
    // Must remain private.
    #[validate_eq(CompareWithValidateEq)]
    subnet_queues: CanisterQueues,

    /// Pool of outbound refund messages to be routed into streams.
    ///
    /// We may not be able to route all refunds into streams every round due to
    /// stream message and byte limits, so this holds any unrouted refunds across
    /// rounds.
    #[validate_eq(CompareWithValidateEq)]
    refunds: RefundPool,

    /// Queue for holding responses arriving from Consensus.
    ///
    /// Responses from consensus are to be processed each round.
    /// The queue is, therefore, emptied at the end of every round.
    // TODO(EXE-109): Move this queue into `subnet_queues`
    pub consensus_queue: Vec<ConsensusResponse>,

    /// Temporary query stats received during the current epoch.
    /// Reset during the start of each epoch.
    pub epoch_query_stats: RawQueryStats,
}

impl ReplicatedState {
    /// Creates a new empty replicated state.
    pub fn new(own_subnet_id: SubnetId, own_subnet_type: SubnetType) -> ReplicatedState {
        ReplicatedState {
            canister_states: CanisterStates::default(),
            metadata: SystemMetadata::new(own_subnet_id, own_subnet_type),
            subnet_queues: CanisterQueues::default(),
            refunds: RefundPool::default(),
            consensus_queue: Vec::new(),
            epoch_query_stats: RawQueryStats::default(),
        }
    }

    /// Creates a replicated state from a checkpoint.
    pub fn new_from_checkpoint(
        canister_states: BTreeMap<CanisterId, Arc<CanisterState>>,
        mut metadata: SystemMetadata,
        subnet_queues: CanisterQueues,
        refunds: RefundPool,
        epoch_query_stats: RawQueryStats,
    ) -> Self {
        let canister_states = CanisterStates::new(canister_states);

        // The consumed-cycles total is transient, so derive it from the canisters
        // just loaded. A running replica gets the same value from
        // `Self::refresh_consumed_cycles`, so the canonical state tree at
        // `/subnet/<subnet_id>/metrics` hashes identically across a restart.
        metadata
            .subnet_metrics
            .refresh_consumed_cycles(canister_states.total_consumed_cycles_monotonic());

        Self {
            canister_states,
            metadata,
            subnet_queues,
            refunds,
            consensus_queue: Vec::new(),
            epoch_query_stats,
        }
    }

    /// References into _all_ fields.
    #[allow(clippy::type_complexity)]
    pub fn component_refs(
        &self,
    ) -> (
        &CanisterStates,
        &SystemMetadata,
        &CanisterQueues,
        &RefundPool,
        &Vec<ConsensusResponse>,
        &RawQueryStats,
    ) {
        let ReplicatedState {
            canister_states,
            metadata,
            subnet_queues,
            refunds,
            consensus_queue,
            epoch_query_stats,
        } = self;
        (
            canister_states,
            metadata,
            subnet_queues,
            refunds,
            consensus_queue,
            epoch_query_stats,
        )
    }

    pub fn canister_state(&self, canister_id: &CanisterId) -> Option<&CanisterState> {
        self.canister_states
            .get(canister_id)
            .map(|canister| canister.as_ref())
    }

    pub fn canister_state_arc(&self, canister_id: &CanisterId) -> Option<Arc<CanisterState>> {
        self.canister_states.get(canister_id).cloned()
    }

    /// Makes a mutable reference to the canister state, cloning it if necessary.
    ///
    /// Make sure to only call this when actually mutating the canister state.
    ///
    /// Side effect: the canister, if currently cold, is heated (moved to the
    /// `hot` pool); see [`CanisterStates`] for the lifecycle.
    pub fn canister_state_make_mut(
        &mut self,
        canister_id: &CanisterId,
    ) -> Option<&mut CanisterState> {
        self.canister_states.get_mut(canister_id).map(Arc::make_mut)
    }

    /// Returns a mutable reference to the canister state without cloning it.
    ///
    /// The caller may call `Arc::make_mut()` if and when necessary to mutate it.
    ///
    /// Side effect: the canister, if currently cold, is heated (moved to the
    /// `hot` pool); see [`CanisterStates`] for the lifecycle.
    pub fn canister_state_mut_arc(
        &mut self,
        canister_id: &CanisterId,
    ) -> Option<&mut Arc<CanisterState>> {
        self.canister_states.get_mut(canister_id)
    }

    /// Takes the canister state out of the replicated state, with the expectation
    /// that it will be replaced using `put_canister_state()`.
    ///
    /// Intended to work around borrow checker limitations (e.g. routing messages
    /// from one canister's output queues into another canister's input queues).
    pub fn take_canister_state(&mut self, canister_id: &CanisterId) -> Option<Arc<CanisterState>> {
        self.canister_states.remove(canister_id)
    }

    /// Inserts the canister state into the replicated state.
    ///
    /// If a canister already exists for the given canister ID, it will be replaced.
    /// It is the responsibility of the caller of this function to ensure that any
    /// relevant state associated with the older canister state are properly
    /// cleaned up.
    pub fn put_canister_state<CS: Into<Arc<CanisterState>>>(&mut self, canister_state: CS) {
        let canister_state = canister_state.into();

        // Add the canister to the subnet schedule if it has install code or heap delta
        // debits or is in a long-running execution.
        if canister_state.must_be_in_schedule() {
            self.metadata
                .subnet_schedule
                .get_mut(canister_state.canister_id());
        }

        self.canister_states.insert(canister_state);
    }

    /// Permanently removes the canister and its scheduling priority from the subnet
    /// schedule; and records the removal of the canister and of all its snapshots as
    /// unflushed checkpoint operations, so that their directories are also deleted from
    /// the tip.
    ///
    /// Use `take_canister_state()` instead if the canister is only temporarily removed
    /// from the state (e.g. to work around borrow checker limitations).
    pub fn remove_canister(&mut self, canister_id: &CanisterId) -> Option<Arc<CanisterState>> {
        self.metadata.subnet_schedule.remove(canister_id);
        let canister_state = self.canister_states.remove(canister_id)?;
        self.metadata
            .unflushed_checkpoint_ops
            .delete_canister(&canister_state);
        Some(canister_state)
    }

    /// Returns a reference to the canister states.
    pub fn canister_states(&self) -> &CanisterStates {
        &self.canister_states
    }

    /// Takes the canister states out of the replicated state, with the expectation
    /// that they will be replaced using `put_canister_states()`.
    ///
    /// Intended to work around borrow checker limitations (e.g. routing messages
    /// from one canister's output queues into another canister's input queues).
    pub fn take_canister_states(&mut self) -> CanisterStates {
        std::mem::take(&mut self.canister_states)
    }

    /// Replaces the content of `self.canister_states` with the provided `canisters`.
    ///
    /// Panics if `self.canister_states` was not empty. The intended use is to
    /// call `put_canister_states()` after `take_canister_states()`, with no
    /// other canister-related calls in-between, in order to prevent concurrent
    /// mutations from replacing each other.
    pub fn put_canister_states(&mut self, canisters: CanisterStates) {
        assert!(self.canister_states.is_empty());
        self.canister_states = canisters;
    }

    /// Returns an iterator over canister states, ordered by canister ID.
    //
    // TODO(DSM-103): Rename to something like `all_canisters_iter`, to make it more
    // obvious that this should not be the default iterator.
    pub fn canisters_iter(&self) -> impl Iterator<Item = &CanisterState> {
        self.canister_states
            .all_values()
            .map(|canister| canister.as_ref())
    }

    /// Returns an iterator over `hot` canisters, ordered by canister ID.
    ///
    /// Most per-round loops (message routing, scheduling, timing out messages /
    /// callbacks) want this, since cold canisters by definition do not require
    /// attention.
    pub fn hot_canisters_iter(&self) -> impl Iterator<Item = &CanisterState> {
        self.canister_states
            .hot_values()
            .map(|canister| canister.as_ref())
    }

    /// Returns a mutable iterator over `hot` canisters, ordered by canister ID.
    ///
    /// Most per-round loops (message routing, scheduling, timing out messages /
    /// callbacks) want this, since cold canisters by definition do not require
    /// attention.
    pub fn hot_canisters_iter_mut(&mut self) -> impl Iterator<Item = &mut Arc<CanisterState>> {
        self.canister_states.hot_values_mut()
    }

    /// Visits all canisters (hot and cold) in arbitrary order and runs `f`, then
    /// re-establishes strict hot / cold partitioning.
    ///
    /// This is the safe way to perform "touch every canister" loops such as
    /// charging for storage — see [`CanisterStates::for_each_mut`].
    pub fn canisters_for_each_mut<F>(&mut self, f: F)
    where
        F: FnMut(&CanisterId, &mut Arc<CanisterState>),
    {
        self.canister_states.for_each_mut(f);
    }

    /// Fallible variant of [`Self::canisters_for_each_mut`]; see
    /// [`CanisterStates::try_for_each_mut`].
    pub fn canisters_try_for_each_mut<F, E>(&mut self, f: F) -> Result<(), E>
    where
        F: FnMut(&CanisterId, &mut Arc<CanisterState>) -> Result<(), E>,
    {
        self.canister_states.try_for_each_mut(f)
    }

    /// Refreshes
    /// [`crate::metadata_state::SubnetMetrics::consumed_cycles_total_including_canisters_monotonic`]
    /// from the current canister states. The total is derived, not persisted;
    /// [`Self::new_from_checkpoint`] derives them the same way.
    ///
    /// `O(|hot canisters|)`.
    pub fn refresh_consumed_cycles(&mut self) {
        let consumed_by_canisters_monotonic =
            self.canister_states.total_consumed_cycles_monotonic();
        self.metadata
            .subnet_metrics
            .refresh_consumed_cycles(consumed_by_canisters_monotonic);
    }

    /// Re-establishes strict hot / cold partitioning of canister states (see
    /// [`CanisterStates::try_cool_all`]).
    pub fn repartition_canister_states(&mut self) {
        self.canister_states.try_cool_all();
    }

    // Loads a fresh version of the canister from the state and ensures that it
    // has a call context manager i.e. it is not stopped.
    pub fn get_active_canister(
        &self,
        canister_id: &CanisterId,
    ) -> Result<&CanisterState, UserError> {
        let canister = self.canister_state(canister_id).ok_or_else(|| {
            UserError::new(
                ErrorCode::CanisterNotFound,
                format!("Canister {canister_id} not found"),
            )
        })?;

        if canister.system_state.call_context_manager().is_none() {
            Err(UserError::new(
                ErrorCode::CanisterStopped,
                format!(
                    "Canister {} is stopped and therefore does not have a CallContextManager",
                    canister.canister_id()
                ),
            ))
        } else {
            Ok(canister)
        }
    }

    /// Returns the scheduling priority for the given canister, or the default
    /// priority if not explicitly set.
    pub fn canister_priority(&self, canister_id: &CanisterId) -> &CanisterPriority {
        self.metadata.subnet_schedule.get(canister_id)
    }

    /// Returns a mutable reference to the scheduling priority for the given
    /// canister, inserting the default priority if not found.
    pub fn canister_priority_mut(&mut self, canister_id: CanisterId) -> &mut CanisterPriority {
        self.metadata.subnet_schedule.get_mut(canister_id)
    }

    /// Returns a reference to the subnet schedule.
    pub fn canister_priorities(&self) -> &SubnetSchedule {
        &self.metadata.subnet_schedule
    }

    /// Returns mutable references to the canister states and subnet schedule.
    ///
    /// Intended to work around borrow checker limitations and allow inspecting
    /// and/or mutating the two collections concurrently.
    pub fn canisters_and_schedule_mut(&mut self) -> (&mut CanisterStates, &mut SubnetSchedule) {
        (
            &mut self.canister_states,
            &mut self.metadata.subnet_schedule,
        )
    }

    /// Prunes the canister priorities of deleted canisters; and those that have
    /// all-zero accumulated priority, priority credit, heap delta and install code
    /// debits, and do not have a long-running execution.
    pub fn garbage_collect_subnet_schedule(&mut self) {
        self.metadata
            .subnet_schedule
            .retain(|canister_id, priority| {
                self.canister_states
                    .get(canister_id)
                    .is_some_and(|canister| {
                        priority.is_non_zero() || canister.must_be_in_schedule()
                    })
            });
    }

    pub fn system_metadata(&self) -> &SystemMetadata {
        &self.metadata
    }

    pub fn routing_table(&self) -> Arc<RoutingTable> {
        Arc::clone(self.metadata.network_topology.routing_table())
    }

    /// Returns the size of this subnet. Defaults to `SMALL_APP_SUBNET_MAX_SIZE` if
    /// the network topology is not populated.
    pub fn get_own_subnet_size(&self) -> usize {
        self.metadata
            .own_subnet_size()
            .unwrap_or(SMALL_APP_SUBNET_MAX_SIZE)
    }

    /// Returns the cost schedule of this subnet. Defaults to `Normal` if the
    /// network topology is not populated.
    pub fn get_own_cost_schedule(&self) -> CanisterCyclesCostSchedule {
        self.metadata.own_cost_schedule().unwrap_or_default()
    }

    /// Returns the reference subnet size of this subnet, derived from its SEV status.
    /// Defaults to `DEFAULT_REFERENCE_SUBNET_SIZE` if the network topology is not populated.
    pub fn get_own_reference_subnet_size(&self) -> usize {
        use ic_config::subnet_config::DEFAULT_REFERENCE_SUBNET_SIZE;
        self.metadata
            .own_reference_subnet_size()
            .unwrap_or(DEFAULT_REFERENCE_SUBNET_SIZE)
    }

    /// Returns the cycles account manager subnet config for this subnet.
    pub fn get_own_subnet_cycles_config(&self) -> CyclesAccountManagerSubnetConfig {
        CyclesAccountManagerSubnetConfig::new(
            self.get_own_subnet_size(),
            self.get_own_cost_schedule(),
            self.get_own_reference_subnet_size(),
        )
    }

    /// Returns the list of subnet admins of this subnet.
    pub fn get_own_subnet_admins(&self) -> Option<BTreeSet<PrincipalId>> {
        let subnet_id = self.metadata.own_subnet_id;
        let subnet_topology = self.metadata.network_topology.subnets().get(&subnet_id)?;
        if can_have_subnet_admins(subnet_topology.subnet_type, subnet_topology.cost_schedule) {
            Some(subnet_topology.subnet_admins.clone())
        } else {
            None
        }
    }

    pub fn get_ingress_status(&self, message_id: &MessageId) -> &IngressStatus {
        self.metadata
            .ingress_history
            .get(message_id)
            .unwrap_or(&IngressStatus::Unknown)
    }

    pub fn get_ingress_history(&self) -> &IngressHistoryState {
        &self.metadata.ingress_history
    }

    /// Sets the `status` for `message_id` in the ingress history. It will
    /// be ensured that the cumulative payload size of statuses in the
    /// ingress history will be below or equal to `ingress_memory_capacity`
    /// by transitioning `Completed` and `Failed` statuses to `Done` from
    /// oldest to newest in case inserting `status` pushes the memory
    /// consumption over the bound.
    ///
    /// Returns the previous status associated with `message_id` and a histogram
    /// of times spent in ingress history.
    pub fn set_ingress_status(
        &mut self,
        message_id: MessageId,
        status: IngressStatus,
        ingress_memory_capacity: NumBytes,
        observe_time_in_terminal_state: impl Fn(u64),
    ) -> Arc<IngressStatus> {
        self.metadata.ingress_history.insert(
            message_id,
            status,
            self.time(),
            ingress_memory_capacity,
            observe_time_in_terminal_state,
        )
    }

    /// Prunes ingress history statuses with a pruning time older than
    /// `self.time()`.
    pub fn prune_ingress_history(&mut self) {
        self.metadata.ingress_history.prune(self.time());
    }

    /// Returns all subnets for which a stream is available.
    pub fn subnets_with_available_streams(&self) -> Vec<SubnetId> {
        self.metadata.streams.keys().cloned().collect()
    }

    /// Returns all signature request contexts.
    pub fn signature_request_contexts(&self) -> &BTreeMap<CallbackId, SignWithThresholdContext> {
        &self
            .metadata
            .subnet_call_context_manager
            .sign_with_threshold_contexts
    }

    /// Returns all pre-signature stashes.
    pub fn pre_signature_stashes(&self) -> &BTreeMap<IDkgMasterPublicKeyId, PreSignatureStash> {
        &self
            .metadata
            .subnet_call_context_manager
            .pre_signature_stashes
    }

    /// Returns all reshare chain key contexts.
    pub fn reshare_chain_key_contexts(&self) -> &BTreeMap<CallbackId, ReshareChainKeyContext> {
        &self
            .metadata
            .subnet_call_context_manager
            .reshare_chain_key_contexts
    }

    /// Retrieves a reference to the stream from this subnet to the destination
    /// subnet, if such a stream exists.
    pub fn get_stream(&self, destination_subnet_id: &SubnetId) -> Option<&Stream> {
        self.metadata.streams.get(destination_subnet_id)
    }

    /// Discards streams to subnets no longer present in the network topology.
    ///
    /// Safe to call because the XNet payload builder excludes deleted subnets
    /// from the set of subnets it pulls slices for, and XNet payload validation
    /// verifies certified stream slices against the block's registry version:
    /// a slice from a deleted subnet fails validation so no slice from the
    /// deleted subnet can appear in a block at a registry version where the
    /// subnet is deleted. After the outgoing stream is dropped, no new
    /// certified stream slices from the deleted subnet can be pulled and refer
    /// to the deleted outgoing stream.
    pub fn discard_streams_for_deleted_subnets(&mut self) {
        let mut streams = self.take_streams();
        streams.retain(|subnet_id, _| {
            self.metadata
                .network_topology
                .subnets()
                .contains_key(subnet_id)
        });
        // Cycles in dropped stream messages (refunds in responses, payments in requests)
        // are intentionally not observed as lost: the deleted subnet may have partially
        // executed the message and consumed some or all of those cycles.
        self.put_streams(streams);
    }

    /// Returns the sum of reserved compute allocations of all currently
    /// available canisters.
    ///
    /// Time complexity: `O(|hot canisters|)`; see
    /// [`CanisterStates::total_compute_allocation`].
    pub fn total_compute_allocation(&self) -> u64 {
        self.canister_states.total_compute_allocation()
    }

    /// Canister migrations require that a canister is stopped, has no guaranteed responses
    /// in any outgoing stream, and nothing in the input or output queue (guaranteed or otherwise).
    pub fn ready_for_migration(&self, canister: &CanisterId) -> bool {
        let streams_flushed = || {
            self.metadata
                .streams
                .iter()
                .all(|(_, stream)| stream.guaranteed_response_counts().get(canister).is_none())
        };

        let canister_state = match self.canister_state(canister) {
            Some(canister_state) => canister_state,
            None => return false,
        };

        let stopped = canister_state.system_state.status() == CanisterStatusType::Stopped;

        stopped && !canister_state.has_input() && !canister_state.has_output() && streams_flushed()
    }

    /// Computes the memory taken by different types of memory resources across
    /// all canisters plus subnet queues.
    ///
    /// Time complexity: `O(|hot canisters|)`; see [`CanisterStates::memory_taken`].
    pub fn memory_taken(&self) -> MemoryTaken {
        let mut memory = self.canister_states.memory_taken();
        memory.guaranteed_response_messages +=
            (self.subnet_queues.guaranteed_response_memory_usage() as u64).into();
        memory.best_effort_messages +=
            (self.subnet_queues.best_effort_message_memory_usage() as u64).into();
        memory
    }

    /// Computes the memory taken by guaranteed response messages.
    ///
    /// This is a more efficient alternative (by a constant factor) to
    /// `memory_taken()` for cases when only the message memory usage is necessary.
    ///
    /// Time complexity: `O(|hot canisters|)`; see
    /// [`CanisterStates::guaranteed_response_message_memory_taken`].
    pub fn guaranteed_response_message_memory_taken(&self) -> NumBytes {
        self.canister_states
            .guaranteed_response_message_memory_taken()
            + (self.subnet_queues.guaranteed_response_memory_usage() as u64).into()
    }

    /// Computes the memory taken by best-effort response messages.
    ///
    /// Time complexity: `O(|hot canisters|)`; see
    /// [`CanisterStates::best_effort_message_memory_taken`].
    pub fn best_effort_message_memory_taken(&self) -> NumBytes {
        self.canister_states.best_effort_message_memory_taken()
            + (self.subnet_queues.best_effort_message_memory_usage() as u64).into()
    }

    /// Returns the total memory usage of all canisters. Execution and wasm custom section
    /// memory are included in `memory_usage()`, message memory is added separately.
    ///
    /// Time complexity: `O(|hot canisters|)`; see
    /// [`CanisterStates::total_canister_memory_usage`].
    pub fn total_canister_memory_usage(&self) -> NumBytes {
        self.canister_states.total_canister_memory_usage()
    }

    /// Returns the total memory taken by the ingress history in bytes.
    ///
    /// Time complexity: `O(1)`.
    pub fn total_ingress_memory_taken(&self) -> NumBytes {
        self.metadata.ingress_history.memory_usage()
    }

    /// Computes the total number of callbacks across all canisters.
    ///
    /// Time complexity: `O(|hot canisters|)`; see [`CanisterStates::callback_count`].
    pub fn callback_count(&self) -> usize {
        self.canister_states.callback_count()
    }

    pub fn subnet_features(&self) -> SubnetFeatures {
        self.metadata.own_subnet_info.subnet_features
    }

    pub fn resource_limits(&self) -> ResourceLimits {
        self.metadata.own_subnet_info.resource_limits
    }

    /// Returns the `SubnetId` hosting the given `principal_id` (canister or
    /// subnet).
    pub fn find_subnet_id(&self, principal_id: PrincipalId) -> Result<SubnetId, UserError> {
        let subnet_id = self.metadata.network_topology.route(principal_id);

        match subnet_id {
            None => Err(UserError::new(
                ErrorCode::SubnetNotFound,
                format!("Could not find subnetId given principalId {principal_id}"),
            )),
            Some(subnet_id) => Ok(subnet_id),
        }
    }

    /// Pushes a `RequestOrResponse` into the induction pool (canister or subnet
    /// input queue).
    ///
    /// On success, returns `Ok(true)` if the message was successfully inducted; or
    /// `Ok(false)` if the message was a best-effort response that was silently
    /// dropped.
    ///
    /// On failure (queue full, canister not found, out of memory), returns the
    /// corresponding error and the original message.
    ///
    /// Updates `subnet_available_guaranteed_response_memory` to reflect any change
    /// in memory usage.
    pub fn push_input(
        &mut self,
        msg: RequestOrResponse,
        subnet_available_guaranteed_response_memory: &mut i64,
    ) -> Result<bool, (StateError, RequestOrResponse)> {
        let own_subnet_type = self.metadata.own_subnet_type;
        let own_cost_schedule = self.get_own_cost_schedule();
        let sender = msg.sender();
        let input_queue_type = if sender.get_ref() == self.metadata.own_subnet_id.get_ref()
            || self.canister_states.contains_key(&sender)
        {
            InputQueueType::LocalSubnet
        } else {
            InputQueueType::RemoteSubnet
        };

        let receiver = msg.receiver();
        match self.canister_state_make_mut(&receiver) {
            Some(receiver_canister) => receiver_canister.push_input(
                msg,
                subnet_available_guaranteed_response_memory,
                own_subnet_type,
                input_queue_type,
            ),
            None => {
                let subnet_id = self.metadata.own_subnet_id.get_ref();
                if receiver.get_ref() == subnet_id {
                    match msg {
                        RequestOrResponse::Request(mut request) => {
                            // Cache the effective canister ID, unless already cached.
                            Request::cache_effective_canister_id(&mut request);
                            push_input(
                                &mut self.subnet_queues,
                                RequestOrResponse::Request(request),
                                subnet_available_guaranteed_response_memory,
                                own_subnet_type,
                                input_queue_type,
                            )
                            // Requests are never silently dropped.
                            .map(|_| true)
                        }

                        RequestOrResponse::Response(response) => Err((
                            StateError::non_matching_response(
                                "Management canister does not accept canister responses",
                                &response,
                            ),
                            RequestOrResponse::Response(response),
                        )),
                    }
                } else {
                    match msg {
                        // Best-effort responses are silently dropped if the canister is not found.
                        RequestOrResponse::Response(response) if response.is_best_effort() => {
                            if !response.refund.is_zero() {
                                self.observe_lost_cycles_due_to_dropped_messages(CompoundCycles::<
                                    DroppedMessages,
                                >::new(
                                    response.refund,
                                    own_cost_schedule,
                                ));
                            }
                            Ok(false)
                        }
                        // For all other messages this is an error.
                        _ => Err((StateError::CanisterNotFound(receiver), msg)),
                    }
                }
            }
        }
    }

    /// Pushes a copy of a request from a local canister to the management
    /// canister into the subnet input queues.
    ///
    /// Unlike `push_input()`, does not look the sender up in the canister
    /// states, so the sender may be taken out of them. Checks that the request
    /// fits before copying it to cache its effective canister ID.
    pub fn push_local_subnet_request(
        &mut self,
        request: &Arc<Request>,
        subnet_available_guaranteed_response_memory: &mut i64,
    ) -> Result<(), StateError> {
        debug_assert_eq!(
            request.receiver.get_ref(),
            self.metadata.own_subnet_id.get_ref()
        );
        let own_subnet_type = self.metadata.own_subnet_type;
        // Like `push_input()`, do not enforce limits for local messages on system subnets.
        if own_subnet_type != SubnetType::System
            && let Err(required_memory) = can_push(
                &RequestOrResponse::Request(Arc::clone(request)),
                *subnet_available_guaranteed_response_memory,
            )
        {
            return Err(StateError::OutOfMemory {
                requested: NumBytes::new(required_memory as u64),
                available: *subnet_available_guaranteed_response_memory,
            });
        }
        self.subnet_queues
            .check_has_input_request_slot(&request.sender)?;

        let mut request = Arc::clone(request);
        Request::cache_effective_canister_id(&mut request);
        push_input(
            &mut self.subnet_queues,
            RequestOrResponse::Request(request),
            subnet_available_guaranteed_response_memory,
            own_subnet_type,
            InputQueueType::LocalSubnet,
        )
        .map(|_| ())
        .map_err(|(err, _)| err)
    }

    /// Moves the responses in the subnet output queues into the input queues of the
    /// canisters they are addressed to, if the routing table assigns these to this
    /// subnet and they accept them. All other responses are left to message
    /// routing.
    ///
    /// Returns `true` if it took any response out of the subnet output queues.
    pub fn induct_subnet_responses_to_local_canisters(&mut self) -> bool {
        let own_subnet_id = self.metadata.own_subnet_id;
        let own_subnet_type = self.metadata.own_subnet_type;
        let network_topology = &self.metadata.network_topology;
        let canister_states = &mut self.canister_states;
        let mut inducted = false;
        self.subnet_queues
            .output_queues_for_each(|canister_id, msg| {
                // The management canister makes no calls, so it only sends responses.
                let RequestOrResponse::Response(response) = msg else {
                    return Err(());
                };
                // Leave responses above the payload size limit to message routing, which
                // replaces them with a reject.
                if response.payload_size_bytes() > MAX_INTER_CANISTER_PAYLOAD_IN_BYTES {
                    return Err(());
                }
                // Leave responses to canisters that the routing table assigns to another
                // subnet, e.g. a migrated canister whose copy here is not deleted yet, to
                // message routing.
                if network_topology.route(canister_id.get()) != Some(own_subnet_id) {
                    return Err(());
                }
                let canister = canister_states.get_mut(canister_id).ok_or(())?;
                // Pushing a response never requires guaranteed response message memory.
                let mut unused_memory = 0;
                Arc::make_mut(canister)
                    .push_input(
                        msg.clone(),
                        &mut unused_memory,
                        own_subnet_type,
                        InputQueueType::LocalSubnet,
                    )
                    .map(|_| inducted = true)
                    .map_err(|_| ())
            });
        inducted
    }

    /// Pushes an ingress message into the induction pool (canister or subnet
    /// ingress queue).
    pub fn push_ingress(&mut self, msg: Ingress) -> Result<(), IngressInductionError> {
        if msg.is_addressed_to_subnet() {
            self.subnet_queues.push_ingress(msg);
        } else {
            let canister_id = msg.receiver;
            match self.canister_state_make_mut(&canister_id) {
                Some(canister) => canister.push_ingress(msg),
                None => return Err(IngressInductionError::CanisterNotFound(canister_id)),
            }
        }
        Ok(())
    }

    /// Pools `amount` cycles to be refunded to `receiver`, wherever it is hosted.
    ///
    /// Message Routing routes the pooled refunds (via the loopback stream, if the
    /// recipient is local) and credits them on induction, accounting for them as
    /// lost if the recipient no longer exists.
    pub fn add_refund(&mut self, receiver: CanisterId, amount: Cycles) {
        self.refunds.add(receiver, amount);
    }

    /// Credits the cycles in `refund` to the recipient canister's balance.
    ///
    /// Returns `true` if the recipient canister exists and was credited, `false`
    /// otherwise.
    pub fn credit_refund(&mut self, refund: &Refund) -> bool {
        if let Some(canister) = self.canister_state_make_mut(&refund.recipient()) {
            canister.system_state.add_cycles(refund.amount());
            true
        } else {
            false
        }
    }

    /// Extracts the next inter-canister or ingress message (round-robin) from
    /// `self.subnet_queues`.
    pub fn pop_subnet_input(&mut self) -> Option<SubnetMessage> {
        self.subnet_queues.pop_input().map(into_subnet_message)
    }

    /// Peeks the next inter-canister or ingress message (round-robin) from
    /// `self.subnet_queues`.
    pub fn peek_subnet_input(&mut self) -> Option<SubnetMessage> {
        self.subnet_queues.peek_input().map(into_subnet_message)
    }

    /// Skips the next inter-canister or ingress message from `self.subnet_queues`.
    pub fn skip_subnet_input(&mut self, loop_detector: &mut CanisterQueuesLoopDetector) {
        self.subnet_queues.skip_input(loop_detector);
    }

    /// Creates a new loop detector.
    pub fn subnet_queues_loop_detector(&self) -> CanisterQueuesLoopDetector {
        CanisterQueuesLoopDetector::default()
    }

    /// Pushes a `Response` type message into the relevant subnet output queue.
    /// The protocol should have already reserved a slot, so this cannot fail.
    ///
    /// # Panics
    ///
    /// Panics if the queue does not already exist or there is no reserved slot
    /// to push the `Response` into.
    pub fn push_subnet_output_response(&mut self, msg: Arc<Response>) {
        self.subnet_queues.push_output_response(msg)
    }

    /// Returns a circular iterator that consumes messages from all canisters'
    /// and the subnet's output queues.
    ///
    /// The iterator loops over the canisters (plus subnet) consuming one output
    /// message from each in a round robin fashion. For each canister and the
    /// subnet a circular iterator again ensures that messages are consumed
    /// from output queues in a round robin fashion.
    ///
    /// The iterator is peekable so that one can obtain a reference to the next
    /// message. Calling `next` will consume the message and remove it from the
    /// state. All messages that have not been explicitly consumed will remain
    /// in the state.
    pub fn output_into_iter(&mut self) -> impl PeekableOutputIterator {
        let time = self.metadata.time();

        OutputIterator::new(
            &mut self.canister_states,
            &mut self.subnet_queues,
            // We seed the output iterator with the time. We can do this because
            // we don't need unpredictability of the rotation.
            time.as_nanos_since_unix_epoch(),
        )
    }

    pub fn time(&self) -> Time {
        self.metadata.time()
    }

    /// Returns an immutable reference to `self.subnet_queues`.
    pub fn subnet_queues(&self) -> &CanisterQueues {
        &self.subnet_queues
    }

    /// Returns an immutable reference to `self.refunds`.
    pub fn refunds(&self) -> &RefundPool {
        &self.refunds
    }

    /// Iterates over all refunds in priority order, removing all refunds for which
    /// `f` returns true.
    pub fn take_refunds(&mut self, mut f: impl FnMut(&Refund) -> bool) {
        self.refunds.retain(|refund| !f(refund));
    }

    /// In the subnet queues, retains only the ingress messages that satisfy the
    /// predicate, removing and returning all the ingress messages that don't.
    pub fn subnet_queues_retain_ingress_messages<F>(&mut self, predicate: F) -> Vec<Arc<Ingress>>
    where
        F: FnMut(&Ingress) -> bool,
    {
        self.subnet_queues.retain_ingress_messages(predicate)
    }

    /// Returns an immutable reference to `self.epoch_query_stats`.
    pub fn query_stats(&self) -> &RawQueryStats {
        &self.epoch_query_stats
    }

    /// Returns the number of canisters in this `ReplicatedState`.
    pub fn num_canisters(&self) -> usize {
        self.canister_states.len()
    }

    /// Garbage collects empty canister and subnet queues.
    pub fn garbage_collect_canister_queues(&mut self) {
        self.canister_states.for_each_mut(|_, canister| {
            if canister.system_state.can_garbage_collect_canister_queues() {
                Arc::make_mut(canister)
                    .system_state
                    .garbage_collect_canister_queues();
            }
        });
        self.subnet_queues.garbage_collect();
    }

    /// Pushes a response from the Bitcoin Adapter into the state.
    pub fn push_response_bitcoin(
        &mut self,
        response: BitcoinAdapterResponse,
    ) -> Result<(), StateError> {
        crate::bitcoin::push_response(self, response)
    }

    /// Times out all messages with expired deadlines (given the state time) in all
    /// canister and subnet queues.
    ///
    /// Enqueues refund messages for all dropped messages that had attached cycles
    /// and for which no reject response refunding the cycles was enqueued.
    ///
    /// See `CanisterQueues::time_out_messages` for further details.
    pub fn time_out_messages(&mut self, metrics: &impl DroppedMessageMetrics) {
        let current_time = self.metadata.time();
        // Because the borrow checker requires us to remove each canister before
        // calling `time_out_messages()` on it and replace it afterwards; and removing
        // and replacing every canister on a large subnet is very costly; we first
        // filter for the (usually much fewer) canisters with timed out requests and only
        // apply the costly remove-call-replace to those.
        let canister_ids_with_expired_deadlines = self
            .canister_states
            .hot_iter()
            .filter(|(_, canister_state)| {
                canister_state
                    .system_state
                    .has_expired_message_deadlines(current_time)
            })
            .map(|(canister_id, _)| *canister_id)
            .collect::<Vec<_>>();

        for canister_id in canister_ids_with_expired_deadlines {
            let mut canister = self.canister_states.remove(&canister_id).unwrap();
            Arc::make_mut(&mut canister).system_state.time_out_messages(
                current_time,
                &canister_id,
                &self.canister_states,
                &mut self.refunds,
                metrics,
            );
            self.canister_states.insert(canister);
        }

        if self.subnet_queues.has_expired_deadlines(current_time) {
            self.subnet_queues.time_out_messages(
                current_time,
                &self.metadata.own_subnet_id.into(),
                &self.canister_states,
                &mut self.refunds,
                metrics,
            );
        }
    }

    /// Times out all callbacks with expired deadlines (given the state time) that
    /// have not already been timed out. Returns the number of timed out callbacks
    /// and any errors that prevented a `DeadlineExpired` response from being
    /// enqueued (which would signal a bug).
    ///
    /// See `CanisterQueues::time_out_callbacks` for further details.
    pub fn time_out_callbacks(&mut self) -> (usize, Vec<StateError>) {
        let current_time = CoarseTime::floor(self.metadata.time());
        // Because the borrow checker requires us to remove each canister before
        // calling `time_out_callbacks()` on it and replace it afterwards; and removing
        // and replacing every canister on a large subnet is very costly; we first
        // filter for the (usually much fewer) canisters with timed out callbacks and
        // only apply the costly remove-call-replace to those.
        let canister_ids_with_expired_callbacks = self
            .canister_states
            .hot_iter()
            .filter(|(_, canister_state)| {
                canister_state
                    .system_state
                    .has_expired_callbacks(current_time)
            })
            .map(|(canister_id, _)| *canister_id)
            .collect::<Vec<_>>();

        let mut expired_callback_count = 0;
        let mut errors = Vec::new();
        for canister_id in canister_ids_with_expired_callbacks {
            let mut canister = self.canister_states.remove(&canister_id).unwrap();
            let (canister_expired_callback_count, canister_errors) = Arc::make_mut(&mut canister)
                .system_state
                .time_out_callbacks(current_time, &canister_id, &self.canister_states);
            expired_callback_count += canister_expired_callback_count;
            errors.extend(canister_errors);
            self.canister_states.insert(canister);
        }

        (expired_callback_count, errors)
    }

    /// Enforces the best-effort message limit by repeatedly shedding the largest
    /// best-effort message of the canister with the highest best-effort message
    /// memory usage until the total memory usage drops below the limit.
    ///
    /// Enqueues refund messages for all dropped messages that had attached cycles
    /// and for which no reject response refunding the cycles was enqueued.
    ///
    /// Time complexity: `O(n * log(n))`.
    pub fn enforce_best_effort_message_limit(
        &mut self,
        limit: NumBytes,
        metrics: &impl DroppedMessageMetrics,
    ) {
        const ZERO_BYTES: NumBytes = NumBytes::new(0);

        // Check if we need to do anything at all before constructing a priority queue.
        let mut memory_usage = self.best_effort_message_memory_taken();
        if memory_usage <= limit {
            // No need to do anything.
            return;
        }

        // Construct a priority queue of canisters by best-effort message memory usage.
        let mut priority_queue: BTreeSet<_> = self
            .canister_states
            .hot_iter()
            .filter_map(|(canister_id, canister)| {
                let memory_usage = canister.system_state.best_effort_message_memory_usage();
                if memory_usage > ZERO_BYTES {
                    Some((memory_usage, *canister_id))
                } else {
                    None
                }
            })
            .collect();
        let subnet_queues_memory_usage = self.subnet_queues.best_effort_message_memory_usage();
        if subnet_queues_memory_usage > 0 {
            priority_queue.insert((
                (subnet_queues_memory_usage as u64).into(),
                self.metadata.own_subnet_id.into(),
            ));
        }

        // Shed messages from the canisters with the largest memory usage until we are
        // below the limit.
        //
        // The `is_empty()` check is a safety net, in case a canister somehow reports
        // non-zero best-effort memory usage but then fails to shed a message.
        while memory_usage > limit && !priority_queue.is_empty() {
            let (memory_usage_before, canister_id) = priority_queue.pop_last().unwrap();

            let (message_shed, memory_usage_after) = if canister_id.get()
                == self.metadata.own_subnet_id.get()
            {
                // Shed from the subnet queues.
                let message_shed = self.subnet_queues.shed_largest_message(
                    &canister_id,
                    &self.canister_states,
                    &mut self.refunds,
                    metrics,
                );
                let memory_usage_after =
                    (self.subnet_queues.best_effort_message_memory_usage() as u64).into();
                (message_shed, memory_usage_after)
            } else {
                // Shed from a canister's queues: remove the canister, shed its largest message,
                // replace it.
                let mut canister = self.canister_states.remove(&canister_id).unwrap();
                let canister_state = Arc::make_mut(&mut canister);
                let message_shed = canister_state.system_state.shed_largest_message(
                    &canister_id,
                    &self.canister_states,
                    &mut self.refunds,
                    metrics,
                );
                let memory_usage_after = canister.system_state.best_effort_message_memory_usage();
                self.canister_states.insert(canister);
                (message_shed, memory_usage_after)
            };
            debug_assert!(message_shed);

            // Replace the canister in the priority queue iff its memory usage is still
            // non-zero AND a message was actually shed.
            if memory_usage_after > ZERO_BYTES && message_shed {
                priority_queue.insert((memory_usage_after, canister_id));
            }

            // Update the total memory usage.
            debug_assert!(memory_usage_before > memory_usage_after);
            let memory_usage_delta = memory_usage_before - memory_usage_after;
            memory_usage -= memory_usage_delta;
            debug_assert_eq!(self.best_effort_message_memory_taken(), memory_usage);
        }
    }

    /// Splits the replicated state as part of subnet splitting phase 1, retaining
    /// only the canisters of `subnet_id` (as determined by the provided routing
    /// table).
    ///
    /// A subnet split starts with a subnet A and results in two subnets, A' and B.
    /// For the sake of clarity, comments refer to the two resulting subnets as
    /// *subnet A'* and *subnet B*; and to the original subnet as *subnet A*.
    /// Because subnet A' retains the subnet ID of subnet A, it is identified by
    /// having `subnet_id == self.own_subnet_id`. Conversely, subnet B has
    /// `subnet_id != self.own_subnet_id`.
    ///
    /// This first phase only consists of:
    ///  * Splitting the canisters hosted by A among A' and B, as determined by the
    ///    provided routing table.
    ///  * Splitting the canister snapshots stored by A among A' and B,
    ///    as determined by the canister splitting.
    ///  * Producing a new, empty `MetadataState` for subnet B, but preserving
    ///    the ingress history unchanged.
    ///
    /// Preserving the individual canister states and ingress history without
    /// mutations in a first phase, makes it trivial to ensure that the state has
    /// not been tampered with during the split (by checking that the file hashes
    /// have not changed).
    ///
    /// Internal adjustments to the various parts of the state happen in a second
    /// phase, during subnet startup (see [`Self::after_split()`]).
    pub fn split(
        self,
        subnet_id: SubnetId,
        routing_table: &RoutingTable,
        new_subnet_batch_time: Option<Time>,
    ) -> Result<Self, String> {
        // Destructure `self` and put it back together, in order for the compiler to
        // enforce an explicit decision whenever new fields are added.
        let Self {
            mut canister_states,
            mut metadata,
            mut subnet_queues,
            mut refunds,
            consensus_queue,
            epoch_query_stats: _,
        } = self;

        // Consensus queue is always empty at the end of the round.
        assert!(consensus_queue.is_empty());

        // Retain only canisters hosted by `subnet_id`; and record the removal of the
        // others (and of their snapshots), so that their directories are deleted from
        // tip by the flush of these operations, making `TipRequest::FilterTipCanisters`
        // a pure safety net.
        //
        // TODO: Validate that canisters are split across no more than 2 subnets.
        let is_local_canister = |canister_id: &CanisterId| {
            routing_table
                .lookup_entry(*canister_id)
                .map(|(_range, subnet_id)| subnet_id)
                == Some(subnet_id)
        };
        let dropped_canister_ids: Vec<CanisterId> = canister_states
            .all_keys()
            .filter(|canister_id| !is_local_canister(canister_id))
            .cloned()
            .collect();
        for canister_id in dropped_canister_ids {
            let canister_state = canister_states.remove(&canister_id).unwrap();
            metadata
                .unflushed_checkpoint_ops
                .delete_canister(&canister_state);
        }

        // All subnet messages (ingress and canister) only remain on subnet A' because:
        //
        //  * Message Routing would drop a response from subnet B to a request it had
        //    routed to subnet A.
        //  * Message Routing will take care of routing the responses to the originator,
        //    regardless of subnet.
        //  * Some requests (ingress or canister) will fail if the target canister has
        //    been migrated away, but the alternative would require unpacking and acting
        //    on the contents of arbitrary methods' payloads.
        if metadata.own_subnet_id != subnet_id {
            // On subnet B, start with empty subnet queues.
            subnet_queues = CanisterQueues::default();
        }

        // Retain only one copy of the refund pool, on subnet A'. Refund messages have
        // no explicit origin, so it does not matter which of the two subnets they
        // originate from.
        if metadata.own_subnet_id != subnet_id {
            refunds = RefundPool::default();
        }

        // Obtain a new metadata state for subnet B. No-op for subnet A' (apart from
        // setting the split marker).
        let metadata = metadata.split(subnet_id, new_subnet_batch_time)?;

        Ok(Self {
            canister_states,
            metadata,
            subnet_queues,
            refunds,
            consensus_queue,
            epoch_query_stats: RawQueryStats::default(), // Don't preserve query stats during subnet splitting.
        })
    }

    /// Makes adjustments to the replicated state, in the second phase of a subnet
    /// split (see `Self::split()` for the first phase).
    ///
    /// This second phase, during subnet startup:
    ///
    /// * Updates canisters' input schedules, based on `self.canister_states`.
    /// * Prunes the ingress history, retaining only messages addressed to this
    ///   subnet and messages in terminal states (which will time out).
    pub fn after_split(&mut self) {
        // Destructure `self` in order for the compiler to enforce an explicit decision
        // whenever new fields are added.
        //
        // (!) DO NOT USE THE ".." WILDCARD, THIS SERVES THE SAME FUNCTION AS A `match`!
        let Self {
            canister_states,
            metadata,
            subnet_queues,
            consensus_queue: _,
            refunds: _,
            epoch_query_stats,
        } = self;

        metadata
            .split_from
            .expect("Not a state resulting from a subnet split");
        assert_eq!(None, metadata.subnet_split_from);

        // Adjust `CanisterQueues::(local|remote)_subnet_input_schedule` based on which
        // canisters are present in `canister_states`.
        repartition_input_schedules(canister_states);

        // Drop in-progress management calls being executed by canisters on subnet B
        // (`own_subnet_id != split_from`). The corresponding calls will be rejected on
        // subnet A', ensuring consistency across subnet and canister states.
        if metadata.split_from != Some(metadata.own_subnet_id) {
            canister_states.for_each_mut(|_id, canister_state| {
                Arc::make_mut(canister_state).drop_in_progress_management_calls_after_split();
            });
        }

        // Prune the ingress history. And reject in-progress subnet messages being
        // executed by canisters no longer on this subnet.
        metadata.after_split(
            |canister_id| canister_states.contains_key(&canister_id),
            subnet_queues,
        );

        // Reset query stats after subnet split.
        *epoch_query_stats = RawQueryStats::default();
    }

    /// Makes adjustments to the replicated state during the first round after a
    /// subnet merge:
    ///
    ///  * Resets the "subnet was merged" marker.
    ///  * Updates canisters' input schedules, based on `self.canister_states`.
    ///  * Adds the canisters that must be in the subnet schedule and are missing from
    ///    it, initializing the start round of their long executions.
    ///  * Records all in-progress ingress messages as `Processing` in the ingress
    ///    history: those with a not yet responded call context, and those whose
    ///    execution is paused or aborted.
    ///
    /// Canisters hosted by the other merged subnets used to be remote and are now
    /// local, so their input queues may sit in the wrong input schedule. As with a
    /// subnet split, the schedules are explicitly re-partitioned, because a queue
    /// in the wrong schedule is only corrected once it becomes empty (which is not
    /// guaranteed to ever happen).
    ///
    /// The subnet schedule of the merged subnet only covers the canisters of one of
    /// the merged subnets. The canisters of the others that must be in the schedule
    /// (see `CanisterState::must_be_in_schedule()`) are added to it, so that the
    /// scheduler keeps granting them their heap delta and install code credits. A
    /// long execution among them gets the round at `merge_height` (the height of the
    /// state resulting from the merge) as its start round, as the execution was
    /// already in progress by then. Its executed rounds are zero, so it is then
    /// scheduled and charged like an execution aborted at a checkpoint of the merged
    /// subnet: a start round before the current round means that resuming it incurs
    /// no first-round charge (which only applies to long executions started in the
    /// current round).
    ///
    /// The ingress history of the merged subnet does not necessarily cover the
    /// in-progress ingress messages of all merged subnets, so the corresponding
    /// entries are (re)created here (timestamped with `batch_time`, the time of
    /// the batch being processed), ensuring that every in-progress ingress
    /// message can be tracked to completion. An ingress message whose execution
    /// was paused or aborted has no call context yet (that is only created once
    /// the execution completes), so it is found in the task queue instead.
    ///
    /// Only call contexts of canisters are considered; subnet call contexts are
    /// ignored, as subnet merging ensures that the subnets being merged have no
    /// in-progress subnet call contexts.
    ///
    /// A message that already has an ingress history entry is left alone; its
    /// status is expected to be `Processing`, anything else is reported via
    /// `on_unexpected_ingress_status()` (as it indicates a bug).
    pub fn after_merge(
        &mut self,
        merge_height: Height,
        batch_time: Time,
        ingress_memory_capacity: NumBytes,
        on_unexpected_ingress_status: impl Fn(&MessageId, &IngressStatus),
    ) {
        // Destructure `self` in order for the compiler to enforce an explicit decision
        // whenever new fields are added.
        //
        // (!) DO NOT USE THE ".." WILDCARD, THIS SERVES THE SAME FUNCTION AS A `match`!
        let Self {
            canister_states,
            metadata,
            subnet_queues: _,
            consensus_queue: _,
            refunds: _,
            epoch_query_stats: _,
        } = self;

        assert!(
            metadata.subnet_merged,
            "Not a state resulting from a subnet merge"
        );
        metadata.subnet_merged = false;

        // Adjust `CanisterQueues::(local|remote)_subnet_input_schedule` based on which
        // canisters are present in `canister_states`.
        repartition_input_schedules(canister_states);

        // Add the canisters that must be in the subnet schedule and are missing from
        // it; and initialize the start round of their long executions. Such canisters
        // have a task or a debit, so they are all in the hot pool.
        let merge_round = ExecutionRound::from(merge_height.get());
        for (canister_id, canister) in canister_states.hot_iter() {
            if canister.must_be_in_schedule() {
                let canister_priority = metadata.subnet_schedule.get_mut(*canister_id);
                if canister.has_long_execution() {
                    canister_priority
                        .long_execution_start_round
                        .get_or_insert(merge_round);
                }
            }
        }

        // Record all in-progress ingress messages as `Processing` in the ingress
        // history: those with a not yet responded call context, and those whose
        // execution is paused or aborted.
        let ingress_statuses = canister_states
            .all_values()
            .flat_map(|canister_state| {
                let receiver = canister_state.canister_id().get();
                let open_call_contexts = canister_state
                    .system_state
                    .call_context_manager()
                    .into_iter()
                    .flat_map(|ccm| ccm.call_contexts().values())
                    .filter(|call_context| !call_context.has_responded())
                    .filter_map(|call_context| match call_context.call_origin() {
                        CallOrigin::Ingress(user_id, message_id, _) => {
                            Some((message_id.clone(), *user_id))
                        }
                        CallOrigin::CanisterUpdate(..)
                        | CallOrigin::Query(..)
                        | CallOrigin::CanisterQuery(..)
                        | CallOrigin::SystemTask => None,
                    });
                let long_execution = match canister_state
                    .system_state
                    .task_queue
                    .paused_or_aborted_task()
                {
                    Some(
                        ExecutionTask::PausedExecution { input, .. }
                        | ExecutionTask::AbortedExecution { input, .. },
                    ) => match input {
                        CanisterMessageOrTask::Message(CanisterMessage::Ingress(ingress)) => {
                            Some((ingress.message_id.clone(), ingress.source))
                        }
                        CanisterMessageOrTask::Message(
                            CanisterMessage::Request(_) | CanisterMessage::Response { .. },
                        )
                        | CanisterMessageOrTask::Task(_) => None,
                    },
                    // In-progress `install_code` calls are subnet call contexts, which
                    // cooling down rules out (see above).
                    Some(
                        ExecutionTask::PausedInstallCode(_)
                        | ExecutionTask::AbortedInstallCode { .. },
                    ) => None,
                    // Never held as a paused or aborted task.
                    Some(
                        ExecutionTask::Heartbeat
                        | ExecutionTask::GlobalTimer
                        | ExecutionTask::OnLowWasmMemory,
                    ) => None,
                    None => None,
                };
                open_call_contexts
                    .chain(long_execution)
                    .map(move |(message_id, user_id)| {
                        (
                            message_id,
                            IngressStatus::Known {
                                receiver,
                                user_id,
                                time: batch_time,
                                state: IngressState::Processing,
                            },
                        )
                    })
            })
            .collect::<Vec<_>>();

        for (message_id, status) in ingress_statuses {
            match metadata.ingress_history.get(&message_id) {
                // No entry yet, record the in-progress ingress message.
                None => {
                    metadata.ingress_history.insert(
                        message_id,
                        status,
                        batch_time,
                        ingress_memory_capacity,
                        |_| {},
                    );
                }

                // Already recorded as `Processing`, nothing to do.
                Some(IngressStatus::Known {
                    state: IngressState::Processing,
                    ..
                }) => {}

                // Any other status indicates a bug, report it. The existing entry is
                // preserved, as overwriting a terminal status would be worse.
                Some(unexpected_status) => {
                    on_unexpected_ingress_status(&message_id, unexpected_status)
                }
            }
        }
    }

    /// Splits the replicated state during a special DSM round, retaining only the
    /// canisters mapped to `subnet_id` in the loaded routing table.
    ///
    /// A subnet split starts with a subnet A and results in two subnets, A' and B.
    /// For the sake of clarity, comments refer to the two resulting subnets as
    /// *subnet A'* and *subnet B*; and to the original subnet as *subnet A*.
    /// Because subnet A' retains the subnet ID of subnet A, it is identified by
    /// having `subnet_id == self.own_subnet_id`. Conversely, subnet B has
    /// `subnet_id != self.own_subnet_id`.
    ///
    /// Splitting the replicated state consists of:
    ///
    ///  * Retaining only the canisters that are to be hosted by `subnet_id`, as
    ///    determined by the routing table (*hosted canisters*); and recording the
    ///    removal of the rest as `UnflushedCheckpointOp::DeleteCanister` (plus an
    ///    `UnflushedCheckpointOp::DeleteSnapshot` per snapshot of theirs), so that
    ///    their directories are explicitly deleted from tip, in order relative to the
    ///    other checkpoint operations.
    ///  * Retaining only the snapshots of *hosted canisters*.
    ///  * Pruning the ingress history, retaining only messages addressed to this
    ///    subnet and messages in terminal states (which will eventually time out).
    ///  * Updating canisters' input schedules, based on `self.canister_states`.
    ///  * Retaining all streams, subnet messages (ingress and canister) and refunds
    ///    on *subnet A'* only.
    ///
    /// As opposed to the legacy `split()` + `after_split()` approach, because this
    /// is executed directly by the DSM, there is no requirement to make it possible
    /// to verify that the state has not been tampered with.
    pub fn online_split(
        self,
        subnet_id: SubnetId,
        other_subnet_id: SubnetId,
    ) -> Result<Self, String> {
        // Destructure `self` and put it back together, in order for the compiler to
        // enforce an explicit decision whenever new fields are added.
        //
        // (!) DO NOT USE THE ".." WILDCARD, THIS SERVES THE SAME FUNCTION AS A `match`!
        let Self {
            mut canister_states,
            mut metadata,
            mut subnet_queues,
            mut refunds,
            consensus_queue,
            epoch_query_stats: _,
        } = self;

        // Consensus queue is always empty in-between rounds.
        assert!(consensus_queue.is_empty());

        // The original `own_subnet_id` must be retained by either `subnet_id` or
        // `other_subnet_id`.
        assert!(subnet_id == metadata.own_subnet_id || other_subnet_id == metadata.own_subnet_id);

        // All of the canisters in `canister_states` must be hosted by either
        // `new_subnet_id` or `other_subnet_id`.
        let routing_table = metadata.network_topology.routing_table().clone();
        let lookup_subnet = |canister_id: &CanisterId| {
            routing_table
                .lookup_entry(*canister_id)
                .map(|(_range, subnet_id)| subnet_id)
        };
        canister_states.all_keys().for_each(|canister_id| {
            let host_subnet_id = lookup_subnet(canister_id);
            assert!(
                host_subnet_id == Some(subnet_id) || host_subnet_id == Some(other_subnet_id),
                "Canister {canister_id} is hosted by an unexpected subnet: {host_subnet_id:?}"
            );
        });

        // Retain only canisters hosted by this subnet; and record the removal of the
        // others (and of their snapshots), so that their directories are deleted from
        // tip by the flush of these operations, in order relative to the other
        // checkpoint operations.
        //
        // A splitting batch always requires a full state hash, so the split round is
        // always a checkpoint round and `FilterTipCanisters` would remove the very same
        // directories later in the same round. Recording the removals makes every
        // canister and snapshot directory mutation in tip an explicit, ordered
        // operation, leaving `FilterTipCanisters` as a pure safety net.
        let dropped_canister_ids: Vec<CanisterId> = canister_states
            .all_keys()
            .filter(|canister_id| lookup_subnet(canister_id) != Some(subnet_id))
            .cloned()
            .collect();
        for canister_id in dropped_canister_ids {
            let canister_state = canister_states.remove(&canister_id).unwrap();
            metadata
                .unflushed_checkpoint_ops
                .delete_canister(&canister_state);
        }

        // Adjust `CanisterQueues::(local|remote)_subnet_input_schedule` based on which
        // canisters are present in `canister_states`.
        repartition_input_schedules(&mut canister_states);

        // On *subnet B*:
        if subnet_id != metadata.own_subnet_id {
            // Start with empty subnet queues.
            //
            // All subnet messages (ingress and canister) stay on subnet A' because:
            //
            //  * Message Routing would drop a response from subnet B to a request it had
            //    routed to subnet A.
            //  * Causing calls targeting canisters that have migrated to (eventually) fail
            //    is not ideal, but a proper split would require understanding the payloads
            //    of arbitrary management canister methods (to identify the target).
            //  * Message Routing will take care of routing the responses to the originator,
            //    regardless of host subnet.
            subnet_queues = CanisterQueues::default();

            // Drop one copy of the refund pool.
            //
            // Refund messages have no explicit origin, so it does not matter which of the
            // two subnets they will originate from.
            refunds = RefundPool::default();

            // Drop in-progress management calls being executed by canisters on *subnet B*.
            // The corresponding calls are rejected by the *subnet A'* call context manager,
            // ensuring consistency across subnet call context manager and canister states.
            canister_states.for_each_mut(|_id, canister_state| {
                Arc::make_mut(canister_state).drop_in_progress_management_calls_after_split();
            });
        }

        // Split the metadata state.
        //
        // Prunes the ingress history. And, on *subnet A'* rejects in-progress management
        // calls targeting canisters migrated to *subnet B*.
        metadata = metadata.online_split(subnet_id, &mut subnet_queues)?;

        Ok(Self {
            canister_states,
            metadata,
            subnet_queues,
            refunds,
            consensus_queue,
            epoch_query_stats: RawQueryStats::default(), // Don't preserve query stats during subnet splitting.
        })
    }

    /// Records the loss of `cycles` due to dropping messages (e.g. late best-effort
    /// responses to deleted canisters).
    pub fn observe_lost_cycles_due_to_dropped_messages(
        &mut self,
        cycles: CompoundCycles<DroppedMessages>,
    ) {
        self.metadata
            .subnet_metrics
            .observe_consumed_cycles_with_use_case(
                DroppedMessages::cycles_use_case(),
                cycles.nominal(),
            );
    }

    /// Computes the subnet's total cycle balance including cycles attached to
    /// messages in queues and streams; plus pooled refunds; plus cycles lost by
    /// dropping messages.
    ///
    /// To be used together with `assert_balance_with_messages()` to ensure that no
    /// cycles were lost or duplicated while inducting, routing, timing out or
    /// shedding messages.
    #[cfg(debug_assertions)]
    pub fn balance_with_messages(&self) -> Cycles {
        let canister_cycles = self
            .canister_states
            .all_values()
            .map(|canister| canister.system_state.balance_with_messages(None, None))
            .sum::<Cycles>();
        let stream_cycles: Cycles = self
            .metadata
            .streams
            .values()
            .flat_map(|stream| stream.messages().iter())
            .map(|(_, msg)| msg.cycles())
            .sum();
        let dropped_message_cycles = self
            .metadata
            .subnet_metrics
            .get_consumed_cycles_by_use_case()
            .get(&CyclesUseCase::DroppedMessages)
            .map(NominalCycles::get)
            .unwrap_or_default()
            .into();
        canister_cycles
            + stream_cycles
            + dropped_message_cycles
            + self.subnet_queues.attached_cycles()
            + self.refunds.total()
    }

    /// Validates that the subnet's total cycle balance including cycles attached to
    /// messages in queues; plus pooled refunds is the same as `balance_before`
    /// (computed before induction / routing).
    #[cfg(debug_assertions)]
    pub fn assert_balance_with_messages(&self, balance_before: Cycles) {
        let balance_after = self.balance_with_messages();
        assert_eq!(
            balance_before, balance_after,
            "Cycles lost or duplicated: before = {balance_before}, after = {balance_after}",
        );
    }
}

/// Re-partitions the local and remote sender schedules of all canisters in
/// `canister_states`, based on which canisters are present in `canister_states`.
///
/// For use whenever the set of canisters hosted by the subnet changes, i.e. after
/// a subnet split or a subnet merge. See
/// [`CanisterQueues::split_input_schedules`] for why this must be done eagerly.
fn repartition_input_schedules(canister_states: &mut CanisterStates) {
    let local_canister_ids = canister_states.all_keys().cloned().collect::<Vec<_>>();
    for canister_id in local_canister_ids.iter() {
        let mut canister_state = canister_states.remove(canister_id).unwrap();
        if canister_state.has_input() {
            Arc::make_mut(&mut canister_state)
                .system_state
                .split_input_schedules(canister_id, canister_states);
        }
        canister_states.insert(canister_state);
    }
}

/// Converts a `CanisterInput` popped from a subnet input queue into a
/// `SubnetMessage`.
///
/// As opposed to actual canister queues, subnet input queues should never hold
/// any kind of response (because the management canister does not make any
/// outbound calls as itself).
fn into_subnet_message(input: CanisterInput) -> SubnetMessage {
    match input {
        CanisterInput::Ingress(ingress) => SubnetMessage::Ingress(ingress),
        CanisterInput::Request(request) => SubnetMessage::Request(request),
        CanisterInput::Response(_)
        | CanisterInput::DeadlineExpired(_)
        | CanisterInput::ResponseDropped(_) => {
            unreachable!("Subnet input queues should never hold responses")
        }
    }
}

/// A trait exposing `ReplicatedState` functionality for the exclusive use of
/// Message Routing.
pub trait ReplicatedStateMessageRouting {
    /// Returns a reference to the streams.
    fn streams(&self) -> &StreamMap;

    /// Removes the streams from this `ReplicatedState`.
    fn take_streams(&mut self) -> StreamMap;

    /// Atomically replaces the streams.
    fn put_streams(&mut self, streams: StreamMap);
}

impl ReplicatedStateMessageRouting for ReplicatedState {
    fn streams(&self) -> &StreamMap {
        &self.metadata.streams
    }

    fn take_streams(&mut self) -> StreamMap {
        std::mem::take(Arc::make_mut(&mut self.metadata.streams))
    }

    fn put_streams(&mut self, streams: StreamMap) {
        // Should never replace a non-empty StreamMap via `put_streams()`.
        assert!(self.metadata.streams.is_empty());

        *Arc::make_mut(&mut self.metadata.streams) = streams;
    }
}

impl StateForDelegationVerification for ReplicatedState {
    fn routing_table(&self) -> &RoutingTable {
        self.metadata.network_topology.routing_table()
    }

    fn subnet_public_key(&self, subnet_id: SubnetId) -> Option<&[u8]> {
        self.metadata
            .network_topology
            .subnets()
            .get(&subnet_id)
            .map(|subnet_topology| subnet_topology.public_key.as_slice())
    }
}

pub mod testing {
    use super::*;

    /// Exposes `ReplicatedState` internals for use in other crates' unit tests.
    pub trait ReplicatedStateTesting {
        /// Testing only: Returns a reference to `self.subnet_queues`
        fn subnet_queues(&self) -> &CanisterQueues;

        /// Testing only: Returns a mutable reference to `self.subnet_queues`.
        fn subnet_queues_mut(&mut self) -> &mut CanisterQueues;

        /// Testing only: Replaces `self.subnet_queues` with `subnet_queues`
        fn put_subnet_queues(&mut self, subnet_queues: CanisterQueues);

        /// Testing only: Replaces `SystemMetadata::streams` with the provided
        /// ones.
        fn with_streams(&mut self, streams: StreamMap);

        /// Testing only: Modifies `SystemMetadata::streams` by applying the
        /// provided function.
        fn modify_streams<F: FnOnce(&mut StreamMap)>(&mut self, f: F);

        /// Testing only: Returns the number of messages across all canister and
        /// subnet output queues.
        fn output_message_count(&self) -> usize;
    }

    impl ReplicatedStateTesting for ReplicatedState {
        fn subnet_queues(&self) -> &CanisterQueues {
            &self.subnet_queues
        }

        fn subnet_queues_mut(&mut self) -> &mut CanisterQueues {
            &mut self.subnet_queues
        }

        fn put_subnet_queues(&mut self, subnet_queues: CanisterQueues) {
            self.subnet_queues = subnet_queues;
        }

        fn with_streams(&mut self, streams: StreamMap) {
            self.modify_streams(|streamz| *streamz = streams);
        }

        fn modify_streams<F: FnOnce(&mut StreamMap)>(&mut self, f: F) {
            let mut streams = self.take_streams();
            f(&mut streams);
            self.put_streams(streams);
        }

        fn output_message_count(&self) -> usize {
            self.canister_states
                .hot_values()
                .map(|canister| canister.system_state.queues().output_queues_message_count())
                .sum::<usize>()
                + self.subnet_queues.output_queues_message_count()
        }
    }

    /// Early warning system / stumbling block forcing the authors of changes adding
    /// or removing replicated state fields to think about and/or ask the Message
    /// Routing team to think about any repercussions to the subnet splitting logic.
    ///
    /// If you do find yourself having to make changes to this function, it is quite
    /// possible that you have not broken anything. But there is a non-zero chance
    /// for changes to the structure of the replicated state to also require changes
    /// to the subnet splitting logic or risk breaking it. Which is why this brute
    /// force check exists.
    ///
    /// See `ReplicatedState::split()` and `ReplicatedState::after_split()` for more
    /// context.
    #[allow(dead_code)]
    fn subnet_splitting_change_guard_do_not_modify_without_reading_doc_comment() {
        //
        // DO NOT MODIFY WITHOUT READING DOC COMMENT!
        //
        let _state = ReplicatedState {
            // No need to cover canister states, they get split based on the routing table.
            canister_states: Default::default(),
            // Covered in `crate::metadata_state::testing`.
            metadata: SystemMetadata::new(
                SubnetId::new(PrincipalId::new_subnet_test_id(13)),
                SubnetType::Application,
            ),
            subnet_queues: Default::default(),
            refunds: Default::default(),
            consensus_queue: Default::default(),
            epoch_query_stats: Default::default(),
        };
    }
}
