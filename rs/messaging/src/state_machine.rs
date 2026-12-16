use crate::canister_http_spent::{
    deliver_canister_http_spent, refund_timed_out_canister_http_contexts,
};
use crate::message_routing::{
    CRITICAL_ERROR_INDUCT_RESPONSE_FAILED, MessageRoutingMetrics, RegistryReader,
};
use crate::routing::demux::Demux;
use crate::routing::stream_builder::{
    StreamBuilder, generate_reject_responses_for_deleted_subnets,
};
use ic_interfaces::execution_environment::{ExecutionRoundSummary, ExecutionRoundType, Scheduler};
use ic_interfaces::time_source::system_time_now;
use ic_logger::{ReplicaLogger, error, fatal};
use ic_query_stats::deliver_query_stats;
use ic_replicated_state::ReplicatedState;
use ic_types::batch::{Batch, BatchContent};
use ic_types::{ExecutionRound, RegistryVersion, SubnetId};

#[cfg(test)]
mod tests;

const PHASE_READ_REGISTRY: &str = "read_registry";
const PHASE_TIME_AND_CANISTER_RANGES: &str = "time_and_canister_ranges";
const PHASE_ONLINE_SPLIT: &str = "online_split";
const PHASE_CHECKPOINT_WITHOUT_EXECUTION: &str = "checkpoint_without_execution";
const PHASE_UPGRADE_STATE: &str = "upgrade_state";
const PHASE_QUERY_STATS: &str = "query_stats";
const PHASE_INDUCTION: &str = "induction";
const PHASE_EXECUTION: &str = "execution";
const PHASE_MESSAGE_ROUTING: &str = "message_routing";
const PHASE_TIME_OUT_CALLBACKS: &str = "time_out_callbacks";
const PHASE_TIME_OUT_MESSAGES: &str = "time_out_messages";
const PHASE_SHED_MESSAGES: &str = "shed_messages";

pub(crate) trait StateMachine: Send {
    fn execute_round(&self, state: ReplicatedState, batch: Batch) -> ReplicatedState;
}
pub(crate) struct StateMachineImpl {
    scheduler: Box<dyn Scheduler<State = ReplicatedState>>,
    demux: Box<dyn Demux>,
    stream_builder: Box<dyn StreamBuilder>,
    registry_reader: Box<dyn RegistryReader>,
    log: ReplicaLogger,
    metrics: MessageRoutingMetrics,
}

impl StateMachineImpl {
    pub(crate) fn new(
        scheduler: Box<dyn Scheduler<State = ReplicatedState>>,
        demux: Box<dyn Demux>,
        stream_builder: Box<dyn StreamBuilder>,
        registry_reader: Box<dyn RegistryReader>,
        log: ReplicaLogger,
        metrics: MessageRoutingMetrics,
    ) -> Self {
        Self {
            scheduler,
            demux,
            stream_builder,
            registry_reader,
            log,
            metrics,
        }
    }

    /// Runs a special round during which the state is split (and no messages are
    /// inducted, executed or routed).
    ///
    /// The network topology and own subnet info are read from the registry a second
    /// time, according to `new_subnet_id`.
    ///
    /// Retains the canisters mapped to `new_subnet_id` in the routing table.
    /// Validates that all other canisters are mapped to and will be retained by
    /// `other_subnet_id`.
    ///
    /// Shapshots and ingress messages are split accordingly. Streams, refunds and
    /// subnet queues are preserved on *subnet A* only (i.e., the one retaining the
    /// original `own_subnet_id`).
    fn online_split(
        &self,
        mut state: ReplicatedState,
        new_subnet_id: SubnetId,
        other_subnet_id: SubnetId,
        registry_version: RegistryVersion,
    ) -> ReplicatedState {
        // The registry was just read with the old subnet ID. Re-read it with the
        // new subnet ID, and re-apply the network topology and own subnet info.
        let (network_topology, own_subnet_info, _) = self
            .registry_reader
            .read_registry(registry_version, new_subnet_id);
        state.metadata.network_topology = network_topology;
        state.metadata.own_subnet_info = own_subnet_info;

        let old_subnet_id = state.metadata.own_subnet_id;
        state
            .online_split(new_subnet_id, other_subnet_id)
            .unwrap_or_else(|err| {
                fatal!(
                    self.log,
                    "Failed to split {new_subnet_id} from {old_subnet_id}: {err}"
                )
            })
    }
}

impl StateMachine for StateMachineImpl {
    fn execute_round(&self, mut state: ReplicatedState, batch: Batch) -> ReplicatedState {
        let read_registry_timer = self.metrics.start_phase_timer(PHASE_READ_REGISTRY);
        let registry_version = batch.registry_version;
        let (network_topology, own_subnet_info, registry_settings) = self
            .registry_reader
            .read_registry(registry_version, state.metadata.own_subnet_id);
        state.metadata.network_topology = network_topology;
        state.metadata.own_subnet_info = own_subnet_info;
        read_registry_timer.observe_duration();

        let time_and_canister_ranges_timer = self
            .metrics
            .start_phase_timer(PHASE_TIME_AND_CANISTER_RANGES);
        if batch.time > state.metadata.batch_time {
            state.metadata.batch_time = batch.time;
        } else {
            // Batch time did not advance. This is a bug. (Implicitly) retain the old batch time.
            self.metrics.observe_non_increasing_batch_time(
                &self.log,
                state.metadata.batch_time,
                batch.time,
                batch.batch_number,
            )
        }

        if let Err(message) = state.metadata.init_allocation_ranges_if_empty() {
            self.metrics
                .observe_no_canister_allocation_range(&self.log, message);
        }
        time_and_canister_ranges_timer.observe_duration();

        let (
            batch_messages,
            mut consensus_responses,
            canister_http_spent,
            chain_key_data,
            requires_full_state_hash,
        ) = match batch.content {
            // Regular batch, proceed with round execution.
            BatchContent::Data {
                batch_messages,
                consensus_responses,
                canister_http_spent,
                chain_key_data,
                requires_full_state_hash,
            } => (
                batch_messages,
                consensus_responses,
                canister_http_spent,
                chain_key_data,
                requires_full_state_hash,
            ),

            // Consensus is telling us to split, do so and return the new state.
            BatchContent::Splitting {
                new_subnet_id,
                other_subnet_id,
            } => {
                let online_split_timer = self.metrics.start_phase_timer(PHASE_ONLINE_SPLIT);
                // Abort all paused executions and wipe `SystemMetadata` caches.
                self.scheduler
                    .checkpoint_round_with_no_execution(&mut state);
                let state =
                    self.online_split(state, new_subnet_id, other_subnet_id, registry_version);
                online_split_timer.observe_duration();
                return state;
            }

            // Consensus is telling us to checkpoint the state as it is, without
            // executing a round: only abort paused executions and wipe
            // `SystemMetadata` caches, so that the checkpoint holds the state
            // produced by the preceding rounds.
            BatchContent::CheckpointingWithoutExecution => {
                let checkpoint_without_execution_timer = self
                    .metrics
                    .start_phase_timer(PHASE_CHECKPOINT_WITHOUT_EXECUTION);
                self.scheduler
                    .checkpoint_round_with_no_execution(&mut state);
                checkpoint_without_execution_timer.observe_duration();
                return state;
            }
        };

        let upgrade_state_timer = self.metrics.start_phase_timer(PHASE_UPGRADE_STATE);
        state.metadata.upgrade_state.apply(
            &batch_messages.upgrade_actions,
            batch.batch_number,
            &self.log,
            &self.metrics,
        );
        upgrade_state_timer.observe_duration();

        // Get query stats from blocks and add them to the state, so that they can be aggregated later.
        let query_stats_timer = self.metrics.start_phase_timer(PHASE_QUERY_STATS);
        if let Some(query_stats) = &batch_messages.query_stats {
            deliver_query_stats(
                query_stats,
                &mut state,
                &self.log,
                &self.metrics.query_stats_metrics,
            );
        }
        query_stats_timer.observe_duration();

        // Time out expired messages.
        let time_out_messages_timer = self.metrics.start_phase_timer(PHASE_TIME_OUT_MESSAGES);
        // Preservation of cycles is validated (in debug builds) here for timing out and
        // below for routing + shedding. Validation for induction is only done for each
        // inducted message separately, as doing it for induction as a whole would
        // require detailed accounting of GC-ed and rejected messages.
        #[cfg(debug_assertions)]
        let balance_before_time_out = state.balance_with_messages();
        state.time_out_messages(&self.metrics);
        time_out_messages_timer.observe_duration();

        // Time out expired callbacks.
        let time_out_callbacks_timer = self.metrics.start_phase_timer(PHASE_TIME_OUT_CALLBACKS);
        let (timed_out_callbacks, errors) = state.time_out_callbacks();
        self.metrics
            .timed_out_callbacks_total
            .inc_by(timed_out_callbacks as u64);
        for error in errors {
            // Critical error, responses should always be inducted successfully.
            error!(
                self.log,
                "{}: Inducting deadline expired response failed: {}",
                CRITICAL_ERROR_INDUCT_RESPONSE_FAILED,
                error
            );
            self.metrics.critical_error_induct_response_failed.inc();
        }
        #[cfg(debug_assertions)]
        state.assert_balance_with_messages(balance_before_time_out);
        time_out_callbacks_timer.observe_duration();

        // Preprocess messages and add messages to the induction pool through the Demux.
        let induction_timer = self.metrics.start_phase_timer(PHASE_INDUCTION);
        let current_round = ExecutionRound::from(batch.batch_number.get());
        let mut state_with_messages =
            self.demux
                .process_payload(state, current_round, batch_messages);
        // Batch creation time is essentially wall time (on some replica), so the median
        // duration should be meaningful.
        self.metrics.induct_batch_latency.observe(
            system_time_now()
                .saturating_duration_since(batch.time)
                .as_secs_f64(),
        );

        // Append additional responses to the consensus queue.
        state_with_messages
            .consensus_queue
            .append(&mut consensus_responses);

        induction_timer.observe_duration();

        let execution_round_type = if requires_full_state_hash {
            ExecutionRoundType::CheckpointRound
        } else {
            ExecutionRoundType::OrdinaryRound
        };

        // Process messages from the induction pool through the Scheduler.
        let execution_timer = self.metrics.start_phase_timer(PHASE_EXECUTION);
        let round_summary = batch.batch_summary.map(|b| ExecutionRoundSummary {
            next_checkpoint_round: ExecutionRound::from(b.next_checkpoint_height.get()),
            current_interval_length: ExecutionRound::from(b.current_interval_length.get()),
        });
        let mut state_after_execution = self.scheduler.execute_round(
            state_with_messages,
            batch.randomness,
            chain_key_data,
            &batch.replica_version,
            current_round,
            round_summary,
            execution_round_type,
            &registry_settings,
        );
        if !state_after_execution.consensus_queue.is_empty() {
            fatal!(
                self.log,
                "Consensus queue not empty at the end of round {:?}.",
                batch.batch_number
            )
        }

        // Apply HTTP outcall spend reports and time out delivered request
        // contexts. This runs after execution, so that contexts that were just
        // responded to during the round have already been moved into the
        // delivered collection and can therefore receive their refunds and have
        // their consumed cycles reported.
        deliver_canister_http_spent(
            &mut state_after_execution,
            &canister_http_spent,
            &self.log,
            &self.metrics.canister_http_spent_metrics,
        );
        let batch_time = state_after_execution.time();
        refund_timed_out_canister_http_contexts(
            &mut state_after_execution,
            batch_time,
            &self.log,
            &self.metrics.canister_http_spent_metrics,
        );

        execution_timer.observe_duration();

        // Postprocess the state: route messages into streams.
        let message_routing_timer = self.metrics.start_phase_timer(PHASE_MESSAGE_ROUTING);
        // Discard streams to subnets no longer present in the network topology.
        state_after_execution.discard_streams_for_deleted_subnets();
        #[cfg(debug_assertions)]
        let balance_before_routing = state_after_execution.balance_with_messages();
        let mut state_after_stream_builder =
            self.stream_builder.build_streams(state_after_execution);

        // Enqueue synthetic rejects for callbacks to canisters on deleted subnets before
        // enforcing the best-effort memory limit, so best-effort rejects are subject to shedding.
        // Must be called after `build_streams()`, see the comment on
        // `generate_reject_responses_for_deleted_subnets()`.
        let errors = generate_reject_responses_for_deleted_subnets(&mut state_after_stream_builder);
        for error in &errors {
            // Critical error, responses should always be inducted successfully.
            error!(
                self.log,
                "{}: Inducting synthetic reject response for deleted subnet failed: {}",
                CRITICAL_ERROR_INDUCT_RESPONSE_FAILED,
                error
            );
            self.metrics.critical_error_induct_response_failed.inc();
        }
        message_routing_timer.observe_duration();

        // Shed enough messages to stay below the best-effort message memory limit.
        let shed_messages_timer = self.metrics.start_phase_timer(PHASE_SHED_MESSAGES);
        let best_effort_message_memory_capacity = state_after_stream_builder
            .metadata
            .best_effort_message_memory_capacity();
        state_after_stream_builder
            .enforce_best_effort_message_limit(best_effort_message_memory_capacity, &self.metrics);
        #[cfg(debug_assertions)]
        state_after_stream_builder.assert_balance_with_messages(balance_before_routing);
        shed_messages_timer.observe_duration();

        state_after_stream_builder
    }
}
