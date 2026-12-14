use self::round_schedule::*;
pub use self::round_schedule::{IterationSchedule, RoundSchedule};
pub use self::scheduler_metrics::SchedulerMetrics;
use self::scheduler_metrics::*;
use self::threshold_signatures::*;
use crate::ExecuteSubnetMessageResultType;
use crate::canister_manager::uninstall_canister;
use crate::execution_environment::{
    ExecuteCanisterResult, ExecutionEnvironment, RoundInstructions, RoundLimits,
    as_num_instructions, as_round_instructions, execute_canister,
};
use crate::ic00_permissions::Ic00MethodPermissions;
use crate::metrics::MeasurementScope;
use crate::util::process_responses;
use ic_config::embedders::Config as HypervisorConfig;
use ic_config::flag_status::FlagStatus;
use ic_config::subnet_config::SchedulerConfig;
use ic_crypto_prng::{Csprng, RandomnessPurpose::ExecutionThread};
use ic_cycles_account_manager::{CyclesAccountManager, CyclesAccountManagerSubnetConfig};
use ic_embedders::wasmtime_embedder::system_api::InstructionLimits;
use ic_error_types::{ErrorCode, UserError};
use ic_interfaces::execution_environment::{
    ExecutionRoundSummary, ExecutionRoundType, RegistryExecutionSettings,
};
use ic_interfaces::execution_environment::{
    IngressHistoryWriter, Scheduler, SubnetAvailableMemory,
};
use ic_logger::{ReplicaLogger, debug, error, fatal, info, new_logger, warn};
use ic_management_canister_types_private::{CanisterStatusType, Method as Ic00Method};
use ic_metrics::MetricsRegistry;
use ic_registry_resource_limits::ResourceLimits;
use ic_replicated_state::SubnetSchedule;
use ic_replicated_state::canister_state::NextExecution;
use ic_replicated_state::canister_state::execution_state::NextScheduledMethod;
use ic_replicated_state::metadata_state::UnflushedCheckpointOps;
use ic_replicated_state::page_map::PageAllocatorFileDescriptor;
use ic_replicated_state::{
    CanisterState, CanisterStates, ExecutionTask, InputQueueType, NetworkTopology, ReplicatedState,
};
use ic_types::batch::ChainKeyData;
use ic_types::ingress::{IngressState, IngressStatus};
use ic_types::messages::{Ingress, MessageId, NO_DEADLINE, Response, SubnetMessage};
use ic_types::{
    CanisterId, ComputeAllocation, ExecutionRound, MemoryAllocation, NumBytes, NumInstructions,
    NumMessages, NumSlices, Randomness, ReplicaVersion, Time,
};
use ic_types_cycles::{CanisterCyclesCostSchedule, Cycles};
use more_asserts::{debug_assert_ge, debug_assert_le, debug_assert_lt};
use num_traits::SaturatingSub;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::str::FromStr;
use std::sync::Arc;
use strum::IntoEnumIterator;

mod round_schedule;
mod scheduler_metrics;
mod threshold_signatures;

#[cfg(test)]
pub(crate) mod test_utilities;
#[cfg(test)]
pub(crate) mod tests;

/// Ideally we would split the per-round limit between subnet messages and
/// canister messages, so that their sum cannot exceed the limit. That would
/// make the limit for canister messages variable, which would break assumptions
/// of the scheduling algorithm. The next best thing we can do is to limit
/// subnet messages on top of the fixed limit for canister messages.
/// The value of the limit for subnet messages is chosen quite arbitrarily
/// as 1/16 of the fixed limit. Any other value in the same ballpark would
/// work here.
const SUBNET_MESSAGES_LIMIT_FRACTION: u64 = 16;

/// Because it is relatively expensive to make every canister mutable just to
/// check whether 10 seconds have passed since it was last charged, only try to
/// charge canisters every 50 rounds (and/or on checkpoint rounds).
const CHARGE_INTERVAL_ROUNDS: u64 = 50;

/// Contains limits (or budget) for various resources that affect duration of
/// an execution round.
#[derive(Clone, Debug, Default)]
struct SchedulerRoundLimits {
    /// Keeps track of remaining instructions in this execution round.
    instructions: RoundInstructions,

    /// Keeps track of remaining instruction to be used by subnet messages in this execution round.
    subnet_instructions: RoundInstructions,

    /// Keeps track of the available storage memory. It decreases if
    /// - Wasm execution grows the Wasm/stable memory.
    /// - Wasm execution pushes a new request to the output queue.
    subnet_available_memory: SubnetAvailableMemory,

    /// Keeps track of the number of outgoing calls that can still be made across
    /// the subnet before canisters are limited to their own callback quota only.
    subnet_available_callbacks: i64,

    /// Keeps track of the compute allocation limit.
    compute_allocation_used: u64,

    /// Keeps track of the memory reserved for executing response handlers.
    subnet_memory_reservation: NumBytes,
}

impl SchedulerRoundLimits {
    fn subnet_round_limits(&self) -> RoundLimits {
        RoundLimits {
            instructions: self.subnet_instructions,
            subnet_available_memory: self.subnet_available_memory,
            subnet_available_callbacks: self.subnet_available_callbacks,
            compute_allocation_used: self.compute_allocation_used,
            subnet_memory_reservation: self.subnet_memory_reservation,
        }
    }

    fn canister_round_limits(&self) -> RoundLimits {
        RoundLimits {
            instructions: self.instructions,
            subnet_available_memory: self.subnet_available_memory,
            subnet_available_callbacks: self.subnet_available_callbacks,
            compute_allocation_used: self.compute_allocation_used,
            subnet_memory_reservation: self.subnet_memory_reservation,
        }
    }

    fn update_subnet_round_limits(&mut self, round_limits: &RoundLimits) {
        self.subnet_instructions = round_limits.instructions;
        self.subnet_available_memory = round_limits.subnet_available_memory;
        self.subnet_available_callbacks = round_limits.subnet_available_callbacks;
        self.compute_allocation_used = round_limits.compute_allocation_used;
        self.subnet_memory_reservation = round_limits.subnet_memory_reservation;
    }

    pub fn update_canister_round_limits(&mut self, round_limits: &RoundLimits) {
        self.instructions = round_limits.instructions;
        self.subnet_available_memory = round_limits.subnet_available_memory;
        self.subnet_available_callbacks = round_limits.subnet_available_callbacks;
        self.compute_allocation_used = round_limits.compute_allocation_used;
        self.subnet_memory_reservation = round_limits.subnet_memory_reservation;
    }
}

////////////////////////////////////////////////////////////////////////
/// Scheduler Implementation
pub(crate) struct SchedulerImpl {
    config: SchedulerConfig,
    hypervisor_config: HypervisorConfig,
    ingress_history_writer: Arc<dyn IngressHistoryWriter<State = ReplicatedState>>,
    exec_env: Arc<ExecutionEnvironment>,
    cycles_account_manager: Arc<CyclesAccountManager>,
    metrics: Arc<SchedulerMetrics>,
    log: ReplicaLogger,
    thread_pool: RefCell<scoped_threadpool::Pool>,
    rate_limiting_of_heap_delta: FlagStatus,
    rate_limiting_of_instructions: FlagStatus,
    fd_factory: Arc<dyn PageAllocatorFileDescriptor>,
}

impl SchedulerImpl {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        config: SchedulerConfig,
        hypervisor_config: HypervisorConfig,
        ingress_history_writer: Arc<dyn IngressHistoryWriter<State = ReplicatedState>>,
        exec_env: Arc<ExecutionEnvironment>,
        cycles_account_manager: Arc<CyclesAccountManager>,
        metrics_registry: &MetricsRegistry,
        log: ReplicaLogger,
        rate_limiting_of_heap_delta: FlagStatus,
        rate_limiting_of_instructions: FlagStatus,
        fd_factory: Arc<dyn PageAllocatorFileDescriptor>,
    ) -> Self {
        let scheduler_cores = config.scheduler_cores as u32;
        Self {
            config,
            hypervisor_config,
            thread_pool: RefCell::new(scoped_threadpool::Pool::new(scheduler_cores)),
            ingress_history_writer,
            exec_env,
            cycles_account_manager,
            metrics: Arc::new(SchedulerMetrics::new(metrics_registry)),
            log,
            rate_limiting_of_heap_delta,
            rate_limiting_of_instructions,
            fd_factory,
        }
    }

    /// Makes progress in executing long-running `install_code` messages.
    fn advance_long_running_install_code(
        &self,
        mut state: ReplicatedState,
        round_limits: &mut RoundLimits,
        long_running_canisters: &[CanisterId],
        measurement_scope: &MeasurementScope,
        current_round: ExecutionRound,
    ) -> ReplicatedState {
        let mut ongoing_long_install_code = false;
        for canister_id in long_running_canisters.iter() {
            let Some(canister) = state.canister_state(canister_id) else {
                continue;
            };
            if !canister.has_long_install_code() {
                continue;
            }
            let instruction_limits = InstructionLimits::new(
                self.config.max_instructions_per_install_code,
                self.config.max_instructions_per_install_code_slice,
            );
            let instructions_before = round_limits.instructions;
            let (new_state, execute_subnet_message_result_type) =
                self.exec_env.resume_install_code(
                    state,
                    canister_id,
                    instruction_limits,
                    round_limits,
                    current_round,
                );
            state = new_state;
            ongoing_long_install_code |= state
                .canister_state(canister_id)
                .is_some_and(|canister| canister.has_paused_install_code());

            let round_instructions_executed =
                as_num_instructions(instructions_before.saturating_sub(&round_limits.instructions));

            let messages = match execute_subnet_message_result_type {
                ExecuteSubnetMessageResultType::Finished => NumMessages::new(1),
                ExecuteSubnetMessageResultType::Processing => NumMessages::new(0),
                ExecuteSubnetMessageResultType::Paused => NumMessages::new(0),
            };
            measurement_scope.add(round_instructions_executed, NumSlices::new(1), messages);

            // Break when round limits are reached or found a canister
            // that has a long install code message in progress.
            if round_limits.instructions_reached() || ongoing_long_install_code {
                break;
            }
        }
        state
    }

    /// Drains the subnet queues, executing all messages not blocked by long executions.
    fn drain_subnet_queues(
        &self,
        mut state: ReplicatedState,
        csprng: &mut Csprng,
        current_round: ExecutionRound,
        round_limits: &mut RoundLimits,
        measurement_scope: &MeasurementScope,
        registry_settings: &RegistryExecutionSettings,
        replica_version: &ReplicaVersion,
        chain_key_data: &ChainKeyData,
    ) -> ReplicatedState {
        let mut ongoing_long_install_code = state
            .hot_canisters_iter()
            .any(|canister| canister.has_long_install_code());

        loop {
            let mut available_subnet_messages = false;
            let mut loop_detector = state.subnet_queues_loop_detector();
            while let Some(msg) = state.peek_subnet_input() {
                if can_execute_subnet_msg(
                    &msg,
                    ongoing_long_install_code,
                    state.canister_states(),
                    round_limits,
                ) {
                    available_subnet_messages = true;
                    break;
                }
                state.skip_subnet_input(&mut loop_detector);
                if loop_detector.detected_loop(state.subnet_queues()) {
                    break;
                }
            }

            if !available_subnet_messages {
                break;
            }
            if let Some(msg) = state.pop_subnet_input() {
                let (new_state, execute_subnet_message_result_type) = self.execute_subnet_message(
                    msg,
                    state,
                    csprng,
                    current_round,
                    round_limits,
                    registry_settings,
                    replica_version,
                    measurement_scope,
                    chain_key_data,
                );
                state = new_state;

                // The following condition is satisfied if the message execution is a paused install code
                // which is an ongoing long install code.
                // Conceptually, we want to check if `canister.has_paused_install_code()` (see `SchedulerImpl::advance_long_running_install_code`),
                // but here we cannot easily access `CanisterState` so we derive if the canister
                // has a paused install code from the result of the message execution.
                if let ExecuteSubnetMessageResultType::Paused = execute_subnet_message_result_type {
                    ongoing_long_install_code = true;
                }
            }
        }
        state
    }

    /// Invokes `ExecutionEnvironment` to execute a subnet message.
    fn execute_subnet_message(
        &self,
        msg: SubnetMessage,
        state: ReplicatedState,
        csprng: &mut Csprng,
        current_round: ExecutionRound,
        round_limits: &mut RoundLimits,
        registry_settings: &RegistryExecutionSettings,
        replica_version: &ReplicaVersion,
        measurement_scope: &MeasurementScope,
        chain_key_data: &ChainKeyData,
    ) -> (ReplicatedState, ExecuteSubnetMessageResultType) {
        let instruction_limits = get_instruction_limits_for_subnet_message(&self.config, &msg);

        let instructions_before = round_limits.instructions;
        let (new_state, execute_subnet_message_result_type) = self.exec_env.execute_subnet_message(
            msg,
            state,
            instruction_limits,
            csprng,
            chain_key_data,
            replica_version,
            registry_settings,
            current_round,
            round_limits,
        );
        let round_instructions_executed =
            as_num_instructions(instructions_before.saturating_sub(&round_limits.instructions));
        let messages = match execute_subnet_message_result_type {
            ExecuteSubnetMessageResultType::Finished => NumMessages::new(1),
            ExecuteSubnetMessageResultType::Processing => NumMessages::new(0),
            ExecuteSubnetMessageResultType::Paused => NumMessages::new(0),
        };
        measurement_scope.add(round_instructions_executed, NumSlices::new(1), messages);
        (new_state, execute_subnet_message_result_type)
    }

    /// Enqueues `Heartbeat` and `GlobalTimer` tasks to be executed prior to
    /// processing any canister input messages. Invoked in the first inner round
    /// iteration.
    ///
    /// Returns the IDs of all canisters that actually had a `Heartbeat` and/or
    /// `GlobalTimer` task enqueued.
    fn add_heartbeat_and_global_timer_tasks(
        &self,
        state: &mut ReplicatedState,
    ) -> BTreeSet<CanisterId> {
        let mut heartbeat_and_timer_canisters = BTreeSet::new();
        let now = state.time();
        let subnet_cycles_config = state.get_own_subnet_cycles_config();

        for canister in state.hot_canisters_iter_mut() {
            // Add `Heartbeat` or `GlobalTimer` for running canisters only.
            match canister.system_state.status() {
                CanisterStatusType::Running => {}
                CanisterStatusType::Stopping | CanisterStatusType::Stopped => {
                    continue;
                }
            }

            let has_heartbeat = has_heartbeat(canister);
            let has_active_timer = has_active_timer(canister, now);
            if !has_heartbeat && !has_active_timer {
                // No heartbeat and no active global timer.
                continue;
            }

            // Skip canisters with pending long execution or install code.
            if canister.has_long_execution_or_install_code() {
                continue;
            }
            // Skip canisters that don't have enough cycles to execute a heartbeat/timer.
            if self
                .cycles_account_manager
                .can_prepay_execution_cycles(
                    canister,
                    self.config.max_instructions_per_message,
                    subnet_cycles_config,
                )
                .is_err()
            {
                continue;
            }

            let canister = Arc::make_mut(canister);
            maybe_add_heartbeat_or_global_timer_tasks(
                canister,
                has_heartbeat,
                has_active_timer,
                &mut heartbeat_and_timer_canisters,
            );
        }
        heartbeat_and_timer_canisters
    }

    /// Performs multiple iterations of canister execution until the instruction
    /// limit per round is reached or the canisters become idle. The canisters
    /// are executed in parallel using the thread pool.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn inner_round<'a>(
        &'a self,
        mut state: ReplicatedState,
        current_round: ExecutionRound,
        registry_settings: &RegistryExecutionSettings,
        replica_version: &ReplicaVersion,
        chain_key_data: &ChainKeyData,
        round_schedule: &mut RoundSchedule,
        csprng: &mut Csprng,
        canister_ingress_latencies: &mut CanisterIngressQueueLatencies,
        scheduler_round_limits: &mut SchedulerRoundLimits,
        root_measurement_scope: &MeasurementScope<'a>,
        round_log: &ReplicaLogger,
    ) -> ReplicatedState {
        let subnet_cycles_config = state.get_own_subnet_cycles_config();
        let measurement_scope =
            MeasurementScope::nested(&self.metrics.round_inner, root_measurement_scope);

        let mut is_first_iteration = true;
        let mut total_heap_delta = NumBytes::new(0);
        let mut heartbeat_and_timer_canisters = BTreeSet::new();

        // Start iteration loop:
        //      - Execute subnet messages.
        //      - Execute heartbeat and global timer tasks.
        //      - Execute canisters input messages in parallel.
        //      - Update the ingress history with the resulting ingress statuses.
        //      - Induct messages on the same subnet.
        let mut state = loop {
            // In every iteration after the first, recompute the subnet available
            // memory from the state.
            //
            // The memory consumed by the previous iteration's parallel execution
            // threads is not subtracted from `scheduler_round_limits` (see
            // `execute_canisters_in_inner_round()`), so this recomputation is what
            // brings the subnet available memory back in sync with the state.
            if !is_first_iteration {
                scheduler_round_limits.subnet_available_memory =
                    self.exec_env.scaled_subnet_available_memory(&state);
            }

            // Execute subnet messages.
            // If new messages are inducted into the subnet input queues,
            // they are processed until the subnet messages' instruction limit is reached.
            {
                let subnet_measurement_scope = MeasurementScope::nested(
                    &self.metrics.round_inner_subnet_queue,
                    &measurement_scope,
                );

                // TODO(EXC-1517): Improve inner loop preparation.
                let mut subnet_round_limits = scheduler_round_limits.subnet_round_limits();
                state = self.drain_subnet_queues(
                    state,
                    csprng,
                    current_round,
                    &mut subnet_round_limits,
                    &subnet_measurement_scope,
                    registry_settings,
                    replica_version,
                    chain_key_data,
                );
                scheduler_round_limits.update_subnet_round_limits(&subnet_round_limits);
            }

            // A cooling down subnet only drains its subnet queues: it executes no
            // canister messages and no canister tasks, i.e. neither `Heartbeat` and
            // `GlobalTimer` (which are not even enqueued, as they are enqueued right
            // below) nor the on-low-wasm-memory hook (which, unlike the former two, is
            // a persistent part of the canister's task queue and is thus simply left
            // there until the subnet stops cooling down).
            //
            // It follows that a cooling down subnet also has no messages to induct on
            // the same subnet.
            if state.metadata.is_cooling_down() {
                self.metrics
                    .round_skipped_canister_execution_due_to_cooling_down
                    .inc();
                break state;
            }

            let mut round_limits = scheduler_round_limits.canister_round_limits();
            if round_limits.instructions_reached() {
                self.metrics
                    .inner_round_loop_consumed_max_instructions
                    .inc();
                break state;
            }

            // Add `Heartbeat` and `GlobalTimer` tasks to be executed before input messages.
            if is_first_iteration {
                let _timer = self
                    .metrics
                    .round_inner_heartbeat_overhead_duration
                    .start_timer();

                heartbeat_and_timer_canisters =
                    self.add_heartbeat_and_global_timer_tasks(&mut state);
            }

            let measurement_scope =
                MeasurementScope::nested(&self.metrics.round_inner_iteration, &measurement_scope);

            // Scheduling.
            let scheduling_timer = self.metrics.round_inner_iteration_scheduling.start_timer();
            let iteration_schedule = round_schedule.start_iteration(
                &mut state,
                is_first_iteration,
                &self.metrics,
                round_log,
            );
            if iteration_schedule.is_empty() {
                break state;
            }
            drop(scheduling_timer);

            let preparation_timer = self.metrics.round_inner_iteration_prep.start_timer();
            let canisters = state.take_canister_states();
            let (active_canisters_partitioned_by_cores, inactive_canisters) =
                iteration_schedule.partition_canisters_to_cores(canisters);
            drop(preparation_timer);

            let execution_timer = self.metrics.round_inner_iteration_exe.start_timer();
            let instructions_before = round_limits.instructions;
            let IterationResult {
                canisters: active_canisters,
                executed_canisters,
                canisters_with_completed_messages,
                canisters_with_zero_instruction_executions,
                ingress_results: iteration_ingress_execution_results,
                heap_delta,
            } = self.execute_canisters_in_inner_round(
                active_canisters_partitioned_by_cores,
                current_round,
                state.time(),
                Arc::clone(&state.metadata.network_topology),
                subnet_cycles_config,
                &mut round_limits,
                state.resource_limits(),
                &measurement_scope,
            );
            let instructions_consumed =
                instructions_before.saturating_sub(&round_limits.instructions);
            drop(execution_timer);

            let finalization_timer = self.metrics.round_inner_iteration_fin.start_timer();
            total_heap_delta += heap_delta;
            state.metadata.heap_delta_estimate += heap_delta;

            // Put back the executed canisters. Since most canisters have no messages to
            // execute, this is likely to be more efficient than rebuilding from scratch:
            let mut canisters = inactive_canisters;
            for canister in active_canisters {
                canisters.insert(canister);
            }
            state.put_canister_states(canisters);

            // Write the ingress statuses produced by this iteration's canister
            // executions to the ingress history right away, i.e., before the next
            // iteration's subnet messages are executed. Subnet messages update the
            // ingress history directly, so deferring these updates to
            // the end of the round would apply them out of order.
            for (message_id, status) in iteration_ingress_execution_results {
                let old_status = self.ingress_history_writer.set_status(
                    &mut state,
                    message_id,
                    status,
                    current_round,
                );
                canister_ingress_latencies.on_ingress_status_changed(&old_status);
            }

            round_schedule.end_iteration(
                &mut state,
                &executed_canisters,
                &canisters_with_completed_messages,
                &canisters_with_zero_instruction_executions,
                current_round,
            );

            round_limits.deduct_instructions(as_round_instructions(
                self.config
                    .instruction_overhead_per_canister_for_finalization
                    * state.num_canisters() as u64,
            ));
            scheduler_round_limits.update_canister_round_limits(&round_limits);
            debug_assert_le!(
                scheduler_round_limits.subnet_available_callbacks,
                self.exec_env.subnet_available_callbacks(&state),
                "`subnet_available_callbacks` is a lower bound estimate for the number of available callbacks"
            );

            // Stop iterating if no work was done (no instructions consumed and no system
            // generated reject responses produced).
            if instructions_consumed.get() == 0
                && canisters_with_zero_instruction_executions.is_empty()
            {
                break state;
            }
            self.metrics
                .inner_loop_processed_non_zero_inputs_count
                .inc();

            if total_heap_delta >= self.config.max_heap_delta_per_iteration {
                break state;
            }
            {
                let _induction_timer = self.metrics.round_inner_iteration_fin_induct.start_timer();
                self.induct_messages_on_same_subnet(&mut state);
            }

            is_first_iteration = false;
            drop(finalization_timer);
        }; // end iteration loop.

        {
            let _timer = self
                .metrics
                .round_inner_heartbeat_overhead_duration
                .start_timer();

            // Remove all remaining `Heartbeat` and `GlobalTimer` tasks
            // because they will be added again in the next round.
            for canister_id in &heartbeat_and_timer_canisters {
                // It's OK to indiscriminately `make_mut()` here because we've already mutated
                // this canister state this round.
                let Some(canister) = state.canister_state_make_mut(canister_id) else {
                    continue;
                };
                canister
                    .system_state
                    .task_queue
                    .remove_heartbeat_and_global_timer();
            }
        }

        state
    }

    /// Executes canisters in parallel using the thread pool.
    ///
    /// Invoked in each iteration of `inner_round`. `canisters_by_thread` are the
    /// prioritized canisters to be executed by each thread.
    ///
    /// Returns the updated canister states, executed / completed message / low
    /// cycle balance canisters, ingress results and produced heap delta.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn execute_canisters_in_inner_round(
        &self,
        canisters_by_thread: Vec<Vec<Arc<CanisterState>>>,
        round_id: ExecutionRound,
        time: Time,
        network_topology: Arc<NetworkTopology>,
        subnet_cycles_config: CyclesAccountManagerSubnetConfig,
        round_limits: &mut RoundLimits,
        resource_limits: ResourceLimits,
        measurement_scope: &MeasurementScope,
    ) -> IterationResult {
        let thread_pool = &mut self.thread_pool.borrow_mut();
        let exec_env = self.exec_env.as_ref();

        // If there are no more instructions left, then skip execution and
        // return unchanged canisters.
        if round_limits.instructions_reached() {
            return IterationResult {
                canisters: canisters_by_thread.into_iter().flatten().collect(),
                executed_canisters: BTreeSet::new(),
                canisters_with_completed_messages: BTreeSet::new(),
                canisters_with_zero_instruction_executions: BTreeSet::new(),
                ingress_results: vec![],
                heap_delta: NumBytes::new(0),
            };
        }

        // Reserve the space for holding the result of each execution thread.
        let mut results_by_thread: Vec<ExecutionThreadResult> = canisters_by_thread
            .iter()
            .map(|_| Default::default())
            .collect();

        // Run canisters in parallel. The results will be stored in `results_by_thread`.
        let round_limits_per_thread = round_limits.clone();
        thread_pool.scoped(|scope| {
            // Zip together the input and the output of each thread.
            // The input is a vector of canisters.
            // The output is a reference to the corresponding item in `results_by_thread`.
            let execution_data_by_thread = canisters_by_thread
                .into_iter()
                .zip(results_by_thread.iter_mut());

            // Start execution of the canisters on each thread.
            for (canisters, result) in execution_data_by_thread {
                let network_topology = Arc::clone(&network_topology);
                let metrics = Arc::clone(&self.metrics);
                let logger = new_logger!(self.log; messaging.round => round_id.get());
                let rate_limiting_of_heap_delta = self.rate_limiting_of_heap_delta;
                let round_limits = round_limits_per_thread.clone();
                let config = &self.config;
                scope.execute(move || {
                    *result = execute_canisters_on_thread(
                        canisters,
                        exec_env,
                        config,
                        round_id,
                        time,
                        network_topology,
                        rate_limiting_of_heap_delta,
                        subnet_cycles_config,
                        round_limits,
                        resource_limits,
                        metrics,
                        logger,
                    );
                });
            }
        });

        // At this point all threads completed and stored their results.
        // Aggregate `results_by_thread` to get the result of this function.
        let mut canisters = Vec::new();
        let mut executed_canisters = BTreeSet::new();
        let mut canisters_with_completed_messages = BTreeSet::new();
        let mut canisters_with_zero_instruction_executions = BTreeSet::new();
        let mut ingress_results = Vec::new();
        let mut max_instructions_executed_per_thread = NumInstructions::new(0);
        let mut heap_delta = NumBytes::new(0);
        let mut callbacks_created = 0;
        for mut result in results_by_thread.into_iter() {
            canisters.append(&mut result.canisters);
            executed_canisters.extend(result.executed_canisters);
            canisters_with_completed_messages.extend(result.canisters_with_completed_messages);
            canisters_with_zero_instruction_executions
                .extend(result.canisters_with_zero_instruction_executions);
            ingress_results.append(&mut result.ingress_results);
            let instructions_executed = as_num_instructions(
                round_limits_per_thread
                    .instructions
                    .saturating_sub(&result.round_limits.instructions),
            );
            max_instructions_executed_per_thread =
                max_instructions_executed_per_thread.max(instructions_executed);

            let divisor = self.config.max_instructions_per_slice.get();
            debug_assert_ne!(divisor, 0, "prevent divide by zero panic");
            if divisor > 0 {
                let value = instructions_executed.get() as f64 / divisor as f64;
                self.metrics.compute_utilization_per_core.observe(value);
            }

            // Propagate the metrics from `execution_round_inner_iteration_thread`
            // to `execution_round_inner_iteration`.
            measurement_scope.add(
                instructions_executed,
                result.slices_executed,
                result.messages_executed,
            );
            heap_delta += result.heap_delta;

            debug_assert_ge!(
                round_limits_per_thread.subnet_available_callbacks,
                result.round_limits.subnet_available_callbacks,
            );
            callbacks_created += round_limits_per_thread.subnet_available_callbacks
                - result.round_limits.subnet_available_callbacks;
        }

        // Reduce the instruction limit by the maximum number of instructions executed
        // by any thread.
        round_limits
            .deduct_instructions(as_round_instructions(max_instructions_executed_per_thread));
        // Deduct all created callbacks from the available callbacks limit. This is a
        // pessimistic estimate, as it ignores any closed callbacks.
        round_limits.subnet_available_callbacks -= callbacks_created;
        // The memory consumed by the threads is not deducted from
        // `subnet_available_memory`; it is recomputed from the state at the very
        // beginning of the next iteration instead (see `inner_round()`).

        IterationResult {
            canisters,
            executed_canisters,
            canisters_with_completed_messages,
            canisters_with_zero_instruction_executions,
            ingress_results,
            heap_delta,
        }
    }

    fn purge_expired_ingress_messages(
        &self,
        state: &mut ReplicatedState,
        canister_ingress_latencies: &mut CanisterIngressQueueLatencies,
        current_round: ExecutionRound,
    ) {
        let current_time = state.time();
        let not_expired = |ingress: &Ingress| ingress.expiry_time >= current_time;
        let mut expired_ingress_messages = state.subnet_queues_retain_ingress_messages(not_expired);
        for canister in state.hot_canisters_iter_mut() {
            if !canister.system_state.all_ingress_messages(not_expired) {
                let canister = Arc::make_mut(canister);
                expired_ingress_messages
                    .extend(canister.system_state.retain_ingress_messages(not_expired));
            }
        }
        self.metrics
            .expired_ingress_messages_count
            .inc_by(expired_ingress_messages.len() as u64);
        for ingress in expired_ingress_messages.iter() {
            let error = UserError::new(
                ErrorCode::IngressMessageTimeout,
                format!(
                    "Ingress message {} timed out waiting to start executing.",
                    ingress.message_id
                ),
            );
            let old_status = self.ingress_history_writer.set_status(
                state,
                ingress.message_id.clone(),
                IngressStatus::Known {
                    receiver: ingress.receiver.get(),
                    user_id: ingress.source,
                    time: current_time,
                    state: IngressState::Failed(error),
                },
                current_round,
            );
            canister_ingress_latencies.on_ingress_status_changed(&old_status);
        }
    }

    /// Charge canisters for their resource allocation and usage. Canisters
    /// that cannot pay are uninstalled.
    ///
    /// This function is expected to be called at the end of a round and
    /// particularly after paused executions were aborted on checkpoint rounds.
    fn charge_canisters_for_resource_allocation_and_usage(
        &self,
        state: &mut ReplicatedState,
        current_round: ExecutionRound,
        current_round_type: ExecutionRoundType,
    ) {
        // Because it is relatively expensive to make every canister mutable just to
        // check whether 10 seconds have passed since it was last charged, only try to
        // charge canisters every 50 rounds and/or on checkpoint rounds.
        //
        // The latter ensures that (because we skip canisters with paused
        // executions), every canister is charged at least once per checkpoint
        // interval.
        if !current_round.get().is_multiple_of(CHARGE_INTERVAL_ROUNDS)
            && current_round_type != ExecutionRoundType::CheckpointRound
        {
            return;
        }

        let cost_schedule = state.get_own_cost_schedule();
        let subnet_cycles_config = state.get_own_subnet_cycles_config();
        let state_time = state.time();
        let threshold_last_allocation_charge = state_time.saturating_sub(
            self.cycles_account_manager
                .duration_between_allocation_charges(),
        );
        let mut all_rejects = Vec::new();
        // The deletions of the snapshots of the canisters uninstalled below, recorded
        // so that their directories are also deleted from the tip. Accumulated here
        // because `state.metadata` is not accessible from within the closure; merged
        // into the state's operations after the loop.
        let mut unflushed_checkpoint_ops = UnflushedCheckpointOps::default();
        // TODO(DSM-103): Charge all canisters every N rounds / seconds (and otherwise
        // do nothing). Ensure that paused execution canisters are charged eventually.
        state.canisters_for_each_mut(|_id, canister| {
            if canister.system_state.time_of_last_allocation_charge
                > threshold_last_allocation_charge
            {
                // Skip charging for the resources in this round because not enough time has passed
                // since the last charge happened.
                return;
            }

            // Postpone charging for resources when a canister has a paused execution
            // to avoid modifying the balance of a canister during an unfinished operation.
            if canister.has_paused_execution_or_install_code() {
                return;
            }

            let canister = Arc::make_mut(canister);
            let duration_since_last_charge =
                canister.duration_since_last_allocation_charge(state_time);
            canister.system_state.time_of_last_allocation_charge = state_time;
            if self
                .cycles_account_manager
                .charge_canister_for_resource_allocation_and_usage(
                    &self.log,
                    canister,
                    duration_since_last_charge,
                    subnet_cycles_config,
                )
                .is_err()
            {
                all_rejects.push(uninstall_canister(
                    &self.log,
                    canister,
                    state_time,
                    Arc::clone(&self.fd_factory),
                ));
                canister.system_state.compute_allocation = ComputeAllocation::zero();
                canister.system_state.memory_allocation = MemoryAllocation::default();
                canister.system_state.clear_canister_history();
                canister.remove_log();
                // Burn the remaining balance of the canister.
                canister
                    .system_state
                    .burn_remaining_balance_for_uninstall(cost_schedule);
                canister
                    .canister_snapshots
                    .delete_snapshots(&mut unflushed_checkpoint_ops);

                info!(
                    self.log,
                    "Uninstalling canister {} because it ran out of cycles",
                    canister.canister_id()
                );
                self.metrics.num_canisters_uninstalled_out_of_cycles.inc();
            }
        });

        state
            .metadata
            .unflushed_checkpoint_ops
            .extend(unflushed_checkpoint_ops);

        // Send rejects to any requests that were forcibly closed while uninstalling.
        for rejects in all_rejects.into_iter() {
            process_responses(
                rejects,
                state,
                Arc::clone(&self.ingress_history_writer),
                self.log.clone(),
                self.exec_env.canister_not_found_error(),
                current_round,
            );
        }
    }

    /// Iterates over all hot canisters on the subnet, checking if a source canister
    /// has output messages for a destination canister on the same subnet and
    /// moving them from the source to the destination canister if the
    /// destination canister has room for them.
    ///
    /// This method only handles messages sent to self and to other canisters.
    /// Messages sent to the subnet are not handled i.e. they take the slow path
    /// through message routing.
    pub fn induct_messages_on_same_subnet(&self, state: &mut ReplicatedState) {
        // Compute subnet available memory *before* taking out the canisters.
        let mut subnet_available_guaranteed_response_memory = self
            .exec_env
            .subnet_available_guaranteed_response_message_memory(state);

        // Get a list of canisters in the map before we iterate over the map.
        // This is because we cannot hold an immutable reference to the map
        // while trying to simultaneously mutate it.
        let canisters_with_outputs: Vec<CanisterId> = state
            .hot_canisters_iter()
            .filter(|canister| canister.has_output())
            .map(|canister| canister.canister_id())
            .collect();

        let mut inducted_messages_to_self = 0;
        let mut inducted_messages_to_others = 0;
        for source_canister_id in canisters_with_outputs {
            // Remove the source canister from the map so that we can
            // `get_mut()` on the map further below for the destination canister.
            // Borrow rules do not allow us to hold multiple mutable references.
            let mut source_canister_arc = match state.take_canister_state(&source_canister_id) {
                None => fatal!(
                    self.log,
                    "Should be guaranteed that the canister exists in the map."
                ),
                Some(canister) => canister,
            };
            // TODO(DSM-102): Consider checking whether the canister has output messages for
            // local canisters before calling `make_mut()`.
            let source_canister = Arc::make_mut(&mut source_canister_arc);

            let messages_before_induction = source_canister
                .system_state
                .queues()
                .output_queues_message_count();
            source_canister.induct_messages_to_self(
                &mut subnet_available_guaranteed_response_memory,
                state.metadata.own_subnet_type,
            );
            let messages_after_induction = source_canister
                .system_state
                .queues()
                .output_queues_message_count();
            inducted_messages_to_self +=
                messages_before_induction.saturating_sub(messages_after_induction);

            let messages_before_induction = source_canister
                .system_state
                .queues()
                .output_queues_message_count();
            source_canister
                .system_state
                .output_queues_for_each(|canister_id, msg| {
                    let own_subnet_type = state.metadata.own_subnet_type;
                    match state.canister_state_make_mut(canister_id) {
                        Some(dest_canister) => dest_canister
                            .push_input(
                                (*msg).clone(),
                                &mut subnet_available_guaranteed_response_memory,
                                own_subnet_type,
                                InputQueueType::LocalSubnet,
                            )
                            .map(|_| ())
                            .map_err(|(err, msg)| {
                                error!(
                                    self.log,
                                    "Inducting {:?} on same subnet failed with error '{}'.",
                                    &msg,
                                    &err
                                );
                            }),
                        None => Err(()),
                    }
                });
            let messages_after_induction = source_canister
                .system_state
                .queues()
                .output_queues_message_count();
            inducted_messages_to_others +=
                messages_before_induction.saturating_sub(messages_after_induction);
            state.put_canister_state(source_canister_arc);
        }

        self.metrics
            .inducted_messages
            .with_label_values(&["self"])
            .inc_by(inducted_messages_to_self as u64);
        self.metrics
            .inducted_messages
            .with_label_values(&["others"])
            .inc_by(inducted_messages_to_others as u64);
    }

    /// Iterates through the provided canisters and checks if the invariants are still valid.
    ///
    /// Returns `true` if all canisters are valid, `false` otherwise.
    fn check_canister_invariants(
        &self,
        round_log: &ReplicaLogger,
        current_round: &ExecutionRound,
        state: &ReplicatedState,
        canister_ids: &BTreeSet<CanisterId>,
    ) -> bool {
        for canister_id in canister_ids {
            let canister = state.canister_state(canister_id).unwrap();

            if let Err(err) = canister.check_invariants(&self.hypervisor_config) {
                let msg = format!(
                    "{}: At Round {} @ time {}, canister {} has invalid state after execution. Invariant check failed with err: {}",
                    CANISTER_INVARIANT_BROKEN,
                    current_round,
                    state.time(),
                    canister_id,
                    err
                );

                // Crash in debug mode if any invariant fails.
                debug_assert!(false, "{}", msg);

                self.metrics.canister_invariants.inc();
                warn!(round_log, "{}", msg);
                return false;
            }
        }
        true
    }

    /// Aborts paused execution above `max_paused_executions` based on scheduler priority.
    fn abort_paused_executions_above_limit(&self, state: &mut ReplicatedState) {
        // TODO(DSM-103): Have RoundSchedule return an iterator over prioritized paused executions.
        let cost_schedule = state.get_own_cost_schedule();
        let (canister_states, subnet_schedule) = state.canisters_and_schedule_mut();
        let mut paused_round_states = canister_states
            .hot_iter()
            .filter_map(|(canister_id, canister)| {
                if canister.has_paused_execution() {
                    let canister_priority = subnet_schedule.get(canister_id);
                    Some(CanisterRoundState::new(canister, canister_priority))
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        paused_round_states.sort();

        paused_round_states
            .iter()
            .skip(self.config.max_paused_executions)
            .for_each(|rs| {
                let canister = canister_states.get_mut(&rs.canister_id()).unwrap();
                abort_canister(
                    canister,
                    subnet_schedule,
                    &self.exec_env,
                    cost_schedule,
                    &self.log,
                );
            });
    }

    /// Code that must be executed unconditionally after each round.
    ///
    /// NOTE: This is also called by `checkpoint_round_with_no_execution()`, so it
    /// must be safe to call even when no execution has taken place.
    //
    // TODO(DSM-103): Consider only aborting actually scheduled canisters.
    fn finish_round(&self, state: &mut ReplicatedState, current_round_type: ExecutionRoundType) {
        let cost_schedule = state.get_own_cost_schedule();
        match current_round_type {
            ExecutionRoundType::CheckpointRound => {
                state.metadata.heap_delta_estimate = NumBytes::new(0);
                state.metadata.heap_delta_debt = NumBytes::new(0);
                // The set of compiled Wasms must be cleared when taking a
                // checkpoint to keep it in sync with the protobuf serialization
                // of `ReplicatedState` which doesn't store this field.
                state.metadata.expected_compiled_wasms = Arc::new(BTreeSet::new());

                // Abort all paused execution before the checkpoint.
                abort_all_paused_executions(state, &self.exec_env, cost_schedule, &self.log);
            }
            ExecutionRoundType::OrdinaryRound => {
                self.abort_paused_executions_above_limit(state);
            }
        }
    }
}

impl Scheduler for SchedulerImpl {
    type State = ReplicatedState;

    fn execute_round(
        &self,
        mut state: ReplicatedState,
        randomness: Randomness,
        chain_key_data: ChainKeyData,
        replica_version: &ReplicaVersion,
        current_round: ExecutionRound,
        round_summary: Option<ExecutionRoundSummary>,
        current_round_type: ExecutionRoundType,
        registry_settings: &RegistryExecutionSettings,
    ) -> ReplicatedState {
        // IMPORTANT!
        // When making changes to this method, please make sure each piece of code is covered by duration metrics.
        // The goal is to ensure that we can track the performance of `execute_round` and its individual components.
        let root_measurement_scope = MeasurementScope::root(&self.metrics.round);
        let heap_delta_estimate_at_round_start = state.metadata.heap_delta_estimate;

        let round_log;
        let mut csprng;
        let end_window_budget;
        let long_running_canisters: Vec<_>;
        let mut canister_ingress_latencies = CanisterIngressQueueLatencies::new(
            state.time(),
            self.metrics.canister_ingress_queue_latencies.clone(),
        );

        // Round preparation.
        let mut scheduler_round_limits = {
            let _timer = self.metrics.round_preparation_duration.start_timer();

            round_log = new_logger!(self.log; messaging.round => current_round.get());
            debug!(
                round_log,
                "Executing Round {} @ time {}.  Current heap delta size {}.",
                current_round,
                state.time(),
                state.metadata.heap_delta_estimate,
            );
            self.metrics.execute_round_called.inc();

            long_running_canisters = state
                .canister_states()
                .hot_iter()
                .filter_map(|(canister_id, canister)| {
                    if canister.has_long_execution_or_install_code() {
                        Some(*canister_id)
                    } else {
                        None
                    }
                })
                .collect();

            // Check if any of the long-running canisters has a paused
            // execution. Note that a long-running canister has either
            // a paused execution or an aborted execution.
            let has_any_paused_execution = long_running_canisters.iter().any(|canister_id| {
                state
                    .canister_state(canister_id)
                    .map(|canister| canister.has_paused_execution_or_install_code())
                    .unwrap_or(false)
            });
            if !has_any_paused_execution {
                // It is possible that the replica has abandoned the replicated
                // state with paused executions and switched to a new replicated
                // state that was obtained via the state sync.
                // In such a case we need to abort all paused executions to avoid
                // deadlocking the round execution.
                self.exec_env.abandon_paused_executions();
            }

            {
                let _timer = self.metrics.round_preparation_ingress.start_timer();
                self.purge_expired_ingress_messages(
                    &mut state,
                    &mut canister_ingress_latencies,
                    current_round,
                );
            }

            // In the future, subnet messages might be executed in threads. In
            // that case each thread will need its own Csprng instance which
            // is initialized with a distinct "ExecutionThread". Otherwise,
            // two Csprng instances that are initialized with the same Randomness
            // and ExecutionThread would reveal the same bytes and break the
            // guarantees that we provide for raw_rand method of the virtual canister.
            //
            // Currently subnet messages are still executed in a single thread so
            // passing the number of scheduler cores is ok. It would need to be
            // updated in case the execution of subnet messages is running across
            // many threads to ensure a unique execution thread id.
            csprng = Csprng::from_randomness_and_purpose(
                &randomness,
                &ExecutionThread(self.config.scheduler_cores as u32),
            );

            // TODO(EXC-1124): Re-enable once the cycle balance check is fixed.
            // for canister in state.canisters_iter() {
            //     cycles_in_sum += canister.system_state.balance();
            //     cycles_in_sum += canister.system_state.queues().input_queue_cycles();
            // }

            // Set the round limits used when executing canister messages.
            //
            // The round will stop as soon as the counter reaches zero.
            // We can compute the initial value `X` of the counter based on:
            // - `R = max_instructions_per_round`,
            // - `S = max(max_instructions_per_slice, max_instructions_per_install_code_slice)`.
            // In the worst case, we start a new Wasm execution when then counter
            // reaches 1 and the execution uses the maximum `S` instructions. After
            // the execution the counter will be set to `1 - S`.
            //
            // We want the total number executed instructions to not exceed `R`,
            // which gives us: `X - (1 - S) <= R` or `X <= R - S + 1`.
            let max_instructions_per_slice = std::cmp::max(
                self.config.max_instructions_per_slice,
                self.config.max_instructions_per_install_code_slice,
            );
            let round_instructions = as_round_instructions(self.config.max_instructions_per_round)
                - as_round_instructions(max_instructions_per_slice)
                + RoundInstructions::new(1);

            SchedulerRoundLimits {
                instructions: round_instructions,
                subnet_instructions: as_round_instructions(
                    self.config.max_instructions_per_round / SUBNET_MESSAGES_LIMIT_FRACTION,
                ),
                subnet_available_memory: self.exec_env.scaled_subnet_available_memory(&state),
                subnet_available_callbacks: self.exec_env.subnet_available_callbacks(&state),
                compute_allocation_used: state.total_compute_allocation(),
                subnet_memory_reservation: self.exec_env.scaled_subnet_memory_reservation(),
            }
        };

        // Execute subnet messages.
        {
            // Drain the consensus queue.
            let measurement_scope = MeasurementScope::nested(
                &self.metrics.round_consensus_queue,
                &root_measurement_scope,
            );
            let mut subnet_round_limits = scheduler_round_limits.subnet_round_limits();

            // The consensus queue has to be emptied in each round, so we process
            // it fully without applying the per-round instruction limit.
            // For now, we assume all subnet messages need the entire replicated
            // state. That can be changed in the future as we optimize scheduling.
            while let Some(response) = state.consensus_queue.pop() {
                let (new_state, _) = self.execute_subnet_message(
                    // Wrap the callback ID and payload into a Response, to make it easier for
                    // `execute_subnet_message()` to deal with. All other fields will be ignored by
                    // `execute_subnet_message()`.
                    SubnetMessage::Response(
                        Response {
                            originator: CanisterId::ic_00(),
                            respondent: CanisterId::ic_00(),
                            originator_reply_callback: response.callback,
                            refund: Cycles::zero(),
                            response_payload: response.payload,
                            deadline: NO_DEADLINE,
                        }
                        .into(),
                    ),
                    state,
                    &mut csprng,
                    current_round,
                    &mut subnet_round_limits,
                    registry_settings,
                    replica_version,
                    &measurement_scope,
                    &chain_key_data,
                );
                state = new_state;
            }
            scheduler_round_limits.update_subnet_round_limits(&subnet_round_limits);

            // Throughout a checkpoint interval, the heap delta limit increases from zero
            // up to the heap delta capacity (see `scheduled_heap_delta_limit`).
            let subnet_heap_delta_capacity =
                subnet_heap_delta_capacity(&self.config, state.resource_limits());
            let scheduled_heap_delta_limit = scheduled_heap_delta_limit(
                current_round,
                round_summary.clone(),
                subnet_heap_delta_capacity,
            );
            // In the last rounds before the checkpoint, each round also has its own
            // budget (see `end_window_heap_delta_budget`).
            end_window_budget = end_window_heap_delta_budget(
                current_round,
                round_summary,
                subnet_heap_delta_capacity,
            );
            let over_scheduled_limit =
                state.metadata.heap_delta_estimate > scheduled_heap_delta_limit;
            let in_heap_delta_debt =
                end_window_budget.is_some_and(|budget| state.metadata.heap_delta_debt >= budget);
            if over_scheduled_limit || in_heap_delta_debt {
                if over_scheduled_limit {
                    warn!(
                        round_log,
                        "At Round {} @ time {}, current heap delta estimate {} \
                            exceeds scheduled limit {} out of {}, so not executing any messages.",
                        current_round,
                        state.time(),
                        state.metadata.heap_delta_estimate,
                        scheduled_heap_delta_limit,
                        subnet_heap_delta_capacity,
                    );
                    self.metrics
                        .round_skipped_due_to_current_heap_delta_above_limit
                        .inc();
                } else {
                    warn!(
                        round_log,
                        "At Round {} @ time {}, heap delta debt {} uses up the round's budget {} \
                            before the checkpoint, so not executing any messages.",
                        current_round,
                        state.time(),
                        state.metadata.heap_delta_debt,
                        end_window_budget.unwrap_or_default(),
                    );
                    self.metrics.round_skipped_due_to_heap_delta_debt.inc();
                }
                // A skipped round's budget pays back the debt.
                if let Some(budget) = end_window_budget {
                    state.metadata.heap_delta_debt = NumBytes::new(
                        state
                            .metadata
                            .heap_delta_debt
                            .get()
                            .saturating_sub(budget.get()),
                    );
                }
                self.finish_round(&mut state, current_round_type);
                // The nested scope propagates into the root only on drop, so the root
                // total is short by whatever was drained above until it is gone — and
                // would silently stay so if anything ever cloned it.
                drop(measurement_scope);
                accumulate_round_subnet_metrics(&mut state, &root_measurement_scope);
                return state;
            }
        }

        // Execute postponed `raw_rand` subnet messages.
        {
            // Drain the queue holding postponed `raw_rand`` queue.
            let measurement_scope = MeasurementScope::nested(
                &self.metrics.round_postponed_raw_rand_queue,
                &root_measurement_scope,
            );
            let mut subnet_round_limits = scheduler_round_limits.subnet_round_limits();

            // Each round, we check for any postponed `raw_rand` requests.
            // If found, they are processed immediately. Raw rand is not
            // consuming instructions, so all existing raw_rand requests
            // will be processed.
            while let Some(raw_rand_context) = state
                .metadata
                .subnet_call_context_manager
                .raw_rand_contexts
                .pop_front()
            {
                debug_assert_lt!(raw_rand_context.execution_round_id, current_round);
                let (new_state, _) = self.execute_subnet_message(
                    SubnetMessage::Request(raw_rand_context.request.into()),
                    state,
                    &mut csprng,
                    current_round,
                    &mut subnet_round_limits,
                    registry_settings,
                    replica_version,
                    &measurement_scope,
                    &chain_key_data,
                );
                state = new_state;
            }
            scheduler_round_limits.update_subnet_round_limits(&subnet_round_limits);
        }

        // Subnet queues: execute long running install code call if present.
        {
            let measurement_scope = MeasurementScope::nested(
                &self.metrics.round_advance_long_install_code,
                &root_measurement_scope,
            );

            let mut subnet_round_limits = scheduler_round_limits.subnet_round_limits();
            state = self.advance_long_running_install_code(
                state,
                &mut subnet_round_limits,
                &long_running_canisters,
                &measurement_scope,
                current_round,
            );

            scheduler_round_limits.update_subnet_round_limits(&subnet_round_limits);
        }

        // TODO(DSM-103): Consider routing messages from subnet output queues to local canisters.

        // Inner round.
        let mut round_schedule = RoundSchedule::new(
            self.config.scheduler_cores,
            self.config.heap_delta_rate_limit,
            self.rate_limiting_of_heap_delta,
            self.config.install_code_rate_limit,
            self.rate_limiting_of_instructions,
        );
        let mut state = self.inner_round(
            state,
            current_round,
            registry_settings,
            replica_version,
            &chain_key_data,
            &mut round_schedule,
            &mut csprng,
            &mut canister_ingress_latencies,
            &mut scheduler_round_limits,
            &root_measurement_scope,
            &round_log,
        );

        // Drop canisters that were deleted during the round (e.g. by a `delete_canister`
        // subnet message) from the round schedule. Beyond this point it is safe to assume
        // that the round schedule only refers to existing canisters.
        round_schedule.retain_existing_canisters(&state);

        // Update [`SignWithThresholdContext`]s by assigning randomness and matching pre-signatures.
        {
            let _timer = self
                .metrics
                .round_update_signature_request_contexts_duration
                .start_timer();

            let subnet_call_context_manager = &mut state.metadata.subnet_call_context_manager;
            let contexts = subnet_call_context_manager
                .sign_with_threshold_contexts
                .values_mut()
                .collect();
            let pre_signature_stashes = &mut subnet_call_context_manager.pre_signature_stashes;

            update_signature_request_contexts(
                current_round,
                chain_key_data.idkg_pre_signatures,
                contexts,
                pre_signature_stashes,
                &mut csprng,
                registry_settings,
                self.metrics.as_ref(),
                &round_log,
            );
        }

        // Finalization.
        let mut final_state;
        {
            let _timer = self.metrics.round_finalization_duration.start_timer();

            // TODO(EXC-1124): Re-enable once the cycle balance check is fixed.
            //
            // for canister in state.canisters_iter() {
            //     cycles_out_sum += canister.system_state.queues().output_queue_cycles();
            // }
            // cycles_out_sum += total_canister_balance;
            //
            // Check that amount of cycles at the beginning of the round (balances and cycles from input messages) is bigger or equal
            // than the amount of cycles at the end of the round (balances and cycles from output messages).
            // if cycles_in_sum < cycles_out_sum {
            //     warn!(
            //         round_log,
            //         "At Round {} @ time {}, the resulted state after execution does not hold the in-out cycles invariant: cycles at beginning of round {} were fewer than cycles at end of round {}",
            //         current_round,
            //         state.time(),
            //         cycles_in_sum,
            //         cycles_out_sum,
            //     );
            // }

            // Check that invariants still hold for scheduled canisters after execution.
            self.check_canister_invariants(
                &round_log,
                &current_round,
                &state,
                round_schedule.scheduled_canisters(),
            );

            // NOTE: The logic for deleting canisters assumes that transitioning
            // canisters from `Stopping` to `Stopped` happens at the end of the round
            // as is currently the case. If this logic is moved elsewhere (e.g. at the
            // beginning of the round), then canister deletion logic should be revised.
            {
                let _timer = self.metrics.round_finalization_stop_canisters.start_timer();
                final_state = self
                    .exec_env
                    .process_stopping_canisters(state, current_round);
            }
            {
                let _timer = self.metrics.round_finalization_ingress.start_timer();
                final_state.prune_ingress_history();
            }

            // Update canister priorities.
            {
                let _timer = self.metrics.round_finalization_scheduling.start_timer();
                round_schedule.finish_round(&mut final_state, current_round, &self.metrics);
            }

            // The round's heap delta beyond its budget, if any, becomes a debt for the
            // following rounds (see `end_window_heap_delta_budget`).
            if let Some(budget) = end_window_budget {
                let round_heap_delta = final_state
                    .metadata
                    .heap_delta_estimate
                    .get()
                    .saturating_sub(heap_delta_estimate_at_round_start.get());
                final_state.metadata.heap_delta_debt = NumBytes::new(
                    final_state
                        .metadata
                        .heap_delta_debt
                        .get()
                        .saturating_add(round_heap_delta)
                        .saturating_sub(budget.get()),
                );
            }

            // Abort (some) paused executions.
            self.finish_round(&mut final_state, current_round_type);

            // Charge canisters after (some) paused executions were aborted.
            {
                let _timer = self.metrics.round_finalization_charge.start_timer();
                self.charge_canisters_for_resource_allocation_and_usage(
                    &mut final_state,
                    current_round,
                    current_round_type,
                );
            }

            accumulate_round_subnet_metrics(&mut final_state, &root_measurement_scope);
        }

        final_state
    }

    fn checkpoint_round_with_no_execution(&self, state: &mut ReplicatedState) {
        self.finish_round(state, ExecutionRoundType::CheckpointRound);
    }
}

/// Accumulates the round's totals into the subnet metrics. Both exits of
/// `execute_round` go through here, so a round's work cannot be missed.
fn accumulate_round_subnet_metrics(
    state: &mut ReplicatedState,
    root_measurement_scope: &MeasurementScope,
) {
    let num_canisters = state.canister_states().len() as u64;
    let subnet_metrics = &mut state.metadata.subnet_metrics;
    subnet_metrics.update_transactions_total += root_measurement_scope.messages().get();
    subnet_metrics.round_instructions_total = subnet_metrics
        .round_instructions_total
        .saturating_add(root_measurement_scope.instructions().get());
    subnet_metrics.num_canisters = num_canisters;
}

fn observe_instructions_consumed_per_message(
    canister: &CanisterState,
    consumed_instructions: NumInstructions,
    instruction_limit_per_message: NumInstructions,
    metrics: &SchedulerMetrics,
    logger: &ReplicaLogger,
) {
    metrics
        .instructions_consumed_per_message
        .observe(consumed_instructions.get() as f64);
    if consumed_instructions > instruction_limit_per_message {
        warn!(
            logger,
            "Execution consumed too many instructions: limit={} consumed={}, canister_id={}",
            instruction_limit_per_message,
            consumed_instructions,
            canister.canister_id()
        );
    }
}

/// Holds the results of a single execution thread.
#[derive(Default)]
struct ExecutionThreadResult {
    canisters: Vec<Arc<CanisterState>>,
    /// Canisters that advanced or completed a message execution.
    executed_canisters: BTreeSet<CanisterId>,
    /// Canisters that completed at least one message execution (advancing a long
    /// execution does not count).
    canisters_with_completed_messages: BTreeSet<CanisterId>,
    /// Canisters whose inputs did not result in a Wasm execution (e.g. due to low
    /// cycle balances or missing Wasm module).
    canisters_with_zero_instruction_executions: BTreeSet<CanisterId>,
    ingress_results: Vec<(MessageId, IngressStatus)>,
    slices_executed: NumSlices,
    messages_executed: NumMessages,
    heap_delta: NumBytes,
    round_limits: RoundLimits,
}

/// Holds the results of one scheduler iteration.
struct IterationResult {
    /// Updated canister states.
    canisters: Vec<Arc<CanisterState>>,
    /// Actually executed canisters.
    executed_canisters: BTreeSet<CanisterId>,
    /// Canisters that completed at least one message execution.
    canisters_with_completed_messages: BTreeSet<CanisterId>,
    /// Canisters whose inputs did not result in a Wasm execution (e.g. due to low
    /// cycle balances or missing Wasm module).
    canisters_with_zero_instruction_executions: BTreeSet<CanisterId>,
    /// Ingress results.
    ingress_results: Vec<(MessageId, IngressStatus)>,
    /// Total heap delta produced by execution.
    heap_delta: NumBytes,
}

/// Executes the given canisters one by one. For each canister it
/// - runs the heartbeat or timer handlers of the canister if needed,
/// - executes all messages of the canister.
///
/// The execution stops if `total_instruction_limit` is reached
/// or all canisters are processed.
#[allow(clippy::too_many_arguments)]
fn execute_canisters_on_thread(
    canisters_to_execute: Vec<Arc<CanisterState>>,
    exec_env: &ExecutionEnvironment,
    config: &SchedulerConfig,
    round_id: ExecutionRound,
    time: Time,
    network_topology: Arc<NetworkTopology>,
    rate_limiting_of_heap_delta: FlagStatus,
    subnet_cycles_config: CyclesAccountManagerSubnetConfig,
    mut round_limits: RoundLimits,
    resource_limits: ResourceLimits,
    metrics: Arc<SchedulerMetrics>,
    logger: ReplicaLogger,
) -> ExecutionThreadResult {
    // Since this function runs on a helper thread, we cannot use a nested scope
    // here. Instead, we propagate metrics to the outer scope manually via
    // `ExecutionThreadResult`.
    let measurement_scope =
        MeasurementScope::root(&metrics.round_inner_iteration_thread).dont_record_zeros();
    // These variables accumulate the results and will be returned at the end.
    let mut canisters = vec![];
    let mut executed_canisters = BTreeSet::new();
    let mut canisters_with_completed_messages = BTreeSet::new();
    let mut canisters_with_zero_instruction_executions = BTreeSet::new();
    let mut ingress_results = vec![];
    let mut total_slices_executed = NumSlices::new(0);
    let mut total_messages_executed = NumMessages::new(0);
    let mut total_heap_delta = NumBytes::new(0);

    let instruction_limits = InstructionLimits::new(
        config.max_instructions_per_message,
        config.max_instructions_per_slice,
    );

    for mut canister_arc in canisters_to_execute.into_iter() {
        // If no more instructions are left or if heap delta is already too
        // large, then skip execution of the canister and keep its old state.
        if round_limits.instructions_reached()
            || total_heap_delta >= config.max_heap_delta_per_iteration
        {
            canisters.push(canister_arc);
            continue;
        }

        // Process all messages of the canister until
        // - it has no tasks or input messages to execute
        // - or the canister is blocked by a long-running install code.
        // - or the instruction limit is reached.
        // - or the canister finishes a long execution
        let mut canister = Arc::make_mut(&mut canister_arc);
        let mut total_instructions_used = NumInstructions::new(0);
        loop {
            match canister.next_execution() {
                NextExecution::None | NextExecution::ContinueInstallCode => {
                    break;
                }
                NextExecution::StartNew | NextExecution::ContinueLong => {}
            }

            if round_limits.instructions_reached() {
                canister
                    .system_state
                    .canister_metrics_mut()
                    .observe_interrupted_during_execution();
                break;
            }
            let timer = metrics.msg_execution_duration.start_timer();

            let instructions_before = round_limits.instructions;
            let canister_had_paused_execution = canister.has_paused_execution();
            let ExecuteCanisterResult {
                canister: new_canister,
                instructions_used,
                heap_delta,
                ingress_status,
                description,
            } = execute_canister(
                exec_env,
                canister_arc,
                instruction_limits.clone(),
                resource_limits
                    .maximum_query_instructions_or(config.max_instructions_per_query_message),
                Arc::clone(&network_topology),
                time,
                &mut round_limits,
                resource_limits,
                subnet_cycles_config,
            );
            ingress_results.extend(ingress_status);
            let round_instructions_executed =
                as_num_instructions(instructions_before.saturating_sub(&round_limits.instructions));

            // A message was executed iff a non-zero number of instructions was consumed.
            // A paused execution outputs `instructions_used == None` and it also counts as
            // an executed message slice.
            let mut messages = NumMessages::new(0);
            let mut slices = NumSlices::new(0);
            match instructions_used {
                // Message completed.
                Some(instructions) => {
                    if instructions.get() > 0 {
                        // Message actually executed.
                        messages = NumMessages::new(1);
                        slices = NumSlices::new(1);
                        executed_canisters.insert(new_canister.canister_id());
                        canisters_with_completed_messages.insert(new_canister.canister_id());
                        total_instructions_used += instructions;
                    } else {
                        // No Wasm was executed (canister did not have enough cycles or had no Wasm
                        // module). Message was consumed regardless.
                        canisters_with_zero_instruction_executions
                            .insert(new_canister.canister_id());
                    }

                    observe_instructions_consumed_per_message(
                        &new_canister,
                        instructions,
                        instruction_limits.message(),
                        &metrics,
                        &logger,
                    );
                }
                // Paused execution.
                None => {
                    slices = NumSlices::new(1);
                    executed_canisters.insert(new_canister.canister_id());
                }
            }
            measurement_scope.add(round_instructions_executed, slices, messages);
            total_messages_executed += messages;
            total_slices_executed += slices;
            if slices.get() > 0 {
                // A slice was actually executed, count the execution overhead toward the round limit.
                round_limits.deduct_instructions(as_round_instructions(
                    config.instruction_overhead_per_execution,
                ));
            }

            canister_arc = new_canister;
            canister = Arc::make_mut(&mut canister_arc);
            total_heap_delta += heap_delta;
            if rate_limiting_of_heap_delta == FlagStatus::Enabled {
                canister.scheduler_state.heap_delta_debit += heap_delta;
            }
            if messages.get() > 0 {
                let msg_execution_duration = timer.stop_and_record();
                if msg_execution_duration > config.max_message_duration_before_warn_in_seconds {
                    warn!(
                        logger,
                        "Finished executing message type {:?} on canister {:?} after {:?} seconds",
                        description.unwrap_or_default(),
                        canister.canister_id(),
                        msg_execution_duration;
                        messaging.canister_id => canister.canister_id().to_string(),
                    );
                }
            } else {
                timer.stop_and_discard();
            }
            if total_heap_delta >= config.max_heap_delta_per_iteration {
                break;
            }
            if canister_had_paused_execution && !canister.has_paused_execution() {
                // Break the loop, as the canister just finished its long execution
                break;
            }
        }
        if let Some(es) = &mut canister.execution_state {
            es.last_executed_round = round_id;
        }
        canister
            .system_state
            .canister_metrics_mut()
            .observe_executed(total_instructions_used);
        canisters.push(canister_arc);
        // Skip per-canister overhead for canisters with not enough cycles.
        if total_instructions_used > 0.into() {
            round_limits.deduct_instructions(as_round_instructions(
                config.instruction_overhead_per_canister,
            ));
        }
    }

    ExecutionThreadResult {
        canisters,
        executed_canisters,
        canisters_with_completed_messages,
        canisters_with_zero_instruction_executions,
        ingress_results,
        slices_executed: total_slices_executed,
        messages_executed: total_messages_executed,
        heap_delta: total_heap_delta,
        round_limits,
    }
}

/// Checks whether a subnet message can be executed.
///
/// Always execute:
///  - Responses.
///  - Calls with invalid method names.
///  - Calls with no effective canister ID.
///  - Calls with an effective canister ID, but no matching canister state.
///
/// Never execute calls when the canister has a paused execution.
///
/// Beyond that, invoke `Ic00MethodPermissions::can_be_executed()` to determine
/// whether the specific call can be executed, based on factors such as whether
/// the instruction limit has been reached, there's an ongoing long install code
/// execution, or the canister has an aborted execution.
fn can_execute_subnet_msg(
    msg: &SubnetMessage,
    ongoing_long_install_code: bool,
    canister_states: &CanisterStates,
    round_limits: &mut RoundLimits,
) -> bool {
    let msg_method = match msg {
        SubnetMessage::Ingress(ingress) => Ic00Method::from_str(ingress.method_name.as_str()).ok(),
        SubnetMessage::Request(request) => Ic00Method::from_str(request.method_name.as_str()).ok(),
        SubnetMessage::Response { .. } => None,
    };

    // Some heavy methods use round instructions.
    let instructions_reached = round_limits.instructions_reached();

    // `list_canisters` iterates over the subnet's canisters and thus consumes
    // round instructions, even though it has no effective canister ID. Defer it
    // to a later round if the round instruction limit has already been reached.
    if let Some(Ic00Method::ListCanisters) = msg_method {
        return !instructions_reached;
    }

    let Some(effective_canister_id) = msg.effective_canister_id() else {
        // If there is no effective canister ID, execute the subnet message.
        return true;
    };
    let Some(effective_canister_state) = canister_states.get(&effective_canister_id) else {
        // If there is no effective canister state, execute the subnet message.
        return true;
    };
    let Some(method) = msg_method else {
        // If this is a response or the method name is not valid, execute the message.
        return true;
    };

    // Adding a full match here to catch any further task queue changes.
    let effective_canister_is_aborted =
        match effective_canister_state.system_state.task_queue.front() {
            None
            | Some(ExecutionTask::Heartbeat)
            | Some(ExecutionTask::GlobalTimer)
            | Some(ExecutionTask::OnLowWasmMemory) => false,
            Some(ExecutionTask::AbortedExecution { .. }) => true,
            Some(ExecutionTask::PausedExecution { .. })
            | Some(ExecutionTask::PausedInstallCode(_)) => {
                // If there is a DTS execution in progress, we can't execute the subnet message.
                // Note, this does NOT include aborted executions.
                return false;
            }
            Some(ExecutionTask::AbortedInstallCode { .. }) => {
                // If there is an aborted install code in progress, we can't execute the subnet message.
                // This is to prevent out-of-order subnet message execution.
                return false;
            }
        };

    let permissions = Ic00MethodPermissions::new(method);
    permissions.can_be_executed(
        instructions_reached,
        ongoing_long_install_code,
        effective_canister_is_aborted,
    )
}

/// Based on the type of the subnet message to execute, figure out its
/// instruction limits.
///
/// This is primarily done because upgrading a canister might need to
/// (de)-serialize a large state and thus consume a lot of instructions.
fn get_instruction_limits_for_subnet_message(
    config: &SchedulerConfig,
    msg: &SubnetMessage,
) -> InstructionLimits {
    // The default limits are unused since instruction limits only matter
    // for install code in which case the default limits are overriden.
    let default_limits = InstructionLimits::new(NumInstructions::new(0), NumInstructions::new(0));
    let method_name = match &msg {
        SubnetMessage::Response { .. } => {
            return default_limits;
        }
        SubnetMessage::Ingress(ingress) => &ingress.method_name,
        SubnetMessage::Request(request) => &request.method_name,
    };

    use Ic00Method::*;
    match Ic00Method::from_str(method_name) {
        Ok(method) => match method {
            CanisterStatus
            | CanisterInfo
            | CanisterMetadata
            | ListCanisters
            | CreateCanister
            | DeleteCanister
            | DepositCycles
            | ECDSAPublicKey
            | RawRand
            | HttpRequest
            | FlexibleHttpRequest
            | SetupInitialDKG
            | SignWithECDSA
            | ReshareChainKey
            | SchnorrPublicKey
            | SignWithSchnorr
            | VetKdPublicKey
            | VetKdDeriveKey
            | StartCanister
            | StopCanister
            | UninstallCode
            | UpdateSettings
            | BitcoinGetBalance
            | BitcoinGetUtxos
            | BitcoinGetBlockHeaders
            | BitcoinSendTransaction
            | BitcoinSendTransactionInternal
            | BitcoinGetCurrentFeePercentiles
            | BitcoinGetSuccessors
            | NodeMetricsHistory
            | SubnetMetrics
            | SubnetInfo
            | FetchCanisterLogs
            | ProvisionalCreateCanisterWithCycles
            | ProvisionalTopUpCanister
            | UploadChunk
            | StoredChunks
            | ClearChunkStore
            | TakeCanisterSnapshot
            | ListCanisterSnapshots
            | DeleteCanisterSnapshot
            | ReadCanisterSnapshotMetadata
            | ReadCanisterSnapshotData
            | UploadCanisterSnapshotMetadata
            | UploadCanisterSnapshotData
            | RenameCanister
            | CanisterMetrics => default_limits,
            // `LoadCanisterSnapshot` compiles a Wasm module and charges for it
            // similar to `InstallCode`. It does not support DTS, so the slice
            // limit equals the message limit.
            LoadCanisterSnapshot => InstructionLimits::new(
                config.max_instructions_per_install_code,
                config.max_instructions_per_install_code,
            ),
            InstallCode | InstallChunkedCode => InstructionLimits::new(
                config.max_instructions_per_install_code,
                config.max_instructions_per_install_code_slice,
            ),
        },
        Err(_) => default_limits,
    }
}

/// If the canister has a heartbeat method or an active global timer; and the
/// "next scheduled method" is `Heartbeat` or `GlobalTimer`, respectively; then
/// it enqueues the respective task and the other of the two tasks, if
/// applicable; and adds the canister ID to `heartbeat_and_timer_canisters`.
/// Otherwise, or if the task at the front of the queue is a hook, does nothing.
fn maybe_add_heartbeat_or_global_timer_tasks(
    canister: &mut CanisterState,
    has_heartbeat: bool,
    has_active_timer: bool,
    heartbeat_and_timer_canisters: &mut BTreeSet<CanisterId>,
) {
    for _ in 0..NextScheduledMethod::iter().count() {
        let method_chosen = is_next_method_chosen(
            canister,
            has_heartbeat,
            has_active_timer,
            heartbeat_and_timer_canisters,
        );

        canister.inc_next_scheduled_method();

        if method_chosen {
            break;
        }
    }
}

/// If the next execution method (`Message`, `Heartbeat` or `GlobalTimer) may be
/// scheduled, it is added to the front of the canister's task queue, the
/// canister ID is added to `heartbeat_and_timer_canisters` and `true` is
/// returned. Otherwise, no mutations are made and `false` is returned.
///
/// If either `Heartbeat` or `GlobalTimer` is enqueued, then the other one is
/// also enqueued in the second position, if it may be scheduled.
///
/// If the task on the front of the task queue is hook, it must be executed next.
fn is_next_method_chosen(
    canister: &mut CanisterState,
    has_heartbeat: bool,
    has_active_timer: bool,
    heartbeat_and_timer_canisters: &mut BTreeSet<CanisterId>,
) -> bool {
    if canister
        .system_state
        .task_queue
        .front()
        .is_some_and(|task| task.is_hook())
    {
        return true;
    }

    match canister.get_next_scheduled_method() {
        NextScheduledMethod::Message => canister.has_input(),

        NextScheduledMethod::Heartbeat => {
            if has_heartbeat {
                enqueue_tasks(
                    ExecutionTask::Heartbeat,
                    has_active_timer.then_some(ExecutionTask::GlobalTimer),
                    canister,
                );
                heartbeat_and_timer_canisters.insert(canister.canister_id());
            }
            has_heartbeat
        }

        NextScheduledMethod::GlobalTimer => {
            if has_active_timer {
                enqueue_tasks(
                    ExecutionTask::GlobalTimer,
                    has_heartbeat.then_some(ExecutionTask::Heartbeat),
                    canister,
                );
                heartbeat_and_timer_canisters.insert(canister.canister_id());
            }
            has_active_timer
        }
    }
}

/// Enqueues `task` (optionally followed by `other_task`) at the front of
/// `canister`'s task queue.
fn enqueue_tasks(
    task: ExecutionTask,
    other_task: Option<ExecutionTask>,
    canister: &mut CanisterState,
) {
    // If the conditions for the 'other_task' are satisfied, then we are
    // adding it as well, because we want to execute as many tasks as
    // possible on the single canister to avoid context switching.
    // We first push the 'other_task' to the front of the queue and then
    // in front of it 'task' so that 'task' is executed first.
    if let Some(other_task) = other_task {
        canister.system_state.task_queue.enqueue(other_task);
    }

    canister.system_state.task_queue.enqueue(task);
}

/// Rounds at the end of each checkpoint interval (at most a quarter of it) during
/// which the heap delta limit grows half as fast as in the middle of the interval
/// (see `scheduled_heap_delta_limit`). The state manager
/// flushes the page delta to disk this many rounds before each checkpoint
/// (`NUM_ROUNDS_BEFORE_CHECKPOINT_TO_WRITE_OVERLAY`), so the heap delta of later
/// rounds is written while the checkpoint blocks execution.
const HEAP_DELTA_SLOW_END_ROUNDS: u64 = 50;

/// Fraction (`1 / HEAP_DELTA_SLOW_START_DIVISOR`) of each checkpoint interval at
/// its start during which the heap delta limit grows half as fast as in the
/// middle of the interval: the previous checkpoint's manifest, rehash and merges
/// then load the disk and memory.
const HEAP_DELTA_SLOW_START_DIVISOR: u64 = 5;

/// Checkpoint intervals longer than this count as no checkpoints at all
/// (`StateMachine` tests without checkpoints have `u64::MAX`), which also keeps
/// `unavailable_heap_delta_capacity` from overflowing. Real intervals are far
/// shorter.
const MAX_CHECKPOINT_INTERVAL_LENGTH: u64 = 1 << 32;

/// Estimates the heap delta limit for the given round based on the maximum
/// heap delta limit and the number of rounds between checkpoints.
///
/// The scheduler decides whether to execute the current round or not based on
/// the result of this function. The limit starts each checkpoint interval at
/// zero and gradually reaches the capacity by the next checkpoint. In order to
/// reduce load during manifest computation and merging; and to limit the amount
/// of heap delta to be flushed synchronously at the checkpoint height; the
/// first fifth of the interval and the last `HEAP_DELTA_SLOW_END_ROUNDS` rounds
/// only get half the heap delta share of other rounds.
fn scheduled_heap_delta_limit(
    current_round: ExecutionRound,
    round_summary: Option<ExecutionRoundSummary>,
    subnet_heap_delta_capacity: NumBytes,
) -> NumBytes {
    let Some(round_summary) = round_summary else {
        // This should happen only in tests.
        return subnet_heap_delta_capacity;
    };

    let current_interval_length = round_summary.current_interval_length.get();
    // Without checkpoints (`StateMachine` sets `u64::MAX` to disable checkpoints),
    // there is no interval to spread the capacity over.
    if current_interval_length >= MAX_CHECKPOINT_INTERVAL_LENGTH {
        return subnet_heap_delta_capacity;
    }
    // Consensus' interval length is 499 for a 500-round checkpoint interval.
    let current_interval_length = current_interval_length + 1;

    let remaining_rounds = round_summary
        .next_checkpoint_round
        .get()
        .saturating_sub(current_round.get());
    // A checkpoint round is told the following checkpoint, but it is the last
    // round of its own interval: its heap delta goes into its checkpoint.
    if remaining_rounds >= current_interval_length {
        return subnet_heap_delta_capacity;
    }

    let unavailable = unavailable_heap_delta_capacity(
        subnet_heap_delta_capacity.get(),
        current_interval_length,
        remaining_rounds,
    );

    subnet_heap_delta_capacity
        .get()
        .saturating_sub(unavailable)
        .into()
}

/// Returns the part of the heap delta `capacity` that is not available yet with
/// `remaining_rounds` of `interval_length` rounds left (see
/// `scheduled_heap_delta_limit` for the shape).
fn unavailable_heap_delta_capacity(
    capacity: u64,
    interval_length: u64,
    remaining_rounds: u64,
) -> u64 {
    debug_assert!(interval_length >= 1);
    debug_assert!(interval_length <= MAX_CHECKPOINT_INTERVAL_LENGTH);
    debug_assert!(remaining_rounds < interval_length);

    let HeapDeltaScheduleShape {
        slow_end_rounds,
        fast_rounds,
        total_weight,
    } = HeapDeltaScheduleShape::new(interval_length);

    // All remaining rounds weigh at least 1; +1 for the remaining fast rounds (the
    // ones before the slow end).
    let remaining_weight = remaining_rounds
        + remaining_rounds
            .saturating_sub(slow_end_rounds)
            .min(fast_rounds);

    (capacity as u128 * remaining_weight as u128 / total_weight as u128) as u64
}

/// The shape of the heap delta schedule over a checkpoint interval (see
/// `scheduled_heap_delta_limit`): rounds in its slow start and slow end weigh 1,
/// the fast rounds between them 2.
struct HeapDeltaScheduleShape {
    /// Rounds at the end of the interval that weigh 1.
    slow_end_rounds: u64,
    /// Rounds in the middle of the interval that weigh 2.
    fast_rounds: u64,
    /// The weight of the whole interval.
    total_weight: u64,
}

impl HeapDeltaScheduleShape {
    fn new(interval_length: u64) -> Self {
        let slow_start_rounds = interval_length / HEAP_DELTA_SLOW_START_DIVISOR;
        let slow_end_rounds = HEAP_DELTA_SLOW_END_ROUNDS.min(interval_length / 4);
        let fast_rounds = interval_length - slow_start_rounds - slow_end_rounds;
        Self {
            slow_end_rounds,
            fast_rounds,
            total_weight: interval_length + fast_rounds,
        }
    }
}

/// Returns the current round's heap delta budget if it is in the slow end of its
/// checkpoint interval, the checkpoint round included; `None` otherwise.
///
/// The checkpoint writes these rounds' heap delta while blocking execution, but
/// the scheduled limit alone doesn't bound it: capacity left unused earlier in the
/// interval remains available until the checkpoint. So each of these rounds also
/// gets only its own share of the capacity, that of a round weighing 1 in the
/// schedule: unused, it is lost; exceeded, the excess becomes a debt
/// (`heap_delta_debt`) that the following rounds pay back by being skipped.
fn end_window_heap_delta_budget(
    current_round: ExecutionRound,
    round_summary: Option<ExecutionRoundSummary>,
    subnet_heap_delta_capacity: NumBytes,
) -> Option<NumBytes> {
    // Only tests have no round summary.
    let round_summary = round_summary?;

    let current_interval_length = round_summary.current_interval_length.get();
    if current_interval_length >= MAX_CHECKPOINT_INTERVAL_LENGTH {
        return None;
    }
    // Consensus' interval length is 499 for a 500-round checkpoint interval.
    let current_interval_length = current_interval_length + 1;

    let remaining_rounds = round_summary
        .next_checkpoint_round
        .get()
        .saturating_sub(current_round.get());
    let shape = HeapDeltaScheduleShape::new(current_interval_length);
    // A checkpoint round is told the following checkpoint (see
    // `scheduled_heap_delta_limit`).
    if remaining_rounds < current_interval_length && remaining_rounds >= shape.slow_end_rounds {
        return None;
    }

    Some(NumBytes::new(
        subnet_heap_delta_capacity.get() / shape.total_weight,
    ))
}

/// Returns the subnet heap delta capacity.
/// A value of `Some(0)` for a resource limit means that the default value from `SchedulerConfig`
/// should be used.
fn subnet_heap_delta_capacity(
    config: &SchedulerConfig,
    resource_limits: ResourceLimits,
) -> NumBytes {
    resource_limits
        .maximum_state_delta
        .filter(|&maximum_state_delta| maximum_state_delta.get() != 0)
        .unwrap_or(config.subnet_heap_delta_capacity)
}

/// Aborts the paused execution, if any, of the given canister.
///
/// If a paused execution was aborted, resets the canister's executed rounds to
/// zero. Canisters must not be charged for aborted DTS executions.
fn abort_canister(
    canister: &mut Arc<CanisterState>,
    subnet_schedule: &mut SubnetSchedule,
    exec_env: &ExecutionEnvironment,
    cost_schedule: CanisterCyclesCostSchedule,
    log: &ReplicaLogger,
) {
    if exec_env.abort_canister(canister, log, cost_schedule) {
        // Reset `executed_rounds` to zero.
        subnet_schedule
            .get_mut(canister.canister_id())
            .executed_rounds = 0;
    }
}

/// Aborts all paused executions in the given state.
///
/// Public for testing only.
#[doc(hidden)]
pub fn abort_all_paused_executions(
    state: &mut ReplicatedState,
    exec_env: &ExecutionEnvironment,
    cost_schedule: CanisterCyclesCostSchedule,
    log: &ReplicaLogger,
) {
    let (canister_states, subnet_schedule) = state.canisters_and_schedule_mut();
    for canister in canister_states.hot_values_mut() {
        abort_canister(canister, subnet_schedule, exec_env, cost_schedule, log);
    }
}
