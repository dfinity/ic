//! Checks the invariants of the replicated state in a checkpoint, and that the
//! state fits within the capacities of the subnet that is to run it.

use ic_config::embedders::Config as HypervisorConfig;
use ic_config::execution_environment::{
    Config as ExecutionConfig, DEFAULT_MAX_NUMBER_OF_CANISTERS,
};
use ic_config::subnet_config::SubnetConfig;
use ic_logger::ReplicaLogger;
use ic_metrics::MetricsRegistry;
use ic_protobuf::registry::subnet::v1::SubnetRecord;
use ic_registry_resource_limits::ResourceLimits;
use ic_registry_subnet_type::SubnetType;
use ic_replicated_state::ReplicatedState;
use ic_replicated_state::page_map::TestPageAllocatorFileDescriptorImpl;
use ic_state_layout::CompleteCheckpointLayout;
use ic_state_manager::{
    CheckpointMetrics, NUMBER_OF_CHECKPOINT_THREADS, checkpoint::load_checkpoint,
};
use ic_types::Height;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

/// The name of the metric that counts critical errors, by type.
const CRITICAL_ERRORS_METRIC: &str = "critical_errors";

/// The label of [CRITICAL_ERRORS_METRIC] that holds the type of the error.
const CRITICAL_ERROR_TYPE_LABEL: &str = "error";

/// Loads the replicated state from the checkpoint at `checkpoint_dir` and checks
/// that it is a state a subnet with the settings of `subnet_record` can run:
///
/// - the invariants that loading a checkpoint checks hold, both those whose
///   violation fails the loading and the soft invariants, whose violations are
///   logged to `log` (see note [Replicated State Invariants]);
/// - every canister satisfies the invariants that hold at the end of each round,
///   as checked by `CanisterState::check_invariants`;
/// - the state does not exceed any capacity of the subnet, see
///   [find_capacity_violations].
///
/// The replica's settings that are not in the registry are taken from the
/// default configuration, which is the one replicas run with.
///
/// Returns an error listing every violation found. The checkpoint is only read,
/// never modified.
pub fn check_invariants(
    checkpoint_dir: PathBuf,
    subnet_record: &SubnetRecord,
    log: slog::Logger,
) -> Result<(), String> {
    let subnet_type = SubnetType::try_from(subnet_record.subnet_type)
        .map_err(|err| format!("invalid subnet type in the subnet record: {err}"))?;

    // Any height will do: the layout is only asked for the paths of files inside
    // the checkpoint, which do not depend on one.
    let layout = CompleteCheckpointLayout::new_untracked(checkpoint_dir.clone(), Height::new(0))
        .map_err(|err| format!("failed to create the checkpoint layout: {err}"))?;

    let metrics_registry = MetricsRegistry::new();
    let metrics = CheckpointMetrics::new(&metrics_registry, ReplicaLogger::from(log));
    let mut thread_pool = scoped_threadpool::Pool::new(NUMBER_OF_CHECKPOINT_THREADS);
    let mut state = load_checkpoint(
        &layout,
        subnet_type,
        &metrics,
        Some(&mut thread_pool),
        Arc::new(TestPageAllocatorFileDescriptorImpl::new()),
    )
    .map_err(|err| {
        format!(
            "failed to load the checkpoint {}: {err}",
            checkpoint_dir.display()
        )
    })?;

    // Loading reports a broken soft invariant only as a critical error, after
    // logging it.
    let critical_errors = raised_critical_errors(&metrics_registry);
    if !critical_errors.is_empty() {
        let critical_errors: Vec<String> = critical_errors
            .iter()
            .map(|(error, count)| format!("{error} ({count}x)"))
            .collect();
        return Err(format!(
            "loading the checkpoint {} raised critical error(s): {}; see the log for details",
            checkpoint_dir.display(),
            critical_errors.join(", ")
        ));
    }

    let hypervisor_config = HypervisorConfig::default();
    let mut violations: Vec<String> = state
        .canisters_iter()
        .filter_map(|canister| canister.check_invariants(&hypervisor_config).err())
        .collect();
    violations.extend(find_capacity_violations(
        &mut state,
        subnet_type,
        subnet_record,
    ));
    if !violations.is_empty() {
        return Err(format!(
            "the state in the checkpoint {} has {} violation(s): {}",
            checkpoint_dir.display(),
            violations.len(),
            violations.join("; ")
        ));
    }

    Ok(())
}

/// Returns a description of each capacity of a subnet of type `subnet_type`
/// with the settings of `subnet_record` that `state` exceeds:
///
/// - the number of canisters;
/// - the memory taken by the canisters' execution state (Wasm and stable memory,
///   memory allocations, ...);
/// - the memory taken by Wasm custom sections;
/// - the memory taken by guaranteed response messages and their reservations;
/// - the compute allocations, which have to leave 1% of the compute capacity
///   unallocated.
///
/// Best-effort messages are not checked: a subnet over their capacity sheds
/// enough of them in its next round.
///
/// The resource limits of `subnet_record` replace those in the metadata of
/// `state`, as the replica does when it takes the next batch.
fn find_capacity_violations(
    state: &mut ReplicatedState,
    subnet_type: SubnetType,
    subnet_record: &SubnetRecord,
) -> Vec<String> {
    let resource_limits = ResourceLimits::from(subnet_record.resource_limits.unwrap_or_default());
    Arc::make_mut(&mut state.metadata.own_subnet_info).resource_limits = resource_limits;
    let config = ExecutionConfig::default();
    let mut violations = vec![];

    // A limit of `0` stands for the default, as in the registry settings that
    // message routing passes to execution.
    let max_canister_count = match subnet_record.max_number_of_canisters {
        0 => DEFAULT_MAX_NUMBER_OF_CANISTERS,
        max_canister_count => max_canister_count,
    };
    let canister_count = state.num_canisters() as u64;
    if canister_count > max_canister_count {
        violations.push(format!(
            "{canister_count} canisters exceed the maximum number of canisters \
             {max_canister_count}"
        ));
    }

    let memory_taken = state.memory_taken();
    for (memory, taken, capacity) in [
        (
            "execution memory",
            memory_taken.execution(),
            resource_limits.maximum_state_size_or(config.subnet_memory_capacity),
        ),
        (
            "Wasm custom sections memory",
            memory_taken.wasm_custom_sections(),
            config.subnet_wasm_custom_sections_memory_capacity,
        ),
        (
            "guaranteed response message memory",
            memory_taken.guaranteed_response_messages(),
            state.metadata.guaranteed_response_message_memory_capacity(),
        ),
    ] {
        if taken > capacity {
            violations.push(format!(
                "{memory} of {taken} bytes exceeds the capacity of {capacity} bytes"
            ));
        }
    }

    // The compute capacity is `(scheduler_cores - 1) * 100%`, as computed by
    // `RoundSchedule::compute_capacity_percent`, of which canisters can allocate
    // the configured percentage. Execution rejects a compute allocation that
    // would leave less than 1% of that unallocated.
    let scheduler_cores = SubnetConfig::new(subnet_type)
        .scheduler_config
        .scheduler_cores as u64;
    let compute_capacity_percent = scheduler_cores.saturating_sub(1) * 100;
    let allocatable_compute_capacity_percent = compute_capacity_percent
        * (config.allocatable_compute_capacity_in_percent.min(100) as u64)
        / 100;
    let max_compute_allocation_percent = allocatable_compute_capacity_percent.saturating_sub(1);
    let compute_allocation_percent = state.total_compute_allocation();
    if compute_allocation_percent > max_compute_allocation_percent {
        violations.push(format!(
            "compute allocations of {compute_allocation_percent}% in total exceed the maximum of \
             {max_compute_allocation_percent}%"
        ));
    }

    violations
}

/// Returns the type of each critical error recorded in `metrics_registry` at
/// least once, with the number of times it was recorded.
fn raised_critical_errors(metrics_registry: &MetricsRegistry) -> BTreeMap<String, u64> {
    let mut raised = BTreeMap::new();
    for metric in metrics_registry
        .prometheus_registry()
        .gather()
        .iter()
        .filter(|family| family.name() == CRITICAL_ERRORS_METRIC)
        .flat_map(|family| family.get_metric())
    {
        let count = metric.get_counter().get_or_default().value() as u64;
        if count == 0 {
            continue;
        }
        let error = metric
            .get_label()
            .iter()
            .find(|label| label.name() == CRITICAL_ERROR_TYPE_LABEL)
            .map_or("unknown", |label| label.value());
        *raised.entry(error.to_string()).or_default() += count;
    }
    raised
}

#[cfg(test)]
mod tests;
