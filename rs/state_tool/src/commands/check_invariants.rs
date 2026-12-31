//! Checks the invariants of the replicated state in a checkpoint, and that the
//! state fits within the capacities of the subnet that is to run it. For a state
//! resulting from a subnet merge, also checks that the adjustments the replica
//! makes to it in the first round after the merge succeed.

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
use ic_replicated_state::page_map::TestPageAllocatorFileDescriptorImpl;
use ic_replicated_state::{IngressHistoryState, ReplicatedState};
use ic_state_layout::CompleteCheckpointLayout;
use ic_state_manager::{
    CheckpointMetrics, NUMBER_OF_CHECKPOINT_THREADS, checkpoint::load_checkpoint,
};
use ic_types::Height;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The name of the metric that counts critical errors, by type.
const CRITICAL_ERRORS_METRIC: &str = "critical_errors";

/// The label of [CRITICAL_ERRORS_METRIC] that holds the type of the error.
const CRITICAL_ERROR_TYPE_LABEL: &str = "error";

/// The most message IDs listed in a single violation.
const MAX_LISTED_MESSAGE_IDS: usize = 10;

/// Loads the replicated state from the checkpoint at `checkpoint_dir`, the
/// checkpoint at `height`, and checks that it is a state a subnet with the
/// settings of `subnet_record` can run:
///
/// - the invariants that loading a checkpoint checks hold, both those whose
///   violation fails the loading and the soft invariants, whose violations are
///   logged to `log` (see note [Replicated State Invariants]);
/// - if the state results from a subnet merge, i.e. its checkpoint carries the
///   subnet merged marker, `ReplicatedState::after_merge` finds no in-progress
///   ingress message with an unexpected status, which the replica would report
///   as a critical error in the first round after the merge;
/// - the ingress history of the state, after `ReplicatedState::after_merge` for
///   a merged state, has an entry for every message in the ingress history of
///   each checkpoint in `merged_from`, the checkpoints the state was merged
///   from (none if it was not merged), and as many entries as these ingress
///   histories have in total, i.e. no entry of any other message;
/// - every canister satisfies the invariants that hold at the end of each round,
///   as checked by `CanisterState::check_invariants`;
/// - the state does not exceed any capacity of the subnet, see
///   [find_capacity_violations].
///
/// The replica's settings that are not in the registry are taken from the
/// default configuration, which is the one replicas run with.
///
/// Returns an error listing every violation found. The checkpoints are only
/// read, never modified.
pub fn check_invariants(
    checkpoint_dir: PathBuf,
    height: Height,
    merged_from: &[PathBuf],
    subnet_record: &SubnetRecord,
    log: slog::Logger,
) -> Result<(), String> {
    let subnet_type = SubnetType::try_from(subnet_record.subnet_type)
        .map_err(|err| format!("invalid subnet type in the subnet record: {err}"))?;

    let layout = CompleteCheckpointLayout::new_untracked(checkpoint_dir.clone(), height)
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

    let mut violations = vec![];
    if state.metadata.subnet_merged {
        violations.extend(apply_after_merge(&mut state, height));
    } else if !merged_from.is_empty() {
        violations.push("the state is not marked as resulting from a subnet merge".to_string());
    }
    if !merged_from.is_empty() {
        let ingress_history = &state.metadata.ingress_history;
        let mut input_entry_count = 0;
        for input_checkpoint_dir in merged_from {
            let input_ingress_history = read_ingress_history(input_checkpoint_dir)?;
            input_entry_count += input_ingress_history.len();
            violations.extend(find_missing_ingress_history_entries(
                ingress_history,
                &input_ingress_history,
                input_checkpoint_dir,
            ));
        }
        if ingress_history.len() != input_entry_count {
            violations.push(format!(
                "the ingress history of the state has {} entries, but those of the checkpoints \
                 it was merged from have {input_entry_count} entries in total",
                ingress_history.len()
            ));
        }
    }

    let hypervisor_config = HypervisorConfig::default();
    violations.extend(
        state
            .canisters_iter()
            .filter_map(|canister| canister.check_invariants(&hypervisor_config).err()),
    );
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

/// Applies `ReplicatedState::after_merge` to `state`, the state at `height`, as
/// the replica does in the first round after a subnet merge, and returns a
/// description of each in-progress ingress message it finds with an unexpected
/// status in the ingress history.
///
/// The time of that round is not known yet. The batch time of `state` stands in
/// for it, which only affects the times recorded for the ingress messages that
/// `after_merge` adds to the ingress history.
fn apply_after_merge(state: &mut ReplicatedState, height: Height) -> Vec<String> {
    let batch_time = state.metadata.batch_time;
    let ingress_memory_capacity = ExecutionConfig::default().ingress_history_memory_capacity;
    let violations = RefCell::new(vec![]);
    state.after_merge(
        height,
        batch_time,
        ingress_memory_capacity,
        |message_id, status| {
            violations.borrow_mut().push(format!(
                "in-progress ingress message {message_id} has the unexpected status {} after \
                 the merge",
                status.as_str()
            ))
        },
    );
    violations.into_inner()
}

/// Reads the ingress history of the checkpoint at `checkpoint_dir`.
fn read_ingress_history(checkpoint_dir: &Path) -> Result<IngressHistoryState, String> {
    // Any height will do: the layout is only asked for the paths of files inside
    // the checkpoint, which do not depend on one.
    let layout =
        CompleteCheckpointLayout::new_untracked(checkpoint_dir.to_path_buf(), Height::new(0))
            .map_err(|err| format!("failed to create the checkpoint layout: {err}"))?;
    let ingress_history_proto = layout.ingress_history().deserialize().map_err(|err| {
        format!(
            "failed to read the ingress history of the checkpoint {}: {err}",
            checkpoint_dir.display()
        )
    })?;
    IngressHistoryState::try_from(ingress_history_proto).map_err(|err| {
        format!(
            "failed to decode the ingress history of the checkpoint {}: {err:?}",
            checkpoint_dir.display()
        )
    })
}

/// Returns a description of the messages in `input_ingress_history`, the
/// ingress history of the checkpoint at `checkpoint_dir`, that have no entry in
/// `ingress_history`, if there are any.
fn find_missing_ingress_history_entries(
    ingress_history: &IngressHistoryState,
    input_ingress_history: &IngressHistoryState,
    checkpoint_dir: &Path,
) -> Option<String> {
    let missing: Vec<String> = input_ingress_history
        .statuses()
        .map(|(message_id, _)| message_id)
        .filter(|message_id| ingress_history.get(message_id).is_none())
        .map(|message_id| message_id.to_string())
        .collect();
    if missing.is_empty() {
        return None;
    }
    let mut listed = missing[..missing.len().min(MAX_LISTED_MESSAGE_IDS)].join(", ");
    if missing.len() > MAX_LISTED_MESSAGE_IDS {
        listed.push_str(", ...");
    }
    Some(format!(
        "{} message(s) in the ingress history of the checkpoint {} have no entry in the \
         ingress history of the state: {listed}",
        missing.len(),
        checkpoint_dir.display()
    ))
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
