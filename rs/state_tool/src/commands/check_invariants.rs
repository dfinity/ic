//! Checks the invariants of the replicated state in a checkpoint.

use ic_config::embedders::Config as HypervisorConfig;
use ic_logger::ReplicaLogger;
use ic_metrics::MetricsRegistry;
use ic_registry_subnet_type::SubnetType;
use ic_replicated_state::page_map::TestPageAllocatorFileDescriptorImpl;
use ic_state_layout::CompleteCheckpointLayout;
use ic_state_manager::{
    CheckpointMetrics, NUMBER_OF_CHECKPOINT_THREADS, checkpoint::load_checkpoint,
};
use ic_types::Height;
use std::path::PathBuf;
use std::sync::Arc;

/// The name of the metric that counts critical errors, by type.
const CRITICAL_ERRORS_METRIC: &str = "critical_errors";

/// Loads the replicated state from the checkpoint at `checkpoint_dir` and checks
/// that its invariants hold (see note [Replicated State Invariants]):
///
/// - the invariants that loading a checkpoint checks, both those whose violation
///   fails the loading and the soft invariants, whose violations are logged to
///   `log`;
/// - the invariants every canister satisfies at the end of each round, as
///   checked by `CanisterState::check_invariants`, against the default
///   hypervisor configuration, which is the one replicas run with.
///
/// The checkpoint is only read, never modified.
pub fn check_invariants(checkpoint_dir: PathBuf, log: slog::Logger) -> Result<(), String> {
    // Any height will do: the layout is only asked for the paths of files inside
    // the checkpoint, which do not depend on one.
    let layout = CompleteCheckpointLayout::new_untracked(checkpoint_dir.clone(), Height::new(0))
        .map_err(|err| format!("failed to create the checkpoint layout: {err}"))?;

    let metrics_registry = MetricsRegistry::new();
    let metrics = CheckpointMetrics::new(&metrics_registry, ReplicaLogger::from(log));
    let mut thread_pool = scoped_threadpool::Pool::new(NUMBER_OF_CHECKPOINT_THREADS);
    let state = load_checkpoint(
        &layout,
        // Only recorded in the loaded state's metadata, which none of the checks
        // below reads.
        SubnetType::Application,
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
    let critical_errors = critical_error_count(&metrics_registry);
    if critical_errors > 0 {
        return Err(format!(
            "loading the checkpoint {} raised {critical_errors} critical error(s), see the log",
            checkpoint_dir.display()
        ));
    }

    let config = HypervisorConfig::default();
    let violations: Vec<String> = state
        .canisters_iter()
        .filter_map(|canister| canister.check_invariants(&config).err())
        .collect();
    if !violations.is_empty() {
        return Err(format!(
            "{} canister(s) of the checkpoint {} violate invariants: {}",
            violations.len(),
            checkpoint_dir.display(),
            violations.join("; ")
        ));
    }

    Ok(())
}

/// The number of critical errors recorded in `metrics_registry`, of any type.
fn critical_error_count(metrics_registry: &MetricsRegistry) -> u64 {
    metrics_registry
        .prometheus_registry()
        .gather()
        .iter()
        .filter(|family| family.name() == CRITICAL_ERRORS_METRIC)
        .flat_map(|family| family.get_metric())
        .map(|metric| metric.get_counter().get_or_default().value() as u64)
        .sum()
}

#[cfg(test)]
mod tests;
