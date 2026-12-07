//! Executes a round on (a copy of) the merged state in a [StateMachine], to
//! check that the replicas of the destination subnet can process the merged
//! state without raising a critical error before the merge is made final by
//! rerouting the canister ID ranges of the source subnet.

use ic_base_types::SubnetId;
use ic_interfaces_registry::RegistryClient;
use ic_interfaces_state_manager::StateReader;
use ic_protobuf::registry::subnet::v1::SubnetRecord;
use ic_recovery::error::{RecoveryError, RecoveryResult};
use ic_registry_client_helpers::subnet::SubnetRegistry;
use ic_registry_keys::make_subnet_record_key;
use ic_registry_proto_data_provider::ProtoRegistryDataProvider;
use ic_registry_routing_table::RoutingTable;
use ic_registry_subnet_type::SubnetType;
use ic_state_machine_tests::{StateMachine, StateMachineBuilder};
use ic_types::Height;
use slog::{Logger, warn};

use std::{
    any::Any,
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

/// How long to wait for the components of a dropped [StateMachine] to release
/// its state directory.
const STATE_MACHINE_TEARDOWN_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// The destination subnet as its replicas see it once the source subnet is
/// merged into it.
pub(crate) struct MergedSubnet {
    pub(crate) subnet_id: SubnetId,
    /// The subnet record of the destination subnet, as read from the registry.
    pub(crate) subnet_record: SubnetRecord,
    /// The routing table in which the canister ID ranges of the source subnet
    /// are already routed to the destination subnet.
    pub(crate) routing_table: RoutingTable,
    pub(crate) nns_subnet_id: SubnetId,
}

/// Returns `routing_table` with the canister ID ranges of `source_subnet_id`
/// routed to `destination_subnet_id` instead, i.e. the routing table that the
/// proposal merging the two subnets results in.
pub(crate) fn route_source_ranges_to_destination(
    mut routing_table: RoutingTable,
    source_subnet_id: SubnetId,
    destination_subnet_id: SubnetId,
) -> RecoveryResult<RoutingTable> {
    let source_ranges = routing_table.ranges(source_subnet_id);
    routing_table
        .assign_ranges(source_ranges, destination_subnet_id)
        .map_err(|err| {
            RecoveryError::UnexpectedError(format!(
                "Failed to route the canister ID ranges of subnet {source_subnet_id} to subnet \
                 {destination_subnet_id}: {err:?}"
            ))
        })?;
    Ok(routing_table)
}

/// What the round executed by [execute_round_on_state] resulted in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct ExecutedRound {
    /// The height of the state the round produced.
    pub(crate) height: Height,
    /// The number of canisters in that state.
    pub(crate) canister_count: usize,
}

/// Loads the latest checkpoint in `state_dir`, a state directory of a replica
/// (i.e. holding `checkpoints/<height>`), into a [StateMachine] that runs as
/// `merged_subnet` at the current time, executes a round on it, and fails if a
/// critical error is raised along the way.
///
/// The [StateMachine] modifies `state_dir`, so it has to be a copy of the
/// merged state that shares no files with anything else.
///
/// The registry of the [StateMachine] holds the subnet record of
/// `merged_subnet`, except that its membership is the [StateMachine]'s own
/// nodes (as many as the record lists), whose node records and keys are in
/// that registry, and the routing table of `merged_subnet`.
pub(crate) fn execute_round_on_state(
    state_dir: &Path,
    merged_subnet: MergedSubnet,
    logger: &Logger,
) -> RecoveryResult<ExecutedRound> {
    let MergedSubnet {
        subnet_id,
        subnet_record,
        routing_table,
        nns_subnet_id,
    } = merged_subnet;
    let subnet_type = SubnetType::try_from(subnet_record.subnet_type()).map_err(|err| {
        RecoveryError::ValidationFailed(format!(
            "Subnet {subnet_id} has an invalid subnet type: {err}"
        ))
    })?;
    if subnet_record.membership.is_empty() {
        return Err(RecoveryError::ValidationFailed(format!(
            "Subnet {subnet_id} has no members"
        )));
    }
    let registry_data_provider = Arc::new(ProtoRegistryDataProvider::new());

    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let state_machine = StateMachineBuilder::new()
            .with_state_machine_state_dir(Box::new(state_dir.to_path_buf()))
            .with_subnet_id(subnet_id)
            .with_subnet_type(subnet_type)
            .with_subnet_size(subnet_record.membership.len())
            .with_nns_subnet_id(nns_subnet_id)
            .with_routing_table(routing_table)
            .with_registry_data_provider(registry_data_provider.clone())
            // The batch time has to be past that of the merged state, which is
            // that of the CUP the destination subnet halted at.
            .with_current_time()
            // Writing a checkpoint is not part of the check.
            .with_checkpoints_enabled(false)
            .build();
        install_subnet_record(&state_machine, &registry_data_provider, subnet_record);

        // Panics if a critical error was raised.
        state_machine.tick();

        let executed_round = ExecutedRound {
            height: state_machine.state_manager.latest_state_height(),
            canister_count: state_machine.get_latest_state().canister_states().len(),
        };
        drop_and_wait_for_teardown(state_machine, logger);
        executed_round
    }));

    outcome.map_err(|panic| {
        RecoveryError::ValidationFailed(format!(
            "Executing a round on the merged state failed: {}",
            panic_message(panic.as_ref())
        ))
    })
}

/// Replaces the subnet record the [StateMachine] created for itself with
/// `subnet_record`, keeping only the membership of the former, at a new
/// registry version, and makes the [StateMachine] use that version.
fn install_subnet_record(
    state_machine: &StateMachine,
    registry_data_provider: &ProtoRegistryDataProvider,
    mut subnet_record: SubnetRecord,
) {
    let subnet_id = state_machine.get_subnet_id();
    let registry_version = state_machine.registry_client.get_latest_version();
    let own_subnet_record = state_machine
        .registry_client
        .get_subnet_record(subnet_id, registry_version)
        .expect("Failed to read the subnet record of the StateMachine")
        .expect("The StateMachine has no subnet record");
    assert_eq!(
        own_subnet_record.membership.len(),
        subnet_record.membership.len(),
        "The StateMachine has as many nodes as the subnet record lists"
    );
    subnet_record.membership = own_subnet_record.membership;
    registry_data_provider
        .add(
            &make_subnet_record_key(subnet_id),
            registry_version.increment(),
            Some(subnet_record),
        )
        .expect("Failed to add the subnet record to the registry of the StateMachine");
    state_machine.reload_registry();
}

/// Drops `state_machine` and waits until all of its components have released
/// its state directory, so that the directory can be removed.
pub(crate) fn drop_and_wait_for_teardown(state_machine: StateMachine, logger: &Logger) {
    let state_manager = state_machine.state_manager.clone();
    drop(state_machine);
    let start = Instant::now();
    while Arc::strong_count(&state_manager) > 1 {
        if start.elapsed() > STATE_MACHINE_TEARDOWN_TIMEOUT {
            warn!(
                logger,
                "The StateMachine has not released its state directory within {:?}",
                STATE_MACHINE_TEARDOWN_TIMEOUT
            );
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // Waits for the asynchronous operations of the state manager to finish.
    drop(state_manager);
}

fn panic_message(panic: &(dyn Any + Send)) -> String {
    if let Some(message) = panic.downcast_ref::<String>() {
        return message.clone();
    }
    if let Some(message) = panic.downcast_ref::<&str>() {
        return message.to_string();
    }
    "unknown panic".to_string()
}

#[cfg(test)]
mod tests;
