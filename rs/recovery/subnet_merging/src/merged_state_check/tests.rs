use super::*;

use ic_base_types::{CanisterId, PrincipalId};
use ic_protobuf::registry::subnet::v1::SubnetType as SubnetTypeProto;
use ic_recovery::CHECKPOINTS;
use ic_registry_routing_table::CanisterIdRange;
use ic_state_layout::StateLayout;
use ic_subnet_tools::state_tool_helper::merge_checkpoints;
use ic_types::Time;
use ic_types_cycles::Cycles;
use slog::o;
use std::{
    path::PathBuf,
    time::{Duration, SystemTime},
};
use tempfile::TempDir;

/// The smallest valid Wasm module.
const EMPTY_WASM: &[u8] = b"\x00asm\x01\x00\x00\x00";

/// The height of the merged checkpoint, past the heights of the checkpoints it
/// is merged from, like the recovery height of an actual merge.
const MERGED_HEIGHT: Height = Height::new(1000);

fn source_subnet_id() -> SubnetId {
    SubnetId::from(PrincipalId::new_subnet_test_id(1))
}

fn destination_subnet_id() -> SubnetId {
    SubnetId::from(PrincipalId::new_subnet_test_id(2))
}

fn nns_subnet_id() -> SubnetId {
    SubnetId::from(PrincipalId::new_subnet_test_id(3))
}

fn logger() -> Logger {
    Logger::root(slog::Discard, o!())
}

fn canister_id_range(start: u64, end: u64) -> CanisterIdRange {
    CanisterIdRange {
        start: CanisterId::from_u64(start),
        end: CanisterId::from_u64(end),
    }
}

/// The routing table before the merge: each of the three subnets hosts one
/// canister ID range.
fn routing_table_before_merge() -> RoutingTable {
    let mut routing_table = RoutingTable::new();
    for (range, subnet_id) in [
        (canister_id_range(0, 0xfffff), destination_subnet_id()),
        (canister_id_range(0x100000, 0x1fffff), source_subnet_id()),
        (canister_id_range(0x200000, 0x2fffff), nns_subnet_id()),
    ] {
        routing_table.insert(range, subnet_id).unwrap();
    }
    routing_table
}

/// A subnet record like that of a halted destination subnet of a merge.
fn destination_subnet_record() -> SubnetRecord {
    SubnetRecord {
        membership: (0..4)
            .map(|index| PrincipalId::new_node_test_id(index).to_vec())
            .collect(),
        subnet_type: SubnetTypeProto::Application as i32,
        max_number_of_canisters: 100,
        dkg_interval_length: 499,
        halt_at_cup_height: true,
        ..Default::default()
    }
}

/// Writes a checkpoint of `subnet_id` with a single canister to `state_dir`,
/// at a batch time past `time`, and returns the checkpoint's directory.
fn write_checkpoint_with_canister(subnet_id: SubnetId, state_dir: &Path, time: Time) -> PathBuf {
    let state_machine = StateMachineBuilder::new()
        .with_state_machine_state_dir(Box::new(state_dir.to_path_buf()))
        .with_subnet_id(subnet_id)
        .with_subnet_type(SubnetType::Application)
        .with_nns_subnet_id(nns_subnet_id())
        .with_routing_table(routing_table_before_merge())
        .with_time(time)
        .build();
    let canister_id = state_machine.create_canister_with_cycles(
        None,
        Cycles::new(1 << 50),
        /* settings= */ None,
    );
    state_machine
        .install_existing_canister(canister_id, EMPTY_WASM.to_vec(), /* payload= */ vec![])
        .unwrap();
    state_machine.checkpointed_tick();
    state_machine.await_state_hash();
    let height = state_machine.state_manager.latest_state_height();
    drop_and_wait_for_teardown(state_machine, &logger());

    state_dir
        .join(CHECKPOINTS)
        .join(StateLayout::checkpoint_name(height))
}

/// Merges checkpoints of the source and destination subnets, each holding one
/// canister and written at a batch time past `time`, and returns the state
/// directory holding the merged checkpoint at `MERGED_HEIGHT`.
fn write_merged_state(root: &Path, time: Time) -> PathBuf {
    let destination_checkpoint =
        write_checkpoint_with_canister(destination_subnet_id(), &root.join("destination"), time);
    let source_checkpoint =
        write_checkpoint_with_canister(source_subnet_id(), &root.join("source"), time);

    let merged_state_dir = root.join("merged");
    merge_checkpoints(
        &destination_checkpoint,
        &source_checkpoint,
        &merged_state_dir
            .join(CHECKPOINTS)
            .join(StateLayout::checkpoint_name(MERGED_HEIGHT)),
    )
    .unwrap();
    merged_state_dir
}

fn merged_subnet() -> MergedSubnet {
    MergedSubnet {
        subnet_id: destination_subnet_id(),
        subnet_record: destination_subnet_record(),
        routing_table: route_source_ranges_to_destination(
            routing_table_before_merge(),
            source_subnet_id(),
            destination_subnet_id(),
        )
        .unwrap(),
        nns_subnet_id: nns_subnet_id(),
    }
}

#[test]
fn source_ranges_are_routed_to_destination() {
    let routing_table = route_source_ranges_to_destination(
        routing_table_before_merge(),
        source_subnet_id(),
        destination_subnet_id(),
    )
    .unwrap();

    assert!(routing_table.ranges(source_subnet_id()).is_empty());
    assert_eq!(
        routing_table
            .ranges(destination_subnet_id())
            .iter()
            .copied()
            .collect::<Vec<CanisterIdRange>>(),
        vec![canister_id_range(0, 0x1fffff)]
    );
    assert_eq!(
        routing_table
            .ranges(nns_subnet_id())
            .iter()
            .copied()
            .collect::<Vec<CanisterIdRange>>(),
        vec![canister_id_range(0x200000, 0x2fffff)]
    );
}

#[test]
fn round_is_executed_on_merged_state() {
    let root = TempDir::new().unwrap();
    let merged_state_dir = write_merged_state(root.path(), ic_types::time::GENESIS);

    let executed_round =
        execute_round_on_state(&merged_state_dir, merged_subnet(), &logger()).unwrap();

    assert_eq!(
        executed_round,
        ExecutedRound {
            height: MERGED_HEIGHT.increment(),
            canister_count: 2,
        }
    );
}

#[test]
fn critical_error_fails_the_round() {
    // The merged state is from the future, so the batch time of the round
    // (the current time) does not increase, which is a critical error.
    let root = TempDir::new().unwrap();
    let future = Time::try_from(SystemTime::now() + Duration::from_secs(365 * 24 * 60 * 60))
        .expect("Failed to convert the time");
    let merged_state_dir = write_merged_state(root.path(), future);

    let err = execute_round_on_state(&merged_state_dir, merged_subnet(), &logger())
        .unwrap_err()
        .to_string();

    assert!(err.contains("mr_non_increasing_batch_time"), "{err}");
}

#[test]
fn subnet_record_without_members_is_rejected() {
    let root = TempDir::new().unwrap();
    let mut merged_subnet = merged_subnet();
    merged_subnet.subnet_record.membership.clear();

    let err = execute_round_on_state(root.path(), merged_subnet, &logger())
        .unwrap_err()
        .to_string();

    assert!(err.contains("no members"), "{err}");
}
