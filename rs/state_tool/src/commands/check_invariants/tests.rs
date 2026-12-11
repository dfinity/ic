use super::*;
use crate::commands::manifest::compute_manifest;
use ic_protobuf::registry::subnet::v1 as pb_subnet;
use ic_protobuf::state::canister_state_bits::v1::CanisterStateBits;
use ic_state_layout::{CheckpointLayout, WriteOnly};
use ic_state_machine_tests::{StateMachine, StateMachineBuilder};
use ic_types::CanisterId;
use std::path::Path;

/// The size of a Wasm page in bytes.
const WASM_PAGE_SIZE: u64 = 64 * 1024;

fn logger() -> slog::Logger {
    slog::Logger::root(slog::Discard, slog::o!())
}

/// The record of an application subnet with default settings.
fn application_subnet_record() -> SubnetRecord {
    SubnetRecord {
        subnet_type: pb_subnet::SubnetType::Application as i32,
        ..Default::default()
    }
}

/// A state machine with `canister_count` canisters that have some Wasm memory,
/// their IDs, and the directory of a checkpoint of its state.
fn checkpoint_with_canisters(canister_count: usize) -> (StateMachine, Vec<CanisterId>, PathBuf) {
    let env = StateMachineBuilder::new().build();
    let canister_ids = (0..canister_count)
        .map(|_| env.install_canister_wat(r#"(module (memory 1))"#, vec![], None))
        .collect::<Vec<CanisterId>>();
    env.checkpointed_tick();
    env.state_manager.flush_tip_channel();
    let state_layout = env.state_manager.state_layout();
    let height = *state_layout
        .verified_checkpoint_heights()
        .unwrap()
        .last()
        .unwrap();
    let checkpoint_dir = state_layout
        .checkpoint_verified(height)
        .unwrap()
        .raw_path()
        .to_path_buf();
    (env, canister_ids, checkpoint_dir)
}

/// Rewrites the canister state bits of `canister_id` in the checkpoint at
/// `checkpoint_dir` with `modify`.
fn modify_canister_bits(
    checkpoint_dir: &Path,
    canister_id: &CanisterId,
    modify: impl FnOnce(&mut CanisterStateBits),
) {
    let read_only_layout =
        CompleteCheckpointLayout::new_untracked(checkpoint_dir.to_path_buf(), Height::new(0))
            .unwrap();
    let mut bits = read_only_layout
        .canister(canister_id)
        .unwrap()
        .canister()
        .deserialize()
        .unwrap();
    modify(&mut bits);
    let layout =
        CheckpointLayout::<WriteOnly>::new_untracked(checkpoint_dir.to_path_buf(), Height::new(0))
            .unwrap();
    layout
        .canister(canister_id)
        .unwrap()
        .canister()
        .serialize(bits)
        .unwrap();
}

#[test]
fn invariants_hold_for_checkpoint_which_is_left_unchanged() {
    let (_env, _canister_ids, checkpoint_dir) = checkpoint_with_canisters(1);
    let manifest = compute_manifest(&checkpoint_dir).unwrap();
    // A subnet at its maximum number of canisters is not over capacity.
    let subnet_record = SubnetRecord {
        max_number_of_canisters: 1,
        ..application_subnet_record()
    };

    check_invariants(checkpoint_dir.clone(), &subnet_record, logger()).unwrap();

    assert_eq!(compute_manifest(&checkpoint_dir).unwrap(), manifest);
}

#[test]
fn canister_exceeding_wasm_memory_limit_violates_invariants() {
    let (_env, canister_ids, checkpoint_dir) = checkpoint_with_canisters(1);
    let canister_id = canister_ids[0];
    let max_wasm_pages = HypervisorConfig::default().max_wasm_memory_size.get() / WASM_PAGE_SIZE;
    modify_canister_bits(&checkpoint_dir, &canister_id, |bits| {
        bits.execution_state_bits.as_mut().unwrap().heap_size =
            u32::try_from(max_wasm_pages + 1).unwrap();
    });

    let err = check_invariants(checkpoint_dir, &application_subnet_record(), logger()).unwrap_err();

    assert!(err.contains("1 violation(s)"), "{err}");
    assert!(err.contains(&canister_id.to_string()), "{err}");
    assert!(err.contains("Wasm memory"), "{err}");
}

#[test]
fn state_exceeding_capacities_reports_every_violation() {
    let (_env, _canister_ids, checkpoint_dir) = checkpoint_with_canisters(2);
    let subnet_record = SubnetRecord {
        max_number_of_canisters: 1,
        resource_limits: Some(pb_subnet::ResourceLimits {
            maximum_state_size: Some(1),
            ..Default::default()
        }),
        ..application_subnet_record()
    };

    let err = check_invariants(checkpoint_dir, &subnet_record, logger()).unwrap_err();

    assert!(err.contains("2 violation(s)"), "{err}");
    assert!(
        err.contains("2 canisters exceed the maximum number of canisters 1"),
        "{err}"
    );
    assert!(err.contains("exceeds the capacity of 1 bytes"), "{err}");
}

#[test]
fn compute_allocations_exceeding_capacity_violate_invariants() {
    let (_env, canister_ids, checkpoint_dir) = checkpoint_with_canisters(2);
    for canister_id in &canister_ids {
        modify_canister_bits(&checkpoint_dir, canister_id, |bits| {
            bits.compute_allocation = 100;
        });
    }

    let err = check_invariants(checkpoint_dir, &application_subnet_record(), logger()).unwrap_err();

    assert!(err.contains("1 violation(s)"), "{err}");
    assert!(err.contains("compute allocations of 200%"), "{err}");
}

#[test]
fn missing_checkpoint_fails_to_load() {
    let tmp = tempfile::TempDir::new().unwrap();
    let checkpoint_dir = tmp.path().join("missing");

    let err = check_invariants(checkpoint_dir, &application_subnet_record(), logger()).unwrap_err();

    assert!(err.contains("failed to load the checkpoint"), "{err}");
}

#[test]
fn raised_critical_errors_lists_each_type_with_its_count() {
    let metrics_registry = MetricsRegistry::new();
    let first = metrics_registry.error_counter("first_error");
    let second = metrics_registry.error_counter("second_error");
    metrics_registry.error_counter("unraised_error");
    first.inc();
    second.inc_by(2);

    assert_eq!(
        raised_critical_errors(&metrics_registry),
        BTreeMap::from([
            ("first_error".to_string(), 1),
            ("second_error".to_string(), 2),
        ])
    );
}

#[test]
fn no_critical_errors_are_raised_by_default() {
    assert!(raised_critical_errors(&MetricsRegistry::new()).is_empty());
}
