use super::*;
use crate::commands::manifest::compute_manifest;
use ic_config::subnet_config::SchedulerConfig;
use ic_protobuf::registry::subnet::v1 as pb_subnet;
use ic_protobuf::state::canister_state_bits::v1::CanisterStateBits;
use ic_protobuf::state::ingress::v1 as pb_ingress;
use ic_protobuf::state::system_metadata::v1 as pb_metadata;
use ic_state_layout::{CheckpointLayout, WriteOnly};
use ic_state_machine_tests::{StateMachine, StateMachineBuilder, StateMachineConfig};
use ic_types::ingress::{IngressState, IngressStatus, WasmResult};
use ic_types::messages::MessageId;
use ic_types::time::UNIX_EPOCH;
use ic_types::{CanisterId, NumBytes, NumInstructions, PrincipalId, UserId};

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

/// The height of the checkpoint at `checkpoint_dir`, which is named after it.
fn checkpoint_height(checkpoint_dir: &Path) -> Height {
    let name = checkpoint_dir.file_name().unwrap().to_str().unwrap();
    Height::new(u64::from_str_radix(name, 16).unwrap())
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

    check_invariants(
        checkpoint_dir.clone(),
        checkpoint_height(&checkpoint_dir),
        &[],
        &subnet_record,
        logger(),
    )
    .unwrap();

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

    let err = check_invariants(
        checkpoint_dir.clone(),
        checkpoint_height(&checkpoint_dir),
        &[],
        &application_subnet_record(),
        logger(),
    )
    .unwrap_err();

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

    let err = check_invariants(
        checkpoint_dir.clone(),
        checkpoint_height(&checkpoint_dir),
        &[],
        &subnet_record,
        logger(),
    )
    .unwrap_err();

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

    let err = check_invariants(
        checkpoint_dir.clone(),
        checkpoint_height(&checkpoint_dir),
        &[],
        &application_subnet_record(),
        logger(),
    )
    .unwrap_err();

    assert!(err.contains("1 violation(s)"), "{err}");
    assert!(err.contains("compute allocations of 200%"), "{err}");
}

#[test]
fn missing_checkpoint_fails_to_load() {
    let tmp = tempfile::TempDir::new().unwrap();
    let checkpoint_dir = tmp.path().join("missing");

    let err = check_invariants(
        checkpoint_dir,
        Height::new(0),
        &[],
        &application_subnet_record(),
        logger(),
    )
    .unwrap_err();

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

/// The instructions a single execution slice may take in the state machine of
/// [checkpoint_with_aborted_ingress_execution].
const SLICE_INSTRUCTION_LIMIT: u64 = 1_000_000;

/// A canister whose `update` method takes many execution slices.
const LONG_UPDATE_WAT: &str = r#"
    (module
        (import "ic0" "msg_reply" (func $msg_reply))
        (func (export "canister_update update")
            (local $i i32)
            (local.set $i (i32.const 10000000))
            (loop $loop
                (local.set $i (i32.sub (local.get $i) (i32.const 1)))
                (br_if $loop (local.get $i)))
            (call $msg_reply))
        (memory 1))"#;

/// A state machine whose checkpoint holds a canister with the aborted execution
/// of an ingress message, the ID of that canister, the ID of the message, and
/// the directory of the checkpoint.
fn checkpoint_with_aborted_ingress_execution() -> (StateMachine, CanisterId, MessageId, PathBuf) {
    // A system subnet, like the state machines of the other tests, so that
    // canisters need no cycles.
    let subnet_config = SubnetConfig::new(SubnetType::System);
    let subnet_config = SubnetConfig {
        scheduler_config: SchedulerConfig {
            max_instructions_per_message: NumInstructions::from(1_000 * SLICE_INSTRUCTION_LIMIT),
            max_instructions_per_slice: NumInstructions::from(SLICE_INSTRUCTION_LIMIT),
            max_instructions_per_install_code: NumInstructions::from(
                1_000 * SLICE_INSTRUCTION_LIMIT,
            ),
            max_instructions_per_install_code_slice: NumInstructions::from(SLICE_INSTRUCTION_LIMIT),
            max_instructions_per_query_message: NumInstructions::from(SLICE_INSTRUCTION_LIMIT),
            // A single slice per round.
            max_instructions_per_round: NumInstructions::from(3 * SLICE_INSTRUCTION_LIMIT / 2),
            instruction_overhead_per_execution: NumInstructions::from(0),
            instruction_overhead_per_canister: NumInstructions::from(0),
            ..subnet_config.scheduler_config
        },
        ..subnet_config
    };
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            subnet_config,
            ExecutionConfig::default(),
        )))
        .build();
    let canister_id = env.install_canister_wat(LONG_UPDATE_WAT, vec![], None);

    let message_id = env.send_ingress(PrincipalId::new_anonymous(), canister_id, "update", vec![]);
    env.tick();
    // Checkpointing aborts the paused execution.
    env.checkpointed_tick();
    env.state_manager.flush_tip_channel();
    assert_eq!(
        ingress_state(&env.ingress_status(&message_id)),
        Some(IngressState::Processing)
    );

    let checkpoint_dir = latest_checkpoint_dir(&env);
    (env, canister_id, message_id, checkpoint_dir)
}

/// The directory of the latest checkpoint of `env`.
fn latest_checkpoint_dir(env: &StateMachine) -> PathBuf {
    let state_layout = env.state_manager.state_layout();
    let height = *state_layout
        .verified_checkpoint_heights()
        .unwrap()
        .last()
        .unwrap();
    state_layout
        .checkpoint_verified(height)
        .unwrap()
        .raw_path()
        .to_path_buf()
}

fn ingress_state(status: &IngressStatus) -> Option<IngressState> {
    match status {
        IngressStatus::Known { state, .. } => Some(state.clone()),
        IngressStatus::Unknown => None,
    }
}

/// The status of an ingress message addressed to `receiver` in `state`.
fn ingress_status(receiver: CanisterId, state: IngressState) -> IngressStatus {
    IngressStatus::Known {
        receiver: receiver.get(),
        user_id: UserId::from(PrincipalId::new_anonymous()),
        time: UNIX_EPOCH,
        state,
    }
}

/// Marks the checkpoint at `checkpoint_dir` as resulting from a subnet merge.
fn mark_merged(checkpoint_dir: &Path) {
    CheckpointLayout::<WriteOnly>::new_untracked(checkpoint_dir.to_path_buf(), Height::new(0))
        .unwrap()
        .subnet_merged_marker()
        .serialize(pb_metadata::SubnetMerged { merged: true })
        .unwrap();
}

/// Makes `statuses` the ingress history of the checkpoint at `checkpoint_dir`.
fn write_ingress_history(
    checkpoint_dir: &Path,
    statuses: impl IntoIterator<Item = (MessageId, IngressStatus)>,
) {
    let mut ingress_history = IngressHistoryState::new();
    for (message_id, status) in statuses {
        ingress_history.insert(
            message_id,
            status,
            UNIX_EPOCH,
            NumBytes::new(u64::MAX),
            |_| {},
        );
    }
    CheckpointLayout::<WriteOnly>::new_untracked(checkpoint_dir.to_path_buf(), Height::new(0))
        .unwrap()
        .ingress_history()
        .serialize(pb_ingress::IngressHistoryState::from(&ingress_history))
        .unwrap();
}

/// A directory holding only an ingress history file with `statuses`, which is
/// all of a checkpoint that a state was merged from that is read.
fn checkpoint_with_ingress_history(
    statuses: impl IntoIterator<Item = (MessageId, IngressStatus)>,
) -> tempfile::TempDir {
    let dir = tempfile::TempDir::new().unwrap();
    write_ingress_history(dir.path(), statuses);
    dir
}

#[test]
fn invariants_hold_for_merged_state_with_in_progress_ingress_message() {
    let (_env, _canister_id, _message_id, checkpoint_dir) =
        checkpoint_with_aborted_ingress_execution();
    mark_merged(&checkpoint_dir);
    let manifest = compute_manifest(&checkpoint_dir).unwrap();

    check_invariants(
        checkpoint_dir.clone(),
        checkpoint_height(&checkpoint_dir),
        std::slice::from_ref(&checkpoint_dir),
        &application_subnet_record(),
        logger(),
    )
    .unwrap();

    assert_eq!(compute_manifest(&checkpoint_dir).unwrap(), manifest);
}

#[test]
fn after_merge_records_in_progress_ingress_message_of_other_subnet() {
    let (_env, canister_id, message_id, checkpoint_dir) =
        checkpoint_with_aborted_ingress_execution();
    mark_merged(&checkpoint_dir);
    // The in-progress message comes from the other subnet, whose ingress history
    // the merged state does not hold.
    let statuses: Vec<_> = read_ingress_history(&checkpoint_dir)
        .unwrap()
        .statuses()
        .filter(|(id, _)| **id != message_id)
        .map(|(id, status)| (id.clone(), status.clone()))
        .collect();
    write_ingress_history(&checkpoint_dir, statuses);
    let other_subnet_checkpoint = checkpoint_with_ingress_history([(
        message_id,
        ingress_status(canister_id, IngressState::Processing),
    )]);

    check_invariants(
        checkpoint_dir.clone(),
        checkpoint_height(&checkpoint_dir),
        &[checkpoint_dir, other_subnet_checkpoint.path().to_path_buf()],
        &application_subnet_record(),
        logger(),
    )
    .unwrap();
}

#[test]
fn in_progress_ingress_message_with_terminal_status_violates_invariants() {
    let (_env, canister_id, message_id, checkpoint_dir) =
        checkpoint_with_aborted_ingress_execution();
    mark_merged(&checkpoint_dir);
    write_ingress_history(
        &checkpoint_dir,
        [(
            message_id.clone(),
            ingress_status(
                canister_id,
                IngressState::Completed(WasmResult::Reply(vec![])),
            ),
        )],
    );

    let err = check_invariants(
        checkpoint_dir.clone(),
        checkpoint_height(&checkpoint_dir),
        &[],
        &application_subnet_record(),
        logger(),
    )
    .unwrap_err();

    assert!(err.contains("1 violation(s)"), "{err}");
    assert!(
        err.contains(&format!(
            "in-progress ingress message {message_id} has the unexpected status replied"
        )),
        "{err}"
    );
}

#[test]
fn ingress_message_missing_from_merged_ingress_history_violates_invariants() {
    let (_env, canister_ids, checkpoint_dir) = checkpoint_with_canisters(1);
    mark_merged(&checkpoint_dir);
    // Neither in the ingress history of the merged state nor in progress, so
    // `after_merge` does not record it either.
    let message_id = MessageId::from([7; 32]);
    let other_subnet_checkpoint = checkpoint_with_ingress_history([(
        message_id.clone(),
        ingress_status(canister_ids[0], IngressState::Processing),
    )]);
    let entry_count = read_ingress_history(&checkpoint_dir).unwrap().len();

    let err = check_invariants(
        checkpoint_dir.clone(),
        checkpoint_height(&checkpoint_dir),
        &[
            checkpoint_dir.clone(),
            other_subnet_checkpoint.path().to_path_buf(),
        ],
        &application_subnet_record(),
        logger(),
    )
    .unwrap_err();

    assert!(err.contains("2 violation(s)"), "{err}");
    assert!(
        err.contains(&format!(
            "1 message(s) in the ingress history of the checkpoint {} have no entry in the \
             ingress history of the state: {message_id}",
            other_subnet_checkpoint.path().display()
        )),
        "{err}"
    );
    assert!(
        err.contains(&format!(
            "the ingress history of the state has {entry_count} entries, but those of the \
             checkpoints it was merged from have {} entries in total",
            entry_count + 1
        )),
        "{err}"
    );
}

#[test]
fn ingress_history_entry_of_no_merged_subnet_violates_invariants() {
    let (_env, _canister_ids, checkpoint_dir) = checkpoint_with_canisters(1);
    mark_merged(&checkpoint_dir);
    // The merged state holds an entry that neither subnet's ingress history has.
    let statuses: Vec<_> = read_ingress_history(&checkpoint_dir)
        .unwrap()
        .statuses()
        .map(|(id, status)| (id.clone(), status.clone()))
        .collect();
    let entry_count = statuses.len();
    assert!(entry_count > 0);
    let input_checkpoint = checkpoint_with_ingress_history(statuses.into_iter().skip(1));

    let err = check_invariants(
        checkpoint_dir.clone(),
        checkpoint_height(&checkpoint_dir),
        &[input_checkpoint.path().to_path_buf()],
        &application_subnet_record(),
        logger(),
    )
    .unwrap_err();

    assert!(err.contains("1 violation(s)"), "{err}");
    assert!(
        err.contains(&format!(
            "the ingress history of the state has {entry_count} entries, but those of the \
             checkpoints it was merged from have {} entries in total",
            entry_count - 1
        )),
        "{err}"
    );
}

#[test]
fn state_merged_from_checkpoints_without_merged_marker_violates_invariants() {
    let (_env, _canister_ids, checkpoint_dir) = checkpoint_with_canisters(1);

    let err = check_invariants(
        checkpoint_dir.clone(),
        checkpoint_height(&checkpoint_dir),
        &[checkpoint_dir],
        &application_subnet_record(),
        logger(),
    )
    .unwrap_err();

    assert!(err.contains("1 violation(s)"), "{err}");
    assert!(
        err.contains("the state is not marked as resulting from a subnet merge"),
        "{err}"
    );
}
