use super::*;
use crate::commands::manifest::compute_manifest;
use ic_state_layout::{CheckpointLayout, WriteOnly};
use ic_state_machine_tests::{StateMachine, StateMachineBuilder};
use ic_types::CanisterId;

/// The size of a Wasm page in bytes.
const WASM_PAGE_SIZE: u64 = 64 * 1024;

fn logger() -> slog::Logger {
    slog::Logger::root(slog::Discard, slog::o!())
}

/// A state machine with a canister that has some Wasm memory, and the
/// directory of a checkpoint of its state.
fn checkpoint_with_canister() -> (StateMachine, CanisterId, PathBuf) {
    let env = StateMachineBuilder::new().build();
    let canister_id = env.install_canister_wat(r#"(module (memory 1))"#, vec![], None);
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
    (env, canister_id, checkpoint_dir)
}

#[test]
fn invariants_hold_for_checkpoint_which_is_left_unchanged() {
    let (_env, _canister_id, checkpoint_dir) = checkpoint_with_canister();
    let manifest = compute_manifest(&checkpoint_dir).unwrap();

    check_invariants(checkpoint_dir.clone(), logger()).unwrap();

    assert_eq!(compute_manifest(&checkpoint_dir).unwrap(), manifest);
}

#[test]
fn canister_exceeding_wasm_memory_limit_violates_invariants() {
    let (_env, canister_id, checkpoint_dir) = checkpoint_with_canister();

    // Grow the canister's Wasm memory past the limit.
    let layout =
        CheckpointLayout::<WriteOnly>::new_untracked(checkpoint_dir.clone(), Height::new(0))
            .unwrap();
    let canister_file = layout.canister(&canister_id).unwrap().canister();
    let read_only_layout =
        CompleteCheckpointLayout::new_untracked(checkpoint_dir.clone(), Height::new(0)).unwrap();
    let mut bits = read_only_layout
        .canister(&canister_id)
        .unwrap()
        .canister()
        .deserialize()
        .unwrap();
    let max_wasm_pages = HypervisorConfig::default().max_wasm_memory_size.get() / WASM_PAGE_SIZE;
    bits.execution_state_bits.as_mut().unwrap().heap_size =
        u32::try_from(max_wasm_pages + 1).unwrap();
    canister_file.serialize(bits).unwrap();

    let err = check_invariants(checkpoint_dir, logger()).unwrap_err();
    assert!(err.contains("1 canister(s)"), "{err}");
    assert!(err.contains(&canister_id.to_string()), "{err}");
    assert!(err.contains("Wasm memory"), "{err}");
}

#[test]
fn missing_checkpoint_fails_to_load() {
    let tmp = tempfile::TempDir::new().unwrap();
    let checkpoint_dir = tmp.path().join("missing");

    let err = check_invariants(checkpoint_dir, logger()).unwrap_err();
    assert!(err.contains("failed to load the checkpoint"), "{err}");
}
