use assert_matches::assert_matches;
use ic_base_types::PrincipalId;
use ic_config::execution_environment::TEST_DEFAULT_LOG_MEMORY_USAGE;
use ic_error_types::{ErrorCode, RejectCode, UserError};
use ic_interfaces::execution_environment::MessageMemoryUsage;
use ic_management_canister_types_private::{
    CanisterChange, CanisterChangeDetails, CanisterChangeOrigin, CanisterInstallMode,
    CanisterInstallModeV2, EmptyBlob, InstallChunkedCodeArgs, InstallChunkedCodeArgsLegacy,
    InstallCodeArgs, InstallCodeArgsV2, Method, Payload, UploadChunkArgs, UploadChunkReply,
};
use ic_registry_routing_table::{CanisterIdRange, RoutingTable};
use ic_replicated_state::{
    ExecutionTask, ReplicatedState,
    canister_state::{
        NextExecution, execution_state::WasmExecutionMode, system_state::wasm_chunk_store,
    },
    metadata_state::testing::{NetworkTopologyTesting, SystemMetadataTesting},
    testing::SystemStateTesting,
};
use ic_test_utilities_execution_environment::{
    ExecutionTest, ExecutionTestBuilder, check_ingress_status, get_reply,
};
use ic_test_utilities_metrics::fetch_int_counter;
use ic_types::ingress::{IngressState, IngressStatus, WasmResult};
use ic_types::messages::MessageId;
use ic_types::{
    CanisterId, ComputeAllocation, DEFAULT_AGGREGATE_LOG_MEMORY_LIMIT, MemoryAllocation, NumBytes,
    NumInstructions,
};
use ic_types_cycles::{CompoundCycles, Cycles, CyclesUseCase, Instructions, NominalCycles};
use ic_types_test_utils::ids::{canister_test_id, subnet_test_id, user_test_id};
use ic_universal_canister::{UNIVERSAL_CANISTER_WASM, call_args, wasm};
use maplit::btreemap;
use more_asserts::{assert_gt, assert_le};
use std::collections::BTreeSet;
use std::mem::size_of;
use std::sync::Arc;

const WASM_EXECUTION_MODE: WasmExecutionMode = WasmExecutionMode::Wasm32;

const DTS_INSTALL_WAT: &str = r#"
    (module
        (import "ic0" "stable_grow" (func $stable_grow (param i32) (result i32)))
        (import "ic0" "stable_read"
            (func $stable_read (param $dst i32) (param $offset i32) (param $size i32))
        )
        (import "ic0" "stable_write"
            (func $stable_write (param $offset i32) (param $src i32) (param $size i32))
        )
        (import "ic0" "msg_reply" (func $msg_reply))
        (import "ic0" "msg_reply_data_append"
            (func $msg_reply_data_append (param i32 i32))
        )
        (func (export "canister_query read")
            (call $stable_read (i32.const 0) (i32.const 0) (i32.const 10))
            (call $msg_reply_data_append
                (i32.const 0) ;; the counter from heap[0]
                (i32.const 10)) ;; length
            (call $msg_reply)
        )
        (func $start
            (drop (memory.grow (i32.const 1)))
            (memory.fill (i32.const 0) (i32.const 12) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 12) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 12) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 12) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 12) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 12) (i32.const 50000))
        )
        (func (export "canister_init")
            (drop (memory.grow (i32.const 1)))
            (memory.fill (i32.const 0) (i32.const 12) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 12) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 12) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 12) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 12) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 12) (i32.const 50000))
        )
        (start $start)
        (memory 0 20)
    )"#;

#[test]
fn dts_resume_works_in_install_code() {
    const INSTRUCTION_LIMIT: u64 = 50_000_000;
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(INSTRUCTION_LIMIT)
        .with_install_code_slice_instruction_limit(132_000)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .build();
    let canister_id = test.create_canister(Cycles::new(1_000_000_000_000_000));
    let payload = InstallCodeArgs {
        mode: CanisterInstallMode::Install,
        canister_id: canister_id.get(),
        wasm_module: wat::parse_str(DTS_INSTALL_WAT).unwrap(),
        arg: vec![],
        sender_canister_version: None,
    };
    let original_system_state = test.canister_state(canister_id).system_state.clone();
    let original_execution_cost = test.canister_execution_cost(canister_id);
    let ingress_id = test.dts_install_code(payload);
    while test.canister_state(canister_id).next_execution() == NextExecution::ContinueInstallCode {
        assert_eq!(
            test.canister_state(canister_id).system_state.balance(),
            original_system_state.balance()
                - test
                    .cycles_account_manager()
                    .execution_cost(
                        NumInstructions::from(INSTRUCTION_LIMIT),
                        test.get_own_subnet_cycles_config(),
                        WASM_EXECUTION_MODE,
                    )
                    .real(),
        );
        test.execute_slice(canister_id);
    }
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None
    );
    assert_eq!(
        test.canister_state(canister_id).system_state.balance(),
        original_system_state.balance()
            - (test.canister_execution_cost(canister_id) - original_execution_cost).real()
    );
    let ingress_status = test.ingress_status(&ingress_id);
    let result = check_ingress_status(ingress_status).unwrap();
    assert_eq!(result, WasmResult::Reply(EmptyBlob.encode()));
}

fn check_install_code_replay_preserves_canister_log(mode: CanisterInstallMode) {
    for log_capacity in [0, DEFAULT_AGGREGATE_LOG_MEMORY_LIMIT] {
        for trap in [false, true] {
            let mut test = ExecutionTestBuilder::new()
                .with_install_code_instruction_limit(50_000_000)
                .with_install_code_slice_instruction_limit(132_000)
                .with_create_execution_state_base_cost(0)
                .with_cost_to_compile_wasm_instruction(0)
                .with_manual_execution()
                .build();
            let canister_id = test.create_canister(Cycles::new(1_000_000_000_000_000));
            test.canister_state_mut(canister_id)
                .system_state
                .log_memory_store
                .resize_for_testing(log_capacity);

            if mode != CanisterInstallMode::Install {
                // Seed an old log, and a pre-upgrade hook whose log must also
                // survive replay during an upgrade.
                let ingress_id = test.dts_install_code(InstallCodeArgs {
                    mode: CanisterInstallMode::Install,
                    canister_id: canister_id.get(),
                    wasm_module: wat::parse_str(
                        r#"(module
                            (import "ic0" "debug_print" (func $log (param i32 i32)))
                            (memory 1)
                            (data (i32.const 0) "oldpre_upgrade")
                            (func $start (call $log (i32.const 0) (i32.const 3)))
                            (start $start)
                            (func (export "canister_pre_upgrade")
                                (call $log (i32.const 3) (i32.const 11)))
                        )"#,
                    )
                    .unwrap(),
                    arg: vec![],
                    sender_canister_version: None,
                });
                test.execute_message(canister_id);
                check_ingress_status(test.ingress_status(&ingress_id)).unwrap();
            }

            let clean_canister = test.canister_state(canister_id).clone();
            let last_hook = if mode == CanisterInstallMode::Upgrade {
                "canister_post_upgrade"
            } else {
                "canister_init"
            };
            let module = format!(
                r#"(module
                    (import "ic0" "debug_print" (func $log (param i32 i32)))
                    (memory 1)
                    (data (i32.const 0) "startbeforeafter")
                    (func $start (call $log (i32.const 0) (i32.const 5)))
                    (start $start)
                    (func (export "{last_hook}")
                        (call $log (i32.const 5) (i32.const 6))
                        {work}
                        (call $log (i32.const 11) (i32.const 5))
                        {trap}
                    )
                )"#,
                // Keep the earlier hooks short, then force multiple pauses in
                // the last hook so their completed state changes are replayed.
                work = "(memory.fill (i32.const 1024) (i32.const 12) (i32.const 50000))".repeat(12),
                trap = if trap { "unreachable" } else { "" },
            );
            let ingress_id = test.dts_install_code(InstallCodeArgs {
                mode,
                canister_id: canister_id.get(),
                wasm_module: wat::parse_str(module).unwrap(),
                arg: vec![],
                sender_canister_version: None,
            });
            let mut pauses = 0;
            while test.canister_state(canister_id).next_execution()
                == NextExecution::ContinueInstallCode
            {
                assert!(test.canister_state(canister_id).has_paused_install_code());
                pauses += 1;
                // Replaying completed hooks must not publish any changes while
                // install_code is still paused, including records or indices.
                assert_eq!(
                    test.canister_state(canister_id)
                        .system_state
                        .log_memory_store,
                    clean_canister.system_state.log_memory_store,
                );
                test.execute_slice(canister_id);
            }
            assert!(pauses >= 2, "expected multiple resumes, got {pauses}");

            let result = check_ingress_status(test.ingress_status(&ingress_id));
            if trap {
                assert_eq!(result.unwrap_err().code(), ErrorCode::CanisterTrapped);
                assert_eq!(
                    test.canister_state(canister_id).execution_state,
                    clean_canister.execution_state,
                );
            } else {
                assert_eq!(result.unwrap(), WasmResult::Reply(EmptyBlob.encode()));
                assert!(test.canister_state(canister_id).execution_state.is_some());
            }

            let mut expected_contents = match mode {
                CanisterInstallMode::Install | CanisterInstallMode::Reinstall => vec![],
                CanisterInstallMode::Upgrade => vec![b"old".to_vec(), b"pre_upgrade".to_vec()],
            };
            expected_contents.extend([b"start".to_vec(), b"before".to_vec(), b"after".to_vec()]);
            let first_idx = u64::from(mode == CanisterInstallMode::Reinstall);
            let store = &test
                .canister_state(canister_id)
                .system_state
                .log_memory_store;
            assert_eq!(
                store.next_idx(),
                first_idx + expected_contents.len() as u64 + u64::from(trap),
            );
            let records = store.all_records_for_testing();
            if log_capacity == 0 {
                assert!(records.is_empty());
            } else {
                assert_eq!(records.len(), expected_contents.len() + usize::from(trap));
                for (i, record) in records.iter().enumerate() {
                    assert_eq!(record.idx, first_idx + i as u64);
                }
                for (record, expected_content) in records.iter().zip(expected_contents) {
                    assert_eq!(record.content, expected_content);
                }
                if trap {
                    assert!(records.last().unwrap().content.starts_with(b"[TRAP]:"));
                }
            }
        }
    }
}

#[test]
fn dts_install_code_replay_preserves_canister_log() {
    check_install_code_replay_preserves_canister_log(CanisterInstallMode::Install);
}

#[test]
fn dts_reinstall_code_replay_preserves_canister_log() {
    check_install_code_replay_preserves_canister_log(CanisterInstallMode::Reinstall);
}

#[test]
fn dts_upgrade_replay_preserves_canister_log() {
    check_install_code_replay_preserves_canister_log(CanisterInstallMode::Upgrade);
}

/// Returns the cycles consumed for instructions by the given canister so far.
fn consumed_cycles_for_instructions(
    test: &ExecutionTest,
    canister_id: CanisterId,
) -> NominalCycles {
    test.canister_state(canister_id)
        .system_state
        .canister_metrics()
        .consumed_cycles_by_use_cases_monotonic()
        .get(&CyclesUseCase::Instructions)
        .cloned()
        .unwrap_or_default()
}

/// The instruction limits of the DTS `install_code` tests that change the cycles
/// balance of the canister while its execution is paused.
const DTS_INSTALL_CODE_INSTRUCTION_LIMIT: u64 = 50_000_000;
const DTS_INSTALL_CODE_SLICE_INSTRUCTION_LIMIT: u64 = 132_000;

/// A canister with a paused `install_code` execution, along with a snapshot of
/// the accounting counters of that canister taken before the execution started.
///
/// Shared by the tests that decrease and increase the cycles balance of the
/// canister while its `install_code` execution is paused.
struct PausedInstallCode {
    test: ExecutionTest,
    canister_id: CanisterId,
    /// The ingress message of the `install_code` subnet message.
    ingress_id: MessageId,
    /// The cycles balance before the execution cycles were prepaid.
    original_balance: Cycles,
    /// The cycles consumed for instructions.
    original_consumed_cycles: NominalCycles,
    /// The instructions executed by all the slices of the canister.
    original_executed_instructions: NumInstructions,
    /// The accumulated cost of the instructions executed by the canister.
    original_execution_cost: CompoundCycles<Instructions>,
}

/// Starts an `install_code` execution that pauses after its first slice: that
/// slice compiles the Wasm module and executes its `(start)` function, which
/// together exceed the slice instruction limit.
fn install_code_paused_after_first_slice() -> PausedInstallCode {
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(DTS_INSTALL_CODE_INSTRUCTION_LIMIT)
        .with_install_code_slice_instruction_limit(DTS_INSTALL_CODE_SLICE_INSTRUCTION_LIMIT)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .build();
    let canister_id = test.create_canister(Cycles::new(1_000_000_000_000_000));
    let payload = InstallCodeArgs {
        mode: CanisterInstallMode::Install,
        canister_id: canister_id.get(),
        wasm_module: wat::parse_str(DTS_INSTALL_WAT).unwrap(),
        arg: vec![],
        sender_canister_version: None,
    };

    // Snapshot of the accounting counters before the execution cycles are prepaid,
    // which happens when the message execution starts.
    let original_balance = test.canister_state(canister_id).system_state.balance();
    let original_consumed_cycles = consumed_cycles_for_instructions(&test, canister_id);
    let original_executed_instructions = test.canister_executed_instructions(canister_id);
    let original_execution_cost = test.canister_execution_cost(canister_id);

    let ingress_id = test.dts_install_code(payload);

    // The first slice has been executed and the execution is paused.
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::ContinueInstallCode
    );
    assert!(test.canister_state(canister_id).has_paused_install_code());

    // The cycles for the whole instruction limit are prepaid while the execution
    // is paused.
    assert_eq!(
        test.canister_state(canister_id).system_state.balance(),
        original_balance
            - test
                .cycles_account_manager()
                .execution_cost(
                    NumInstructions::from(DTS_INSTALL_CODE_INSTRUCTION_LIMIT),
                    test.get_own_subnet_cycles_config(),
                    WASM_EXECUTION_MODE,
                )
                .real(),
    );

    PausedInstallCode {
        test,
        canister_id,
        ingress_id,
        original_balance,
        original_consumed_cycles,
        original_executed_instructions,
        original_execution_cost,
    }
}

/// Analogously to `dts_resume_fails_due_to_cycles_decrease` for calls,
/// replicated queries, callbacks, and tasks, resuming a paused `install_code`
/// whose canister lost cycles while it was paused fails instead of replaying the
/// recorded steps on a balance that can no longer cover them. The failed
/// execution is charged for exactly the instructions it had already executed,
/// including those of the paused Wasm execution.
#[test]
fn dts_install_code_resume_fails_due_to_cycles_decrease() {
    let PausedInstallCode {
        mut test,
        canister_id,
        ingress_id,
        original_balance,
        original_consumed_cycles,
        original_executed_instructions,
        ..
    } = install_code_paused_after_first_slice();

    // Decrease the cycles balance of the clean canister.
    test.canister_state_mut(canister_id)
        .system_state
        .remove_cycles(Cycles::new(1));

    // The next slice detects the cycles balance mismatch and fails the execution.
    test.execute_slice(canister_id);
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None
    );

    let err = check_ingress_status(test.ingress_status(&ingress_id)).unwrap_err();
    err.assert_contains(
        ErrorCode::CanisterWasmEngineError,
        &format!(
            "Error from Canister {canister_id}: Canister encountered a Wasm engine error: \
             Failed to apply system changes: Mismatch in cycles \
             balance when resuming an install code"
        ),
    );

    // The canister has no code installed.
    assert!(test.canister_state(canister_id).execution_state.is_none());

    // The instructions consumed by the slices of the failed execution: compiling
    // the Wasm module and executing the first Wasm slice, which together consumed
    // more than the slice instruction limit.
    let executed_instructions =
        test.canister_executed_instructions(canister_id) - original_executed_instructions;
    assert_gt!(
        executed_instructions.get(),
        DTS_INSTALL_CODE_SLICE_INSTRUCTION_LIMIT
    );

    // The canister is charged exactly the cost of those instructions, including
    // the instructions of the paused Wasm execution: the rest of the prepaid
    // cycles is refunded.
    let expected_cost = test.cycles_account_manager().execution_cost(
        executed_instructions,
        test.get_own_subnet_cycles_config(),
        WASM_EXECUTION_MODE,
    );
    assert_eq!(
        consumed_cycles_for_instructions(&test, canister_id) - original_consumed_cycles,
        expected_cost.nominal()
    );
    // The balance also lost the single cycle removed above.
    assert_eq!(
        test.canister_state(canister_id).system_state.balance(),
        original_balance - expected_cost.real() - Cycles::new(1)
    );
}

/// An `install_code` whose `canister_init` burns cycles fails if the cycles
/// balance decreased concurrently (due to a postponed charge) while the Wasm
/// execution was paused, but the canister log of `canister_init` is persisted.
#[test]
fn dts_install_code_concurrent_cycles_change_persists_canister_log() {
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_slice_instruction_limit(1_000_000)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .build();
    let canister_id = test.create_canister(Cycles::new(1_000_000_000_000_000));
    let cycles_to_burn = Cycles::new(1000);
    let payload = InstallCodeArgs {
        mode: CanisterInstallMode::Install,
        canister_id: canister_id.get(),
        wasm_module: UNIVERSAL_CANISTER_WASM.to_vec(),
        arg: wasm()
            .debug_print(b"init")
            .instruction_counter_is_at_least(1_000_000)
            .cycles_burn128(cycles_to_burn)
            .build(),
        sender_canister_version: None,
    };

    let ingress_id = test.dts_install_code(payload);
    while !test.canister_state(canister_id).has_paused_install_code() {
        assert_eq!(
            test.canister_state(canister_id).next_execution(),
            NextExecution::ContinueInstallCode
        );
        test.execute_slice(canister_id);
    }

    // Emulate a postponed charge leaving fewer cycles than burned by `canister_init`.
    let cycles_debit = test.canister_state(canister_id).system_state.balance() - Cycles::new(1);
    test.canister_state_mut(canister_id)
        .system_state
        .add_postponed_charge_to_ingress_induction_cycles_debit(cycles_debit);

    while test.canister_state(canister_id).next_execution() == NextExecution::ContinueInstallCode {
        test.execute_slice(canister_id);
    }

    let err = check_ingress_status(test.ingress_status(&ingress_id)).unwrap_err();
    assert_eq!(err.code(), ErrorCode::CanisterOutOfCycles);

    // The canister has no code installed.
    assert!(test.canister_state(canister_id).execution_state.is_none());

    // The canister log of the failed `canister_init` is persisted.
    assert_eq!(
        test.canister_log_contents(canister_id),
        vec![b"init".to_vec()]
    );
}

/// Counterpart of `dts_install_code_resume_fails_due_to_cycles_decrease`: while
/// resuming a paused `install_code` whose canister lost cycles fails, an
/// increase of the cycles balance while the execution is paused is tolerated and
/// the additional cycles are not lost when the execution completes.
#[test]
fn dts_install_code_resume_succeeds_after_cycles_increase() {
    const CYCLES_ADDED_WHILE_PAUSED: Cycles = Cycles::new(1_234_567_890);

    let PausedInstallCode {
        mut test,
        canister_id,
        ingress_id,
        original_balance,
        original_executed_instructions,
        original_execution_cost,
        ..
    } = install_code_paused_after_first_slice();

    // Increase the cycles balance of the clean canister.
    test.canister_state_mut(canister_id)
        .system_state
        .add_cycles(CYCLES_ADDED_WHILE_PAUSED);

    // The remaining slices resume the paused execution, which completes.
    while test.canister_state(canister_id).next_execution() == NextExecution::ContinueInstallCode {
        test.execute_slice(canister_id);
    }
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None
    );

    let result = check_ingress_status(test.ingress_status(&ingress_id)).unwrap();
    assert_eq!(result, WasmResult::Reply(EmptyBlob.encode()));

    // The code has been installed.
    assert!(test.canister_state(canister_id).execution_state.is_some());

    // The execution spanned multiple slices.
    let executed_instructions =
        test.canister_executed_instructions(canister_id) - original_executed_instructions;
    assert_gt!(
        executed_instructions.get(),
        DTS_INSTALL_CODE_SLICE_INSTRUCTION_LIMIT
    );

    // The canister is charged exactly the cost of the executed instructions: the
    // cycles added while the execution was paused are not lost.
    assert_eq!(
        test.canister_state(canister_id).system_state.balance(),
        original_balance
            - (test.canister_execution_cost(canister_id) - original_execution_cost).real()
            + CYCLES_ADDED_WHILE_PAUSED
    );
}

#[test]
fn dts_abort_works_in_install_code() {
    const INSTRUCTION_LIMIT: u64 = 50_000_000;
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(INSTRUCTION_LIMIT)
        .with_install_code_slice_instruction_limit(132_000)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .build();
    let canister_id = test.create_canister(Cycles::new(1_000_000_000_000_000));
    let payload = InstallCodeArgs {
        mode: CanisterInstallMode::Install,
        canister_id: canister_id.get(),
        wasm_module: wat::parse_str(DTS_INSTALL_WAT).unwrap(),
        arg: vec![],
        sender_canister_version: None,
    };
    let original_system_state = test.canister_state(canister_id).system_state.clone();
    let original_execution_cost = test.canister_execution_cost(canister_id);
    let ingress_id = test.dts_install_code(payload);
    // Execute a single slice so the install code execution is paused, then abort
    // it. The number of slices depends on the OS page size (via the memory
    // tracker's per-OS-page charge), so we only rely on the execution spanning
    // more than one slice, not on an exact count.
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::ContinueInstallCode
    );
    assert_eq!(
        test.canister_state(canister_id).system_state.balance(),
        original_system_state.balance()
            - test
                .cycles_account_manager()
                .execution_cost(
                    NumInstructions::from(INSTRUCTION_LIMIT),
                    test.get_own_subnet_cycles_config(),
                    WASM_EXECUTION_MODE
                )
                .real(),
    );
    test.execute_slice(canister_id);

    test.abort_all_paused_executions();
    assert_eq!(
        fetch_int_counter(test.metrics_registry(), "executions_aborted"),
        Some(1)
    );

    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::ContinueInstallCode
    );
    while test.canister_state(canister_id).next_execution() == NextExecution::ContinueInstallCode {
        assert_eq!(
            test.canister_state(canister_id).system_state.balance(),
            original_system_state.balance()
                - test
                    .cycles_account_manager()
                    .execution_cost(
                        NumInstructions::from(INSTRUCTION_LIMIT),
                        test.get_own_subnet_cycles_config(),
                        WASM_EXECUTION_MODE
                    )
                    .real(),
        );
        test.execute_slice(canister_id);
    }

    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None,
    );
    assert_eq!(
        test.canister_state(canister_id).system_state.balance(),
        original_system_state.balance()
            - (test.canister_execution_cost(canister_id) - original_execution_cost).real()
    );

    let ingress_status = test.ingress_status(&ingress_id);
    let result = check_ingress_status(ingress_status).unwrap();
    assert_eq!(result, WasmResult::Reply(EmptyBlob.encode()));
}

/// Starts an `install_code` that runs with DTS, executes one slice so that it
/// pauses, and aborts it. Returns the message id and the cycles it prepaid.
fn dts_install_code_and_abort(
    test: &mut ExecutionTest,
    canister_id: CanisterId,
    instruction_limit: u64,
) -> (MessageId, CompoundCycles<Instructions>) {
    let prepaid = test.cycles_account_manager().execution_cost(
        NumInstructions::from(instruction_limit),
        test.get_own_subnet_cycles_config(),
        WASM_EXECUTION_MODE,
    );
    let payload = InstallCodeArgs {
        mode: CanisterInstallMode::Install,
        canister_id: canister_id.get(),
        wasm_module: wat::parse_str(DTS_INSTALL_WAT).unwrap(),
        arg: vec![],
        sender_canister_version: None,
    };
    let message_id = test.dts_install_code(payload);
    test.execute_slice(canister_id);
    test.abort_all_paused_executions();
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::ContinueInstallCode
    );
    (message_id, prepaid)
}

/// An aborted `install_code` that is restarted after its subnet grew is charged
/// for the instructions it uses at the subnet size in effect when it is restarted,
/// i.e. the counterpart of
/// `dts_aborted_execution_is_charged_at_the_subnet_size_at_the_restart` for the
/// `install_code` call site.
#[test]
fn dts_aborted_install_code_is_charged_at_the_subnet_size_at_the_restart() {
    const INSTRUCTION_LIMIT: u64 = 50_000_000;
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(INSTRUCTION_LIMIT)
        .with_install_code_slice_instruction_limit(132_000)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .build();
    let canister_id = test.create_canister(Cycles::new(1_000_000_000_000_000));

    let balance_before = test.canister_state(canister_id).system_state.balance();
    let execution_cost_before = test.canister_execution_cost(canister_id);
    let (ingress_id, _) = dts_install_code_and_abort(&mut test, canister_id, INSTRUCTION_LIMIT);

    // The subnet doubles in size before the aborted install_code is restarted, so
    // the restarted one costs twice what the aborted one prepaid.
    test.set_own_subnet_size(2 * test.get_own_subnet_cycles_config().subnet_size);

    while test.canister_state(canister_id).next_execution() == NextExecution::ContinueInstallCode {
        test.execute_slice(canister_id);
    }
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None,
    );
    let result = check_ingress_status(test.ingress_status(&ingress_id)).unwrap();
    assert_eq!(result, WasmResult::Reply(EmptyBlob.encode()));

    let charged = test.canister_execution_cost(canister_id) - execution_cost_before;
    assert_gt!(charged.real(), Cycles::zero());
    assert_eq!(
        test.canister_state(canister_id).system_state.balance(),
        balance_before - charged.real(),
    );
}

/// An aborted `install_code` whose restart costs more than the canister can cover
/// fails as out of cycles, and the prepayment that the aborted execution carried
/// over is refunded in full, so the canister pays nothing for the installation
/// that never ran.
#[test]
fn dts_aborted_install_code_that_cannot_cover_the_shortfall_fails() {
    const INSTRUCTION_LIMIT: u64 = 50_000_000;
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(INSTRUCTION_LIMIT)
        .with_install_code_slice_instruction_limit(132_000)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .build();
    let canister_id = test.create_canister(Cycles::new(1_000_000_000_000_000));

    let (ingress_id, prepaid) =
        dts_install_code_and_abort(&mut test, canister_id, INSTRUCTION_LIMIT);

    // The subnet doubles in size before the aborted install_code is restarted, and
    // the canister is left without the cycles to cover the difference.
    test.set_own_subnet_size(2 * test.get_own_subnet_cycles_config().subnet_size);
    test.canister_state_mut(canister_id)
        .system_state
        .set_balance(Cycles::zero());

    test.execute_slice(canister_id);
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None,
    );

    let err = check_ingress_status(test.ingress_status(&ingress_id)).unwrap_err();
    assert_eq!(err.code(), ErrorCode::CanisterOutOfCycles);
    assert_eq!(
        test.canister_state(canister_id).system_state.balance(),
        prepaid.real(),
    );
}

#[test]
fn install_code_validate_input_controller() {
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(1_000_000)
        .with_install_code_slice_instruction_limit(1_000)
        .with_manual_execution()
        .build();
    let controller = user_test_id(1);
    test.set_user_id(controller);
    let canister_id = test.create_canister(Cycles::new(1_000_000_000_000_000));

    let sender = user_test_id(2);
    test.set_user_id(sender);
    let payload = InstallCodeArgs {
        mode: CanisterInstallMode::Install,
        canister_id: canister_id.get(),
        wasm_module: wat::parse_str(DTS_INSTALL_WAT).unwrap(),
        arg: vec![],
        sender_canister_version: None,
    };

    // Install code from a non-controller.
    let message_id = test.subnet_message_raw(Method::InstallCode, payload.encode());
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None,
    );
    test.execute_subnet_message();
    let result = check_ingress_status(test.ingress_status(&message_id)).unwrap_err();
    result.assert_contains(
        ErrorCode::CanisterInvalidController,
        &format!(
            "Only the controllers of the canister {canister_id} can control it.\n\
            Canister's controllers: {controller}\nSender's ID: {sender}"
        ),
    );
}

#[test]
fn install_code_validates_execution_state() {
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(1_000_000)
        .with_install_code_slice_instruction_limit(1_000)
        .with_manual_execution()
        .build();
    let canister_id = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();

    let mut payload = InstallCodeArgs {
        mode: CanisterInstallMode::Install,
        canister_id: canister_id.get(),
        wasm_module: wat::parse_str(r#"(module (memory 0 20))"#).unwrap(),
        arg: vec![],
        sender_canister_version: None,
    };

    // Install code on empty canister.
    assert!(
        test.subnet_message(Method::InstallCode, payload.encode())
            .is_ok()
    );
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None,
    );

    payload.wasm_module = wat::parse_str(DTS_INSTALL_WAT).unwrap();

    // Install code on non-empty canister fails.
    let message_id = test.subnet_message_raw(Method::InstallCode, payload.encode());
    test.execute_subnet_message();
    let result = check_ingress_status(test.ingress_status(&message_id)).unwrap_err();
    result.assert_contains(
        ErrorCode::CanisterNonEmpty,
        &format!(
            "Canister {canister_id} cannot be installed because the canister is not empty. \
                   Try installing with mode='reinstall' instead."
        ),
    );
}

#[test]
fn install_code_fails_when_not_enough_wasm_custom_sections_memory() {
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(1_000_000_000)
        .with_install_code_slice_instruction_limit(1_000_000_000)
        .with_subnet_wasm_custom_sections_memory(32)
        .with_manual_execution()
        .build();
    let canister_id = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();

    let payload = InstallCodeArgs {
        mode: CanisterInstallMode::Install,
        canister_id: canister_id.get(),
        wasm_module: include_bytes!("../../../tests/test-data/custom_sections.wasm").to_vec(),
        arg: vec![],
        sender_canister_version: None,
    };

    // Install code on canister with Wasm sections that are larger than the available memory on the subnet.
    let message_id = test.subnet_message_raw(Method::InstallCode, payload.encode());
    test.execute_subnet_message();
    let result = check_ingress_status(test.ingress_status(&message_id));
    assert!(result.is_err());
}

#[test]
fn install_code_succeeds_with_enough_wasm_custom_sections_memory() {
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(1_000_000_000)
        .with_install_code_slice_instruction_limit(1_000_000_000)
        .with_subnet_wasm_custom_sections_memory(1024 * 1024) // 1MiB
        .with_manual_execution()
        .build();
    let canister_id = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();

    let payload = InstallCodeArgs {
        mode: CanisterInstallMode::Install,
        canister_id: canister_id.get(),
        wasm_module: include_bytes!("../../../tests/test-data/custom_sections.wasm").to_vec(),
        arg: vec![],
        sender_canister_version: None,
    };

    // Install code on canister with Wasm sections that fit in the available memory on the subnet.
    assert!(
        test.subnet_message(Method::InstallCode, payload.encode())
            .is_ok()
    );
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None,
    );
}

/// Tests that `install_code` only has to fit the *growth* of the canister's Wasm
/// custom sections memory usage into the subnet's Wasm custom sections capacity,
/// so that an install that does not grow it succeeds even when that capacity is
/// already over-subscribed (i.e. its available memory is negative, as happens
/// when the available memory is recomputed from the replicated state).
#[test]
fn install_code_succeeds_when_wasm_custom_sections_do_not_grow() {
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(1_000_000_000)
        .with_install_code_slice_instruction_limit(1_000_000_000)
        .with_subnet_wasm_custom_sections_memory(1024 * 1024) // 1MiB
        .build();
    let new_canister = |test: &mut ExecutionTest| {
        test.create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
            .unwrap()
    };
    let wasm = include_bytes!("../../../tests/test-data/custom_sections.wasm").to_vec();
    // A module without any Wasm custom sections.
    let wasm_without_custom_sections = wat::parse_str(r#"(module (memory 0 20))"#).unwrap();

    let canister_id = new_canister(&mut test);
    test.install_canister(canister_id, wasm.clone()).unwrap();
    let usage = |test: &ExecutionTest| {
        test.canister_state(canister_id)
            .wasm_custom_sections_memory_usage()
            .get() as i64
    };
    let wasm_custom_sections_usage = usage(&test);
    assert_gt!(wasm_custom_sections_usage, 0);

    // Over-subscribe the subnet's Wasm custom sections capacity.
    test.set_available_wasm_custom_sections_memory(-1);

    // Control: an install that *does* grow the Wasm custom sections memory usage
    // is rejected, so the negative capacity is genuinely enforced and the
    // assertions below are not vacuous.
    let other_canister_id = new_canister(&mut test);
    let err = test
        .install_canister(other_canister_id, wasm.clone())
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SubnetOversubscribed);
    assert_eq!(
        test.subnet_available_memory()
            .get_wasm_custom_sections_memory(),
        -1
    );

    // Reinstalling the same Wasm module does not grow the canister's Wasm custom
    // sections memory usage, so it requests no additional Wasm custom sections
    // memory and succeeds despite the negative capacity, which is left unchanged.
    test.reinstall_canister(canister_id, wasm).unwrap();
    assert_eq!(usage(&test), wasm_custom_sections_usage);
    assert_eq!(
        test.subnet_available_memory()
            .get_wasm_custom_sections_memory(),
        -1
    );

    // Reinstalling a module *without* custom sections shrinks the usage to zero
    // and returns that memory to the subnet, relieving the over-subscription.
    test.reinstall_canister(canister_id, wasm_without_custom_sections)
        .unwrap();
    assert_eq!(usage(&test), 0);
    assert_eq!(
        test.subnet_available_memory()
            .get_wasm_custom_sections_memory(),
        -1 + wasm_custom_sections_usage
    );
}

#[test]
fn install_code_respects_wasm_custom_sections_available_memory() {
    // Limit available custom section memory so that we can hit the limit with
    // only a few canisters.
    let available_wasm_custom_sections_memory = 1024; // 1 KiB

    let canister_history_memory_for_creation =
        size_of::<CanisterChange>() + size_of::<PrincipalId>();
    let canister_history_memory_for_install = size_of::<CanisterChange>();
    let canister_history_memory_per_canister =
        canister_history_memory_for_creation + canister_history_memory_for_install;
    // This value might need adjustment if something changes in the canister's
    // wasm that gets installed in the test.
    let total_memory_taken_per_canister_in_bytes =
        364441 + canister_history_memory_per_canister as i64 + TEST_DEFAULT_LOG_MEMORY_USAGE as i64;

    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(1_000_000_000)
        .with_install_code_slice_instruction_limit(1_000_000_000)
        .with_subnet_wasm_custom_sections_memory(available_wasm_custom_sections_memory)
        .with_manual_execution()
        .build();

    let subnet_available_memory_before = test.subnet_available_memory().get_execution_memory();
    let mut iterations = 0;
    loop {
        let canister_id = test
            .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
            .unwrap();

        let payload = InstallCodeArgs {
            mode: CanisterInstallMode::Install,
            canister_id: canister_id.get(),
            wasm_module: include_bytes!("../../../tests/test-data/custom_sections.wasm").to_vec(),
            arg: vec![],
            sender_canister_version: None,
        };

        if test
            .subnet_message(Method::InstallCode, payload.encode())
            .is_err()
        {
            // We expect that at some point there is not enough wasm custom sections
            // memory left on the subnet and the request to install the canister
            // will fail.
            break;
        }
        iterations += 1;
    }

    assert_eq!(
        test.subnet_available_memory().get_execution_memory()
            + iterations * total_memory_taken_per_canister_in_bytes
            + canister_history_memory_for_creation as i64
            + TEST_DEFAULT_LOG_MEMORY_USAGE as i64,
        subnet_available_memory_before
    );
}

fn execute_install_code_message_dts_helper(
    test: &mut ExecutionTest,
    canister_id: CanisterId,
    wasm: &str,
) -> MessageId {
    let payload = InstallCodeArgs {
        mode: CanisterInstallMode::Install,
        canister_id: canister_id.get(),
        wasm_module: wat::parse_str(wasm).unwrap(),
        arg: vec![],
        sender_canister_version: None,
    };

    // Send install code message.
    let message_id = test.subnet_message_raw(Method::InstallCode, payload.encode());
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None,
    );

    // Start execution of install code.
    let original_system_state = test.canister_state(canister_id).system_state.clone();
    test.execute_subnet_message();

    // Execute all slices. The number of slices depends on the OS page size (via
    // the memory tracker's per-OS-page charge), so drain until the execution
    // finishes instead of assuming a fixed count.
    while test.canister_state(canister_id).next_execution() == NextExecution::ContinueInstallCode {
        assert_eq!(
            test.canister_state(canister_id).system_state.balance(),
            original_system_state.balance()
                - test
                    .cycles_account_manager()
                    .execution_cost(
                        NumInstructions::from(50_000_000),
                        test.get_own_subnet_cycles_config(),
                        WASM_EXECUTION_MODE
                    )
                    .real(),
        );
        test.execute_slice(canister_id);
    }
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None
    );

    message_id
}

#[test]
fn install_code_with_start_with_err() {
    let mut test = ExecutionTestBuilder::new()
        .with_instruction_limit(50_000_000)
        .with_install_code_instruction_limit(50_000_000)
        .with_install_code_slice_instruction_limit(132_000)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .build();
    let canister_id = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();

    let wasm: &str = r#"
    (module

        (func $start
            (drop (memory.grow (i32.const 1)))
            (memory.fill (i32.const 0) (i32.const 13) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 14) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 14) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 14) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 14) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 14) (i32.const 50000))
             unreachable
        )
        (start $start)
        (memory 0 20)
    )"#;

    let message_id = execute_install_code_message_dts_helper(&mut test, canister_id, wasm);

    let err = check_ingress_status(test.ingress_status(&message_id)).unwrap_err();
    err.assert_contains(
        ErrorCode::CanisterTrapped,
        &format!("Error from Canister {canister_id}: Canister trapped: unreachable"),
    );
}

#[test]
fn install_code_with_start_with_success() {
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(50_000_000)
        .with_install_code_slice_instruction_limit(132_000)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .build();
    let canister_id = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();

    let wasm: &str = r#"
    (module
        (func $start
            (drop (memory.grow (i32.const 1)))
            (memory.fill (i32.const 0) (i32.const 13) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 14) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 14) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 14) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 14) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 14) (i32.const 50000))
        )
        (start $start)
        (memory 0 20)
    )"#;

    let message_id = execute_install_code_message_dts_helper(&mut test, canister_id, wasm);

    assert!(check_ingress_status(test.ingress_status(&message_id)).is_ok());
}

/// `install_code` prepays the full instruction limit and refunds the unused
/// part. Both are scaled by the subnet size with truncation, so there can be
/// rounding errors.
#[test]
fn install_code_consumed_cycles_match_on_any_subnet_size() {
    let wat = r#"
        (module
            (func $start (drop (memory.grow (i32.const 1))))
            (start $start)
            (func (export "canister_update test"))
            (memory 0 2)
        )"#;
    for subnet_size in [4, 7, 13, 34, 40] {
        let mut test = ExecutionTestBuilder::new()
            .with_subnet_size(subnet_size)
            .build();
        // Larger subnets charge proportionally more, so provide ample cycles.
        let canister_id = test
            .canister_from_cycles_and_wat(Cycles::new(1_000_000_000_000_000), wat)
            .unwrap();
        assert_gt!(
            consumed_cycles_for_instructions(&test, canister_id),
            NominalCycles::zero(),
            "subnet size {subnet_size}"
        );
    }
}

fn start_install_code_dts(
    test: &mut ExecutionTest,
    canister_id: CanisterId,
    wasm: &str,
) -> MessageId {
    let payload = InstallCodeArgs {
        mode: CanisterInstallMode::Install,
        canister_id: canister_id.get(),
        wasm_module: wat::parse_str(wasm).unwrap(),
        arg: vec![],
        sender_canister_version: None,
    };

    // Send install code message.
    let message_id = test.subnet_message_raw(Method::InstallCode, payload.encode());
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None,
    );

    // Start execution of install code.
    test.execute_subnet_message();
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::ContinueInstallCode
    );

    message_id
}

fn execute_install_code_init_dts_helper(
    test: &mut ExecutionTest,
    canister_id: CanisterId,
    wasm: &str,
) -> MessageId {
    let message_id = start_install_code_dts(test, canister_id, wasm);

    // Drain the remaining slices. The number of slices depends on the OS page
    // size (via the memory tracker's per-OS-page charge), so continue until the
    // execution finishes instead of assuming a fixed count.
    while test.canister_state(canister_id).next_execution() == NextExecution::ContinueInstallCode {
        test.execute_slice(canister_id);
    }
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None
    );

    message_id
}

#[test]
fn install_code_with_init_method_with_error() {
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(50_000_000)
        .with_install_code_slice_instruction_limit(132_000)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .build();
    let canister_id = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();

    let wasm: &str = r#"
    (module
         (import "ic0" "stable_grow" (func $stable_grow (param i32) (result i32)))
         (func (export "canister_init")
            (drop (memory.grow (i32.const 1)))
            (memory.fill (i32.const 0) (i32.const 34) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 34) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 34) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 34) (i32.const 50000))
            (drop (call $stable_grow (i32.const 1)))
            unreachable
        )
        (memory 0 20)
    )"#;

    let message_id = execute_install_code_init_dts_helper(&mut test, canister_id, wasm);

    let err = check_ingress_status(test.ingress_status(&message_id)).unwrap_err();
    err.assert_contains(
        ErrorCode::CanisterTrapped,
        &format!("Error from Canister {canister_id}: Canister trapped: unreachable"),
    );
}

#[test]
fn install_code_with_init_method_success() {
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(5_000_000)
        .with_install_code_slice_instruction_limit(132_000)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .build();
    let canister_id = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();

    let wasm: &str = r#"
    (module
         (import "ic0" "stable_grow" (func $stable_grow (param i32) (result i32)))
         (func (export "canister_init")
            (drop (memory.grow (i32.const 1)))
            (memory.fill (i32.const 0) (i32.const 34) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 34) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 34) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 34) (i32.const 50000))
            (drop (call $stable_grow (i32.const 1)))
        )
        (memory 0 20)
    )"#;

    let message_id = execute_install_code_init_dts_helper(&mut test, canister_id, wasm);

    assert!(check_ingress_status(test.ingress_status(&message_id)).is_ok());
}

#[test]
fn reserve_cycles_for_execution_fails_when_not_enough_cycles() {
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(50_000_000)
        .with_install_code_slice_instruction_limit(132_000)
        .with_manual_execution()
        .build();
    // canister history memory usage at the beginning of attempted install
    let canister_history_memory_usage = size_of::<CanisterChange>() + size_of::<PrincipalId>();
    let canister_log_memory_store_usage = TEST_DEFAULT_LOG_MEMORY_USAGE;
    let freezing_threshold_cycles = test.cycles_account_manager().freeze_threshold_cycles(
        ic_config::execution_environment::Config::default().default_freeze_threshold,
        MemoryAllocation::default(),
        NumBytes::new(canister_history_memory_usage as u64 + canister_log_memory_store_usage),
        MessageMemoryUsage::ZERO,
        ComputeAllocation::zero(),
        test.get_own_subnet_cycles_config(),
        Cycles::zero(),
    );
    let canister_id = test.create_canister(Cycles::new(900_000) + freezing_threshold_cycles);
    let payload = InstallCodeArgs {
        mode: CanisterInstallMode::Install,
        canister_id: canister_id.get(),
        wasm_module: wat::parse_str(DTS_INSTALL_WAT).unwrap(),
        arg: vec![],
        sender_canister_version: None,
    };
    let original_balance = test.canister_state(canister_id).system_state.balance();
    let message_id = test.dts_install_code(payload);
    let minimum_balance = test.install_code_reserved_execution_cycles();

    // Check reserve execution cycles fails due to not enough balance.
    check_ingress_status(test.ingress_status(&message_id))
        .unwrap_err()
        .assert_contains(
            ErrorCode::CanisterOutOfCycles,
            &format!(
                "Canister installation failed with `Canister {} is out of cycles: \
                please top up the canister with at least {} additional cycles`.",
                canister_id,
                (freezing_threshold_cycles + minimum_balance) - original_balance
            ),
        );
}

#[test]
fn install_code_running_out_of_instructions() {
    let mut test = ExecutionTestBuilder::new()
        // Set the install message limit very low to hit it while executing.
        .with_install_code_instruction_limit(1_500)
        .with_install_code_slice_instruction_limit(1000)
        .with_manual_execution()
        .with_create_execution_state_base_cost(0)
        .with_cost_to_compile_wasm_instruction(0)
        .build();
    let wasm: &str = r#"
    (module
         (import "ic0" "stable_grow" (func $stable_grow (param i32) (result i32)))
         (func (export "canister_init")
            (drop (memory.grow (i32.const 1)))
            ;; The first slice ends during the first memory fill with
            ;; instructions left in the message budget and the second slice
            ;; runs out of the message budget during the second memory fill.
            (memory.fill (i32.const 0) (i32.const 34) (i32.const 600))
            (memory.fill (i32.const 0) (i32.const 34) (i32.const 1000))
            (drop (call $stable_grow (i32.const 1)))
            unreachable
        )
        (memory 0 20)
    )"#;

    let canister_id = test.create_canister(Cycles::new(1_000_000_000_000_000));
    let payload = InstallCodeArgs {
        mode: CanisterInstallMode::Install,
        canister_id: canister_id.get(),
        wasm_module: wat::parse_str(wasm).unwrap(),
        arg: vec![],
        sender_canister_version: None,
    };

    // Send install code message and start execution.
    let message_id = test.dts_install_code(payload);
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::ContinueInstallCode
    );

    test.execute_slice(canister_id);
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None
    );

    let err = check_ingress_status(test.ingress_status(&message_id)).unwrap_err();
    err.assert_contains(
        ErrorCode::CanisterInstructionLimitExceeded,
        &format!(
            "Error from Canister {}: \
            Canister exceeded the limit of {} instructions for single message execution.",
            canister_id,
            test.install_code_instructions_limit(),
        ),
    );
}

#[test]
fn dts_uninstall_with_aborted_install_code() {
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(50_000_000)
        .with_install_code_slice_instruction_limit(132_000)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .build();
    let canister_id = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();

    let wasm: &str = r#"
    (module
         (import "ic0" "stable_grow" (func $stable_grow (param i32) (result i32)))
         (func (export "canister_init")
            (drop (memory.grow (i32.const 1)))
            (memory.fill (i32.const 0) (i32.const 34) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 34) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 34) (i32.const 50000))
            (memory.fill (i32.const 0) (i32.const 34) (i32.const 50000))
        )
        (memory 0 20)
    )"#;

    let message_id = start_install_code_dts(&mut test, canister_id, wasm);

    // The install code execution is paused after the first slice (asserted in
    // `start_install_code_dts`). Abort it while paused; the number of slices
    // depends on the OS page size (via the memory tracker's per-OS-page charge),
    // so we do not execute a fixed number of slices here.
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::ContinueInstallCode,
    );

    test.abort_all_paused_executions();

    test.uninstall_code(canister_id).unwrap();

    while test.canister_state(canister_id).next_execution() == NextExecution::ContinueInstallCode {
        test.execute_slice(canister_id);
    }

    let result = check_ingress_status(test.ingress_status(&message_id)).unwrap();
    assert_eq!(result, WasmResult::Reply(EmptyBlob.encode()));
}

#[test]
fn dts_install_code_creates_entry_in_subnet_call_context_manager() {
    const INSTRUCTION_LIMIT: u64 = 50_000_000;
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_install_code_instruction_limit(INSTRUCTION_LIMIT)
        .with_install_code_slice_instruction_limit(132_000)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .with_caller(own_subnet, caller_canister)
        .build();

    let canister_id = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();

    let controllers = vec![caller_canister.get(), test.user_id().get()];
    test.canister_update_controller(canister_id, controllers)
        .unwrap();

    // SubnetCallContextManager does not contain any install code calls before executing the message.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        0
    );

    let args = InstallCodeArgs {
        canister_id: canister_id.get(),
        mode: CanisterInstallMode::Install,
        wasm_module: wat::parse_str(DTS_INSTALL_WAT).unwrap(),
        arg: vec![],
        sender_canister_version: None,
    };

    test.inject_call_to_ic00(
        Method::InstallCode,
        args.encode(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();

    while test.canister_state(canister_id).next_execution() == NextExecution::ContinueInstallCode {
        // Check that the SubnetCallContextManager contains the call after paused execution.
        assert_eq!(
            test.state()
                .metadata
                .subnet_call_context_manager
                .install_code_calls_len(),
            1
        );
        test.execute_slice(canister_id);
    }

    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None
    );

    // Finished the execution of install code.
    // Check that the SubnetCallContextManager does not contain the call anymore.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        0
    );
}

#[test]
fn subnet_call_context_manager_keeps_install_code_requests_when_abort() {
    const INSTRUCTION_LIMIT: u64 = 50_000_000;
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_install_code_instruction_limit(INSTRUCTION_LIMIT)
        .with_install_code_slice_instruction_limit(132_000)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .with_caller(own_subnet, caller_canister)
        .build();

    let canister_id = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();

    let controllers = vec![caller_canister.get(), test.user_id().get()];
    test.canister_update_controller(canister_id, controllers)
        .unwrap();

    // SubnetCallContextManager does not contain any install code calls before executing the message.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        0
    );

    let args = InstallCodeArgs {
        canister_id: canister_id.get(),
        mode: CanisterInstallMode::Install,
        wasm_module: wat::parse_str(DTS_INSTALL_WAT).unwrap(),
        arg: vec![],
        sender_canister_version: None,
    };

    test.inject_call_to_ic00(
        Method::InstallCode,
        args.encode(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();

    // Execute a single slice so the install code execution is paused, then abort
    // it. The number of slices depends on the OS page size (via the memory
    // tracker's per-OS-page charge), so we only rely on the execution spanning
    // more than one slice, not on an exact count.
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::ContinueInstallCode
    );
    // Check that the SubnetCallContextManager contains the call after paused execution.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        1
    );
    test.execute_slice(canister_id);
    test.abort_all_paused_executions();

    // Continues to keep track of install code context after aborting the execution.
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::ContinueInstallCode
    );
    while test.canister_state(canister_id).next_execution() == NextExecution::ContinueInstallCode {
        // Check that the SubnetCallContextManager contains the call.
        assert_eq!(
            test.state()
                .metadata
                .subnet_call_context_manager
                .install_code_calls_len(),
            1
        );
        test.execute_slice(canister_id);
    }

    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None
    );

    // Finished the execution of install code.
    // Check that the SubnetCallContextManager does not contain the call anymore.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        0
    );
}

#[test]
fn clean_in_progress_install_code_calls_from_subnet_call_context_manager() {
    const INSTRUCTION_LIMIT: u64 = 50_000_000;
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_install_code_instruction_limit(INSTRUCTION_LIMIT)
        // Ensure that all `install_code()` executions will get paused.
        .with_install_code_slice_instruction_limit(132_000)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .with_caller(own_subnet, caller_canister)
        .build();

    // Create two canisters.
    let canister_id_1 = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();
    let canister_id_2 = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();

    // Set controllers.
    let controllers = vec![caller_canister.get(), test.user_id().get()];
    test.canister_update_controller(canister_id_1, controllers.clone())
        .unwrap();
    test.canister_update_controller(canister_id_2, controllers)
        .unwrap();

    // SubnetCallContextManager does not contain any entries before executing the messages.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        0
    );
    // Neither does canister 1's task queue.
    assert_eq!(
        test.canister_state(canister_id_1)
            .system_state
            .task_queue
            .len(),
        0
    );

    //
    // Test install code call with canister request origin.
    //

    // `install_code()` will not complete execution in one slice and become paused,
    // because we've set a very low `install_code_slice_instruction_limit` above.
    test.inject_call_to_ic00(
        Method::InstallCode,
        install_code_args(canister_id_1).encode(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();

    // The first task of canister 1 is a `ContinueInstallCode`.
    assert_eq!(
        test.canister_state(canister_id_1).next_execution(),
        NextExecution::ContinueInstallCode
    );
    // And `SubnetCallContextManager` now contains one `InstallCodeCall`.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        1
    );

    // Helper function for invoking `after_split()`.
    fn after_split(state: &mut ReplicatedState) {
        state.metadata.split_from = Some(state.metadata.own_subnet_id);
        state.after_split();
    }

    // A no-op subnet split (no canisters migrated).
    after_split(test.state_mut());

    // Retains the `InstallCodeCall` and does not produce a response.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        1
    );
    assert!(!test.state().subnet_queues().has_output());

    // Simulate a subnet split that migrates canister 1 to another subnet.
    test.state_mut().take_canister_state(&canister_id_1);
    after_split(test.state_mut());

    // Should have removed the `InstallCodeCall` and produced a reject response.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        0
    );
    assert!(test.state().subnet_queues().has_output());

    //
    // Test install code call with ingress origin.
    //
    assert_eq!(
        test.canister_state(canister_id_2)
            .system_state
            .task_queue
            .len(),
        0
    );

    // Send install code message and start execution.
    let message_id = test.dts_install_code(install_code_args(canister_id_2));

    // The first task of canister 2 is a `ContinueInstallCode`.
    assert_eq!(
        test.canister_state(canister_id_2).next_execution(),
        NextExecution::ContinueInstallCode
    );
    // And `SubnetCallContextManager` now contains one `InstallCodeCall`.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        1
    );

    // A no-op subnet split (no canisters migrated).
    after_split(test.state_mut());

    // Retains the `InstallCodeCall` and does not change the ingress state.
    assert_eq!(
        test.canister_state(canister_id_2).next_execution(),
        NextExecution::ContinueInstallCode
    );
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        1
    );
    assert_matches!(
        test.ingress_status(&message_id),
        IngressStatus::Known {
            state: IngressState::Processing,
            ..
        }
    );

    // Simulate a subnet split that migrates canister 2 to another subnet.
    test.state_mut().take_canister_state(&canister_id_2);
    after_split(test.state_mut());

    // Should have removed the `InstallCodeCall` and set the ingress state to `Failed`.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        0
    );
    assert_eq!(
        check_ingress_status(test.ingress_status(&message_id)),
        Err(UserError::new(
            ErrorCode::CanisterNotFound,
            format!("Canister {canister_id_2} migrated during a subnet split"),
        ))
    );
}

#[test]
fn subnet_split_cleans_in_progress_install_code_calls() {
    const INSTRUCTION_LIMIT: u64 = 50_000_000;
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_install_code_instruction_limit(INSTRUCTION_LIMIT)
        // Ensure that all `install_code()` executions will get paused.
        .with_install_code_slice_instruction_limit(132_000)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .with_caller(own_subnet, caller_canister)
        .build();

    // Create two canisters.
    let canister_id_1 = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();
    let canister_id_2 = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();

    // Set controllers.
    let controllers = vec![caller_canister.get(), test.user_id().get()];
    test.canister_update_controller(canister_id_1, controllers.clone())
        .unwrap();
    test.canister_update_controller(canister_id_2, controllers)
        .unwrap();

    // SubnetCallContextManager does not contain any entries before executing the messages.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        0
    );
    // Neither does canister 1's task queue.
    assert_eq!(
        test.canister_state(canister_id_1)
            .system_state
            .task_queue
            .len(),
        0
    );

    //
    // Test install code call with canister request origin.
    //

    // `install_code()` will not complete execution in one slice and become paused,
    // because we've set a very low `install_code_slice_instruction_limit` above.
    test.inject_call_to_ic00(
        Method::InstallCode,
        install_code_args(canister_id_1).encode(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();

    // The first task of canister 1 is a `ContinueInstallCode`.
    assert_eq!(
        test.canister_state(canister_id_1).next_execution(),
        NextExecution::ContinueInstallCode
    );
    // And `SubnetCallContextManager` now contains one `InstallCodeCall`.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        1
    );

    let own_subnet_id = test.state().metadata.own_subnet_id;
    let other_subnet_id = subnet_test_id(13);
    assert_ne!(own_subnet_id, other_subnet_id);

    // A no-op subnet split (no canisters migrated).
    test.state_mut()
        .metadata
        .modify_network_topology(|network_topology| {
            network_topology
                .routing_table_mut()
                .assign_canister(canister_id_1, own_subnet_id);
            network_topology
                .routing_table_mut()
                .assign_canister(canister_id_2, own_subnet_id);
        });
    test.online_split_state(own_subnet_id, other_subnet_id);

    // Retains the `InstallCodeCall` and does not produce a response.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        1
    );
    assert!(!test.state().subnet_queues().has_output());

    // Simulate a subnet split that migrates canister 1 to another subnet.
    test.state_mut()
        .metadata
        .modify_network_topology(|network_topology| {
            network_topology
                .routing_table_mut()
                .assign_canister(canister_id_1, other_subnet_id);
        });
    test.online_split_state(own_subnet_id, other_subnet_id);

    // Should have removed the `InstallCodeCall` and produced a reject response.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        0
    );
    assert!(test.state().subnet_queues().has_output());

    //
    // Test install code call with ingress origin.
    //
    assert_eq!(
        test.canister_state(canister_id_2)
            .system_state
            .task_queue
            .len(),
        0
    );

    // Send install code message and start execution.
    let message_id = test.dts_install_code(install_code_args(canister_id_2));

    // The first task of canister 2 is a `ContinueInstallCode`.
    assert_eq!(
        test.canister_state(canister_id_2).next_execution(),
        NextExecution::ContinueInstallCode
    );
    // And `SubnetCallContextManager` now contains one `InstallCodeCall`.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        1
    );

    // A no-op subnet split (no canisters migrated).
    test.online_split_state(own_subnet_id, other_subnet_id);

    // Retains the `InstallCodeCall` and does not change the ingress state.
    assert_eq!(
        test.canister_state(canister_id_2).next_execution(),
        NextExecution::ContinueInstallCode
    );
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        1
    );
    assert_matches!(
        test.ingress_status(&message_id),
        IngressStatus::Known {
            state: IngressState::Processing,
            ..
        }
    );

    // Simulate a subnet split that migrates canister 2 to another subnet.
    test.state_mut()
        .metadata
        .modify_network_topology(|network_topology| {
            network_topology
                .routing_table_mut()
                .assign_canister(canister_id_2, other_subnet_id);
        });
    test.online_split_state(own_subnet_id, other_subnet_id);

    // Should have removed the `InstallCodeCall` and set the ingress state to `Failed`.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .install_code_calls_len(),
        0
    );
    assert_eq!(
        check_ingress_status(test.ingress_status(&message_id)),
        Err(UserError::new(
            ErrorCode::CanisterNotFound,
            format!("Canister {canister_id_2} migrated during a subnet split"),
        ))
    );
}

/// Ensures that in-progress install code calls are left in a consistent state
/// after a subnet split: i.e. there is no install code call that is tracked by
/// a canister, but not by the subnet call context manager; or the other way
/// around.
#[test]
fn consistent_install_code_calls_after_split() {
    const INSTRUCTION_LIMIT: u64 = 50_000_000;
    let subnet_a = subnet_test_id(1);
    let subnet_b = subnet_test_id(2);
    let caller_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(subnet_a)
        .with_install_code_instruction_limit(INSTRUCTION_LIMIT)
        // Ensure that all `install_code()` executions will get paused.
        .with_install_code_slice_instruction_limit(132_000)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .with_caller(subnet_a, caller_canister)
        .build();

    // Create four canisters.
    let mut create_canister = || {
        test.create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
            .unwrap()
    };
    let canister_id_1 = create_canister();
    let canister_id_2 = create_canister();
    let canister_id_3 = create_canister();
    let canister_id_4 = create_canister();

    // Set controllers.
    let controllers = vec![caller_canister.get(), test.user_id().get()];
    let mut set_controllers = |canister_id, controllers| {
        test.canister_update_controller(canister_id, controllers)
            .unwrap();
    };
    set_controllers(canister_id_1, controllers.clone());
    set_controllers(canister_id_2, controllers.clone());
    set_controllers(canister_id_3, controllers.clone());
    set_controllers(canister_id_4, controllers);

    // No in-progress install code calls across the subnet.
    assert_consistent_install_code_calls(test.state(), 0);

    // Start executing one install code call as canister request on each of canisters 1 and 3.
    //
    // `install_code()` will not complete execution in one slice and become paused,
    // because we've set a very low `install_code_slice_instruction_limit` above.
    test.inject_call_to_ic00(
        Method::InstallCode,
        install_code_args(canister_id_1).encode(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();
    test.inject_call_to_ic00(
        Method::InstallCode,
        install_code_args(canister_id_3).encode(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();

    // Start executing one install code call as ingress message on each of canisters 2 and 4.
    test.dts_install_code(install_code_args(canister_id_2));
    test.dts_install_code(install_code_args(canister_id_4));

    // Simulate a checkpoint, to abort all paused `install_call()` executions.
    test.abort_all_paused_executions();

    // 4 in-progress install code calls across the subnet.
    assert_consistent_install_code_calls(test.state(), 4);

    // Retain canisters 1 and 2 on subnet A, migrate canisters 3 and 4 to subnet B.
    let routing_table = RoutingTable::try_from(btreemap! {
        CanisterIdRange {start: canister_id_1, end: canister_id_2} => subnet_a,
        CanisterIdRange {start: canister_id_3, end: canister_id_4} => subnet_b,
    })
    .unwrap();

    // Split subnet A'.
    let mut state_a = test
        .state()
        .clone()
        .split(subnet_a, &routing_table, None)
        .unwrap();

    // Restore consistency between install code calls tracked by canisters and subnet.
    state_a.after_split();

    // 2 in-progress install code calls across subnet A'.
    assert_consistent_install_code_calls(&state_a, 2);

    // Split subnet B.
    let mut state_b = test
        .state()
        .clone()
        .split(subnet_b, &routing_table, None)
        .unwrap();

    // Restore consistency between install code calls tracked by canisters and subnet.
    state_b.after_split();

    // 0 in-progress install code calls across subnet B.
    assert_consistent_install_code_calls(&state_b, 0);
}

/// Helper function asserting that there is an exact match between aborted
/// install code calls tracked by the subnet call context manager on the one
/// hand; and by the canisters, on the other.
fn assert_consistent_install_code_calls(state: &ReplicatedState, expected_calls: usize) {
    // Collect the call IDs and calls of all aborted install code calls.
    let canister_install_code_contexts: Vec<_> = state
        .canisters_iter()
        .filter_map(|canister| {
            if let Some(ExecutionTask::AbortedInstallCode {
                message, call_id, ..
            }) = canister.next_task()
            {
                Some((call_id, message))
            } else {
                None
            }
        })
        .collect();
    assert_eq!(expected_calls, canister_install_code_contexts.len());

    // Clone the `SubnetCallContextManager` and remove all calls collected above from it.
    let mut subnet_call_context_manager = state.metadata.subnet_call_context_manager.clone();
    for (call_id, call) in canister_install_code_contexts {
        subnet_call_context_manager
            .remove_install_code_call(*call_id)
            .unwrap_or_else(|| {
                panic!(
                    "Canister AbortedInstallCode task without matching subnet InstallCodeCall: {call_id} {call:?}"
                )
            });
    }

    // And ensure that no `InstallCodeCalls` are left over in the `SubnetCallContextManager`.
    assert_eq!(
        subnet_call_context_manager.install_code_calls_len(),
        0,
        "InstallCodeCalls in SubnetCallContextManager without matching canister AbortedInstallCode task: {:?}",
        subnet_call_context_manager.remove_non_local_install_code_calls(|_| false)
    );
}

fn install_code_args(canister_id: CanisterId) -> InstallCodeArgs {
    InstallCodeArgs {
        canister_id: canister_id.get(),
        mode: CanisterInstallMode::Install,
        wasm_module: wat::parse_str(DTS_INSTALL_WAT).unwrap(),
        arg: vec![],
        sender_canister_version: None,
    }
}

/// Uploads `DTS_INSTALL_WAT` into the chunk store of `store` and returns the
/// payload of an `install_chunked_code` call installing it on `target`.
fn install_chunked_code_payload(
    test: &mut ExecutionTest,
    target: CanisterId,
    store: CanisterId,
) -> Vec<u8> {
    let wasm = wat::parse_str(DTS_INSTALL_WAT).unwrap();
    let wasm_module_hash = ic_crypto_sha2::Sha256::hash(&wasm).to_vec();
    let hash = UploadChunkReply::decode(&get_reply(
        test.subnet_message(
            "upload_chunk",
            UploadChunkArgs {
                canister_id: store.into(),
                chunk: wasm,
            }
            .encode(),
        ),
    ))
    .unwrap()
    .hash;
    InstallChunkedCodeArgs::new(
        CanisterInstallModeV2::Install,
        target,
        Some(store),
        vec![hash],
        wasm_module_hash,
        vec![],
    )
    .encode()
}

/// Sends an `install_chunked_code` via `send`, which gets its payload; makes its
/// re-execution after an abort fail; and checks that the call is no longer tracked
/// and that its prepayment was refunded. Returns the test, the store canister and
/// the result of `send`.
fn failed_reexecution_of_aborted_install_helper<T>(
    send: impl FnOnce(&mut ExecutionTest, Vec<u8>) -> T,
) -> (ExecutionTest, CanisterId, T) {
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        // Ensure that all `install_code()` executions will get paused.
        .with_install_code_slice_instruction_limit(132_000)
        .with_create_execution_state_base_cost(0)
        .with_manual_execution()
        .with_caller(own_subnet, caller_canister)
        .build();

    let target = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();
    let store = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();
    let controllers = vec![caller_canister.get(), test.user_id().get()];
    test.canister_update_controller(target, controllers.clone())
        .unwrap();
    test.canister_update_controller(store, controllers).unwrap();
    let payload = install_chunked_code_payload(&mut test, target, store);
    let balance_before = test.canister_state(target).system_state.balance();

    let sent = send(&mut test, payload);
    test.execute_subnet_message();
    assert_eq!(
        test.canister_state(target).next_execution(),
        NextExecution::ContinueInstallCode
    );

    test.stop_canister(store);
    test.process_stopping_canisters();
    test.delete_canister(store).unwrap();

    // Abort the execution, as on a checkpoint; and re-execute it.
    test.abort_all_paused_executions();
    assert_consistent_install_code_calls(test.state(), 1);
    test.execute_slice(target);

    // The call is no longer tracked and the prepayment was refunded.
    assert_eq!(
        test.canister_state(target).next_execution(),
        NextExecution::None
    );
    assert_consistent_install_code_calls(test.state(), 0);
    assert_eq!(
        test.canister_state(target).system_state.balance(),
        balance_before
    );
    (test, store, sent)
}

#[test]
fn failed_reexecution_of_aborted_install_removes_install_code_call() {
    let (mut test, store, ()) = failed_reexecution_of_aborted_install_helper(|test, payload| {
        test.inject_call_to_ic00(
            Method::InstallChunkedCode,
            payload,
            Cycles::new(1_000_000_000),
        )
    });

    test.induct_messages();
    assert_eq!(test.xnet_messages().len(), 1);
    match &test.get_xnet_response(0).response_payload {
        ic_types::messages::Payload::Reject(reject) => reject.assert_contains(
            RejectCode::DestinationInvalid,
            &format!("Store canister {store} was not found"),
        ),
        payload => panic!("Expected a reject, got {payload:?}"),
    }
}

#[test]
fn failed_reexecution_of_aborted_install_from_ingress_removes_install_code_call() {
    let (test, _, message_id) = failed_reexecution_of_aborted_install_helper(|test, payload| {
        test.subnet_message_raw(Method::InstallChunkedCode, payload)
    });

    let err = check_ingress_status(test.ingress_status(&message_id)).unwrap_err();
    assert_eq!(err.code(), ErrorCode::CanisterNotFound);
}

#[test]
fn install_chunked_works_from_whitelist() {
    const CYCLES: Cycles = Cycles::new(1_000_000_000_000_000);

    let mut test = ExecutionTestBuilder::new().build();

    let canister_id = test.create_canister(CYCLES);

    // Upload two chunks that make up the universal canister.
    let uc_wasm = &UNIVERSAL_CANISTER_WASM;
    let wasm_module_hash = ic_crypto_sha2::Sha256::hash(uc_wasm).to_vec();
    let chunk1 = &uc_wasm[..uc_wasm.len() / 2];
    let chunk2 = &uc_wasm[uc_wasm.len() / 2..];
    let hash1 = UploadChunkReply::decode(&get_reply(
        test.subnet_message(
            "upload_chunk",
            UploadChunkArgs {
                canister_id: canister_id.into(),
                chunk: chunk1.to_vec(),
            }
            .encode(),
        ),
    ))
    .unwrap()
    .hash;
    let hash2 = UploadChunkReply::decode(&get_reply(
        test.subnet_message(
            "upload_chunk",
            UploadChunkArgs {
                canister_id: canister_id.into(),
                chunk: chunk2.to_vec(),
            }
            .encode(),
        ),
    ))
    .unwrap()
    .hash;

    // Install the universal canister
    let _install_response = get_reply(
        test.subnet_message(
            "install_chunked_code",
            InstallChunkedCodeArgs::new(
                CanisterInstallModeV2::Install,
                canister_id,
                Some(canister_id),
                vec![hash1, hash2],
                wasm_module_hash,
                vec![],
            )
            .encode(),
        ),
    );

    // Check the canister is working
    let wasm = ic_universal_canister::wasm().reply().build();

    let result = test.ingress(canister_id, "update", wasm);
    assert_matches!(result, Ok(WasmResult::Reply(_)));
}

#[test]
fn install_chunked_defaults_to_using_target_as_store() {
    const CYCLES: Cycles = Cycles::new(1_000_000_000_000_000);

    let mut test = ExecutionTestBuilder::new().build();

    let canister_id = test.create_canister(CYCLES);

    // Upload universal canister.
    let uc_wasm = &UNIVERSAL_CANISTER_WASM;
    let wasm_module_hash = ic_crypto_sha2::Sha256::hash(uc_wasm).to_vec();
    let hash = UploadChunkReply::decode(&get_reply(
        test.subnet_message(
            "upload_chunk",
            UploadChunkArgs {
                canister_id: canister_id.into(),
                chunk: uc_wasm.to_vec(),
            }
            .encode(),
        ),
    ))
    .unwrap()
    .hash;

    // Install the universal canister without passing a store canister.
    let _install_response = get_reply(
        test.subnet_message(
            "install_chunked_code",
            InstallChunkedCodeArgs::new(
                CanisterInstallModeV2::Install,
                canister_id,
                // No store canister provided!
                None,
                vec![hash],
                wasm_module_hash,
                vec![],
            )
            .encode(),
        ),
    );

    // Check the canister is working
    let wasm = ic_universal_canister::wasm().reply().build();

    let result = test.ingress(canister_id, "update", wasm);
    assert_matches!(result, Ok(WasmResult::Reply(_)));
}

#[test]
fn install_chunked_recorded_in_history() {
    const CYCLES: Cycles = Cycles::new(1_000_000_000_000_000);

    let mut test = ExecutionTestBuilder::new().build();

    let canister_id = test.create_canister(CYCLES);

    // Upload universal canister.
    let uc_wasm = &UNIVERSAL_CANISTER_WASM;
    let wasm_module_hash = ic_crypto_sha2::Sha256::hash(uc_wasm).to_vec();
    let hash = UploadChunkReply::decode(&get_reply(
        test.subnet_message(
            "upload_chunk",
            UploadChunkArgs {
                canister_id: canister_id.into(),
                chunk: uc_wasm.to_vec(),
            }
            .encode(),
        ),
    ))
    .unwrap()
    .hash;

    // Install the universal canister.
    let _install_response = get_reply(
        test.subnet_message(
            "install_chunked_code",
            InstallChunkedCodeArgs::new(
                CanisterInstallModeV2::Install,
                canister_id,
                None,
                vec![hash],
                wasm_module_hash.clone(),
                vec![],
            )
            .encode(),
        ),
    );

    // Check that the canister history records the install.
    // Expect 2 changes, first is canister creation.
    let state = test.canister_state(canister_id);
    assert_eq!(
        state
            .system_state
            .get_canister_history()
            .get_total_num_changes(),
        2
    );
    assert_eq!(
        state
            .system_state
            .get_canister_history()
            .get_changes(2)
            .collect::<Vec<_>>()[1],
        &std::sync::Arc::new(CanisterChange::new(
            test.time().as_nanos_since_unix_epoch(),
            1,
            CanisterChangeOrigin::from_user(test.user_id().get()),
            CanisterChangeDetails::code_deployment(
                CanisterInstallMode::Install,
                wasm_module_hash.try_into().unwrap(),
                Some(ic_crypto_sha2::Sha256::hash(&[])),
            ),
        ))
    )
}

#[test]
fn install_chunked_works_from_other_canister() {
    const CYCLES: Cycles = Cycles::new(1_000_000_000_000_000);

    let mut test = ExecutionTestBuilder::new().build();

    let target_canister = test.create_canister(CYCLES);
    let store_canister = test.create_canister(CYCLES);

    // Upload universal canister chunk.
    let hash = UploadChunkReply::decode(&get_reply(
        test.subnet_message(
            "upload_chunk",
            UploadChunkArgs {
                canister_id: store_canister.into(),
                chunk: UNIVERSAL_CANISTER_WASM.to_vec(),
            }
            .encode(),
        ),
    ))
    .unwrap()
    .hash;

    // Install the universal canister
    let _install_response = get_reply(
        test.subnet_message(
            "install_chunked_code",
            InstallChunkedCodeArgs::new(
                CanisterInstallModeV2::Install,
                target_canister,
                Some(store_canister),
                vec![hash.clone()],
                hash,
                vec![],
            )
            .encode(),
        ),
    );

    // Check the canister is working
    let wasm = ic_universal_canister::wasm().reply().build();

    let result = test.ingress(target_canister, "update", wasm);
    assert_matches!(result, Ok(WasmResult::Reply(_)));
}

#[test]
fn install_chunked_works_with_legacy_args() {
    const CYCLES: Cycles = Cycles::new(1_000_000_000_000_000);

    let mut test = ExecutionTestBuilder::new().build();

    let target_canister = test.create_canister(CYCLES);
    let store_canister = test.create_canister(CYCLES);

    // Upload universal canister chunk.
    let hash = UploadChunkReply::decode(&get_reply(
        test.subnet_message(
            "upload_chunk",
            UploadChunkArgs {
                canister_id: store_canister.into(),
                chunk: UNIVERSAL_CANISTER_WASM.to_vec(),
            }
            .encode(),
        ),
    ))
    .unwrap()
    .hash;

    // Install the universal canister using legacy args.
    let _install_response = get_reply(
        test.subnet_message(
            "install_chunked_code",
            InstallChunkedCodeArgsLegacy::new(
                CanisterInstallModeV2::Install,
                target_canister,
                Some(store_canister),
                vec![hash.clone()],
                hash,
                vec![],
            )
            .encode(),
        ),
    );

    // Check the canister is working
    let wasm = ic_universal_canister::wasm().reply().build();

    let result = test.ingress(target_canister, "update", wasm);
    assert_matches!(result, Ok(WasmResult::Reply(_)));
}

#[test]
fn install_chunked_fails_with_wrong_chunk_hash() {
    const CYCLES: Cycles = Cycles::new(1_000_000_000_000_000);

    let mut test = ExecutionTestBuilder::new().build();

    let canister_id = test.create_canister(CYCLES);

    // Upload universal canister chunk.
    let hash = UploadChunkReply::decode(&get_reply(
        test.subnet_message(
            "upload_chunk",
            UploadChunkArgs {
                canister_id: canister_id.into(),
                chunk: UNIVERSAL_CANISTER_WASM.to_vec(),
            }
            .encode(),
        ),
    ))
    .unwrap()
    .hash;

    // Modify the hash so it is incorrect
    let mut wrong_hash = hash.clone();
    wrong_hash[0] = wrong_hash[0].wrapping_add(1);

    // Check error on install
    let error = test
        .subnet_message(
            "install_chunked_code",
            InstallChunkedCodeArgs::new(
                CanisterInstallModeV2::Install,
                canister_id,
                Some(canister_id),
                vec![wrong_hash],
                hash,
                vec![],
            )
            .encode(),
        )
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::CanisterContractViolation);
}

#[test]
fn install_chunked_fails_with_wrong_wasm_hash() {
    const CYCLES: Cycles = Cycles::new(1_000_000_000_000_000);

    let mut test = ExecutionTestBuilder::new().build();

    let canister_id = test.create_canister(CYCLES);

    // Upload universal canister chunk.
    let hash = UploadChunkReply::decode(&get_reply(
        test.subnet_message(
            "upload_chunk",
            UploadChunkArgs {
                canister_id: canister_id.into(),
                chunk: UNIVERSAL_CANISTER_WASM.to_vec(),
            }
            .encode(),
        ),
    ))
    .unwrap()
    .hash;

    // Modify the hash so it is incorrect
    let mut wrong_hash = hash.clone();
    wrong_hash[0] = wrong_hash[0].wrapping_add(1);

    // Check error on install
    let error = test
        .subnet_message(
            "install_chunked_code",
            InstallChunkedCodeArgs::new(
                CanisterInstallModeV2::Install,
                canister_id,
                Some(canister_id),
                vec![hash],
                wrong_hash,
                vec![],
            )
            .encode(),
        )
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::CanisterContractViolation);
}

#[test]
fn install_chunked_fails_when_store_canister_not_found() {
    const CYCLES: Cycles = Cycles::new(1_000_000_000_000_000);

    let mut test = ExecutionTestBuilder::new().build();

    let target_canister = test.create_canister(CYCLES);
    // Store canister doesn't actually exist.
    let store_canister = canister_test_id(0);

    let hash = ic_crypto_sha2::Sha256::hash(&UNIVERSAL_CANISTER_WASM).to_vec();

    // Install the universal canister
    let error = test
        .subnet_message(
            "install_chunked_code",
            InstallChunkedCodeArgs::new(
                CanisterInstallModeV2::Install,
                target_canister,
                Some(store_canister),
                vec![hash.clone()],
                hash,
                vec![],
            )
            .encode(),
        )
        .unwrap_err();

    assert_eq!(error.code(), ErrorCode::CanisterContractViolation);
}

#[test]
fn install_chunked_works_from_controller_of_store() {
    const CYCLES: Cycles = Cycles::new(1_000_000_000_000_000);

    let mut test = ExecutionTestBuilder::new().build();

    let store_canister = test.create_canister(CYCLES);
    let target_canister = test.create_canister(CYCLES);
    // Upload universal canister chunk to store.
    let hash = UploadChunkReply::decode(&get_reply(
        test.subnet_message(
            "upload_chunk",
            UploadChunkArgs {
                canister_id: store_canister.into(),
                chunk: UNIVERSAL_CANISTER_WASM.to_vec(),
            }
            .encode(),
        ),
    ))
    .unwrap()
    .hash;

    // Create universal canister and use it to install on target.
    let uc = test
        .canister_from_cycles_and_binary(CYCLES, UNIVERSAL_CANISTER_WASM.to_vec())
        .unwrap();
    test.set_controller(store_canister, uc.into()).unwrap();
    test.set_controller(target_canister, uc.into()).unwrap();

    // Install UC wasm on target canister from another canister.
    let install = wasm()
        .call_with_cycles(
            CanisterId::ic_00(),
            Method::InstallChunkedCode,
            call_args()
                .other_side(
                    InstallChunkedCodeArgs::new(
                        CanisterInstallModeV2::Install,
                        target_canister,
                        Some(store_canister),
                        vec![hash.clone()],
                        hash,
                        vec![],
                    )
                    .encode(),
                )
                .on_reject(wasm().reject_message().reject()),
            Cycles::new(CYCLES.get() / 2),
        )
        .build();
    let result = test.ingress(uc, "update", install);
    assert_matches!(result, Ok(WasmResult::Reply(_)));
}

#[test]
fn install_chunked_fails_from_noncontroller_of_store() {
    const CYCLES: Cycles = Cycles::new(1_000_000_000_000_000);

    let mut test = ExecutionTestBuilder::new().build();

    let store_canister = test.create_canister(CYCLES);
    let target_canister = test.create_canister(CYCLES);
    // Upload universal canister chunk to store.
    let hash = UploadChunkReply::decode(&get_reply(
        test.subnet_message(
            "upload_chunk",
            UploadChunkArgs {
                canister_id: store_canister.into(),
                chunk: UNIVERSAL_CANISTER_WASM.to_vec(),
            }
            .encode(),
        ),
    ))
    .unwrap()
    .hash;

    // Create universal canister and use it to install on target.
    // Don't make it a controller of the store.
    let uc = test
        .canister_from_cycles_and_binary(CYCLES, UNIVERSAL_CANISTER_WASM.to_vec())
        .unwrap();
    test.set_controller(target_canister, uc.into()).unwrap();

    // Install UC wasm on target canister
    let install = wasm()
        .call_with_cycles(
            CanisterId::ic_00(),
            Method::InstallChunkedCode,
            call_args()
                .other_side(
                    InstallChunkedCodeArgs::new(
                        CanisterInstallModeV2::Install,
                        target_canister,
                        Some(store_canister),
                        vec![hash.clone()],
                        hash,
                        vec![],
                    )
                    .encode(),
                )
                .on_reject(wasm().reject_message().reject()),
            Cycles::new(CYCLES.get() / 2),
        )
        .build();
    let result = test.ingress(uc, "update", install);
    match result {
        Ok(WasmResult::Reject(reject)) => {
            assert!(
                reject.contains(&format!(
                    "Only the canister {store_canister} itself and its controllers can use its chunks to install code on the canister {target_canister}"
                )),
                "Unexpected reject message {reject}"
            );
        }
        other => panic!("Expected reject, but got {other:?}"),
    }
}

/// A canister should be able to use itself as the `store_canister` in
/// `install_chunked_code` even if it isn't its own controller.
#[test]
fn install_chunked_succeeds_from_store_canister() {
    const CYCLES: Cycles = Cycles::new(1_000_000_000_000_000);

    let mut test = ExecutionTestBuilder::new().build();

    let target_canister = test.create_canister(CYCLES);
    // Install universal canister to canister which will also be the store and
    // make it a controller of the target.
    let store_canister = test
        .canister_from_cycles_and_binary(CYCLES, UNIVERSAL_CANISTER_WASM.to_vec())
        .unwrap();
    test.set_controller(target_canister, store_canister.into())
        .unwrap();

    // Upload universal canister chunk to store.
    let hash = UploadChunkReply::decode(&get_reply(
        test.subnet_message(
            "upload_chunk",
            UploadChunkArgs {
                canister_id: store_canister.into(),
                chunk: UNIVERSAL_CANISTER_WASM.to_vec(),
            }
            .encode(),
        ),
    ))
    .unwrap()
    .hash;

    // Install UC wasm on target canister from store canister should succeed
    // even though the store canister isn't its own controller.
    assert!(
        !test
            .canister_state(store_canister)
            .system_state
            .controllers
            .contains(&store_canister.get())
    );

    let install = wasm()
        .call_with_cycles(
            CanisterId::ic_00(),
            Method::InstallChunkedCode,
            call_args()
                .other_side(
                    InstallChunkedCodeArgs::new(
                        CanisterInstallModeV2::Install,
                        target_canister,
                        Some(store_canister),
                        vec![hash.clone()],
                        hash,
                        vec![],
                    )
                    .encode(),
                )
                .on_reject(wasm().reject_message().reject()),
            Cycles::new(CYCLES.get() / 2),
        )
        .build();
    get_reply(test.ingress(store_canister, "update", install));
}

#[test]
fn install_with_dts_correctly_updates_system_state() {
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(2_000_000_000)
        .with_install_code_slice_instruction_limit(240_000)
        .with_manual_execution()
        .build();

    // Setup of the test: create a canister and set its certified data and
    // global timer.

    let canister_id = test.create_canister(Cycles::new(1_000_000_000_000));

    let payload = InstallCodeArgs {
        mode: CanisterInstallMode::Install,
        canister_id: canister_id.get(),
        wasm_module: UNIVERSAL_CANISTER_WASM.to_vec(),
        arg: vec![],
        sender_canister_version: None,
    };

    // It might take multiple DTS steps to finish installation.
    let ingress_id = test.dts_install_code(payload);
    test.execute_message(canister_id);
    let ingress_status = test.ingress_status(&ingress_id);
    check_ingress_status(ingress_status).unwrap();

    // Set the certified data and global timer of the canister.
    let (ingress_id, _) = test.ingress_raw(
        canister_id,
        "update",
        wasm()
            .certified_data_set(&[42])
            .set_global_timer_method(wasm().inc_global_counter())
            .api_global_timer_set(u64::MAX)
            .push_bytes(&[])
            .append_and_reply()
            .build(),
    );

    // It might take multiple DTS steps to finish the update call.
    test.execute_message(canister_id);
    let ingress_status = test.ingress_status(&ingress_id);
    check_ingress_status(ingress_status).unwrap();

    assert_eq!(
        test.canister_state(canister_id).system_state.certified_data,
        vec![42]
    );

    assert!(
        test.canister_state(canister_id)
            .system_state
            .global_timer
            .to_nanos_since_unix_epoch()
            .is_some()
    );

    let version_before = test
        .canister_state(canister_id)
        .system_state
        .canister_version();

    let history_entries_before = test
        .canister_state(canister_id)
        .system_state
        .get_canister_history()
        .get_total_num_changes();

    // Reinstall the canister with DTS.
    let payload = InstallCodeArgs {
        mode: CanisterInstallMode::Reinstall,
        canister_id: canister_id.get(),
        wasm_module: wat::parse_str(DTS_INSTALL_WAT).unwrap(),
        arg: vec![],
        sender_canister_version: None,
    };

    let ingress_id = test.dts_install_code(payload);
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::ContinueInstallCode
    );

    test.execute_message(canister_id);

    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None
    );

    let ingress_status = test.ingress_status(&ingress_id);
    check_ingress_status(ingress_status).unwrap();

    // Check that the system state is properly updated.

    assert_eq!(
        test.canister_state(canister_id).system_state.certified_data,
        vec![] as Vec<u8>
    );

    assert!(
        test.canister_state(canister_id)
            .system_state
            .global_timer
            .to_nanos_since_unix_epoch()
            .is_none()
    );

    let version_after = test
        .canister_state(canister_id)
        .system_state
        .canister_version();

    assert_eq!(version_before + 1, version_after);

    let history_entries_after = test
        .canister_state(canister_id)
        .system_state
        .get_canister_history()
        .get_total_num_changes();

    assert_eq!(history_entries_before + 1, history_entries_after);
}

#[test]
fn upgrade_with_dts_correctly_updates_system_state() {
    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(2_000_000_000)
        .with_install_code_slice_instruction_limit(240_000)
        .with_manual_execution()
        .build();

    // Setup of the test: create a canister and set its certified data and
    // global timer.

    let canister_id = test.create_canister(Cycles::new(1_000_000_000_000));

    let payload = InstallCodeArgs {
        mode: CanisterInstallMode::Install,
        canister_id: canister_id.get(),
        wasm_module: UNIVERSAL_CANISTER_WASM.to_vec(),
        arg: vec![],
        sender_canister_version: None,
    };

    // It might take multiple DTS steps to finish installation.
    let ingress_id = test.dts_install_code(payload);
    test.execute_message(canister_id);
    let ingress_status = test.ingress_status(&ingress_id);
    check_ingress_status(ingress_status).unwrap();

    // Set the certified data and global timer of the canister.
    let (ingress_id, _) = test.ingress_raw(
        canister_id,
        "update",
        wasm()
            .certified_data_set(&[42])
            .set_global_timer_method(wasm().inc_global_counter())
            .api_global_timer_set(u64::MAX)
            .push_bytes(&[])
            .append_and_reply()
            .build(),
    );

    // It might take multiple DTS steps to finish the update call.
    test.execute_message(canister_id);
    let ingress_status = test.ingress_status(&ingress_id);
    check_ingress_status(ingress_status).unwrap();

    assert_eq!(
        test.canister_state(canister_id).system_state.certified_data,
        vec![42]
    );

    assert!(
        test.canister_state(canister_id)
            .system_state
            .global_timer
            .to_nanos_since_unix_epoch()
            .is_some()
    );

    let version_before = test
        .canister_state(canister_id)
        .system_state
        .canister_version();

    let history_entries_before = test
        .canister_state(canister_id)
        .system_state
        .get_canister_history()
        .get_total_num_changes();

    // Upgrade the canister with DTS.
    let payload = InstallCodeArgs {
        mode: CanisterInstallMode::Upgrade,
        canister_id: canister_id.get(),
        wasm_module: wat::parse_str(DTS_INSTALL_WAT).unwrap(),
        arg: vec![],
        sender_canister_version: None,
    };

    let ingress_id = test.dts_install_code(payload);
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::ContinueInstallCode
    );

    test.execute_message(canister_id);

    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None
    );

    let ingress_status = test.ingress_status(&ingress_id);
    let result = check_ingress_status(ingress_status).unwrap();
    assert_eq!(result, WasmResult::Reply(EmptyBlob.encode()));

    // Check that the system state is properly updated.

    // Certified data is preserved on ugprades.
    assert_eq!(
        test.canister_state(canister_id).system_state.certified_data,
        vec![42]
    );

    assert!(
        test.canister_state(canister_id)
            .system_state
            .global_timer
            .to_nanos_since_unix_epoch()
            .is_none()
    );

    let version_after = test
        .canister_state(canister_id)
        .system_state
        .canister_version();

    assert_eq!(version_before + 1, version_after);

    let history_entries_after = test
        .canister_state(canister_id)
        .system_state
        .get_canister_history()
        .get_total_num_changes();

    assert_eq!(history_entries_before + 1, history_entries_after);
}

#[test]
fn failed_install_chunked_charges_for_wasm_assembly() {
    const CYCLES: Cycles = Cycles::new(1_000_000_000_000_000);

    let mut test = ExecutionTestBuilder::new().build();

    let canister_id = test.create_canister(CYCLES);

    let wasm = wat::parse_str("(module)").unwrap();
    let hash = UploadChunkReply::decode(&get_reply(
        test.subnet_message(
            "upload_chunk",
            UploadChunkArgs {
                canister_id: canister_id.into(),
                chunk: wasm.to_vec(),
            }
            .encode(),
        ),
    ))
    .unwrap()
    .hash;

    let mut wrong_hash = hash.clone();
    wrong_hash[0] = wrong_hash[0].wrapping_add(1);

    let initial_cycles = test.canister_state(canister_id).system_state.balance();

    let method_name = "install_chunked_code";
    let arg = InstallChunkedCodeArgs::new(
        CanisterInstallModeV2::Install,
        canister_id,
        Some(canister_id),
        vec![hash],
        wrong_hash,
        vec![],
    )
    .encode();

    let expected_cost = test
        .cycles_account_manager()
        .execution_cost(
            NumInstructions::from(wasm_chunk_store::chunk_size().get()),
            test.get_own_subnet_cycles_config(),
            WASM_EXECUTION_MODE,
        )
        .real();

    // Install the universal canister
    let install_err = test.subnet_message(method_name, arg).unwrap_err();
    assert_eq!(install_err.code(), ErrorCode::CanisterContractViolation);
    let final_cycles = test.canister_state(canister_id).system_state.balance();
    let charged_cycles = initial_cycles - final_cycles;
    // There seems to be a rounding difference from prepay and refund.
    assert_le!(
        charged_cycles.max(expected_cost) - charged_cycles.min(expected_cost),
        Cycles::from(1_u64),
        "Charged cycles {charged_cycles} differs from expected cost {expected_cost}"
    );
}

#[test]
fn successful_install_chunked_charges_for_wasm_assembly() {
    const CYCLES: Cycles = Cycles::new(1_000_000_000_000_000);

    let mut test = ExecutionTestBuilder::new().build();
    let wasm = wat::parse_str("(module)").unwrap();

    // Get the charges for a normal install
    let charge_for_regular_install = {
        let canister_id = test.create_canister(CYCLES);
        let initial_cycles = test.canister_state(canister_id).system_state.balance();
        let method_name = "install_code";
        let arg = InstallCodeArgsV2::new(
            CanisterInstallModeV2::Install,
            canister_id,
            wasm.clone(),
            vec![],
        )
        .encode();
        let _response = test.subnet_message(method_name, arg).unwrap();
        let final_cycles = test.canister_state(canister_id).system_state.balance();
        initial_cycles - final_cycles
    };

    // Clear `expected_compiled_wasms` so that the full execution cost is applied
    test.state_mut().metadata.expected_compiled_wasms = Arc::new(BTreeSet::new());

    let canister_id = test.create_canister(CYCLES);

    let hash = UploadChunkReply::decode(&get_reply(
        test.subnet_message(
            "upload_chunk",
            UploadChunkArgs {
                canister_id: canister_id.into(),
                chunk: wasm.to_vec(),
            }
            .encode(),
        ),
    ))
    .unwrap()
    .hash;

    let initial_cycles = test.canister_state(canister_id).system_state.balance();

    let method_name = "install_chunked_code";
    let arg = InstallChunkedCodeArgs::new(
        CanisterInstallModeV2::Install,
        canister_id,
        Some(canister_id),
        vec![hash.clone()],
        hash,
        vec![],
    )
    .encode();

    // There is a fixed overhead in the `execution_cost` which we don't want to
    // double count.
    let fixed_execution_overhead = test
        .cycles_account_manager()
        .execution_cost(
            NumInstructions::from(0),
            test.get_own_subnet_cycles_config(),
            WASM_EXECUTION_MODE,
        )
        .real();
    let expected_cost = test
        .cycles_account_manager()
        .execution_cost(
            NumInstructions::from(wasm_chunk_store::chunk_size().get()),
            test.get_own_subnet_cycles_config(),
            WASM_EXECUTION_MODE,
        )
        .real()
        - fixed_execution_overhead
        + charge_for_regular_install;

    // Install the universal canister
    let _response = test.subnet_message(method_name, arg).unwrap();
    let final_cycles = test.canister_state(canister_id).system_state.balance();
    let charged_cycles = initial_cycles - final_cycles;
    // There seems to be a rounding difference from prepay and refund.
    assert_le!(
        charged_cycles.max(expected_cost) - charged_cycles.min(expected_cost),
        Cycles::from(1_u64),
        "Charged cycles {charged_cycles} differs from expected cost {expected_cost}"
    );
}

#[test]
fn install_chunked_with_dts_works() {
    const CYCLES: Cycles = Cycles::new(1_000_000_000_000_000);

    let mut test = ExecutionTestBuilder::new()
        .with_install_code_instruction_limit(1_000_000_000)
        .with_install_code_slice_instruction_limit(132_000)
        .build();

    let canister_id = test.create_canister(CYCLES);

    // Upload two chunks that make up the universal canister.
    let dts_wasm = &wat::parse_str(DTS_INSTALL_WAT).unwrap();
    let wasm_module_hash = ic_crypto_sha2::Sha256::hash(dts_wasm).to_vec();
    let chunk1 = &dts_wasm[..dts_wasm.len() / 2];
    let chunk2 = &dts_wasm[dts_wasm.len() / 2..];
    let hash1 = UploadChunkReply::decode(&get_reply(
        test.subnet_message(
            "upload_chunk",
            UploadChunkArgs {
                canister_id: canister_id.into(),
                chunk: chunk1.to_vec(),
            }
            .encode(),
        ),
    ))
    .unwrap()
    .hash;
    let hash2 = UploadChunkReply::decode(&get_reply(
        test.subnet_message(
            "upload_chunk",
            UploadChunkArgs {
                canister_id: canister_id.into(),
                chunk: chunk2.to_vec(),
            }
            .encode(),
        ),
    ))
    .unwrap()
    .hash;

    // Do an install that triggers DTS.
    let ingress_id = test.subnet_message_raw(
        "install_chunked_code",
        InstallChunkedCodeArgs::new(
            CanisterInstallModeV2::Install,
            canister_id,
            Some(canister_id),
            vec![hash1, hash2],
            wasm_module_hash,
            vec![],
        )
        .encode(),
    );
    test.execute_subnet_message();

    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::ContinueInstallCode
    );

    test.execute_message(canister_id);

    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None
    );

    let ingress_status = test.ingress_status(&ingress_id);
    let result = check_ingress_status(ingress_status).unwrap();
    assert_eq!(result, WasmResult::Reply(EmptyBlob.encode()));
}
