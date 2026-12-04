use assert_matches::assert_matches;
use ic_config::{
    embedders::{Config, FeatureFlags, MemoryPageLimit},
    flag_status::FlagStatus,
};
use ic_embedders::{
    InstanceRunResult,
    wasm_utils::instrumentation::WasmMemoryType,
    wasm_utils::instrumentation::instruction_to_cost,
    wasmtime_embedder::{CanisterMemoryType, system_api::ApiType, system_api_complexity},
};
use ic_interfaces::execution_environment::{
    CanisterBacktrace, Heap, HeapPageLimitRefusals, HypervisorError, HypervisorResult, SystemApi,
    TrapCode,
};
use ic_management_canister_types_private::Global;
use ic_registry_subnet_type::SubnetType;
use ic_replicated_state::canister_state::WASM_PAGE_SIZE_IN_BYTES;
use ic_test_utilities_embedders::{DEFAULT_NUM_INSTRUCTIONS, WasmtimeInstanceBuilder};
use ic_test_utilities_types::ids::{call_context_test_id, user_test_id};
use ic_types::{
    NumBytes, NumInstructions, PrincipalId,
    ingress::WasmResult,
    messages::RejectContext,
    methods::{FuncRef, WasmClosure, WasmMethod},
    time::UNIX_EPOCH,
};
use ic_types_cycles::Cycles;
use wirm::wasmparser;

use ic_embedders::WASM_PAGE_SIZE;

/// Ensures that attempts to execute messages on wasm modules that do not
/// define memory fails.
#[test]
fn cannot_execute_wasm_without_memory() {
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_wat(
            r#"
          (module
            (import "ic0" "msg_arg_data_copy"
              (func $ic0_msg_arg_data_copy (param i32 i32 i32)))
            (func (export "canister_update should_fail_with_contract_violation")
              (call $ic0_msg_arg_data_copy (i32.const 0) (i32.const 0) (i32.const 0))
            )
          )
        "#,
        )
        .build();

    let result = instance.run(FuncRef::Method(WasmMethod::Update(
        "should_fail_with_contract_violation".to_string(),
    )));

    match result {
        Ok(_) => panic!("Expected a HypervisorError::ContractViolation"),
        Err(err) => {
            assert_eq!(
                err,
                HypervisorError::ToolchainContractViolation {
                    error: "WebAssembly module must define memory".to_string(),
                }
            );
        }
    }
}

#[test]
fn correctly_count_instructions() {
    let data_size = 1024;
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_wat(
            format!(
                r#"
                    (module
                        (import "ic0" "msg_arg_data_copy"
                            (func $ic0_msg_arg_data_copy (param i32 i32 i32)))
                        (memory 1)
                        (func (export "canister_update test_msg_arg_data_copy")
                            (call $ic0_msg_arg_data_copy
                                (i32.const 0) (i32.const 0) (i32.const {data_size}))
                        )
                    )
                    "#
            )
            .as_str(),
        )
        .with_api_type(ApiType::init(
            UNIX_EPOCH,
            vec![0; 1024],
            user_test_id(24).get(),
        ))
        .build();

    instance
        .run(FuncRef::Method(WasmMethod::Update(
            "test_msg_arg_data_copy".to_string(),
        )))
        .unwrap();

    let instruction_counter = instance.instruction_counter();
    let system_api = &instance.store_data().system_api().unwrap();
    let instructions_used = system_api.slice_instructions_executed(instruction_counter);

    let const_cost = instruction_to_cost(
        &wasmparser::Operator::I32Const { value: 1 },
        WasmMemoryType::Wasm32,
    );
    let call_cost = instruction_to_cost(
        &wasmparser::Operator::Call { function_index: 0 },
        WasmMemoryType::Wasm32,
    );

    let expected_instructions = 1 // Function is 1 instruction.
            + 3 * const_cost
            + call_cost
            + system_api_complexity::overhead::MSG_ARG_DATA_COPY.get()
            + data_size;
    assert_eq!(instructions_used.get(), expected_instructions);
}

#[test]
fn instruction_limit_traps() {
    let data_size = 1024;
    let instruction_limit = NumInstructions::from(1000);
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_wat(
            format!(
                r#"
                    (module
                        (import "ic0" "msg_arg_data_copy"
                            (func $ic0_msg_arg_data_copy (param i32 i32 i32)))
                        (memory 1)
                        (func (export "canister_update test_msg_arg_data_copy")
                            (call $ic0_msg_arg_data_copy
                                (i32.const 0) (i32.const 0) (i32.const {data_size}))
                        )
                    )
                    "#
            )
            .as_str(),
        )
        .with_api_type(ApiType::init(
            UNIX_EPOCH,
            vec![0; 1024],
            user_test_id(24).get(),
        ))
        .with_num_instructions(instruction_limit)
        .build();

    let result = instance.run(FuncRef::Method(WasmMethod::Update(
        "test_msg_arg_data_copy".to_string(),
    )));

    assert_eq!(
        result.err(),
        Some(HypervisorError::InstructionLimitExceeded(instruction_limit))
    );
}

#[test]
fn correctly_report_performance_counter() {
    let data_size = 1024;

    let const_cost = instruction_to_cost(
        &wasmparser::Operator::I32Const { value: 1 },
        WasmMemoryType::Wasm32,
    );
    let call_cost = instruction_to_cost(
        &wasmparser::Operator::Call { function_index: 0 },
        WasmMemoryType::Wasm32,
    );
    let drop_const_cost =
        instruction_to_cost(&wasmparser::Operator::Drop, WasmMemoryType::Wasm32) + const_cost;
    let global_set_cost = instruction_to_cost(
        &wasmparser::Operator::GlobalSet { global_index: 0 },
        WasmMemoryType::Wasm32,
    );

    // Note: the instrumentation is a stack machine, which counts and subtracts
    // the number of instructions for the whole block. The "dynamic" part of
    // System API calls gets added when the API is actually called.
    //
    // High-level, the test function is:
    //   data_copy1()
    //   perf_counter1()
    //   data_copy2()
    //   perf_counter2()
    //
    // So, the first perf counter will catch the whole test func static part
    // + first data copy and performance counter dynamic part.
    // The second perf counter will catch on top the second data copy dynamic part.
    let expected_instructions_counter1 = 1 // Function is 1 instruction.
            + 3 * const_cost
            + call_cost
            + system_api_complexity::overhead::MSG_ARG_DATA_COPY.get()
            + data_size
            + drop_const_cost
            + const_cost
            + call_cost
            + system_api_complexity::overhead::PERFORMANCE_COUNTER.get()
            + global_set_cost
            + 2 * drop_const_cost
            + 3 * const_cost
            + call_cost
            + const_cost
            + call_cost
            + global_set_cost;
    // Includes dynamic part for second data copy and performance counter calls
    let expected_instructions_counter2 = expected_instructions_counter1
        + system_api_complexity::overhead::MSG_ARG_DATA_COPY.get()
        + data_size
        + system_api_complexity::overhead::PERFORMANCE_COUNTER.get();
    let expected_instructions = expected_instructions_counter2;
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_wat(
            format!(
                r#"
                    (module
                        (import "ic0" "msg_arg_data_copy"
                            (func $ic0_msg_arg_data_copy (param i32 i32 i32)))
                        (import "ic0" "performance_counter"
                            (func $ic0_performance_counter (param i32) (result i64)))
                        (memory 1)
                        (global $performance_counter1 (export "performance_counter1")
                            (mut i64) (i64.const 0))
                        (global $performance_counter2 (export "performance_counter2")
                            (mut i64) (i64.const 0))

                        (func (export "canister_update test_performance_counter")
                            ;; do a system call and a bit of instructions
                            (call $ic0_msg_arg_data_copy
                                (i32.const 0) (i32.const 0) (i32.const {data_size}))
                            (drop (i32.const 0))
                            (call $ic0_performance_counter (i32.const 0))
                            (global.set $performance_counter1)

                            ;; do one more system call and a bit more instructions
                            (drop (i32.const 0))
                            (drop (i32.const 0))
                            (call $ic0_msg_arg_data_copy
                               (i32.const 0) (i32.const 0) (i32.const {data_size}))

                            (call $ic0_performance_counter (i32.const 0))
                            (global.set $performance_counter2)
                        )
                    )
                    "#
            )
            .as_str(),
        )
        .with_api_type(ApiType::init(
            UNIX_EPOCH,
            vec![0; 1024],
            user_test_id(24).get(),
        ))
        .with_num_instructions((expected_instructions * 2).into())
        .build();

    let res = instance
        .run(FuncRef::Method(WasmMethod::Update(
            "test_performance_counter".to_string(),
        )))
        .unwrap();
    let Global::I64(performance_counter1) = res.exported_globals[0] else {
        panic!("Error getting performance_counter1");
    };
    let Global::I64(performance_counter2) = res.exported_globals[1] else {
        panic!("Error getting performance_counter2");
    };
    let instruction_counter = instance.instruction_counter();
    let system_api = &instance.store_data().system_api().unwrap();
    let instructions_used = system_api.slice_instructions_executed(instruction_counter);
    assert_eq!(performance_counter1 as u64, expected_instructions_counter1);
    assert_eq!(performance_counter2 as u64, expected_instructions_counter2);

    assert_eq!(instructions_used.get(), expected_instructions);
}

#[test]
fn stack_overflow_traps() {
    use std::thread;
    let builder = thread::Builder::new();
    let handler = builder
        // Default thread stack gets overflowed before the wasmtime
        .stack_size(8192000)
        .spawn(|| {
            let mut instance = WasmtimeInstanceBuilder::new()
                .with_wat(
                    r#"
                        (module
                            (func $f (export "canister_update f")
                            ;; Define many local variables to quickly overflow the stack
                            (local i64) (local i64) (local i64) (local i64) (local i64)
                            (local i64) (local i64) (local i64) (local i64) (local i64)
                            (local i64) (local i64) (local i64) (local i64) (local i64)
                            (local i64) (local i64) (local i64) (local i64) (local i64)
                            ;; call "f" recursively
                            (call $f)
                            )
                            (memory 0)
                        )
                        "#,
                )
                .build();

            let result = instance.run(FuncRef::Method(WasmMethod::Update("f".to_string())));

            let err = result.err().unwrap();
            let HypervisorError::Trapped {
                trap_code,
                backtrace,
            } = err
            else {
                panic!("Unexpected error {err:?}");
            };
            assert_eq!(trap_code, TrapCode::StackOverflow);
            for (_index, name) in backtrace.unwrap().0 {
                assert_eq!(name, Some("f".to_string()));
            }
        })
        .unwrap();

    handler.join().unwrap();
}

#[test]
// Takes a Wasm with two mutable globals and checks whether we can set and get
// their values.
fn can_set_and_get_global() {
    let wat = r#"
                    (module
                      ;; global 0, visible
                      (global (export "g1") (mut i64) (i64.const 0))
                      ;; global 1, instrumentation makes visible because mutable
                      (global (mut i64) (i64.const 1357))
                      ;; global 2, not visible
                      (global i64 (i64.const 2))
                      ;; global 3, visible
                      (global (export "g2") (mut i32) (i32.const 42))
                      (func (export "canister_update test"))
                    )"#;

    // Initial read, the globals should have a value of 0 and 42 respectively.
    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();
    assert_eq!(
        res.exported_globals[..],
        [
            Global::I64(0),
            Global::I32(42),
            Global::I64(1357),
            // Minus 1 instruction for function.
            Global::I64(DEFAULT_NUM_INSTRUCTIONS.get() as i64 - 1)
        ]
    );

    // Change the value of globals and verify we can get them back.
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_wat(wat)
        .with_globals(vec![
            Global::I64(5),
            Global::I32(12),
            Global::I64(2468),
            // Last global is the instruction counter which will be
            // overwritten anyway.
            Global::I64(0),
        ])
        .build();

    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();
    assert_eq!(
        res.exported_globals[..],
        [
            Global::I64(5),
            Global::I32(12),
            Global::I64(2468),
            // Minus 1 instruction for function.
            Global::I64(DEFAULT_NUM_INSTRUCTIONS.get() as i64 - 1),
        ]
    );
}

#[test]
// Takes a Wasm with two mutable float globals and checks whether we can set and
// get their values.
fn can_set_and_get_float_globals() {
    let wat = r#"
                    (module
                        (import "ic0" "msg_reply" (func $msg_reply))
                        (func $test
                            (call $msg_reply)
                        )
                        (global (export "g1") (mut f64) (f64.const 0.0))
                        (global (export "g2") (mut f32) (f32.const 42.42))
                        (func (export "canister_update test"))
                    )"#;

    // Initial read, the globals should have a value of 0.0 and 42.42 respectively.
    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();
    assert_eq!(
        res.exported_globals[..],
        [
            Global::F64(0.0),
            Global::F32(42.42),
            // Minus 1 instruction for function.
            Global::I64(DEFAULT_NUM_INSTRUCTIONS.get() as i64 - 1),
        ]
    );

    // Change the value of globals and verify we can get them back.
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_wat(wat)
        .with_globals(vec![
            Global::F64(5.3),
            Global::F32(12.37),
            // Last global is the instruction counter which will be
            // overwritten anyway.
            Global::I64(0),
        ])
        .build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();
    assert_eq!(
        res.exported_globals[..],
        [
            Global::F64(5.3),
            Global::F32(12.37),
            // Minus 1 instruction for function.
            Global::I64(DEFAULT_NUM_INSTRUCTIONS.get() as i64 - 1),
        ]
    );
}

#[test]
#[should_panic(expected = "attempt to set global to value of wrong type")]
fn try_to_set_globals_with_wrong_types() {
    let _instance = WasmtimeInstanceBuilder::new()
        .with_wat(
            r#"
                    (module
                      (global (export "g1") (mut i64) (i64.const 0))
                      (global (export "g2") (mut i32) (i32.const 42))
                    )"#,
        )
        // Should fail because of not correct type of the second one.
        .with_globals(vec![
            Global::I64(5),
            Global::I64(12),
            // Last global is the instruction counter which will be
            // overwritten anyway.
            Global::I64(0),
        ])
        .build();
}

#[test]
#[should_panic(
    expected = "Given number of exported globals 3 is not equal to the number of instance exported globals 2"
)]
fn try_to_set_globals_that_are_more_than_the_instance_globals() {
    let _instance = WasmtimeInstanceBuilder::new()
        // Module only exports one global, but instrumentation adds a second.
        .with_wat(
            r#"
                (module
                    (global (export "g") (mut i64) (i64.const 42))
                )"#,
        )
        .with_globals(vec![Global::I64(0); 3])
        .build();
}

#[test]
#[should_panic(
    expected = "Given number of exported globals 1 is not equal to the number of instance exported globals 2"
)]
fn try_to_set_globals_that_are_less_than_the_instance_globals() {
    let _instance = WasmtimeInstanceBuilder::new()
        // Module only exports one global, but instrumentation adds a second.
        .with_wat(
            r#"
                (module
                    (global (export "g") (mut i64) (i64.const 42))
                )"#,
        )
        .with_globals(vec![Global::I64(0); 1])
        .build();
}

#[test]
fn calling_function_with_invalid_index_fails() {
    let func_idx = 111;
    let wat = r#"
            (module
                (import "ic0" "trap" (func $ic_trap (param i32) (param i32)))
                (func $test (param i64 i32)
                    (call $ic_trap (i32.const 0) (i32.const 6))
                )
                (table funcref (elem $test))
                (memory (export "memory") 1)
            )"#;
    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance
        .run(FuncRef::UpdateClosure(WasmClosure::new(func_idx, 1)))
        .unwrap_err();
    assert_eq!(err, HypervisorError::FunctionNotFound(0, func_idx));
}

#[test]
fn calling_function_with_invalid_signature_fails() {
    let wat = r#"
            (module
                (import "ic0" "trap" (func $ic_trap (param i32 i32)))
                (func $test
                    (call $ic_trap (i32.const 0) (i32.const 6))
                )
                (table funcref (elem $test))
                (memory (export "memory") 1)
            )"#;
    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance
        .run(FuncRef::UpdateClosure(WasmClosure::new(0, 1)))
        .unwrap_err();
    assert_eq!(
        err,
        HypervisorError::ToolchainContractViolation {
            error: "function invocation does not match its signature".to_string(),
        }
    );
}

#[test]
fn calling_function_by_index() {
    let wat = r#"
            (module
                (import "ic0" "trap" (func $ic_trap (param i32 i32)))
                (func $test (param i32)
                    (call $ic_trap (i32.const 0) (i32.const 6))
                )
                (table funcref (elem $test))
                (memory (export "memory") 1)
            )"#;
    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance
        .run(FuncRef::UpdateClosure(WasmClosure::new(0, 0)))
        .unwrap_err();
    let HypervisorError::CalledTrap { message, .. } = err else {
        panic!("Expected CalledTrap error, but got {err}.");
    };
    assert_eq!(message, std::str::from_utf8(&[0; 6]).unwrap().to_string());
}

#[test]
fn zero_size_memory() {
    let wat = r#"
            (module
                (import "ic0" "trap" (func $ic_trap (param i32 i32)))
                (func $test (param i32)
                    (call $ic_trap (i32.const 0) (i32.const 0))
                )
                (table funcref (elem $test))
                (memory (export "memory") 0)
            )"#;
    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance
        .run(FuncRef::UpdateClosure(WasmClosure::new(0, 0)))
        .unwrap_err();
    let HypervisorError::CalledTrap { message, .. } = err else {
        panic!("Expected CalledTrap error, but got {err}.");
    };
    assert_eq!(message, std::str::from_utf8(&[0; 0]).unwrap().to_string());
}

#[test]
fn stable_write_and_read() {
    let wat = r#"
            (module
                (import "ic0" "stable_grow"
                    (func $ic0_stable_grow (param $pages i32) (result i32)))
                (import "ic0" "stable_read"
                    (func $ic0_stable_read (param $dst i32) (param $offset i32) (param $size i32)))
                (import "ic0" "stable_write"
                    (func $ic0_stable_write (param $offset i32) (param $src i32) (param $size i32)))

                (import "ic0" "trap" (func $ic_trap (param i32 i32)))
                (func $test (export "canister_update test")

                    (i32.store (i32.const 10) (i32.const 72))
                    (i32.store (i32.const 11) (i32.const 101))
                    (i32.store (i32.const 12) (i32.const 108))
                    (i32.store (i32.const 13) (i32.const 108))
                    (i32.store (i32.const 14) (i32.const 111))

                    (drop (call $ic0_stable_grow (i32.const 1)))
                    (call $ic0_stable_write (i32.const 100) (i32.const 10) (i32.const 5))
                    (call $ic0_stable_read (i32.const 0) (i32.const 100) (i32.const 5))

                    (call $ic_trap (i32.const 0) (i32.const 5))
                )
                (memory (export "memory") 1)
            )"#;
    let config = Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .build();
    let err = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap_err();
    let HypervisorError::CalledTrap { message, .. } = err else {
        panic!("Expected CalledTrap error, but got {err}.");
    };
    assert_eq!(message, "Hello".to_string());
}

#[test]
fn stable64_write_and_read() {
    let wat = r#"
            (module
                (import "ic0" "stable_grow"
                    (func $ic0_stable_grow (param $pages i32) (result i32)))
                (import "ic0" "stable64_read"
                    (func $ic0_stable64_read (param $dst i64) (param $offset i64) (param $size i64)))
                (import "ic0" "stable64_write"
                    (func $ic0_stable64_write (param $offset i64) (param $src i64) (param $size i64)))

                (import "ic0" "trap" (func $ic_trap (param i32 i32)))
                (func $test (export "canister_update test")

                    (i32.store (i32.const 10) (i32.const 72))
                    (i32.store (i32.const 11) (i32.const 101))
                    (i32.store (i32.const 12) (i32.const 108))
                    (i32.store (i32.const 13) (i32.const 108))
                    (i32.store (i32.const 14) (i32.const 111))

                    (drop (call $ic0_stable_grow (i32.const 1)))
                    (call $ic0_stable64_write (i64.const 100) (i64.const 10) (i64.const 5))
                    (call $ic0_stable64_read (i64.const 0) (i64.const 100) (i64.const 5))

                    (call $ic_trap (i32.const 0) (i32.const 5))
                )
                (table funcref (elem $test))
                (memory (export "memory") 1)
            )"#;
    let config = Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .build();
    let err = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap_err();
    let HypervisorError::CalledTrap { message, .. } = err else {
        panic!("Expected CalledTrap error, but got {err}.");
    };
    assert_eq!(message, "Hello".to_string());
}

#[test]
fn stable_read_accessed_pages_allowance() {
    fn func_ref(name: &str) -> FuncRef {
        FuncRef::Method(WasmMethod::Update(name.to_string()))
    }
    let wat = r#"
            (module
                (import "ic0" "stable_grow"
                    (func $ic0_stable_grow (param $pages i32) (result i32)))
                (import "ic0" "stable_read"
                    (func $ic0_stable_read (param $dst i32) (param $offset i32) (param $size i32)))
                (import "ic0" "stable_write"
                    (func $ic0_stable_write (param $offset i32) (param $src i32) (param $size i32)))

                (func (export "canister_update read_within_limit")
                    (drop (call $ic0_stable_grow (i32.const 10)))
                    ;; touch page 0
                    (call $ic0_stable_write (i32.const 100) (i32.const 10) (i32.const 5))
                    ;; touch page 0 and 1
                    (call $ic0_stable_read (i32.const 10) (i32.const 4094) (i32.const 5))
                    ;; touch page 0, 1 and 2
                    (call $ic0_stable_read (i32.const 10) (i32.const 4094) (i32.const 8194))
                )

                (func (export "canister_update write_within_limit")
                    (drop (call $ic0_stable_grow (i32.const 10)))
                    ;; touch page 0
                    (call $ic0_stable_read (i32.const 10) (i32.const 100) (i32.const 5))
                    ;; touch page 0 and 1
                    (call $ic0_stable_write (i32.const 4094) (i32.const 10) (i32.const 5))
                    ;; touch page 0, 1 and 2
                    (call $ic0_stable_write (i32.const 4094) (i32.const 10) (i32.const 8194))
                )

                (func (export "canister_update read_above_limit")
                    (drop (call $ic0_stable_grow (i32.const 10)))
                    ;; touch page 0
                    (call $ic0_stable_write (i32.const 100) (i32.const 10) (i32.const 5))
                    ;; touch page 0 and 1
                    (call $ic0_stable_read (i32.const 10) (i32.const 4094) (i32.const 5))
                    ;; touch pages 0, 1, 2, 3
                    (call $ic0_stable_read (i32.const 10) (i32.const 4094) (i32.const 8195))
                )

                (func (export "canister_update write_above_limit")
                    (drop (call $ic0_stable_grow (i32.const 10)))
                    ;; touch page 0
                    (call $ic0_stable_read (i32.const 10) (i32.const 100) (i32.const 5))
                    ;; touch page 0 and 1
                    (call $ic0_stable_write (i32.const 4094) (i32.const 10) (i32.const 5))
                    ;; touch page 0, 1 and 2
                    (call $ic0_stable_write (i32.const 4094) (i32.const 10) (i32.const 8195))
                )

                (memory (export "memory") 5)
            )"#;

    use HypervisorError::*;

    let config = Config {
        stable_memory_accessed_page_limit: MemoryPageLimit {
            message: ic_types::NumOsPages::new(3),
            upgrade: ic_types::NumOsPages::new(3),
            query: ic_types::NumOsPages::new(3),
        },
        ..Default::default()
    };
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    instance.run(func_ref("read_within_limit")).unwrap();

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    instance.run(func_ref("write_within_limit")).unwrap();

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("read_above_limit")).unwrap_err();
    assert_matches!(err, MemoryAccessLimitExceeded(_));

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("write_above_limit")).unwrap_err();
    assert_matches!(err, MemoryAccessLimitExceeded(_));
}

#[test]
fn stable64_read_accessed_pages_allowance() {
    fn func_ref(name: &str) -> FuncRef {
        FuncRef::Method(WasmMethod::Update(name.to_string()))
    }
    let wat = r#"
            (module
                (import "ic0" "stable_grow"
                    (func $ic0_stable_grow (param $pages i32) (result i32)))
                (import "ic0" "stable64_read"
                    (func $ic0_stable64_read (param $dst i64) (param $offset i64) (param $size i64)))
                (import "ic0" "stable64_write"
                    (func $ic0_stable64_write (param $offset i64) (param $src i64) (param $size i64)))

                (func (export "canister_update read_within_limit")
                    (drop (call $ic0_stable_grow (i32.const 10)))
                    ;; touch page 0
                    (call $ic0_stable64_write (i64.const 100) (i64.const 10) (i64.const 5))
                    ;; touch page 0 and 1
                    (call $ic0_stable64_read (i64.const 10) (i64.const 4094) (i64.const 5))
                    ;; touch page 0, 1 and 2
                    (call $ic0_stable64_read (i64.const 10) (i64.const 4094) (i64.const 8194))
                )

                (func (export "canister_update write_within_limit")
                    (drop (call $ic0_stable_grow (i32.const 10)))
                    ;; touch page 0
                    (call $ic0_stable64_read (i64.const 10) (i64.const 100) (i64.const 5))
                    ;; touch page 0 and 1
                    (call $ic0_stable64_write (i64.const 4094) (i64.const 10) (i64.const 5))
                    ;; touch page 0, 1 and 2
                    (call $ic0_stable64_write (i64.const 4094) (i64.const 10) (i64.const 8194))
                )

                (func (export "canister_update read_above_limit")
                    (drop (call $ic0_stable_grow (i32.const 10)))
                    ;; touch page 0
                    (call $ic0_stable64_write (i64.const 100) (i64.const 10) (i64.const 5))
                    ;; touch page 0 and 1
                    (call $ic0_stable64_read (i64.const 10) (i64.const 4094) (i64.const 5))
                    ;; touch pages 0, 1, 2, 3
                    (call $ic0_stable64_read (i64.const 10) (i64.const 4094) (i64.const 8195))
                )

                (func (export "canister_update write_above_limit")
                    (drop (call $ic0_stable_grow (i32.const 10)))
                    ;; touch page 0
                    (call $ic0_stable64_read (i64.const 10) (i64.const 100) (i64.const 5))
                    ;; touch page 0 and 1
                    (call $ic0_stable64_write (i64.const 4094) (i64.const 10) (i64.const 5))
                    ;; touch page 0, 1 and 2
                    (call $ic0_stable64_write (i64.const 4094) (i64.const 10) (i64.const 8195))
                )

                (memory (export "memory") 5)
            )"#;

    use HypervisorError::*;

    let config = Config {
        stable_memory_accessed_page_limit: MemoryPageLimit {
            message: ic_types::NumOsPages::new(3),
            upgrade: ic_types::NumOsPages::new(3),
            query: ic_types::NumOsPages::new(3),
        },
        ..Default::default()
    };
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    instance.run(func_ref("read_within_limit")).unwrap();

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    instance.run(func_ref("write_within_limit")).unwrap();

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("read_above_limit")).unwrap_err();
    assert_matches!(err, MemoryAccessLimitExceeded(_));

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("write_above_limit")).unwrap_err();
    assert_matches!(err, MemoryAccessLimitExceeded(_));
}

/// A config that limits the number of accessed Wasm heap pages to
/// `wasm_pages` for all message types.
fn config_with_wasm_memory_accessed_page_limit(wasm_pages: u64) -> Config {
    let os_pages = ic_types::NumOsPages::new(
        wasm_pages * (WASM_PAGE_SIZE_IN_BYTES / ic_sys::PAGE_SIZE) as u64,
    );
    Config {
        wasm_memory_accessed_page_limit: MemoryPageLimit {
            message: os_pages,
            upgrade: os_pages,
            query: os_pages,
        },
        feature_flags: FeatureFlags {
            wasm_memory_accessed_page_limit: FlagStatus::Enabled,
            ..Default::default()
        },
        ..Default::default()
    }
}

const OS_PAGES_PER_WASM_PAGE: usize = WASM_PAGE_SIZE_IN_BYTES / ic_sys::PAGE_SIZE;

#[test]
fn wasm_memory_accessed_page_limit_for_loads_and_stores() {
    fn func_ref(name: &str) -> FuncRef {
        FuncRef::Method(WasmMethod::Update(name.to_string()))
    }
    let wat = r#"
            (module
                (func (export "canister_update within_limit")
                    ;; page 0
                    (drop (i32.load (i32.const 0)))
                    ;; page 1
                    (i32.store (i32.const 65536) (i32.const 1))
                    ;; accessed pages can be used freely
                    (i32.store (i32.const 4) (i32.const 1))
                    (drop (i32.load (i32.const 65540)))
                )
                (func (export "canister_update above_limit")
                    (drop (i32.load (i32.const 0)))
                    (drop (i32.load (i32.const 65536)))
                    ;; page 2 exceeds the limit
                    (drop (i32.load (i32.const 131072)))
                )
                (func (export "canister_update store_above_limit")
                    (i32.store (i32.const 0) (i32.const 1))
                    (i32.store (i32.const 65536) (i32.const 1))
                    ;; page 2 exceeds the limit
                    (i32.store (i32.const 131072) (i32.const 1))
                )
                (memory (export "memory") 4)
            )"#;

    let config = config_with_wasm_memory_accessed_page_limit(2);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    instance.run(func_ref("within_limit")).unwrap();
    assert_eq!(
        instance.get_stats().wasm_accessed_pages,
        2 * OS_PAGES_PER_WASM_PAGE
    );

    for method in ["above_limit", "store_above_limit"] {
        let mut instance = WasmtimeInstanceBuilder::new()
            .with_config(config.clone())
            .with_wat(wat)
            .build();
        let err = instance.run(func_ref(method)).unwrap_err();
        let HypervisorError::MemoryAccessLimitExceeded(message) = err else {
            panic!("Expected MemoryAccessLimitExceeded, got {err}");
        };
        assert!(message.contains("Wasm heap"), "{message}");
        assert!(
            message.contains("limit 128 KB for regular messages"),
            "{message}"
        );
        // The third page was not mapped.
        assert_eq!(
            instance.get_stats().wasm_accessed_pages,
            2 * OS_PAGES_PER_WASM_PAGE
        );
    }

    // The default limit is never hit.
    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    instance.run(func_ref("above_limit")).unwrap();
    assert_eq!(
        instance.get_stats().wasm_accessed_pages,
        3 * OS_PAGES_PER_WASM_PAGE
    );
}

/// With the feature flag disabled, the limit is only observed: executions
/// that exceed it succeed and every page they touch is mapped.
#[test]
fn wasm_memory_accessed_page_limit_is_not_enforced_when_the_feature_is_disabled() {
    fn func_ref(name: &str) -> FuncRef {
        FuncRef::Method(WasmMethod::Update(name.to_string()))
    }
    let wat = r#"
            (module
                (import "ic0" "msg_arg_data_copy"
                    (func $msg_arg_data_copy (param i32 i32 i32)))
                (func (export "canister_update wasm_above_limit")
                    (drop (i32.load (i32.const 0)))
                    (i32.store (i32.const 65536) (i32.const 1))
                    ;; page 2 exceeds the limit
                    (drop (i32.load (i32.const 131072)))
                )
                (func (export "canister_update host_above_limit")
                    ;; host write to pages 0, 1 and 2
                    (call $msg_arg_data_copy (i32.const 0) (i32.const 0) (i32.const 196608))
                )
                (memory (export "memory") 4)
            )"#;
    let mut config = config_with_wasm_memory_accessed_page_limit(2);
    config.feature_flags.wasm_memory_accessed_page_limit = FlagStatus::Disabled;

    for method in ["wasm_above_limit", "host_above_limit"] {
        let mut instance = WasmtimeInstanceBuilder::new()
            .with_config(config.clone())
            .with_api_type(ApiType::update(
                UNIX_EPOCH,
                vec![7_u8; 3 * WASM_PAGE_SIZE_IN_BYTES],
                Cycles::zero(),
                user_test_id(24).get(),
                call_context_test_id(13),
                None,
            ))
            .with_wat(wat)
            .build();
        instance.run(func_ref(method)).unwrap();
        assert_eq!(
            instance.get_stats().wasm_accessed_pages,
            3 * OS_PAGES_PER_WASM_PAGE,
            "{method}"
        );
    }
}

#[test]
fn wasm_memory_accessed_page_limit_for_host_functions() {
    fn func_ref(name: &str) -> FuncRef {
        FuncRef::Method(WasmMethod::Update(name.to_string()))
    }
    let wat = r#"
            (module
                (import "ic0" "msg_arg_data_copy"
                    (func $msg_arg_data_copy (param i32 i32 i32)))
                (import "ic0" "msg_reply_data_append"
                    (func $msg_reply_data_append (param i32 i32)))
                (import "ic0" "msg_reply" (func $msg_reply))

                (func (export "canister_update within_limit")
                    ;; host write to pages 0 and 1
                    (call $msg_arg_data_copy (i32.const 0) (i32.const 0) (i32.const 131072))
                    ;; host read of accessed pages is free
                    (call $msg_reply_data_append (i32.const 0) (i32.const 131072))
                    (call $msg_reply)
                )
                (func (export "canister_update write_above_limit")
                    ;; host write to pages 0, 1 and 2
                    (call $msg_arg_data_copy (i32.const 0) (i32.const 0) (i32.const 196608))
                )
                (func (export "canister_update read_above_limit")
                    ;; host read of pages 0, 1 and 2
                    (call $msg_reply_data_append (i32.const 0) (i32.const 196608))
                    (call $msg_reply)
                )
                (func (export "canister_update host_access_counts")
                    ;; host write to pages 0 and 1
                    (call $msg_arg_data_copy (i32.const 0) (i32.const 0) (i32.const 131072))
                    ;; a Wasm load from page 2 exceeds the limit
                    (drop (i32.load (i32.const 131072)))
                )
                (func (export "canister_update wasm_access_counts")
                    ;; Wasm stores to pages 0 and 1
                    (i32.store (i32.const 0) (i32.const 1))
                    (i32.store (i32.const 65536) (i32.const 1))
                    ;; a host write spanning pages 1 and 2 exceeds the limit
                    (call $msg_arg_data_copy (i32.const 131068) (i32.const 0) (i32.const 8))
                )
                (memory (export "memory") 4)
            )"#;

    let config = config_with_wasm_memory_accessed_page_limit(2);
    let api_type = || {
        ApiType::update(
            UNIX_EPOCH,
            vec![7_u8; 3 * WASM_PAGE_SIZE_IN_BYTES],
            Cycles::zero(),
            user_test_id(24).get(),
            call_context_test_id(13),
            None,
        )
    };

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_api_type(api_type())
        .with_wat(wat)
        .build();
    instance.run(func_ref("within_limit")).unwrap();
    assert_eq!(
        instance.get_stats().wasm_accessed_pages,
        2 * OS_PAGES_PER_WASM_PAGE
    );

    // The check happens before the first byte is touched, so nothing is mapped.
    for method in ["write_above_limit", "read_above_limit"] {
        let mut instance = WasmtimeInstanceBuilder::new()
            .with_config(config.clone())
            .with_api_type(api_type())
            .with_wat(wat)
            .build();
        let err = instance.run(func_ref(method)).unwrap_err();
        assert_matches!(err, HypervisorError::MemoryAccessLimitExceeded(_));
        assert_eq!(instance.get_stats().wasm_accessed_pages, 0);
    }

    // Pages accessed by host functions and by Wasm code count towards the
    // same limit.
    for method in ["host_access_counts", "wasm_access_counts"] {
        let mut instance = WasmtimeInstanceBuilder::new()
            .with_config(config.clone())
            .with_api_type(api_type())
            .with_wat(wat)
            .build();
        let err = instance.run(func_ref(method)).unwrap_err();
        assert_matches!(err, HypervisorError::MemoryAccessLimitExceeded(_));
        assert_eq!(
            instance.get_stats().wasm_accessed_pages,
            2 * OS_PAGES_PER_WASM_PAGE
        );
    }
}

/// Straight-line code (no loops, no calls) accessing thousands of distinct
/// pages stops at exactly the limit. Besides zero overshoot, this pins the
/// assumption that plain loads and stores are wasmtime trap sites, so that the
/// signal handler can refuse the page and unwind. It must stay green on every
/// wasmtime upgrade.
#[test]
fn wasm_memory_accessed_page_limit_for_straight_line_code() {
    const PAGES: usize = 4096;
    const LIMIT: usize = 1000;
    // `template` contains `ADDR` for the address of the page.
    let access = |template: &str| {
        (0..PAGES)
            .map(|page| template.replace("ADDR", &(page * WASM_PAGE_SIZE_IN_BYTES).to_string()))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let wat = format!(
        r#"
            (module
                (func (export "canister_update loads")
                    {loads}
                )
                (func (export "canister_update stores")
                    {stores}
                )
                (memory (export "memory") {PAGES})
            )"#,
        loads = access("(drop (i32.load (i32.const ADDR)))"),
        stores = access("(i32.store (i32.const ADDR) (i32.const 1))"),
    );
    for method in ["loads", "stores"] {
        let (result, accessed) = run_with_heap_page_limit(&wat, LIMIT as u64, method);
        assert_matches!(result, Err(HypervisorError::MemoryAccessLimitExceeded(_)));
        assert_eq!(accessed, LIMIT, "{method}");
    }
}

/// A host call reading several heap ranges fails at the first range that
/// does not fit; the ranges before it have been accessed.
#[test]
fn wasm_memory_accessed_page_limit_for_multi_range_host_call() {
    // `ic0.call_new` reads the method name before the callee.
    let wat = r#"
            (module
                (import "ic0" "call_new"
                    (func $call_new
                        (param $callee_src i32) (param $callee_size i32)
                        (param $name_src i32) (param $name_size i32)
                        (param $reply_fun i32) (param $reply_env i32)
                        (param $reject_fun i32) (param $reject_env i32)))
                (func (export "canister_update call_new")
                    (call $call_new
                        ;; callee on page 1
                        (i32.const 65536) (i32.const 1)
                        ;; method name on page 0
                        (i32.const 0) (i32.const 4)
                        (i32.const 0) (i32.const 0) (i32.const 0) (i32.const 0))
                )
                (memory (export "memory") 2)
            )"#;
    let api_type = || {
        ApiType::update(
            UNIX_EPOCH,
            vec![],
            Cycles::zero(),
            user_test_id(24).get(),
            call_context_test_id(13),
            None,
        )
    };

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config_with_wasm_memory_accessed_page_limit(1))
        .with_api_type(api_type())
        .with_wat(wat)
        .build();
    let err = instance
        .run(FuncRef::Method(WasmMethod::Update("call_new".to_string())))
        .unwrap_err();
    assert_matches!(err, HypervisorError::MemoryAccessLimitExceeded(_));
    // The method name was read, the callee was not.
    assert_eq!(
        instance.get_stats().wasm_accessed_pages,
        OS_PAGES_PER_WASM_PAGE
    );

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config_with_wasm_memory_accessed_page_limit(2))
        .with_api_type(api_type())
        .with_wat(wat)
        .build();
    instance
        .run(FuncRef::Method(WasmMethod::Update("call_new".to_string())))
        .unwrap();
    assert_eq!(
        instance.get_stats().wasm_accessed_pages,
        2 * OS_PAGES_PER_WASM_PAGE
    );
}

/// For a host call into a partially accessed range only the pages that have
/// not been accessed yet count towards the limit.
#[test]
fn wasm_memory_accessed_page_limit_counts_only_unaccessed_pages_for_host_calls() {
    let wat = r#"
            (module
                (import "ic0" "msg_arg_data_copy"
                    (func $msg_arg_data_copy (param i32 i32 i32)))

                ;; page 1 by Wasm, then pages 0 and 1 by the host: 2 pages
                (func (export "canister_update fits")
                    (i32.store (i32.const 65536) (i32.const 1))
                    (call $msg_arg_data_copy (i32.const 0) (i32.const 0) (i32.const 131072))
                )
                ;; page 1 by Wasm, then pages 0 to 2 by the host: 3 pages
                (func (export "canister_update does_not_fit")
                    (i32.store (i32.const 65536) (i32.const 1))
                    (call $msg_arg_data_copy (i32.const 0) (i32.const 0) (i32.const 196608))
                )
                (memory (export "memory") 4)
            )"#;
    let config = config_with_wasm_memory_accessed_page_limit(2);
    let api_type = || {
        ApiType::update(
            UNIX_EPOCH,
            vec![7_u8; 3 * WASM_PAGE_SIZE_IN_BYTES],
            Cycles::zero(),
            user_test_id(24).get(),
            call_context_test_id(13),
            None,
        )
    };

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_api_type(api_type())
        .with_wat(wat)
        .build();
    instance
        .run(FuncRef::Method(WasmMethod::Update("fits".to_string())))
        .unwrap();
    assert_eq!(
        instance.get_stats().wasm_accessed_pages,
        2 * OS_PAGES_PER_WASM_PAGE
    );

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_api_type(api_type())
        .with_wat(wat)
        .build();
    let err = instance
        .run(FuncRef::Method(WasmMethod::Update(
            "does_not_fit".to_string(),
        )))
        .unwrap_err();
    assert_matches!(err, HypervisorError::MemoryAccessLimitExceeded(_));
    // Only the Wasm store was performed.
    assert_eq!(
        instance.get_stats().wasm_accessed_pages,
        OS_PAGES_PER_WASM_PAGE
    );
}

/// The heap page budget global always equals `limit - accessed pages`,
/// independently of whether the pages were accessed by Wasm code or by host
/// functions.
#[test]
fn heap_page_budget_equals_limit_minus_accessed_pages() {
    fn func_ref(name: &str) -> FuncRef {
        FuncRef::Method(WasmMethod::Update(name.to_string()))
    }
    let wat = r#"
            (module
                (import "ic0" "msg_arg_data_copy"
                    (func $msg_arg_data_copy (param i32 i32 i32)))

                (func (export "canister_update wasm_pages_0_and_1")
                    (drop (i32.load (i32.const 0)))
                    (i32.store (i32.const 65536) (i32.const 1))
                    ;; accesses to already accessed pages do not use up budget,
                    ;; including the write to the read-only mapped page 0
                    (i32.store (i32.const 4) (i32.const 1))
                    (drop (i32.load (i32.const 65540)))
                )
                (func (export "canister_update host_pages_2_and_3")
                    (call $msg_arg_data_copy (i32.const 131072) (i32.const 0) (i32.const 131072))
                )
                (func (export "canister_update wasm_page_4")
                    (drop (i32.load (i32.const 262144)))
                )
                (memory (export "memory") 8)
            )"#;
    const LIMIT: i64 = 4;
    let config = config_with_wasm_memory_accessed_page_limit(LIMIT as u64);
    let api_type = ApiType::update(
        UNIX_EPOCH,
        vec![7_u8; 2 * WASM_PAGE_SIZE_IN_BYTES],
        Cycles::zero(),
        user_test_id(24).get(),
        call_context_test_id(13),
        None,
    );

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_api_type(api_type)
        .with_wat(wat)
        .build();
    assert_eq!(instance.heap_page_budget(), LIMIT);

    instance.run(func_ref("wasm_pages_0_and_1")).unwrap();
    assert_eq!(instance.heap_page_budget(), LIMIT - 2);
    assert_eq!(
        instance.get_stats().wasm_accessed_pages,
        2 * OS_PAGES_PER_WASM_PAGE
    );

    instance.run(func_ref("host_pages_2_and_3")).unwrap();
    assert_eq!(instance.heap_page_budget(), 0);
    assert_eq!(
        instance.get_stats().wasm_accessed_pages,
        4 * OS_PAGES_PER_WASM_PAGE
    );

    // Running out of budget means the next new page exceeds the limit, and a
    // refused page does not change the budget.
    let err = instance.run(func_ref("wasm_page_4")).unwrap_err();
    assert_matches!(err, HypervisorError::MemoryAccessLimitExceeded(_));
    assert_eq!(instance.heap_page_budget(), 0);
    assert_eq!(
        instance.get_stats().wasm_accessed_pages,
        4 * OS_PAGES_PER_WASM_PAGE
    );

    // The budget is not persisted with the canister globals: only the
    // instruction counter remains.
    let globals = instance.get_exported_globals().unwrap();
    assert_eq!(globals.len(), 1, "{globals:?}");

    // With the default config the budget is the maximal heap size in pages.
    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let default_config = Config::default();
    let expected = default_config.wasm_memory_accessed_page_limit.message.get() as i64
        / OS_PAGES_PER_WASM_PAGE as i64;
    assert_eq!(instance.heap_page_budget(), expected);
    instance.run(func_ref("wasm_page_4")).unwrap();
    assert_eq!(instance.heap_page_budget(), expected - 1);
}

/// The instance stats report which check refused an access because of the
/// heap page limit and how often the bulk pre-check took the slow path.
#[test]
fn heap_page_limit_stats_report_detector_and_slow_path() {
    let wat = r#"
            (module
                (import "ic0" "msg_arg_data_copy"
                    (func $msg_arg_data_copy (param i32 i32 i32)))

                (func (export "canister_update load_pages_0_to_2")
                    (drop (i32.load (i32.const 0)))
                    (drop (i32.load (i32.const 65536)))
                    (drop (i32.load (i32.const 131072)))
                )
                (func (export "canister_update host_write_pages_0_to_2")
                    (call $msg_arg_data_copy (i32.const 0) (i32.const 0) (i32.const 196608))
                )
                ;; bound (len >> 16) + 2 = 4 pages > limit 2: slow path, refused
                (func (export "canister_update fill_pages_0_to_2")
                    (memory.fill (i32.const 0) (i32.const 1) (i32.const 196608))
                )
                ;; bound 3 pages > budget 2: slow path, fits exactly
                (func (export "canister_update fill_pages_0_1")
                    (memory.fill (i32.const 0) (i32.const 1) (i32.const 131072))
                )
                ;; bound 2 pages <= budget 2: fast path
                (func (export "canister_update fill_page_0")
                    (memory.fill (i32.const 0) (i32.const 1) (i32.const 8))
                )
                (memory (export "memory") 4)
            )"#;
    let config = config_with_wasm_memory_accessed_page_limit(2);
    let run = |method: &str| {
        let mut instance = WasmtimeInstanceBuilder::new()
            .with_config(config.clone())
            .with_api_type(ApiType::update(
                UNIX_EPOCH,
                vec![7_u8; 3 * WASM_PAGE_SIZE_IN_BYTES],
                Cycles::zero(),
                user_test_id(24).get(),
                call_context_test_id(13),
                None,
            ))
            .with_wat(wat)
            .build();
        let result = instance.run(FuncRef::Method(WasmMethod::Update(method.to_string())));
        let stats = instance.get_stats();
        (
            result,
            stats.wasm_page_limit_refusals,
            stats.wasm_bulk_check_slow_path_calls,
        )
    };
    let refusals = |handler, host_accessor, bulk_check| HeapPageLimitRefusals {
        handler,
        host_accessor,
        bulk_check,
    };

    let (result, detected, slow_path_calls) = run("load_pages_0_to_2");
    assert_matches!(result, Err(HypervisorError::MemoryAccessLimitExceeded(_)));
    assert_eq!(detected, refusals(true, false, false));
    assert_eq!(slow_path_calls, 0);

    let (result, detected, slow_path_calls) = run("host_write_pages_0_to_2");
    assert_matches!(result, Err(HypervisorError::MemoryAccessLimitExceeded(_)));
    assert_eq!(detected, refusals(false, true, false));
    assert_eq!(slow_path_calls, 0);

    let (result, detected, slow_path_calls) = run("fill_pages_0_to_2");
    assert_matches!(result, Err(HypervisorError::MemoryAccessLimitExceeded(_)));
    assert_eq!(detected, refusals(false, false, true));
    assert_eq!(slow_path_calls, 1);

    let (result, detected, slow_path_calls) = run("fill_pages_0_1");
    assert_matches!(result, Ok(_));
    assert_eq!(detected, refusals(false, false, false));
    assert_eq!(slow_path_calls, 1);

    let (result, detected, slow_path_calls) = run("fill_page_0");
    assert_matches!(result, Ok(_));
    assert_eq!(detected, refusals(false, false, false));
    assert_eq!(slow_path_calls, 0);
}

/// With the feature disabled nothing is refused, but the stats still report
/// which check detected an access beyond the limit. The tracker's handler
/// maps every page beyond the limit and counts it, whichever code touches
/// it. Bulk memory operations are not checked at all, since no check is
/// injected without the feature.
#[test]
fn heap_page_limit_stats_are_reported_when_the_feature_is_disabled() {
    let wat = r#"
            (module
                (import "ic0" "msg_arg_data_copy"
                    (func $msg_arg_data_copy (param i32 i32 i32)))

                (func (export "canister_update load_pages_0_to_2")
                    (drop (i32.load (i32.const 0)))
                    (drop (i32.load (i32.const 65536)))
                    (drop (i32.load (i32.const 131072)))
                )
                (func (export "canister_update host_write_pages_0_to_2")
                    (call $msg_arg_data_copy (i32.const 0) (i32.const 0) (i32.const 196608))
                )
                (func (export "canister_update fill_pages_0_to_2")
                    (memory.fill (i32.const 0) (i32.const 1) (i32.const 196608))
                )
                (memory (export "memory") 4)
            )"#;
    let mut config = config_with_wasm_memory_accessed_page_limit(2);
    config.feature_flags.wasm_memory_accessed_page_limit = FlagStatus::Disabled;
    let refusals = |handler, host_accessor, bulk_check| HeapPageLimitRefusals {
        handler,
        host_accessor,
        bulk_check,
    };

    for (method, expected) in [
        ("load_pages_0_to_2", refusals(true, false, false)),
        ("host_write_pages_0_to_2", refusals(true, true, false)),
        ("fill_pages_0_to_2", refusals(true, false, false)),
    ] {
        let mut instance = WasmtimeInstanceBuilder::new()
            .with_config(config.clone())
            .with_api_type(ApiType::update(
                UNIX_EPOCH,
                vec![7_u8; 3 * WASM_PAGE_SIZE_IN_BYTES],
                Cycles::zero(),
                user_test_id(24).get(),
                call_context_test_id(13),
                None,
            ))
            .with_wat(wat)
            .build();
        instance
            .run(FuncRef::Method(WasmMethod::Update(method.to_string())))
            .unwrap();
        let stats = instance.get_stats();
        assert_eq!(
            stats.wasm_accessed_pages,
            3 * OS_PAGES_PER_WASM_PAGE,
            "{method}"
        );
        assert_eq!(stats.wasm_page_limit_refusals, expected, "{method}");
        assert_eq!(stats.wasm_bulk_check_slow_path_calls, 0, "{method}");
    }
}

/// Runs `method` of a fresh instance of `wat` with the given heap page limit
/// and returns the result together with the number of accessed Wasm heap
/// pages.
fn run_with_heap_page_limit(
    wat: &str,
    limit_wasm_pages: u64,
    method: &str,
) -> (HypervisorResult<InstanceRunResult>, usize) {
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config_with_wasm_memory_accessed_page_limit(
            limit_wasm_pages,
        ))
        .with_wat(wat)
        .build();
    let result = instance.run(FuncRef::Method(WasmMethod::Update(method.to_string())));
    let accessed = instance.get_stats().wasm_accessed_pages / OS_PAGES_PER_WASM_PAGE;
    (result, accessed)
}

/// The outcome of running a method under a heap page limit.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Expected {
    Succeeds,
    ExceedsLimit,
    TrapsOutOfBounds,
}

/// Runs each case `(method, heap page limit, expected outcome, expected
/// number of accessed Wasm pages afterwards)` on a fresh instance of `wat`.
fn assert_heap_page_limit_cases(wat: &str, cases: &[(&str, u64, Expected, usize)]) {
    use Expected::*;
    for &(method, limit, expected, expected_accessed) in cases {
        let (result, accessed) = run_with_heap_page_limit(wat, limit, method);
        match (expected, &result) {
            (Succeeds, Ok(_)) => {}
            (ExceedsLimit, Err(HypervisorError::MemoryAccessLimitExceeded(_))) => {}
            (
                TrapsOutOfBounds,
                Err(HypervisorError::Trapped {
                    trap_code: TrapCode::HeapOutOfBounds,
                    ..
                }),
            ) => {}
            _ => panic!("{method} with limit {limit}: expected {expected:?}, got {result:?}"),
        }
        assert_eq!(
            accessed, expected_accessed,
            "{method} with limit {limit}: accessed pages"
        );
    }
}

/// The expectations shared by the Wasm32 and Wasm64 variants of the bulk
/// memory tests.
fn assert_bulk_memory_ops_respect_heap_page_limit(wat: &str) {
    use Expected::*;
    let cases = [
        // Fast path: the bound of `(len >> 16) + 2` pages per heap range fits
        // into the budget.
        ("fill_pages_0_1", 4, Succeeds, 2),
        ("copy_page_0_to_1", 6, Succeeds, 2),
        ("init_page_0", 2, Succeeds, 1),
        // Slow path: the bound exceeds the budget, so the host counts the
        // pages exactly. Nothing is mapped if the check fails.
        ("fill_pages_0_1", 2, Succeeds, 2),
        ("fill_pages_0_1_2", 2, ExceedsLimit, 0),
        ("fill_pages_0_1_2", 3, Succeeds, 3),
        ("copy_page_0_to_1", 2, Succeeds, 2),
        ("copy_page_0_to_2", 1, ExceedsLimit, 0),
        ("copy_page_0_to_2", 2, Succeeds, 2),
        ("init_page_0", 0, ExceedsLimit, 0),
        // The exact check only counts distinct unaccessed pages: a copy whose
        // source and destination share pages only touches pages 0 and 1.
        ("copy_overlapping_pages_0_1", 2, Succeeds, 2),
        ("copy_overlapping_pages_0_1", 1, ExceedsLimit, 0),
        // Accessed pages do not count: loads from pages 0 and 1 use up the
        // budget, but filling them again fits, filling a new page does not.
        ("load_pages_0_1_then_fill_them", 2, Succeeds, 2),
        ("load_pages_0_1_then_fill_page_2", 2, ExceedsLimit, 2),
        // A short copy with a constant length is expanded inline by the
        // compiler; it is checked all the same.
        (
            "load_pages_0_1_then_copy_8_bytes_to_page_2",
            2,
            ExceedsLimit,
            2,
        ),
        (
            "load_pages_0_1_then_copy_8_bytes_within_page_1",
            2,
            Succeeds,
            2,
        ),
        // Zero-length operations touch no page, also when the host checks them.
        ("fill_zero_bytes_at_page_3", 0, Succeeds, 0),
        // Out-of-bounds operations trap without touching any page, also when
        // they would exceed the limit.
        // ... both on the fast path (bound 4, budget 4) ...
        ("fill_out_of_bounds", 4, TrapsOutOfBounds, 0),
        // ... and on the slow path (bound 4, budget 1).
        ("fill_out_of_bounds", 1, TrapsOutOfBounds, 0),
        ("copy_from_out_of_bounds", 2, TrapsOutOfBounds, 0),
    ];
    assert_heap_page_limit_cases(wat, &cases);
}

/// A module with a 4-page heap and one method per bulk memory operation
/// under test, with `i32` or `i64` heap addresses.
fn bulk_memory_ops_wat(wasm64: bool) -> String {
    let (a, memory) = if wasm64 {
        ("i64", "i64 4")
    } else {
        ("i32", "4")
    };
    format!(
        r#"
    (module
        (func (export "canister_update fill_pages_0_1")
            (memory.fill ({a}.const 0) (i32.const 1) ({a}.const 131072)))
        (func (export "canister_update fill_pages_0_1_2")
            (memory.fill ({a}.const 0) (i32.const 1) ({a}.const 196608)))
        (func (export "canister_update copy_page_0_to_1")
            (memory.copy ({a}.const 65536) ({a}.const 0) ({a}.const 65536)))
        (func (export "canister_update copy_page_0_to_2")
            (memory.copy ({a}.const 131072) ({a}.const 0) ({a}.const 65536)))
        (func (export "canister_update copy_overlapping_pages_0_1")
            ;; source [100, 65636), destination [1000, 66536)
            (memory.copy ({a}.const 1000) ({a}.const 100) ({a}.const 65536)))
        (func (export "canister_update init_page_0")
            (memory.init 0 ({a}.const 0) (i32.const 0) (i32.const 4)))
        (func (export "canister_update load_pages_0_1_then_fill_them")
            (drop (i32.load ({a}.const 0)))
            (drop (i32.load ({a}.const 65536)))
            (memory.fill ({a}.const 0) (i32.const 1) ({a}.const 131072)))
        (func (export "canister_update load_pages_0_1_then_fill_page_2")
            (drop (i32.load ({a}.const 0)))
            (drop (i32.load ({a}.const 65536)))
            (memory.fill ({a}.const 131072) (i32.const 1) ({a}.const 1)))
        (func (export "canister_update load_pages_0_1_then_copy_8_bytes_to_page_2")
            (drop (i32.load ({a}.const 0)))
            (drop (i32.load ({a}.const 65536)))
            (memory.copy ({a}.const 131072) ({a}.const 0) ({a}.const 8)))
        (func (export "canister_update load_pages_0_1_then_copy_8_bytes_within_page_1")
            (drop (i32.load ({a}.const 0)))
            (drop (i32.load ({a}.const 65536)))
            (memory.copy ({a}.const 65600) ({a}.const 65536) ({a}.const 8)))
        (func (export "canister_update fill_zero_bytes_at_page_3")
            (memory.fill ({a}.const 196608) (i32.const 1) ({a}.const 0)))
        (func (export "canister_update fill_out_of_bounds")
            (memory.fill ({a}.const 196608) (i32.const 1) ({a}.const 131072)))
        (func (export "canister_update copy_from_out_of_bounds")
            (memory.copy ({a}.const 0) ({a}.const 196608) ({a}.const 131072)))
        (memory (export "memory") {memory})
        (data "\01\02\03\04")
    )"#
    )
}

#[test]
fn wasm_memory_accessed_page_limit_for_bulk_memory_ops_wasm32() {
    assert_bulk_memory_ops_respect_heap_page_limit(&bulk_memory_ops_wat(false));
}

#[test]
fn wasm_memory_accessed_page_limit_for_bulk_memory_ops_wasm64() {
    assert_bulk_memory_ops_respect_heap_page_limit(&bulk_memory_ops_wat(true));
}

/// A module with a 4-page heap and one method per stable memory operation
/// under test. `wasm64` selects the heap address type, `api64` the 64-bit
/// stable API (`stable64_read`/`stable64_write` with `i64` operands) instead
/// of the 32-bit one; Wasm64 modules only have the 64-bit API.
fn stable_memory_ops_wat(wasm64: bool, api64: bool) -> String {
    let (a, memory) = if wasm64 {
        ("i64", "i64 4")
    } else {
        ("i32", "4")
    };
    let (s, read, write) = if api64 {
        ("i64", "stable64_read", "stable64_write")
    } else {
        ("i32", "stable_read", "stable_write")
    };
    format!(
        r#"
    (module
        (import "ic0" "stable64_grow" (func $stable_grow (param i64) (result i64)))
        (import "ic0" "{read}" (func $stable_read (param {s} {s} {s})))
        (import "ic0" "{write}" (func $stable_write (param {s} {s} {s})))
        (func $grow (drop (call $stable_grow (i64.const 4))))
        ;; stable_read(dst, offset, len) writes to the heap at dst
        (func (export "canister_update read_pages_0_1")
            (call $grow)
            (call $stable_read ({s}.const 0) ({s}.const 0) ({s}.const 131072)))
        (func (export "canister_update read_pages_0_1_2")
            (call $grow)
            (call $stable_read ({s}.const 0) ({s}.const 0) ({s}.const 196608)))
        ;; stable_write(offset, src, len) reads from the heap at src
        (func (export "canister_update write_from_pages_0_1")
            (call $grow)
            (call $stable_write ({s}.const 0) ({s}.const 0) ({s}.const 131072)))
        ;; The write marks stable page 0 as accessed, so the read takes the
        ;; `memory.copy` branch instead of the first-access host call.
        (func (export "canister_update write_page_0_then_read_into_page_2")
            (call $grow)
            (call $stable_write ({s}.const 0) ({s}.const 0) ({s}.const 4))
            (call $stable_read ({s}.const 131072) ({s}.const 0) ({s}.const 4)))
        (func (export "canister_update load_page_0_then_read_into_page_0")
            (call $grow)
            (drop (i32.load ({a}.const 0)))
            (call $stable_read ({s}.const 8) ({s}.const 0) ({s}.const 4)))
        (func (export "canister_update load_page_0_then_read_into_page_1")
            (call $grow)
            (drop (i32.load ({a}.const 0)))
            (call $stable_read ({s}.const 65536) ({s}.const 0) ({s}.const 4)))
        (func (export "canister_update load_page_0_then_write_from_page_0")
            (call $grow)
            (drop (i32.load ({a}.const 0)))
            (call $stable_write ({s}.const 0) ({s}.const 8) ({s}.const 4)))
        (func (export "canister_update read_zero_bytes_into_page_3")
            (call $grow)
            (call $stable_read ({s}.const 196608) ({s}.const 0) ({s}.const 0)))
        (func (export "canister_update read_out_of_bounds")
            (call $grow)
            (call $stable_read ({s}.const 196608) ({s}.const 0) ({s}.const 131072)))
        (func (export "canister_update write_from_out_of_bounds")
            (call $grow)
            (call $stable_write ({s}.const 0) ({s}.const 196608) ({s}.const 131072)))
        (memory (export "memory") {memory})
    )"#
    )
}

/// The injected `stable_read`/`stable_write` bodies check their heap range
/// against the heap page limit before copying, like bulk memory operations.
fn assert_stable_memory_ops_respect_heap_page_limit(wat: &str) {
    use Expected::*;
    let cases = [
        // Fast path: the bound of `(len >> 16) + 2` pages fits into the budget.
        ("read_pages_0_1", 4, Succeeds, 2),
        ("write_from_pages_0_1", 4, Succeeds, 2),
        // Slow path: the host counts the pages exactly. Nothing is mapped if
        // the check fails.
        ("read_pages_0_1", 2, Succeeds, 2),
        ("read_pages_0_1", 1, ExceedsLimit, 0),
        ("read_pages_0_1_2", 3, Succeeds, 3),
        ("read_pages_0_1_2", 2, ExceedsLimit, 0),
        ("write_from_pages_0_1", 2, Succeeds, 2),
        ("write_from_pages_0_1", 1, ExceedsLimit, 0),
        // Both branches of `stable_read` are covered: the first-access host
        // call (above) and the `memory.copy` of already accessed stable pages.
        ("write_page_0_then_read_into_page_2", 2, Succeeds, 2),
        ("write_page_0_then_read_into_page_2", 1, ExceedsLimit, 1),
        // Accessed heap pages do not count.
        ("load_page_0_then_read_into_page_0", 1, Succeeds, 1),
        ("load_page_0_then_read_into_page_1", 1, ExceedsLimit, 1),
        ("load_page_0_then_write_from_page_0", 1, Succeeds, 1),
        // Zero-length operations touch no page.
        ("read_zero_bytes_into_page_3", 0, Succeeds, 0),
        // Out-of-bounds heap ranges trap without touching any page, on the
        // fast path (bound 4, budget 4) and on the slow path (budget 1).
        ("read_out_of_bounds", 4, TrapsOutOfBounds, 0),
        ("read_out_of_bounds", 1, TrapsOutOfBounds, 0),
        ("write_from_out_of_bounds", 4, TrapsOutOfBounds, 0),
        ("write_from_out_of_bounds", 1, TrapsOutOfBounds, 0),
    ];
    assert_heap_page_limit_cases(wat, &cases);
}

#[test]
fn wasm_memory_accessed_page_limit_for_stable_memory_ops_wasm32() {
    assert_stable_memory_ops_respect_heap_page_limit(&stable_memory_ops_wat(false, false));
}

#[test]
fn wasm_memory_accessed_page_limit_for_stable64_memory_ops_wasm32() {
    assert_stable_memory_ops_respect_heap_page_limit(&stable_memory_ops_wat(false, true));
}

#[test]
fn wasm_memory_accessed_page_limit_for_stable64_memory_ops_wasm64() {
    assert_stable_memory_ops_respect_heap_page_limit(&stable_memory_ops_wat(true, true));
}

/// The injected check charges the same instructions for a bulk memory
/// operation as before: its length.
#[test]
fn bulk_memory_ops_are_charged_for_their_length() {
    let wat = r#"
        (module
            (func (export "canister_update nothing"))
            (func (export "canister_update fill_1000")
                (memory.fill (i32.const 0) (i32.const 1) (i32.const 1000)))
            (func (export "canister_update fill_0")
                (memory.fill (i32.const 0) (i32.const 1) (i32.const 0)))
            (memory (export "memory") 1)
        )"#;
    let instructions_used = |method: &str| {
        let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
        let before = instance.instruction_counter();
        instance
            .run(FuncRef::Method(WasmMethod::Update(method.to_string())))
            .unwrap();
        before - instance.instruction_counter()
    };
    let nothing = instructions_used("nothing");
    // The static cost of `memory.fill` and its three constant operands.
    let fill_static_cost = instructions_used("fill_0") - nothing;
    assert_eq!(
        instructions_used("fill_1000") - nothing,
        fill_static_cost + 1000
    );
}

#[test]
fn multiple_stable_write() {
    let wat = r#"
            (module
                (import "ic0" "stable_grow"
                    (func $ic0_stable_grow (param $pages i32) (result i32)))
                (import "ic0" "stable_read"
                    (func $ic0_stable_read (param $dst i32) (param $offset i32) (param $size i32)))
                (import "ic0" "stable_write"
                    (func $ic0_stable_write (param $offset i32) (param $src i32) (param $size i32)))

                (func $test (export "canister_update test")

                    (i32.store (i32.const 10) (i32.const 72))
                    (i32.store (i32.const 11) (i32.const 101))
                    (i32.store (i32.const 12) (i32.const 108))
                    (i32.store (i32.const 13) (i32.const 108))
                    (i32.store (i32.const 14) (i32.const 111))

                    (drop (call $ic0_stable_grow (i32.const 30)))
                    ;; touch page 0
                    (call $ic0_stable_write (i32.const 100) (i32.const 10) (i32.const 5))
                    ;; touch page 0 and 1
                    (call $ic0_stable_write (i32.const 4094) (i32.const 10) (i32.const 5))
                    ;; touch page 5 and 6
                    (call $ic0_stable_write (i32.const 24574) (i32.const 10) (i32.const 5))
                    ;; touch page 4 and 5
                    (call $ic0_stable_write (i32.const 20478) (i32.const 10) (i32.const 5))
                    ;; touch pages 5-14
                    (call $ic0_stable_write (i32.const 20480) (i32.const 0) (i32.const 40960))
                    (call $ic0_stable_read (i32.const 0) (i32.const 100) (i32.const 5))
                )
                (table funcref (elem $test))
                (memory (export "memory") 5)
            )"#;
    let config = Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .build();
    let _res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();
    // one dirty heap page and 13 stable
    assert_eq!(instance.get_stats().dirty_pages(), 1 + 13);
}

#[test]
fn multiple_stable64_write() {
    let wat = r#"
            (module
                (import "ic0" "stable_grow"
                    (func $ic0_stable_grow (param $pages i32) (result i32)))
                (import "ic0" "stable64_read"
                    (func $ic0_stable64_read (param $dst i64) (param $offset i64) (param $size i64)))
                (import "ic0" "stable64_write"
                    (func $ic0_stable64_write (param $offset i64) (param $src i64) (param $size i64)))

                (func $test (export "canister_update test")

                    (i32.store (i32.const 10) (i32.const 72))
                    (i32.store (i32.const 11) (i32.const 101))
                    (i32.store (i32.const 12) (i32.const 108))
                    (i32.store (i32.const 13) (i32.const 108))
                    (i32.store (i32.const 14) (i32.const 111))

                    (drop (call $ic0_stable_grow (i32.const 30)))
                    ;; touch page 0
                    (call $ic0_stable64_write (i64.const 100) (i64.const 10) (i64.const 5))
                    ;; touch page 0 and 1
                    (call $ic0_stable64_write (i64.const 4094) (i64.const 10) (i64.const 5))
                    ;; touch page 5 and 6
                    (call $ic0_stable64_write (i64.const 24574) (i64.const 10) (i64.const 5))
                    ;; touch page 4 and 5
                    (call $ic0_stable64_write (i64.const 20478) (i64.const 10) (i64.const 5))
                    ;; touch pages 5-14
                    (call $ic0_stable64_write (i64.const 20480) (i64.const 0) (i64.const 40960))
                    (call $ic0_stable64_read (i64.const 0) (i64.const 100) (i64.const 5))
                )
                (table funcref (elem $test))
                (memory (export "memory") 5)
            )"#;
    let config = Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .build();
    let _res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();
    // one dirty heap page and 13 stable
    assert_eq!(instance.get_stats().dirty_pages(), 1 + 13);
}

#[test]
fn stable_read_out_of_bounds() {
    fn func_ref(name: &str) -> FuncRef {
        FuncRef::Method(WasmMethod::Update(name.to_string()))
    }

    let wat = r#"
        (module
            (import "ic0" "stable_grow" (func $stable_grow (param i32) (result i32)))
            (import "ic0" "stable_read"
                (func $stable_read (param $dst i32) (param $offset i32) (param $size i32)))
            (func (export "canister_update test_src")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 1)))
                ;; Reading from stable memory just after the page should trap.
                (call $stable_read (i32.const 0) (i32.const 65536) (i32.const 1))
            )
            (func (export "canister_update test_dst")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 1)))
                ;; Reading into heap just after the second page should trap.
                (call $stable_read (i32.const 131072) (i32.const 0) (i32.const 1))
            )
            (func (export "canister_update test_len_heap")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 2)))
                ;; Reading into heap with dst + len after the second page should trap.
                (call $stable_read (i32.const 65536) (i32.const 0) (i32.const 65537))
            )
            (func (export "canister_update test_len_stable")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 2)))
                ;; Reading from stable mem with src + len after the second page should trap.
                (call $stable_read (i32.const 0) (i32.const 65536) (i32.const 65537))
            )
            (func (export "canister_update test_len_both")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 2)))
                ;; Reading with dst + len and src + len after the second page should trap.
                (call $stable_read (i32.const 65536) (i32.const 65536) (i32.const 65537))
            )
            (memory 2 2)
        )"#;

    use HypervisorError::*;
    use TrapCode::*;

    // Host stable memory
    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_src")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_dst")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, HeapOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_len_heap")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, HeapOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_len_stable")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_len_both")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let config = Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_src")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_dst")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, HeapOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_len_heap")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, HeapOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_len_stable")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_len_both")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);
}

#[test]
fn stable64_read_out_of_bounds() {
    fn func_ref(name: &str) -> FuncRef {
        FuncRef::Method(WasmMethod::Update(name.to_string()))
    }

    let wat = r#"
        (module
            (import "ic0" "stable_grow" (func $stable_grow (param i32) (result i32)))
                (import "ic0" "stable64_read"
                    (func $stable64_read (param $dst i64) (param $offset i64) (param $size i64)))

            (func (export "canister_update test_src")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 1)))
                ;; Reading from stable memory just after the page should trap.
                (call $stable64_read (i64.const 0) (i64.const 65536) (i64.const 1))
            )
            (func (export "canister_update test_dst")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 1)))
                ;; Reading into heap with dst > u32::max should trap.
                (call $stable64_read (i64.const 4294967296) (i64.const 0) (i64.const 1))
            )
            (func (export "canister_update test_len")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 1)))
                ;; Reading into heap with len > u32::max should trap.
                (call $stable64_read (i64.const 0) (i64.const 0) (i64.const 4294967296))
            )
            (func (export "canister_update test_len_heap")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 2)))
                ;; Reading into heap with dst + len after the second page should trap.
                (call $stable64_read (i64.const 65536) (i64.const 0) (i64.const 65537))
            )
            (func (export "canister_update test_len_stable")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 2)))
                ;; Reading from stable mem with src + len after the second page should trap.
                (call $stable64_read (i64.const 0) (i64.const 65536) (i64.const 65537))
            )
            (func (export "canister_update test_len_both")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 2)))
                ;; Reading with dst + len and src + len after the second page should trap.
                (call $stable64_read (i64.const 65536) (i64.const 65536) (i64.const 65537))
            )
            (memory 2 2)
        )"#;

    use HypervisorError::*;
    use TrapCode::*;

    // Host stable memory
    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_src")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_dst")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, HeapOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_len")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_len_heap")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, HeapOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_len_stable")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_len_both")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let config = Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_src")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_dst")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, HeapOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_len")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_len_heap")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, HeapOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_len_stable")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_len_both")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);
}

/// A `stable64_read`/`stable64_write` with a `size` argument so large that
/// `size + overhead` would overflow an `i64` must trap.
#[test]
fn stable64_read_write_huge_size_traps_on_bounds() {
    fn func_ref(name: &str) -> FuncRef {
        FuncRef::Method(WasmMethod::Update(name.to_string()))
    }

    // 2^63: `size + overhead` wraps to a negative i64, which previously forced
    // the instruction counter to a hugely negative value before any bounds
    // check ran.
    let wat = r#"
        (module
            (import "ic0" "stable_grow" (func $stable_grow (param i32) (result i32)))
            (import "ic0" "stable64_read"
                (func $stable64_read (param $dst i64) (param $offset i64) (param $size i64)))
            (import "ic0" "stable64_write"
                (func $stable64_write (param $offset i64) (param $src i64) (param $size i64)))
            (func (export "canister_update test_read")
                (drop (call $stable_grow (i32.const 1)))
                (call $stable64_read (i64.const 0) (i64.const 0) (i64.const 0x8000000000000000))
            )
            (func (export "canister_update test_write")
                (drop (call $stable_grow (i32.const 1)))
                (call $stable64_write (i64.const 0) (i64.const 0) (i64.const 0x8000000000000000))
            )
            (memory 1 1)
        )"#;

    use TrapCode::*;

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_read")).unwrap_err();
    let HypervisorError::Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_write")).unwrap_err();
    let HypervisorError::Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);
}

#[test]
fn stable_write_out_of_bounds() {
    fn func_ref(name: &str) -> FuncRef {
        FuncRef::Method(WasmMethod::Update(name.to_string()))
    }

    let wat = r#"
        (module
            (import "ic0" "stable_grow" (func $stable_grow (param i32) (result i32)))
            (import "ic0" "stable_write"
                (func $stable_write (param $offset i32) (param $src i32) (param $size i32)))
            (func (export "canister_update test_dst")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 1)))
                ;; Writing to stable memory just after the page should trap.
                (call $stable_write (i32.const 65536) (i32.const 0) (i32.const 1))
            )
            (func (export "canister_update test_src")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 1)))
                ;; Reading from heap just after the second page should trap.
                (call $stable_write (i32.const 0) (i32.const 131072) (i32.const 1))
            )
            (func (export "canister_update test_len_heap")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 2)))
                ;; Writing to stable memory with src + len after the second page should trap.
                (call $stable_write (i32.const 0) (i32.const 65537) (i32.const 65536))
            )
            (func (export "canister_update test_len_stable")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 2)))
                ;; Writing to stable memory with dst + len after the second page should trap.
                (call $stable_write (i32.const 65537) (i32.const 0) (i32.const 65536))
            )
            (func (export "canister_update test_len_both")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 2)))
                ;; Writing to stable memory with dst + len and src + len after the second page should trap.
                (call $stable_write (i32.const 65537) (i32.const 65537) (i32.const 65536))
            )
            (memory 2 2)
        )"#;

    use HypervisorError::*;
    use TrapCode::*;

    // Host stable memory
    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_src")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, HeapOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_dst")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_len_heap")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, HeapOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_len_stable")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_len_both")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let config = Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_src")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, HeapOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_dst")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_len_heap")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, HeapOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_len_stable")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_len_both")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);
}

#[test]
fn stable64_write_out_of_bounds() {
    fn func_ref(name: &str) -> FuncRef {
        FuncRef::Method(WasmMethod::Update(name.to_string()))
    }

    let wat = r#"
        (module
            (import "ic0" "stable_grow" (func $stable_grow (param i32) (result i32)))
            (import "ic0" "stable64_write"
                (func $stable64_write (param $offset i64) (param $src i64) (param $size i64)))
            (func (export "canister_update test_dst")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 1)))
                ;; Writing to stable memory just after the page should trap.
                (call $stable64_write (i64.const 65536) (i64.const 0) (i64.const 1))
            )
            (func (export "canister_update test_src")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 1)))
                ;; Writing into heap with src > i32::max should trap.
                (call $stable64_write (i64.const 0) (i64.const 4294967296) (i64.const 1))
            )
            (func (export "canister_update test_len")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 1)))
                ;; Writing into heap with len > u32::max should trap.
                (call $stable64_write (i64.const 0) (i64.const 0) (i64.const 4294967296))
            )
            (func (export "canister_update test_len_heap")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 2)))
                ;; Writing to stable memory with src + len after the second page should trap.
                (call $stable64_write (i64.const 0) (i64.const 65537) (i64.const 65536))
            )
            (func (export "canister_update test_len_stable")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 2)))
                ;; Writing to stable memory with dst + len after the second page should trap.
                (call $stable64_write (i64.const 65537) (i64.const 0) (i64.const 65536))
            )
            (func (export "canister_update test_len_both")
                ;; Grow stable memory by 1 page (64kb)
                (drop (call $stable_grow (i32.const 2)))
                ;; Writing to stable memory with dst + len and src + len after the second page should trap.
                (call $stable64_write (i64.const 65537) (i64.const 65537) (i64.const 65536))
            )

            (memory 2 2)
        )"#;

    use HypervisorError::*;
    use TrapCode::*;

    // Host stable memory
    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_src")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, HeapOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_dst")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_len")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_len_heap")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, HeapOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_len_stable")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance.run(func_ref("test_len_both")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let config = Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_src")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, HeapOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_dst")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_len")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_len_heap")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, HeapOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config.clone())
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_len_stable")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .build();
    let err = instance.run(func_ref("test_len_both")).unwrap_err();
    let Trapped { trap_code, .. } = err else {
        panic!("Expected Trapped, but got {err}");
    };
    assert_eq!(trap_code, StableMemoryOutOfBounds);
}

/// Test that stable memory access past the normal 32-bit range (including
/// guard pages) works properly.
#[test]
fn stable_access_beyond_32_bit_range() {
    fn func_ref(name: &str) -> FuncRef {
        FuncRef::Method(WasmMethod::Update(name.to_string()))
    }

    let gb = 1024 * 1024 * 1024;
    // We'll grow stable memory to 30 GB and then try writing to the last byte.
    let bytes_to_access = 30 * gb;
    let max_stable_memory_in_wasm_pages = bytes_to_access / WASM_PAGE_SIZE_IN_BYTES as u64;
    let last_byte_of_stable_memory = bytes_to_access - 1;

    let wat = format!(
        r#"
        (module
            (import "ic0" "stable64_grow" (func $stable_grow (param i64) (result i64)))
            (import "ic0" "stable64_write"
                (func $stable64_write (param $offset i64) (param $src i64) (param $size i64)))
            (func (export "canister_update write_to_last_page")
                ;; Grow stable memory to the maximum size
                (i64.eq (i64.const -1) (call $stable_grow (i64.const {max_stable_memory_in_wasm_pages})))
                (if
                    (then unreachable)
                )

                ;; Write to the last byte of stable memory
                (call $stable64_write (i64.const {last_byte_of_stable_memory}) (i64.const 0) (i64.const 1))
            )
            (memory 2 2)
        )"#
    );

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(&wat).build();
    instance.run(func_ref("write_to_last_page")).unwrap();
}

/// Test that a particular OOB memory access is caught by wasmtime.
#[test]
fn wasm_heap_oob_access() {
    let wat = r#"
            (module
                (type (;0;) (func))
                (func $foo (type 0)
                    i32.const -943208505
                    i32.load8_s offset=3933426208
                    unreachable
                )
                (memory (;0;) 652 38945)
                (export "canister_update test" (func 0))
            )"#;

    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    let err = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap_err();
    // The function index accounts for the six functions imported by the
    // instrumentation (the heap page limit is enabled by default).
    assert_eq!(
        err,
        HypervisorError::Trapped {
            trap_code: TrapCode::HeapOutOfBounds,
            backtrace: Some(CanisterBacktrace(vec![(6, Some("foo".to_string()))]))
        }
    );
}

/// A Rust v0 symbol of 62 bytes whose demangled form is about a megabyte long:
/// each nested tuple refers back to the one below it, doubling the output.
const EXPANDING_SYMBOL: &str = "_RINvC1a1fTTTTTTTTTThB8_EB8_EB8_EB8_EB8_EB8_EB8_EB8_EB8_EB8_EE";

/// Runs a canister whose function named `func_name` calls itself 25 times and
/// then executes `trap`, and returns the resulting error.
fn run_recursive_trap(func_name: &str, trap: &str) -> HypervisorError {
    let wat = format!(
        r#"
            (module
                (import "ic0" "trap" (func $ic_trap (param i32 i32)))
                (func ${func_name} (param i32)
                    (if (i32.eqz (local.get 0)) (then {trap}))
                    (call ${func_name} (i32.sub (local.get 0) (i32.const 1)))
                )
                (func (export "canister_update test")
                    (call ${func_name} (i32.const 25))
                )
                (memory 1)
            )"#
    );
    let mut instance = WasmtimeInstanceBuilder::new().with_wat(&wat).build();
    instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap_err()
}

/// Asserts that every frame of `backtrace` is the truncated demangled form of
/// `EXPANDING_SYMBOL`.
fn assert_backtrace_names_are_bounded(backtrace: Option<CanisterBacktrace>) {
    let frames = backtrace.unwrap().0;
    assert_eq!(frames.len(), 20);
    for (_index, name) in frames {
        let name = name.unwrap();
        assert_eq!(name.len(), 512, "{name}");
        assert!(name.starts_with("a::f::<("), "{name}");
        assert!(name.ends_with("..."), "{name}");
    }
}

#[test]
fn backtrace_function_names_are_bounded_on_wasm_trap() {
    let err = run_recursive_trap(EXPANDING_SYMBOL, "(unreachable)");
    let HypervisorError::Trapped {
        trap_code,
        backtrace,
    } = err
    else {
        panic!("Unexpected error {err:?}");
    };
    assert_eq!(trap_code, TrapCode::Unreachable);
    assert_backtrace_names_are_bounded(backtrace);
}

#[test]
fn backtrace_function_names_are_bounded_on_called_trap() {
    let err = run_recursive_trap(
        EXPANDING_SYMBOL,
        "(call $ic_trap (i32.const 0) (i32.const 0))",
    );
    let HypervisorError::CalledTrap { message, backtrace } = err else {
        panic!("Unexpected error {err:?}");
    };
    assert_eq!(message, "");
    assert_backtrace_names_are_bounded(backtrace);
}

#[test]
fn backtrace_function_name_longer_than_bound_is_truncated() {
    let func_name = "f".repeat(100_000);
    let err = run_recursive_trap(&func_name, "(unreachable)");
    let HypervisorError::Trapped { backtrace, .. } = err else {
        panic!("Unexpected error {err:?}");
    };
    for (_index, name) in backtrace.unwrap().0 {
        assert_eq!(name.unwrap(), format!("{}...", "f".repeat(509)));
    }
}

#[test]
fn passive_data_segment() {
    let wat = r#"
        (module
            (export "memory" (memory 0))
            (func (export "canister_update test")
                i32.const 1024  ;; target memory address
                i32.const 0     ;; data segment offset
                i32.const 4     ;; byte length
                memory.init 0   ;; load passive data segment by index

                i32.const 1024
                i32.load
                i32.const 0x04030201 ;; little endian
                i32.ne
                if
                    unreachable
                end
            )
            (memory i32 1)
            (data (;0;) "\01\02\03\04")
    )"#;
    let mut instance = WasmtimeInstanceBuilder::new().with_wat(wat).build();
    instance
        .run(FuncRef::Method(WasmMethod::Update(String::from("test"))))
        .unwrap();
}

/// Calculate debug_print instruction cost from the message length.
fn debug_print_cost(bytes: usize) -> u64 {
    let const_cost = instruction_to_cost(
        &wasmparser::Operator::I32Const { value: 1 },
        WasmMemoryType::Wasm32,
    );
    let call_cost = instruction_to_cost(
        &wasmparser::Operator::Call { function_index: 0 },
        WasmMemoryType::Wasm32,
    );
    3 * const_cost + call_cost + system_api_complexity::overhead::DEBUG_PRINT.get() + bytes as u64
}

// The maximum allowed size of a canister log buffer.
pub const TEST_DEFAULT_LOG_MEMORY_LIMIT: usize = 4 * 1024;

/// Calculate logging instruction cost from the allocated and transmitted bytes.
fn canister_logging_cost(allocated_bytes: usize, transmitted_bytes: usize) -> u64 {
    const BYTE_TRANSMISSION_COST_FACTOR: usize = 50;
    debug_print_cost(2 * allocated_bytes + BYTE_TRANSMISSION_COST_FACTOR * transmitted_bytes)
}

/// Calculate debug_print and canister logging instruction cost from the message length,
/// allocated bytes, and transmitted bytes.
fn debug_print_and_canister_logging_cost(
    debug_print_bytes: usize,
    allocated_bytes: usize,
    transmitted_bytes: usize,
) -> u64 {
    const BYTE_TRANSMISSION_COST_FACTOR: usize = 50;
    let canister_logging_bytes =
        2 * allocated_bytes + BYTE_TRANSMISSION_COST_FACTOR * transmitted_bytes;
    debug_print_cost(debug_print_bytes + canister_logging_bytes)
}

/// Create a WAT that calls debug_print with a message of a given length.
fn create_debug_print_wat(message_len: usize) -> String {
    let message = "a".repeat(message_len);
    format!(
        r#"
        (module
            (import "ic0" "debug_print" (func $debug_print (param i32) (param i32)))

            (func $test (export "canister_update test")
                (call $debug_print (i32.const 5) (i32.const {message_len})))

            (memory $memory 1)
            (export "memory" (memory $memory))
            (data (i32.const 5) "{message}")
        )"#
    )
}

/// Create a WAT that calls debug_print with a message of a given length; wasm64
fn create_debug_print64_wat(message_len: usize) -> String {
    let message = "a".repeat(message_len);
    format!(
        r#"
        (module
            (import "ic0" "debug_print" (func $debug_print (param i64) (param i64)))

            (func $test (export "canister_update test")
                (call $debug_print (i64.const 5) (i64.const {message_len})))

            (memory $memory i64 1)
            (export "memory" (memory $memory))
            (data (i64.const 5) "{message}")
        )"#
    )
}

#[test]
fn wasm_debug_print_instructions_charging() {
    // Test debug print is charged only when rate limiting is disabled or for system subnets.
    let message_len = 42;
    let test_cases = vec![
        // (rate_limiting, subnet_type, expected_instructions)
        (
            FlagStatus::Disabled,
            SubnetType::System,
            debug_print_and_canister_logging_cost(message_len, message_len, message_len),
        ),
        (
            FlagStatus::Disabled,
            SubnetType::Application,
            debug_print_and_canister_logging_cost(message_len, message_len, message_len),
        ),
        (
            FlagStatus::Disabled,
            SubnetType::VerifiedApplication,
            debug_print_and_canister_logging_cost(message_len, message_len, message_len),
        ),
        (
            FlagStatus::Enabled,
            SubnetType::System,
            debug_print_and_canister_logging_cost(message_len, message_len, message_len),
        ),
        (
            FlagStatus::Enabled,
            SubnetType::Application,
            debug_print_and_canister_logging_cost(0, message_len, message_len),
        ),
        (
            FlagStatus::Enabled,
            SubnetType::VerifiedApplication,
            debug_print_and_canister_logging_cost(0, message_len, message_len),
        ),
    ];
    for (rate_limiting, subnet_type, expected_instructions) in test_cases.clone() {
        let mut config = Config::default();
        config.feature_flags.rate_limiting_of_debug_prints = rate_limiting;
        let mut instance = WasmtimeInstanceBuilder::new()
            .with_config(config)
            .with_subnet_type(subnet_type)
            .with_wat(&create_debug_print_wat(message_len))
            .build();
        let before = instance.instruction_counter();
        instance
            .run(FuncRef::Method(WasmMethod::Update(String::from("test"))))
            .unwrap();
        let instructions_used = before - instance.instruction_counter();

        assert_eq!(
            instructions_used, expected_instructions as i64,
            "rate_limiting: {rate_limiting:?}, subnet_type: {subnet_type:?}"
        );
    }

    // same for wasm64
    for (rate_limiting, subnet_type, expected_instructions) in test_cases {
        let mut config = Config::default();
        config.feature_flags.rate_limiting_of_debug_prints = rate_limiting;
        let mut instance = WasmtimeInstanceBuilder::new()
            .with_config(config)
            .with_subnet_type(subnet_type)
            .with_wat(&create_debug_print64_wat(message_len))
            .build();
        let before = instance.instruction_counter();
        instance
            .run(FuncRef::Method(WasmMethod::Update(String::from("test"))))
            .unwrap();
        let instructions_used = before - instance.instruction_counter();

        assert_eq!(instructions_used, expected_instructions as i64);
    }
}

#[test]
fn wasm_canister_logging_instructions_charging() {
    // Test charging for canister logging is limited by the maximum allowed buffer size.
    let test_cases = vec![
        // (message_len, expected_instructions)
        (0, canister_logging_cost(0, 0)),
        (1, canister_logging_cost(1, 1)),
        (10, canister_logging_cost(10, 10)),
        (100, canister_logging_cost(100, 100)),
        (1_000, canister_logging_cost(1_000, 1_000)),
        (
            10_000,
            canister_logging_cost(TEST_DEFAULT_LOG_MEMORY_LIMIT, TEST_DEFAULT_LOG_MEMORY_LIMIT),
        ),
    ];
    for (message_len, expected_instructions) in test_cases.clone() {
        let mut config = Config::default();
        config.feature_flags.rate_limiting_of_debug_prints = FlagStatus::Enabled;
        let mut instance = WasmtimeInstanceBuilder::new()
            .with_config(config)
            .with_subnet_type(SubnetType::Application)
            .with_wat(&create_debug_print_wat(message_len))
            .build();
        let before = instance.instruction_counter();
        instance
            .run(FuncRef::Method(WasmMethod::Update(String::from("test"))))
            .unwrap();
        let instructions_used = before - instance.instruction_counter();

        assert_eq!(instructions_used, expected_instructions as i64);
    }

    // same for wasm64
    for (message_len, expected_instructions) in test_cases {
        let mut config = Config::default();
        config.feature_flags.rate_limiting_of_debug_prints = FlagStatus::Enabled;
        let mut instance = WasmtimeInstanceBuilder::new()
            .with_config(config)
            .with_subnet_type(SubnetType::Application)
            .with_wat(&create_debug_print64_wat(message_len))
            .build();
        let before = instance.instruction_counter();
        instance
            .run(FuncRef::Method(WasmMethod::Update(String::from("test"))))
            .unwrap();
        let instructions_used = before - instance.instruction_counter();

        assert_eq!(instructions_used, expected_instructions as i64);
    }
}

#[test]
fn wasm_logging_new_records_after_exceeding_log_size_limit() {
    // Test verifies that canister logging continues adding new records after exceeding
    // the log size limit. The test charges both for bytes allocation and transmission
    // for the first call only, while subsequent calls are not charged for transmission.

    // Set the message length to a value exceeding the maximum allowed log buffer size.
    let message_len = 10_000;
    assert!(TEST_DEFAULT_LOG_MEMORY_LIMIT < message_len);

    fn run_test(mut instance: ic_embedders::wasmtime_embedder::WasmtimeInstance) {
        // Call the WASM method multiple times.
        for i in 0..10 {
            let before = instance.instruction_counter();
            instance
                .run(FuncRef::Method(WasmMethod::Update(String::from("test"))))
                .unwrap();
            let instructions_used = before - instance.instruction_counter();
            let system_api = &instance.store_data().system_api().unwrap();
            // Assert that there is no space left in the canister log, but the next index is incremented.
            assert_eq!(system_api.canister_log().remaining_bytes(), 0);
            assert_eq!(system_api.canister_log().next_idx(), i + 1);
            // Check the instructions used for each call.
            match i {
                // Expect charge for max allowed message length on first call only (for allocation and transmission).
                0 => assert_eq!(
                    instructions_used,
                    canister_logging_cost(
                        TEST_DEFAULT_LOG_MEMORY_LIMIT,
                        TEST_DEFAULT_LOG_MEMORY_LIMIT
                    ) as i64
                ),
                // Expect allocation charge only, no transmission charge for subsequent calls.
                _ => assert_eq!(
                    instructions_used,
                    canister_logging_cost(TEST_DEFAULT_LOG_MEMORY_LIMIT, 0) as i64
                ),
            }
        }
    }

    let mut config = Config::default();
    config.feature_flags.rate_limiting_of_debug_prints = FlagStatus::Enabled;
    let instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_subnet_type(SubnetType::Application)
        .with_wat(&create_debug_print_wat(message_len))
        .build();

    run_test(instance);

    // same for wasm64
    let mut config = Config::default();
    config.feature_flags.rate_limiting_of_debug_prints = FlagStatus::Enabled;
    let instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_subnet_type(SubnetType::Application)
        .with_wat(&create_debug_print64_wat(message_len))
        .build();

    run_test(instance);
}

#[test]
// Verify that we can create 64 bit memory and write to it
fn wasm64_basic_test() {
    let wat = r#"
    (module
        (global $g1 (export "g1") (mut i64) (i64.const 0))
        (func $test (export "canister_update test")
            (i64.store (i64.const 0) (memory.grow (i64.const 1)))
            (i64.store (i64.const 20) (i64.const 137))
            (i64.load (i64.const 20))
            global.set $g1
        )
        (memory (export "memory") i64 10)
    )"#;

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();
    assert_eq!(res.exported_globals[0], Global::I64(137));
}

#[test]
// Verify that we can create 64 bit memory and write to it
fn memory_copy_test() {
    let wat = r#"
    (module
        (global $g1 (export "g1") (mut i64) (i64.const 0))
        (func $test (export "canister_update test")
            (i64.store (i32.const 20) (i64.const 137))
            (memory.copy (i32.const 50) (i32.const 20) (i32.const 8))
            (i64.load (i32.const 50))
            global.set $g1
        )
        (memory (export "memory") 10)
    )"#;

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();
    assert_eq!(res.exported_globals[0], Global::I64(137));
}

#[test]
fn wasm64_memory_copy_test() {
    let wat = r#"
    (module
        (global $g1 (export "g1") (mut i64) (i64.const 0))
        (func $test (export "canister_update test")
            (i64.store (i64.const 20) (i64.const 137))
            (memory.copy (i64.const 50) (i64.const 20) (i64.const 8))
            (i64.load (i64.const 50))
            global.set $g1
        )
        (memory (export "memory") i64 10)
    )"#;

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();
    assert_eq!(res.exported_globals[0], Global::I64(137));
}

#[test]
fn wasm64_memory_init_test() {
    let wat = r#"
       (module
            (export "memory" (memory 0))
            (func (export "canister_update test")
                i64.const 1024  ;; target memory address
                i32.const 0     ;; data segment offset
                i32.const 4     ;; byte length
                memory.init 0   ;; load passive data segment by index
            )
            (memory i64 1)
            (data (;0;) "\01\02\03\04")
    )"#;

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .build();
    match instance.run(FuncRef::Method(WasmMethod::Update("test".to_string()))) {
        Ok(_) => {}
        Err(e) => panic!("Error: {e:?}"),
    }
}

#[test]
// Verify behavior of failed memory grow in wasm64 mode
fn wasm64_handles_memory_grow_failure_test() {
    // Growing by more than the maximal heap size fails.
    let config = ic_config::embedders::Config::default();
    let too_many_pages = config.max_wasm64_memory_size.get() / WASM_PAGE_SIZE as u64 + 1;
    let wat = format!(
        r#"
    (module
        (global $g1 (export "g1") (mut i64) (i64.const 0))
        (global $g2 (export "g2") (mut i64) (i64.const 0))
        (func $test (export "canister_update test")
            (memory.grow (i64.const {too_many_pages}))
            global.set $g1
            (i64.const 137)
            global.set $g2
        )
        (memory (export "memory") i64 10)
    )"#
    );

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(&wat)
        .build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();
    assert_eq!(res.exported_globals[0], Global::I64(-1));
    assert_eq!(res.exported_globals[1], Global::I64(137));
}

#[test]
fn wasm64_import_system_api_functions() {
    let wat = r#"
    (module
      (import "ic0" "msg_reply" (func $msg_reply))
      (import "ic0" "msg_reply_data_append"
        (func $ic0_msg_reply_data_append (param i64) (param i64)))
      (import "ic0" "msg_arg_data_copy"
        (func $ic0_msg_arg_data_copy (param i64) (param i64) (param i64)))
      (import "ic0" "msg_arg_data_size"
        (func $ic0_msg_arg_data_size (result i64)))
      (import "ic0" "msg_caller_copy"
        (func $ic0_msg_caller_copy (param i64) (param i64) (param i64)))
      (import "ic0" "msg_caller_size"
        (func $ic0_msg_caller_size (result i64)))
      (import "ic0" "msg_method_name_copy"
        (func $ic0_msg_method_name_copy (param i64) (param i64) (param i64)))
      (import "ic0" "msg_method_name_size"
        (func $ic0_msg_method_name_size (result i64)))

      (import "ic0" "msg_reject"
        (func $ic0_msg_reject (param i64) (param i64)))
      (import "ic0" "msg_reject_msg_copy"
        (func $ic0_msg_reject_msg_copy (param i64) (param i64) (param i64)))
      (import "ic0" "msg_reject_msg_size"
        (func $ic0_msg_reject_msg_size (result i64)))


      (import "ic0" "canister_self_copy"
        (func $ic0_canister_self_copy (param i64) (param i64) (param i64)))
      (import "ic0" "canister_self_size"
        (func $ic0_canister_self_size (result i64)))

      (import "ic0" "debug_print"
        (func $ic0_debug_print (param i64) (param i64)))
      (import "ic0" "trap"
        (func $ic0_trap (param i64) (param i64)))

      (import "ic0" "call_new"
        (func $ic0_call_new
            (param i64 i64)
            (param $method_name_src i64)    (param $method_name_len i64)
            (param $reply_fun i64)          (param $reply_env i64)
            (param $reject_fun i64)         (param $reject_env i64)
        )
      )
      (import "ic0" "call_on_cleanup"
        (func $ic0_call_on_cleanup (param $fun i64) (param $env i64)))
      (import "ic0" "call_data_append"
        (func $ic0_call_data_append (param i64) (param i64)))

      (import "ic0" "canister_cycle_balance128"
        (func $ic0_canister_cycle_balance128 (param i64)))
      (import "ic0" "canister_liquid_cycle_balance128"
        (func $ic0_canister_liquid_cycle_balance128 (param i64)))
      (import "ic0" "msg_cycles_available128"
        (func $ic0_msg_cycles_available128 (param i64)))
      (import "ic0" "msg_cycles_refunded128"
        (func $ic0_msg_cycles_refunded128 (param i64)))
      (import "ic0" "msg_cycles_accept128"
        (func $ic0_msg_cycles_accept128 (param i64) (param i64) (param i64)))
      (import "ic0" "cycles_burn128"
        (func $ic0_cycles_burn128 (param i64) (param i64) (param i64)))

      (import "ic0" "root_key_size"
        (func $ic0_root_key_size (result i64)))
      (import "ic0" "root_key_copy"
        (func $ic0_root_key_copy (param i64) (param i64) (param i64)))

      (import "ic0" "certified_data_set"
        (func $ic0_certified_data_set (param i64) (param i64)))

      (import "ic0" "data_certificate_copy"
        (func $ic0_data_certificate_copy (param i64) (param i64) (param i64)))
      (import "ic0" "data_certificate_size"
        (func $ic0_data_certificate_size (result i64)))

      (import "ic0" "is_controller"
        (func $ic0_is_controller (param i64) (param i64) (result i32)))
      (import "ic0" "is_subnet_admin"
        (func $ic0_is_subnet_admin (param i64) (param i64) (result i32)))

      (import "ic0" "subnet_self_size"
        (func $ic0_subnet_self_size (result i64)))
      (import "ic0" "subnet_self_copy"
        (func $ic0_subnet_self_copy (param i64) (param i64) (param i64)))
      (import "ic0" "subnet_self_node_count"
        (func $ic0_subnet_self_node_count (result i32)))

        (global $g1 (export "g1") (mut i64) (i64.const 0))
        (func $test (export "canister_update test")
            (i64.store (i64.const 0) (memory.grow (i64.const 1)))
            (i64.store (i64.const 20) (i64.const 137))
            (i64.load (i64.const 20))
            global.set $g1
        )

        ;; actually calling this would result in ContractViolation for invalid ApiType
        ;; we just want to check that it compiles and signatures match
        (func $call_all
            (call $ic0_msg_caller_copy (i64.const 4096) (i64.const 0) (call $ic0_msg_caller_size))
            (call $ic0_msg_arg_data_copy (i64.const 4096) (i64.const 0) (call $ic0_msg_arg_data_size))
            (call $ic0_canister_self_copy (i64.const 4096) (i64.const 0) (call $ic0_canister_self_size))
            (call $ic0_msg_method_name_copy (i64.const 4096) (i64.const 0) (call $ic0_msg_method_name_size))
            (call $ic0_msg_reply_data_append (i64.const 0) (i64.const 5))
            (call $ic0_msg_reject (i64.const 0) (i64.const 5))
            (call $ic0_msg_reject_msg_copy (i64.const 4096) (i64.const 0) (call $ic0_msg_reject_msg_size))
            (call $ic0_canister_cycle_balance128 (i64.const 4096))
            (call $ic0_canister_liquid_cycle_balance128 (i64.const 4096))
            (call $ic0_debug_print (i64.const 0) (i64.const 5))
            (call $ic0_trap (i64.const 0) (i64.const 5))
            (call $ic0_call_new
                (i64.const 100) (i64.const 10)  ;; callee canister id
                (i64.const 0) (i64.const 18)    ;; method name
                (i64.const 11) (i64.const 22)   ;; on_reply closure
                (i64.const 33) (i64.const 44)   ;; on_reject closure
            )
            (call $ic0_call_on_cleanup
                (i64.const 33) (i64.const 44)   ;; cleanup closure
            )
            (call $ic0_call_data_append (i64.const 0) (i64.const 5))
            (call $ic0_msg_cycles_available128 (i64.const 4096))
            (call $ic0_msg_cycles_refunded128 (i64.const 4096))
            (call $ic0_msg_cycles_accept128 (i64.const 500) (i64.const 5) (i64.const 4096))
            (call $ic0_cycles_burn128 (i64.const 500) (i64.const 5) (i64.const 4096))

            (call $ic0_certified_data_set (i64.const 0) (i64.const 5))
            (call $ic0_data_certificate_copy (i64.const 4096) (i64.const 0) (call $ic0_data_certificate_size))
            (drop (call $ic0_is_controller (i64.const 0) (i64.const 5)))
            (drop (call $ic0_is_subnet_admin (i64.const 0) (i64.const 5)))

          )


        (memory (export "memory") i64 10)
    )"#;

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();
    assert_eq!(res.exported_globals[0], Global::I64(137));
}

#[test]
fn wasm64_msg_caller_copy() {
    let wat = r#"
    (module
      (import "ic0" "msg_caller_copy"
        (func $ic0_msg_caller_copy (param i64) (param i64) (param i64)))
      (import "ic0" "msg_caller_size"
        (func $ic0_msg_caller_size (result i64)))

      (global $g1 (export "g1") (mut i64) (i64.const 0))
      (func $test (export "canister_update test")
        (call $ic0_msg_caller_size)
        global.set $g1
        (call $ic0_msg_caller_copy (i64.const 0) (i64.const 0) (call $ic0_msg_caller_size))
      )

      (memory (export "memory") i64 1)
    )"#;

    let caller = user_test_id(24).get();
    let payload = vec![0_u8; 32];
    let api = ApiType::update(
        UNIX_EPOCH,
        payload,
        Cycles::zero(),
        caller,
        call_context_test_id(13),
        None,
    );

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    // After this call, we expect the instance to have a memory with size of 1 wasm page
    // of which the first OS page was touched and contains relevant data at offset 0
    // Size of the write is returned via the global at idx 0

    let caller_bytes = caller.as_slice();
    assert_eq!(
        res.exported_globals[0],
        Global::I64(caller_bytes.len() as i64)
    );

    // only first os page should have been touched
    assert_eq!(res.wasm_dirty_pages, vec![ic_sys::PageIndex::new(0)]);

    // actual heap is larger, but we can only access first os page, the rest is protected
    let dirty_heap_size = ic_sys::PAGE_SIZE;

    let wasm_heap: &[u8] = unsafe {
        let addr = instance.heap_addr(CanisterMemoryType::Heap);
        let size_in_bytes =
            instance.heap_size(CanisterMemoryType::Heap).get() * WASM_PAGE_SIZE_IN_BYTES;
        assert!(size_in_bytes >= dirty_heap_size);
        std::slice::from_raw_parts_mut(addr as *mut _, dirty_heap_size)
    };

    let mut expected_heap = vec![0; dirty_heap_size];
    expected_heap[0..caller_bytes.len()].copy_from_slice(caller_bytes);

    assert_eq!(wasm_heap, expected_heap);
}

#[test]
fn wasm64_msg_arg_data_copy() {
    let wat = r#"
    (module
      (import "ic0" "msg_arg_data_copy"
        (func $ic0_msg_arg_data_copy (param i64) (param i64) (param i64)))
      (import "ic0" "msg_arg_data_size"
        (func $ic0_msg_arg_data_size (result i64)))

      (global $g1 (export "g1") (mut i64) (i64.const 0))
      (func $test (export "canister_update test")
        (call $ic0_msg_arg_data_size)
        global.set $g1
        (call $ic0_msg_arg_data_copy (i64.const 0) (i64.const 0) (call $ic0_msg_arg_data_size))
      )

      (memory (export "memory") i64 1)
    )"#;

    let caller = user_test_id(24).get();
    let payload: Vec<u8> = vec![1, 3, 5, 7];
    let api = ApiType::update(
        UNIX_EPOCH,
        payload.clone(),
        Cycles::zero(),
        caller,
        call_context_test_id(13),
        None,
    );

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    // After this call, we expect the instance to have a memory with size of 1 wasm page
    // of which the first OS page was touched and contains relevant data at offset 0
    // Size of the write is returned via the global at idx 0

    assert_eq!(res.exported_globals[0], Global::I64(payload.len() as i64));

    // only first os page should have been touched
    assert_eq!(res.wasm_dirty_pages, vec![ic_sys::PageIndex::new(0)]);

    // actual heap is larger, but we can only access first os page, the rest is protected
    let dirty_heap_size = ic_sys::PAGE_SIZE;

    let wasm_heap: &[u8] = unsafe {
        let addr = instance.heap_addr(CanisterMemoryType::Heap);
        let size_in_bytes =
            instance.heap_size(CanisterMemoryType::Heap).get() * WASM_PAGE_SIZE_IN_BYTES;
        assert!(size_in_bytes >= dirty_heap_size);
        std::slice::from_raw_parts_mut(addr as *mut _, dirty_heap_size)
    };

    let mut expected_heap = vec![0; dirty_heap_size];
    expected_heap[0..payload.len()].copy_from_slice(payload.as_slice());

    assert_eq!(wasm_heap, expected_heap);
}

#[test]
fn wasm64_msg_method_name_copy() {
    let wat = r#"
    (module
      (import "ic0" "msg_method_name_copy"
        (func $ic0_msg_method_name_copy (param i64) (param i64) (param i64)))
      (import "ic0" "msg_method_name_size"
        (func $ic0_msg_method_name_size (result i64)))

      (global $g1 (export "g1") (mut i64) (i64.const 0))
      (func $test (export "canister_update test")
        (call $ic0_msg_method_name_size)
        global.set $g1
        (call $ic0_msg_method_name_copy (i64.const 0) (i64.const 0) (call $ic0_msg_method_name_size))
      )

      (memory (export "memory") i64 1)
    )"#;

    let caller = user_test_id(24).get();
    let payload: Vec<u8> = vec![1, 3, 5, 7];
    let msg_name = "test".to_string();
    let api = ApiType::inspect_message(caller, msg_name.clone(), payload, UNIX_EPOCH, None);

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    // After this call, we expect the instance to have a memory with size of 1 wasm page
    // of which the first OS page was touched and contains relevant data at offset 0
    // Size of the write is returned via the global at idx 0

    assert_eq!(res.exported_globals[0], Global::I64(msg_name.len() as i64));

    // only first os page should have been touched
    assert_eq!(res.wasm_dirty_pages, vec![ic_sys::PageIndex::new(0)]);

    // actual heap is larger, but we can only access first os page, the rest is protected
    let dirty_heap_size = ic_sys::PAGE_SIZE;

    let wasm_heap: &[u8] = unsafe {
        let addr = instance.heap_addr(CanisterMemoryType::Heap);
        let size_in_bytes =
            instance.heap_size(CanisterMemoryType::Heap).get() * WASM_PAGE_SIZE_IN_BYTES;
        assert!(size_in_bytes >= dirty_heap_size);
        std::slice::from_raw_parts_mut(addr as *mut _, dirty_heap_size)
    };

    let mut expected_heap = vec![0; dirty_heap_size];
    expected_heap[0..msg_name.len()].copy_from_slice(msg_name.as_bytes());

    assert_eq!(wasm_heap, expected_heap);
}

#[test]
fn wasm64_msg_reply_data_append() {
    let wat = r#"
    (module
      (import "ic0" "msg_reply" (func $ic0_msg_reply))
      (import "ic0" "msg_reply_data_append"
        (func $ic0_msg_reply_data_append (param i64) (param i64)))

      (global $g1 (export "g1") (mut i64) (i64.const 0))
      (func $test (export "canister_update test")
        (i64.store8 (i64.const 1) (i64.const 5))
        (i64.store8 (i64.const 2) (i64.const 1))
        (i64.store8 (i64.const 3) (i64.const 4))
        (i64.store8 (i64.const 4) (i64.const 2))
        (i64.store8 (i64.const 5) (i64.const 3))
        (i64.const 5)
        global.set $g1
        (call $ic0_msg_reply_data_append (i64.const 1) (i64.const 5))
        (call $ic0_msg_reply)
      )

      (memory (export "memory") i64 1)
    )"#;

    let caller = user_test_id(24).get();
    let payload: Vec<u8> = vec![1, 3, 5, 7];
    let api = ApiType::update(
        UNIX_EPOCH,
        payload,
        Cycles::zero(),
        caller,
        call_context_test_id(13),
        None,
    );
    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .build();
    let res = instance.run(FuncRef::Method(WasmMethod::Update("test".to_string())));

    let wasm_res = instance
        .store_data_mut()
        .system_api_mut()
        .unwrap()
        .take_execution_result(res.as_ref().err());

    assert_eq!(wasm_res, Ok(Some(WasmResult::Reply(vec![5, 1, 4, 2, 3]))));
}

#[test]
fn wasm64_msg_reject() {
    let wat = r#"
    (module
      (import "ic0" "msg_reject"
        (func $ic0_msg_reject (param i64) (param i64)))

      (global $g1 (export "g1") (mut i64) (i64.const 0))
      (func $test (export "canister_update test")
        (i64.store8 (i64.const 0) (i64.const 103)) ;;g
        (i64.store8 (i64.const 1) (i64.const 111)) ;;o
        (i64.store8 (i64.const 2) (i64.const 97))  ;;a
        (i64.store8 (i64.const 3) (i64.const 119)) ;;w
        (i64.store8 (i64.const 4) (i64.const 97))  ;;a
        (i64.store8 (i64.const 5) (i64.const 121)) ;;y
        (i64.const 6)
        global.set $g1

        (call $ic0_msg_reject (i64.const 0) (i64.const 6))
      )

      (memory (export "memory") i64 1)
    )"#;

    let caller = user_test_id(24).get();
    let payload: Vec<u8> = vec![1, 3, 5, 7];
    let api = ApiType::update(
        UNIX_EPOCH,
        payload,
        Cycles::zero(),
        caller,
        call_context_test_id(13),
        None,
    );
    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .build();
    let res = instance.run(FuncRef::Method(WasmMethod::Update("test".to_string())));

    let wasm_res = instance
        .store_data_mut()
        .system_api_mut()
        .unwrap()
        .take_execution_result(res.as_ref().err());

    assert_eq!(wasm_res, Ok(Some(WasmResult::Reject("goaway".to_string()))));
}

#[test]
fn wasm64_reject_msg_copy() {
    let wat = r#"
    (module
      (import "ic0" "msg_reject_msg_copy"
        (func $ic0_msg_reject_msg_copy (param i64) (param i64) (param i64)))
      (import "ic0" "msg_reject_msg_size"
        (func $ic0_msg_reject_msg_size (result i64)))

      (global $g1 (export "g1") (mut i64) (i64.const 0))
      (func $test (export "canister_update test")
        (call $ic0_msg_reject_msg_size)
        global.set $g1
        (call $ic0_msg_reject_msg_copy (i64.const 0) (i64.const 0) (call $ic0_msg_reject_msg_size))
      )

      (memory (export "memory") i64 1)
    )"#;

    let caller = user_test_id(24).get();
    let reject_msg = "go away".to_string();
    let api = ApiType::reject_callback(
        UNIX_EPOCH,
        caller,
        RejectContext::new(
            ic_error_types::RejectCode::CanisterReject,
            reject_msg.clone(),
        ),
        Cycles::zero(),
        call_context_test_id(13),
        false,
        NumInstructions::new(700),
        None,
    );

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    // After this call, we expect the instance to have a memory with size of 1 wasm page
    // of which the first OS page was touched and contains relevant data at offset 0
    // Size of the write is returned via the global at idx 0

    assert_eq!(
        res.exported_globals[0],
        Global::I64(reject_msg.len() as i64)
    );

    // only first os page should have been touched
    assert_eq!(res.wasm_dirty_pages, vec![ic_sys::PageIndex::new(0)]);

    // actual heap is larger, but we can only access first os page, the rest is protected
    let dirty_heap_size = ic_sys::PAGE_SIZE;

    let wasm_heap: &[u8] = unsafe {
        let addr = instance.heap_addr(CanisterMemoryType::Heap);
        let size_in_bytes =
            instance.heap_size(CanisterMemoryType::Heap).get() * WASM_PAGE_SIZE_IN_BYTES;
        assert!(size_in_bytes >= dirty_heap_size);
        std::slice::from_raw_parts_mut(addr as *mut _, dirty_heap_size)
    };

    let mut expected_heap = vec![0; dirty_heap_size];
    expected_heap[0..reject_msg.len()].copy_from_slice(reject_msg.as_bytes());

    assert_eq!(wasm_heap, expected_heap);
}

#[test]
fn wasm64_root_key() {
    let wat = r#"
    (module
      (import "ic0" "root_key_copy"
        (func $ic0_root_key_copy (param i64) (param i64) (param i64)))
      (import "ic0" "root_key_size"
        (func $ic0_root_key_size (result i64)))

      (global $g1 (export "g1") (mut i64) (i64.const 0))
      (func $test (export "canister_update test")
        (call $ic0_root_key_size)
        global.set $g1
        (call $ic0_root_key_copy (i64.const 0) (i64.const 0) (global.get $g1))
      )

      (memory (export "memory") i64 1)
    )"#;

    let api = ic_embedders::wasmtime_embedder::system_api::ApiType::update(
        UNIX_EPOCH,
        vec![],
        Cycles::zero(),
        user_test_id(24).get(),
        call_context_test_id(13),
        None,
    );

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    // After this call, we expect the instance to have a memory with size of 1 wasm page
    // of which the first OS page was touched and contains relevant data at offset 0
    assert_eq!(res.wasm_dirty_pages, vec![ic_sys::PageIndex::new(0)]);
    let dirty_heap_size = ic_sys::PAGE_SIZE;
    let wasm_heap: &[u8] = unsafe {
        let addr = instance.heap_addr(CanisterMemoryType::Heap);
        let size_in_bytes =
            instance.heap_size(CanisterMemoryType::Heap).get() * WASM_PAGE_SIZE_IN_BYTES;
        assert!(size_in_bytes >= dirty_heap_size);
        std::slice::from_raw_parts_mut(addr as *mut _, dirty_heap_size)
    };

    let expected_size = instance
        .store_data()
        .system_api()
        .unwrap()
        .ic0_root_key_size()
        .unwrap();
    assert_eq!(
        res.exported_globals[0],
        Global::I64(expected_size.try_into().unwrap())
    );

    let mut expected_heap = vec![0; dirty_heap_size];
    instance
        .store_data_mut()
        .system_api_mut()
        .unwrap()
        .ic0_root_key_copy(
            0,
            0,
            expected_size,
            &mut Heap::unchecked(&mut expected_heap),
        )
        .unwrap();
    assert_eq!(wasm_heap, expected_heap);
}

#[test]
fn wasm64_canister_self_copy() {
    let wat = r#"
    (module
      (import "ic0" "canister_self_copy"
        (func $ic0_canister_self_copy (param i64) (param i64) (param i64)))
      (import "ic0" "canister_self_size"
        (func $ic0_canister_self_size (result i64)))

      (global $g1 (export "g1") (mut i64) (i64.const 0))
      (func $test (export "canister_update test")
        (call $ic0_canister_self_size)
        global.set $g1
        (call $ic0_canister_self_copy (i64.const 0) (i64.const 0) (call $ic0_canister_self_size))
      )

      (memory (export "memory") i64 1)
    )"#;

    let caller = user_test_id(24).get();
    let payload: Vec<u8> = vec![1, 3, 5, 7];
    let api = ApiType::update(
        UNIX_EPOCH,
        payload.clone(),
        Cycles::zero(),
        caller,
        call_context_test_id(13),
        None,
    );

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .build();

    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    // This is the system state used by WasmtimeInstanceBuilder
    let system_state = ic_test_utilities_state::SystemStateBuilder::default().build();
    let canister_id = system_state.canister_id().get_ref().to_vec();

    // After this call, we expect the instance to have a memory with size of 1 wasm page
    // of which the first OS page was touched and contains relevant data at offset 0
    // Size of the write is returned via the global at idx 0

    assert_eq!(
        res.exported_globals[0],
        Global::I64(canister_id.len() as i64)
    );

    // only first os page should have been touched
    assert_eq!(res.wasm_dirty_pages, vec![ic_sys::PageIndex::new(0)]);

    // actual heap is larger, but we can only access first os page, the rest is protected
    let dirty_heap_size = ic_sys::PAGE_SIZE;

    let wasm_heap: &[u8] = unsafe {
        let addr = instance.heap_addr(CanisterMemoryType::Heap);
        let size_in_bytes =
            instance.heap_size(CanisterMemoryType::Heap).get() * WASM_PAGE_SIZE_IN_BYTES;
        assert!(size_in_bytes >= dirty_heap_size);
        std::slice::from_raw_parts_mut(addr as *mut _, dirty_heap_size)
    };

    let mut expected_heap = vec![0; dirty_heap_size];
    expected_heap[0..canister_id.len()].copy_from_slice(canister_id.as_slice());

    assert_eq!(wasm_heap, expected_heap);
}

#[test]
fn wasm64_subnet_self_size() {
    let wat = r#"
    (module
      (import "ic0" "subnet_self_size"
        (func $ic0_subnet_self_size (result i64)))

      (global $g1 (export "g1") (mut i64) (i64.const 0))
      (func $test (export "canister_update test")
        (call $ic0_subnet_self_size)
        global.set $g1
      )

      (memory (export "memory") i64 1)
    )"#;

    let caller = user_test_id(24).get();
    let payload: Vec<u8> = vec![1, 3, 5, 7];
    let api = ApiType::update(
        UNIX_EPOCH,
        payload.clone(),
        Cycles::zero(),
        caller,
        call_context_test_id(13),
        None,
    );

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .build();

    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    assert_eq!(
        res.exported_globals[0],
        Global::I64(
            instance
                .store_data()
                .system_api()
                .unwrap()
                .ic0_subnet_self_size()
                .unwrap() as i64
        )
    );
}

#[test]
fn wasm64_subnet_self_node_count() {
    // `ic0.subnet_self_node_count` returns an `i32` irrespective of the main
    // memory type, so a Wasm64 canister imports it with an `i32` result too.
    let wat = r#"
    (module
      (import "ic0" "subnet_self_node_count"
        (func $ic0_subnet_self_node_count (result i32)))

      (global $g1 (export "g1") (mut i32) (i32.const 0))
      (func $test (export "canister_update test")
        (call $ic0_subnet_self_node_count)
        global.set $g1
      )

      (memory (export "memory") i64 1)
    )"#;

    let caller = user_test_id(24).get();
    let payload: Vec<u8> = vec![1, 3, 5, 7];
    let api = ApiType::update(
        UNIX_EPOCH,
        payload.clone(),
        Cycles::zero(),
        caller,
        call_context_test_id(13),
        None,
    );

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .build();

    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    assert_eq!(
        res.exported_globals[0],
        Global::I32(
            instance
                .store_data()
                .system_api()
                .unwrap()
                .ic0_subnet_self_node_count()
                .unwrap() as i32
        )
    );
}

#[test]
fn wasm64_subnet_self_copy() {
    let wat = r#"
    (module
      (import "ic0" "subnet_self_copy"
        (func $ic0_subnet_self_copy (param i64) (param i64) (param i64)))
      (import "ic0" "subnet_self_size"
        (func $ic0_subnet_self_size (result i64)))

      (global $g1 (export "g1") (mut i64) (i64.const 0))
      (func $test (export "canister_update test")
        (call $ic0_subnet_self_size)
        global.set $g1
        (call $ic0_subnet_self_copy (i64.const 0) (i64.const 0) (call $ic0_subnet_self_size))
      )

      (memory (export "memory") i64 1)
    )"#;

    let caller = user_test_id(24).get();
    let payload: Vec<u8> = vec![1, 3, 5, 7];
    let api = ApiType::update(
        UNIX_EPOCH,
        payload.clone(),
        Cycles::zero(),
        caller,
        call_context_test_id(13),
        None,
    );

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .build();

    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    // Only first os page should have been touched.
    assert_eq!(res.wasm_dirty_pages, vec![ic_sys::PageIndex::new(0)]);

    // Actual heap is larger, but we can only access first os page, the rest is protected.
    let dirty_heap_size = ic_sys::PAGE_SIZE;

    let wasm_heap: &[u8] = unsafe {
        let addr = instance.heap_addr(CanisterMemoryType::Heap);
        let size_in_bytes =
            instance.heap_size(CanisterMemoryType::Heap).get() * WASM_PAGE_SIZE_IN_BYTES;
        assert!(size_in_bytes >= dirty_heap_size);
        std::slice::from_raw_parts_mut(addr as *mut _, dirty_heap_size)
    };

    let mut expected_heap = vec![0; dirty_heap_size];
    let subnet_id_size = instance
        .store_data()
        .system_api()
        .unwrap()
        .ic0_subnet_self_size()
        .unwrap();

    instance
        .store_data()
        .system_api()
        .unwrap()
        .ic0_subnet_self_copy(
            0,
            0,
            subnet_id_size,
            &mut Heap::unchecked(&mut expected_heap),
        )
        .unwrap();

    assert_eq!(wasm_heap, expected_heap);
}

#[test]
fn wasm64_trap() {
    let wat = r#"
    (module
      (import "ic0" "trap"
        (func $ic0_trap (param i64) (param i64)))

      (global $g1 (export "g1") (mut i64) (i64.const 0))
      (func $test (export "canister_update test")
        (i64.store8 (i64.const 10) (i64.const 72))  ;;H
        (i64.store8 (i64.const 11) (i64.const 101)) ;;e
        (i64.store8 (i64.const 12) (i64.const 108)) ;;l
        (i64.store8 (i64.const 13) (i64.const 108)) ;;l
        (i64.store8 (i64.const 14) (i64.const 111)) ;;o
        (i64.const 5)
        global.set $g1

        (call $ic0_trap (i64.const 10) (i64.const 5))
      )

      (memory (export "memory") i64 1)
    )"#;

    let api = ApiType::update(
        UNIX_EPOCH,
        Vec::new(),
        Cycles::zero(),
        user_test_id(24).get(),
        call_context_test_id(13),
        None,
    );
    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .build();
    let err = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap_err();

    let HypervisorError::CalledTrap { message, .. } = err else {
        panic!("Expected CalledTrap error, but got {err}.");
    };
    assert_eq!(message, "Hello".to_string());
}

#[test]
fn wasm64_canister_cycle_balance128() {
    let wat = r#"
    (module
      (import "ic0" "canister_cycle_balance128"
        (func $ic0_canister_cycle_balance128 (param i64)))

      (global $g1 (export "g1") (mut i64) (i64.const 0))
      (func $test (export "canister_update test")
        (i64.const 137)
        global.set $g1
        (call $ic0_canister_cycle_balance128 (i64.const 0))
      )

      (memory (export "memory") i64 1)
    )"#;

    let api = ApiType::update(
        UNIX_EPOCH,
        vec![],
        Cycles::zero(),
        user_test_id(24).get(),
        call_context_test_id(13),
        None,
    );

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    // After this call, we expect the instance to have a memory with size of 1 wasm page
    // of which the first OS page was touched and contains relevant data at offset 0

    assert_eq!(res.exported_globals[0], Global::I64(137));

    // only first os page should have been touched
    assert_eq!(res.wasm_dirty_pages, vec![ic_sys::PageIndex::new(0)]);

    // actual heap is larger, but we can only access first os page, the rest is protected
    let dirty_heap_size = ic_sys::PAGE_SIZE;

    let wasm_heap: &[u8] = unsafe {
        let addr = instance.heap_addr(CanisterMemoryType::Heap);
        let size_in_bytes =
            instance.heap_size(CanisterMemoryType::Heap).get() * WASM_PAGE_SIZE_IN_BYTES;
        assert!(size_in_bytes >= dirty_heap_size);
        std::slice::from_raw_parts_mut(addr as *mut _, dirty_heap_size)
    };

    let balance = instance
        .store_data_mut()
        .system_api_mut()
        .unwrap()
        .ic0_canister_cycle_balance()
        .unwrap() as u128;

    let mut expected_heap = vec![0; dirty_heap_size];
    expected_heap[0..16].copy_from_slice(&balance.to_le_bytes());

    assert_eq!(wasm_heap, expected_heap);
}

#[test]
fn wasm64_canister_liquid_cycle_balance128() {
    let wat = r#"
    (module
      (import "ic0" "canister_liquid_cycle_balance128"
        (func $ic0_canister_liquid_cycle_balance128 (param i64)))

      (global $g1 (export "g1") (mut i64) (i64.const 0))
      (func $test (export "canister_update test")
        (call $ic0_canister_liquid_cycle_balance128 (i64.const 0))
      )

      (memory (export "memory") i64 1)
    )"#;

    let api = ApiType::update(
        UNIX_EPOCH,
        vec![],
        Cycles::zero(),
        user_test_id(24).get(),
        call_context_test_id(13),
        None,
    );

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .with_memory_usage(NumBytes::from(ic_sys::PAGE_SIZE as u64))
        .build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    // After this call, we expect the instance to have a memory with size of 1 wasm page
    // of which the first OS page was touched and contains relevant data at offset 0
    assert_eq!(res.wasm_dirty_pages, vec![ic_sys::PageIndex::new(0)]);
    let dirty_heap_size = ic_sys::PAGE_SIZE;
    let wasm_heap: &[u8] = unsafe {
        let addr = instance.heap_addr(CanisterMemoryType::Heap);
        let size_in_bytes =
            instance.heap_size(CanisterMemoryType::Heap).get() * WASM_PAGE_SIZE_IN_BYTES;
        assert!(size_in_bytes >= dirty_heap_size);
        std::slice::from_raw_parts_mut(addr as *mut _, dirty_heap_size)
    };

    let mut expected_heap = vec![0; dirty_heap_size];
    instance
        .store_data_mut()
        .system_api_mut()
        .unwrap()
        .ic0_canister_liquid_cycle_balance128(0, &mut Heap::unchecked(&mut expected_heap))
        .unwrap();
    assert_eq!(wasm_heap, expected_heap);

    let balance = instance
        .store_data_mut()
        .system_api_mut()
        .unwrap()
        .ic0_canister_cycle_balance()
        .unwrap() as u128;
    let liquid_balance = u128::from_le_bytes(expected_heap[0..16].try_into().unwrap());
    assert!(0 < liquid_balance && liquid_balance < balance);
}

#[test]
fn wasm64_msg_cycles_refunded128() {
    let wat = r#"
    (module
      (import "ic0" "msg_cycles_refunded128"
        (func $ic0_msg_cycles_refunded128 (param i64)))

      (global $g1 (export "g1") (mut i64) (i64.const 0))
      (func $test (export "canister_update test")
        (i64.const 137)
        global.set $g1
        (call $ic0_msg_cycles_refunded128 (i64.const 0))
      )

      (memory (export "memory") i64 1)
    )"#;

    let caller = user_test_id(24).get();
    let reject_msg = "go away".to_string();
    let api = ApiType::reject_callback(
        UNIX_EPOCH,
        caller,
        RejectContext::new(
            ic_error_types::RejectCode::CanisterReject,
            reject_msg.clone(),
        ),
        Cycles::new(777),
        call_context_test_id(13),
        false,
        NumInstructions::new(700),
        None,
    );

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    // After this call, we expect the instance to have a memory with size of 1 wasm page
    // of which the first OS page was touched and contains relevant data at offset 0

    assert_eq!(res.exported_globals[0], Global::I64(137));

    // only first os page should have been touched
    assert_eq!(res.wasm_dirty_pages, vec![ic_sys::PageIndex::new(0)]);

    // actual heap is larger, but we can only access first os page, the rest is protected
    let dirty_heap_size = ic_sys::PAGE_SIZE;

    let wasm_heap: &[u8] = unsafe {
        let addr = instance.heap_addr(CanisterMemoryType::Heap);
        let size_in_bytes =
            instance.heap_size(CanisterMemoryType::Heap).get() * WASM_PAGE_SIZE_IN_BYTES;
        assert!(size_in_bytes >= dirty_heap_size);
        std::slice::from_raw_parts_mut(addr as *mut _, dirty_heap_size)
    };

    let x = 777_u128;

    let mut expected_heap = vec![0; dirty_heap_size];
    expected_heap[0..16].copy_from_slice(&x.to_le_bytes());

    assert_eq!(wasm_heap, expected_heap);
}

#[test]
fn wasm64_cycles_burn128() {
    let wat = r#"
    (module
      (import "ic0" "cycles_burn128"
        (func $ic0_cycles_burn128 (param i64) (param i64) (param i64)))

      (global $g1 (export "g1") (mut i64) (i64.const 0))
      (func $test (export "canister_update test")
        (i64.const 137)
        global.set $g1
        (call $ic0_cycles_burn128 (i64.const 0) (i64.const 33) (i64.const 0))
      )

      (memory (export "memory") i64 1)
    )"#;

    let api = ApiType::update(
        UNIX_EPOCH,
        vec![],
        Cycles::zero(),
        user_test_id(24).get(),
        call_context_test_id(13),
        None,
    );

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .build();
    let res = instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    // After this call, we expect the instance to have a memory with size of 1 wasm page
    // of which the first OS page was touched and contains relevant data at offset 0

    assert_eq!(res.exported_globals[0], Global::I64(137));

    // only first os page should have been touched
    assert_eq!(res.wasm_dirty_pages, vec![ic_sys::PageIndex::new(0)]);

    // actual heap is larger, but we can only access first os page, the rest is protected
    let dirty_heap_size = ic_sys::PAGE_SIZE;

    let wasm_heap: &[u8] = unsafe {
        let addr = instance.heap_addr(CanisterMemoryType::Heap);
        let size_in_bytes =
            instance.heap_size(CanisterMemoryType::Heap).get() * WASM_PAGE_SIZE_IN_BYTES;
        assert!(size_in_bytes >= dirty_heap_size);
        std::slice::from_raw_parts_mut(addr as *mut _, dirty_heap_size)
    };

    let x = 33_u128;

    let mut expected_heap = vec![0; dirty_heap_size];
    expected_heap[0..16].copy_from_slice(&x.to_le_bytes());

    assert_eq!(wasm_heap, expected_heap);
}

#[test]
fn large_wasm64_memory_allocation_test() {
    // This test checks if maximum memory size
    // is capped to the maximum allowed memory size in 64 bit mode.

    let config = ic_config::embedders::Config::default();
    let max_heap_size_in_pages = config.max_wasm64_memory_size.get() / WASM_PAGE_SIZE as u64;
    let wat = format!(
        r#"
    (module
        (import "ic0" "msg_reply" (func $msg_reply))
        (import "ic0" "msg_reply_data_append" (func $msg_reply_data_append (param $src i64) (param $size i64)))
        (func $test (export "canister_update test")
            ;; store the result of memory.grow at heap address 0
            (i64.store (i64.const 0) (memory.grow (i64.const 1)))
            ;; return the result of memory.grow
            (call $msg_reply_data_append (i64.const 0) (i64.const 1))
            (call $msg_reply)
        )
        ;; declare a memory with initial size max_heap and another max large value
        (memory i64 {} {})
    )"#,
        max_heap_size_in_pages,
        max_heap_size_in_pages * 100
    );

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_api_type(ApiType::update(
            UNIX_EPOCH,
            vec![],
            Cycles::zero(),
            user_test_id(24).get(),
            call_context_test_id(13),
            None,
        ))
        .with_wat(&wat)
        .build();

    let result = instance.run(FuncRef::Method(WasmMethod::Update("test".to_string())));
    let wasm_res = instance
        .store_data_mut()
        .system_api_mut()
        .unwrap()
        .take_execution_result(result.as_ref().err());

    // The reply is actually the encoding of -1 (the memory grow failed).
    assert_eq!(wasm_res, Ok(Some(WasmResult::Reply(vec![255]))));
}

#[test]
fn large_wasm64_stable_read_write_test() {
    // This test checks if we allow stable_read and stable_write to work with offsets
    // larger than 4 GiB in the wasm heap memory in 64 bit mode.
    let wat = r#"
    (module
        (import "ic0" "stable64_grow" (func $stable_grow (param i64) (result i64)))
        (import "ic0" "stable64_read"
            (func $ic0_stable64_read (param $dst i64) (param $offset i64) (param $size i64)))
        (import "ic0" "stable64_write"
            (func $ic0_stable64_write (param $offset i64) (param $src i64) (param $size i64)))
        (import "ic0" "msg_reply" (func $msg_reply))
        (import "ic0" "msg_reply_data_append" (func $msg_reply_data_append (param $src i64) (param $size i64)))
        (func $test (export "canister_update test")

            (i64.store (i64.const 4294967312) (i64.const 72))
            (i64.store (i64.const 4294967313) (i64.const 101))
            (i64.store (i64.const 4294967314) (i64.const 108))
            (i64.store (i64.const 4294967315) (i64.const 108))
            (i64.store (i64.const 4294967316) (i64.const 111))

            (drop (call $stable_grow (i64.const 10)))

            ;; Write to stable memory from large heap offset.
            (call $ic0_stable64_write (i64.const 0) (i64.const 4294967312) (i64.const 5))
            ;; Read from stable memory at a different heap offset.
            (call $ic0_stable64_read (i64.const 4294967320) (i64.const 0) (i64.const 5))

            ;; Return the result of the read operation.
            (call $msg_reply_data_append (i64.const 4294967320) (i64.const 5))
            (call $msg_reply)
        )
        (memory i64 70007 70007)
    )"#;

    let gb = 1024 * 1024 * 1024;

    let config = ic_config::embedders::Config {
        // Declare a large heap.
        max_wasm64_memory_size: NumBytes::from(10 * gb),
        ..Default::default()
    };

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_api_type(ApiType::update(
            UNIX_EPOCH,
            vec![],
            Cycles::zero(),
            user_test_id(24).get(),
            call_context_test_id(13),
            None,
        ))
        .with_wat(wat)
        .build();

    let result = instance.run(FuncRef::Method(WasmMethod::Update("test".to_string())));
    let wasm_res = instance
        .store_data_mut()
        .system_api_mut()
        .unwrap()
        .take_execution_result(result.as_ref().err());

    assert_eq!(
        wasm_res,
        Ok(Some(WasmResult::Reply(vec![72, 101, 108, 108, 111])))
    );
}

#[test]
fn wasm64_saturate_fun_index() {
    let wat = r#"
        (module
            (import "ic0" "call_new"
                (func $ic0_call_new
                    (param i64 i64)
                    (param $method_name_src i64)    (param $method_name_len i64)
                    (param $reply_fun i64)          (param $reply_env i64)
                    (param $reject_fun i64)         (param $reject_env i64)
                )
            )
            (import "ic0" "call_data_append"
                (func $ic0_call_data_append (param $src i64) (param $size i64))
            )
            (import "ic0" "call_perform" (func $ic0_call_perform (result i32)))
            (import "ic0" "msg_reply" (func $msg_reply))
            (import "ic0" "call_on_cleanup"
                (func $ic0_call_on_cleanup (param $fun i64) (param $env i64)))
            (func (export "canister_update test")
                (call $ic0_call_new
                    (i64.const 100) (i64.const 10)  ;; callee canister id = 777
                    (i64.const 0) (i64.const 18)    ;; refers to "some_remote_method" on the heap
                    (i64.const -1) (i64.const 22)   ;; on_reply closure
                    (i64.const -1) (i64.const 44)   ;; on_reject closure
                )
                (call $ic0_call_data_append
                    (i64.const 19) (i64.const 3)    ;; refers to "XYZ" on the heap
                )
                (call $ic0_call_on_cleanup
                    (i64.const -1) (i64.const 66)   ;; cleanup closure
                )
                (call $ic0_call_perform)
                drop
                (call $msg_reply)
            )
            (memory i64 1 1)
            (data (i64.const 0) "some_remote_method XYZ")
            (data (i64.const 100) "\09\03\00\00\00\00\00\00\ff\01")
        )"#;

    let api = ApiType::update(
        UNIX_EPOCH,
        vec![],
        Cycles::zero(),
        user_test_id(24).get(),
        call_context_test_id(13),
        None,
    );

    let config = ic_config::embedders::Config::default();
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(api)
        .build();
    let _res = instance.run(FuncRef::Method(WasmMethod::Update("test".to_string())));

    let system_state_modifications = instance
        .store_data_mut()
        .system_api_mut()
        .unwrap()
        .take_system_state_modifications();

    // call_perform should enqueue one OutputRequest carrying its callback closures.
    let output_request = system_state_modifications
        .requests()
        .first()
        .expect("Expected an outgoing request with its callback");
    assert_eq!(
        output_request.on_reply,
        WasmClosure {
            func_idx: u32::MAX,
            env: 22
        }
    );
    assert_eq!(
        output_request.on_reject,
        WasmClosure {
            func_idx: u32::MAX,
            env: 44
        }
    );
    assert_eq!(
        output_request.on_cleanup,
        Some(WasmClosure {
            func_idx: u32::MAX,
            env: 66
        })
    );
}

#[test]
fn test_environment_variable_system_api() {
    let wat = r#"
(module
      (import "ic0" "msg_reply" (func $msg_reply))
      (import "ic0" "msg_reply_data_append"
            (func $msg_reply_data_append (param i32 i32)))
      (import "ic0" "env_var_count" (func $ic0_env_var_count (result i32)))
      (import "ic0" "env_var_name_size" (func $env_var_name_size (param i32) (result i32)))
      (import "ic0" "env_var_name_copy" (func $env_var_name_copy (param i32 i32 i32 i32)))
      (import "ic0" "env_var_name_exists" (func $env_var_name_exists (param i32 i32) (result i32)))
      (import "ic0" "env_var_value_size" (func $env_var_value_size (param i32 i32) (result i32)))
      (import "ic0" "env_var_value_copy" (func $env_var_value_copy (param i32 i32 i32 i32 i32)))
      (import "ic0" "trap" (func $trap (param i32 i32)))

      (func (export "canister_update go")
        (local $name_dst i32)
        (local $output_dst i32)
        (local $var_count i32)
        (local $index i32)
        (local $name_size i32)
        (local $value_size i32)

        (local.set $name_dst (i32.const 0))
        (local.set $output_dst (i32.const 1000)) ;; output buffer starting after enough slack for the name buffer

        ;; Assert that the number of environment variables is 2:
        ;; this update call traps with an empty error message if this is not the case
        (local.set $var_count (call $ic0_env_var_count))
        (if (i32.ne (local.get $var_count) (i32.const 2))
          (then
            (call $trap (i32.const 0) (i32.const 0))
          )
        )

        ;; Copy first name to memory
        (local.set $index (i32.const 0))
        (local.set $name_size (call $env_var_name_size (local.get $index)))
        (call $env_var_name_copy
            (local.get $index)     ;; index
            (local.get $name_dst)  ;; dst
            (i32.const 0)          ;; offset
            (local.get $name_size) ;; (name) size
        )

        ;; Assert that the first name exists:
        (if (i32.ne (call $env_var_name_exists (local.get $name_dst) (local.get $name_size)) (i32.const 1))
          (then
            (call $trap (i32.const 0) (i32.const 0))
          )
        )

        ;; Copy first value to memory
        (local.set $value_size (call $env_var_value_size (local.get $name_dst) (local.get $name_size)))
        (call $env_var_value_copy
            (local.get $name_dst)   ;; name_src
            (local.get $name_size)  ;; name_size
            (local.get $output_dst) ;; dst
            (i32.const 0)           ;; offset
            (local.get $value_size) ;; (value) size
        )

        ;; Append first value to reply
        (call $msg_reply_data_append (local.get $output_dst) (local.get $value_size))

        ;; Copy second name to memory
        (local.set $index (i32.const 1))
        (local.set $name_size (call $env_var_name_size (local.get $index)))
        (call $env_var_name_copy
            (local.get $index)     ;; index
            (local.get $name_dst)  ;; dst
            (i32.const 0)          ;; offset
            (local.get $name_size) ;; (name) size
        )

        ;; Assert that the second name exists:
        (if (i32.ne (call $env_var_name_exists (local.get $name_dst) (local.get $name_size)) (i32.const 1))
          (then
            (call $trap (i32.const 0) (i32.const 0))
          )
        )

        ;; Copy second value to memory
        (local.set $value_size (call $env_var_value_size (local.get $name_dst) (local.get $name_size)))
        (call $env_var_value_copy
            (local.get $name_dst)   ;; name_src
            (local.get $name_size)  ;; name_size
            (local.get $output_dst) ;; dst
            (i32.const 0)           ;; offset
            (local.get $value_size) ;; (value) size
        )

        ;; Append second value to reply
        (call $msg_reply_data_append (local.get $output_dst) (local.get $value_size))

        ;; Finish the reply
        (call $msg_reply)
      )

      (memory (export "memory") 10)
)"#;

    // Add test environment variables
    let mut env_vars = std::collections::BTreeMap::new();
    env_vars.insert("TEST_VAR_1".to_string(), "Hello World".to_string());
    env_vars.insert("TEST_VAR_2".to_string(), "Test Value".to_string());

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_api_type(ApiType::update(
            UNIX_EPOCH,
            vec![],
            Cycles::zero(),
            PrincipalId::new_user_test_id(0),
            0.into(),
            None,
        ))
        .with_environment_variables(env_vars)
        .with_wat(wat)
        .build();
    let run_result = instance.run(FuncRef::Method(WasmMethod::Update("go".to_string())));
    let result = instance
        .store_data_mut()
        .system_api_mut()
        .unwrap()
        .take_execution_result(run_result.as_ref().err());

    assert_eq!(
        result,
        Ok(Some(WasmResult::Reply(b"Hello WorldTest Value".to_vec())))
    );
}

#[cfg(target_os = "linux")]
fn run_instance_and_check_stats(wat: &str, expected_os_pages: usize, expected_wasm_pages: usize) {
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_wat(wat)
        .with_api_type(ApiType::update(
            UNIX_EPOCH,
            vec![],
            Cycles::zero(),
            PrincipalId::new_user_test_id(0),
            0.into(),
            None,
        ))
        .build();

    instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    let stats = instance.get_stats();

    assert_eq!(
        stats.wasm_accessed_os_pages_count, expected_os_pages,
        "Expected exactly {} accessed OS pages, got {}",
        expected_os_pages, stats.wasm_accessed_os_pages_count
    );
    assert_eq!(
        stats.wasm_accessed_wasm_pages_count, expected_wasm_pages,
        "Expected exactly {} accessed Wasm pages, got {}",
        expected_wasm_pages, stats.wasm_accessed_wasm_pages_count
    );
}

#[cfg(target_os = "linux")]
#[test]
fn wasm_accessed_os_pages_count_deterministic_tracker() {
    const OS_PAGES_PER_WASM_PAGE: usize = WASM_PAGE_SIZE_IN_BYTES / ic_sys::PAGE_SIZE;

    // Access a single Wasm page - should report exactly 16 OS pages
    run_instance_and_check_stats(
        r#"
        (module
            (import "ic0" "msg_reply" (func $msg_reply))
            (memory (export "memory") 2)
            (func (export "canister_update test")
                ;; Read from offset 0 (first OS page of first Wasm page)
                (drop (i32.load (i32.const 0)))
                (call $msg_reply)
            )
        )"#,
        OS_PAGES_PER_WASM_PAGE,
        1,
    );

    // Access multiple locations within the same Wasm page
    // Should still report exactly 16 OS pages
    run_instance_and_check_stats(
        r#"
        (module
            (import "ic0" "msg_reply" (func $msg_reply))
            (memory (export "memory") 2)
            (func (export "canister_update test")
                ;; Multiple reads within first Wasm page
                (drop (i32.load (i32.const 0)))
                (drop (i32.load (i32.const 4096)))
                (drop (i32.load (i32.const 8192)))
                (drop (i32.load (i32.const 12288)))
                (call $msg_reply)
            )
        )"#,
        OS_PAGES_PER_WASM_PAGE,
        1,
    );

    // Access multiple OS pages with reads and writes in same Wasm page
    // Accessing beginning and end of Wasm page - still exactly 16 OS pages
    run_instance_and_check_stats(
        r#"
        (module
            (import "ic0" "msg_reply" (func $msg_reply))
            (memory (export "memory") 2)
            (func (export "canister_update test")
                ;; Read from first OS page (offset 0)
                (drop (i32.load (i32.const 100)))
                ;; Write to middle OS page (offset ~32KB)
                (i32.store (i32.const 32768) (i32.const 42))
                ;; Read from near end of Wasm page (offset ~60KB)
                (drop (i32.load (i32.const 61440)))
                (call $msg_reply)
            )
        )"#,
        OS_PAGES_PER_WASM_PAGE,
        1,
    );

    // Access multiple Wasm pages (3 Wasm pages = 3 * 16 = 48 OS pages)
    run_instance_and_check_stats(
        &format!(
            r#"
        (module
            (import "ic0" "msg_reply" (func $msg_reply))
            (memory (export "memory") 3)
            (func (export "canister_update test")
                ;; Access first Wasm page (offset 0)
                (drop (i32.load (i32.const 0)))
                ;; Access second Wasm page (offset 65536)
                (drop (i32.load (i32.const {})))
                ;; Access third Wasm page (offset 131072)
                (drop (i32.load (i32.const {})))
                (call $msg_reply)
            )
        )"#,
            WASM_PAGE_SIZE_IN_BYTES,
            2 * WASM_PAGE_SIZE_IN_BYTES
        ),
        3 * OS_PAGES_PER_WASM_PAGE,
        3,
    );

    // Verify both reads and writes are counted (2 Wasm pages = 32 OS pages)
    run_instance_and_check_stats(
        r#"
        (module
            (import "ic0" "msg_reply" (func $msg_reply))
            (memory (export "memory") 3)
            (func (export "canister_update test")
                ;; Read from first Wasm page
                (drop (i32.load (i32.const 100)))
                ;; Write to second Wasm page
                (i32.store (i32.const 65636) (i32.const 42))
                (call $msg_reply)
            )
        )"#,
        2 * OS_PAGES_PER_WASM_PAGE,
        2,
    );
}

#[cfg(target_os = "linux")]
fn run_wasm_and_get_instructions_used(
    wat: &str,
    page_overhead: NumInstructions,
) -> NumInstructions {
    let config = Config {
        page_overhead,
        ..Default::default()
    };
    let mut instance = WasmtimeInstanceBuilder::new()
        .with_config(config)
        .with_wat(wat)
        .with_api_type(ApiType::update(
            UNIX_EPOCH,
            vec![],
            Cycles::zero(),
            PrincipalId::new_user_test_id(0),
            0.into(),
            None,
        ))
        .build();

    let instruction_limit = DEFAULT_NUM_INSTRUCTIONS;
    instance.set_instruction_counter(instruction_limit.get() as i64);

    instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    let remaining = instance.instruction_counter() as u64;
    NumInstructions::from(instruction_limit.get() - remaining)
}

/// Asserts how many OS pages the memory tracker charges for while running
/// `wat`, by running it twice and diffing: once with a per-OS-page overhead of
/// zero (which isolates the rest of the message cost) and once with an overhead
/// of one instruction per OS page (so the difference is the page count).
#[cfg(target_os = "linux")]
fn assert_deterministic_charges_extra(
    wat: &str,
    expected_extra_instructions: u64,
    description: &str,
) {
    let uncharged = run_wasm_and_get_instructions_used(wat, NumInstructions::new(0));
    let charged = run_wasm_and_get_instructions_used(wat, NumInstructions::new(1));
    assert_eq!(
        charged.get() - uncharged.get(),
        expected_extra_instructions,
        "{}",
        description
    );
}

#[cfg(target_os = "linux")]
fn make_memory_access_wat(body: &str) -> String {
    format!(
        r#"
        (module
            (import "ic0" "msg_reply" (func $msg_reply))
            (memory (export "memory") 8)
            (func (export "canister_update test")
                {}
                (call $msg_reply)
            )
        )"#,
        body
    )
}

#[cfg(target_os = "linux")]
#[test]
fn deterministic_tracker_charges_for_accessed_pages() {
    const OS_PAGES_PER_WASM_PAGE: usize = WASM_PAGE_SIZE_IN_BYTES / ic_sys::PAGE_SIZE;

    // Single read - charges for 1 Wasm page accessed (16 OS pages)
    let wat = make_memory_access_wat("(drop (i32.load (i32.const 0)))");
    assert_deterministic_charges_extra(
        &wat,
        OS_PAGES_PER_WASM_PAGE as u64,
        &format!(
            "Expected {} extra instructions for accessing 1 Wasm page",
            OS_PAGES_PER_WASM_PAGE
        ),
    );
}

#[cfg(target_os = "linux")]
#[test]
fn deterministic_tracker_charges_for_dirty_pages() {
    const OS_PAGES_PER_WASM_PAGE: usize = WASM_PAGE_SIZE_IN_BYTES / ic_sys::PAGE_SIZE;

    // Single write - charges for access (16) + dirty (16) = 32 OS pages
    let wat = make_memory_access_wat("(i32.store (i32.const 100) (i32.const 42))");
    assert_deterministic_charges_extra(
        &wat,
        2 * OS_PAGES_PER_WASM_PAGE as u64,
        "Expected 32 extra instructions (16 for access + 16 for dirty)",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn deterministic_tracker_charges_for_multiple_pages() {
    const OS_PAGES_PER_WASM_PAGE: usize = WASM_PAGE_SIZE_IN_BYTES / ic_sys::PAGE_SIZE;

    // 2 reads + 1 write across 3 different Wasm pages
    let body = format!(
        r#"
                (drop (i32.load (i32.const 0)))
                (drop (i32.load (i32.const {})))
                (i32.store (i32.const {}) (i32.const 42))
        "#,
        WASM_PAGE_SIZE_IN_BYTES,
        2 * WASM_PAGE_SIZE_IN_BYTES
    );
    let wat = make_memory_access_wat(&body);

    // Charges: 3 pages accessed (48) + 1 page dirty (16) = 64 instructions
    assert_deterministic_charges_extra(
        &wat,
        4 * OS_PAGES_PER_WASM_PAGE as u64,
        "Expected 64 extra instructions (3 accesses + 1 dirty)",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn deterministic_tracker_no_extra_charge_for_same_page() {
    const OS_PAGES_PER_WASM_PAGE: usize = WASM_PAGE_SIZE_IN_BYTES / ic_sys::PAGE_SIZE;

    // Multiple accesses to the same Wasm page - should only charge once
    let wat = make_memory_access_wat(
        r#"
                (drop (i32.load (i32.const 100)))
                (drop (i32.load (i32.const 200)))
                (drop (i32.load (i32.const 300)))
        "#,
    );

    // Only charges once for accessing the same Wasm page (16 instructions)
    assert_deterministic_charges_extra(
        &wat,
        OS_PAGES_PER_WASM_PAGE as u64,
        "Expected 16 extra instructions for accessing same page multiple times",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn deterministic_tracker_charges_for_read_then_write_same_page() {
    const OS_PAGES_PER_WASM_PAGE: usize = WASM_PAGE_SIZE_IN_BYTES / ic_sys::PAGE_SIZE;

    // Read then write to the same Wasm page
    let wat = make_memory_access_wat(
        r#"
                (drop (i32.load (i32.const 100)))
                (i32.store (i32.const 200) (i32.const 42))
        "#,
    );

    // Charges: 1 page accessed (16) + 1 page dirty (16) = 32 instructions
    assert_deterministic_charges_extra(
        &wat,
        2 * OS_PAGES_PER_WASM_PAGE as u64,
        "Expected 32 extra instructions (read then write same page)",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn deterministic_tracker_charges_for_multiple_writes_same_page() {
    const OS_PAGES_PER_WASM_PAGE: usize = WASM_PAGE_SIZE_IN_BYTES / ic_sys::PAGE_SIZE;

    // Multiple writes to the same Wasm page - access once, dirty once
    let wat = make_memory_access_wat(
        r#"
                (i32.store (i32.const 100) (i32.const 1))
                (i32.store (i32.const 200) (i32.const 2))
                (i32.store (i32.const 300) (i32.const 3))
        "#,
    );

    // Charges: 1 page accessed (16) + 1 page dirty (16) = 32 instructions
    assert_deterministic_charges_extra(
        &wat,
        2 * OS_PAGES_PER_WASM_PAGE as u64,
        "Expected 32 extra instructions (multiple writes to same page)",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn deterministic_tracker_charges_for_sparse_page_access() {
    const OS_PAGES_PER_WASM_PAGE: usize = WASM_PAGE_SIZE_IN_BYTES / ic_sys::PAGE_SIZE;

    // Access pages 0, 2, 4, 6 (sparse pattern)
    let body = format!(
        r#"
                (drop (i32.load (i32.const 0)))
                (drop (i32.load (i32.const {})))
                (drop (i32.load (i32.const {})))
                (drop (i32.load (i32.const {})))
        "#,
        2 * WASM_PAGE_SIZE_IN_BYTES,
        4 * WASM_PAGE_SIZE_IN_BYTES,
        6 * WASM_PAGE_SIZE_IN_BYTES
    );
    let wat = make_memory_access_wat(&body);

    // Charges: 4 pages accessed = 64 instructions
    assert_deterministic_charges_extra(
        &wat,
        4 * OS_PAGES_PER_WASM_PAGE as u64,
        "Expected 64 extra instructions (4 sparse page accesses)",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn deterministic_tracker_charges_for_sequential_writes() {
    const OS_PAGES_PER_WASM_PAGE: usize = WASM_PAGE_SIZE_IN_BYTES / ic_sys::PAGE_SIZE;

    // Write to 5 sequential Wasm pages
    let body = format!(
        r#"
                (i32.store (i32.const 0) (i32.const 1))
                (i32.store (i32.const {}) (i32.const 2))
                (i32.store (i32.const {}) (i32.const 3))
                (i32.store (i32.const {}) (i32.const 4))
                (i32.store (i32.const {}) (i32.const 5))
        "#,
        WASM_PAGE_SIZE_IN_BYTES,
        2 * WASM_PAGE_SIZE_IN_BYTES,
        3 * WASM_PAGE_SIZE_IN_BYTES,
        4 * WASM_PAGE_SIZE_IN_BYTES
    );
    let wat = make_memory_access_wat(&body);

    // Charges: 5 pages accessed (80) + 5 pages dirty (80) = 160 instructions
    assert_deterministic_charges_extra(
        &wat,
        10 * OS_PAGES_PER_WASM_PAGE as u64,
        "Expected 160 extra instructions (5 pages accessed + 5 pages dirty)",
    );
}

#[cfg(target_os = "linux")]
#[test]
fn deterministic_tracker_charges_for_mixed_read_write_pattern() {
    const OS_PAGES_PER_WASM_PAGE: usize = WASM_PAGE_SIZE_IN_BYTES / ic_sys::PAGE_SIZE;

    // Mixed pattern: read page 0, write page 1, read page 2, write page 3
    let body = format!(
        r#"
                (drop (i32.load (i32.const 0)))
                (i32.store (i32.const {}) (i32.const 1))
                (drop (i32.load (i32.const {})))
                (i32.store (i32.const {}) (i32.const 2))
        "#,
        WASM_PAGE_SIZE_IN_BYTES,
        2 * WASM_PAGE_SIZE_IN_BYTES,
        3 * WASM_PAGE_SIZE_IN_BYTES
    );
    let wat = make_memory_access_wat(&body);

    // Charges: 4 pages accessed (64) + 2 pages dirty (32) = 96 instructions
    assert_deterministic_charges_extra(
        &wat,
        6 * OS_PAGES_PER_WASM_PAGE as u64,
        "Expected 96 extra instructions (4 accesses + 2 dirty)",
    );
}

// Verifies that instruction charging works correctly for pages accessed
// in memory that was grown at runtime via memory.grow.
#[cfg(target_os = "linux")]
#[test]
fn deterministic_tracker_charges_after_memory_grow() {
    const OS_PAGES_PER_WASM_PAGE: usize = WASM_PAGE_SIZE_IN_BYTES / ic_sys::PAGE_SIZE;

    // Start with 1 page, grow by 4, then write to a page in the grown region.
    let body = format!(
        r#"
                (drop (memory.grow (i32.const 4)))
                (i32.store (i32.const {}) (i32.const 42))
        "#,
        // Write to the 3rd Wasm page (inside the grown region).
        2 * WASM_PAGE_SIZE_IN_BYTES
    );
    let wat = format!(
        r#"
        (module
            (import "ic0" "msg_reply" (func $msg_reply))
            (memory (export "memory") 1)
            (func (export "canister_update test")
                {}
                (call $msg_reply)
            )
        )"#,
        body
    );

    // 1 page accessed + dirty in the grown region = 2 * OS_PAGES_PER_WASM_PAGE
    assert_deterministic_charges_extra(
        &wat,
        2 * OS_PAGES_PER_WASM_PAGE as u64,
        "Expected extra instructions for accessing a page in grown memory",
    );
}

// Verifies that the deterministic tracker's page charges can push the
// instruction counter below zero, leading to an out-of-instructions trap.
#[cfg(target_os = "linux")]
#[test]
fn deterministic_tracker_exhausts_instructions_on_page_faults() {
    // Access many pages with a very low instruction limit.
    // Each Wasm page access charges OS_PAGES_PER_WASM_PAGE instructions,
    // and each write additionally charges for dirty.
    let body = format!(
        r#"
                (i32.store (i32.const 0) (i32.const 1))
                (i32.store (i32.const {}) (i32.const 2))
                (i32.store (i32.const {}) (i32.const 3))
                (i32.store (i32.const {}) (i32.const 4))
                (i32.store (i32.const {}) (i32.const 5))
                (i32.store (i32.const {}) (i32.const 6))
                (i32.store (i32.const {}) (i32.const 7))
                (i32.store (i32.const {}) (i32.const 8))
        "#,
        WASM_PAGE_SIZE_IN_BYTES,
        2 * WASM_PAGE_SIZE_IN_BYTES,
        3 * WASM_PAGE_SIZE_IN_BYTES,
        4 * WASM_PAGE_SIZE_IN_BYTES,
        5 * WASM_PAGE_SIZE_IN_BYTES,
        6 * WASM_PAGE_SIZE_IN_BYTES,
        7 * WASM_PAGE_SIZE_IN_BYTES,
    );
    let wat = format!(
        r#"
        (module
            (import "ic0" "msg_reply" (func $msg_reply))
            (memory (export "memory") 8)
            (func (export "canister_update test")
                {}
                (call $msg_reply)
            )
        )"#,
        body
    );

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_wat(&wat)
        .with_api_type(ApiType::update(
            UNIX_EPOCH,
            vec![],
            Cycles::zero(),
            PrincipalId::new_user_test_id(0),
            0.into(),
            None,
        ))
        .build();

    // Set a very low instruction limit: just enough for a few page faults
    // but not enough for all 8 writes (each needing access + dirty charges).
    // 8 pages * 2 (access + dirty) * 16 OS pages = 256 instructions just for
    // page charges, plus the Wasm instructions themselves.
    // Set the limit low enough that page charges exhaust it.
    instance.set_instruction_counter(10);

    let result = instance.run(FuncRef::Method(WasmMethod::Update("test".to_string())));
    // The execution should fail with an out-of-instructions error.
    assert_matches!(result, Err(HypervisorError::InstructionLimitExceeded(_)));
}

// An i32.load at offset WASM_PAGE_SIZE - 3 reads 4 bytes spanning two Wasm
// pages. Verifies that both pages are charged.
#[cfg(target_os = "linux")]
#[test]
fn deterministic_tracker_charges_for_cross_page_access() {
    const OS_PAGES_PER_WASM_PAGE: usize = WASM_PAGE_SIZE_IN_BYTES / ic_sys::PAGE_SIZE;

    // i32.load at the last byte of Wasm page 0 that crosses into page 1.
    let body = format!(
        "(drop (i32.load (i32.const {})))",
        WASM_PAGE_SIZE_IN_BYTES - 3
    );
    let wat = make_memory_access_wat(&body);

    // Should charge for 2 Wasm pages accessed (the load spans the boundary).
    assert_deterministic_charges_extra(
        &wat,
        2 * OS_PAGES_PER_WASM_PAGE as u64,
        "Expected extra instructions for 2 pages due to cross-boundary access",
    );
}

// Checks that dirty page and accessed page counts in InstanceStats
// match the expected values for specific access patterns.
#[cfg(target_os = "linux")]
#[test]
fn deterministic_tracker_reports_correct_page_stats() {
    const OS_PAGES_PER_WASM_PAGE: usize = WASM_PAGE_SIZE_IN_BYTES / ic_sys::PAGE_SIZE;

    // Read page 0, write page 1, write page 2
    let body = format!(
        r#"
                (drop (i32.load (i32.const 0)))
                (i32.store (i32.const {}) (i32.const 1))
                (i32.store (i32.const {}) (i32.const 2))
        "#,
        WASM_PAGE_SIZE_IN_BYTES,
        2 * WASM_PAGE_SIZE_IN_BYTES
    );
    let wat = make_memory_access_wat(&body);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_wat(&wat)
        .with_api_type(ApiType::update(
            UNIX_EPOCH,
            vec![],
            Cycles::zero(),
            PrincipalId::new_user_test_id(0),
            0.into(),
            None,
        ))
        .build();

    instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    let stats = instance.get_stats();

    // 3 Wasm pages accessed
    assert_eq!(
        stats.wasm_accessed_wasm_pages_count, 3,
        "Expected 3 Wasm pages accessed (pages 0, 1, 2)"
    );
    assert_eq!(
        stats.wasm_accessed_os_pages_count,
        3 * OS_PAGES_PER_WASM_PAGE,
        "Expected {} OS pages accessed",
        3 * OS_PAGES_PER_WASM_PAGE
    );

    // 2 Wasm pages dirty (pages 1 and 2 were written)
    assert_eq!(
        stats.wasm_dirty_wasm_pages_count, 2,
        "Expected 2 Wasm pages dirty (pages 1 and 2)"
    );
    assert_eq!(
        stats.wasm_dirty_os_pages_count,
        2 * OS_PAGES_PER_WASM_PAGE,
        "Expected {} OS dirty pages",
        2 * OS_PAGES_PER_WASM_PAGE
    );
}

#[cfg(target_os = "linux")]
#[test]
fn deterministic_tracker_reports_zero_dirty_pages_for_reads() {
    const OS_PAGES_PER_WASM_PAGE: usize = WASM_PAGE_SIZE_IN_BYTES / ic_sys::PAGE_SIZE;

    let body = format!(
        r#"
                (drop (i32.load (i32.const 0)))
                (drop (i32.load (i32.const {})))
        "#,
        WASM_PAGE_SIZE_IN_BYTES
    );
    let wat = make_memory_access_wat(&body);

    let mut instance = WasmtimeInstanceBuilder::new()
        .with_wat(&wat)
        .with_api_type(ApiType::update(
            UNIX_EPOCH,
            vec![],
            Cycles::zero(),
            PrincipalId::new_user_test_id(0),
            0.into(),
            None,
        ))
        .build();

    instance
        .run(FuncRef::Method(WasmMethod::Update("test".to_string())))
        .unwrap();

    let stats = instance.get_stats();

    assert_eq!(
        stats.wasm_accessed_wasm_pages_count, 2,
        "Expected 2 Wasm pages accessed"
    );
    assert_eq!(
        stats.wasm_accessed_os_pages_count,
        2 * OS_PAGES_PER_WASM_PAGE,
        "Expected {} OS pages accessed",
        2 * OS_PAGES_PER_WASM_PAGE
    );
    assert_eq!(
        stats.wasm_dirty_wasm_pages_count, 0,
        "Expected 0 dirty Wasm pages for read-only access"
    );
    assert_eq!(
        stats.wasm_dirty_os_pages_count, 0,
        "Expected 0 dirty OS pages for read-only access"
    );
}
