use assert_matches::assert_matches;
use candid::Encode;
use canister_test::CanisterInstallMode;
use ic_base_types::PrincipalId;
use ic_config::{
    execution_environment::{Config as HypervisorConfig, DEFAULT_WASM_MEMORY_LIMIT},
    flag_status::FlagStatus,
    subnet_config::{CyclesAccountManagerConfig, SubnetConfig},
};
use ic_crypto_tree_hash::{MixedHashTree, Path as LabeledTreePath, sparse_labeled_tree_from_paths};
use ic_cycles_account_manager::CyclesAccountManager;
use ic_embedders::wasmtime_embedder::system_api::MAX_CALL_TIMEOUT_SECONDS;
use ic_error_types::RejectCode;
use ic_execution_environment::units::{GIB, MIB};
use ic_interfaces_state_manager::StateReader;
use ic_management_canister_types_private::{
    BoundedHttpHeaders, CanisterHttpRequestArgs, CanisterHttpResponsePayload, CanisterIdRecord,
    CanisterInstallModeV2, CanisterMetadataRequest, CanisterMetadataResponse, CanisterMetricsArgs,
    CanisterSettingsArgs, CanisterSettingsArgsBuilder, CanisterStatusResultV2, CreateCanisterArgs,
    DerivationPath, EcdsaKeyId, EmptyBlob, FlexibleCanisterHttpRequestArgs,
    FlexibleHttpRequestResult, HttpMethod, IC_00, InstallCodeArgsV2, ListCanistersResponse,
    LoadCanisterSnapshotArgs, MasterPublicKeyId, Method, Payload, ReplicationCounts,
    SignWithECDSAArgs, SubnetMetricsArgs, SubnetMetricsResponse, TakeCanisterSnapshotArgs,
    UpdateSettingsArgs,
};
use ic_registry_proto_data_provider::ProtoRegistryDataProvider;
use ic_registry_resource_limits::ResourceLimits;
use ic_registry_routing_table::{RoutingTable, routing_table_insert_subnet};
use ic_registry_subnet_type::SubnetType;
use ic_replicated_state::ExecutionTask;
use ic_replicated_state::canister_state::DEFAULT_QUEUE_CAPACITY;
use ic_replicated_state::canister_state::NextExecution;
use ic_replicated_state::canister_state::execution_state::WasmExecutionMode;
use ic_state_machine_tests::{
    ErrorCode, StateMachine, StateMachineBuilder, StateMachineConfig, Subnets, UserError,
    add_global_registry_records, add_initial_registry_records,
};
use ic_test_utilities_execution_environment::{get_reject, get_reply};
use ic_test_utilities_metrics::{
    fetch_gauge, fetch_histogram_vec_stats, fetch_int_counter, labels,
};
use ic_test_utilities_types::ids::user_test_id;
use ic_types::canister_http::{
    CanisterHttpPaymentReceipt, CanisterHttpResponseContent, Replication,
};
use ic_types::ingress::{IngressState, IngressStatus};
use ic_types::messages::{CanisterMessage, CanisterMessageOrTask, MessageId};
use ic_types::{
    CanisterId, CryptoHashOfPartialState, MAX_STABLE_MEMORY_IN_BYTES, NumBytes, NumInstructions,
    SubnetId, Time, ingress::WasmResult, messages::NO_DEADLINE,
};
use ic_types_cycles::{CanisterCyclesCostSchedule, Cycles, CyclesUseCase, NominalCycles};
use ic_universal_canister::{
    UNIVERSAL_CANISTER_NO_HEARTBEAT_WASM, UNIVERSAL_CANISTER_WASM, call_args, wasm,
};
use more_asserts::{assert_ge, assert_gt, assert_le, assert_lt};
use std::{
    collections::BTreeMap,
    convert::TryInto,
    str::FromStr,
    sync::{Arc, RwLock, Weak},
    time::Duration,
};

/// One billion for better cycles readability.
const B: u128 = 1e9 as u128;

/// One trillion for better cycles readability.
const T: u128 = 1e12 as u128;

/// Initial cycles balance for canisters, should be big enough for a regular test.
const INITIAL_CYCLES_BALANCE: Cycles = Cycles::new(100 * T);

/// This is a canister that keeps a counter on the heap and exposes various test
/// methods. Exposed methods:
///  * "inc"       increment the counter
///  * "read"      read the counter value
///  * "persist"   copy the counter value to stable memory
///  * "load"      restore the counter value from stable memory
///  * "copy_to"   copy the counter value to the specified address on the heap
///  * "read_at"   read a 32-bit integer at the specified address on the heap
///  * "grow_page" grow stable memory by 1 page
///  * "grow_mem"  grow memory by the current counter value
const TEST_CANISTER: &str = r#"
(module
    (import "ic0" "msg_arg_data_copy"
    (func $msg_arg_data_copy (param $dst i32) (param $offset i32) (param $size i32)))
    (import "ic0" "msg_reply" (func $msg_reply))
    (import "ic0" "msg_reply_data_append"
    (func $msg_reply_data_append (param i32 i32)))
    (import "ic0" "stable_grow" (func $stable_grow (param i32) (result i32)))
    (import "ic0" "stable_read"
    (func $stable_read (param $dst i32) (param $offset i32) (param $size i32)))
    (import "ic0" "stable_write"
    (func $stable_write (param $offset i32) (param $src i32) (param $size i32)))

    (func $inc

    ;; load the old counter value, increment, and store it back
    (i32.store

        ;; store at the beginning of the heap
        (i32.const 0) ;; store at the beginning of the heap

        ;; increment heap[0]
        (i32.add

        ;; the old value at heap[0]
        (i32.load (i32.const 0))

        ;; "1"
        (i32.const 1)
        )
    )
    (call $msg_reply_data_append (i32.const 0) (i32.const 0))
    (call $msg_reply)
    )

    (func $read
    ;; now we copied the counter address into heap[0]
    (call $msg_reply_data_append
        (i32.const 0) ;; the counter address from heap[0]
        (i32.const 4) ;; length
    )
    (call $msg_reply)
    )

    (func $copy_to
    (call $msg_arg_data_copy (i32.const 4) (i32.const 0) (i32.const 4))
    (i32.store (i32.load (i32.const 4)) (i32.load (i32.const 0)))
    (call $msg_reply)
    )

    (func $read_at
    (call $msg_arg_data_copy (i32.const 4) (i32.const 0) (i32.const 4))
    (call $msg_reply_data_append (i32.load (i32.const 4)) (i32.const 4))
    (call $msg_reply)
    )

    (func $grow_page
    (drop (call $stable_grow (i32.const 1)))
    (call $msg_reply)
    )

    (func $grow_mem
    (call $msg_arg_data_copy (i32.const 4) (i32.const 0) (i32.const 4))
    (i32.store (i32.const 4)
        (memory.grow (i32.load (i32.const 4))))
    (call $msg_reply_data_append (i32.const 4) (i32.const 4))
    (call $msg_reply)
    )

    (func $persist
    (call $stable_write
        (i32.const 0) ;; offset
        (i32.const 0) ;; src
        (i32.const 4) ;; length
    )
    (call $msg_reply)
    )

    (func $load
    (call $stable_read
        (i32.const 0) ;; dst
        (i32.const 0) ;; offset
        (i32.const 4) ;; length
    )
    (call $msg_reply)
    )

    (memory $memory 1)
    (export "memory" (memory $memory))
    (export "canister_query read" (func $read))
    (export "canister_query read_at" (func $read_at))
    (export "canister_update inc" (func $inc))
    (export "canister_update persist" (func $persist))
    (export "canister_update load" (func $load))
    (export "canister_update copy_to" (func $copy_to))
    (export "canister_update grow_page" (func $grow_page))
    (export "canister_update grow_mem" (func $grow_mem))
)"#;

const WASM_PAGE_SIZE_IN_BYTES: u64 = 64 * 1024; // 64KiB

/// Converts an integer into the representation expected by the TEST_CANISTER
/// canister.
fn from_int(n: i32) -> Vec<u8> {
    n.to_le_bytes().to_vec()
}

/// Converts a reply of the TEST_CANISTER canister into an integer.
fn to_int(v: Vec<u8>) -> i32 {
    i32::from_le_bytes(v.try_into().unwrap())
}

/// Creates a canister with cycles.
fn create_canister_with_cycles(
    env: &StateMachine,
    module: Vec<u8>,
    settings: Option<CanisterSettingsArgs>,
    cycles: Cycles,
) -> CanisterId {
    env.install_canister_with_cycles(module, vec![], settings, cycles)
        .unwrap()
}

/// Creates universal canister with cycles.
fn create_universal_canister_with_cycles(
    env: &StateMachine,
    settings: Option<CanisterSettingsArgs>,
    cycles: Cycles,
) -> CanisterId {
    create_canister_with_cycles(env, UNIVERSAL_CANISTER_WASM.to_vec(), settings, cycles)
}

/// The test checks that the canister heap is discarded on code
/// re-install, and that the heap stays discarded after a checkpoint
/// recovery. It's a common bug in execution to reset the heap in
/// memory, but not on disk, which results in corrupted checkpoints.
#[test]
fn test_canister_reinstall_restart() {
    let env = StateMachine::new();
    env.set_checkpoints_enabled(true);

    let canister_id = env.install_canister_wat(TEST_CANISTER, vec![], None);
    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 0);

    env.execute_ingress(canister_id, "inc", vec![]).unwrap();
    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 1);

    env.reinstall_canister_wat(canister_id, TEST_CANISTER, vec![]);
    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 0);

    let env = env.restart_node();

    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 0);
}

// The test checks that canisters cannot be called after unistall_code
// and it stays so after restart.
#[test]
fn test_canister_uninstall_restart() {
    let env = StateMachine::new();
    env.set_checkpoints_enabled(true);

    let canister_id = env.install_canister_wat(TEST_CANISTER, vec![], None);
    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 0);

    env.uninstall_code(canister_id).unwrap();
    assert_eq!(
        env.query(canister_id, "read", vec![]).unwrap_err().code(),
        ErrorCode::CanisterWasmModuleNotFound
    );

    let env = env.restart_node();

    assert_eq!(
        env.query(canister_id, "read", vec![]).unwrap_err().code(),
        ErrorCode::CanisterWasmModuleNotFound
    );
}

#[test]
fn query_nonexisting_canister() {
    let env = StateMachine::new();
    env.tick(); // needed to create a certified state

    let canister_id = CanisterId::from_u64(0);
    assert_eq!(
        env.query(canister_id, "read", vec![]).unwrap_err().code(),
        ErrorCode::CanisterNotFound
    );
}

/// Same test as above, but checks the upgrade path when no upgrade
/// hooks are present instead of the re-install path.
#[test]
fn test_canister_upgrade_restart() {
    let env = StateMachine::new();
    env.set_checkpoints_enabled(true);

    let canister_id = env.install_canister_wat(TEST_CANISTER, vec![], None);
    env.execute_ingress(canister_id, "inc", vec![]).unwrap();
    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 1);

    env.upgrade_canister_wat(canister_id, TEST_CANISTER, vec![]);
    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    // there is no upgrade hooks in the canister, so the state must be wiped out.
    assert_eq!(to_int(val), 0);

    let env = env.restart_node();

    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 0);
}

/// Tests that if you delete a canister, it stays deleted after a restart
#[test]
fn test_canister_delete_restart() {
    let env = StateMachine::new();
    env.set_checkpoints_enabled(true);

    let canister_id = env.install_canister_wat(TEST_CANISTER, vec![], None);
    env.execute_ingress(canister_id, "inc", vec![]).unwrap();
    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 1);

    let env = env.restart_node();

    env.execute_ingress(canister_id, "inc", vec![]).unwrap();
    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 2);

    let env = env.restart_node();

    env.stop_canister(canister_id).unwrap();
    env.delete_canister(canister_id).unwrap();

    assert_eq!(
        env.execute_ingress(canister_id, "inc", vec![])
            .unwrap_err()
            .code(),
        ErrorCode::CanisterNotFound
    );

    let env = env.restart_node();

    assert_eq!(
        env.execute_ingress(canister_id, "inc", vec![])
            .unwrap_err()
            .code(),
        ErrorCode::CanisterNotFound
    );
}

/// The test checks that the canister stable memory is discarded on code
/// re-install, and that the stable memory stays discarded after a checkpoint
/// recovery. It's a common bug in execution to reset a page map in memory, but
/// not on disk, which results in corrupted checkpoints.
#[test]
fn test_canister_stable_memory_reinstall_restart() {
    let env = StateMachine::new();
    env.set_checkpoints_enabled(true);

    let canister_id = env.install_canister_wat(TEST_CANISTER, vec![], None);
    env.execute_ingress(canister_id, "inc", vec![]).unwrap();
    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 1);

    env.execute_ingress(canister_id, "grow_page", vec![])
        .unwrap();
    env.execute_ingress(canister_id, "persist", vec![]).unwrap();
    env.execute_ingress(canister_id, "inc", vec![]).unwrap();
    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 2);

    env.execute_ingress(canister_id, "load", vec![]).unwrap();
    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 1);

    env.reinstall_canister_wat(canister_id, TEST_CANISTER, vec![]);

    let env = env.restart_node();

    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 0);

    env.execute_ingress(canister_id, "grow_page", vec![])
        .unwrap();
    env.execute_ingress(canister_id, "load", vec![]).unwrap();

    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 0);
}

/// Same test as above, but checks the upgrade path when no upgrade
/// hooks are present instead of the re-install path.
#[test]
fn test_canister_stable_memory_upgrade_restart() {
    let env = StateMachine::new();
    env.set_checkpoints_enabled(true);

    let canister_id = env.install_canister_wat(TEST_CANISTER, vec![], None);
    env.execute_ingress(canister_id, "inc", vec![]).unwrap();
    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 1);

    env.execute_ingress(canister_id, "grow_page", vec![])
        .unwrap();
    env.execute_ingress(canister_id, "persist", vec![]).unwrap();

    env.upgrade_canister_wat(canister_id, TEST_CANISTER, vec![]);

    let env = env.restart_node();

    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    // there is no upgrade hooks in the canister, so the state must be wiped out.
    assert_eq!(to_int(val), 0);

    env.execute_ingress(canister_id, "load", vec![]).unwrap();

    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 1);
}

/// Verifies that, if a canister runs out of cycles and is automatically
/// uninstalled by the system, then making a checkpoint doesn't crash.
/// This was a bug in the past that caused ICSUP-2400.
#[test]
fn test_canister_out_of_cycles() {
    // Start a node with a config where all computation/storage is free.
    let mut subnet_config = SubnetConfig::new(SubnetType::System);
    let env = StateMachine::new_with_config(StateMachineConfig::new(
        subnet_config.clone(),
        HypervisorConfig::default(),
    ));
    env.set_checkpoints_enabled(true);

    let now = std::time::SystemTime::now();
    env.set_time(now);

    // Install a canister. By default, it has zero cycles.
    // Note that a compute allocation is assigned.
    let canister_id = env.install_canister_wat(
        TEST_CANISTER,
        vec![],
        Some(
            CanisterSettingsArgsBuilder::new()
                .with_compute_allocation(1)
                .build(),
        ),
    );

    // Since all computation/storage is free, calling an update method should
    // succeed.
    env.execute_ingress(canister_id, "inc", vec![]).unwrap();

    // Modify the config so that compute allocations are charged for.
    subnet_config
        .cycles_account_manager_config
        .compute_percent_allocated_per_second_fee = Cycles::new(1);

    // Restart the node to pick up the new node configuration.
    let env = env.restart_node_with_config(StateMachineConfig::new(
        subnet_config,
        HypervisorConfig::default(),
    ));

    // Install a new wasm to trigger making a new checkpoint.
    env.install_canister_wat(TEST_CANISTER, vec![], None);

    // We don't charge for allocation periodically, we advance the state machine
    // time to trigger allocation charging.
    let now = now
        + 2 * CyclesAccountManagerConfig::application_subnet().duration_between_allocation_charges;
    env.set_time(now);
    env.tick();

    // Verify the original canister still exists (but with an empty wasm module).
    assert_eq!(
        env.execute_ingress(canister_id, "inc", vec![])
            .unwrap_err()
            .code(),
        ErrorCode::CanisterWasmModuleNotFound
    );
}

#[test]
fn canister_has_zero_balance_when_uninstalled_due_to_low_cycles() {
    let subnet_config = SubnetConfig::new(SubnetType::Application);
    let compute_percent_allocated_per_second_fee = subnet_config
        .cycles_account_manager_config
        .compute_percent_allocated_per_second_fee;

    let env = StateMachine::new_with_config(StateMachineConfig::new(
        subnet_config,
        HypervisorConfig::default(),
    ));

    let now = std::time::SystemTime::now();
    env.set_time(now);

    // Install the canister.
    let canister_id = create_universal_canister_with_cycles(
        &env,
        Some(
            CanisterSettingsArgsBuilder::new()
                .with_compute_allocation(1)
                .build(),
        ),
        INITIAL_CYCLES_BALANCE,
    );

    // We don't charge for allocation periodically, we advance the state machine
    // time to trigger allocation charging. The canister should get uninstalled
    // since we simulate that enough time has passed to not be able to pay for
    // its compute allocation.
    let seconds_to_burn_balance = env.cycle_balance(canister_id) as u64
        / compute_percent_allocated_per_second_fee.get() as u64;
    env.advance_time(Duration::from_secs(seconds_to_burn_balance + 1));
    // Checkpoint round, to force charging for storage.
    env.checkpointed_tick();

    // Verify the original canister still exists but it's uninstalled and has a
    // zero cycle balance.
    assert_eq!(env.cycle_balance(canister_id), 0);
    assert_eq!(env.num_canisters_uninstalled_out_of_cycles(), 1);

    // Advance the statem machine time a bit more and confirm the canister is
    // still uninstalled.
    env.advance_time(
        2 * CyclesAccountManagerConfig::application_subnet().duration_between_allocation_charges,
    );
    env.tick();

    // Verify the original canister still exists but it's uninstalled and has a
    // zero cycle balance.
    assert_eq!(env.cycle_balance(canister_id), 0);
    assert_eq!(env.num_canisters_uninstalled_out_of_cycles(), 1);
}

/// Verifies that incremental manifest computation correctly handles memory
/// grow and shrink.
#[test]
fn test_manifest_computation_memory_grow() {
    let env = StateMachine::new();
    env.set_checkpoints_enabled(true);

    let canister_id = env.install_canister_wat(TEST_CANISTER, vec![], None);
    let state_hash_1 = env.await_state_hash();

    let val = env
        .execute_ingress(canister_id, "grow_mem", from_int(200))
        .unwrap()
        .bytes();
    assert_eq!(to_int(val), 1);

    let state_hash_2 = env.await_state_hash();
    assert_ne!(state_hash_1, state_hash_2);

    env.reinstall_canister_wat(canister_id, TEST_CANISTER, vec![]);
    let state_hash_3 = env.await_state_hash();
    assert_ne!(state_hash_2, state_hash_3);
}

/// Verifies that incremental manifest computation correctly handles heap file
/// size changes.
#[test]
fn test_manifest_computation_memory_expand() {
    let env = StateMachine::new();
    env.set_checkpoints_enabled(true);

    let canister_id = env.install_canister_wat(TEST_CANISTER, vec![], None);
    env.execute_ingress(canister_id, "inc", vec![]).unwrap();

    let state_hash_1 = env.await_state_hash();

    // Grow the memory to ~6.4MiB
    let val = env
        .execute_ingress(canister_id, "grow_mem", from_int(100))
        .unwrap()
        .bytes();
    assert_eq!(to_int(val), 1);

    let state_hash_2 = env.await_state_hash();
    assert_ne!(state_hash_1, state_hash_2);

    // Increase the size of the heap file by dirting a page.
    env.execute_ingress(canister_id, "copy_to", from_int(2_000_000))
        .unwrap();

    let val = env
        .query(canister_id, "read_at", from_int(2_000_000))
        .unwrap()
        .bytes();
    assert_eq!(1, to_int(val));

    let state_hash_3 = env.await_state_hash();
    assert_ne!(state_hash_2, state_hash_3);
}

/// Verifies that the state machine can install gzip-compressed canister
/// modules.
#[test]
fn compressed_canisters_support() {
    let env = StateMachine::new();
    env.set_checkpoints_enabled(true);

    let test_canister_wasm = wat::parse_str(TEST_CANISTER).expect("invalid WAT");
    let compressed_wasm = {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::copy(&mut &test_canister_wasm[..], &mut encoder).unwrap();
        encoder.finish().unwrap()
    };
    let compressed_hash = ic_crypto_sha2::Sha256::hash(&compressed_wasm);

    let canister_id = env.install_canister(compressed_wasm, vec![], None).unwrap();

    assert_eq!(env.module_hash(canister_id), Some(compressed_hash));
    let env = env.restart_node();
    assert_eq!(env.module_hash(canister_id), Some(compressed_hash));

    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 0);

    env.execute_ingress(canister_id, "inc", vec![]).unwrap();
    let val = env.query(canister_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 1);
}

#[test]
fn test_state_machine_consumes_instructions() {
    let env = StateMachine::new();

    assert_eq!(env.instructions_consumed(), 0.0);

    let canister_id = env.install_canister_wat(TEST_CANISTER, vec![], None);
    env.execute_ingress(canister_id, "inc", vec![]).unwrap();

    let consumed = env.instructions_consumed();
    assert_le!(
        1000.0,
        consumed,
        "Expected the state machine to consume at least 1000 instructions, got {:?}",
        consumed
    );
}

#[test]
fn test_set_stable_memory() {
    let env = StateMachine::new();
    env.set_checkpoints_enabled(true);

    let from_id = env.install_canister_wat(TEST_CANISTER, vec![], None);

    env.execute_ingress(from_id, "inc", vec![]).unwrap();
    let val = env.query(from_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 1);

    env.execute_ingress(from_id, "grow_page", vec![]).unwrap();
    env.execute_ingress(from_id, "persist", vec![]).unwrap();

    let memory = env.stable_memory(from_id);
    assert_eq!(memory.len(), 65536);

    let to_id = env.install_canister_wat(TEST_CANISTER, vec![], None);
    env.set_stable_memory(to_id, &memory);

    env.execute_ingress(to_id, "load", vec![]).unwrap();
    let val = env.query(to_id, "read", vec![]).unwrap().bytes();
    assert_eq!(to_int(val), 1);

    let to_memory = env.stable_memory(to_id);
    assert_eq!(memory, to_memory);
}

#[test]
fn can_query_cycle_balance_and_top_up_canisters() {
    let env = StateMachine::new();
    env.set_checkpoints_enabled(true);

    let canister_id = env.install_canister_wat(
        r#"
            (module
              (import "ic0" "msg_reply" (func $msg_reply))
              (import "ic0" "msg_reply_data_append"
                (func $msg_reply_data_append (param i32 i32)))
              (import "ic0" "canister_cycle_balance"
                (func $cycle_balance (result i64)))


              (func $balance
                (i64.store
                  (i32.const 0)
                  (call $cycle_balance))
                (call $msg_reply_data_append (i32.const 0) (i32.const 8))
                (call $msg_reply))


              (memory $memory 1)
              (export "memory" (memory $memory))
              (export "canister_query cycle_balance" (func $balance)))
    "#,
        vec![],
        None,
    );

    assert_eq!(0_u128, env.cycle_balance(canister_id));
    assert_eq!(
        &0_u64.to_le_bytes()[..],
        &env.query(canister_id, "cycle_balance", vec![])
            .unwrap()
            .bytes()[..]
    );

    const AMOUNT: u128 = 1_000_000_u128;

    assert_eq!(AMOUNT, env.add_cycles(canister_id, AMOUNT));

    assert_eq!(AMOUNT, env.cycle_balance(canister_id));
    assert_eq!(
        &(AMOUNT as u64).to_le_bytes()[..],
        &env.query(canister_id, "cycle_balance", vec![])
            .unwrap()
            .bytes()[..]
    );
}

#[test]
fn exceeding_memory_capacity_fails_when_memory_allocation_changes() {
    let subnet_config = SubnetConfig::new(SubnetType::Application);
    let env = StateMachine::new_with_config(StateMachineConfig::new(
        subnet_config,
        HypervisorConfig {
            subnet_memory_capacity: NumBytes::from(81 * MIB),
            subnet_memory_reservation: NumBytes::from(MIB),
            ..Default::default()
        },
    ));
    env.set_checkpoints_enabled(true);

    let now = std::time::SystemTime::now();
    env.set_time(now);

    // There are 4 cores by default so the subnet available memory is 80 / 4 = 20 MiB.
    // Set the memory to 20MiB + 1. Should fail.
    let res = env
        .create_canister_with_cycles_impl(
            None,
            INITIAL_CYCLES_BALANCE,
            Some(
                CanisterSettingsArgsBuilder::new()
                    .with_memory_allocation(20_u64 * MIB + 1)
                    .build(),
            ),
        )
        .unwrap_err();
    assert_eq!(res.code(), ErrorCode::SubnetOversubscribed);

    // There are 4 cores by default so the subnet available memory is 80 / 4 = 20 MiB.
    // Set the memory to exactly 20MiB. Should succeed.
    env.create_canister_with_cycles_impl(
        None,
        INITIAL_CYCLES_BALANCE,
        Some(
            CanisterSettingsArgsBuilder::new()
                .with_memory_allocation(20_u64 * MIB)
                .build(),
        ),
    )
    .unwrap();
}

/// Regression test for the subnet available memory being handed out twice
/// within an execution round.
///
/// The memory consumed by an inner round iteration's parallel execution threads
/// is never subtracted from `SchedulerRoundLimits::subnet_available_memory`; it
/// is recomputed from the state at the beginning of the next iteration instead.
/// That recomputation used to happen only after the subnet messages of the next
/// iteration had already been drained, so those subnet messages still saw the
/// subnet available memory as it was *before* the canister executions of the
/// previous iteration and could allocate the very same memory a second time.
///
/// The scenario below uses the production configuration of an application
/// subnet and production APIs only:
///
///  1. One canister is given a long-running (DTS) message, so that it has a
///     paused execution at the beginning of the round below.
///  2. In that round, an `update_settings` message for that canister cannot be
///     executed in the first inner round iteration (subnet messages are never
///     executed against a canister with a paused execution), so it is deferred.
///  3. Still in the first iteration, every execution thread runs one canister
///     growing its stable memory by as much as the thread is allowed to, which
///     exhausts the subnet available memory.
///  4. In the second iteration, `update_settings` is executed. It must observe
///     that the subnet memory is exhausted and fail, rather than hand out the
///     subnet available memory of the first iteration a second time.
#[test]
fn subnet_memory_is_not_handed_out_twice_across_inner_round_iterations() {
    /// The size of a Wasm (and hence stable memory) page.
    const PAGE_SIZE: u64 = 64 * 1024;
    /// Room left in every thread's share of the subnet available memory for the
    /// memory that a canister uses on top of its stable memory.
    const SLACK: u64 = 16 * MIB;
    /// Enough cycles to cover the freezing threshold and the storage
    /// reservation of a canister holding hundreds of GiB of memory.
    const CYCLES_BALANCE: Cycles = Cycles::new(1_000_000 * T);

    let subnet_config = SubnetConfig::new(SubnetType::Application);
    let scheduler_cores = subnet_config.scheduler_config.scheduler_cores as u64;
    // A message that needs more than one but less than two slices: it is paused
    // at the end of the round in which it starts and completes in the next one.
    let slice_instructions = subnet_config.scheduler_config.max_instructions_per_slice;
    let long_message_instructions = slice_instructions + slice_instructions / 2;
    let hypervisor_config = HypervisorConfig::default();
    let subnet_memory_capacity = hypervisor_config.subnet_memory_capacity.get();
    let subnet_memory_reservation = hypervisor_config.subnet_memory_reservation.get();
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            subnet_config,
            hypervisor_config,
        )))
        .with_subnet_type(SubnetType::Application)
        .build();

    // A canister holding hundreds of GiB of memory has to reserve a lot of
    // cycles for that storage, way beyond the default reserved cycles limit.
    let settings = CanisterSettingsArgsBuilder::new()
        .with_reserved_cycles_limit(CYCLES_BALANCE.get())
        .build();
    // One canister per execution thread.
    let canisters: Vec<CanisterId> = (0..scheduler_cores)
        .map(|_| {
            create_universal_canister_with_cycles(&env, Some(settings.clone()), CYCLES_BALANCE)
        })
        .collect();

    // The subnet available memory that each execution thread sees in the round
    // that grows the canisters' stable memory below.
    let memory_taken_before = env.get_latest_state().memory_taken().execution().get();
    let available_memory_per_core =
        (subnet_memory_capacity - subnet_memory_reservation - memory_taken_before)
            / scheduler_cores;
    // Every canister grows its stable memory by as much as its thread allows.
    let pages_per_canister = std::cmp::min(
        available_memory_per_core - SLACK,
        MAX_STABLE_MEMORY_IN_BYTES,
    ) / PAGE_SIZE;
    let grown_bytes_per_canister = pages_per_canister * PAGE_SIZE;
    // The memory that the deferred `update_settings` asks for on top of what the
    // canisters grow into: as much as the stale subnet available memory of the
    // first iteration would allow it to hand out.
    let extra_allocated_bytes = available_memory_per_core - 2 * SLACK;
    // The test is only meaningful if handing out the subnet available memory a
    // second time pushes the state beyond the subnet memory capacity.
    assert_gt!(
        memory_taken_before + scheduler_cores * grown_bytes_per_canister + extra_allocated_bytes,
        subnet_memory_capacity
    );

    // Start a long-running (DTS) message on the first canister. It is paused at
    // the end of this round and resumed (and completed) in the round below,
    // where it also grows the canister's stable memory.
    let long_canister = canisters[0];
    let long_message_id = env.send_ingress(
        PrincipalId::new_anonymous(),
        long_canister,
        "update",
        wasm()
            .instruction_counter_is_at_least(long_message_instructions.get())
            .stable64_grow(pages_per_canister)
            .reply()
            .build(),
    );
    // The long message is still running, i.e. the canister has a paused
    // execution at the beginning of the next round.
    assert_matches!(
        env.ingress_status(&long_message_id),
        IngressStatus::Known {
            state: IngressState::Processing,
            ..
        }
    );
    // A paused execution has not committed anything to the replicated state, so
    // the subnet available memory computed above still holds.
    assert_eq!(
        env.get_latest_state().memory_taken().execution().get(),
        memory_taken_before
    );

    // An `update_settings` message that would give the first canister a memory
    // allocation on top of the memory that all canisters are about to grow
    // into. Because that canister has a paused execution, this subnet message
    // cannot be executed in the first inner round iteration; it is deferred to
    // the second iteration, by which time the subnet memory is exhausted.
    let memory_allocation = env
        .get_latest_state()
        .canister_state(&long_canister)
        .unwrap()
        .memory_usage()
        .get()
        + grown_bytes_per_canister
        + extra_allocated_bytes;
    let update_settings_args = UpdateSettingsArgs::new(
        long_canister,
        CanisterSettingsArgsBuilder::new()
            .with_memory_allocation(memory_allocation)
            .build(),
    );

    let mut payload = ic_state_machine_tests::PayloadBuilder::new().with_nonce(0);
    for canister_id in canisters.iter().skip(1) {
        payload = payload.ingress(
            PrincipalId::new_anonymous(),
            *canister_id,
            "update",
            wasm().stable64_grow(pages_per_canister).reply().build(),
        );
    }
    let grow_message_ids = payload.ingress_ids();
    payload = payload.ingress(
        PrincipalId::new_anonymous(),
        CanisterId::ic_00(),
        Method::UpdateSettings.to_string(),
        Encode!(&update_settings_args).unwrap(),
    );
    let update_settings_message_id = payload.ingress_ids().pop().unwrap();

    // A single execution round: the canisters consume all of the subnet
    // available memory in the first inner round iteration and the
    // `update_settings` subnet message is executed in the second iteration.
    env.execute_payload(payload);

    // The long message and all the memory growing messages succeeded, ...
    for message_id in grow_message_ids.iter().chain([&long_message_id]) {
        assert_matches!(
            env.ingress_status(message_id),
            IngressStatus::Known {
                state: IngressState::Completed(_),
                ..
            }
        );
    }
    // ... i.e. every canister did grow its stable memory.
    let state = env.get_latest_state();
    for canister_id in canisters.iter() {
        let canister = state.canister_state(canister_id).unwrap();
        assert_eq!(
            canister.stable_memory_usage().get(),
            grown_bytes_per_canister
        );
    }

    // The `update_settings` message, on the other hand, must have failed: the
    // memory it asked for was already consumed in the previous iteration.
    let update_settings_error = match env.ingress_status(&update_settings_message_id) {
        IngressStatus::Known {
            state: IngressState::Failed(error),
            ..
        } => error,
        status => panic!("Unexpected ingress status: {status:?}"),
    };
    assert_eq!(
        update_settings_error.code(),
        ErrorCode::SubnetOversubscribed
    );
    assert_eq!(
        state
            .canister_state(&long_canister)
            .unwrap()
            .memory_allocated_bytes(),
        state.canister_state(&long_canister).unwrap().memory_usage()
    );

    // And the execution memory taken by the replicated state stays within the
    // subnet memory capacity.
    assert_le!(
        state.memory_taken().execution().get(),
        subnet_memory_capacity
    );
}

#[test]
fn take_canister_snapshot_request_fails_when_subnet_capacity_reached() {
    let mut subnet_config = SubnetConfig::new(SubnetType::Application);
    subnet_config.scheduler_config.scheduler_cores = 2;
    let env = StateMachine::new_with_config(StateMachineConfig::new(
        subnet_config,
        HypervisorConfig {
            subnet_memory_capacity: NumBytes::from(120 * MIB),
            subnet_memory_reservation: NumBytes::from(0),
            ..Default::default()
        },
    ));

    let now = std::time::SystemTime::now();
    env.set_time(now);
    env.set_checkpoints_enabled(false);

    let canister_id = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );
    env.execute_ingress(
        canister_id,
        "update",
        wasm()
            // As there are 2 scheduler cores, the memory capacity is 120 / 2 = 60 MiB per core.
            .memory_size_is_at_least(30 * MIB)
            .reply_data(&[42])
            .build(),
    )
    .expect("Error increasing the canister memory size");

    let other_canister_id = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );
    env.execute_ingress(
        other_canister_id,
        "update",
        wasm()
            // The memory capacity is (120 - 30) / 2 = 45 MiB per core.
            .memory_size_is_at_least(25 * MIB)
            .reply_data(&[42])
            .build(),
    )
    .expect("Error increasing the canister memory size");

    // This should take another 30 MiB on top of the 30 MiB of the canister state.
    // The available memory at this point is (120 - 30 - 25) / 2 = 32.5 MiB.
    env.take_canister_snapshot(TakeCanisterSnapshotArgs::new(canister_id, None, None, None))
        .unwrap();

    // Ensure that at least one round has passed between the attempts to take a snapshot.
    env.tick();

    // Taking a snapshot of the second canister should take another 25MiB, however the available
    // memory at this point is (120 - 30 - 25 - 30) / 2 = 17.5 MiB, so it should fail.
    let error = env
        .take_canister_snapshot(TakeCanisterSnapshotArgs::new(
            other_canister_id,
            None,
            None,
            None,
        ))
        .map(|_| ())
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::SubnetOversubscribed);
}

#[test]
fn load_canister_snapshot_request_fails_when_subnet_capacity_reached() {
    let mut subnet_config = SubnetConfig::new(SubnetType::Application);
    subnet_config.scheduler_config.scheduler_cores = 2;
    let env = StateMachine::new_with_config(StateMachineConfig::new(
        subnet_config,
        HypervisorConfig {
            subnet_memory_capacity: NumBytes::from(120 * MIB),
            subnet_memory_reservation: NumBytes::from(0),
            ..Default::default()
        },
    ));

    let now = std::time::SystemTime::now();
    env.set_time(now);
    env.set_checkpoints_enabled(false);

    let canister_id = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );
    env.execute_ingress(
        canister_id,
        "update",
        wasm()
            // As there are 2 scheduler cores, the memory capacity is 120 / 2 = 60 MiB per core.
            .memory_size_is_at_least(30 * MIB)
            .reply_data(&[42])
            .build(),
    )
    .expect("Error increasing the canister memory size");

    let other_canister_id = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );
    env.execute_ingress(
        other_canister_id,
        "update",
        wasm()
            // The memory capacity is (120 - 30) / 2 = 45 MiB per core.
            .memory_size_is_at_least(25 * MIB)
            .reply_data(&[42])
            .build(),
    )
    .expect("Error increasing the canister memory size");

    // This should take another 30 MiB on top of the 30 MiB of the canister state.
    // The available memory at this point is (120 - 30 - 25) / 2 = 32.5 MiB.
    let snapshot_id = env
        .take_canister_snapshot(TakeCanisterSnapshotArgs::new(canister_id, None, None, None))
        .unwrap()
        .snapshot_id();

    // Ensure that at least one round has passed between the attempts to take a snapshot.
    env.tick();

    // Uninstall the first canister to free up some memory. This should free up 30MiB.
    // The available memory at this point should be (120 - 30 - 25 - 30 + 30) / 2 = 32.5 MiB.
    env.uninstall_code(canister_id).unwrap();

    // Taking a snapshot of the second canister should take another 25MiB,
    // making the available memory (120 - 30 - 25 - 30 + 30 - 25) / 2 = 20 MiB.
    env.take_canister_snapshot(TakeCanisterSnapshotArgs::new(
        other_canister_id,
        None,
        None,
        None,
    ))
    .unwrap();

    // Loading the snapshot back to the first canister should fail as there
    // is not enough memory available.
    let err = env
        .load_canister_snapshot(LoadCanisterSnapshotArgs::new(
            canister_id,
            snapshot_id,
            None,
        ))
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::SubnetOversubscribed);
}

#[test]
fn canister_snapshot_metrics_are_observed() {
    let mut subnet_config = SubnetConfig::new(SubnetType::Application);
    subnet_config.scheduler_config.scheduler_cores = 2;
    let env = StateMachine::new_with_config(StateMachineConfig::new(
        subnet_config,
        HypervisorConfig {
            subnet_memory_capacity: NumBytes::from(120 * MIB),
            subnet_memory_reservation: NumBytes::from(0),
            ..Default::default()
        },
    ));

    let now = std::time::SystemTime::now();
    env.set_time(now);
    env.set_checkpoints_enabled(false);

    let canister_id = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );
    env.execute_ingress(
        canister_id,
        "update",
        wasm()
            // As there are 2 scheduler cores, the memory capacity is 120 / 2 = 60 MiB per core.
            .memory_size_is_at_least(30 * MIB)
            .reply_data(&[42])
            .build(),
    )
    .expect("Error increasing the canister memory size");

    let other_canister_id = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );
    env.execute_ingress(
        other_canister_id,
        "update",
        wasm()
            // The memory capacity is (120 - 30) / 2 = 45 MiB per core.
            .memory_size_is_at_least(25 * MIB)
            .reply_data(&[42])
            .build(),
    )
    .expect("Error increasing the canister memory size");

    env.take_canister_snapshot(TakeCanisterSnapshotArgs::new(canister_id, None, None, None))
        .unwrap();

    let gauge = fetch_gauge(
        env.metrics_registry(),
        "scheduler_canister_snapshots_memory_usage_bytes",
    )
    .unwrap();
    // The canister is using at least 30 MiB of memory (plus some more for the Wasm module etc).
    assert_gt!(gauge, (30 * MIB) as f64);

    let gauge = fetch_gauge(env.metrics_registry(), "scheduler_num_canister_snapshots").unwrap();
    assert_eq!(gauge, 1.0);
}

#[test]
fn canister_snapshot_metrics_are_consistent_after_canister_deletion() {
    let env = StateMachineBuilder::new()
        .with_subnet_type(SubnetType::Application)
        .build();

    let canister_id = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );

    env.take_canister_snapshot(TakeCanisterSnapshotArgs::new(canister_id, None, None, None))
        .unwrap();

    let count = fetch_gauge(env.metrics_registry(), "scheduler_num_canister_snapshots").unwrap();
    assert_eq!(count, 1.0);
    let memory_usage = fetch_gauge(
        env.metrics_registry(),
        "scheduler_canister_snapshots_memory_usage_bytes",
    )
    .unwrap();
    assert_gt!(memory_usage, 0.0);

    env.stop_canister(canister_id)
        .expect("Error stopping canister.");
    env.delete_canister(canister_id)
        .expect("Error deleting canister.");

    let count = fetch_gauge(env.metrics_registry(), "scheduler_num_canister_snapshots").unwrap();
    assert_eq!(count, 0.0);
    let memory_usage = fetch_gauge(
        env.metrics_registry(),
        "scheduler_canister_snapshots_memory_usage_bytes",
    )
    .unwrap();
    assert_eq!(memory_usage, 0.0);
}

fn assert_replied(result: Result<WasmResult, UserError>) {
    match result {
        Ok(wasm_result) => match wasm_result {
            WasmResult::Reply(_) => {}
            WasmResult::Reject(err) => panic!("Unexpected reject: {err:?}"),
        },
        Err(err) => panic!("Got unexpected error: {err}"),
    }
}

// Asserts that the canister replied with the given expected number.
//
// This function panics if there was an error executing the message or the
// canister explicitly rejected it.
fn assert_replied_with(result: Result<WasmResult, UserError>, expected: i64) {
    match result {
        Ok(wasm_result) => match wasm_result {
            WasmResult::Reply(res) => {
                assert_eq!(i64::from_le_bytes(res[0..8].try_into().unwrap()), expected)
            }
            WasmResult::Reject(reject_message) => {
                panic!("Got unexpected reject: {reject_message}")
            }
        },
        Err(err) => panic!("Got unexpected error: {err}"),
    }
}

// Returns true iff the canister replied with the expected number.
fn replied_with(result: &Result<WasmResult, UserError>, expected: i64) -> bool {
    match result {
        Ok(wasm_result) => match wasm_result {
            WasmResult::Reply(res) => i64::from_le_bytes(res[0..8].try_into().unwrap()) == expected,
            WasmResult::Reject(_reject_message) => false,
        },
        Err(_) => false,
    }
}

fn assert_rejected(result: Result<WasmResult, UserError>) {
    match result {
        Ok(wasm_result) => match wasm_result {
            WasmResult::Reply(blob) => panic!("Unexpected reply: {blob:?}"),
            WasmResult::Reject(_err) => {}
        },
        Err(err) => panic!("Got unexpected error: {err}"),
    }
}

#[test]
fn exceeding_memory_capacity_fails_during_message_execution() {
    let subnet_config = SubnetConfig::new(SubnetType::Application);
    let env = StateMachine::new_with_config(StateMachineConfig::new(
        subnet_config,
        HypervisorConfig {
            subnet_memory_capacity: NumBytes::from(21 * MIB),
            subnet_memory_reservation: NumBytes::from(MIB),
            ..Default::default()
        },
    ));
    env.set_checkpoints_enabled(true);

    let now = std::time::SystemTime::now();
    env.set_time(now);

    let canister_id = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );

    // Subnet has 20MiB memory capacity. There are `NUMBER_OF_EXECUTION_THREADS` ==
    // 4 running which means that the available subnet capacity would be split
    // across these many threads. If the canister is trying to allocate
    // 1MiB of memory, it'll keep succeeding until we reach 16MiB total allocated
    // capacity in the best case scenario and then should fail after that point because
    // the capacity split over 4 threads will be less than 1MiB (keep in mind the wasm
    // module of the canister also takes some space).
    let memory_to_allocate = MIB / WASM_PAGE_SIZE_IN_BYTES; // 1MiB in Wasm pages.
    let mut expected_result = 0;
    let mut iterations = 0;
    loop {
        let res = env.execute_ingress(
            canister_id,
            "update",
            wasm()
                .stable64_grow(memory_to_allocate)
                .reply_int64()
                .build(),
        );
        iterations += 1;
        if replied_with(&res, -1) {
            break;
        } else {
            assert_replied_with(res, expected_result);
            expected_result += memory_to_allocate as i64;
        }
    }
    assert_lt!(iterations, 16);
}

#[test]
fn subnet_memory_reservation_works() {
    let subnet_config = SubnetConfig::new(SubnetType::Application);
    let num_cores = subnet_config.scheduler_config.scheduler_cores as u64;
    let env = StateMachine::new_with_config(StateMachineConfig::new(
        subnet_config,
        HypervisorConfig {
            subnet_memory_capacity: NumBytes::from(120 * MIB),
            subnet_memory_reservation: NumBytes::from(50 * MIB),
            ..Default::default()
        },
    ));

    let a_id = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );
    let b_id = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );

    let b = wasm()
        .accept_cycles(Cycles::from(1_000_u128))
        .message_payload()
        .append_and_reply()
        .build();

    // The update call grow and the response callback both grow memory by
    // roughly `50MB / num_cores`.
    let a = wasm()
        .stable_grow(800)
        .call_with_cycles(
            b_id,
            "update",
            call_args()
                .other_side(b)
                .on_reject(wasm().reject_message().reject())
                .on_reply(
                    wasm()
                        .stable_grow(800 / num_cores as u32)
                        .stable64_fill(0, 0, 1000 / num_cores)
                        .instruction_counter_is_at_least(1_000_000)
                        .message_payload()
                        .append_and_reply(),
                ),
            Cycles::from(2000_u128),
        )
        .build();

    let res = env.execute_ingress(a_id, "update", a);
    assert_replied(res);
}

#[test]
fn subnet_memory_reservation_scales_with_number_of_cores() {
    let subnet_config = SubnetConfig::new(SubnetType::Application);
    let num_cores = subnet_config.scheduler_config.scheduler_cores as u64;
    assert_lt!(1, num_cores);
    let env = StateMachine::new_with_config(StateMachineConfig::new(
        subnet_config,
        HypervisorConfig {
            subnet_memory_capacity: NumBytes::from(120 * MIB),
            subnet_memory_reservation: NumBytes::from(50 * MIB),
            ..Default::default()
        },
    ));

    let a_id = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );
    let b_id = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );

    let b = wasm()
        .accept_cycles(Cycles::from(1_000_u128))
        .message_payload()
        .append_and_reply()
        .build();

    // The update call grow and the response callback both grow memory by
    // roughly 50MB. It should fail because there are at least two threads
    // and each threads gets `50MB / num_cores` reservation.
    let a = wasm()
        .stable_grow(800)
        .call_with_cycles(
            b_id,
            "update",
            call_args()
                .other_side(b)
                .on_reject(wasm().reject_message().reject())
                .on_reply(
                    wasm()
                        .stable_grow(800)
                        .stable64_fill(0, 0, 1000)
                        .instruction_counter_is_at_least(1_000_000)
                        .message_payload()
                        .append_and_reply(),
                ),
            Cycles::from(2000_u128),
        )
        .build();

    let err = env.execute_ingress(a_id, "update", a).unwrap_err();
    err.assert_contains(
        ErrorCode::CanisterTrapped,
        &format!("Error from Canister {a_id}: Canister trapped: stable memory out of bounds"),
    );
}

#[test]
fn canister_with_reserved_balance_is_not_uninstalled_too_early() {
    let subnet_config = SubnetConfig::new(SubnetType::Application);
    let env = StateMachine::new_with_config(StateMachineConfig::new(
        subnet_config,
        HypervisorConfig::default(),
    ));

    let initial_cycles = Cycles::new(301 * B);
    let canister_a = create_universal_canister_with_cycles(
        &env,
        Some(
            CanisterSettingsArgsBuilder::new()
                .with_memory_allocation(100_000_000)
                .with_freezing_threshold(0)
                .build(),
        ),
        initial_cycles,
    );
    let canister_b = create_universal_canister_with_cycles(
        &env,
        Some(
            CanisterSettingsArgsBuilder::new()
                .with_memory_allocation(100_000_000)
                .with_freezing_threshold(0)
                .build(),
        ),
        initial_cycles,
    );

    // Reserve all cycles of canister B.
    {
        let mut state = env.get_latest_state().as_ref().clone();
        let canister = state.canister_state_make_mut(&canister_b).unwrap();
        canister
            .system_state
            .reserve_cycles(canister.system_state.balance())
            .unwrap();
        env.replace_canister_state(Arc::new(state), canister_b);
    }

    assert_eq!(env.cycle_balance(canister_b), 0);
    loop {
        env.advance_time(Duration::from_secs(2_000_000));
        env.tick();
        let canister_a_uninstalled = env.module_hash(canister_a).is_none();
        let canister_b_uninstalled = env.module_hash(canister_b).is_none();
        if canister_b_uninstalled {
            // If canister B got uninstalled, then canister A must also be
            // uninstalled because they started with the same cycle balance and
            // have the same memory allocation. Besides that, canister A was
            // created earlier.
            assert!(canister_a_uninstalled);
            break;
        }
    }
}

#[test]
fn canister_with_reserved_balance_is_not_frozen_too_early() {
    let subnet_config = SubnetConfig::new(SubnetType::Application);
    let env = StateMachine::new_with_config(StateMachineConfig::new(
        subnet_config,
        HypervisorConfig::default(),
    ));

    let initial_cycles = Cycles::new(823 * B);

    let canister_id = create_universal_canister_with_cycles(
        &env,
        Some(
            CanisterSettingsArgsBuilder::new()
                .with_memory_allocation(100_000_000)
                .with_freezing_threshold(10_000_000)
                .build(),
        ),
        initial_cycles,
    );

    let result = env
        .execute_ingress(
            IC_00,
            Method::CanisterStatus,
            Encode!(&CanisterIdRecord::from(canister_id)).unwrap(),
        )
        .unwrap();

    let idle_cycles_burned_per_day = match result {
        WasmResult::Reply(reply) => CanisterStatusResultV2::decode(&reply)
            .unwrap()
            .idle_cycles_burned_per_day(),
        WasmResult::Reject(reject) => unreachable!("Unexpected reject {}", reject),
    };
    let seconds_per_day = 24 * 3500;
    let freezing_threshold = 10_000_000 * idle_cycles_burned_per_day / seconds_per_day;

    // Reserve most of the cycles of canister B.
    // The amount of remaining cycles in the main balance should be large enough
    // to start message execution but should be lower than the freezing
    // threshold.
    let reserved_cycles = Cycles::new(706 * B);
    {
        let mut state = env.get_latest_state().as_ref().clone();
        let canister = state.canister_state_make_mut(&canister_id).unwrap();
        canister
            .system_state
            .reserve_cycles(reserved_cycles)
            .unwrap();
        env.replace_canister_state(Arc::new(state), canister_id);
    }

    assert_lt!(env.cycle_balance(canister_id), freezing_threshold);

    let res = env.execute_ingress(
        canister_id,
        "update",
        wasm().message_payload().append_and_reply().build(),
    );
    assert_replied(res);
}

#[test]
fn test_create_canister_with_empty_blob_args() {
    // This test is checking backward compatibility without create canister args.
    let args = EmptyBlob {}.encode();

    let env = StateMachineBuilder::new()
        .with_subnet_type(SubnetType::Application)
        .build();
    env.set_checkpoints_enabled(false);
    let canister_a =
        create_universal_canister_with_cycles(&env, None, INITIAL_CYCLES_BALANCE * 100_u128);

    // Arrange.
    let create_canister = wasm()
        .call_with_cycles(
            IC_00,
            Method::CreateCanister,
            call_args().other_side(args),
            INITIAL_CYCLES_BALANCE,
        )
        .build();

    // Act.
    let res = env.execute_ingress(canister_a, "update", create_canister);

    // Assert.
    assert_replied(res);
}

#[test]
fn test_create_canister_with_different_controllers_amount() {
    const TEST_START: usize = 5;
    const THRESHOLD: usize = 10;
    const TEST_END: usize = 15;

    let env = StateMachineBuilder::new()
        .with_subnet_type(SubnetType::Application)
        .build();
    env.set_checkpoints_enabled(false);
    let canister_a =
        create_universal_canister_with_cycles(&env, None, INITIAL_CYCLES_BALANCE * 100_u128);

    for controllers_count in TEST_START..=TEST_END {
        // Arrange.
        let create_canister = wasm()
            .call_with_cycles(
                IC_00,
                Method::CreateCanister,
                call_args().other_side(
                    CreateCanisterArgs {
                        settings: Some(
                            CanisterSettingsArgsBuilder::new()
                                .with_controllers(vec![canister_a.into(); controllers_count])
                                .build(),
                        ),
                        sender_canister_version: None,
                    }
                    .encode(),
                ),
                INITIAL_CYCLES_BALANCE,
            )
            .build();

        // Act.
        let res = env.execute_ingress(canister_a, "update", create_canister);

        // Assert.
        if controllers_count <= THRESHOLD {
            // Assert that the canister was created with allowed amount of controllers.
            assert_replied(res);
        } else {
            // Assert that the canister was not created due to too many controllers.
            assert_rejected(res);
        }
    }
}

#[test]
fn test_update_settings_with_different_controllers_amount() {
    const TEST_START: usize = 5;
    const THRESHOLD: usize = 10;
    const TEST_END: usize = 15;

    let env = StateMachineBuilder::new()
        .with_subnet_type(SubnetType::Application)
        .build();
    env.set_checkpoints_enabled(false);
    let canister_a =
        create_universal_canister_with_cycles(&env, None, INITIAL_CYCLES_BALANCE * 100_u128);
    let canister_b = env.create_canister(Some(
        CanisterSettingsArgsBuilder::new()
            .with_controllers(vec![canister_a.into()])
            .with_log_memory_limit(0)
            .build(),
    ));

    for controllers_count in TEST_START..=TEST_END {
        // Arrange.
        let update_settings = wasm()
            .call_with_cycles(
                IC_00,
                Method::UpdateSettings,
                call_args().other_side(
                    UpdateSettingsArgs::new(
                        canister_b,
                        CanisterSettingsArgsBuilder::new()
                            .with_controllers(vec![canister_a.into(); controllers_count])
                            .build(),
                    )
                    .encode(),
                ),
                INITIAL_CYCLES_BALANCE,
            )
            .build();

        // Act.
        let res = env.execute_ingress(canister_a, "update", update_settings);

        // Assert.
        if controllers_count <= THRESHOLD {
            // Assert that the canister was created with allowed amount of controllers.
            assert_replied(res);
        } else {
            // Assert that the canister was not created due to too many controllers.
            assert_rejected(res);
        }
    }
}

#[test]
fn execution_observes_oversize_messages() {
    let sm = StateMachine::new();

    let a_id = sm
        .install_canister_with_cycles(
            UNIVERSAL_CANISTER_WASM.to_vec(),
            vec![],
            None,
            INITIAL_CYCLES_BALANCE,
        )
        .unwrap();

    // Canister A calls itself with a large message
    let a_calls_self_wasm = wasm()
        .stable_grow(100)
        .inter_update(
            a_id,
            call_args().eval_other_side(wasm().stable_read(0, 3 * 1024 * 1024).build()),
        )
        .build();
    let ingress_id = sm.send_ingress(
        PrincipalId::new_anonymous(),
        a_id,
        "update",
        a_calls_self_wasm,
    );

    assert!(matches!(
        sm.ingress_status(&ingress_id),
        IngressStatus::Known { .. }
    ));

    assert_eq!(
        1,
        fetch_int_counter(
            sm.metrics_registry(),
            "execution_environment_oversize_intra_subnet_messages_total"
        )
        .unwrap()
    );

    // Canister A calls B with a large message
    let b_id = sm
        .install_canister_with_cycles(
            UNIVERSAL_CANISTER_WASM.to_vec(),
            vec![],
            None,
            INITIAL_CYCLES_BALANCE,
        )
        .unwrap();

    let a_calls_b_wasm = wasm()
        .inter_update(
            b_id,
            call_args().eval_other_side(wasm().stable_read(0, 3 * 1024 * 1024)),
        )
        .build();
    let ingress_id = sm.send_ingress(PrincipalId::new_anonymous(), a_id, "update", a_calls_b_wasm);

    assert!(matches!(
        sm.ingress_status(&ingress_id),
        IngressStatus::Known { .. }
    ));

    assert_eq!(
        2,
        fetch_int_counter(
            sm.metrics_registry(),
            "execution_environment_oversize_intra_subnet_messages_total"
        )
        .unwrap()
    );
}

#[test]
fn test_consensus_queue_invariant_on_exceeding_heap_delta_limit() {
    // Tests consensus queue invariant for the case of exceeding heap delta limit.
    // The test creates a universal canister that's used to both send an ECDSA
    // signing request but also to increase the stable memory to exceed the heap
    // delta limit.

    let heap_delta_limit = 100 * MIB;

    let mut subnet_config = SubnetConfig::new(SubnetType::Application);
    subnet_config.scheduler_config.subnet_heap_delta_capacity = NumBytes::new(heap_delta_limit);
    let key_id = EcdsaKeyId::from_str("Secp256k1:valid_key").unwrap();
    let env = StateMachineBuilder::new()
        .with_checkpoints_enabled(false)
        .with_config(Some(StateMachineConfig::new(
            subnet_config,
            HypervisorConfig::default(),
        )))
        .with_chain_key(MasterPublicKeyId::Ecdsa(key_id.clone()))
        .build();
    let canister_id = env
        .install_canister_with_cycles(
            UNIVERSAL_CANISTER_WASM.to_vec(),
            vec![],
            None,
            Cycles::new(1_000_000_000_000),
        )
        .unwrap();

    // Send SignWithECDSA message to trigger non-empty consensus queue.
    let _msg_id = env.send_ingress(
        PrincipalId::new_anonymous(),
        canister_id,
        "update",
        wasm()
            .call_with_cycles(
                IC_00,
                Method::SignWithECDSA,
                call_args().other_side(
                    Encode!(&SignWithECDSAArgs {
                        message_hash: [0; 32],
                        derivation_path: DerivationPath::new(Vec::new()),
                        key_id
                    })
                    .unwrap(),
                ),
                Cycles::new(2_000_000_000),
            )
            .build(),
    );

    // Tick #1: heap delta is below the limit, process sign_with_ecdsa message (no response yet)...
    assert_lt!(env.heap_delta_estimate_bytes(), heap_delta_limit);

    // and grow and fill stable memory with a bit more than `heap_delta_limit` data.
    let _msg_id = env.send_ingress(
        PrincipalId::new_anonymous(),
        canister_id,
        "update",
        wasm()
            .stable64_grow((heap_delta_limit / WASM_PAGE_SIZE_IN_BYTES) + 1)
            .stable64_fill(0, 42, heap_delta_limit + 1)
            .build(),
    );
    env.tick();

    // Tick #2: heap delta is above the limit, the response is added to consensus queue before executing the payload.
    assert_lt!(heap_delta_limit, env.heap_delta_estimate_bytes());
    env.tick();

    // Tick #3: round is executed normally.
    env.tick();
}

#[test]
fn heap_delta_initial_reserve_allows_round_executions_right_after_checkpoint() {
    fn setup(subnet_heap_delta_capacity: u64, heap_delta_initial_reserve: u64) -> StateMachine {
        let mut subnet_config = SubnetConfig::new(SubnetType::Application);
        subnet_config.scheduler_config.subnet_heap_delta_capacity =
            subnet_heap_delta_capacity.into();
        subnet_config.scheduler_config.heap_delta_initial_reserve =
            heap_delta_initial_reserve.into();

        StateMachineBuilder::new()
            .with_checkpoint_interval_length(11)
            .with_config(Some(StateMachineConfig::new(
                subnet_config,
                HypervisorConfig::default(),
            )))
            .build()
    }

    fn install_canister(env: &StateMachine) -> Result<CanisterId, UserError> {
        let wasm = wat::parse_str(TEST_CANISTER).expect("invalid WAT");
        env.install_canister_with_cycles(wasm, vec![], None, Cycles::new(400 * B))
    }

    fn send_ingress(env: &StateMachine, canister_id: &CanisterId) -> MessageId {
        env.send_ingress(PrincipalId::new_anonymous(), *canister_id, "inc", vec![])
    }

    ////////////////////////////////////////////////////////////////////
    // First test case. Making sure that the execution is happening
    // even with minimal heap delta capacity.

    // Set the heap delta capacity to minimum (2), with minimal initial reserve (1).
    let env = setup(1, 1);

    // With minimal subnet heap delta capacity we should start
    // the round execution anyway, so the canister installation should succeed.
    // One empty round is always performed when creating a `StateMachine`
    // (to have a certified state) and canister install takes 2 rounds
    // => we are now at Round 3.
    let canister_id = install_canister(&env).unwrap();
    // Assert the canister install does not touch the heap.
    assert_eq!(env.heap_delta_estimate_bytes(), 0);

    // The heap delta estimate is still zero, so the ingress execution should succeed.
    // Round 4.
    let msg_id = send_ingress(&env, &canister_id);
    let status = env.ingress_status(&msg_id);
    assert_matches!(
        status,
        IngressStatus::Known {
            state: IngressState::Completed(_),
            ..
        }
    );

    // Remember the heap delta estimate for the second test case.
    let ingress_heap_delta_estimate = env.heap_delta_estimate_bytes();

    // As the subnet capacity is at minimum, any other message execution
    // should be postponed after the next checkpoint.
    // Round 5.
    let msg_id = send_ingress(&env, &canister_id);

    // The ingress should be executed after the checkpoint.
    // Round 6-12.
    for _ in 6..=12 {
        env.tick();
        let status = env.ingress_status(&msg_id);
        assert_matches!(
            status,
            IngressStatus::Known {
                // Received, but not completed.
                state: IngressState::Received,
                ..
            }
        );
    }
    let status = env.ingress_status(&msg_id);
    assert_matches!(
        status,
        IngressStatus::Known {
            // Received, but not completed.
            state: IngressState::Received,
            ..
        }
    );
    // The `heap_delta_estimate` is reset after the checkpoint round, so the message
    // will be executed in round 12.
    // Round 12.
    env.tick();
    let status = env.ingress_status(&msg_id);
    assert_matches!(
        status,
        IngressStatus::Known {
            // Now completed.
            state: IngressState::Completed(_),
            ..
        }
    );

    ////////////////////////////////////////////////////////////////////
    // Second test case. Making sure that the heap delta is scaled.

    // Using previous estimates, set the heap delta capacity enough
    // to execute three ingress messages.
    // The initial reserve is just enough to execute one message.
    // The checkpoint interval length is 12 rounds.
    let env = setup(ingress_heap_delta_estimate * 3, ingress_heap_delta_estimate);

    // Install canister.
    // One empty round is always performed when creating a `StateMachine`
    // (to have a certified state) and canister install takes 2 rounds
    // => we are now at Round 3.
    let canister_id = install_canister(&env).unwrap();
    // Assert the canister install does not touch the heap.
    assert_eq!(env.heap_delta_estimate_bytes(), 0);

    // First ingress message should take `ingress_heap_delta_estimate`.
    // Round 4.
    let msg_id = send_ingress(&env, &canister_id);
    let status = env.ingress_status(&msg_id);
    assert_matches!(
        status,
        IngressStatus::Known {
            state: IngressState::Completed(_),
            ..
        }
    );

    // As there are a few rounds has passed, the second ingress message
    // execution should also succeed now.
    // Round 5.
    let msg_id = send_ingress(&env, &canister_id);
    let status = env.ingress_status(&msg_id);
    assert_matches!(
        status,
        IngressStatus::Known {
            state: IngressState::Completed(_),
            ..
        }
    );

    // The third message execution should be postponed to the second half
    // of the checkpoint interval (12 / 2 = 6):
    // - subnet heap delta capacity: 3 * ingress_heap_delta_estimate;
    // - heap delta initial reserve: ingress_heap_delta_estimate;
    // - remaining heap delta: capacity - reserve = 2 * ingress_heap_delta_estimate;
    // - scaled remaining heap delta: remaining heap delta / 2 = ingress_heap_delta_estimate;
    // - heap delta limit: capacity - scaled remaining heap delta = 2 * ingress_heap_delta_estimate;
    // - current heap delta: 2 * ingress_heap_delta_estimate.
    // Round 6 (message execution still skipped because of equality between heap delta limit and current heap delta).
    let msg_id = send_ingress(&env, &canister_id);
    let status = env.ingress_status(&msg_id);
    assert_matches!(
        status,
        IngressStatus::Known {
            state: IngressState::Received,
            ..
        }
    );

    // Round 7.
    env.tick();

    // The third message must be executed now that current heap delta is less than heap delta limit.
    let status = env.ingress_status(&msg_id);
    assert_matches!(
        status,
        IngressStatus::Known {
            state: IngressState::Completed(_),
            ..
        }
    );
}

const DIRTY_PAGE_CANISTER: &str = r#"
    (module
        (func $dirty (i32.store (i32.const 1) (i32.const 2)))
        (start $dirty)
        (memory $memory 1)
    )"#;

#[test]
fn current_interval_length_works_on_app_subnets() {
    let env = StateMachineBuilder::new()
        .with_subnet_type(SubnetType::Application)
        .build();

    let wasm = wat::parse_str(DIRTY_PAGE_CANISTER).unwrap();
    let _canister_id = env
        .install_canister_with_cycles(wasm, vec![], None, Cycles::new(400 * B))
        .unwrap();

    // One empty round is always performed when creating a `StateMachine`
    // (to have a certified state) and canister install takes 2 rounds
    // => we are now at Round 3.
    for _ in 3..500 {
        // Assert there is a dirty page.
        assert_gt!(env.heap_delta_estimate_bytes(), 0);
        env.tick();
    }
    // Assert there are no dirty pages after the checkpoint.
    assert_eq!(env.heap_delta_estimate_bytes(), 0);
}

#[test]
fn current_interval_length_works_on_system_subnets() {
    let env = StateMachineBuilder::new()
        .with_subnet_type(SubnetType::System)
        .build();

    let wasm = wat::parse_str(DIRTY_PAGE_CANISTER).unwrap();
    let _canister_id = env
        .install_canister_with_cycles(wasm, vec![], None, Cycles::new(100_000_000_000))
        .unwrap();

    // One empty round is always performed when creating a `StateMachine`
    // (to have a certified state) and canister install takes 2 rounds
    // => we are now at Round 3.
    for _ in 3..200 {
        // Assert there is a dirty page.
        assert_gt!(env.heap_delta_estimate_bytes(), 0);
        env.tick();
    }
    // Assert there are no dirty pages after the checkpoint.
    assert_eq!(env.heap_delta_estimate_bytes(), 0);
}

// To run the test:
//     bazel test //rs/execution_environment:execution_environment_misc_integration_tests/execution_test --test_arg=system_subnets_are_not_rate_limited --test_arg=--include-ignored
#[test]
#[ignore]
fn system_subnets_are_not_rate_limited() {
    const WASM_PAGE_SIZE: u64 = 65_536;
    const SUBNET_HEAP_DELTA_CAPACITY: u64 = 140 * GIB;
    // It's a bit less than 2GiB, otherwise the vector allocation in canister traps.
    const DIRTY_2G_CHUNK: u64 = 2 * GIB - WASM_PAGE_SIZE;

    fn send_2g_ingress(i: u64, env: &StateMachine, canister_id: &CanisterId) -> MessageId {
        env.send_ingress(
            PrincipalId::new_anonymous(),
            *canister_id,
            "update",
            wasm()
                .stable64_grow(DIRTY_2G_CHUNK / WASM_PAGE_SIZE)
                // Stable fill allocates a vector first, so there will be ~4GiB
                // of dirty pages in the first round.
                .stable64_fill(i * DIRTY_2G_CHUNK, 1, DIRTY_2G_CHUNK)
                .reply_data(&[42])
                .build(),
        )
    }

    let env = StateMachineBuilder::new()
        .with_subnet_type(SubnetType::System)
        .build();

    let canister_id = env
        .install_canister_with_cycles(
            UNIVERSAL_CANISTER_WASM.to_vec(),
            vec![],
            None,
            Cycles::new(100_000_000_000),
        )
        .unwrap();

    // For 140GiB subnet heap delta capacity we should be able to iterate
    // `140 / 2 = 70` times (taking into account 2GiB of dirty Wasm heap).
    for i in 0..SUBNET_HEAP_DELTA_CAPACITY / DIRTY_2G_CHUNK {
        let msg_id = send_2g_ingress(i, &env, &canister_id);
        let status = env.ingress_status(&msg_id);
        assert_matches!(
            status,
            IngressStatus::Known {
                state: IngressState::Completed(_),
                ..
            }
        );
    }
    // Assert that we reached the subnet heap delta capacity (140 GiB) in 70 rounds.
    assert_ge!(env.heap_delta_estimate_bytes(), SUBNET_HEAP_DELTA_CAPACITY);

    // Once the subnet capacity is reached, there should be no further executions.
    let msg_id = send_2g_ingress(70, &env, &canister_id);
    let status = env.ingress_status(&msg_id);
    assert_matches!(
        status,
        IngressStatus::Known {
            state: IngressState::Received,
            ..
        }
    );
}

#[test]
fn toolchain_error_message() {
    let sm = StateMachine::new();

    // Will fail validation because two memories are defined.
    let wat = r#"
        (module
            (func $update)
            (memory 1)
            (memory 1)
            (export "canister_update update" (func $update))
        )"#;

    let wasm = wat::parse_str(wat).unwrap();

    let err = sm
        .install_canister_with_cycles(wasm, vec![], None, INITIAL_CYCLES_BALANCE)
        .unwrap_err();

    assert_eq!(
        err.description(),
        "Error from Canister \
    rwlgt-iiaaa-aaaaa-aaaaa-cai: Canister's Wasm module is not valid: Wasmtime \
    failed to validate wasm module wasmtime::Module::validate() failed with \
    multiple memories (at offset 0x14).\n\
    If you are running this canister in a test environment (e.g., dfx), make sure the test environment is up to date. Otherwise, this is likely an error with the compiler/CDK toolchain being used to \
    build the canister. Please report the error to IC devs on the forum: \
    https://forum.dfinity.org and include which language/CDK was used to \
    create the canister."
    );
}

fn helper_best_effort_responses(
    start_time_seconds: u32,
    timeout_seconds: Option<u32>,
    expected_deadline_seconds: u32,
) {
    let subnet_config = SubnetConfig::new(SubnetType::Application);

    let env = StateMachineBuilder::new()
        .with_time(Time::from_secs_since_unix_epoch(start_time_seconds as u64).unwrap())
        .with_config(Some(StateMachineConfig::new(
            subnet_config,
            HypervisorConfig::default(),
        )))
        .build();

    let sender: CanisterId = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );

    let receiver: CanisterId = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );

    let call_args = call_args()
        .other_side(wasm().msg_deadline().reply_int64())
        .on_reply(wasm().message_payload().append_and_reply());

    let msg = if let Some(timeout_seconds) = timeout_seconds {
        wasm()
            .call_simple_with_cycles_and_best_effort_response(
                receiver,
                "update",
                call_args,
                Cycles::new(0),
                timeout_seconds,
            )
            .build()
    } else {
        wasm().call_simple(receiver, "update", call_args).build()
    };

    // Ingress message is sent to canister `A`, during its execution canister `A`
    // calls canister `B`. While executing the canister message, canister `B`
    // invokes `msg_deadline()` and attaches the result to a reply to canister
    // `A` message. Canister `A` forwards the received response as a reply to
    // the Ingress message.

    match env.execute_ingress(sender, "update", msg).unwrap() {
        WasmResult::Reply(result) => assert_eq!(
            Time::from_secs_since_unix_epoch(expected_deadline_seconds as u64)
                .unwrap()
                .as_nanos_since_unix_epoch(),
            u64::from_le_bytes(result.try_into().unwrap())
        ),
        _ => panic!("Unexpected result"),
    };
}

#[test]
fn best_effort_responses_no_timeout() {
    // When no timeout is set, ic0_msg_deadline() should return constant (=0)
    // representing that the call is not best-effort call.
    let start_time_seconds = 100;

    let expected_deadline_seconds = NO_DEADLINE.as_secs_since_unix_epoch();

    helper_best_effort_responses(start_time_seconds, None, expected_deadline_seconds);
}

#[test]
fn best_effort_responses_timeout_larger_than_max_allowed() {
    // `timeout_seconds` should be upper bounded with the `MAX_CALL_TIMEOUT_SECONDS`.
    let start_time_seconds = 100;
    let timeout_seconds = 2 * MAX_CALL_TIMEOUT_SECONDS;
    let expected_deadline_seconds = start_time_seconds + MAX_CALL_TIMEOUT_SECONDS;

    helper_best_effort_responses(
        start_time_seconds,
        Some(timeout_seconds),
        expected_deadline_seconds,
    );
}

#[test]
fn best_effort_responses_valid_timeout() {
    // When `timeout_seconds` is smaller than `MAX_CALL_TIMEOUT_SECONDS` than the
    // value of `deadline` should be equal to `start_time_seconds` + `timeout_seconds`.
    let start_time_seconds = 100;
    let timeout_seconds = 150;
    let expected_deadline_seconds = start_time_seconds + timeout_seconds;

    helper_best_effort_responses(
        start_time_seconds,
        Some(timeout_seconds),
        expected_deadline_seconds,
    );
}

/// A pool of just one subnet, so that its `execute_round()` builds real payloads.
/// The subnet holds the pool, so the pool holds the subnet weakly.
#[derive(Default)]
struct SingleSubnet(RwLock<Weak<StateMachine>>);

impl Subnets for SingleSubnet {
    fn insert(&self, state_machine: Arc<StateMachine>) {
        *self.0.write().unwrap() = Arc::downgrade(&state_machine);
    }
    fn get(&self, subnet_id: SubnetId) -> Option<Arc<StateMachine>> {
        let state_machine = self.0.read().unwrap().upgrade();
        state_machine.filter(|state_machine| state_machine.get_subnet_id() == subnet_id)
    }
}

/// Builds an application subnet whose `execute_round()` builds real payloads.
fn application_subnet_with_payload_builder() -> Arc<StateMachine> {
    let registry_data_provider = Arc::new(ProtoRegistryDataProvider::new());
    let env = StateMachineBuilder::new()
        .with_subnet_type(SubnetType::Application)
        .with_registry_data_provider(registry_data_provider.clone())
        .build_with_subnets(Arc::new(SingleSubnet::default()));
    let subnet_id = env.get_subnet_id();
    let mut routing_table = RoutingTable::new();
    routing_table_insert_subnet(&mut routing_table, subnet_id).unwrap();
    add_initial_registry_records(registry_data_provider.clone());
    add_global_registry_records(
        subnet_id,
        routing_table,
        vec![subnet_id],
        BTreeMap::new(),
        registry_data_provider,
    );
    env.reload_registry();
    env
}

#[test]
fn bounded_wait_http_requests_are_cancelled_at_deadline() {
    const TIMEOUT_SECONDS: u32 = 5;

    let env = application_subnet_with_payload_builder();
    let canister = create_canister_with_cycles(
        &env,
        UNIVERSAL_CANISTER_NO_HEARTBEAT_WASM.to_vec(),
        None,
        INITIAL_CYCLES_BALANCE,
    );

    let args = CanisterHttpRequestArgs {
        url: "https://example.com".to_string(),
        max_response_bytes: Some(1_000),
        headers: BoundedHttpHeaders::new(vec![]),
        body: None,
        method: HttpMethod::GET,
        transform: None,
        is_replicated: None,
        pricing_version: None,
    };
    // Makes `count` bounded-wait outcalls whose reject callbacks record the reject code.
    let outcalls = |count: usize| {
        (0..count)
            .fold(wasm(), |payload, _| {
                payload.call_simple_with_cycles_and_best_effort_response(
                    IC_00,
                    Method::HttpRequest,
                    call_args()
                        .other_side(args.encode())
                        .on_reject(wasm().reject_code().int_to_blob().append_to_global_data()),
                    Cycles::new(B),
                    TIMEOUT_SECONDS,
                )
            })
            .reply()
            .build()
    };
    let reject_codes = || -> Vec<u32> {
        let query = wasm().get_global_data().append_and_reply().build();
        get_reply(env.query(canister, "query", query))
            .as_chunks::<4>()
            .0
            .iter()
            .map(|code| u32::from_le_bytes(*code))
            .collect()
    };

    // Fill the canister's queue to its own subnet with outcalls that never get a response.
    env.execute_ingress(canister, "update", outcalls(DEFAULT_QUEUE_CAPACITY))
        .unwrap();
    env.tick();
    let in_flight = env.canister_http_request_contexts();
    assert_eq!(in_flight.len(), DEFAULT_QUEUE_CAPACITY);
    env.execute_ingress(canister, "update", outcalls(1))
        .unwrap_err()
        .assert_contains(ErrorCode::CanisterCalledTrap, "call_perform failed");

    // Run rounds 300ms apart from the deadline on, as on mainnet. The callbacks still
    // expire (`SYS_UNKNOWN`) before the outcalls' timeout rejects can reach them.
    let deadline = Time::from(in_flight.values().next().unwrap().request.deadline);
    env.advance_time(deadline.saturating_duration_since(env.get_time()));
    while env.get_time() <= deadline + Duration::from_secs(1) {
        env.advance_time(Duration::from_millis(300));
        // Unlike `tick()`, this builds the payload that times the outcalls out.
        env.execute_round();
    }
    assert_eq!(
        reject_codes(),
        vec![RejectCode::SysUnknown as u32; DEFAULT_QUEUE_CAPACITY]
    );
    assert!(env.canister_http_request_contexts().is_empty());

    // The timeout rejects arrive late and are dropped, but their refunds are credited.
    let refund: Cycles = in_flight
        .values()
        .map(|context| context.request.payment)
        .sum();
    let balance_before = env.cycle_balance(canister);
    env.tick();
    assert_eq!(env.cycle_balance(canister), balance_before + refund.get());
    assert_eq!(reject_codes().len(), DEFAULT_QUEUE_CAPACITY);

    // A new outcall goes through right away.
    env.execute_ingress(canister, "update", outcalls(1))
        .unwrap();
    env.tick();
    assert_eq!(env.canister_http_request_contexts().len(), 1);
}

#[test]
fn bounded_wait_http_request_delivers_4mb_response() {
    const MAX_RESPONSE_BYTES: u64 = 4_000_000;

    for is_replicated in [None, Some(false)] {
        let env = application_subnet_with_payload_builder();
        let canister = create_canister_with_cycles(
            &env,
            UNIVERSAL_CANISTER_NO_HEARTBEAT_WASM.to_vec(),
            None,
            INITIAL_CYCLES_BALANCE,
        );
        let args = CanisterHttpRequestArgs {
            url: "https://example.com".to_string(),
            max_response_bytes: Some(MAX_RESPONSE_BYTES),
            headers: BoundedHttpHeaders::new(vec![]),
            body: None,
            method: HttpMethod::GET,
            transform: None,
            is_replicated,
            pricing_version: None,
        };
        // Records the size of the reply, or the reject message.
        let outcall = wasm()
            .call_simple_with_cycles_and_best_effort_response(
                IC_00,
                Method::HttpRequest,
                call_args()
                    .other_side(args.encode())
                    .on_reply(
                        wasm()
                            .msg_arg_data_size()
                            .int_to_blob()
                            .append_to_global_data(),
                    )
                    .on_reject(wasm().reject_message().append_to_global_data()),
                Cycles::new(100 * B),
                MAX_CALL_TIMEOUT_SECONDS,
            )
            .reply()
            .build();
        let global_data = || {
            let query = wasm().get_global_data().append_and_reply().build();
            get_reply(env.query(canister, "query", query))
        };

        env.execute_ingress(canister, "update", outcall).unwrap();
        env.tick();
        let Some((id, context)) = env.canister_http_request_contexts().into_iter().next() else {
            // Route the reject to the canister.
            env.tick();
            env.tick();
            panic!(
                "outcall rejected: {}",
                String::from_utf8_lossy(&global_data())
            );
        };

        let reply = Encode!(&CanisterHttpResponsePayload {
            status: 200,
            headers: BoundedHttpHeaders::new(vec![]),
            body: vec![0; MAX_RESPONSE_BYTES as usize],
        })
        .unwrap();
        let content = CanisterHttpResponseContent::Success(reply.clone());
        let responders: Vec<_> = match context.replication {
            Replication::NonReplicated(node_id) => vec![node_id],
            _ => env.nodes.iter().map(|node| node.node_id).collect(),
        };
        env.mock_canister_http_response_for_nodes(
            id.get(),
            responders
                .into_iter()
                .map(|node_id| {
                    (
                        node_id,
                        (content.clone(), CanisterHttpPaymentReceipt::default()),
                    )
                })
                .collect(),
        );
        // Include the response in a block, route it to the canister and run the callback.
        for _ in 0..5 {
            env.execute_round();
        }

        let global_data = global_data();
        assert_eq!(
            global_data,
            (reply.len() as u32).to_le_bytes(),
            "{is_replicated:?}: {}",
            String::from_utf8_lossy(&global_data)
        );
    }
}

/// An outcall made by a bounded-wait call may send a request of up to 4,000,000 bytes,
/// one made by an unbounded-wait call one of up to 2,000,000 bytes.
#[test]
fn bounded_wait_http_request_sends_4mb_request() {
    for (bounded_wait, body_size, admitted) in [(true, 4_000_000, true), (false, 2_000_001, false)]
    {
        let env = application_subnet_with_payload_builder();
        let canister = create_canister_with_cycles(
            &env,
            UNIVERSAL_CANISTER_NO_HEARTBEAT_WASM.to_vec(),
            None,
            INITIAL_CYCLES_BALANCE,
        );
        let args = |body: Vec<u8>| {
            CanisterHttpRequestArgs {
                url: "https://example.com".to_string(),
                max_response_bytes: None,
                headers: BoundedHttpHeaders::new(vec![]),
                body: Some(body),
                method: HttpMethod::POST,
                transform: None,
                is_replicated: None,
                pricing_version: None,
            }
            .encode()
        };
        // The canister builds the body itself: the ingress message carrying the
        // canister's instructions could not hold it.
        let without_body = args(vec![]);
        let with_body = args(vec![7; body_size]);
        let length_start = without_body
            .iter()
            .zip(&with_body)
            .position(|(a, b)| a != b)
            .unwrap();
        let body_start = length_start + with_body.len() - without_body.len() + 1 - body_size;
        assert!(
            with_body[body_start..body_start + body_size]
                .iter()
                .all(|b| *b == 7)
        );
        let encoded_args = wasm()
            .push_bytes(&with_body[..body_start])
            .push_equal_bytes(7, body_size as u32)
            .concat()
            .push_bytes(&with_body[body_start + body_size..])
            .concat()
            .build();
        let call_args = call_args()
            .eval_other_side(encoded_args)
            .on_reject(wasm().reject_message().append_to_global_data());
        let outcall = if bounded_wait {
            wasm().call_simple_with_cycles_and_best_effort_response(
                IC_00,
                Method::HttpRequest,
                call_args,
                Cycles::new(100 * B),
                MAX_CALL_TIMEOUT_SECONDS,
            )
        } else {
            wasm().call_with_cycles(IC_00, Method::HttpRequest, call_args, Cycles::new(100 * B))
        }
        .reply()
        .build();
        let global_data = || {
            let query = wasm().get_global_data().append_and_reply().build();
            get_reply(env.query(canister, "query", query))
        };

        env.execute_ingress(canister, "update", outcall).unwrap();
        env.tick();
        let contexts = env.canister_http_request_contexts();
        if admitted {
            let Some((_, context)) = contexts.into_iter().next() else {
                // Route the reject to the canister.
                env.tick();
                env.tick();
                panic!(
                    "outcall rejected: {}",
                    String::from_utf8_lossy(&global_data())
                );
            };
            assert_eq!(context.body.map(|body| body.len()), Some(body_size));
        } else {
            assert!(contexts.is_empty());
            // Route the reject to the canister.
            env.tick();
            env.tick();
            let message = String::from_utf8_lossy(&global_data()).to_string();
            assert!(
                message.ends_with(&format!("{body_size} exceeds 2000000")),
                "{message}"
            );
        }
    }
}

/// A flexible outcall made by a bounded-wait call delivers responses that exceed
/// 2 MiB in total.
#[test]
fn bounded_wait_flexible_http_request_delivers_responses_above_2mib() {
    const RESPONSE_BODY_BYTES: usize = 1_500_000;

    let env = application_subnet_with_payload_builder();
    let canister = create_canister_with_cycles(
        &env,
        UNIVERSAL_CANISTER_NO_HEARTBEAT_WASM.to_vec(),
        None,
        INITIAL_CYCLES_BALANCE,
    );
    let args = FlexibleCanisterHttpRequestArgs {
        url: "https://example.com".to_string(),
        max_response_bytes: Some(2_000_000),
        headers: BoundedHttpHeaders::new(vec![]),
        body: None,
        method: HttpMethod::GET,
        transform: None,
        replication: Some(ReplicationCounts {
            total_requests: 2,
            min_responses: 2,
            max_responses: 2,
        }),
    };
    // Records the size of the reply, or the reject message.
    let outcall = wasm()
        .call_simple_with_cycles_and_best_effort_response(
            IC_00,
            Method::FlexibleHttpRequest,
            call_args()
                .other_side(args.encode())
                .on_reply(
                    wasm()
                        .msg_arg_data_size()
                        .int_to_blob()
                        .append_to_global_data(),
                )
                .on_reject(wasm().reject_message().append_to_global_data()),
            Cycles::new(100 * B),
            MAX_CALL_TIMEOUT_SECONDS,
        )
        .reply()
        .build();
    let global_data = || {
        let query = wasm().get_global_data().append_and_reply().build();
        get_reply(env.query(canister, "query", query))
    };

    env.execute_ingress(canister, "update", outcall).unwrap();
    env.tick();
    let Some((id, context)) = env.canister_http_request_contexts().into_iter().next() else {
        // Route the reject to the canister.
        env.tick();
        env.tick();
        panic!(
            "outcall rejected: {}",
            String::from_utf8_lossy(&global_data())
        );
    };
    let Replication::Flexible { committee, .. } = &context.replication else {
        panic!("not a flexible outcall: {:?}", context.replication);
    };

    let response = CanisterHttpResponsePayload {
        status: 200,
        headers: BoundedHttpHeaders::new(vec![]),
        body: vec![0; RESPONSE_BODY_BYTES],
    };
    let content = CanisterHttpResponseContent::Success(Encode!(&response).unwrap());
    env.mock_canister_http_response_for_nodes(
        id.get(),
        committee
            .iter()
            .map(|node_id| {
                (
                    *node_id,
                    (content.clone(), CanisterHttpPaymentReceipt::default()),
                )
            })
            .collect(),
    );
    // Include the responses in a block, route them to the canister and run the callback.
    for _ in 0..5 {
        env.execute_round();
    }

    let reply = Encode!(&FlexibleHttpRequestResult::Ok(vec![
        response.clone(),
        response
    ]))
    .unwrap();
    assert!(reply.len() > 2 * 1024 * 1024);
    let global_data = global_data();
    assert_eq!(
        global_data,
        (reply.len() as u32).to_le_bytes(),
        "{}",
        String::from_utf8_lossy(&global_data)
    );
}

#[test]
fn test_malicious_input() {
    let env = StateMachineBuilder::new()
        .with_subnet_type(SubnetType::Application)
        .build();

    let wasm = wat::parse_str(
            r#"(module
                  (import "ic0" "msg_reply" (func $msg_reply))
                  (import "ic0" "msg_reply_data_append"
                    (func $msg_reply_data_append (param i32) (param i32)))
                  (import "ic0" "msg_arg_data_size"
                    (func $msg_arg_data_size (result i32)))
                  (import "ic0" "msg_arg_data_copy"
                    (func $msg_arg_data_copy (param i32) (param i32) (param i32)))
                  (import "ic0" "msg_caller_size"
                    (func $msg_caller_size (result i32)))
                  (import "ic0" "msg_caller_copy"
                    (func $msg_caller_copy (param i32) (param i32) (param i32)))
                  (import "ic0" "data_certificate_copy"
                    (func $data_certificate_copy (param i32) (param i32) (param i32)))
                  (import "ic0" "data_certificate_size"
                    (func $data_certificate_size (result i32)))
                  (import "ic0" "data_certificate_present"
                    (func $data_certificate_present (result i32)))
                  (import "ic0" "certified_data_set"
                    (func $certified_data_set (param i32) (param i32)))
                  (import "ic0" "call_new"
                    (func $ic0_call_new
                    (param i32 i32)
                    (param $method_name_src i32)    (param $method_name_len i32)
                    (param $reply_fun i32)          (param $reply_env i32)
                    (param $reject_fun i32)         (param $reject_env i32)
                  ))
                  (import "ic0" "call_perform" (func $ic0_call_perform (result i32)))

                  (func $proxy_msg_reply_data_append
                    (call $msg_arg_data_copy (i32.const 0) (i32.const 0) (call $msg_arg_data_size))
                    (call $msg_reply_data_append (i32.load (i32.const 0)) (i32.load (i32.const 4)))
                    (call $msg_reply))

                  (func $proxy_msg_arg_data_copy_from_buffer_without_input
                    (call $msg_arg_data_copy (i32.const 0) (i32.const 0) (i32.const 10)))

                  (func $proxy_msg_arg_data_copy_to_oob_buffer
                    (call $msg_arg_data_copy (i32.const 65536) (i32.const 0) (i32.const 10))
                    (call $msg_reply))

                  (func $proxy_msg_arg_data_copy_return_last_4_bytes
                    (call $msg_arg_data_copy (i32.const 0) (i32.const 0) (i32.const 65536))
                    (call $msg_reply_data_append (i32.const 65532) (i32.const 4))
                    (call $msg_reply))

                  ;; All the function below are not used
                  (func $proxy_data_certificate_present
                    (i32.const 0)
                    (call $data_certificate_present)
                    (i32.store)
                    (call $msg_reply_data_append (i32.const 0) (i32.const 1))
                    (call $msg_reply))

                  (func $proxy_certified_data_set
                    (call $msg_arg_data_copy (i32.const 0) (i32.const 0) (call $msg_arg_data_size))
                    (call $certified_data_set (i32.const 0) (call $msg_arg_data_size))
                    (call $msg_reply_data_append (i32.const 0) (call $msg_arg_data_size))
                    (call $msg_reply))

                  (func $proxy_data_certificate_copy
                    (call $data_certificate_copy (i32.const 0) (i32.const 0) (i32.const 32))
                    (call $msg_reply_data_append (i32.const 0) (i32.const 32))
                    (call $msg_reply))

                  (func $f_100 (result i32)
                    i32.const 100)
                  (func $f_200 (result i32)
                    i32.const 200)

                  (type $return_i32 (func (result i32))) ;; if this was f32, type checking would fail
                  (func $callByIndex
                    (i32.const 0)
                    (call_indirect (type $return_i32) (i32.const 0))
                    (i32.store)
                    (call $msg_reply_data_append (i32.const 0) (i32.const 4))
                    (call $msg_reply))

                  (table funcref (elem $f_100 $f_200))
                  (memory $memory 1)
                  (export "memory" (memory $memory))
                  (export "canister_query callByIndex" (func $callByIndex))
                  (export "canister_query proxy_msg_reply_data_append" (func $proxy_msg_reply_data_append))
                  (export "canister_query proxy_msg_arg_data_copy_from_buffer_without_input" (func $proxy_msg_arg_data_copy_from_buffer_without_input))
                  (export "canister_query proxy_msg_arg_data_copy_to_oob_buffer" (func $proxy_msg_arg_data_copy_to_oob_buffer))
                  (export "canister_query proxy_data_certificate_present" (func $proxy_data_certificate_present))
                  (export "canister_update proxy_certified_data_set" (func $proxy_certified_data_set))
                  (export "canister_query proxy_data_certificate_copy" (func $proxy_data_certificate_copy))
                  )"#,
        ).unwrap();

    let canister_id = create_canister_with_cycles(&env, wasm.clone(), None, INITIAL_CYCLES_BALANCE);

    helper_tests_for_illegal_wasm_memory_access(&env, &canister_id);

    helper_tests_for_stale_data_in_buffer_between_calls(&env, &canister_id);

    helper_tests_for_illegal_data_buffer_access(&env, &canister_id);
}

fn helper_tests_for_illegal_wasm_memory_access(env: &StateMachine, canister_id: &CanisterId) {
    // msg_reply_data_append(0, 65536) => expect no error
    let ret_val = env.query(
        *canister_id,
        "proxy_msg_reply_data_append",
        vec![0, 0, 0, 0, 0, 0, 1, 0],
    );

    assert!(
        ret_val.is_ok(),
        "msg_reply_data_append(0, 65536) failed. Error: {}",
        ret_val.unwrap_err()
    );

    // msg_reply_data_append(0, 65537) => expect no error
    let ret_val = env
        .query(
            *canister_id,
            "proxy_msg_reply_data_append",
            vec![0, 0, 0, 0, 1, 0, 1, 0],
        )
        .unwrap_err();

    assert_eq!(ret_val.code(), ErrorCode::CanisterContractViolation);

    let containing_str =
        "violated contract: msg.reply: src=0 + length=65537 exceeds the slice size=65536";

    assert!(
        ret_val.description().contains(containing_str),
        "expected msg_reply_data_append(0, 65537) to fail"
    );

    // msg_reply_data_append(65536, 10) => expect error
    let ret_val = env
        .query(
            *canister_id,
            "proxy_msg_reply_data_append",
            vec![0, 0, 1, 0, 10, 0, 0, 0],
        )
        .unwrap_err();

    assert_eq!(ret_val.code(), ErrorCode::CanisterContractViolation);

    let containing_str =
        "violated contract: msg.reply: src=65536 + length=10 exceeds the slice size=65536";

    assert!(
        ret_val.description().contains(containing_str),
        "expected msg_reply_data_append(65536, 10) to fail"
    );
}

fn helper_tests_for_stale_data_in_buffer_between_calls(
    env: &StateMachine,
    canister_id: &CanisterId,
) {
    // Between every query the input data buffer is expected to be reset
    // and no stale data from previous query can be found. The following
    // test check this case
    let mut input = vec![10; (32 * 1024) + 8];
    for i in input.iter_mut().take(8) {
        *i = 0;
    }
    input[0] = 8; //bytes 0x00 0x00 0x00 0x08 start index = 8 - Little Endian
    input[5] = 128; //bytes 0x00 0x00 0x80 0x00 size = 32768 - Little Endian
    let ret_val = env.query(*canister_id, "proxy_msg_reply_data_append", input);

    assert!(
        ret_val.is_ok(),
        "Check for stale data step 1 failed. Error: {}",
        ret_val.unwrap_err()
    );

    let data = match ret_val.unwrap() {
        WasmResult::Reply(data) => data,
        WasmResult::Reject(msg) => panic!("Unexpected reject {msg}."),
    };

    assert_eq!(
        [10, 10, 10, 10],
        &data[0..4],
        "first read - expected [10, 10, 10, 10] at data index 0 to 4 {:?}",
        &data[0..4]
    );
    assert_eq!(
        [10, 10, 10, 10],
        &data[32764..32768],
        "first read - expected [10, 10, 10, 10] at data index 32765 to 32768 {:?}",
        &data[32764..32768]
    );

    let ret_val = env.query(
        *canister_id,
        "proxy_msg_reply_data_append",
        vec![8, 0, 0, 0, 0, 128, 0, 0],
    );

    assert!(
        ret_val.is_ok(),
        "Check for stale data step 2 failed. Error: {}",
        ret_val.unwrap_err()
    );

    let data = match ret_val.unwrap() {
        WasmResult::Reply(data) => data,
        WasmResult::Reject(msg) => panic!("Unexpected reject {msg}."),
    };

    assert_eq!(
        [0, 0, 0, 0],
        &data[0..4],
        "second read - stale data present, expected [0, 0, 0, 0] at data index 0 to 4 {:?}",
        &data[0..4]
    );
    assert_eq!(
        [0, 0, 0, 0],
        &data[32764..32768],
        "second read - stale data present, expected [0, 0, 0, 0] at data index 32765 to 32768 {:?}",
        &data[32764..32768]
    );
}

fn helper_tests_for_illegal_data_buffer_access(env: &StateMachine, canister_id: &CanisterId) {
    // No input given but still read the input buffer
    let ret_val = env
        .query(
            *canister_id,
            "proxy_msg_arg_data_copy_from_buffer_without_input",
            vec![],
        )
        .unwrap_err();

    assert_eq!(ret_val.code(), ErrorCode::CanisterContractViolation);

    let containing_str = "violated contract: ic0.msg_arg_data_copy payload: src=0 + length=10 exceeds the slice size=0";

    assert!(
        ret_val.description().contains(containing_str),
        "Should return error if try to read input buffer on no input"
    );

    // copy data from argument buffer to out of bound internal buffer
    let ret_val = env
        .query(
            *canister_id,
            "proxy_msg_arg_data_copy_to_oob_buffer",
            vec![1; 10],
        )
        .unwrap_err();

    assert_eq!(ret_val.code(), ErrorCode::CanisterContractViolation);

    let containing_str = "violated contract: ic0.msg_arg_data_copy heap: src=65536 + length=10 exceeds the slice size=65536";

    assert!(
        ret_val.description().contains(containing_str),
        "Should return error if input data is copied to out of bound internal buffer. Instead, it returns unexpected message: {}.",
        ret_val.description()
    );
}

fn fetch_wasm_memory_limit(env: &StateMachine, canister_id: CanisterId) -> NumBytes {
    let limit: u64 = env
        .canister_status(canister_id)
        .unwrap()
        .unwrap()
        .settings()
        .wasm_memory_limit()
        .0
        .try_into()
        .unwrap();
    NumBytes::new(limit)
}

#[test]
fn set_wasm_memory_limit_below_memory_usage() {
    let env = StateMachineBuilder::new()
        .with_subnet_type(SubnetType::Application)
        .build();

    let wat = r#"(module
        (import "ic0" "msg_reply" (func $msg_reply))
        (func (export "canister_update test") (call $msg_reply))
        (memory $memory 65535)
    )"#;

    let canister_id = env
        .install_canister_with_cycles(
            wat::parse_str(wat).unwrap(),
            vec![],
            Some(
                CanisterSettingsArgsBuilder::new()
                    .with_wasm_memory_limit(10_000_000_000)
                    .build(),
            ),
            Cycles::new(1_000_000 * B),
        )
        .unwrap();

    let wasm_memory_limit = fetch_wasm_memory_limit(&env, canister_id);
    assert_eq!(wasm_memory_limit, NumBytes::new(10_000_000_000));

    env.update_settings(
        &canister_id,
        CanisterSettingsArgsBuilder::new()
            .with_wasm_memory_limit(10)
            .build(),
    )
    .unwrap();

    let wasm_memory_limit = fetch_wasm_memory_limit(&env, canister_id);
    assert_eq!(wasm_memory_limit, NumBytes::new(10));

    let err = env
        .execute_ingress(
            canister_id,
            "test",
            wasm().push_bytes(&[1, 2, 3]).append_and_reply().build(),
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::CanisterWasmMemoryLimitExceeded);
}

#[test]
fn set_wasm_memory_limit_to_4_gib() {
    let env = StateMachineBuilder::new()
        .with_subnet_type(SubnetType::Application)
        .build();

    let initial_cycles = Cycles::new(1_000_000 * B);
    let canister_id = create_universal_canister_with_cycles(&env, None, initial_cycles);

    env.update_settings(
        &canister_id,
        CanisterSettingsArgsBuilder::new()
            .with_wasm_memory_limit(4 * 1024 * 1024 * 1024)
            .build(),
    )
    .unwrap();

    let wasm_memory_limit = fetch_wasm_memory_limit(&env, canister_id);
    assert_eq!(wasm_memory_limit, NumBytes::new(4 * 1024 * 1024 * 1024));

    let result = env
        .execute_ingress(
            canister_id,
            "update",
            wasm().push_bytes(&[1, 2, 3]).append_and_reply().build(),
        )
        .unwrap();
    assert_eq!(result, WasmResult::Reply(vec![1, 2, 3]));
}

#[test]
fn set_wasm_memory_limit_to_zero() {
    let env = StateMachineBuilder::new()
        .with_subnet_type(SubnetType::Application)
        .build();

    let initial_cycles = Cycles::new(1_000_000 * B);
    let canister_id = create_universal_canister_with_cycles(&env, None, initial_cycles);

    env.update_settings(
        &canister_id,
        CanisterSettingsArgsBuilder::new()
            .with_wasm_memory_limit(0)
            .build(),
    )
    .unwrap();

    let wasm_memory_limit = fetch_wasm_memory_limit(&env, canister_id);
    assert_eq!(wasm_memory_limit, NumBytes::new(0));

    // The Wasm memory limit of 0 means that there is no limit.
    let result = env
        .execute_ingress(
            canister_id,
            "update",
            wasm().push_bytes(&[1, 2, 3]).append_and_reply().build(),
        )
        .unwrap();
    assert_eq!(result, WasmResult::Reply(vec![1, 2, 3]));
}

#[test]
fn set_wasm_memory_limit_from_another_canister() {
    let env = StateMachineBuilder::new()
        .with_subnet_type(SubnetType::Application)
        .build();

    let initial_cycles = Cycles::new(1_000_000 * B);
    let canister1 = create_universal_canister_with_cycles(&env, None, initial_cycles);
    let canister2 = create_universal_canister_with_cycles(
        &env,
        Some(
            CanisterSettingsArgsBuilder::new()
                .with_controllers(vec![PrincipalId::new_anonymous(), canister1.get()])
                .build(),
        ),
        initial_cycles,
    );

    let result = env
        .execute_ingress(
            canister1,
            "update",
            wasm()
                .call_simple(
                    IC_00,
                    "update_settings",
                    call_args()
                        .other_side(
                            UpdateSettingsArgs {
                                canister_id: canister2.get(),
                                settings: CanisterSettingsArgsBuilder::new()
                                    .with_wasm_memory_limit(4 * 1024 * 1024 * 1024)
                                    .build(),
                                sender_canister_version: None,
                            }
                            .encode(),
                        )
                        .on_reply(wasm().message_payload().append_and_reply())
                        .on_reject(wasm().reject_message().reject()),
                )
                .build(),
        )
        .unwrap();

    assert_eq!(result, WasmResult::Reply(EmptyBlob.encode()));

    let wasm_memory_limit = fetch_wasm_memory_limit(&env, canister2);
    assert_eq!(wasm_memory_limit, NumBytes::new(4 * 1024 * 1024 * 1024));

    let result = env
        .execute_ingress(
            canister2,
            "update",
            wasm().push_bytes(&[1, 2, 3]).append_and_reply().build(),
        )
        .unwrap();
    assert_eq!(result, WasmResult::Reply(vec![1, 2, 3]));
}

#[test]
fn canister_create_with_default_wasm_memory_limit() {
    let env = StateMachineBuilder::new()
        .with_subnet_type(SubnetType::Application)
        .build();

    let initial_cycles = Cycles::new(400 * B);
    let canister_id = create_universal_canister_with_cycles(&env, None, initial_cycles);

    let wasm_memory_limit = fetch_wasm_memory_limit(&env, canister_id);
    assert_eq!(wasm_memory_limit, DEFAULT_WASM_MEMORY_LIMIT);
}

/// Even if a Wasm module has inital memory size 0, it is allowed to have data
/// segments of length 0 inserted at address 0. This test checks that such data
/// segments don't trigger any of our critical errors.
#[test]
fn no_critical_error_on_empty_data_segment() {
    let env = StateMachine::new();
    let wat: &str = r#"
        (module
            (memory (;0;) i64 0)
            (data (;0;) (i64.const 0) "")
        )
    "#;
    let _id = env.install_canister_wat(wat, vec![], None);

    // A module with an empty data segment outside of memory should fail to
    // install, but not trigger any critical errors.
    let wat: &str = r#"
        (module
            (memory (;0;) i64 0)
            (data (;0;) (i64.const 1) "")
        )
    "#;
    let wasm = wat::parse_str(wat).unwrap();
    let id = env.create_canister(None);
    let error = env
        .install_wasm_in_mode(id, CanisterInstallMode::Install, wasm, vec![])
        .unwrap_err();
    error.assert_contains(
        ErrorCode::CanisterInvalidWasm,
        "Wasm module has invalid data segment of 0 bytes at 1.",
    );
}

/// Verifies that canister liquid cycle balance can be used to transfer as many cycles as possible.
#[test]
fn test_canister_liquid_cycle_balance() {
    let env = StateMachine::new_with_config(StateMachineConfig::new(
        SubnetConfig::new(SubnetType::Application),
        HypervisorConfig::default(),
    ));

    // Install the universal canister.
    let canister_id = create_universal_canister_with_cycles(&env, None, INITIAL_CYCLES_BALANCE);

    // Read the liquid cycle balance of the universal canister.
    let res = env
        .execute_ingress(
            canister_id,
            "update",
            wasm().liquid_cycles_balance128().append_and_reply().build(),
        )
        .unwrap();
    let liquid_balance = match res {
        WasmResult::Reply(blob) => u128::from_le_bytes(blob.try_into().unwrap()),
        WasmResult::Reject(msg) => panic!("Unexpected reject: {msg}"),
    };

    // Install another universal canister to receive as many cycles as possible from the existing universal canister.
    let callee = create_universal_canister_with_cycles(&env, None, INITIAL_CYCLES_BALANCE);

    // Make an inter-canister call to the other universal canister attaching the maximum amount of cycles.
    // The other universal canister accepts as many cycles as possible and replies with the actual amount of accepted cycles.
    // The caller universal canister then forwards the actual amount of accepted cycles in the ingress message reply.
    let res = env
        .execute_ingress(
            canister_id,
            "update",
            wasm()
                .call_with_max_cycles(
                    callee,
                    "update",
                    call_args()
                        .other_side(wasm().accept_cycles(u128::MAX).append_and_reply().build())
                        .on_reject(wasm().reject_message().trap())
                        .on_reply(wasm().message_payload().append_and_reply()),
                )
                .build(),
        )
        .unwrap();
    let accepted_cycles = match res {
        WasmResult::Reply(blob) => u128::from_le_bytes(blob.try_into().unwrap()),
        WasmResult::Reject(msg) => panic!("Unexpected reject: {msg}"),
    };
    assert_lt!(0, accepted_cycles);
    assert_lt!(accepted_cycles, liquid_balance);

    // Lost cycles consist of the cost of an inter-canister call and the cost of an ingress message.
    // We assert that the lost cycles are less than 100B (this value was derived by printing the actual value in the test and rounding up)
    // and that the accepted cycles are way more than that.
    let lost_cycles = liquid_balance - accepted_cycles;
    assert_lt!(lost_cycles, 100 * B);
    // The base_per_second_fee raises the freeze threshold by ~26B, reducing the liquid balance (and thus
    // accepted cycles) by that amount relative to INITIAL_CYCLES_BALANCE; allow 150B total overhead.
    assert_gt!(accepted_cycles, INITIAL_CYCLES_BALANCE.get() - 150 * B);

    // Finally, we assert that the cycles have indeed moved from one universal canister to the other one.
    // The remaining balance of the sender is approximately the freeze threshold (which is ~26B higher than
    // before due to the base_per_second_fee) plus unspent execution budget, so allow up to 200B.
    let balance = env.cycle_balance(canister_id);
    assert_lt!(balance, 200 * B);
    // The receiver now holds the joint cycles balance of both canisters at the beginning minus some overhead.
    let receiver_balance = env.cycle_balance(callee);
    assert_gt!(receiver_balance, 2 * INITIAL_CYCLES_BALANCE.get() - 200 * B);
}

/// Test that a message which results in many calls with large payloads (2 GB in
/// total) hits the instruction limit. This ensures that we don't have messages
/// over 2GB being sent over the sandbox IPC channel.
#[test]
fn large_ipc_call_fails() {
    let wasm = canister_test::Project::cargo_bin_maybe_from_env("call_loop_canister", &[]);
    let subnet_config = SubnetConfig::new(SubnetType::System);
    let instruction_limit = subnet_config.scheduler_config.max_instructions_per_message;
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            subnet_config,
            HypervisorConfig::default(),
        )))
        .build();

    let canister_id = env
        .install_canister_with_cycles(wasm.bytes(), vec![], None, INITIAL_CYCLES_BALANCE)
        .unwrap();

    // Canister takes the number of bytes to send during one message in
    // megabytes. We send 2 GB total.
    let err = env
        .execute_ingress(canister_id, "send_calls", Encode!(&(2 * 1024_u32)).unwrap())
        .unwrap_err();
    let expected_error = format!(
        "Error from Canister \
        rwlgt-iiaaa-aaaaa-aaaaa-cai: Canister exceeded the limit of {instruction_limit} instructions \
        for single message execution."
    );
    err.assert_contains(ErrorCode::CanisterInstructionLimitExceeded, &expected_error);
}

#[test]
fn get_canister_metadata() {
    let env = StateMachine::new();
    let canister_with_metadata = env.install_canister_wat(
        r#"(module
(memory $memory 1)
(export "memory" (memory $memory))
(@custom "icp:public my_public_section" "my_public_section_value")
)"#,
        vec![],
        None,
    );
    let universal_canister =
        create_universal_canister_with_cycles(&env, None, INITIAL_CYCLES_BALANCE);
    let canister_metadata_args =
        CanisterMetadataRequest::new(canister_with_metadata, "my_public_section".to_string())
            .encode();

    // Call the canister metadata method through an inter-canister call should succeed.
    let get_canister_metadata = wasm()
        .call_simple(
            IC_00,
            Method::CanisterMetadata,
            call_args().other_side(canister_metadata_args.clone()),
        )
        .build();
    let res = env
        .execute_ingress(universal_canister, "update", get_canister_metadata)
        .unwrap();
    let reply = match res {
        WasmResult::Reply(blob) => blob,
        WasmResult::Reject(msg) => panic!("Unexpected reject: {msg}"),
    };
    let response = CanisterMetadataResponse::decode(&reply).unwrap();
    assert_eq!(response.value(), b"my_public_section_value");

    // Call the canister metadata method through an ingress message should fail.
    let err = env
        .execute_ingress(IC_00, Method::CanisterMetadata, canister_metadata_args)
        .unwrap_err();
    err.assert_contains(
        ErrorCode::CanisterRejectedMessage,
        "Only canisters can call ic00 method canister_metadata",
    );
}

fn list_canisters_count(env: &StateMachine) -> u64 {
    fetch_histogram_vec_stats(
        env.metrics_registry(),
        "execution_subnet_message_duration_seconds",
    )
    .get(&labels(&[
        ("method_name", "ic00_list_canisters"),
        ("outcome", "finished"),
        ("status", "success"),
        ("speed", "fast"),
    ]))
    .map_or(0, |stats| stats.count)
}

// `list_canisters` consumes round instructions according to its cost model (a
// base cost plus a per-canister cost). This test checks that the round
// instruction limit is respected: when many `list_canisters` calls are pending
// at once, the per-round subnet-message instruction budget only allows some of
// them to execute per round, so the rest are deferred to later rounds (i.e. not
// all calls execute in the same round).
#[test]
fn list_canisters_respects_round_instruction_limit() {
    // Keep in sync with `list_canisters_instructions` in `execution/common.rs`.
    const BASE_INSTRUCTIONS: u64 = 20_000_000;
    const INSTRUCTIONS_PER_CANISTER: u64 = 16_000;
    // Number of concurrent `list_canisters` calls. Chosen large enough that they
    // cannot all fit within a single round's subnet-message instruction budget
    // (`max_instructions_per_round / 16`, which with the default configuration
    // fits at most ~12 calls of ~20M instructions each).
    const NUM_CALLS: u64 = 30;

    // The admin canister is created first so that it gets the first canister ID
    // in the subnet's range, matching the configured subnet admin.
    let admin = CanisterId::from_u64(0);
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            SubnetConfig::new(SubnetType::Application),
            HypervisorConfig::default(),
        )))
        .with_subnet_type(SubnetType::Application)
        .with_cost_schedule(CanisterCyclesCostSchedule::Free)
        .with_subnet_admins(vec![admin.get()])
        .build();

    let admin_canister = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );
    assert_eq!(admin_canister, admin);

    // Create an additional canister so that the subnet hosts more than just
    // the admin canister, exercising the per-canister cost of `list_canisters`.
    create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );

    let num_canisters = env.get_latest_state().num_canisters() as u64;
    assert_eq!(num_canisters, 2);
    let cost_per_call = BASE_INSTRUCTIONS + INSTRUCTIONS_PER_CANISTER * num_canisters;

    // Build an update that fires `NUM_CALLS` concurrent `list_canisters`
    // inter-canister calls (ignoring their responses) and then replies. After
    // this single message executes, all `NUM_CALLS` calls are pending as subnet
    // messages at the same time.
    let mut update = wasm();
    for _ in 0..NUM_CALLS {
        update = update.call_simple(
            CanisterId::ic_00(),
            "list_canisters",
            call_args()
                .other_side(EmptyBlob.encode())
                .on_reply(wasm().noop())
                .on_reject(wasm().noop()),
        );
    }
    let update = update.reply().build();

    // `send_ingress` executes a single round in which the update runs and
    // enqueues all `NUM_CALLS` calls; they are only drained in subsequent rounds.
    let instructions_baseline = env.subnet_message_instructions();
    let calls_baseline = list_canisters_count(&env);
    assert_eq!(calls_baseline, 0);
    env.send_ingress(
        PrincipalId::new_anonymous(),
        admin_canister,
        "update",
        update,
    );

    // Execute rounds one at a time, tracking after each round how many
    // `list_canisters` calls have been executed so far, using the
    // `execution_subnet_message_duration_seconds` metric to count them
    // explicitly (rather than inferring the count from consumed instructions).
    let executed_so_far = || list_canisters_count(&env) - calls_baseline;
    let mut executed_per_round = vec![];
    for _ in 0..100 {
        env.tick();
        executed_per_round.push(executed_so_far());
        if executed_so_far() == NUM_CALLS {
            break;
        }
    }

    // Not all `list_canisters` calls were executed in the same round: there is a
    // round after which some but not all of them had been executed.
    assert!(
        executed_per_round.iter().any(|&n| n > 0 && n < NUM_CALLS),
        "expected list_canisters calls to be spread across rounds, got progression {:?}",
        executed_per_round,
    );
    // Eventually all of them were executed.
    assert_eq!(*executed_per_round.last().unwrap(), NUM_CALLS);
    // Each executed call was charged exactly per the cost model, confirming the
    // round instruction accounting.
    assert_eq!(
        env.subnet_message_instructions() - instructions_baseline,
        (NUM_CALLS * cost_per_call) as f64
    );
}

// A subnet admin canister can call `list_canisters` via an inter-canister
// call and receives a successful response. Coalescing of the returned
// canister ID ranges is tested separately by `test_list_canisters_success` in
// `query_handler/tests.rs`.
#[test]
fn list_canisters_via_inter_canister_call_succeeds() {
    // The admin canister is created first so that it gets the first canister ID
    // in the subnet's range, matching the configured subnet admin.
    let admin = CanisterId::from_u64(0);
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            SubnetConfig::new(SubnetType::Application),
            HypervisorConfig::default(),
        )))
        .with_subnet_type(SubnetType::Application)
        .with_cost_schedule(CanisterCyclesCostSchedule::Free)
        .with_subnet_admins(vec![admin.get()])
        .build();

    let admin_canister = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );
    assert_eq!(admin_canister, admin);

    let list_canisters = wasm()
        .call_simple(
            CanisterId::ic_00(),
            "list_canisters",
            call_args().other_side(EmptyBlob.encode()),
        )
        .build();
    let reply = get_reply(env.execute_ingress(admin_canister, "update", list_canisters));
    ListCanistersResponse::decode(&reply).unwrap();
}

// A non-admin canister calling `list_canisters` via an inter-canister call is
// rejected, and the rejected call must not consume any round instructions:
// instructions are only deducted from the round limits for a successful call,
// per the cost model checked by `list_canisters_respects_round_instruction_limit`
// above.
#[test]
fn list_canisters_via_inter_canister_call_rejected_for_non_admin() {
    let admin = user_test_id(100).get();
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            SubnetConfig::new(SubnetType::Application),
            HypervisorConfig::default(),
        )))
        .with_subnet_type(SubnetType::Application)
        .with_cost_schedule(CanisterCyclesCostSchedule::Free)
        .with_subnet_admins(vec![admin])
        .build();

    let non_admin_canister = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );

    let list_canisters = wasm()
        .call_simple(
            CanisterId::ic_00(),
            "list_canisters",
            call_args()
                .other_side(EmptyBlob.encode())
                .on_reject(wasm().reject_message().reject()),
        )
        .build();

    let instructions_baseline = env.subnet_message_instructions();
    let reject = get_reject(env.execute_ingress(non_admin_canister, "update", list_canisters));
    assert!(reject.contains("Only the subnet admins can perform certain actions"));

    assert_eq!(env.subnet_message_instructions(), instructions_baseline);
}

/// Number of rounds one [`read_subnet_metrics`] takes: the ingress executes in
/// the first, the `subnet_metrics` request it makes in the second, and the reply
/// reaches the caller in the third.
const ROUNDS_PER_SUBNET_METRICS_READ: u64 = 3;

/// Calls `subnet_metrics` for the subnet under test from `caller` and returns the
/// reply. The call has to go through a canister, as `subnet_metrics` cannot be
/// called by a user.
///
/// Asserts on the way that `block_height` is the height of the block in whose
/// execution the call was processed, i.e. the second of the
/// [`ROUNDS_PER_SUBNET_METRICS_READ`] rounds this read takes.
fn read_subnet_metrics(env: &StateMachine, caller: CanisterId) -> SubnetMetricsResponse {
    let payload = SubnetMetricsArgs {
        subnet_id: env.get_subnet_id().get(),
    }
    .encode();
    let call = wasm()
        .call_simple(
            CanisterId::ic_00(),
            Method::SubnetMetrics,
            call_args()
                .other_side(payload)
                .on_reject(wasm().reject_message().reject()),
        )
        .build();

    let height_before = env.state_manager.latest_state_height().get();
    let reply = get_reply(env.execute_ingress(caller, "update", call));
    let response = SubnetMetricsResponse::decode(&reply).unwrap();
    assert_eq!(
        env.state_manager.latest_state_height().get(),
        height_before + ROUNDS_PER_SUBNET_METRICS_READ
    );
    assert_eq!(response.block_height, candid::Nat::from(height_before + 2));

    response
}

/// Covers the semantics of every `subnet_metrics` field on a running subnet:
/// `block_height` is the height of the block in whose execution the call is
/// processed (asserted by `read_subnet_metrics` on each read below), while the
/// five aggregate fields report `SystemMetadata::subnet_metrics`, which is
/// written at the end of a round and hence lags by (at least) one round.
#[test]
fn subnet_metrics_reports_the_subnets_metrics() {
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            SubnetConfig::new(SubnetType::Application),
            HypervisorConfig::default(),
        )))
        .with_subnet_type(SubnetType::Application)
        .build();
    let caller = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );

    // Message routing recomputes `canister_state_bytes` only in rounds whose
    // height is a multiple of 10. Idle the subnet up to such a round, so that the
    // stored value is the memory the canisters take with nothing in flight; the
    // three rounds of the read below are then 1, 2 and 3 modulo 10, so none of
    // them can refresh it in between.
    while !env
        .state_manager
        .latest_state_height()
        .get()
        .is_multiple_of(10)
    {
        env.tick();
    }
    let (metrics_before, memory_usage) = {
        let state = env.get_latest_state();
        (
            state.metadata.subnet_metrics.clone(),
            state.total_canister_memory_usage(),
        )
    };
    assert_eq!(metrics_before.canister_state_bytes, memory_usage);
    assert_gt!(memory_usage.get(), 0);

    let response = read_subnet_metrics(&env, caller);

    // `num_canisters`: the single canister installed above.
    assert_eq!(response.num_canisters, candid::Nat::from(1_u64));
    // `canister_state_bytes`: the memory the canisters take, as of the last
    // refresh -- computed here independently of the handler.
    assert_eq!(
        response.canister_state_bytes,
        candid::Nat::from(memory_usage.get())
    );
    // `update_transactions_total`: the messages executed in replicated mode.
    // Exactly one was executed since the snapshot above, namely the ingress that
    // made this call. The `subnet_metrics` request itself executes one round
    // later still, and the handler reports the round before that, so it is not
    // counted yet.
    assert_eq!(
        response.update_transactions_total,
        candid::Nat::from(metrics_before.update_transactions_total + 1)
    );
    // `consumed_cycles_total`: the subnet-wide monotonic aggregate, including
    // the cycles consumed by the canisters that still exist -- non-zero here only
    // because `commit_and_certify` refreshes the canisters' part on every
    // committed state. Creating and installing the caller charged cycles, and
    // executing the ingress that made this call charged more, so the reported
    // total is above the snapshot.
    //
    // The aggregate is monotonic: it leaves out the prepayment for the response
    // that the caller made while the call was in flight, and the charges for
    // executing the response come on top afterwards. So the reported total is
    // below the total the state holds now that the call has completed.
    let consumed_before = metrics_before.consumed_cycles_total_including_canisters_monotonic();
    let consumed_now = env
        .get_latest_state()
        .metadata
        .subnet_metrics
        .consumed_cycles_total_including_canisters_monotonic();
    assert_gt!(consumed_before.get(), 0);
    assert_gt!(
        response.consumed_cycles_total,
        candid::Nat::from(consumed_before.get())
    );
    assert_lt!(
        response.consumed_cycles_total,
        candid::Nat::from(consumed_now.get())
    );

    // `million_round_instructions_total`: the raw counter in millions, rounded
    // up. The reported value lags by a round or two, so it is bracketed rather
    // than pinned; the conversion is pinned exactly by
    // `subnet_metrics_reports_round_instructions_in_millions_rounded_up`.
    // Non-zero because installing the caller alone charges tens of millions.
    //
    // The equality against `instructions_consumed()` is the load-bearing one: it
    // guards that every `execute_round` exit which observes the round histogram
    // also accumulates into the counter. Both read the same measurement scope, so
    // they can only diverge by a path doing one and not the other -- which is
    // exactly the bug `heap_delta_limit_still_counts_drained_consensus_queue_messages`
    // covers for the early-return path. This state machine has by now run canister
    // creation, install code, subnet messages and checkpoint rounds, so the
    // equality spans all of those paths at once.
    let raw_now = env
        .get_latest_state()
        .metadata
        .subnet_metrics
        .round_instructions_total;
    assert_eq!(raw_now, env.instructions_consumed() as u64);
    assert_gt!(
        response.million_round_instructions_total,
        candid::Nat::from(0_u64)
    );
    assert!(
        response.million_round_instructions_total
            >= metrics_before.round_instructions_total.div_ceil(1_000_000)
    );
    assert!(
        response.million_round_instructions_total <= raw_now.div_ceil(1_000_000),
        "reported {} millions exceeds the {raw_now} instructions the state holds now",
        response.million_round_instructions_total
    );

    // `num_canisters` follows the canister population in both directions.
    let other = env.create_canister_with_cycles(None, INITIAL_CYCLES_BALANCE, None);
    assert_eq!(
        read_subnet_metrics(&env, caller).num_canisters,
        candid::Nat::from(2_u64)
    );
    env.stop_canister(other).unwrap();
    env.delete_canister(other).unwrap();
    assert_eq!(
        read_subnet_metrics(&env, caller).num_canisters,
        candid::Nat::from(1_u64)
    );
}

/// Regression test: the `consumed_cycles_total` the endpoint reports is the
/// aggregate of the last *committed* state, read from
/// `SubnetMetrics::consumed_cycles_total_including_canisters_monotonic`, and not recomputed
/// from the fields as they stand mid-round.
///
/// `delete_canister` adds the deleted canister's consumed cycles to
/// `consumed_cycles_by_deleted_canisters` straight away, while the canisters' part
/// of the stored aggregate -- which still counts that canister -- is only refreshed
/// when the next state is committed. Recomputing the total in between therefore
/// counts the deleted canister twice.
///
/// The test forces exactly that window: a single update issues `delete_canister`
/// and then `subnet_metrics`, so both requests sit in the caller's output queue to
/// `ic00` in that order and `drain_subnet_queues` executes them in the same round,
/// the deletion first.
#[test]
fn subnet_metrics_consumed_cycles_total_is_the_committed_aggregate() {
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            SubnetConfig::new(SubnetType::Application),
            HypervisorConfig::default(),
        )))
        .with_subnet_type(SubnetType::Application)
        .build();
    let caller = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );

    // A stopped canister that `caller` controls, and can therefore delete. The
    // anonymous principal is a controller too, so that `stop_canister` is allowed.
    let victim = env.create_canister_with_cycles(
        None,
        INITIAL_CYCLES_BALANCE,
        Some(
            CanisterSettingsArgsBuilder::new()
                .with_controllers(vec![PrincipalId::new_anonymous(), caller.get()])
                .build(),
        ),
    );
    env.stop_canister(victim).unwrap();

    let call = wasm()
        // Whatever the deletion answers is irrelevant: the update replies with the
        // `subnet_metrics` response below.
        .call_simple(
            CanisterId::ic_00(),
            Method::DeleteCanister,
            call_args()
                .other_side(CanisterIdRecord::from(victim).encode())
                .on_reply(wasm().noop())
                .on_reject(wasm().noop()),
        )
        .call_simple(
            CanisterId::ic_00(),
            Method::SubnetMetrics,
            call_args()
                .other_side(
                    SubnetMetricsArgs {
                        subnet_id: env.get_subnet_id().get(),
                    }
                    .encode(),
                )
                .on_reject(wasm().reject_message().reject()),
        )
        .build();

    // The aggregate as of the last committed state, and the victim's consumption --
    // which a recomputation after the deletion would count a second time.
    let (pre_total, victim_consumed) = {
        let state = env.get_latest_state();
        (
            state
                .metadata
                .subnet_metrics
                .consumed_cycles_total_including_canisters_monotonic(),
            state
                .canister_state(&victim)
                .expect("the victim must still exist at this point")
                .system_state
                .canister_metrics()
                .consumed_cycles_monotonic(),
        )
    };

    let reply = get_reply(env.execute_ingress(caller, "update", call));
    let response = SubnetMetricsResponse::decode(&reply).unwrap();

    // The deletion did happen.
    assert!(env.get_latest_state().canister_state(&victim).is_none());
    let post_total = env
        .get_latest_state()
        .metadata
        .subnet_metrics
        .consumed_cycles_total_including_canisters_monotonic();

    // The reported total is a committed snapshot, so it cannot predate the state
    // the call started from.
    assert_ge!(
        response.consumed_cycles_total,
        candid::Nat::from(pre_total.get())
    );
    // And this is what pins the fix. Deleting the victim burns its remaining
    // balance into `consumed_cycles_by_deleted_canisters`, so `post_total` is far
    // above every snapshot taken before the deletion committed -- and the handler
    // reported one of those. Recomputing the total when the handler ran instead,
    // i.e. after the deletion but before the refresh that drops the victim from the
    // stored aggregate, would have counted the victim twice and
    // returned at least `post_total + victim_consumed`; either way, at least
    // `post_total`. Hence the strict `<`.
    assert_lt!(
        response.consumed_cycles_total,
        candid::Nat::from(post_total.get())
    );
    assert_gt!(victim_consumed.get(), 0);
}

/// The certified `/subnet/<subnet_id>/metrics` leaf of the latest state, together
/// with the root hash of the canonical state tree it is certified under.
fn certified_subnet_metrics(env: &StateMachine) -> (MixedHashTree, CryptoHashOfPartialState) {
    env.certify_latest_state();
    let paths = vec![LabeledTreePath::new(vec![
        b"subnet".into(),
        env.get_subnet_id().get().into(),
        b"metrics".into(),
    ])];
    let (_state, tree, certification) = env
        .state_manager
        .read_certified_state(&sparse_labeled_tree_from_paths(&paths).unwrap())
        .expect("the latest state must be certified");
    (tree, certification.signed.content.hash)
}

/// The canisters' part of `SubnetMetrics::consumed_cycles_total_including_canisters`
/// is not persisted: `ReplicatedState::new_from_checkpoint` re-derives it from the
/// canisters it loads, exactly as the refresh on every committed state does. From
/// certification version `V29` on, that aggregate (or, from `V30` on, its
/// monotonic counterpart) is what `/subnet/<subnet_id>/metrics` certifies, so a
/// replica restarting from a checkpoint has to certify byte-for-byte the same leaf
/// as one that kept running.
#[test]
fn subnet_metrics_are_unchanged_across_a_restart() {
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            SubnetConfig::new(SubnetType::Application),
            HypervisorConfig::default(),
        )))
        .with_subnet_type(SubnetType::Application)
        .build();

    // Non-zero *persisted* consumption: deleting a canister moves its consumption
    // and its remaining balance into the subnet-level fields, which are part of the
    // checkpoint.
    let victim = env.create_canister_with_cycles(None, INITIAL_CYCLES_BALANCE, None);
    env.stop_canister(victim).unwrap();
    env.delete_canister(victim).unwrap();

    // Non-zero *transient* consumption: a canister that is still around, and has
    // consumed cycles both by being installed and by burning some explicitly.
    let canister = create_universal_canister_with_cycles(&env, None, INITIAL_CYCLES_BALANCE);
    env.execute_ingress(
        canister,
        "update",
        wasm().cycles_burn128(1_000_000_u128).reply().build(),
    )
    .unwrap();

    // Write a checkpoint holding all of the above, and certify the state it holds.
    env.checkpointed_tick();
    let height_before = env.state_manager.latest_state_height();
    let metrics_before = env.get_latest_state().metadata.subnet_metrics.clone();
    let certified_before = certified_subnet_metrics(&env);

    // Both parts are non-zero, so the comparison below is not vacuous -- and, in
    // particular, the transient part is a strictly positive share of the total.
    assert_gt!(metrics_before.consumed_cycles_total().get(), 0);
    assert_gt!(
        metrics_before
            .consumed_cycles_total_including_canisters()
            .get(),
        metrics_before.consumed_cycles_total().get()
    );

    let env = env.restart_node();

    // The restarted replica resumes from the very same state...
    assert_eq!(env.state_manager.latest_state_height(), height_before);
    // ...holding the very same subnet metrics, transient fields included...
    assert_eq!(
        env.get_latest_state().metadata.subnet_metrics,
        metrics_before
    );
    // ...and certifying the very same `/subnet/<subnet_id>/metrics` leaf, under the
    // very same canonical state tree root hash.
    assert_eq!(certified_subnet_metrics(&env), certified_before);
}

/// The cycles consumed by the canisters that currently exist, summed over the
/// canisters themselves rather than read off any aggregate.
fn consumed_by_canisters(env: &StateMachine) -> NominalCycles {
    env.get_latest_state()
        .canisters_iter()
        .fold(NominalCycles::zero(), |total, canister| {
            total + canister.system_state.canister_metrics().consumed_cycles()
        })
}

/// Asserts that `SubnetMetrics::consumed_cycles_total_including_canisters` of the
/// latest state is what it is defined to be, and returns it.
///
/// No test using this helper makes an outcall, requests a threshold signature or
/// drops a message, so the whole subnet-level summand is the cycles consumed by
/// deleted canisters -- asserted rather than assumed, so that a test which starts
/// producing any of the rest fails here instead of quietly comparing against a total
/// it no longer accounts for. The canisters' summand is likewise summed over the
/// canisters themselves, so that neither side of the comparison is read back from
/// the bookkeeping under test.
fn assert_consumed_cycles_are_refreshed(env: &StateMachine) -> NominalCycles {
    let state = env.get_latest_state();
    let subnet_metrics = &state.metadata.subnet_metrics;

    let consumed_by_deleted_canisters = subnet_metrics.get_consumed_cycles_by_deleted_canisters();
    assert_eq!(
        subnet_metrics.consumed_cycles_total(),
        consumed_by_deleted_canisters
    );

    let total = subnet_metrics.consumed_cycles_total_including_canisters();
    assert_eq!(
        total,
        consumed_by_deleted_canisters + consumed_by_canisters(env)
    );
    total
}

/// The canisters' part of `SubnetMetrics::consumed_cycles_total_including_canisters`
/// is refreshed on every committed state, not only on the rounds that happen to
/// touch the subnet-level fields. From certification version `V29` on the aggregate
/// (or, from `V30` on, its monotonic counterpart) is certified at
/// `/subnet/<subnet_id>/metrics`, so a stale one would be served to
/// users as the current consumption of the subnet.
///
/// A heartbeat that burns a fixed amount of cycles makes every single round consume
/// cycles, and only on that canister, so a refresh that skipped a round would leave
/// the aggregate behind by at least the burned amount.
#[test]
fn consumed_cycles_in_subnet_metrics_are_refreshed_every_round() {
    /// Burned by the heartbeat below, in every round.
    const BURNED_PER_ROUND: u128 = 1_000_000_000;
    /// Rounds to observe; more than one, so that a refresh happening only on the
    /// first round after the heartbeat was installed would not pass either.
    const ROUNDS: usize = 5;

    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            SubnetConfig::new(SubnetType::Application),
            HypervisorConfig::default(),
        )))
        .with_subnet_type(SubnetType::Application)
        .build();

    let canister = create_universal_canister_with_cycles(&env, None, INITIAL_CYCLES_BALANCE);
    env.execute_ingress(
        canister,
        "update",
        wasm()
            .set_heartbeat(wasm().cycles_burn128(BURNED_PER_ROUND).build())
            .reply()
            .build(),
    )
    .unwrap();

    let mut previous = assert_consumed_cycles_are_refreshed(&env);
    for _ in 0..ROUNDS {
        env.tick();

        let current = assert_consumed_cycles_are_refreshed(&env);
        // The heartbeat burned its cycles in this round, and the aggregate committed
        // at the end of it already accounts for them; executing the heartbeat charged
        // the canister some more on top.
        assert_gt!(current.get(), previous.get() + BURNED_PER_ROUND);
        previous = current;
    }
}

/// Deleting a canister moves its consumption out of the canisters' part of
/// `SubnetMetrics::consumed_cycles_total_including_canisters` and into
/// `consumed_cycles_by_deleted_canisters`, and burns its remaining balance on top.
/// The refresh has to pick up both in the same round: counting the canister on both
/// sides, or on neither, leaves the total off by exactly its consumption.
///
/// The victim is the only canister on the subnet, so nothing else can consume cycles
/// while the deletion executes and the comparison below can be an exact equality.
#[test]
fn consumed_cycles_in_subnet_metrics_are_refreshed_when_a_canister_is_deleted() {
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            SubnetConfig::new(SubnetType::Application),
            HypervisorConfig::default(),
        )))
        .with_subnet_type(SubnetType::Application)
        .build();

    let victim = env.create_canister_with_cycles(None, INITIAL_CYCLES_BALANCE, None);
    env.stop_canister(victim).unwrap();

    let before_deletion = assert_consumed_cycles_are_refreshed(&env);
    let (victim_consumed, victim_balance) = {
        let state = env.get_latest_state();
        let victim_state = state
            .canister_state(&victim)
            .expect("the victim must still exist at this point");
        (
            victim_state
                .system_state
                .canister_metrics()
                .consumed_cycles(),
            victim_state.system_state.balance(),
        )
    };
    // Without this, an aggregate counting the victim twice would look exactly like
    // one counting it once.
    assert_gt!(victim_consumed.get(), 0);

    env.delete_canister(victim).unwrap();
    assert!(env.get_latest_state().canister_state(&victim).is_none());

    // The victim's consumption only moved between the two summands, so all the total
    // gains is the balance that was burned with it.
    let after_deletion = assert_consumed_cycles_are_refreshed(&env);
    assert_eq!(
        after_deletion.get(),
        before_deletion.get() + victim_balance.get()
    );
}

#[test]
fn maximum_state_size() {
    let maximum_state_size = NumBytes::new(1 << 30);
    let resource_limits = ResourceLimits {
        maximum_state_size: Some(maximum_state_size),
        maximum_state_delta: None,
        ..Default::default()
    };
    let subnet_config = SubnetConfig::new(SubnetType::Application);
    let hypervisor_config = HypervisorConfig {
        subnet_memory_reservation: NumBytes::new(0),
        ..Default::default()
    };
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            subnet_config,
            hypervisor_config,
        )))
        .with_subnet_type(SubnetType::Application)
        .with_resource_limits(resource_limits)
        .build();

    let canister_id = env.create_canister(Some(
        CanisterSettingsArgsBuilder::new()
            .with_log_memory_limit(0)
            .build(),
    ));
    env.add_cycles(canister_id, 1_000_000_000_000_000_000);

    // the maximum state size is across all execution threads
    // and thus setting the memory allocation to the maximum state size
    // should fail since it strictly exceeds the maximum state size per thread
    let settings = CanisterSettingsArgsBuilder::new()
        .with_memory_allocation(maximum_state_size.get())
        .build();
    let err = env.update_settings(&canister_id, settings).unwrap_err();
    assert_eq!(err.code(), ErrorCode::SubnetOversubscribed);
}

#[test]
fn maximum_state_delta() {
    let maximum_state_delta = NumBytes::new(1 << 30);
    let resource_limits = ResourceLimits {
        maximum_state_size: None,
        maximum_state_delta: Some(maximum_state_delta),
        ..Default::default()
    };
    let subnet_config = SubnetConfig::new(SubnetType::Application);
    // We disable per-canister rate-limiting of heap delta to simplify the test.
    let hypervisor_config = HypervisorConfig {
        rate_limiting_of_heap_delta: FlagStatus::Disabled,
        ..HypervisorConfig::default()
    };
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            subnet_config,
            hypervisor_config,
        )))
        .with_subnet_type(SubnetType::Application)
        .with_resource_limits(resource_limits)
        .build();

    let has_completed = |env: &StateMachine, msg_id: &MessageId| -> bool {
        match env.ingress_status(msg_id) {
            IngressStatus::Known {
                state: IngressState::Completed(WasmResult::Reply(_)),
                ..
            } => true,
            IngressStatus::Known {
                state: IngressState::Received,
                ..
            } => false,
            status => panic!("Unexpected status: {:?}", status),
        }
    };

    let canister_id = create_universal_canister_with_cycles(&env, None, INITIAL_CYCLES_BALANCE);

    // We make an update call that writes more heap bytes than `maximum_state_delta`.
    let heap_delta = (maximum_state_delta.get() + 1).try_into().unwrap();
    let msg_id = env.send_ingress(
        PrincipalId::new_anonymous(),
        canister_id,
        "update",
        wasm().push_equal_bytes(42, heap_delta).reply().build(),
    );
    env.tick();
    // The update call completed within a single round because there's no significant heap delta yet.
    assert!(has_completed(&env, &msg_id));

    // We make another update call that writes heap bytes amounting to ~90% of `maximum_state_delta`.
    let heap_delta = (maximum_state_delta.get() * 9 / 10).try_into().unwrap();
    let msg_id = env.send_ingress(
        PrincipalId::new_anonymous(),
        canister_id,
        "update",
        wasm().push_equal_bytes(43, heap_delta).reply().build(),
    );
    for _ in 0..450 {
        env.tick();
    }
    // The update call has not completed yet because rounds are skipped due to heap delta
    // from the previous (completed) update call.
    assert!(!has_completed(&env, &msg_id));
    // After a checkpoint, the update call completes within a single round.
    for _ in 0..50 {
        env.tick();
    }
    assert!(has_completed(&env, &msg_id));

    // Now it takes ~80% of the checkpoint interval, i.e., 500 * 8 / 10 = 400 rounds,
    // until rounds are not skipped due to heap delta and messages are executed again.
    // This is because 50% of the heap delta capacity are reserved (always available)
    // and only the remaining 50% of the heap delta capacity are made gradually available
    // throughout the checkpoint interval (we need to get 40% out of those 50% which takes
    // 80% of the checkpoint interval).
    let msg_id = env.send_ingress(
        PrincipalId::new_anonymous(),
        canister_id,
        "update",
        wasm().reply().build(),
    );
    for _ in 0..350 {
        env.tick();
    }
    assert!(!has_completed(&env, &msg_id));
    for _ in 0..100 {
        env.tick();
    }
    assert!(has_completed(&env, &msg_id));
}

/// This test ensures that subnet messages are not executed out-of-order on an aborted canister.
/// The runbook:
/// - create a universal canister used as a proxy canister;
/// - create a canister (to be aborted later) via the proxy canister;
/// - start installing (universal canister) code to the canister (to be aborted later)
///   performing a lot of instructions in the init hook;
/// - send a `canister_status` call for the canister (to be aborted later) via the proxy canister;
/// - abort installing code by creating a checkpoint;
/// - ensure that the `canister_status` call was not executed on the aborted canister;
/// - ensure that installing code and the `canister_status` call eventually complete.
#[test]
fn no_subnet_message_reordering() {
    let sm = StateMachine::new();

    // We create a proxy canister that controls the canister to be aborted later
    // and sends subnet messages with that canister (to be aborter later)
    // as the effective canister.
    let proxy = sm
        .install_canister(UNIVERSAL_CANISTER_WASM.to_vec(), vec![], None)
        .unwrap();

    // We create the canister (to be aborted later) via the proxy canister.
    let create_canister_args = CreateCanisterArgs {
        settings: None,
        sender_canister_version: None,
    };
    let res = sm.execute_ingress(
        proxy,
        "update",
        wasm()
            .call_simple(
                CanisterId::ic_00(),
                "create_canister",
                call_args().other_side(Encode!(&create_canister_args).unwrap()),
            )
            .build(),
    );
    let canister_id = CanisterIdRecord::decode(&get_reply(res))
        .unwrap()
        .get_canister_id();

    // We start installing code to the canister (to be aborted later) via the proxy canister.
    // We make the canister init hook perform a lot of instructions so that installing code gets paused and can be aborted later.
    let install_code_args = InstallCodeArgsV2 {
        mode: CanisterInstallModeV2::Install,
        canister_id: canister_id.get(),
        wasm_module: UNIVERSAL_CANISTER_WASM.to_vec(),
        arg: wasm()
            .instruction_counter_is_at_least(100_000_000_000)
            .build(),
        sender_canister_version: None,
    };
    let install_msg_id = sm.send_ingress(
        PrincipalId::new_anonymous(),
        proxy,
        "update",
        wasm()
            .call_simple(
                CanisterId::ic_00(),
                "install_code",
                call_args().other_side(Encode!(&install_code_args).unwrap()),
            )
            .build(),
    );
    let assert_install_processing = || {
        match sm.ingress_status(&install_msg_id) {
            IngressStatus::Known {
                state: IngressState::Processing,
                ..
            } => (),
            status => panic!("Unexpected status: {:?}", status),
        };
    };

    // We execute a few rounds: install code starts executing and gets paused.
    for _ in 0..5 {
        sm.tick();
    }
    assert_install_processing();

    // We send a `canister_status` call for the canister (to be aborted later) via the proxy canister.
    // This subnet message must not be executed on the paused/aborted canister
    // since that would be an out-of-order subnet message execution.
    let canister_id_record: CanisterIdRecord = canister_id.into();
    let status_msg_id = sm.send_ingress(
        PrincipalId::new_anonymous(),
        proxy,
        "update",
        wasm()
            .call_simple(
                CanisterId::ic_00(),
                "canister_status",
                call_args().other_side(Encode!(&canister_id_record).unwrap()),
            )
            .build(),
    );

    // We trigger a checkpoint to abort installing code.
    sm.checkpointed_tick();

    // Execute a few arounds after the checkpoint
    // so that the call to `canister_status` via the proxy canister could complete
    // if it was executed on an aborted canister.
    for _ in 0..5 {
        sm.tick();
    }
    assert_install_processing();

    // The call to `canister_status` via the proxy canister must not be completed yet
    // because it must not run on an aborted canister.
    match sm.ingress_status(&status_msg_id) {
        IngressStatus::Known {
            state: IngressState::Processing,
            ..
        } => (),
        status => panic!("Unexpected status: {:?}", status),
    };

    // Eventually both subnet messages should complete (and succeed).
    let res = sm.await_ingress(install_msg_id, 100);
    let _ = get_reply(res);
    let res = sm.await_ingress(status_msg_id, 100);
    let _ = get_reply(res);
}

fn canister_metrics_count(env: &StateMachine) -> u64 {
    fetch_histogram_vec_stats(
        env.metrics_registry(),
        "execution_subnet_query_message_duration_seconds",
    )
    .get(&labels(&[
        ("method_name", "query_ic00_canister_metrics"),
        ("status", "success"),
    ]))
    .map_or(0, |stats| stats.count)
}

#[test]
fn canister_metrics_via_query_call_by_controller_succeeds() {
    let subnet_config = SubnetConfig::new(SubnetType::Application);
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            subnet_config,
            HypervisorConfig::default(),
        )))
        .build();
    let canister_id = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );

    assert_eq!(canister_metrics_count(&env), 0);

    let result = env.query(
        CanisterId::ic_00(),
        "canister_metrics",
        CanisterMetricsArgs::new(canister_id).encode(),
    );

    assert!(result.is_ok());
    assert_eq!(canister_metrics_count(&env), 1);
}

// A subnet admin who is not a controller of a canister can install code on it
// on a cloud engine, but not on a rented subnet (both on the free cost
// schedule).
#[test]
fn install_code_by_subnet_admin_succeeds_only_on_cloud_engine() {
    let subnet_admin = user_test_id(100).get();
    for subnet_type in [SubnetType::CloudEngine, SubnetType::Application] {
        let env = StateMachineBuilder::new()
            .with_config(Some(StateMachineConfig::new(
                SubnetConfig::new(subnet_type),
                HypervisorConfig::default(),
            )))
            .with_subnet_type(subnet_type)
            .with_cost_schedule(CanisterCyclesCostSchedule::Free)
            .with_subnet_admins(vec![subnet_admin])
            .build();
        let canister_id = env.create_canister_with_cycles(None, INITIAL_CYCLES_BALANCE, None);
        assert!(
            !env.get_controllers(canister_id)
                .unwrap()
                .contains(&subnet_admin)
        );

        let install_code_args = InstallCodeArgsV2 {
            mode: CanisterInstallModeV2::Install,
            canister_id: canister_id.get(),
            wasm_module: UNIVERSAL_CANISTER_WASM.to_vec(),
            arg: vec![],
            sender_canister_version: None,
        };
        let result = env.execute_ingress_as(
            subnet_admin,
            IC_00,
            Method::InstallCode,
            install_code_args.encode(),
        );
        match subnet_type {
            SubnetType::CloudEngine => {
                result.unwrap();
            }
            _ => assert_eq!(
                result.unwrap_err().code(),
                ErrorCode::CanisterInvalidController
            ),
        }
    }
}

#[test]
fn canister_metrics_via_query_call_by_subnet_admin_succeeds() {
    let subnet_config = SubnetConfig::new(SubnetType::Application);
    let subnet_admin = user_test_id(100);
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            subnet_config,
            HypervisorConfig::default(),
        )))
        .with_subnet_type(SubnetType::Application)
        .with_cost_schedule(CanisterCyclesCostSchedule::Free)
        .with_subnet_admins(vec![subnet_admin.get()])
        .build();
    let canister_id = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );
    // Get the first canister controller.
    let controller = env.get_controllers(canister_id).unwrap()[0];

    assert_eq!(canister_metrics_count(&env), 0);
    assert_ne!(subnet_admin.get(), controller);

    let result = env.query_as(
        subnet_admin.get(),
        CanisterId::ic_00(),
        "canister_metrics",
        CanisterMetricsArgs::new(canister_id).encode(),
    );
    assert!(result.is_ok());
    assert_eq!(canister_metrics_count(&env), 1);
}

#[test]
fn canister_metrics_via_query_call_by_neither_controller_nor_subnet_admin_fails() {
    let subnet_config = SubnetConfig::new(SubnetType::Application);
    let subnet_admin = user_test_id(100);
    let test_user = user_test_id(101);
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            subnet_config,
            HypervisorConfig::default(),
        )))
        .with_subnet_type(SubnetType::Application)
        .with_cost_schedule(CanisterCyclesCostSchedule::Free)
        .with_subnet_admins(vec![subnet_admin.get()])
        .build();
    let canister_id = create_universal_canister_with_cycles(
        &env,
        Some(CanisterSettingsArgsBuilder::new().build()),
        INITIAL_CYCLES_BALANCE,
    );
    // Get the first canister controller.
    let controller = env.get_controllers(canister_id).unwrap()[0];

    assert_eq!(canister_metrics_count(&env), 0);
    assert_ne!(subnet_admin.get(), controller);
    assert_ne!(test_user.get(), controller);

    let err = env
        .query_as(
            test_user.get(),
            CanisterId::ic_00(),
            "canister_metrics",
            CanisterMetricsArgs::new(canister_id).encode(),
        )
        .unwrap_err();
    assert_eq!(
        err.code(),
        ErrorCode::CanisterInvalidControllerOrSubnetAdmin
    );
    assert!(err.description().contains(&format!(
        "Only the controllers of the canister {canister_id} or subnet admins can perform certain actions"
    )));
    assert_eq!(canister_metrics_count(&env), 0);
}

/// Build a gzip stream made of DEFLATE stored blocks that decompresses
/// to the 8-byte empty WebAssembly module `\0asm\x01\x00\x00\x00`.
///
/// The first `blocks - 1` blocks are empty non-final stored blocks and the last
/// is a final stored block carrying the wasm payload, wrapped in a gzip header/trailer.
pub fn make_large_deflate_stream(blocks: usize) -> Vec<u8> {
    /// The minimal valid WebAssembly module.
    const WASM: [u8; 8] = [0x00, b'a', b's', b'm', 0x01, 0x00, 0x00, 0x00];
    /// Gzip header. CM=deflate, OS=unknown.
    const HEADER: [u8; 10] = [0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03];
    /// A non-final DEFLATE stored block of length zero: BFINAL=0, LEN=0, NLEN=0xffff.
    const EMPTY_NONFINAL_STORED_BLOCK: [u8; 5] = [0x00, 0x00, 0x00, 0xff, 0xff];
    /// Compute the IEEE CRC-32 (as used by gzip) of `data`.
    fn crc32(data: &[u8]) -> u32 {
        let mut crc: u32 = 0xffff_ffff;
        for &byte in data {
            crc ^= byte as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    let len = WASM.len() as u16;
    let mut payload =
        Vec::with_capacity(HEADER.len() + (blocks - 1) * EMPTY_NONFINAL_STORED_BLOCK.len() + 21);
    payload.extend_from_slice(&HEADER);
    for _ in 0..(blocks - 1) {
        payload.extend_from_slice(&EMPTY_NONFINAL_STORED_BLOCK);
    }
    // Final stored block: BFINAL byte, then LEN and its ones-complement NLEN
    // then the raw stored bytes.
    payload.push(1);
    payload.extend_from_slice(&len.to_le_bytes());
    payload.extend_from_slice(&(!len).to_le_bytes());
    payload.extend_from_slice(&WASM);
    // gzip trailer: CRC32 of the uncompressed data, then ISIZE mod 2^32.
    payload.extend_from_slice(&crc32(&WASM).to_le_bytes());
    payload.extend_from_slice(&(WASM.len() as u32).to_le_bytes());
    payload
}

#[test]
fn large_zipped_wasm() {
    let env = StateMachine::new();

    let compressed_wasm = make_large_deflate_stream(250000);
    let compressed_hash = ic_crypto_sha2::Sha256::hash(&compressed_wasm);

    let canister_id = env.install_canister(compressed_wasm, vec![], None).unwrap();
    assert_eq!(env.module_hash(canister_id), Some(compressed_hash));
}

/// The number of instructions executed by the reply callback of the canister built
/// by `call_and_reply_wat` before replying to the ingress message.
const REPLY_CALLBACK_INSTRUCTIONS: u64 = 30 * B as u64;

/// Returns the WAT of a canister whose `call` update method performs a call to the
/// `update` method of another canister and only replies to the ingress message
/// triggering that call from within the reply callback.
///
/// The ingress argument consists of the 10-byte callee canister ID followed by the
/// payload to be passed to the callee.
///
/// The reply callback executes at least `REPLY_CALLBACK_INSTRUCTIONS` instructions
/// before replying with an empty payload.
///
/// The Wasm32 and the Wasm64 variant only differ in the type used for pointers and
/// sizes (`i32` vs. `i64`) and in the declaration of the main memory. In particular,
/// both variants have the reply and reject callbacks at the table indices 0 and 1
/// and thus the callbacks of a call performed by one variant can be executed by the
/// other variant after an upgrade.
fn call_and_reply_wat(wasm64: bool) -> String {
    // The index type of the main memory: empty (i.e., `i32`) for Wasm32.
    let memory = if wasm64 { "i64" } else { "" };
    // The type of pointers and sizes in the System API.
    let ptr = if wasm64 { "i64" } else { "i32" };
    format!(
        r#"
        (module
            (import "ic0" "msg_arg_data_size"
                (func $msg_arg_data_size (result {ptr})))
            (import "ic0" "msg_arg_data_copy"
                (func $msg_arg_data_copy (param {ptr}) (param {ptr}) (param {ptr})))
            (import "ic0" "call_new"
                (func $call_new
                    (param $callee_src {ptr})   (param $callee_size {ptr})
                    (param $name_src {ptr})     (param $name_size {ptr})
                    (param $reply_fun {ptr})    (param $reply_env {ptr})
                    (param $reject_fun {ptr})   (param $reject_env {ptr})))
            (import "ic0" "call_data_append"
                (func $call_data_append (param {ptr}) (param {ptr})))
            (import "ic0" "call_perform" (func $call_perform (result i32)))
            (import "ic0" "performance_counter"
                (func $performance_counter (param i32) (result i64)))
            (import "ic0" "msg_reply" (func $msg_reply))
            (import "ic0" "trap" (func $trap (param {ptr}) (param {ptr})))

            (func $call
                ;; Copy the ingress argument to offset 32 of the heap.
                (call $msg_arg_data_copy
                    ({ptr}.const 32) ({ptr}.const 0) (call $msg_arg_data_size))
                (call $call_new
                    ({ptr}.const 32) ({ptr}.const 10)  ;; the callee canister ID
                    ({ptr}.const 0)  ({ptr}.const 6)   ;; the method name "update"
                    ({ptr}.const 0)  ({ptr}.const 0)   ;; reply closure: table index 0
                    ({ptr}.const 1)  ({ptr}.const 0))  ;; reject closure: table index 1
                ;; Everything past the callee canister ID is the callee's payload.
                (call $call_data_append
                    ({ptr}.const 42)
                    ({ptr}.sub (call $msg_arg_data_size) ({ptr}.const 10)))
                (if (call $call_perform)
                    (then (call $trap ({ptr}.const 0) ({ptr}.const 6))))
            )

            ;; Loops until the instruction counter is at least the given amount.
            ;; The inner loop amortizes the cost of the `performance_counter` calls.
            (func $instruction_counter_is_at_least (param $amount i64)
                (local $delay i32)
                (loop $outer
                    (local.set $delay (i32.const 100))
                    (loop $inner
                        (local.set $delay (i32.sub (local.get $delay) (i32.const 1)))
                        (br_if $inner (local.get $delay))
                    )
                    (br_if $outer
                        (i64.lt_u
                            (call $performance_counter (i32.const 0))
                            (local.get $amount)))
                )
            )

            (func $on_reply (param {ptr})
                (call $instruction_counter_is_at_least (i64.const {instructions}))
                (call $msg_reply)
            )

            (func $on_reject (param {ptr})
                (call $trap ({ptr}.const 0) ({ptr}.const 6))
            )

            (export "canister_update call" (func $call))
            (memory {memory} 1)
            (data ({ptr}.const 0) "update")
            (table 2 2 funcref)
            (elem (i32.const 0) $on_reply $on_reject)
        )"#,
        instructions = REPLY_CALLBACK_INSTRUCTIONS,
    )
}

/// Returns the cycles that the caller was charged for executing the response, given
/// the cycles prepaid for the response and its balance before and after.
///
/// The response payload is empty, hence the cycles prepaid for the response
/// transmission are refunded in full and cancel out.
fn charged_for_response_execution(
    prepaid_for_execution: Cycles,
    prepaid_for_transmission: Cycles,
    balance_before: u128,
    balance_after: u128,
) -> Cycles {
    let refundable = prepaid_for_execution.get() + prepaid_for_transmission.get() + balance_before;
    // Guard against a saturating subtraction hiding a negative charge.
    assert_ge!(refundable, balance_after);
    Cycles::new(refundable - balance_after)
}

/// A caller canister with a call in flight to a canister that only replies after
/// having used 30B instructions. Since a single execution slice is limited to 2B
/// instructions, the callee's execution spans many rounds, which leaves enough time
/// to act on the caller before the response arrives.
struct CallInFlight {
    env: StateMachine,
    caller_id: CanisterId,
    msg_id: MessageId,
    /// The subnet configuration the state machine was created with.
    subnet_config: SubnetConfig,
    /// A cycles account manager matching that configuration, used to compute what
    /// executing a number of instructions costs.
    cycles_account_manager: CyclesAccountManager,
    /// The cost schedule of the subnet.
    cost_schedule: CanisterCyclesCostSchedule,
}

impl CallInFlight {
    /// Installs a caller canister using the given Wasm execution mode and cycles
    /// balance, sends it an ingress message triggering the call and executes the
    /// round in which the caller performs that call.
    fn new(wasm64: bool, initial_cycles: Cycles) -> Self {
        Self::new_with_cost_schedule(wasm64, initial_cycles, CanisterCyclesCostSchedule::Normal)
    }

    /// Like `new`, but on a subnet with the given cost schedule.
    fn new_with_cost_schedule(
        wasm64: bool,
        initial_cycles: Cycles,
        cost_schedule: CanisterCyclesCostSchedule,
    ) -> Self {
        let subnet_config = SubnetConfig::new(SubnetType::Application);
        let env = StateMachineBuilder::new()
            .with_config(Some(StateMachineConfig::new(
                subnet_config.clone(),
                HypervisorConfig::default(),
            )))
            .with_subnet_type(SubnetType::Application)
            .with_cost_schedule(cost_schedule)
            .build();
        let cycles_account_manager = CyclesAccountManager::new(
            subnet_config.scheduler_config.max_instructions_per_message,
            SubnetType::Application,
            env.get_subnet_id(),
            subnet_config.cycles_account_manager_config,
        );
        // The sender of the ingress message is a controller of the caller, so that an
        // out-of-cycles error for the caller reveals the missing amount.
        let caller_id = create_canister_with_cycles(
            &env,
            wat::parse_str(call_and_reply_wat(wasm64)).unwrap(),
            Some(
                CanisterSettingsArgsBuilder::new()
                    .with_controllers(vec![PrincipalId::new_anonymous(), user_test_id(0).get()])
                    .build(),
            ),
            initial_cycles,
        );
        let callee_id = create_universal_canister_with_cycles(&env, None, INITIAL_CYCLES_BALANCE);

        let mut ingress_payload = callee_id.get().as_slice().to_vec();
        assert_eq!(ingress_payload.len(), 10);
        ingress_payload.extend(
            wasm()
                .instruction_counter_is_at_least((30 * B) as u64)
                .reply()
                .build(),
        );
        let msg_id = env.send_ingress(user_test_id(0).get(), caller_id, "call", ingress_payload);

        // A single round suffices for the caller to perform the call to the callee.
        env.tick();
        let call = Self {
            env,
            caller_id,
            msg_id,
            subnet_config,
            cycles_account_manager,
            cost_schedule,
        };
        call.assert_in_flight();
        // The cycles are prepaid for the whole instruction limit using the instruction
        // costs of the caller's Wasm execution mode.
        assert_eq!(
            call.prepayments().0,
            call.execution_cost(call.instruction_limit(), wasm64)
        );
        assert_eq!(
            call.nominal_prepayment_for_execution(),
            call.nominal_execution_cost(call.instruction_limit(), wasm64)
        );
        call
    }

    /// Returns the maximum number of instructions that a single message may execute.
    fn instruction_limit(&self) -> NumInstructions {
        self.subnet_config
            .scheduler_config
            .max_instructions_per_message
    }

    /// Returns the cost of executing the given number of instructions in the given
    /// Wasm execution mode.
    fn execution_cost(&self, instructions: NumInstructions, wasm64: bool) -> Cycles {
        self.cycles_account_manager
            .execution_cost(
                instructions,
                self.env.get_latest_state().get_own_subnet_cycles_config(),
                if wasm64 {
                    WasmExecutionMode::Wasm64
                } else {
                    WasmExecutionMode::Wasm32
                },
            )
            .real()
    }

    /// Returns the nominal cost of executing the given number of instructions in the
    /// given Wasm execution mode, i.e., the cost under the `Normal` cost schedule,
    /// which is reported in the consumed cycles metrics independently of the subnet's
    /// actual cost schedule.
    fn nominal_execution_cost(&self, instructions: NumInstructions, wasm64: bool) -> Cycles {
        Cycles::new(
            self.cycles_account_manager
                .execution_cost(
                    instructions,
                    self.env.get_latest_state().get_own_subnet_cycles_config(),
                    if wasm64 {
                        WasmExecutionMode::Wasm64
                    } else {
                        WasmExecutionMode::Wasm32
                    },
                )
                .nominal()
                .get(),
        )
    }

    /// Returns the nominal cycles prepaid for the execution of the response.
    fn nominal_prepayment_for_execution(&self) -> Cycles {
        let state = self.env.get_latest_state();
        let system_state = &state.canister_state(&self.caller_id).unwrap().system_state;
        let callbacks = system_state.call_context_manager().unwrap().callbacks();
        assert_eq!(callbacks.len(), 1);
        let callback = callbacks.values().next().unwrap();
        Cycles::new(callback.prepayment_for_response_execution.nominal().get())
    }

    /// Returns the caller's Wasm execution mode, or `None` if it has no execution
    /// state.
    fn wasm_execution_mode(&self) -> Option<WasmExecutionMode> {
        self.env
            .get_latest_state()
            .canister_state(&self.caller_id)
            .unwrap()
            .execution_state
            .as_ref()
            .map(|state| state.wasm_execution_mode)
    }

    /// Asserts that the response to the call has not been processed yet.
    fn assert_in_flight(&self) {
        assert_matches!(
            self.env.ingress_status(&self.msg_id),
            IngressStatus::Known {
                state: IngressState::Processing,
                ..
            }
        );
    }

    /// Returns the caller's cycles balance.
    fn balance(&self) -> u128 {
        self.env.cycle_balance(self.caller_id)
    }

    /// Returns the cycles prepaid for the execution and for the transmission of the
    /// response to the call.
    fn prepayments(&self) -> (Cycles, Cycles) {
        let state = self.env.get_latest_state();
        let system_state = &state.canister_state(&self.caller_id).unwrap().system_state;
        let callbacks = system_state.call_context_manager().unwrap().callbacks();
        assert_eq!(callbacks.len(), 1);
        let callback = callbacks.values().next().unwrap();
        (
            callback.prepayment_for_response_execution.real(),
            callback.prepayment_for_response_transmission.real(),
        )
    }

    /// Returns the total number of instructions the caller has executed so far.
    fn instructions_executed(&self) -> NumInstructions {
        self.env
            .get_latest_state()
            .canister_state(&self.caller_id)
            .unwrap()
            .system_state
            .canister_metrics()
            .instructions_executed()
    }

    /// Returns the cycles consumed by the caller for the `Instructions` use case,
    /// both on the gauge and on the monotonic counter.
    fn consumed_instructions_cycles(&self) -> (Cycles, Cycles) {
        let state = self.env.get_latest_state();
        let metrics = state
            .canister_state(&self.caller_id)
            .unwrap()
            .system_state
            .canister_metrics();
        let get = |m: &std::collections::BTreeMap<CyclesUseCase, NominalCycles>| {
            Cycles::new(
                m.get(&CyclesUseCase::Instructions)
                    .copied()
                    .unwrap_or_else(NominalCycles::zero)
                    .get(),
            )
        };
        (
            get(metrics.consumed_cycles_by_use_cases()),
            get(metrics.consumed_cycles_by_use_cases_monotonic()),
        )
    }

    /// Upgrades the caller to the given Wasm execution mode.
    fn upgrade(&self, wasm64: bool) {
        self.env
            .upgrade_canister(
                self.caller_id,
                wat::parse_str(call_and_reply_wat(wasm64)).unwrap(),
                vec![],
            )
            .unwrap();
        self.assert_in_flight();
    }

    /// Ticks until the response has been processed.
    fn await_response(&self) -> Result<WasmResult, UserError> {
        self.env.await_ingress(self.msg_id.clone(), 300)
    }

    /// Ticks until the caller has a paused response execution.
    fn tick_until_response_execution_paused(&self) {
        for _ in 0..300 {
            let state = self.env.get_latest_state();
            let canister = state.canister_state(&self.caller_id).unwrap();
            if canister.next_execution() == NextExecution::ContinueLong {
                return;
            }
            drop(state);
            self.env.tick();
        }
        panic!("the response execution was never paused");
    }
}

/// If the caller is upgraded from Wasm32 to Wasm64 while a call is in flight, then
/// the cycles prepaid for the response execution (using the Wasm32 instruction costs)
/// do not cover executing the response in Wasm64 and are topped up before the reply
/// callback is executed. As a result, the caller is charged the Wasm64 cost of the
/// instructions that the reply callback executed.
#[test]
fn response_execution_prepayment_is_topped_up_after_upgrade_to_wasm64() {
    let call = CallInFlight::new(false, INITIAL_CYCLES_BALANCE);
    let (prepaid_for_execution, prepaid_for_transmission) = call.prepayments();
    call.upgrade(true);

    let balance_before = call.balance();
    let instructions_before = call.instructions_executed();
    let (gauge_before, counter_before) = call.consumed_instructions_cycles();
    // The response is processed by the Wasm64 canister.
    call.tick_until_response_execution_paused();
    assert_eq!(call.wasm_execution_mode(), Some(WasmExecutionMode::Wasm64));
    let reply = call.await_response().unwrap();
    let instructions_used = call.instructions_executed() - instructions_before;
    let charged = charged_for_response_execution(
        prepaid_for_execution,
        prepaid_for_transmission,
        balance_before,
        call.balance(),
    );
    let (gauge_after, counter_after) = call.consumed_instructions_cycles();

    assert_eq!(reply, WasmResult::Reply(vec![]));

    // The caller is charged exactly the Wasm64 cost of the executed instructions.
    assert_eq!(charged, call.execution_cost(instructions_used, true));
    // The charge exceeds the cycles prepaid when the call was performed, which is
    // only possible because the prepayment has been topped up. Note that the charge
    // would have been clamped to (and thus fully refunded from) the prepayment
    // without the top-up.
    assert_gt!(charged, prepaid_for_execution);
    // The consumed cycles of the caller reflect the charge: the gauge was raised by
    // the prepayment when the call was performed and by the additional prepayment
    // before the response was executed, and lowered by the refund afterwards.
    assert_eq!(counter_after, counter_before + charged);
    assert_eq!(gauge_after + prepaid_for_execution, gauge_before + charged);
}

/// If the caller is upgraded from Wasm64 to Wasm32 while a call is in flight, then
/// the cycles prepaid for the response execution (using the Wasm64 instruction costs)
/// exceed what executing the response in Wasm32 requires and the excess is refunded.
/// As a result, the caller is charged the Wasm32 cost of the instructions that the
/// reply callback executed and no cycles are lost.
#[test]
fn response_execution_prepayment_excess_is_refunded_after_upgrade_to_wasm32() {
    let call = CallInFlight::new(true, INITIAL_CYCLES_BALANCE);
    let (prepaid_for_execution, prepaid_for_transmission) = call.prepayments();
    call.upgrade(false);

    let balance_before = call.balance();
    let instructions_before = call.instructions_executed();
    let (gauge_before, counter_before) = call.consumed_instructions_cycles();
    // The response is processed by the Wasm32 canister.
    call.tick_until_response_execution_paused();
    assert_eq!(call.wasm_execution_mode(), Some(WasmExecutionMode::Wasm32));
    let reply = call.await_response().unwrap();
    let instructions_used = call.instructions_executed() - instructions_before;
    let charged = charged_for_response_execution(
        prepaid_for_execution,
        prepaid_for_transmission,
        balance_before,
        call.balance(),
    );
    let (gauge_after, counter_after) = call.consumed_instructions_cycles();

    assert_eq!(reply, WasmResult::Reply(vec![]));

    // Executing the response in Wasm32 costs less than what was prepaid for it, i.e.,
    // there is an excess prepayment to be refunded.
    assert_gt!(
        prepaid_for_execution,
        call.execution_cost(call.instruction_limit(), false)
    );
    // The caller is charged the Wasm32 cost of the executed instructions only: the
    // Wasm64 instruction costs prepaid for the instructions it did not execute are
    // refunded in full.
    assert_eq!(charged, call.execution_cost(instructions_used, false));
    // The consumed cycles of the caller reflect the charge.
    assert_eq!(counter_after, counter_before + charged);
    assert_eq!(gauge_after + prepaid_for_execution, gauge_before + charged);
}

/// Under the `Free` cost schedule, the caller is charged no real cycles, but the
/// nominal cycles prepaid for the response execution must still be adjusted to the
/// caller's current Wasm execution mode: the consumed cycles metrics must report the
/// nominal cost of the instructions executed in the new Wasm execution mode, after
/// an upgrade in either direction while a call is in flight.
#[test]
fn response_execution_nominal_prepayment_is_adjusted_after_upgrade_on_free_cost_schedule() {
    for wasm64_before in [false, true] {
        let wasm64_after = !wasm64_before;
        let call = CallInFlight::new_with_cost_schedule(
            wasm64_before,
            INITIAL_CYCLES_BALANCE,
            CanisterCyclesCostSchedule::Free,
        );
        assert_eq!(call.cost_schedule, CanisterCyclesCostSchedule::Free);
        // No real cycles are prepaid, but the nominal prepayment is not zero.
        assert_eq!(call.prepayments(), (Cycles::zero(), Cycles::zero()));
        let nominal_prepaid = call.nominal_prepayment_for_execution();
        assert_gt!(nominal_prepaid, Cycles::zero());
        call.upgrade(wasm64_after);

        let balance_before = call.balance();
        let instructions_before = call.instructions_executed();
        let (gauge_before, counter_before) = call.consumed_instructions_cycles();
        call.tick_until_response_execution_paused();
        assert_eq!(
            call.wasm_execution_mode(),
            Some(if wasm64_after {
                WasmExecutionMode::Wasm64
            } else {
                WasmExecutionMode::Wasm32
            })
        );
        let reply = call.await_response().unwrap();
        let instructions_used = call.instructions_executed() - instructions_before;
        let (gauge_after, counter_after) = call.consumed_instructions_cycles();

        assert_eq!(reply, WasmResult::Reply(vec![]));
        // No real cycles are charged.
        assert_eq!(call.balance(), balance_before);

        // The consumed cycles of the caller reflect the nominal cost of the executed
        // instructions in the new Wasm execution mode.
        let nominal_charged = call.nominal_execution_cost(instructions_used, wasm64_after);
        if wasm64_after {
            // The nominal charge exceeds the nominal prepayment, which is only possible
            // because the nominal prepayment has been topped up.
            assert_gt!(nominal_charged, nominal_prepaid);
        } else {
            // The nominal prepayment exceeds what executing the whole instruction limit
            // in Wasm32 costs, i.e., the excess must have been refunded.
            assert_gt!(
                nominal_prepaid,
                call.nominal_execution_cost(call.instruction_limit(), false)
            );
        }
        assert_eq!(
            counter_after,
            counter_before + nominal_charged,
            "wasm64_before: {wasm64_before}"
        );
        assert_eq!(
            gauge_after + nominal_prepaid,
            gauge_before + nominal_charged,
            "wasm64_before: {wasm64_before}"
        );
    }
}

/// If the caller is not upgraded, then the prepayment is neither topped up nor
/// partially refunded and the caller is charged the cost of the instructions it
/// executed in its own Wasm execution mode.
#[test]
fn response_execution_prepayment_is_unchanged_without_upgrade() {
    for (wasm64, mode) in [
        (false, WasmExecutionMode::Wasm32),
        (true, WasmExecutionMode::Wasm64),
    ] {
        let call = CallInFlight::new(wasm64, INITIAL_CYCLES_BALANCE);
        let (prepaid_for_execution, prepaid_for_transmission) = call.prepayments();

        let balance_before = call.balance();
        let instructions_before = call.instructions_executed();
        call.tick_until_response_execution_paused();
        assert_eq!(call.wasm_execution_mode(), Some(mode));
        let reply = call.await_response().unwrap();
        let instructions_used = call.instructions_executed() - instructions_before;
        let charged = charged_for_response_execution(
            prepaid_for_execution,
            prepaid_for_transmission,
            balance_before,
            call.balance(),
        );

        assert_eq!(reply, WasmResult::Reply(vec![]));
        assert_eq!(charged, call.execution_cost(instructions_used, wasm64));
        // No adjustment was necessary, i.e., the prepayment covers the charge.
        assert_lt!(charged, prepaid_for_execution);
    }
}

/// If the caller is uninstalled while a call is in flight, then its call context is
/// deleted, the reply callback is not executed at all and the caller is charged the
/// fixed per-message execution fee only, independently of the Wasm execution mode
/// whose instruction costs the cycles for the response execution were prepaid with.
#[test]
fn response_execution_charges_base_fee_only_if_canister_is_uninstalled() {
    for wasm64 in [false, true] {
        let call = CallInFlight::new(wasm64, INITIAL_CYCLES_BALANCE);
        let (prepaid_for_execution, prepaid_for_transmission) = call.prepayments();

        call.env.uninstall_code(call.caller_id).unwrap();
        let balance_before = call.balance();
        let instructions_before = call.instructions_executed();

        // Uninstalling the caller rejects the ingress message that triggered the call.
        let err = call.await_response().unwrap_err();
        assert_eq!(err.code(), ErrorCode::CanisterRejectedMessage);

        // Tick until the response has been delivered to the uninstalled caller, i.e.
        // until its callback is gone.
        for _ in 0..300 {
            let state = call.env.get_latest_state();
            let empty = state
                .canister_state(&call.caller_id)
                .unwrap()
                .system_state
                .call_context_manager()
                .unwrap()
                .callbacks()
                .is_empty();
            drop(state);
            if empty {
                break;
            }
            call.env.tick();
        }

        // The reply callback was not executed and the caller is charged the fixed
        // per-message execution fee only, i.e. no cycles are lost to a Wasm execution
        // mode mismatch.
        assert_eq!(call.instructions_executed(), instructions_before);
        // The uninstalled caller has no execution state anymore.
        assert_eq!(call.wasm_execution_mode(), None);
        let charged = charged_for_response_execution(
            prepaid_for_execution,
            prepaid_for_transmission,
            balance_before,
            call.balance(),
        );
        assert_eq!(
            charged,
            call.execution_cost(NumInstructions::from(0), false)
        );
    }
}

/// An aborted response execution starts over, where the prepayment is adjusted
/// afresh, no matter how often it is aborted. The instructions executed by the
/// aborted slices are not charged for.
#[test]
fn response_execution_prepayment_is_adjusted_after_dts_abort() {
    let call = CallInFlight::new(false, INITIAL_CYCLES_BALANCE);
    let (prepaid_for_execution, prepaid_for_transmission) = call.prepayments();
    call.upgrade(true);

    let balance_before = call.balance();
    // Asserts that the caller has an aborted response execution which starts over
    // from the same state as the execution that was aborted first: the adjustment of
    // the prepayment is rolled back with the rest of the aborted execution and hence
    // it is redone when the execution starts over.
    let assert_aborted = || {
        // The response execution has been aborted and is pending to start over.
        assert!(call.has_aborted_execution());
        assert_eq!(
            call.env
                .get_latest_state()
                .canister_state(&call.caller_id)
                .unwrap()
                .next_execution(),
            NextExecution::ContinueLong
        );
        // The aborted execution did not change the caller's cycles balance, i.e., the
        // cycles withdrawn to top up the prepayment were given back.
        assert_eq!(call.balance(), balance_before);
        // Accordingly, the persisted context of the aborted execution records the
        // prepayment made when the call was performed (and no cycles prepaid by the
        // aborted execution itself): the response execution starts over with the
        // prepayment that has yet to be topped up.
        assert_eq!(
            call.aborted_response_execution_state(),
            (
                prepaid_for_execution,
                prepaid_for_transmission,
                Cycles::zero()
            )
        );
    };

    // Let the callee reply and the caller start executing the response, then abort the
    // paused response execution by writing a checkpoint.
    call.tick_until_response_execution_paused();
    call.env.checkpointed_tick();
    assert_aborted();

    // The aborted response execution starts over and is paused again in the round
    // below, so that the next checkpoint aborts it one more time.
    call.env.tick();
    assert!(call.has_paused_execution());
    call.env.checkpointed_tick();
    assert_aborted();

    // The instructions executed before the aborts are not charged for.
    let instructions_before = call.instructions_executed();
    let reply = call.await_response().unwrap();
    let instructions_used = call.instructions_executed() - instructions_before;
    let charged = charged_for_response_execution(
        prepaid_for_execution,
        prepaid_for_transmission,
        balance_before,
        call.balance(),
    );

    assert_eq!(reply, WasmResult::Reply(vec![]));
    // The restarted execution topped up the prepayment again and hence the caller is
    // charged exactly the Wasm64 cost of the instructions it executed after the last
    // abort.
    assert_eq!(charged, call.execution_cost(instructions_used, true));
}

impl CallInFlight {
    /// Advances time so that charging the caller for its resource usage drains its
    /// cycles balance to just above the given target.
    ///
    /// The caller is given a compute allocation so that it is charged enough per
    /// second for its balance to drain within a few rounds. Its freezing threshold is
    /// left untouched, so the compute allocation has to be small enough for the
    /// resulting freezing threshold to be covered by the current balance.
    ///
    /// Canisters are only charged for their resource usage every
    /// `CHARGE_INTERVAL_ROUNDS` rounds or in a checkpoint round (see
    /// `SchedulerImpl::charge_canisters_for_resource_allocation_and_usage`), hence
    /// checkpoint rounds are executed to trigger the charging.
    /// Returns the caller's freezing threshold, which is observed before draining
    /// because reading the canister status fails once the caller is frozen.
    fn drain_balance_to(&self, compute_allocation_percent: u64, target: u128) -> Cycles {
        self.env
            .update_settings(
                &self.caller_id,
                CanisterSettingsArgsBuilder::new()
                    .with_compute_allocation(compute_allocation_percent)
                    .build(),
            )
            .unwrap();
        let cycles_per_second = self.idle_cycles_burned_per_second();
        assert_gt!(cycles_per_second, 0);
        let freezing_threshold = self.freezing_threshold();

        for _ in 0..5 {
            let balance = self.balance();
            assert_gt!(balance, target);
            let seconds = (balance - target) / cycles_per_second;
            if seconds == 0 {
                break;
            }
            self.env
                .advance_time(std::time::Duration::from_secs(seconds as u64));
            self.env.checkpointed_tick();
            self.assert_in_flight();
        }
        assert_gt!(self.balance(), 0);
        freezing_threshold
    }

    /// Returns the cycles the caller is charged per second for its resource usage.
    fn idle_cycles_burned_per_second(&self) -> u128 {
        self.env
            .canister_status(self.caller_id)
            .unwrap()
            .unwrap()
            .idle_cycles_burned_per_day()
            / 86_400
    }

    /// Returns whether the caller has an aborted execution.
    fn has_aborted_execution(&self) -> bool {
        self.env
            .get_latest_state()
            .canister_state(&self.caller_id)
            .unwrap()
            .has_aborted_execution()
    }

    /// Returns whether the caller has a paused execution.
    fn has_paused_execution(&self) -> bool {
        self.env
            .get_latest_state()
            .canister_state(&self.caller_id)
            .unwrap()
            .has_paused_execution()
    }

    /// Returns the state that the caller's aborted response execution carries over
    /// to the round in which it starts over: the cycles prepaid for the execution
    /// and for the transmission of the response as recorded in the callback of the
    /// aborted response, and the cycles that the aborted execution reports as
    /// already prepaid for it (which the restarted execution does not pay again).
    ///
    /// Panics if the caller has no aborted response execution.
    fn aborted_response_execution_state(&self) -> (Cycles, Cycles, Cycles) {
        let state = self.env.get_latest_state();
        let task = state
            .canister_state(&self.caller_id)
            .unwrap()
            .system_state
            .task_queue
            .paused_or_aborted_task();
        let Some(ExecutionTask::AbortedExecution {
            input,
            prepaid_execution_cycles,
        }) = task
        else {
            panic!("the caller has no aborted execution: {task:?}");
        };
        let CanisterMessageOrTask::Message(CanisterMessage::Response { callback, .. }) = input
        else {
            panic!("the caller's aborted execution is not a response execution: {input:?}");
        };
        (
            callback.prepayment_for_response_execution.real(),
            callback.prepayment_for_response_transmission.real(),
            prepaid_execution_cycles.real(),
        )
    }

    /// Returns the cycles the caller must retain in order not to be frozen.
    fn freezing_threshold(&self) -> Cycles {
        let status = self.env.canister_status(self.caller_id).unwrap().unwrap();
        Cycles::new(self.idle_cycles_burned_per_second() * status.freezing_threshold() as u128)
    }
}

/// The additional prepayment required after an upgrade from Wasm32 to Wasm64 is
/// withdrawn without applying the freezing threshold: the caller already committed to
/// executing the response when it performed the corresponding call.
#[test]
fn response_execution_prepayment_top_up_ignores_freezing_threshold() {
    let call = CallInFlight::new(false, INITIAL_CYCLES_BALANCE);
    let (prepaid_for_execution, prepaid_for_transmission) = call.prepayments();
    call.upgrade(true);

    // Charging the caller for its resource usage drains its cycles balance below its
    // (untouched) freezing threshold, i.e. it could not pay for the additional
    // prepayment if the freezing threshold were applied to it. The balance is left
    // above the additional prepayment, which the caller thus can and does pay.
    let required = call.execution_cost(call.instruction_limit(), true);
    assert_gt!(required, prepaid_for_execution);
    let additional = (required - prepaid_for_execution).get();
    let freezing_threshold = call.drain_balance_to(3, 2 * additional);
    assert_lt!(Cycles::new(call.balance()), freezing_threshold);
    assert_gt!(call.balance(), additional);
    call.assert_in_flight();

    let balance_before = call.balance();
    let instructions_before = call.instructions_executed();
    let reply = call.await_response().unwrap();
    let instructions_used = call.instructions_executed() - instructions_before;
    let charged = charged_for_response_execution(
        prepaid_for_execution,
        prepaid_for_transmission,
        balance_before,
        call.balance(),
    );

    // The reply callback was executed and the caller was charged the Wasm64 cost of
    // the executed instructions even though it was frozen.
    assert_eq!(reply, WasmResult::Reply(vec![]));
    assert_eq!(charged, call.execution_cost(instructions_used, true));
    assert_gt!(charged, prepaid_for_execution);
}

/// If the caller's balance does not cover the additional prepayment required after an
/// upgrade from Wasm32 to Wasm64, then the response execution fails without executing
/// the reply callback and all prepaid cycles except the fixed per-message fee are refunded.
#[test]
fn response_execution_fails_if_prepayment_cannot_be_topped_up() {
    let call = CallInFlight::new(false, INITIAL_CYCLES_BALANCE);
    let (prepaid_for_execution, prepaid_for_transmission) = call.prepayments();
    call.upgrade(true);

    // Charging the caller for its resource usage drains its cycles balance below the
    // additional prepayment required for executing the response in Wasm64.
    let required = call.execution_cost(call.instruction_limit(), true);
    assert_gt!(required, prepaid_for_execution);
    let additional = (required - prepaid_for_execution).get();
    call.drain_balance_to(3, additional / 2);
    assert_lt!(call.balance(), additional);

    let balance_before = call.balance();
    let instructions_before = call.instructions_executed();

    // The ingress message that triggered the call fails because the response could
    // not be executed.
    let err = call.await_response().unwrap_err();
    assert_eq!(err.code(), ErrorCode::CanisterContractViolation);
    // The error reveals the missing amount because the sender is a controller.
    assert!(
        err.description()
            .contains("is out of cycles: please top up"),
        "unexpected error description: {}",
        err.description()
    );

    // The reply callback was not executed, hence the caller is charged the fixed
    // per-message execution fee only and the rest of the cycles prepaid for the
    // response execution is refunded to it.
    assert_eq!(call.instructions_executed(), instructions_before);
    let charged = charged_for_response_execution(
        prepaid_for_execution,
        prepaid_for_transmission,
        balance_before,
        call.balance(),
    );
    assert_eq!(
        charged,
        call.execution_cost(NumInstructions::from(0), false)
    );
}
