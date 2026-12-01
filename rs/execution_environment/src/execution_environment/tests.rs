use crate::units::GIB as ONE_GIB;
use assert_matches::assert_matches;
use candid::{Decode, Encode};
use ic_base_types::{NumBytes, NumSeconds};
use ic_btc_interface::NetworkInRequest;
use ic_error_types::{ErrorCode, RejectCode, UserError};
use ic_limits::MAX_PAIRED_PRE_SIGNATURES;
use ic_management_canister_types_private::{
    self as ic00, BitcoinGetUtxosArgs, BoundedHttpHeaders, CanisterChange, CanisterHttpRequestArgs,
    CanisterIdRecord, CanisterMetadataRequest, CanisterMetadataResponse, CanisterStatusResultV2,
    CanisterStatusType, CreateCanisterArgs, DerivationPath, EcdsaCurve, EcdsaKeyId, EmptyBlob,
    FetchCanisterLogsRequest, FlexibleCanisterHttpRequestArgs, HttpMethod, IC_00, LogVisibilityV2,
    MasterPublicKeyId, Method, PRICING_VERSION_LEGACY, PRICING_VERSION_PAY_AS_YOU_GO,
    Payload as Ic00Payload, ProvisionalCreateCanisterWithCyclesArgs, ProvisionalTopUpCanisterArgs,
    ReplicationCounts, SchnorrAlgorithm, SchnorrKeyId, TakeCanisterSnapshotArgs, TransformContext,
    TransformFunc, UploadChunkArgs, VetKdCurve, VetKdKeyId,
};
use ic_registry_routing_table::{CanisterIdRange, RoutingTable, canister_id_into_u64};
use ic_registry_subnet_type::SubnetType;
use ic_replicated_state::{
    CanisterStatus, ExecutionTask, ReplicatedState, SystemState,
    canister_state::{
        DEFAULT_QUEUE_CAPACITY, NextExecution, WASM_PAGE_SIZE_IN_BYTES,
        execution_state::WasmExecutionMode,
    },
    metadata_state::subnet_call_context_manager::PreSignatureStash,
    metadata_state::testing::{NetworkTopologyTesting, SystemMetadataTesting},
    testing::{CanisterQueuesTesting, SystemStateTesting},
};
use ic_test_utilities::assert_utils::assert_balance_equals;
use ic_test_utilities_consensus::idkg::{key_transcript_for_tests, pre_signature_for_tests};
use ic_test_utilities_execution_environment::{
    ExecutionTest, ExecutionTestBuilder, check_ingress_status, expect_canister_did_not_reply,
    get_reject, get_reply,
};
use ic_test_utilities_metrics::{
    HistogramStats, fetch_histogram_stats, fetch_histogram_vec_count, fetch_histogram_vec_stats,
    fetch_int_counter_vec, metric_vec, nonzero_values,
};
use ic_types::{
    CanisterId, CountBytes, NumInstructions, PrincipalId, RegistryVersion,
    canister_http::{CanisterHttpMethod, PricingVersion, Replication, Transform},
    consensus::idkg::{IDkgMasterPublicKeyId, PreSigId},
    ingress::{IngressState, IngressStatus, WasmResult},
    messages::{
        CallbackId, CanisterTask, MAX_RESPONSE_COUNT_BYTES, MessageId, NO_DEADLINE, Payload,
        RejectContext, RequestOrResponse, Response,
    },
    time::{CoarseTime, UNIX_EPOCH},
};
use ic_types_cycles::{
    CanisterCyclesCostSchedule, Cycles, CyclesUseCase, NominalCycles, NominalCyclesTesting,
};
use ic_types_test_utils::ids::{canister_test_id, node_test_id, subnet_test_id, user_test_id};
use ic_universal_canister::{CallArgs, UNIVERSAL_CANISTER_WASM, call_args, wasm};
use maplit::btreemap;
use more_asserts::{assert_ge, assert_gt, assert_le, assert_lt};
use std::collections::{BTreeMap, BTreeSet};
use std::mem::size_of;
use std::sync::Arc;

#[cfg(test)]
mod canister_task;

#[cfg(test)]
mod canister_snapshots;
#[cfg(test)]
mod compilation;

const BALANCE_EPSILON: Cycles = Cycles::new(12_000_000);

// A Wasm module calling call_perform
const CALL_SIMPLE_WAT: &str = r#"(module
                  (import "ic0" "call_new"
                    (func $ic0_call_new
                      (param i32 i32)
                      (param $method_name_src i32)    (param $method_name_len i32)
                      (param $reply_fun i32)          (param $reply_env i32)
                      (param $reject_fun i32)         (param $reject_env i32)
                  ))
                  (import "ic0" "call_data_append" (func $ic0_call_data_append (param $src i32) (param $size i32)))
                  (import "ic0" "call_cycles_add" (func $ic0_call_cycles_add (param $amount i64)))
                  (import "ic0" "call_perform" (func $ic0_call_perform (result i32)))
                  (func $test
                    (call $ic0_call_new
                        (i32.const 100) (i32.const 10)  ;; callee canister id = 777
                        (i32.const 0) (i32.const 18)    ;; refers to "some_remote_method" on the heap
                        (i32.const 11) (i32.const 22)   ;; fictive on_reply closure
                        (i32.const 33) (i32.const 44)   ;; fictive on_reject closure
                    )
                    (call $ic0_call_data_append
                        (i32.const 19) (i32.const 3)    ;; refers to "XYZ" on the heap
                    )
                    (call $ic0_call_cycles_add
                        (i64.const 100)
                    )
                    (drop (call $ic0_call_perform))
                  )
                  (export "canister_update test" (func $test))
                  (memory $memory 1)
                  (export "memory" (memory $memory))
                  (data (i32.const 0) "some_remote_method XYZ")
                  (data (i32.const 100) "\00\00\00\00\00\00\03\09\01\01")
            )"#;

// A Wasm module making a best-effort call.
const CALL_BEST_EFFORT_WAT: &str = r#"(module
                  (import "ic0" "call_new"
                    (func $ic0_call_new
                      (param i32 i32)
                      (param $method_name_src i32)    (param $method_name_len i32)
                      (param $reply_fun i32)          (param $reply_env i32)
                      (param $reject_fun i32)         (param $reject_env i32)
                  ))
                  (import "ic0" "call_data_append" (func $ic0_call_data_append (param $src i32) (param $size i32)))
                  (import "ic0" "call_with_best_effort_response" (func $ic0_call_with_best_effort_response (param $timeout_seconds i32)))
                  (import "ic0" "call_perform" (func $ic0_call_perform (result i32)))
                  (func $test
                    (call $ic0_call_new
                        (i32.const 100) (i32.const 10)  ;; callee canister id = 777
                        (i32.const 0) (i32.const 18)    ;; refers to "some_remote_method" on the heap
                        (i32.const 11) (i32.const 22)   ;; fictive on_reply closure
                        (i32.const 33) (i32.const 44)   ;; fictive on_reject closure
                    )
                    (call $ic0_call_data_append
                        (i32.const 19) (i32.const 3)    ;; refers to "XYZ" on the heap
                    )
                    (call $ic0_call_with_best_effort_response
                        (i32.const 10)
                    )
                    (drop (call $ic0_call_perform))
                  )
                  (export "canister_update test" (func $test))
                  (memory $memory 1)
                  (export "memory" (memory $memory))
                  (data (i32.const 0) "some_remote_method XYZ")
                  (data (i32.const 100) "\00\00\00\00\00\00\03\09\01\01")
            )"#;

// A Wasm module calling call_perform and replying
const CALL_SIMPLE_AND_REPLY_WAT: &str = r#"(module
                  (import "ic0" "call_new"
                    (func $ic0_call_new
                      (param i32 i32)
                      (param $method_name_src i32)    (param $method_name_len i32)
                      (param $reply_fun i32)          (param $reply_env i32)
                      (param $reject_fun i32)         (param $reject_env i32)
                  ))
                  (import "ic0" "call_data_append" (func $ic0_call_data_append (param $src i32) (param $size i32)))
                  (import "ic0" "call_perform" (func $ic0_call_perform (result i32)))

                  (import "ic0" "msg_reply" (func $msg_reply))
                  (import "ic0" "msg_reply_data_append"
                    (func $msg_reply_data_append (param i32) (param i32)))
                  (func $test
                    (call $ic0_call_new
                        (i32.const 100) (i32.const 10)  ;; callee canister id = 777
                        (i32.const 0) (i32.const 18)    ;; refers to "some_remote_method" on the heap
                        (i32.const 11) (i32.const 22)   ;; fictive on_reply closure
                        (i32.const 33) (i32.const 44))  ;; fictive on_reject closure
                    (call $ic0_call_data_append
                        (i32.const 19) (i32.const 3))   ;; refers to "XYZ" on the heap
                    (drop (call $ic0_call_perform))
                    (call $msg_reply_data_append
                        (i32.const 23) (i32.const 8))    ;; refers to "MONOLORD"
                    (call $msg_reply))
                  (export "canister_update test" (func $test))
                  (memory $memory 1)
                  (export "memory" (memory $memory))
                  (data (i32.const 0) "some_remote_method XYZ MONOLORD")
                  (data (i32.const 100) "\00\00\00\00\00\00\03\09\01\01")
            )"#;

// A Wasm module calling reject
const REJECT_WAT: &str = r#"(module
                  (import "ic0" "msg_reject"
                    (func $reject (param i32) (param i32)))
                  (func $test
                    (call $reject
                        (i32.const 23) (i32.const 8)    ;; refers to "MONOLORD"
                    ))
                  (export "canister_update test" (func $test))
                  (memory $memory 1)
                  (export "memory" (memory $memory))
                  (data (i32.const 0) "some_remote_method XYZ MONOLORD")
            )"#;

fn wat_canister_id() -> CanisterId {
    canister_test_id(777)
}

fn call_canister_via_uc(test: &mut ExecutionTest, uc: CanisterId, canister_id: CanisterId) {
    let call = wasm().call_simple(canister_id, "test", call_args()).build();
    test.ingress_raw(uc, "update", call);
    test.execute_message(uc);
    test.induct_messages();
    test.execute_message(canister_id);
}

fn assert_correct_request(system_state: &mut SystemState, canister_id: CanisterId) {
    let dst = wat_canister_id();
    let message = system_state.queues_mut().pop_canister_output(&dst).unwrap();
    if let RequestOrResponse::Request(msg) = message {
        assert_eq!(msg.receiver, dst);
        assert_eq!(msg.sender, canister_id);
        assert_eq!(msg.method_name, "some_remote_method");
        assert_eq!(msg.method_payload, b"XYZ");
    } else {
        panic!("unexpected message popped: {message:?}");
    }
}

fn sign_with_threshold_key_payload(method: Method, key_id: MasterPublicKeyId) -> Vec<u8> {
    match method {
        Method::SignWithECDSA => ic00::SignWithECDSAArgs {
            message_hash: [1; 32],
            derivation_path: DerivationPath::new(vec![]),
            key_id: into_inner_ecdsa(key_id),
        }
        .encode(),
        Method::SignWithSchnorr => ic00::SignWithSchnorrArgs {
            message: vec![],
            derivation_path: DerivationPath::new(vec![]),
            key_id: into_inner_schnorr(key_id),
            aux: None,
        }
        .encode(),
        Method::VetKdDeriveKey => ic00::VetKdDeriveKeyArgs {
            input: vec![],
            transport_public_key: [
                // Generated via TransportSecretKey::from_seed(vec![0; 32]).unwrap().public_key()
                178, 211, 206, 216, 102, 5, 127, 108, 175, 41, 31, 129, 99, 3, 1, 87, 24, 22, 102,
                58, 81, 137, 170, 178, 61, 6, 208, 161, 20, 14, 134, 241, 34, 50, 176, 194, 32, 5,
                19, 249, 66, 219, 9, 120, 165, 15, 9, 211,
            ],
            context: vec![],
            key_id: into_inner_vetkd(key_id),
        }
        .encode(),
        _ => panic!("unexpected method"),
    }
}

#[test]
fn ingress_can_produce_output_request() {
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let canister_id = test.canister_from_wat(CALL_SIMPLE_WAT).unwrap();
    test.ingress_raw(canister_id, "test", vec![]);
    test.execute_message(canister_id);
    let system_state = &mut test.canister_state_mut(canister_id).system_state;
    assert_eq!(1, system_state.queues().output_queues_len());
    assert_eq!(1, system_state.queues().output_queues_message_count());
    assert_correct_request(system_state, canister_id);
}

#[test]
fn ingress_can_reply_and_produce_output_request() {
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let canister_id = test.canister_from_wat(CALL_SIMPLE_AND_REPLY_WAT).unwrap();
    let ingress_id = test.ingress_raw(canister_id, "test", vec![]).0;
    test.execute_message(canister_id);
    let ingress_status = test.ingress_status(&ingress_id);
    let system_state = &mut test.canister_state_mut(canister_id).system_state;
    assert_eq!(1, system_state.queues().output_queues_len());
    assert_eq!(1, system_state.queues().output_queues_message_count());
    assert_correct_request(system_state, canister_id);
    assert_eq!(
        ingress_status,
        IngressStatus::Known {
            receiver: canister_id.get(),
            user_id: test.user_id(),
            time: UNIX_EPOCH,
            state: IngressState::Completed(WasmResult::Reply(b"MONOLORD".to_vec())),
        }
    );
}

#[test]
fn ingress_can_reject() {
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let canister_id = test.canister_from_wat(REJECT_WAT).unwrap();
    let ingress_id = test.ingress_raw(canister_id, "test", vec![]).0;
    test.execute_message(canister_id);
    let ingress_status = test.ingress_status(&ingress_id);
    let system_state = &mut test.canister_state_mut(canister_id).system_state;
    assert_eq!(0, system_state.queues().output_queues_len());
    assert_eq!(0, system_state.queues().output_queues_message_count());
    assert_eq!(
        ingress_status,
        IngressStatus::Known {
            receiver: canister_id.get(),
            user_id: test.user_id(),
            time: UNIX_EPOCH,
            state: IngressState::Completed(WasmResult::Reject("MONOLORD".to_string())),
        }
    );
}

#[test]
fn output_requests_on_system_subnet_ignore_memory_limits() {
    let canister_memory: u64 = 1 << 30;
    let mut test = ExecutionTestBuilder::new()
        .with_subnet_type(SubnetType::System)
        .with_subnet_execution_memory(canister_memory)
        .with_subnet_memory_reservation(0)
        .with_subnet_guaranteed_response_message_memory(13)
        .with_resource_saturation_scaling(1)
        .with_manual_execution()
        .build();

    let canister_id = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000), None, Some(canister_memory))
        .unwrap();
    test.install_canister(canister_id, wat::parse_str(CALL_SIMPLE_WAT).unwrap())
        .unwrap();
    test.ingress_raw(canister_id, "test", vec![]);
    test.execute_message(canister_id);

    assert_eq!(test.subnet_available_memory().get_execution_memory(), 0);
    assert_eq!(
        test.subnet_available_memory()
            .get_guaranteed_response_message_memory(),
        13
    );
    let system_state = &mut test.canister_state_mut(canister_id).system_state;
    assert_eq!(
        1,
        system_state
            .queues()
            .guaranteed_response_memory_reservations()
    );
    assert_correct_request(system_state, canister_id);
}

#[test]
fn output_requests_on_application_subnets_respect_subnet_message_memory() {
    let mut test = ExecutionTestBuilder::new()
        .with_subnet_execution_memory(ONE_GIB)
        .with_subnet_memory_reservation(0)
        .with_subnet_guaranteed_response_message_memory(13)
        .with_resource_saturation_scaling(1)
        .with_manual_execution()
        .build();
    let canister_id = test.canister_from_wat(CALL_SIMPLE_WAT).unwrap();
    let available_memory_after_create = test.subnet_available_memory().get_execution_memory();
    assert_eq!(
        available_memory_after_create + test.state().memory_taken().execution().get() as i64,
        ONE_GIB as i64,
    );
    test.ingress_raw(canister_id, "test", vec![]);
    test.execute_message(canister_id);
    assert_eq!(
        available_memory_after_create,
        test.subnet_available_memory().get_execution_memory()
    );
    assert_eq!(
        13,
        test.subnet_available_memory()
            .get_guaranteed_response_message_memory()
    );
    let system_state = &test.canister_state(canister_id).system_state;
    assert!(!system_state.queues().has_output());
}

#[test]
fn output_requests_on_application_subnets_update_subnet_available_memory() {
    let mut test = ExecutionTestBuilder::new()
        .with_subnet_execution_memory(ONE_GIB)
        .with_subnet_memory_reservation(0)
        .with_subnet_guaranteed_response_message_memory(ONE_GIB)
        .with_resource_saturation_scaling(1)
        .with_manual_execution()
        .build();
    let canister_id = test.canister_from_wat(CALL_SIMPLE_WAT).unwrap();
    let available_memory_after_create = test.subnet_available_memory().get_execution_memory();
    assert_eq!(
        available_memory_after_create + test.state().memory_taken().execution().get() as i64,
        ONE_GIB as i64
    );
    test.ingress_raw(canister_id, "test", vec![]);
    test.execute_message(canister_id);
    let subnet_total_memory = test.subnet_available_memory().get_execution_memory();
    let subnet_message_memory = test
        .subnet_available_memory()
        .get_guaranteed_response_message_memory();
    let system_state = &mut test.canister_state_mut(canister_id).system_state;
    // There should be one response memory reservation in the queues.
    assert_eq!(
        1,
        system_state
            .queues()
            .guaranteed_response_memory_reservations()
    );
    // Subnet available memory should have decreased by `MAX_RESPONSE_COUNT_BYTES`.
    assert_eq!(available_memory_after_create, subnet_total_memory);
    assert_eq!(
        (ONE_GIB - MAX_RESPONSE_COUNT_BYTES as u64) as i64,
        subnet_message_memory
    );
    assert_correct_request(system_state, canister_id);
}

#[test]
fn output_best_effort_requests_on_application_subnets_update_subnet_available_memory() {
    let mut test = ExecutionTestBuilder::new()
        .with_subnet_execution_memory(ONE_GIB)
        .with_subnet_memory_reservation(0)
        .with_subnet_guaranteed_response_message_memory(ONE_GIB)
        .with_resource_saturation_scaling(1)
        .with_manual_execution()
        .build();
    let canister_id = test.canister_from_wat(CALL_BEST_EFFORT_WAT).unwrap();
    let initia_available_memory = test.subnet_available_memory().get_execution_memory();
    test.ingress_raw(canister_id, "test", vec![]);
    test.execute_message(canister_id);
    let subnet_total_memory = test.subnet_available_memory().get_execution_memory();
    let subnet_message_memory = test
        .subnet_available_memory()
        .get_guaranteed_response_message_memory();
    let system_state = &mut test.canister_state_mut(canister_id).system_state;
    // There should be no response memory reservation in the queues.
    assert_eq!(
        0,
        system_state
            .queues()
            .guaranteed_response_memory_reservations()
    );
    // But there should be one response slot reservation.
    assert_eq!(1, system_state.queues().input_queues_reserved_slots());
    // Subnet available memory and message memory should be unchanged.
    assert_eq!(initia_available_memory, subnet_total_memory);
    assert_eq!(ONE_GIB as i64, subnet_message_memory);
    assert_correct_request(system_state, canister_id);
}

#[test]
fn callee_can_produce_output_request() {
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let canister_id = test.canister_from_wat(CALL_SIMPLE_WAT).unwrap();
    let uc = test.universal_canister().unwrap();
    call_canister_via_uc(&mut test, uc, canister_id);
    let system_state = &mut test.canister_state_mut(canister_id).system_state;
    // The extra queue is the empty queue created due to the inter-canister request
    // generated by the Canister.
    assert_eq!(2, system_state.queues().output_queues_len());
    assert_eq!(1, system_state.queues().output_queues_message_count());
    assert_correct_request(system_state, canister_id);
}

#[test]
fn callee_can_reply_and_produce_output_request() {
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let canister_id = test.canister_from_wat(CALL_SIMPLE_AND_REPLY_WAT).unwrap();
    let uc = test.universal_canister().unwrap();
    call_canister_via_uc(&mut test, uc, canister_id);
    let system_state = &mut test.canister_state_mut(canister_id).system_state;
    assert_eq!(2, system_state.queues().output_queues_len());
    assert_eq!(2, system_state.queues().output_queues_message_count());
    assert_correct_request(system_state, canister_id);
    let message = system_state.queues_mut().pop_canister_output(&uc).unwrap();
    if let RequestOrResponse::Response(msg) = message {
        assert_eq!(msg.originator, uc);
        assert_eq!(msg.respondent, canister_id);
        assert_eq!(msg.response_payload, Payload::Data(b"MONOLORD".to_vec()));
    } else {
        panic!("unexpected message popped: {message:?}");
    }
}

#[test]
fn callee_can_reject() {
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let canister_id = test.canister_from_wat(REJECT_WAT).unwrap();
    let uc = test.universal_canister().unwrap();
    call_canister_via_uc(&mut test, uc, canister_id);
    let system_state = &mut test.canister_state_mut(canister_id).system_state;
    assert_eq!(1, system_state.queues().output_queues_len());
    assert_eq!(1, system_state.queues().output_queues_message_count());
    let message = system_state.queues_mut().pop_canister_output(&uc).unwrap();
    if let RequestOrResponse::Response(msg) = message {
        assert_eq!(msg.originator, uc);
        assert_eq!(msg.respondent, canister_id);
        assert_eq!(
            msg.response_payload,
            Payload::Reject(RejectContext::new(RejectCode::CanisterReject, "MONOLORD"))
        );
    } else {
        panic!("unexpected message popped: {message:?}");
    }
}

#[test]
fn response_callback_can_reject() {
    // Test scenario:
    // 1. Canister A calls canister B.
    // 2. Canister B calls canister C.
    // 3. Canister C replies to canister B.
    // 4. The response callback of canister B rejects the call of canister A.
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let a_id = test.universal_canister().unwrap();
    let b_id = test.universal_canister().unwrap();
    let c_id = test.universal_canister().unwrap();

    let c = wasm().reply().build();
    let b_callback = wasm().push_bytes("error".as_bytes()).reject().build();
    let b = wasm()
        .inter_update(c_id, call_args().other_side(c).on_reply(b_callback))
        .build();
    let a = wasm().inter_update(b_id, call_args().other_side(b)).build();

    test.ingress_raw(a_id, "update", a);
    test.execute_message(a_id);
    test.induct_messages();
    test.execute_message(b_id);
    test.induct_messages();
    test.execute_message(c_id);
    test.induct_messages();
    test.execute_message(b_id);

    let system_state = &mut test.canister_state_mut(b_id).system_state;
    assert_eq!(2, system_state.queues().output_queues_len());
    assert_eq!(1, system_state.queues().output_queues_message_count());
    let message = system_state
        .queues_mut()
        .pop_canister_output(&a_id)
        .unwrap();
    if let RequestOrResponse::Response(msg) = message {
        assert_eq!(msg.originator, a_id);
        assert_eq!(msg.respondent, b_id);
        assert_eq!(
            msg.response_payload,
            Payload::Reject(RejectContext::new(RejectCode::CanisterReject, "error"))
        );
    } else {
        panic!("unexpected message popped: {message:?}");
    }
}

#[test]
fn canister_cannot_reply_twice() {
    // Test scenario:
    // 1. Canister A calls canister B.
    // 2. Canister B replies to canister A and calls canister C.
    // 3. Canister C replies to canister B.
    // 4. The response callback of canister B rejects the call of canister A.
    //    The reply should fail with a trap.
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let a_id = test.universal_canister().unwrap();
    let b_id = test.universal_canister().unwrap();
    let c_id = test.universal_canister().unwrap();

    let c = wasm().reply().build();
    let b_callback = wasm().push_bytes("error".as_bytes()).reject().build();
    let b = wasm()
        .reply()
        .inter_update(c_id, call_args().other_side(c).on_reply(b_callback))
        .build();
    let a = wasm().inter_update(b_id, call_args().other_side(b)).build();

    test.ingress_raw(a_id, "update", a);
    test.execute_message(a_id);
    test.induct_messages();
    test.execute_message(b_id);
    test.induct_messages();
    test.execute_message(c_id);
    test.induct_messages();
    test.execute_message(b_id);
    let system_state = &mut test.canister_state_mut(b_id).system_state;
    assert_eq!(2, system_state.queues().output_queues_len());
    assert_eq!(0, system_state.queues().output_queues_message_count());
}

#[test]
fn stopping_canister_rejects_requests() {
    // Test scenario:
    // 1. Canister A sends a request to canister B.
    // 2. Canister B transitions to the stopping state.
    // 3. Canister B rejects the incoming request.
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let a_id = test.universal_canister().unwrap();
    let b_id = test.universal_canister().unwrap();
    let b = wasm().reply().build();
    let a = wasm().inter_update(b_id, call_args().other_side(b)).build();
    test.ingress_raw(a_id, "update", a);
    test.execute_message(a_id);
    test.induct_messages();
    test.stop_canister(b_id);
    assert_eq!(
        test.canister_state(b_id).system_state.status(),
        CanisterStatusType::Stopping
    );
    test.execute_message(b_id);
    let system_state = &mut test.canister_state_mut(b_id).system_state;
    assert_eq!(1, system_state.queues().output_queues_len());
    assert_eq!(1, system_state.queues().output_queues_message_count());
    let message = system_state
        .queues_mut()
        .pop_canister_output(&a_id)
        .unwrap();
    if let RequestOrResponse::Response(msg) = message {
        assert_eq!(msg.originator, a_id);
        assert_eq!(msg.respondent, b_id);
        assert_eq!(
            msg.response_payload,
            Payload::Reject(RejectContext::new(
                RejectCode::CanisterError,
                format!("IC0509: Canister {b_id} is not running")
            ))
        );
    } else {
        panic!("unexpected message popped: {message:?}");
    }
}

#[test]
fn stopped_canister_rejects_requests() {
    // Test scenario:
    // 1. Canister A sends a request to canister B.
    // 2. Canister B is stopped.
    // 3. Canister B rejects the incoming request.
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let a_id = test.universal_canister().unwrap();
    let b_id = test.universal_canister().unwrap();
    let b = wasm().reply().build();
    let a = wasm().inter_update(b_id, call_args().other_side(b)).build();
    test.ingress_raw(a_id, "update", a);
    test.execute_message(a_id);
    test.induct_messages();
    test.stop_canister(b_id);
    test.process_stopping_canisters();
    assert_eq!(
        test.canister_state(b_id).system_state.status(),
        CanisterStatusType::Stopped
    );
    test.execute_message(b_id);
    let system_state = &mut test.canister_state_mut(b_id).system_state;
    assert_eq!(1, system_state.queues().output_queues_len());
    assert_eq!(1, system_state.queues().output_queues_message_count());
    let message = system_state
        .queues_mut()
        .pop_canister_output(&a_id)
        .unwrap();
    if let RequestOrResponse::Response(msg) = message {
        assert_eq!(msg.originator, a_id);
        assert_eq!(msg.respondent, b_id);
        assert_eq!(
            msg.response_payload,
            Payload::Reject(RejectContext::new(
                RejectCode::CanisterError,
                format!("IC0508: Canister {b_id} is not running")
            ))
        );
    } else {
        panic!("unexpected message popped: {message:?}");
    }
}

#[test]
fn stopping_an_already_stopped_canister_succeeds() {
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let canister_id = test.universal_canister().unwrap();
    let ingress_id = test.stop_canister(canister_id);
    test.process_stopping_canisters();
    let ingress_status = test.ingress_status(&ingress_id);
    assert_eq!(
        ingress_status,
        IngressStatus::Known {
            receiver: ic00::IC_00.get(),
            user_id: test.user_id(),
            time: test.time(),
            state: IngressState::Completed(WasmResult::Reply(EmptyBlob.encode())),
        }
    );
    let ingress_id = test.stop_canister(canister_id);
    let ingress_status = test.ingress_status(&ingress_id);
    test.process_stopping_canisters();
    assert_eq!(
        ingress_status,
        IngressStatus::Known {
            receiver: ic00::IC_00.get(),
            user_id: test.user_id(),
            time: test.time(),
            state: IngressState::Completed(WasmResult::Reply(EmptyBlob.encode())),
        }
    );
}

#[test]
fn stopping_a_running_canister_updates_ingress_history() {
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let canister_id = test.universal_canister().unwrap();
    let ingress_id = test.stop_canister(canister_id);
    let ingress_status = test.ingress_status(&ingress_id);
    assert_eq!(
        ingress_status,
        IngressStatus::Known {
            receiver: ic00::IC_00.get(),
            user_id: test.user_id(),
            time: test.time(),
            state: IngressState::Processing,
        }
    );
}

#[test]
fn stopping_a_stopping_canister_updates_ingress_history() {
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let canister_id = test.universal_canister().unwrap();
    let ingress_id = test.stop_canister(canister_id);
    let ingress_status = test.ingress_status(&ingress_id);
    assert_eq!(
        ingress_status,
        IngressStatus::Known {
            receiver: ic00::IC_00.get(),
            user_id: test.user_id(),
            time: test.time(),
            state: IngressState::Processing,
        }
    );
    let ingress_id = test.stop_canister(canister_id);
    let ingress_status = test.ingress_status(&ingress_id);
    assert_eq!(
        ingress_status,
        IngressStatus::Known {
            receiver: ic00::IC_00.get(),
            user_id: test.user_id(),
            time: test.time(),
            state: IngressState::Processing,
        }
    );
}

#[test]
fn stopping_a_canister_with_incorrect_controller_fails() {
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let canister_id = test.universal_canister().unwrap();
    let controller = test.user_id();
    let test_user = user_test_id(13);
    // Set a user that is a non-controller.
    test.set_user_id(test_user);
    assert_ne!(controller, test_user);

    let ingress_id = test.stop_canister(canister_id);
    let ingress_status = test.ingress_status(&ingress_id);
    let IngressStatus::Known {
        receiver,
        user_id,
        time,
        state: IngressState::Failed(error),
    } = ingress_status
    else {
        panic!("Unexpected ingress status {ingress_status:?}")
    };
    assert_eq!(receiver, ic00::IC_00.get());
    assert_eq!(user_id, test_user);
    assert_eq!(time, test.time());
    error.assert_contains(
        ErrorCode::CanisterInvalidController,
        &format!(
            "Only the controllers of the canister {} can control it.\n\
                    Canister's controllers: {}\n\
                    Sender's ID: {}",
            canister_id,
            controller.get(),
            user_test_id(13).get()
        ),
    );
}

#[test]
fn get_running_canister_status_from_another_canister() {
    let mut test = ExecutionTestBuilder::new().build();
    let controller = test.universal_canister().unwrap();
    let canister = test.universal_canister().unwrap();
    let canister_status_args = Encode!(&CanisterIdRecord::from(canister)).unwrap();
    let get_canister_status = wasm()
        .call_simple(
            ic00::IC_00,
            Method::CanisterStatus,
            call_args().other_side(canister_status_args),
        )
        .build();
    test.set_controller(canister, controller.get()).unwrap();
    let result = test.ingress(controller, "update", get_canister_status);
    let reply = get_reply(result);
    let csr = CanisterStatusResultV2::decode(&reply).unwrap();
    assert_eq!(csr.status(), CanisterStatusType::Running);
    assert_eq!(csr.controllers(), vec![controller.get()]);
    assert_eq!(
        Cycles::new(csr.cycles()),
        test.canister_state(canister).system_state.balance()
    );
    assert_eq!(csr.freezing_threshold(), 2_592_000);
    assert_eq!(csr.memory_allocation(), 0);
    assert_eq!(
        csr.memory_size(),
        test.execution_state(canister).memory_usage()
            + test
                .canister_state(canister)
                .canister_history_memory_usage()
            + test
                .canister_state(canister)
                .log_memory_store_memory_usage()
    );
    assert_eq!(
        Cycles::new(csr.idle_cycles_burned_per_day()),
        test.idle_cycles_burned_per_day(canister)
    );
}

#[test]
fn get_canister_status_from_another_canister_when_memory_low() {
    let mut test = ExecutionTestBuilder::new().build();
    let controller = test.universal_canister().unwrap();
    let binary = wat::parse_str("(module)").unwrap();
    let canister = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000), None, None)
        .unwrap();
    test.install_canister(canister, binary).unwrap();
    let canister_status_args = Encode!(&CanisterIdRecord::from(canister)).unwrap();
    let get_canister_status = wasm()
        .call_simple(
            ic00::IC_00,
            Method::CanisterStatus,
            call_args().other_side(canister_status_args),
        )
        .build();
    test.set_controller(canister, controller.get()).unwrap();
    let result = test.ingress(controller, "update", get_canister_status);
    let reply = get_reply(result);
    let csr = CanisterStatusResultV2::decode(&reply).unwrap();
    let one_gib: u128 = ONE_GIB as u128;
    let seconds_per_day = 24 * 3600;
    assert_eq!(
        csr.idle_cycles_burned_per_day(),
        (csr.memory_size().get() as u128
            * seconds_per_day
            * test
                .cycles_account_manager()
                .gib_storage_per_second_fee(test.get_own_subnet_cycles_config())
                .real()
                .get())
            / one_gib
            + test
                .cycles_account_manager()
                .base_per_second_fee(test.get_own_subnet_cycles_config())
                .real()
                .get()
                * seconds_per_day
    );
}

#[test]
fn get_stopped_canister_status_from_another_canister() {
    let mut test = ExecutionTestBuilder::new().build();
    let controller = test.universal_canister().unwrap();
    let canister = test.universal_canister().unwrap();
    let canister_status_args = Encode!(&CanisterIdRecord::from(canister)).unwrap();
    let get_canister_status = wasm()
        .call_simple(
            ic00::IC_00,
            Method::CanisterStatus,
            call_args().other_side(canister_status_args),
        )
        .build();
    test.stop_canister(canister);
    test.process_stopping_canisters();
    test.set_controller(canister, controller.get()).unwrap();
    let result = test.ingress(controller, "update", get_canister_status);
    let reply = get_reply(result);
    let csr = CanisterStatusResultV2::decode(&reply).unwrap();
    assert_eq!(csr.status(), CanisterStatusType::Stopped);
}

#[test]
fn get_stopping_canister_status_from_another_canister() {
    let mut test = ExecutionTestBuilder::new().build();
    let controller = test.universal_canister().unwrap();
    let canister = test.universal_canister().unwrap();
    let canister_status_args = Encode!(&CanisterIdRecord::from(canister)).unwrap();
    let get_canister_status = wasm()
        .call_simple(
            ic00::IC_00,
            Method::CanisterStatus,
            call_args().other_side(canister_status_args),
        )
        .build();
    test.stop_canister(canister);
    test.set_controller(canister, controller.get()).unwrap();
    let result = test.ingress(controller, "update", get_canister_status);
    let reply = get_reply(result);
    let csr = CanisterStatusResultV2::decode(&reply).unwrap();
    assert_eq!(csr.status(), CanisterStatusType::Stopping);
}

#[test]
fn start_a_non_existing_canister() {
    let mut test = ExecutionTestBuilder::new().build();
    let err = test.start_canister(canister_test_id(10)).unwrap_err();
    assert_eq!(ErrorCode::CanisterNotFound, err.code());
}

#[test]
fn get_canister_status_of_nonexisting_canister() {
    let mut test = ExecutionTestBuilder::new().build();
    let err = test.canister_status(canister_test_id(10)).unwrap_err();
    assert_eq!(ErrorCode::CanisterNotFound, err.code());
}

#[test]
fn get_canister_status_memory_metrics() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister_id = test.universal_canister().unwrap();
    let csr = test.canister_status(canister_id).unwrap();

    let wasm_memory_size = csr.wasm_memory_size();
    let stable_memory_size = csr.stable_memory_size();
    let global_memory_size = csr.global_memory_size();
    let wasm_binary_size = csr.wasm_binary_size();
    let log_memory_store_size = csr.log_memory_store_size();
    let custom_sections_size = csr.custom_sections_size();

    let execution_memory_size = wasm_memory_size
        + stable_memory_size
        + global_memory_size
        + wasm_binary_size
        + log_memory_store_size
        + custom_sections_size;

    let canister_history_size = csr.canister_history_size();
    let wasm_chunk_store_size = csr.wasm_chunk_store_size();
    let snapshots_size = csr.snapshots_size();

    let system_memory_size = canister_history_size + wasm_chunk_store_size + snapshots_size;

    let memory_size = csr.memory_size();
    assert_eq!(memory_size, execution_memory_size + system_memory_size);
}

#[test]
fn get_canister_status_memory_metrics_wasm_memory_size() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister_id = test.universal_canister().unwrap();
    let csr = test.canister_status(canister_id).unwrap();

    assert_eq!(
        test.canister_status(canister_id)
            .unwrap()
            .wasm_memory_size(),
        csr.wasm_memory_size()
    );

    let canister_status_args = Encode!(&CanisterIdRecord::from(canister_id)).unwrap();
    let get_canister_status = wasm()
        .call_simple(
            ic00::IC_00,
            Method::CanisterStatus,
            call_args().other_side(canister_status_args),
        )
        .build();
    let result = test.ingress(canister_id, "update", get_canister_status);
    let reply = get_reply(result);
    let updated_csr = CanisterStatusResultV2::decode(&reply).unwrap();

    assert_gt!(updated_csr.wasm_memory_size(), csr.wasm_memory_size());
}

#[test]
fn get_canister_status_memory_metrics_stable_memory_size() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister_id = test.universal_canister().unwrap();
    let csr = test.canister_status(canister_id).unwrap();
    test.ingress(
        canister_id,
        "update",
        wasm()
            .stable64_grow(1)
            .stable64_read(WASM_PAGE_SIZE_IN_BYTES as u64 - 1, 1)
            .push_bytes(&[])
            .append_and_reply()
            .build(),
    )
    .unwrap();
    assert_eq!(
        test.canister_status(canister_id)
            .unwrap()
            .stable_memory_size(),
        csr.stable_memory_size() + NumBytes::from(WASM_PAGE_SIZE_IN_BYTES as u64)
    );
}

#[test]
fn get_canister_status_memory_metrics_global_memory_size() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister_id = test.universal_canister().unwrap();
    let csr = test.canister_status(canister_id).unwrap();
    let exported_globals = test.execution_state(canister_id).exported_globals.clone();
    assert_eq!(
        csr.global_memory_size(),
        NumBytes::new(32 * exported_globals.len() as u64)
    );
}

#[test]
fn get_canister_status_memory_metrics_wasm_binary_size() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister_id = test.universal_canister().unwrap();
    let csr = test.canister_status(canister_id).unwrap();
    assert_eq!(
        csr.wasm_binary_size(),
        NumBytes::new(UNIVERSAL_CANISTER_WASM.len() as u64)
    );
}

#[test]
fn get_canister_status_memory_metrics_custom_sections_size() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister_id = test.universal_canister().unwrap();
    let csr = test.canister_status(canister_id).unwrap();
    let metadata = test.execution_state(canister_id).metadata.clone();
    assert_eq!(
        csr.custom_sections_size(),
        NumBytes::new(
            metadata
                .custom_sections()
                .iter()
                .map(|(k, v)| k.len() + v.count_bytes())
                .sum::<usize>() as u64
        ),
    );
}

#[test]
fn get_canister_status_memory_metrics_canister_history_size() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister_id = test.universal_canister().unwrap();
    let csr = test.canister_status(canister_id).unwrap();
    test.set_controller(canister_id, test.user_id().get())
        .unwrap();
    let memory_difference =
        NumBytes::from((size_of::<CanisterChange>() + size_of::<PrincipalId>()) as u64);
    assert_eq!(
        test.canister_status(canister_id)
            .unwrap()
            .canister_history_size(),
        csr.canister_history_size() + memory_difference
    );
}

#[test]
fn get_canister_status_memory_metrics_wasm_chunk_store_size() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister_id = test.universal_canister().unwrap();
    let csr = test.canister_status(canister_id).unwrap();
    test.subnet_message(
        "upload_chunk",
        UploadChunkArgs {
            canister_id: canister_id.into(),
            chunk: vec![1, 2, 3, 4, 5],
        }
        .encode(),
    )
    .unwrap();
    assert_gt!(
        test.canister_status(canister_id)
            .unwrap()
            .wasm_chunk_store_size(),
        csr.wasm_chunk_store_size()
    );
}

#[test]
fn get_canister_status_memory_metrics_snapshots_size() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister_id = test.universal_canister().unwrap();
    let csr = test.canister_status(canister_id).unwrap();
    test.subnet_message(
        "take_canister_snapshot",
        TakeCanisterSnapshotArgs {
            canister_id: canister_id.into(),
            replace_snapshot: None,
            uninstall_code: None,
            sender_canister_version: None,
        }
        .encode(),
    )
    .unwrap();
    assert_gt!(
        test.canister_status(canister_id).unwrap().snapshots_size(),
        csr.snapshots_size()
    );
}

// A Wasm module with custom sections
const CUSTOM_SECTIONS_WAT: &str = r#"(module
(memory $memory 1)
(export "memory" (memory $memory))
(@custom "icp:public my_public_section" "my_public_section_value✅")
(@custom "icp:private my_private_section" "my_private_section_value")
)"#;

#[test]
fn get_canister_metadata_success() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.canister_from_wat(CUSTOM_SECTIONS_WAT).unwrap();
    let caller = test.universal_canister().unwrap();

    let canister_metadata_args =
        CanisterMetadataRequest::new(canister, "my_public_section".to_string()).encode();
    let get_canister_metadata = wasm()
        .call_simple(
            ic00::IC_00,
            Method::CanisterMetadata,
            call_args().other_side(canister_metadata_args),
        )
        .build();
    let result = test.ingress(caller, "update", get_canister_metadata);
    let reply = get_reply(result);
    let response = CanisterMetadataResponse::decode(&reply).unwrap();

    assert_eq!(response.value(), b"my_public_section_value\xE2\x9C\x85");
}

#[test]
fn get_canister_metadata_no_execution_state_fails() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.create_canister_with_default_cycles();
    let caller = test.universal_canister().unwrap();

    let canister_metadata_args =
        CanisterMetadataRequest::new(canister, "my_public_section".to_string()).encode();
    let get_canister_metadata = wasm()
        .call_simple(
            ic00::IC_00,
            Method::CanisterMetadata,
            call_args()
                .other_side(canister_metadata_args)
                .on_reject(wasm().reject_message().reject()),
        )
        .build();
    let result = test.ingress(caller, "update", get_canister_metadata);

    let reject = get_reject(result);
    assert!(
        reject.contains("has no Wasm module and hence no metadata is available")
            && reject.contains(&canister.to_string())
    );
}

#[test]
fn get_canister_metadata_not_found_fails() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.canister_from_wat(CUSTOM_SECTIONS_WAT).unwrap();
    let caller = test.universal_canister().unwrap();

    let canister_metadata_args =
        CanisterMetadataRequest::new(canister, "my_not_found_section".to_string()).encode();
    let get_canister_metadata = wasm()
        .call_simple(
            ic00::IC_00,
            Method::CanisterMetadata,
            call_args()
                .other_side(canister_metadata_args)
                .on_reject(wasm().reject_message().reject()),
        )
        .build();
    let result = test.ingress(caller, "update", get_canister_metadata);

    let reject = get_reject(result);
    assert!(
        reject.contains("has no metadata section with the name my_not_found_section")
            && reject.contains(&canister.to_string())
    );
}

#[test]
fn get_canister_metadata_private_section_fails() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.canister_from_wat(CUSTOM_SECTIONS_WAT).unwrap();
    let caller = test.universal_canister().unwrap();

    let canister_metadata_args =
        CanisterMetadataRequest::new(canister, "my_private_section".to_string()).encode();
    let get_canister_metadata = wasm()
        .call_simple(
            ic00::IC_00,
            Method::CanisterMetadata,
            call_args()
                .other_side(canister_metadata_args)
                .on_reject(wasm().reject_message().reject()),
        )
        .build();
    let result = test.ingress(caller, "update", get_canister_metadata);

    let reject = get_reject(result);
    assert!(
        reject.contains("has no metadata section with the name my_private_section")
            && reject.contains(&canister.to_string())
    );
}

#[test]
fn get_canister_metadata_private_section_succeeds_for_controller() {
    let mut test = ExecutionTestBuilder::new().build();
    let caller = test.universal_canister().unwrap();
    let canister = test.canister_from_wat(CUSTOM_SECTIONS_WAT).unwrap();
    test.canister_update_controller(canister, vec![caller.get()])
        .unwrap();

    let canister_metadata_args =
        CanisterMetadataRequest::new(canister, "my_private_section".to_string()).encode();
    let get_canister_metadata = wasm()
        .call_simple(
            ic00::IC_00,
            Method::CanisterMetadata,
            call_args().other_side(canister_metadata_args),
        )
        .build();
    let result = test.ingress(caller, "update", get_canister_metadata);

    let reply = get_reply(result);
    let response = CanisterMetadataResponse::decode(&reply).unwrap();
    assert_eq!(response.value(), b"my_private_section_value");
}

#[test]
fn deposit_cycles_to_non_existing_canister_fails() {
    let mut test = ExecutionTestBuilder::new()
        .with_initial_canister_cycles(1_u128 << 62)
        .build();
    let controller = test.universal_canister().unwrap();
    let canister = canister_test_id(10);
    let args = Encode!(&CanisterIdRecord::from(canister)).unwrap();
    let deposit = wasm()
        .call_with_cycles(
            ic00::IC_00,
            Method::DepositCycles,
            call_args()
                .other_side(args)
                .on_reject(wasm().reject_message().reject()),
            Cycles::from((1_u128 << 61) + (1_u128 << 60)),
        )
        .build();
    let result = test.ingress(controller, "update", deposit).unwrap();
    assert_eq!(
        WasmResult::Reject(format!("Canister {canister} not found.")),
        result
    );
    let controller_balance = test.canister_state(controller).system_state.balance().get();
    assert_le!(controller_balance, 1_u128 << 62);
    assert_ge!(controller_balance, (1_u128 << 62) - 100_000_000_000);
}

#[test]
fn start_canister_from_another_canister() {
    let mut test = ExecutionTestBuilder::new().build();
    let controller = test.universal_canister().unwrap();
    let canister = test.universal_canister().unwrap();
    let args = Encode!(&CanisterIdRecord::from(canister)).unwrap();
    let start = wasm()
        .call_simple(
            ic00::IC_00,
            Method::StartCanister,
            call_args().other_side(args),
        )
        .build();
    test.stop_canister(canister);
    test.set_controller(canister, controller.get()).unwrap();
    let result = test.ingress(controller, "update", start).unwrap();
    assert_eq!(WasmResult::Reply(EmptyBlob.encode()), result);
    assert_eq!(
        CanisterStatusType::Running,
        test.canister_state(canister).status(),
    );
}

#[test]
fn stop_canister_from_another_canister() {
    let mut test = ExecutionTestBuilder::new().build();
    let controller = test.universal_canister().unwrap();
    let canister = test.universal_canister().unwrap();
    let args = Encode!(&CanisterIdRecord::from(canister)).unwrap();
    let stop = wasm()
        .call_simple(
            ic00::IC_00,
            Method::StopCanister,
            call_args().other_side(args),
        )
        .build();
    test.set_controller(canister, controller.get()).unwrap();
    let (ingress_id, ingress_status) = test.ingress_raw(controller, "update", stop);
    assert_eq!(
        ingress_status,
        IngressStatus::Known {
            receiver: controller.get(),
            user_id: test.user_id(),
            time: test.time(),
            state: IngressState::Processing,
        }
    );
    assert_eq!(
        CanisterStatusType::Stopping,
        test.canister_state(canister).status()
    );
    assert!(test.canister_state(canister).system_state.ready_to_stop());
    test.process_stopping_canisters();
    test.execute_all();
    let ingress_status = test.ingress_status(&ingress_id);
    let result = check_ingress_status(ingress_status).unwrap();
    assert_eq!(WasmResult::Reply(EmptyBlob.encode()), result);
}

#[test]
fn stop_canister_creates_entry_in_subnet_call_context_manager() {
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_manual_execution()
        .with_caller(own_subnet, caller_canister)
        .build();

    let canister_id = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();

    let controllers = vec![caller_canister.get(), test.user_id().get()];
    test.canister_update_controller(canister_id, controllers)
        .unwrap();

    // SubnetCallContextManager does not contain any stop canister requests before executing the message.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        0
    );

    // Inject a stop canister request.
    test.inject_call_to_ic00(
        Method::StopCanister,
        Encode!(&CanisterIdRecord::from(canister_id)).unwrap(),
        Cycles::new(1_000_000_000),
    );
    assert_eq!(
        CanisterStatusType::Running,
        test.canister_state(canister_id).status()
    );

    test.execute_subnet_message();
    assert_eq!(
        CanisterStatusType::Stopping,
        test.canister_state(canister_id).status()
    );
    assert!(
        test.canister_state(canister_id)
            .system_state
            .ready_to_stop()
    );
    // SubnetCallContextManager contains a stop canister requests after executing the message.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        1
    );

    // Inject another stop canister request.
    // Executing this request will add another entry in the SubnetCallContextManager.
    test.inject_call_to_ic00(
        Method::StopCanister,
        Encode!(&CanisterIdRecord::from(canister_id)).unwrap(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();
    assert_eq!(
        CanisterStatusType::Stopping,
        test.canister_state(canister_id).status()
    );
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        2
    );

    // Stops canister and removes all the stop canister requests from SubnetCallContextManager.
    test.process_stopping_canisters();

    // SubnetCallContextManager does not contain any stop canister requests after processing the requests.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        0
    );

    // Test metrics are observed for stopping canister functionality.
    assert_eq!(
        metric_vec(&[
            (
                &[
                    (
                        "method_name",
                        "ic00_provisional_create_canister_with_cycles"
                    ),
                    ("outcome", "finished"),
                    ("status", "success"),
                    ("speed", "fast"),
                ],
                1
            ),
            (
                &[
                    ("method_name", "ic00_stop_canister"),
                    ("outcome", "finished"),
                    ("status", "success"),
                    ("speed", "slow"),
                ],
                2
            ),
            (
                &[
                    ("method_name", "ic00_update_settings"),
                    ("outcome", "finished"),
                    ("status", "success"),
                    ("speed", "fast"),
                ],
                1
            )
        ]),
        fetch_histogram_vec_count(
            test.metrics_registry(),
            "execution_subnet_message_duration_seconds"
        )
    );
}

#[test]
fn stop_canister_nonexistent_no_orphan_stop_canister_call() {
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_manual_execution()
        .with_caller(own_subnet, caller_canister)
        .build();

    let nonexistent_canister_id = canister_test_id(99);

    test.inject_call_to_ic00(
        Method::StopCanister,
        Encode!(&CanisterIdRecord::from(nonexistent_canister_id)).unwrap(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();

    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        0
    );
}

#[test]
fn stop_canister_not_controller_no_orphan_stop_canister_call() {
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_manual_execution()
        .with_caller(own_subnet, caller_canister)
        .build();

    // Create a canister but do not make caller_canister its controller.
    let canister_id = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();
    assert!(
        !test
            .canister_state(canister_id)
            .system_state
            .controllers
            .contains(&caller_canister.get())
    );

    test.inject_call_to_ic00(
        Method::StopCanister,
        Encode!(&CanisterIdRecord::from(canister_id)).unwrap(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();

    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        0
    );
}

#[test]
fn stop_canister_already_stopped_no_orphan_stop_canister_call() {
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_manual_execution()
        .with_caller(own_subnet, caller_canister)
        .build();

    let canister_id = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();
    let controllers = vec![caller_canister.get(), test.user_id().get()];
    test.canister_update_controller(canister_id, controllers)
        .unwrap();

    // Stop the canister first.
    test.stop_canister(canister_id);
    test.process_stopping_canisters();
    assert_eq!(
        CanisterStatusType::Stopped,
        test.canister_state(canister_id).status()
    );
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        0
    );

    // Stopping an already stopped canister yields an immediate reply
    // and must not leave an orphan StopCanisterCall.
    test.inject_call_to_ic00(
        Method::StopCanister,
        Encode!(&CanisterIdRecord::from(canister_id)).unwrap(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();

    assert_eq!(
        CanisterStatusType::Stopped,
        test.canister_state(canister_id).status()
    );
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        0
    );
}

#[test]
fn stop_canister_running_creates_stop_canister_call() {
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_manual_execution()
        .with_caller(own_subnet, caller_canister)
        .build();

    let canister_id = test
        .create_canister_with_allocation(Cycles::new(1_000_000_000_000_000), None, None)
        .unwrap();
    let controllers = vec![caller_canister.get(), test.user_id().get()];
    test.canister_update_controller(canister_id, controllers)
        .unwrap();

    assert_eq!(
        CanisterStatusType::Running,
        test.canister_state(canister_id).status()
    );
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        0
    );

    test.inject_call_to_ic00(
        Method::StopCanister,
        Encode!(&CanisterIdRecord::from(canister_id)).unwrap(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();

    assert_eq!(
        CanisterStatusType::Stopping,
        test.canister_state(canister_id).status()
    );
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        1
    );
}

#[test]
fn clean_in_progress_stop_canister_calls_from_subnet_call_context_manager() {
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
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
            .stop_canister_calls_len(),
        0
    );

    //
    // Test stop canister call with canister request origin.
    //

    // `stop_canister()` only puts the canister in state `Stopping`. The state gets
    // changed from `Stopping` to `Stopped` (if there are no open call contexts) at
    // the end of the round, but the test never executes a full round.
    test.inject_call_to_ic00(
        Method::StopCanister,
        Encode!(&CanisterIdRecord::from(canister_id_1)).unwrap(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();

    // Canister 1 is now in state `Stopping`.
    assert_eq!(
        CanisterStatusType::Stopping,
        test.canister_state(canister_id_1).status()
    );
    // And `SubnetCallContextManager` contains one `StopCanisterCall`.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        1
    );

    // Helper function for invoking `after_split()`.
    fn after_split(state: &mut ReplicatedState) {
        state.metadata.split_from = Some(state.metadata.own_subnet_id);
        state.after_split();
    }

    // A no-op subnet split (no canisters migrated).
    after_split(test.state_mut());

    // Retains the `StopCanisterCall` and does not produce a response.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        1
    );
    assert!(!test.state().subnet_queues().has_output());

    // Simulate a subnet split that migrates canister 1 to another subnet.
    test.state_mut().take_canister_state(&canister_id_1);
    after_split(test.state_mut());

    // Should have removed the `StopCanisterCall` and produced a reject response.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        0
    );
    assert!(test.state().subnet_queues().has_output());

    //
    // Test stop canister call with ingress origin.
    //
    let ingress_id = test.stop_canister(canister_id_2);

    // Canister 2 is now in state `Stopping`.
    assert_eq!(
        CanisterStatusType::Stopping,
        test.canister_state(canister_id_2).status()
    );
    // And `SubnetCallContextManager` contains one `StopCanisterCall`.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        1
    );

    // A no-op subnet split (no canisters migrated).
    after_split(test.state_mut());

    // Retains the `StopCanisterCall` and does not change the ingress state.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        1
    );
    assert_eq!(
        test.ingress_status(&ingress_id),
        IngressStatus::Known {
            receiver: ic00::IC_00.get(),
            user_id: test.user_id(),
            time: test.time(),
            state: IngressState::Processing,
        } // As opposed to `Known::Failed`.
    );

    // Simulate a subnet split that migrates canister 2 to another subnet.
    test.state_mut().take_canister_state(&canister_id_2);
    after_split(test.state_mut());

    // Should have removed the `StopCanisterCall` and set the ingress state to `Failed`.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        0
    );
    assert_eq!(
        check_ingress_status(test.ingress_status(&ingress_id)),
        Err(UserError::new(
            ErrorCode::CanisterNotFound,
            format!("Canister {canister_id_2} migrated during a subnet split"),
        ))
    );
}

#[test]
fn subnet_split_cleans_in_progress_stop_canister_calls() {
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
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
            .stop_canister_calls_len(),
        0
    );

    //
    // Test stop canister call with canister request origin.
    //

    // `stop_canister()` only puts the canister in state `Stopping`. The state gets
    // changed from `Stopping` to `Stopped` (if there are no open call contexts) at
    // the end of the round, but the test never executes a full round.
    test.inject_call_to_ic00(
        Method::StopCanister,
        Encode!(&CanisterIdRecord::from(canister_id_1)).unwrap(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();

    // Canister 1 is now in state `Stopping`.
    assert_eq!(
        CanisterStatusType::Stopping,
        test.canister_state(canister_id_1).status()
    );
    // And `SubnetCallContextManager` contains one `StopCanisterCall`.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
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

    // Retains the `StopCanisterCall` and does not produce a response.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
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

    // Should have removed the `StopCanisterCall` and produced a reject response.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        0
    );
    assert!(test.state().subnet_queues().has_output());

    //
    // Test stop canister call with ingress origin.
    //
    let ingress_id = test.stop_canister(canister_id_2);

    // Canister 2 is now in state `Stopping`.
    assert_eq!(
        CanisterStatusType::Stopping,
        test.canister_state(canister_id_2).status()
    );
    // And `SubnetCallContextManager` contains one `StopCanisterCall`.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        1
    );

    // A no-op subnet split (no canisters migrated).
    test.online_split_state(own_subnet_id, other_subnet_id);

    // Retains the `StopCanisterCall` and does not change the ingress state.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        1
    );
    assert_eq!(
        test.ingress_status(&ingress_id),
        IngressStatus::Known {
            receiver: ic00::IC_00.get(),
            user_id: test.user_id(),
            time: test.time(),
            state: IngressState::Processing,
        } // As opposed to `Known::Failed`.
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

    // Should have removed the `StopCanisterCall` and set the ingress state to `Failed`.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .stop_canister_calls_len(),
        0
    );
    assert_eq!(
        check_ingress_status(test.ingress_status(&ingress_id)),
        Err(UserError::new(
            ErrorCode::CanisterNotFound,
            format!("Canister {canister_id_2} migrated during a subnet split"),
        ))
    );
}

/// Ensures that in-progress stop canister calls are left in a consistent state
/// after a subnet split: i.e. there is no stop canister call that is tracked by
/// a canister, but not by the subnet call context manager; or the other way
/// around.
#[test]
fn consistent_stop_canister_calls_after_split() {
    let subnet_a = subnet_test_id(1);
    let subnet_b = subnet_test_id(2);
    let caller_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(subnet_a)
        .with_manual_execution()
        .with_caller(subnet_a, caller_canister)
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

    // No in-progress stop canister calls across the subnet.
    assert_consistent_stop_canister_calls(test.state(), 0);

    // Start executing one stop canister call as canister request on each canister.
    //
    // `stop_canister()` only puts the canister in state `Stopping`. The state gets
    // changed from `Stopping` to `Stopped` (if there are no open call contexts) at
    // the end of the round, but the test never executes a full round.
    test.inject_call_to_ic00(
        Method::StopCanister,
        Encode!(&CanisterIdRecord::from(canister_id_1)).unwrap(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();
    test.inject_call_to_ic00(
        Method::StopCanister,
        Encode!(&CanisterIdRecord::from(canister_id_2)).unwrap(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();

    // Start executing one stop canister call as ingress message on each canister.
    test.stop_canister(canister_id_1);
    test.stop_canister(canister_id_2);

    // 4 in-progress stop canister calls across the subnet.
    assert_consistent_stop_canister_calls(test.state(), 4);

    // Retain canister 1 on subnet A, migrate canister 2 to subnet B.
    let routing_table = RoutingTable::try_from(btreemap! {
        CanisterIdRange {start: canister_id_1, end: canister_id_1} => subnet_a,
        CanisterIdRange {start: canister_id_2, end: canister_id_2} => subnet_b,
    })
    .unwrap();

    // Split subnet A'.
    let mut state_a = test
        .state()
        .clone()
        .split(subnet_a, &routing_table, None)
        .unwrap();

    // Restore consistency between stop canister calls tracked by canisters and subnet.
    state_a.after_split();

    // 2 in-progress stop canister calls across subnet A'.
    assert_consistent_stop_canister_calls(&state_a, 2);

    // Split subnet B.
    let mut state_b = test
        .state()
        .clone()
        .split(subnet_b, &routing_table, None)
        .unwrap();

    // Restore consistency between stop canister calls tracked by canisters and subnet.
    state_b.after_split();

    // 0 in-progress stop canister calls across subnet B.
    assert_consistent_stop_canister_calls(&state_b, 0);
}

#[test]
fn canister_snapshots_after_split() {
    let subnet_a = subnet_test_id(1);
    let subnet_b = subnet_test_id(2);
    let caller_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(subnet_a)
        .with_manual_execution()
        .with_caller(subnet_a, caller_canister)
        .build();

    // Create two universal canisters.
    let canister_id_1 = test
        .universal_canister_with_cycles(Cycles::new(1_000_000_000_000_000))
        .unwrap();
    let canister_id_2 = test
        .universal_canister_with_cycles(Cycles::new(1_000_000_000_000_000))
        .unwrap();

    // Set controllers.
    let controllers = vec![caller_canister.get(), test.user_id().get()];
    test.canister_update_controller(canister_id_1, controllers.clone())
        .unwrap();
    test.canister_update_controller(canister_id_2, controllers)
        .unwrap();

    // The snapshots do not exist in the replicated state before the requests.
    assert_eq!(
        test.state()
            .canister_state(&canister_id_1)
            .unwrap()
            .canister_snapshots
            .len(),
        0
    );
    assert_eq!(
        test.state()
            .canister_state(&canister_id_2)
            .unwrap()
            .canister_snapshots
            .len(),
        0
    );

    // Take canister snapshot for each canister.
    let args: TakeCanisterSnapshotArgs =
        TakeCanisterSnapshotArgs::new(canister_id_1, None, None, None);
    test.inject_call_to_ic00(
        Method::TakeCanisterSnapshot,
        Encode!(&args).unwrap(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();

    let args: TakeCanisterSnapshotArgs =
        TakeCanisterSnapshotArgs::new(canister_id_2, None, None, None);
    test.inject_call_to_ic00(
        Method::TakeCanisterSnapshot,
        Encode!(&args).unwrap(),
        Cycles::new(1_000_000_000),
    );
    test.execute_subnet_message();

    // Verify the snapshots exist in the replicated state.
    assert_eq!(
        test.state()
            .canister_state(&canister_id_1)
            .unwrap()
            .canister_snapshots
            .len(),
        1
    );
    assert_eq!(
        test.state()
            .canister_state(&canister_id_2)
            .unwrap()
            .canister_snapshots
            .len(),
        1
    );

    // Simulate that there's a checkpoint right before starting the subnet split.
    // For the purpose of this test, we need to clear heap_delta_estimate and
    // expected_compiled_wasms cache (a subnet split assumes it happens after a
    // checkpoint round where these two happen among other things).
    test.state_mut().metadata.heap_delta_estimate = NumBytes::from(0);
    test.state_mut().metadata.expected_compiled_wasms = Arc::new(BTreeSet::new());

    // Retain canister 1 on subnet A, migrate canister 2 to subnet B.
    let routing_table = RoutingTable::try_from(btreemap! {
        CanisterIdRange {start: canister_id_1, end: canister_id_1} => subnet_a,
        CanisterIdRange {start: canister_id_2, end: canister_id_2} => subnet_b,
    })
    .unwrap();

    // Split subnet A'.
    let mut state_a = test
        .state()
        .clone()
        .split(subnet_a, &routing_table, None)
        .unwrap();

    // Restore consistency between canister snapshots tracked by canisters and subnet.
    state_a.after_split();

    // Split subnet B.
    let mut state_b = test
        .state()
        .clone()
        .split(subnet_b, &routing_table, None)
        .unwrap();

    // Restore consistency between canister snapshots tracked by canisters and subnet.
    state_b.after_split();

    // Splitting the original subnet into subnet A' and subnet B,
    // canister snapshots should also be moved to the correct subnet.

    assert_eq!(
        state_a
            .canister_state(&canister_id_1)
            .unwrap()
            .canister_snapshots
            .len(),
        1
    );

    assert_eq!(
        state_b
            .canister_state(&canister_id_2)
            .unwrap()
            .canister_snapshots
            .len(),
        1
    );
}

/// Helper function asserting that there is an exact match between in-progress
/// stop canister calls tracked by the subnet call context manager on the one
/// hand; and by the canisters, on the other.
fn assert_consistent_stop_canister_calls(state: &ReplicatedState, expected_calls: usize) {
    // Collect all `StopCanisterContexts` from all stopping canisters.
    let canister_stop_canister_contexts: Vec<_> = state
        .canisters_iter()
        .filter_map(|canister| {
            if let CanisterStatus::Stopping {
                call_context_manager: _,
                stop_contexts,
            } = canister.system_state.get_status()
            {
                Some(stop_contexts.iter().cloned())
            } else {
                None
            }
        })
        .flatten()
        .collect();
    assert_eq!(expected_calls, canister_stop_canister_contexts.len());

    // Clone the `SubnetCallContextManager` and remove all calls collected above from it.
    let mut subnet_call_context_manager = state.metadata.subnet_call_context_manager.clone();
    for context in canister_stop_canister_contexts {
        subnet_call_context_manager
            .remove_stop_canister_call(context.call_id().unwrap())
            .unwrap_or_else(|| {
                panic!(
                    "Canister StopCanisterContext without matching subnet StopCanisterCall: {context:?}"
                )
            });
    }

    // And ensure that no `StopCanisterCalls` are left over in the `SubnetCallContextManager`.
    assert!(
        subnet_call_context_manager.stop_canister_calls_len() == 0,
        "StopCanisterCalls in SubnetCallContextManager without matching canister StopCanisterContexts: {:?}",
        subnet_call_context_manager.remove_non_local_stop_canister_calls(|_| false)
    );
}

#[test]
fn starting_a_stopping_canister_succeeds() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();
    let ingress_id1 = test.stop_canister(canister);
    let ingress_id2 = test.stop_canister(canister);
    assert_eq!(
        CanisterStatusType::Stopping,
        test.canister_state(canister).status()
    );
    test.start_canister(canister).unwrap();
    assert_eq!(
        CanisterStatusType::Running,
        test.canister_state(canister).status()
    );
    // Assert that stop messages have been cancelled.
    for ingress_id in [ingress_id1, ingress_id2] {
        let ingress_status = test.ingress_status(&ingress_id);
        let err = check_ingress_status(ingress_status).unwrap_err();
        assert_eq!(ErrorCode::CanisterStoppingCancelled, err.code());
    }
}

#[test]
fn subnet_ingress_message_unknown_method() {
    let mut test = ExecutionTestBuilder::new().build();
    let err = test
        .subnet_message("unknown", EmptyBlob.encode())
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterMethodNotFound, err.code());
    assert_eq!(
        "Management canister has no method \'unknown\'",
        err.description()
    );
}

#[test]
fn subnet_canister_request_unknown_method() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();
    let run = wasm()
        .call_simple(
            ic00::IC_00,
            "unknown",
            call_args()
                .other_side(EmptyBlob.encode())
                .on_reject(wasm().reject_message().reject()),
        )
        .build();
    assert_eq!(
        test.ingress(canister, "update", run).unwrap(),
        WasmResult::Reject("IC0536: Management canister has no method 'unknown'".to_string())
    );
}

#[test]
fn subnet_ingress_message_on_create_canister_fails() {
    let mut test = ExecutionTestBuilder::new().build();
    let err = test
        .subnet_message(Method::CreateCanister, EmptyBlob.encode())
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterContractViolation, err.code());
    assert_eq!(
        "create_canister cannot be called by a user.",
        err.description()
    );
}

#[test]
fn subnet_ingress_message_on_bitcoin_send_transaction_internal_fails() {
    let mut test = ExecutionTestBuilder::new().build();
    let err = test
        .subnet_message(Method::BitcoinSendTransactionInternal, EmptyBlob.encode())
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterContractViolation, err.code());
    assert_eq!(
        "bitcoin_send_transaction_internal cannot be called by a user.",
        err.description()
    );
}

#[test]
fn subnet_canister_request_bad_candid_payload() {
    let mut test = ExecutionTestBuilder::new().build();
    let err = test
        .subnet_message(Method::InstallCode, vec![1, 2, 3])
        .unwrap_err();
    assert_eq!(ErrorCode::InvalidManagementPayload, err.code());
    assert_eq!(
        err.description(),
        "Error decoding candid: Cannot parse header 010203: binary parser error: io error"
    );
}

#[test]
fn management_canister_xnet_to_nns_called_from_non_nns() {
    let own_subnet = subnet_test_id(1);
    let other_subnet = subnet_test_id(2);
    let other_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_nns_subnet_id(own_subnet)
        .with_caller(other_subnet, other_canister)
        .build();
    std::sync::Arc::make_mut(&mut test.state_mut().metadata.own_subnet_info)
        .subnet_features
        .http_requests = true;

    test.inject_call_to_ic00(
        Method::CreateCanister,
        EmptyBlob.encode(),
        test.canister_creation_fee().real(),
    );
    test.inject_call_to_ic00(Method::RawRand, EmptyBlob.encode(), Cycles::from(0_u64));
    test.inject_call_to_ic00(
        Method::HttpRequest,
        EmptyBlob.encode(),
        test.http_request_fee(NumBytes::from(0), None).real(),
    );
    test.execute_all();
    for response in test.xnet_messages().clone() {
        assert_eq!(
            get_reject_message(response),
            format!(
                "Incorrect sender subnet id: {other_subnet}. Sender should be on the same subnet or on the NNS subnet."
            )
        );
    }
}

#[test]
fn http_request_bound_holds() {
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_caller(own_subnet, caller_canister)
        // set number of max in-flight calls to 10
        .with_max_canister_http_requests_in_flight(10)
        .build();
    std::sync::Arc::make_mut(&mut test.state_mut().metadata.own_subnet_info)
        .subnet_features
        .http_requests = true;

    // Create payload of the request.
    let url = "https://".to_string();
    let response_size_limit = 1000_u64;
    let transform_method_name = "transform".to_string();
    let transform_context = vec![0, 1, 2];
    let args = CanisterHttpRequestArgs {
        url: url.clone(),
        max_response_bytes: Some(response_size_limit),
        headers: BoundedHttpHeaders::new(vec![]),
        body: None,
        method: HttpMethod::GET,
        transform: Some(TransformContext {
            function: TransformFunc(candid::Func {
                principal: caller_canister.get().0,
                method: transform_method_name.clone(),
            }),
            context: transform_context.clone(),
        }),
        is_replicated: None,
        pricing_version: None,
    };

    // Create request to HTTP_REQUEST method.
    let payload = args.clone().encode();
    test.inject_call_to_ic00(Method::HttpRequest, payload, Cycles::new(1_000_000_000));
    test.execute_all();
    // Check that the SubnetCallContextManager contains the request.
    let canister_http_request_contexts = &test
        .state()
        .metadata
        .subnet_call_context_manager
        .canister_http_request_contexts;
    assert_eq!(canister_http_request_contexts.len(), 1);

    // Now we try to inject more than the maximum number of requests we allow to be in-flight

    for _ in 0..15 {
        let payload = args.clone().encode();
        test.inject_call_to_ic00(Method::HttpRequest, payload, Cycles::new(1_000_000_000));
    }

    test.execute_all();
    let canister_http_request_contexts = &test
        .state()
        .metadata
        .subnet_call_context_manager
        .canister_http_request_contexts;

    // Check that the SubnetCallContextManager contains the maximum number but not more
    assert_eq!(canister_http_request_contexts.len(), 10);
}

#[test]
fn management_canister_xnet_called_from_non_nns() {
    let own_subnet = subnet_test_id(1);
    let nns_subnet = subnet_test_id(2);
    let other_subnet = subnet_test_id(3);
    let other_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_nns_subnet_id(nns_subnet)
        .with_caller(other_subnet, other_canister)
        .build();
    std::sync::Arc::make_mut(&mut test.state_mut().metadata.own_subnet_info)
        .subnet_features
        .http_requests = true;

    test.inject_call_to_ic00(
        Method::CreateCanister,
        EmptyBlob.encode(),
        test.canister_creation_fee().real(),
    );
    test.inject_call_to_ic00(Method::RawRand, EmptyBlob.encode(), Cycles::from(0_u64));
    test.inject_call_to_ic00(
        Method::HttpRequest,
        EmptyBlob.encode(),
        test.http_request_fee(NumBytes::from(0), None).real(),
    );
    test.execute_all();
    for response in test.xnet_messages().clone() {
        assert_eq!(
            get_reject_message(response),
            format!(
                "Incorrect sender subnet id: {other_subnet}. Sender should be on the same subnet or on the NNS subnet."
            )
        );
    }
}

#[test]
fn create_canister_xnet_called_from_nns() {
    let own_subnet = subnet_test_id(1);
    let nns_subnet = subnet_test_id(2);
    let nns_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_subnet_type(SubnetType::System)
        .with_own_subnet_id(own_subnet)
        .with_nns_subnet_id(nns_subnet)
        .with_caller(nns_subnet, nns_canister)
        .build();

    test.inject_call_to_ic00(
        Method::CreateCanister,
        EmptyBlob.encode(),
        test.canister_creation_fee().real(),
    );
    test.execute_all();
    let response = test.xnet_messages()[0].clone();
    let RequestOrResponse::Response(response) = response else {
        panic!("Type should be RequestOrResponse::Response");
    };
    assert_eq!(response.originator, nns_canister);
    assert_eq!(response.respondent, CanisterId::from(own_subnet));
    assert_eq!(response.refund, Cycles::new(0));
    let Payload::Data(_) = response.response_payload else {
        panic!("Failed creating the canister.");
    };
}

#[test]
fn setup_initial_dkg_sender_on_nns() {
    let own_subnet = subnet_test_id(1);
    let nns_subnet = subnet_test_id(2);
    let other_subnet = subnet_test_id(3);
    let nns_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_subnet_type(SubnetType::System)
        .with_own_subnet_id(own_subnet)
        .with_nns_subnet_id(nns_subnet)
        .with_caller(nns_subnet, nns_canister)
        .build();
    let nodes = vec![node_test_id(1)];
    for subnet_id in [None, Some(own_subnet), Some(other_subnet), Some(nns_subnet)] {
        let args =
            ic00::SetupInitialDKGArgs::new(nodes.clone(), RegistryVersion::new(1), subnet_id);
        test.inject_call_to_ic00(
            Method::SetupInitialDKG,
            args.encode(),
            test.canister_creation_fee().real(),
        );
    }
    test.execute_all();
    assert_eq!(0, test.xnet_messages().len());
}

#[test]
fn setup_initial_dkg_sender_not_on_nns() {
    let own_subnet = subnet_test_id(1);
    let nns_subnet = subnet_test_id(2);
    let other_subnet = subnet_test_id(3);
    let other_canister = canister_test_id(10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_nns_subnet_id(nns_subnet)
        .with_caller(other_subnet, other_canister)
        .build();
    let nodes = vec![node_test_id(1)];
    for subnet_id in [None, Some(own_subnet), Some(other_subnet), Some(nns_subnet)] {
        let args =
            ic00::SetupInitialDKGArgs::new(nodes.clone(), RegistryVersion::new(1), subnet_id);
        test.inject_call_to_ic00(
            Method::SetupInitialDKG,
            args.encode(),
            test.canister_creation_fee().real(),
        );
    }
    test.execute_all();
    assert_eq!(test.xnet_messages().len(), 4);
    for response in test.xnet_messages().iter() {
        assert_eq!(
            response.clone(),
            Response {
                originator: other_canister,
                respondent: CanisterId::from(own_subnet),
                originator_reply_callback: CallbackId::new(0),
                refund: test.canister_creation_fee().real(),
                response_payload: Payload::Reject(RejectContext::new(
                    RejectCode::CanisterError,
                    format!(
                        "{} is called by {}. It can only be called by NNS.",
                        ic00::Method::SetupInitialDKG,
                        other_canister,
                    )
                )),
                deadline: NO_DEADLINE,
            }
            .into()
        );
    }
}

#[test]
fn metrics_are_observed_for_subnet_messages() {
    let mut test = ExecutionTestBuilder::new().build();
    let methods: [ic00::Method; 5] = [
        ic00::Method::CreateCanister,
        ic00::Method::InstallCode,
        ic00::Method::StartCanister,
        ic00::Method::StopCanister,
        ic00::Method::DeleteCanister,
    ];

    for method in methods.iter() {
        test.subnet_message(method, EmptyBlob.encode()).unwrap_err();
    }

    test.subnet_message("nonexisting", EmptyBlob.encode())
        .unwrap_err();

    assert_eq!(
        metric_vec(&[
            (
                &[
                    ("method_name", "ic00_create_canister"),
                    ("outcome", "error"),
                    ("status", "CanisterContractViolation"),
                    ("speed", "fast"),
                ],
                1
            ),
            (
                &[
                    ("method_name", "ic00_install_code"),
                    ("outcome", "error"),
                    ("status", "InvalidManagementPayload"),
                    ("speed", "slow"),
                ],
                1
            ),
            (
                &[
                    ("method_name", "ic00_start_canister"),
                    ("outcome", "error"),
                    ("status", "InvalidManagementPayload"),
                    ("speed", "fast"),
                ],
                1
            ),
            (
                &[
                    ("method_name", "ic00_stop_canister"),
                    ("outcome", "error"),
                    ("status", "InvalidManagementPayload"),
                    ("speed", "slow"),
                ],
                1
            ),
            (
                &[
                    ("method_name", "ic00_delete_canister"),
                    ("outcome", "error"),
                    ("status", "InvalidManagementPayload"),
                    ("speed", "fast"),
                ],
                1
            ),
            (
                &[
                    ("method_name", "unknown_method"),
                    ("outcome", "error"),
                    ("status", "CanisterMethodNotFound"),
                    ("speed", "unknown_speed"),
                ],
                1
            ),
        ]),
        fetch_histogram_vec_count(
            test.metrics_registry(),
            "execution_subnet_message_duration_seconds"
        )
    );
}

#[test]
fn ingress_deducts_execution_cost_from_canister_balance_and_updates_consumed_metrics() {
    for cost_schedule in [
        CanisterCyclesCostSchedule::Normal,
        CanisterCyclesCostSchedule::Free,
    ] {
        let mut test = ExecutionTestBuilder::new()
            .with_cost_schedule(cost_schedule)
            .build();
        let canister = test.universal_canister().unwrap();
        let run = wasm().message_payload().append_and_reply().build();
        let balance_before = test.canister_state(canister).system_state.balance();
        let execution_cost_before = test.canister_execution_cost(canister);
        let consumed_cycles_before = *test
            .canister_state(canister)
            .system_state
            .canister_metrics()
            .consumed_cycles_by_use_cases()
            .get(&CyclesUseCase::Instructions)
            .unwrap_or(&NominalCycles::zero());
        test.ingress(canister, "update", run).unwrap();
        let balance_after = test.canister_state(canister).system_state.balance();
        let execution_cost_after = test.canister_execution_cost(canister);
        let consumed_cycles_after = *test
            .canister_state(canister)
            .system_state
            .canister_metrics()
            .consumed_cycles_by_use_cases()
            .get(&CyclesUseCase::Instructions)
            .unwrap_or(&NominalCycles::zero());

        let execution_cost_diff = execution_cost_after - execution_cost_before;
        assert_eq!(balance_before - balance_after, execution_cost_diff.real());
        // Consumed cycles should be updated by the same amount as the execution cost.
        assert_eq!(
            consumed_cycles_after - consumed_cycles_before,
            execution_cost_diff.nominal()
        );
    }
}

#[test]
fn can_reject_a_request_when_canister_is_out_of_cycles() {
    let mut test = ExecutionTestBuilder::new().build();
    let a_id = test.universal_canister().unwrap();
    let b_id = test.universal_canister().unwrap();
    let b = wasm()
        .accept_cycles(Cycles::from(1_000_000_u128))
        .message_payload()
        .append_and_reply()
        .build();
    let a = wasm()
        .call_with_cycles(
            b_id,
            "update",
            call_args()
                .other_side(b)
                .on_reject(wasm().reject_message().append_and_reply()),
            Cycles::from(1_000_000_u128),
        )
        .build();
    test.canister_state_mut(b_id).system_state.freeze_threshold = NumSeconds::from(0);
    test.canister_state_mut(b_id)
        .system_state
        .set_balance(Cycles::new(1_000));
    let result = test.ingress(a_id, "update", a);
    let reply = get_reply(result);
    let error = std::str::from_utf8(&reply).unwrap();
    assert!(error.contains("out of cycles"), "Unexpected error: {error}");
}

#[test]
fn can_reject_an_ingress_when_canister_is_out_of_cycles() {
    let mut test = ExecutionTestBuilder::new().build();
    let id = test.universal_canister().unwrap();
    test.canister_state_mut(id).system_state.freeze_threshold = NumSeconds::from(0);
    test.canister_state_mut(id)
        .system_state
        .set_balance(Cycles::new(1_000));
    let run = wasm().message_payload().append_and_reply().build();
    let err = test.ingress(id, "update", run).unwrap_err();
    assert_eq!(ErrorCode::CanisterOutOfCycles, err.code());
    assert_eq!(
        Cycles::new(1_000),
        test.canister_state(id).system_state.balance()
    );
}

/// Tests that the ingress filter rejects all ingress messages with
/// `RejectCode::SysTransient` while the subnet is cooling down.
#[test]
fn ingress_message_to_cooling_down_subnet_is_rejected() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();

    // Sanity check: the message is accepted while the subnet is not cooling down.
    test.should_accept_ingress_message(canister, "update", vec![])
        .unwrap();

    test.set_cooling_down(true);

    // Both canister-addressed and subnet-addressed messages are now rejected.
    let err = test
        .should_accept_ingress_message(canister, "update", vec![])
        .unwrap_err();
    assert_eq!(ErrorCode::SubnetCoolingDown, err.code());
    assert_eq!(RejectCode::SysTransient, err.reject_code());

    let payload = Encode!(&CanisterIdRecord::from(canister)).unwrap();
    let err = test
        .should_accept_ingress_message(CanisterId::ic_00(), Method::CanisterStatus, payload)
        .unwrap_err();
    assert_eq!(ErrorCode::SubnetCoolingDown, err.code());
}

#[test]
fn message_to_empty_canister_is_rejected() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.create_canister(Cycles::new(1_000_000_000_000));

    let test_empty_canister = |test: &mut ExecutionTest| {
        let err = test
            .should_accept_ingress_message(canister, "query", vec![])
            .unwrap_err();
        assert_eq!(ErrorCode::CanisterWasmModuleNotFound, err.code());
        let err = test
            .non_replicated_query(canister, "query", wasm().reply().build())
            .unwrap_err();
        assert_eq!(ErrorCode::CanisterWasmModuleNotFound, err.code());
    };

    test_empty_canister(&mut test);

    test.install_canister(canister, UNIVERSAL_CANISTER_WASM.to_vec())
        .unwrap();

    test.should_accept_ingress_message(canister, "query", vec![])
        .unwrap();
    test.non_replicated_query(canister, "query", wasm().reply().build())
        .unwrap();

    test.uninstall_code(canister).unwrap();

    test_empty_canister(&mut test);
}

#[test]
fn message_to_deleted_canister_is_rejected() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.create_canister(Cycles::new(1_000_000_000_000));

    test.stop_canister(canister);
    test.process_stopping_canisters();
    test.delete_canister(canister).unwrap();
    let err = test
        .should_accept_ingress_message(canister, "query", vec![])
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterNotFound, err.code());
    let err = test
        .non_replicated_query(canister, "query", wasm().reply().build())
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterNotFound, err.code());
}

#[test]
fn can_reject_all_ingress_messages() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();
    test.ingress(
        canister,
        "update",
        wasm().set_inspect_message(wasm().build()).reply().build(),
    )
    .unwrap();
    let err = test
        .should_accept_ingress_message(canister, "update", vec![])
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterRejectedMessage, err.code());

    // Inter-canister calls still work.
    let caller = test.universal_canister().unwrap();
    let res = test
        .ingress(
            caller,
            "update",
            wasm().inter_update(canister, CallArgs::default()).build(),
        )
        .unwrap();
    let expected_reply = [
        b"Hello ",
        caller.get().as_slice(),
        b" this is ",
        canister.get().as_slice(),
    ]
    .concat();
    match res {
        WasmResult::Reply(data) => assert_eq!(data, expected_reply),
        WasmResult::Reject(msg) => panic!("Unexpected reject: {msg}"),
    };
}

#[test]
fn trap_instead_of_accepting_message() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();
    test.ingress(
        canister,
        "update",
        wasm()
            .set_inspect_message(wasm().trap().build())
            .reply()
            .build(),
    )
    .unwrap();
    let err = test
        .should_accept_ingress_message(canister, "update", vec![])
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterCalledTrap, err.code());
}

#[test]
fn inspect_method_name() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();
    test.ingress(
        canister,
        "update",
        wasm()
            .set_inspect_message(
                wasm()
                    .msg_method_name()
                    .trap_if_eq("update", "no no no")
                    .accept_message()
                    .build(),
            )
            .reply()
            .build(),
    )
    .unwrap();
    let err = test
        .should_accept_ingress_message(canister, "update", vec![])
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterCalledTrap, err.code());
    test.should_accept_ingress_message(canister, "query", vec![])
        .unwrap();
}

#[test]
fn inspect_caller() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();
    test.ingress(
        canister,
        "update",
        wasm()
            .set_inspect_message(
                wasm()
                    .caller()
                    .trap_if_eq(user_test_id(0).get(), "no no no")
                    .accept_message()
                    .build(),
            )
            .reply()
            .build(),
    )
    .unwrap();
    test.set_user_id(user_test_id(0));
    let err = test
        .should_accept_ingress_message(canister, "update", vec![])
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterCalledTrap, err.code());
    test.set_user_id(user_test_id(1));
    test.should_accept_ingress_message(canister, "query", vec![])
        .unwrap();
}

#[test]
fn inspect_arg_data() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();
    test.ingress(
        canister,
        "update",
        wasm()
            .set_inspect_message(
                wasm()
                    .msg_arg_data_copy(0, 3)
                    .trap_if_eq(b"arg", "no no no")
                    .accept_message()
                    .build(),
            )
            .reply()
            .build(),
    )
    .unwrap();
    let err = test
        .should_accept_ingress_message(canister, "update", b"arg".to_vec())
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterCalledTrap, err.code());
    test.should_accept_ingress_message(canister, "update", b"foo".to_vec())
        .unwrap();
}

#[test]
fn cannot_accept_message_twice() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();
    test.ingress(
        canister,
        "update",
        wasm()
            .set_inspect_message(wasm().accept_message().accept_message().build())
            .reply()
            .build(),
    )
    .unwrap();
    let err = test
        .should_accept_ingress_message(canister, "update", vec![])
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterContractViolation, err.code());
}

#[test]
fn message_to_canister_with_not_enough_balance_is_rejected() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();
    test.canister_state_mut(canister)
        .system_state
        .set_balance(Cycles::new(1_000));
    let err = test
        .should_accept_ingress_message(canister, "update", vec![])
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterOutOfCycles, err.code());
}

#[test]
fn message_to_stopping_canister_is_rejected() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();
    test.stop_canister(canister);
    let err = test
        .should_accept_ingress_message(canister, "update", vec![])
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterStopping, err.code());
}

#[test]
fn message_to_stopped_canister_is_rejected() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();
    test.stop_canister(canister);
    test.process_stopping_canisters();
    let err = test
        .should_accept_ingress_message(canister, "update", vec![])
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterStopped, err.code());
}

#[test]
fn should_accept_ingress_filters_correctly_on_method_type() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();

    let result = test.should_accept_ingress_message(canister, "update", vec![]);
    assert_eq!(Ok(()), result);

    let result = test.should_accept_ingress_message(canister, "query", vec![]);
    assert_eq!(Ok(()), result);

    let err = test
        .should_accept_ingress_message(canister, "composite_query", vec![])
        .unwrap_err();
    assert_eq!(ErrorCode::CompositeQueryCalledInReplicatedMode, err.code());
}

#[test]
fn should_accept_ingress_rejects_non_existing_method() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();
    let err = test
        .should_accept_ingress_message(canister, "non_existing_method", vec![])
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterMethodNotFound, err.code());
}

#[test]
fn should_accept_ingress_rejects_canister_without_wasm_module() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.create_canister(Cycles::new(1_000_000_000_000));
    let err = test
        .should_accept_ingress_message(canister, "update", vec![])
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterWasmModuleNotFound, err.code());
}

#[test]
fn message_to_canister_with_enough_balance_is_accepted() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();
    let result = test.should_accept_ingress_message(canister, "update", vec![]);
    assert_eq!(Ok(()), result);
}

#[test]
fn management_message_to_canister_with_enough_balance_is_accepted() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();

    let payload = CanisterIdRecord::from(canister).encode();
    let result = test.should_accept_ingress_message(IC_00, Method::StartCanister, payload);
    assert_eq!(Ok(()), result);
}

#[test]
fn management_message_to_canister_with_not_enough_balance_is_not_accepted() {
    let mut test = ExecutionTestBuilder::new().build();
    let canister = test.universal_canister().unwrap();
    test.canister_state_mut(canister)
        .system_state
        .set_balance(Cycles::new(1_000));

    let payload = CanisterIdRecord::from(canister).encode();
    let err = test
        .should_accept_ingress_message(IC_00, Method::StartCanister, payload)
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterOutOfCycles, err.code());
}

#[test]
fn management_message_to_canister_that_doesnt_exist_is_not_accepted() {
    let mut test = ExecutionTestBuilder::new().build();

    let payload = CanisterIdRecord::from(canister_test_id(0)).encode();
    let err = test
        .should_accept_ingress_message(IC_00, Method::StartCanister, payload)
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterNotFound, err.code());
}

#[test]
fn management_message_with_invalid_payload_is_not_accepted() {
    let mut test = ExecutionTestBuilder::new().build();

    let err = test
        .should_accept_ingress_message(IC_00, Method::StartCanister, vec![])
        .unwrap_err();
    assert_eq!(ErrorCode::InvalidManagementPayload, err.code());
}

#[test]
fn management_message_with_invalid_method_is_not_accepted() {
    let mut test = ExecutionTestBuilder::new().build();

    let err = test
        .should_accept_ingress_message(IC_00, "invalid_method", vec![])
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterMethodNotFound, err.code());
}

#[test]
fn management_message_with_forbidden_method_is_not_accepted() {
    let mut test = ExecutionTestBuilder::new().build();

    for forbidden_method in [
        "create_canister",
        "raw_rand",
        "http_request",
        "ecdsa_public_key",
        "sign_with_ecdsa",
        "deposit_cycles",
    ] {
        let err = test
            .should_accept_ingress_message(IC_00, forbidden_method, vec![])
            .unwrap_err();
        assert_eq!(ErrorCode::CanisterRejectedMessage, err.code());
        assert!(
            err.description()
                .contains("Only canisters can call ic00 method")
                || err
                    .description()
                    .contains("can not be called via ingress messages")
        );
    }
}

#[test]
fn management_message_with_invalid_sender_is_not_accepted_without_subnet_admins() {
    let mut test = ExecutionTestBuilder::new().build();
    test.set_user_id(user_test_id(0));
    let canister = test.universal_canister().unwrap();
    test.set_user_id(user_test_id(1));
    let arg: CanisterIdRecord = canister.into();
    let err = test
        .should_accept_ingress_message(IC_00, "canister_status", Encode!(&arg).unwrap())
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterStatusAccessDenied, err.code());
}

#[test]
fn management_message_with_invalid_sender_is_not_accepted_with_subnet_admins() {
    let subnet_admin = user_test_id(1);
    let controller = user_test_id(2);
    let test_user = user_test_id(3);
    let mut test = ExecutionTestBuilder::new()
        .with_cost_schedule(CanisterCyclesCostSchedule::Free)
        .with_subnet_admins(vec![subnet_admin.get()])
        .build();
    test.set_user_id(controller);
    let canister = test.universal_canister().unwrap();

    test.set_user_id(test_user);
    let arg: CanisterIdRecord = canister.into();
    let err = test
        .should_accept_ingress_message(IC_00, "canister_status", Encode!(&arg).unwrap())
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterStatusAccessDenied, err.code());
}

#[test]
fn management_message_to_create_canister_with_subnet_admins() {
    let subnet_admin = user_test_id(1);
    let test_user = user_test_id(2);
    let mut test = ExecutionTestBuilder::new()
        .with_cost_schedule(CanisterCyclesCostSchedule::Free)
        .with_subnet_admins(vec![subnet_admin.get()])
        .build();

    test.set_user_id(test_user);
    let arg: CreateCanisterArgs = CreateCanisterArgs {
        settings: None,
        sender_canister_version: None,
    };
    let err = test
        .should_accept_ingress_message(IC_00, "create_canister", Encode!(&arg).unwrap())
        .unwrap_err();
    assert_eq!(ErrorCode::InvalidSubnetAdmin, err.code());

    test.set_user_id(subnet_admin);
    test.should_accept_ingress_message(IC_00, "create_canister", Encode!(&arg).unwrap())
        .unwrap();
}

// A Wasm module that allocates 10 wasm pages of heap memory and 10 wasm
// pages of stable memory and then (optionally) traps.
const MEMORY_ALLOCATION_WAT: &str = r#"(module
      (import "ic0" "stable64_grow" (func $stable64_grow (param i64) (result i64)))
      (import "ic0" "trap" (func $ic_trap (param i32) (param i32)))

      (func $test_without_trap
        ;; Grow heap by 10 pages.
        (if (i32.ne (memory.grow (i32.const 10)) (i32.const 1))
          (then (unreachable))
        )
        ;; Grow stable memory by 10 pages.
        (if (i64.ne (call $stable64_grow (i64.const 10)) (i64.const 0))
          (then (unreachable))
        )
      )
      (func $test_with_trap
        ;; Grow memory.
        (call $test_without_trap)

        ;; Trap to trigger a failed execution
        (call $ic_trap (i32.const 0) (i32.const 15))
      )
      (export "canister_update test_without_trap" (func $test_without_trap))
      (export "canister_update test_with_trap" (func $test_with_trap))
      (memory $memory 1)
      (export "memory" (memory $memory))
      (data (i32.const 0) "This is a trap!")
)"#;

/// This test verifies that if the canister allocates memory during message
/// execution and the message fails, the allocated memory is returned to the
/// subnet's available memory.
#[test]
fn subnet_available_memory_reclaimed_when_execution_fails() {
    let mut test = ExecutionTestBuilder::new()
        .with_subnet_execution_memory(ONE_GIB)
        .with_subnet_memory_reservation(0)
        .with_subnet_guaranteed_response_message_memory(ONE_GIB)
        .with_resource_saturation_scaling(1)
        .build();
    let id = test.canister_from_wat(MEMORY_ALLOCATION_WAT).unwrap();
    let memory_after_create = test.state().memory_taken().execution().get() as i64;
    assert_eq!(
        test.subnet_available_memory().get_execution_memory() + memory_after_create,
        ONE_GIB as i64,
    );
    let err = test.ingress(id, "test_with_trap", vec![]).unwrap_err();
    assert_eq!(ErrorCode::CanisterCalledTrap, err.code());
    let memory = test.subnet_available_memory();
    assert_eq!(
        memory.get_execution_memory() + memory_after_create,
        ONE_GIB as i64
    );
    assert_eq!(
        memory.get_guaranteed_response_message_memory(),
        ONE_GIB as i64
    );
}

#[test]
fn test_allocating_memory_reduces_subnet_available_memory() {
    let mut test = ExecutionTestBuilder::new()
        .with_subnet_execution_memory(ONE_GIB)
        .with_subnet_memory_reservation(0)
        .with_subnet_guaranteed_response_message_memory(ONE_GIB)
        .with_resource_saturation_scaling(1)
        .build();
    let id = test.canister_from_wat(MEMORY_ALLOCATION_WAT).unwrap();
    let memory_after_create = test.state().memory_taken().execution().get() as i64;
    assert_eq!(
        test.subnet_available_memory().get_execution_memory() + memory_after_create,
        ONE_GIB as i64,
    );
    let result = test.ingress(id, "test_without_trap", vec![]);
    expect_canister_did_not_reply(result);
    // The canister allocates 10 pages in Wasm memory and stable memory.
    let new_memory_allocated = 20 * WASM_PAGE_SIZE_IN_BYTES as i64;
    let memory = test.subnet_available_memory();
    assert_eq!(
        memory.get_execution_memory() + new_memory_allocated + memory_after_create,
        ONE_GIB as i64,
    );
    assert_eq!(
        ONE_GIB as i64,
        memory.get_guaranteed_response_message_memory()
    );
}

#[test]
fn execute_canister_http_request() {
    for cost_schedule in [
        CanisterCyclesCostSchedule::Normal,
        CanisterCyclesCostSchedule::Free,
    ] {
        let own_subnet = subnet_test_id(1);
        let mut test = ExecutionTestBuilder::new()
            .with_own_subnet_id(own_subnet)
            .with_cost_schedule(cost_schedule)
            .with_manual_execution()
            .build();

        let caller_canister = test.universal_canister().unwrap();
        // Create payload of the request.
        let url = "https://".to_string();
        let response_size_limit = 1000_u64;
        let transform_method_name = "transform".to_string();
        let transform_context = vec![0, 1, 2];
        let args = CanisterHttpRequestArgs {
            url: url.clone(),
            max_response_bytes: Some(response_size_limit),
            headers: BoundedHttpHeaders::new(vec![]),
            body: None,
            method: HttpMethod::GET,
            transform: Some(TransformContext {
                function: TransformFunc(candid::Func {
                    principal: caller_canister.get().0,
                    method: transform_method_name.clone(),
                }),
                context: transform_context.clone(),
            }),
            is_replicated: None,
            pricing_version: None,
        };

        // Create request to HTTP_REQUEST method.
        let payment = Cycles::new(1_000_000_000);
        let payload = args.encode();
        let call_to_management_canister = wasm()
            .call_with_cycles(
                IC_00,
                Method::HttpRequest,
                call_args().other_side(payload.clone()),
                payment,
            )
            .build();

        let (message_id, _) =
            test.ingress_raw(caller_canister, "update", call_to_management_canister);
        test.execute_all();
        // Check that the SubnetCallContextManager contains the request
        // and the ingress message is in processing state.
        let canister_http_request_contexts = &test
            .state()
            .metadata
            .subnet_call_context_manager
            .canister_http_request_contexts;
        assert_eq!(canister_http_request_contexts.len(), 1);
        assert_eq!(test.ingress_state(&message_id), IngressState::Processing);

        let http_request_context = canister_http_request_contexts
            .get(&CallbackId::from(0))
            .unwrap();
        assert_eq!(http_request_context.url, url);
        assert_eq!(
            http_request_context.transform,
            Some(Arc::new(Transform {
                method_name: transform_method_name,
                context: transform_context,
            }))
        );
        assert_eq!(http_request_context.http_method, CanisterHttpMethod::GET);
        assert_eq!(http_request_context.request.sender, caller_canister);
        let fee = test.http_request_fee(
            http_request_context.variable_parts_size(),
            Some(NumBytes::from(response_size_limit)),
        );
        assert_eq!(http_request_context.request.payment, payment - fee.real());

        // Legacy pricing populates the refund status from the base fee: the
        // refundable cycles are everything beyond the base fee (zero on a free
        // cost schedule), split across the refunding nodes (the whole subnet for
        // a fully replicated request).
        assert_eq!(
            http_request_context.replication,
            Replication::FullyReplicated
        );
        let base_fee = test.http_request_base_fee(
            http_request_context.variable_parts_size(),
            &http_request_context.replication,
        );
        let node_count = test.subnet_size();
        let refundable_payment = match cost_schedule {
            CanisterCyclesCostSchedule::Free => Cycles::new(0),
            CanisterCyclesCostSchedule::Normal => payment - base_fee.real(),
        };
        let expected_allowance = refundable_payment / node_count;
        assert_eq!(
            http_request_context.refund_status.per_replica_allowance,
            expected_allowance
        );
        assert_eq!(
            http_request_context.refund_status.refundable_cycles,
            expected_allowance * node_count
        );
        assert_eq!(
            http_request_context.refund_status.refunded_cycles,
            Cycles::new(0)
        );
        assert!(
            http_request_context
                .refund_status
                .refunding_nodes
                .is_empty()
        );

        assert_eq!(
            fee.nominal(),
            test.state()
                .metadata
                .subnet_metrics
                .get_consumed_cycles_http_outcalls()
        );

        assert_eq!(
            fee.nominal(),
            *test
                .state()
                .metadata
                .subnet_metrics
                .get_consumed_cycles_by_use_case()
                .get(&CyclesUseCase::HTTPOutcalls)
                .unwrap()
        );

        assert_eq!(
            fee.nominal(),
            *test
                .canister_state(caller_canister)
                .system_state
                .canister_metrics()
                .consumed_cycles_by_use_cases_monotonic()
                .get(&CyclesUseCase::HTTPOutcalls)
                .unwrap()
        );
    }
}

#[test]
fn execute_canister_http_request_disabled() {
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_caller(own_subnet, caller_canister)
        .build();
    std::sync::Arc::make_mut(&mut test.state_mut().metadata.own_subnet_info)
        .subnet_features
        .http_requests = false;

    // Create payload of the request.
    let url = "https://".to_string();
    let args = CanisterHttpRequestArgs {
        url,
        max_response_bytes: None,
        headers: BoundedHttpHeaders::new(vec![]),
        body: None,
        method: HttpMethod::GET,
        transform: Some(TransformContext {
            function: TransformFunc(candid::Func {
                principal: caller_canister.get().0,
                method: "transform".to_string(),
            }),
            context: vec![0, 1, 2],
        }),
        is_replicated: None,
        pricing_version: None,
    };

    // Create request to HTTP_REQUEST method.
    test.inject_call_to_ic00(Method::HttpRequest, args.encode(), Cycles::new(0));
    test.execute_all();
    // Check that the SubnetCallContextManager contains the request.
    let canister_http_request_contexts = &test
        .state()
        .metadata
        .subnet_call_context_manager
        .canister_http_request_contexts;
    assert_eq!(canister_http_request_contexts.len(), 0);
}

/// The two ways HTTP outcalls come for free: a free cost schedule, and a system
/// subnet, which charges nothing for outcalls despite its normal schedule.
#[derive(Copy, Clone, Debug)]
enum FreeOutcalls {
    FreeCostSchedule,
    SystemSubnet,
}

#[test]
fn execute_canister_http_request_free_subnet_accepts_zero_cycles() {
    // Where HTTP outcalls are free nothing is charged for them, so a caller must
    // not have to attach any cycles — under pay-as-you-go just as under legacy
    // pricing, and for flexible outcalls (always pay-as-you-go) just as for
    // fully replicated ones.
    //
    // Both flavours of free are covered because they used to differ: outcalls are
    // priced off the cost schedule pinned in the request context, and a system
    // subnet reaches that through a mapping (normal schedule, free outcalls)
    // rather than by carrying a free schedule to begin with.
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(10);
    let build_test = |free: FreeOutcalls| {
        let builder = ExecutionTestBuilder::new()
            .with_own_subnet_id(own_subnet)
            .with_caller(own_subnet, caller_canister);
        match free {
            FreeOutcalls::FreeCostSchedule => {
                builder.with_cost_schedule(CanisterCyclesCostSchedule::Free)
            }
            FreeOutcalls::SystemSubnet => builder.with_subnet_type(SubnetType::System),
        }
        .build()
    };
    let http_request_args = |pricing_version| CanisterHttpRequestArgs {
        url: "https://example.com".to_string(),
        max_response_bytes: Some(1_000_000),
        headers: BoundedHttpHeaders::new(vec![]),
        body: None,
        method: HttpMethod::GET,
        transform: Some(TransformContext {
            function: TransformFunc(candid::Func {
                principal: caller_canister.get().0,
                method: "transform".to_string(),
            }),
            context: vec![0, 1, 2],
        }),
        is_replicated: None,
        pricing_version,
    };

    for free in [FreeOutcalls::FreeCostSchedule, FreeOutcalls::SystemSubnet] {
        let calls: [(&str, Method, Vec<u8>); 3] = [
            (
                "legacy",
                Method::HttpRequest,
                http_request_args(Some(PRICING_VERSION_LEGACY)).encode(),
            ),
            (
                "pay-as-you-go",
                Method::HttpRequest,
                http_request_args(Some(PRICING_VERSION_PAY_AS_YOU_GO)).encode(),
            ),
            (
                "flexible",
                Method::FlexibleHttpRequest,
                flexible_http_request_args(caller_canister).encode(),
            ),
        ];
        for (label, method, payload) in calls {
            let mut test = build_test(free);
            test.inject_call_to_ic00(method, payload, Cycles::zero());
            test.execute_all();

            let contexts = &test
                .state()
                .metadata
                .subnet_call_context_manager
                .canister_http_request_contexts;
            assert_eq!(
                contexts.len(),
                1,
                "a {label} outcall with no cycles attached was not accepted on {free:?}: {:?}",
                test.xnet_messages()
                    .first()
                    .cloned()
                    .map(get_reject_message),
            );
            // Nothing is charged, so nothing is withheld as an allowance and the
            // whole (empty) payment is left to be refunded with the response.
            let context = contexts.get(&CallbackId::from(0)).unwrap();
            assert_eq!(
                context.request.payment,
                Cycles::zero(),
                "a {label} outcall on {free:?} charged something out of an empty payment",
            );
            assert_eq!(
                context.refund_status.per_replica_allowance,
                Cycles::zero(),
                "a {label} outcall on {free:?} withheld an allowance out of an empty payment",
            );
        }
    }
}

#[test]
fn execute_canister_http_request_insufficient_payment() {
    // Under legacy pricing the *full* request fee is charged upfront, not just
    // the (smaller) base fee. A payment that covers the base fee but not the
    // full legacy fee must therefore still be rejected. This pins the legacy
    // threshold to the legacy fee and guards against it being accidentally
    // lowered to the base fee.
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(10);
    let legacy_http_request_args = || CanisterHttpRequestArgs {
        url: "https://example.com".to_string(),
        // A large response limit makes the legacy fee (which has a response-size
        // term) strictly exceed the base fee (which has none).
        max_response_bytes: Some(1_000_000),
        headers: BoundedHttpHeaders::new(vec![]),
        body: None,
        method: HttpMethod::GET,
        transform: Some(TransformContext {
            function: TransformFunc(candid::Func {
                principal: caller_canister.get().0,
                method: "transform".to_string(),
            }),
            context: vec![0, 1, 2],
        }),
        is_replicated: None,
        pricing_version: None,
    };
    let build_test = || {
        ExecutionTestBuilder::new()
            .with_own_subnet_id(own_subnet)
            .with_caller(own_subnet, caller_canister)
            .build()
    };

    // Probe with ample payment to learn the base and legacy fees for these args.
    let (base_fee_real, legacy_fee_real) = {
        let mut probe = build_test();
        probe.inject_call_to_ic00(
            Method::HttpRequest,
            legacy_http_request_args().encode(),
            Cycles::new(100_000_000_000),
        );
        probe.execute_all();
        let context = probe
            .state()
            .metadata
            .subnet_call_context_manager
            .canister_http_request_contexts
            .get(&CallbackId::from(0))
            .unwrap();
        let size = context.variable_parts_size();
        let base_fee = probe.http_request_base_fee(size, &context.replication);
        let legacy_fee = probe.http_request_fee(size, context.max_response_bytes);
        (base_fee.real(), legacy_fee.real())
    };
    // The test is only meaningful if the legacy fee strictly exceeds the base
    // fee, so that a payment equal to the base fee discriminates between the two
    // thresholds.
    assert!(base_fee_real < legacy_fee_real);

    // A payment equal to the base fee covers the base fee but not the legacy
    // fee, so legacy pricing must reject it without adding a context.
    let mut test = build_test();
    test.inject_call_to_ic00(
        Method::HttpRequest,
        legacy_http_request_args().encode(),
        base_fee_real,
    );
    test.execute_all();
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .canister_http_request_contexts
            .len(),
        0
    );
    assert!(get_reject_message(test.xnet_messages()[0].clone()).contains("cycles are required"));
}

#[test]
fn execute_canister_http_request_non_replicated_refund_status() {
    // A non-replicated legacy request has a single participating replica, so its
    // per-replica allowance equals the full refundable amount (divisor of 1).
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_caller(own_subnet, caller_canister)
        .build();

    let args = CanisterHttpRequestArgs {
        url: "https://example.com".to_string(),
        max_response_bytes: Some(1000),
        headers: BoundedHttpHeaders::new(vec![]),
        body: None,
        method: HttpMethod::GET,
        transform: Some(TransformContext {
            function: TransformFunc(candid::Func {
                principal: caller_canister.get().0,
                method: "transform".to_string(),
            }),
            context: vec![0, 1, 2],
        }),
        is_replicated: Some(false),
        pricing_version: None,
    };
    // A payment the outcall could conceivably spend in full
    let payment = Cycles::new(100_000_000);
    test.inject_call_to_ic00(Method::HttpRequest, args.encode(), payment);
    test.execute_all();

    let canister_http_request_contexts = &test
        .state()
        .metadata
        .subnet_call_context_manager
        .canister_http_request_contexts;
    assert_eq!(canister_http_request_contexts.len(), 1);
    let http_request_context = canister_http_request_contexts
        .get(&CallbackId::from(0))
        .unwrap();
    assert!(matches!(
        http_request_context.replication,
        Replication::NonReplicated(_)
    ));

    let base_fee = test.http_request_base_fee(
        http_request_context.variable_parts_size(),
        &http_request_context.replication,
    );
    let expected_refundable = payment - base_fee.real();
    // Sanity check that these args actually exercise the un-capped split: if the
    // worst case ever drops below the payment, this test would silently start
    // asserting the cap instead (which
    // `execute_canister_http_request_caps_allowance_at_worst_case_cost` covers).
    assert!(
        expected_refundable
            <= test.max_http_request_usage_fee(
                &http_request_context.replication,
                http_request_context.max_response_bytes,
                http_request_context.subnet_size,
            )
    );
    assert_eq!(
        http_request_context.refund_status.refundable_cycles,
        expected_refundable
    );
    // A single participating replica means the allowance is the full refundable
    // amount.
    assert_eq!(
        http_request_context.refund_status.per_replica_allowance,
        expected_refundable
    );
}

/// A bounded-wait call to `http_request` prepays the transmission of a response of up to
/// `MAX_BEST_EFFORT_SUBNET_RESPONSE_PAYLOAD_IN_BYTES`, an unbounded-wait one only that of
/// a response of up to `MAX_INTER_CANISTER_PAYLOAD_IN_BYTES`.
#[test]
fn bounded_wait_http_request_prepays_the_transmission_of_a_larger_response() {
    use ic_types::messages::{
        MAX_BEST_EFFORT_SUBNET_RESPONSE_PAYLOAD_IN_BYTES, MAX_INTER_CANISTER_PAYLOAD_IN_BYTES,
    };

    for (bounded_wait, max_response_size) in [
        (true, MAX_BEST_EFFORT_SUBNET_RESPONSE_PAYLOAD_IN_BYTES),
        (false, MAX_INTER_CANISTER_PAYLOAD_IN_BYTES),
    ] {
        let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
        let canister = test
            .universal_canister_with_cycles(Cycles::new(1_000_000_000_000_000))
            .unwrap();
        // The call is only made, never executed, so its argument does not matter.
        let argument = EmptyBlob.encode();
        let payload_size =
            NumBytes::from((Method::HttpRequest.to_string().len() + argument.len()) as u64);
        let call_args = call_args().other_side(argument);
        let call = if bounded_wait {
            wasm().call_simple_with_cycles_and_best_effort_response(
                IC_00,
                Method::HttpRequest,
                call_args,
                Cycles::zero(),
                60,
            )
        } else {
            wasm().call_simple(IC_00, Method::HttpRequest, call_args)
        }
        .build();
        test.ingress_raw(canister, "update", call);
        test.execute_message(canister);

        let call_context_manager = test
            .canister_state(canister)
            .system_state
            .call_context_manager()
            .unwrap();
        let callback = call_context_manager.callbacks().values().next().unwrap();
        let cycles_account_manager = test.cycles_account_manager();
        let subnet_cycles_config = test.get_own_subnet_cycles_config();
        assert_eq!(
            callback.prepayment_for_response_transmission,
            cycles_account_manager
                .prepayment_for_response_transmission(max_response_size, subnet_cycles_config),
            "bounded-wait: {bounded_wait}"
        );
        // The prepayment for the call transmission includes that for the response.
        assert_eq!(
            callback.prepayment_for_call_transmission,
            cycles_account_manager.xnet_total_transmission_fee(
                payload_size,
                max_response_size,
                subnet_cycles_config
            ),
            "bounded-wait: {bounded_wait}"
        );
    }
}

/// A bounded-wait call may ask for a 4,000,000-byte response only from a canister on this
/// subnet; from one on another subnet, it is held to the 2,000,000-byte limit.
#[test]
fn bounded_wait_http_request_limits_need_a_caller_on_this_subnet() {
    use ic_replicated_state::{InputQueueType, testing::ReplicatedStateTesting};
    use ic_test_utilities_types::messages::RequestBuilder;
    use ic_types::canister_http::MAX_BOUNDED_WAIT_CANISTER_HTTP_RESPONSE_BYTES;

    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(10);
    let max_response_bytes = Some(MAX_BOUNDED_WAIT_CANISTER_HTTP_RESPONSE_BYTES);
    let http_request = CanisterHttpRequestArgs {
        url: "https://example.com".to_string(),
        max_response_bytes,
        headers: BoundedHttpHeaders::new(vec![]),
        body: None,
        method: HttpMethod::GET,
        transform: None,
        is_replicated: None,
        pricing_version: None,
    };
    let flexible_http_request = FlexibleCanisterHttpRequestArgs {
        max_response_bytes,
        transform: None,
        ..flexible_http_request_args(caller_canister)
    };

    for (method, payload) in [
        (Method::HttpRequest, http_request.encode()),
        (Method::FlexibleHttpRequest, flexible_http_request.encode()),
    ] {
        for (caller_subnet, admitted) in [(own_subnet, true), (subnet_test_id(2), false)] {
            let mut test = ExecutionTestBuilder::new()
                .with_own_subnet_id(own_subnet)
                .with_caller(caller_subnet, caller_canister)
                .with_flexible_http_requests_enabled()
                .build();
            test.state_mut()
                .subnet_queues_mut()
                .push_input(
                    RequestBuilder::new()
                        .sender(caller_canister)
                        .receiver(CanisterId::ic_00())
                        .method_name(method)
                        .method_payload(payload.clone())
                        .payment(Cycles::new(1_000_000_000_000))
                        .deadline(CoarseTime::from_secs_since_unix_epoch(u32::MAX))
                        .build()
                        .into(),
                    InputQueueType::RemoteSubnet,
                )
                .unwrap();
            test.execute_all();

            let contexts = &test
                .state()
                .metadata
                .subnet_call_context_manager
                .canister_http_request_contexts;
            assert_eq!(
                contexts.len(),
                usize::from(admitted),
                "{method} from a canister on {caller_subnet}"
            );
        }
    }
}

fn flexible_http_request_args(caller_canister: CanisterId) -> FlexibleCanisterHttpRequestArgs {
    FlexibleCanisterHttpRequestArgs {
        url: "https://example.com".to_string(),
        max_response_bytes: None,
        headers: BoundedHttpHeaders::new(vec![]),
        body: None,
        method: HttpMethod::GET,
        transform: Some(TransformContext {
            function: TransformFunc(candid::Func {
                principal: caller_canister.get().0,
                method: "transform".to_string(),
            }),
            context: vec![0, 1, 2],
        }),
        replication: None,
    }
}

#[test]
fn execute_flexible_canister_http_request() {
    for cost_schedule in [
        CanisterCyclesCostSchedule::Normal,
        CanisterCyclesCostSchedule::Free,
    ] {
        let own_subnet = subnet_test_id(1);
        let caller_canister = canister_test_id(10);
        let mut test = ExecutionTestBuilder::new()
            .with_own_subnet_id(own_subnet)
            .with_caller(own_subnet, caller_canister)
            .with_cost_schedule(cost_schedule)
            .with_flexible_http_requests_enabled()
            .build();

        let args = flexible_http_request_args(caller_canister);
        let payment = Cycles::new(1_000_000_000);
        test.inject_call_to_ic00(Method::FlexibleHttpRequest, args.encode(), payment);
        test.execute_all();

        let canister_http_request_contexts = &test
            .state()
            .metadata
            .subnet_call_context_manager
            .canister_http_request_contexts;
        assert_eq!(canister_http_request_contexts.len(), 1);

        let http_request_context = canister_http_request_contexts
            .get(&CallbackId::from(0))
            .unwrap();
        // With the `flexible_http_requests` feature flag enabled, the flexible
        // endpoint uses pay-as-you-go pricing on every subnet (free or paying)
        // and flexible replication.
        assert_eq!(
            http_request_context.pricing_version,
            PricingVersion::PayAsYouGo
        );
        let committee_size = match &http_request_context.replication {
            Replication::Flexible { committee, .. } => committee.len(),
            other => panic!("expected flexible replication, got {other:?}"),
        };

        // Pay-as-you-go takes out the base fee plus the per-replica allowances
        // upfront (unless the cost schedule is free), refunding everything beyond
        // the base fee per replica.
        let base_fee = test.http_request_base_fee(
            http_request_context.variable_parts_size(),
            &http_request_context.replication,
        );
        let refundable_payment = match cost_schedule {
            CanisterCyclesCostSchedule::Free => Cycles::new(0),
            CanisterCyclesCostSchedule::Normal => payment - base_fee.real(),
        };
        let expected_allowance = refundable_payment / committee_size.max(1);
        assert_eq!(
            http_request_context.refund_status.per_replica_allowance,
            expected_allowance
        );
        assert_eq!(
            http_request_context.refund_status.refundable_cycles,
            expected_allowance * committee_size.max(1)
        );
        // Whatever the payment covers beyond the base fee and the allowances stays
        // in the payment, to be refunded along with the response.
        let expected_payment = match cost_schedule {
            CanisterCyclesCostSchedule::Free => payment,
            CanisterCyclesCostSchedule::Normal => {
                refundable_payment - expected_allowance * committee_size.max(1)
            }
        };
        assert_ne!(expected_payment, Cycles::new(0));
        assert_eq!(http_request_context.request.payment, expected_payment);
        assert_eq!(
            http_request_context.refund_status.refunded_cycles,
            Cycles::new(0)
        );
        assert!(
            http_request_context
                .refund_status
                .refunding_nodes
                .is_empty()
        );
    }
}

#[test]
fn execute_canister_http_request_refunds_truncated_allowance_remainder() {
    // Regression test: the payment beyond the base fee does not generally divide
    // evenly into per-replica allowances, and the truncated remainder must not be
    // lost. It is not taken out of the payment, so that it is refunded along with
    // the response.
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_caller(own_subnet, caller_canister)
        .with_flexible_http_requests_enabled()
        .build();

    // A payment far below what the committee can possibly spend on this outcall, so
    // that the payment — rather than the worst-case cost — is split into allowances.
    let payment = Cycles::new(1_000_000_000);
    test.inject_call_to_ic00(
        Method::FlexibleHttpRequest,
        flexible_http_request_args(caller_canister).encode(),
        payment,
    );
    test.execute_all();

    let http_request_context = test
        .state()
        .metadata
        .subnet_call_context_manager
        .canister_http_request_contexts
        .get(&CallbackId::from(0))
        .unwrap();
    let committee_size = match &http_request_context.replication {
        Replication::Flexible { committee, .. } => committee.len(),
        other => panic!("expected flexible replication, got {other:?}"),
    };
    let base_fee = test.http_request_base_fee(
        http_request_context.variable_parts_size(),
        &http_request_context.replication,
    );
    let allowance = (payment - base_fee.real()) / committee_size;
    let remainder = payment - base_fee.real() - allowance * committee_size;
    // Sanity checks that these args actually exercise a truncated split: the payment
    // is shared by more than one replica and does not divide evenly among them.
    assert!(committee_size > 1);
    assert_ne!(remainder, Cycles::new(0));

    // `refundable_cycles` covers exactly the per-replica allowances, ...
    assert_eq!(
        http_request_context.refund_status.per_replica_allowance,
        allowance
    );
    assert_eq!(
        http_request_context.refund_status.refundable_cycles,
        allowance * committee_size
    );
    // ... and the remainder that no allowance covers was never taken out of the
    // payment, so it is refunded when the response is delivered.
    assert_eq!(http_request_context.request.payment, remainder);
    // Nothing disappears from the cycles accounting: the base fee, the allowances
    // and what is left of the payment add up to what the caller paid.
    assert_eq!(
        base_fee.real()
            + http_request_context.refund_status.refundable_cycles
            + http_request_context.request.payment,
        payment
    );
    // Only the base fee is charged (and reported as consumed) upfront.
    assert_eq!(
        test.state()
            .metadata
            .subnet_metrics
            .get_consumed_cycles_http_outcalls(),
        base_fee.nominal()
    );
    assert_eq!(
        *test
            .state()
            .metadata
            .subnet_metrics
            .get_consumed_cycles_by_use_case()
            .get(&CyclesUseCase::HTTPOutcalls)
            .unwrap(),
        base_fee.nominal()
    );
}

#[test]
fn execute_canister_http_request_caps_allowance_at_worst_case_cost() {
    // A replica can never spend more than the worst-case cost of the outcall, so
    // whatever the payment covers beyond that is not held back as allowance but
    // refunded along with the response.
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_caller(own_subnet, caller_canister)
        .with_flexible_http_requests_enabled()
        .build();

    // A payment far beyond what the committee can possibly spend on this outcall.
    let payment = Cycles::new(1_000_000_000_000_000);
    test.inject_call_to_ic00(
        Method::FlexibleHttpRequest,
        flexible_http_request_args(caller_canister).encode(),
        payment,
    );
    test.execute_all();

    let http_request_context = test
        .state()
        .metadata
        .subnet_call_context_manager
        .canister_http_request_contexts
        .get(&CallbackId::from(0))
        .unwrap();
    let committee_size = match &http_request_context.replication {
        Replication::Flexible { committee, .. } => committee.len(),
        other => panic!("expected flexible replication, got {other:?}"),
    };
    let base_fee = test.http_request_base_fee(
        http_request_context.variable_parts_size(),
        &http_request_context.replication,
    );
    let max_usage_fee = test.max_http_request_usage_fee(
        &http_request_context.replication,
        http_request_context.max_response_bytes,
        http_request_context.subnet_size,
    );
    let refundable_payment = payment - base_fee.real();
    // The payment covers more than the outcall can possibly spend, so the worst case
    // — rather than the payment — is what gets split into allowances.
    assert!(max_usage_fee < refundable_payment);
    let expected_allowance = max_usage_fee / committee_size;
    assert_eq!(
        http_request_context.refund_status.per_replica_allowance,
        expected_allowance
    );
    assert_eq!(
        http_request_context.refund_status.refundable_cycles,
        expected_allowance * committee_size
    );
    // Everything the payment covers beyond the base fee and the allowances stays in
    // the payment, to be refunded along with the response.
    assert_eq!(
        http_request_context.request.payment,
        refundable_payment - expected_allowance * committee_size
    );
}

fn http_request_args_with_pricing_version(
    caller_canister: CanisterId,
    pricing_version: Option<u32>,
) -> CanisterHttpRequestArgs {
    CanisterHttpRequestArgs {
        url: "https://example.com".to_string(),
        max_response_bytes: Some(1024),
        headers: BoundedHttpHeaders::new(vec![]),
        body: None,
        method: HttpMethod::GET,
        transform: Some(TransformContext {
            function: TransformFunc(candid::Func {
                principal: caller_canister.get().0,
                method: "transform".to_string(),
            }),
            context: vec![0, 1, 2],
        }),
        is_replicated: None,
        pricing_version,
    }
}

/// Which pricing model an `http_request` ends up with, as a function of the
/// `pricing_version` it asks for and of the `flexible_http_requests` feature flag
/// that gates the pay-as-you-go pricing model:
///  * the default is legacy pricing, whether or not the flag is enabled;
///  * pay-as-you-go pricing is honored once the flag is enabled, and falls back to
///    the default until then;
///  * an unknown pricing version falls back to the default, either way.
#[test]
fn execute_canister_http_request_pricing_version() {
    const UNKNOWN_PRICING_VERSION: u32 = 42;
    for pricing_version in [
        None,
        Some(PRICING_VERSION_PAY_AS_YOU_GO),
        Some(UNKNOWN_PRICING_VERSION),
    ] {
        for flexible_http_requests_enabled in [false, true] {
            let expected = if pricing_version == Some(PRICING_VERSION_PAY_AS_YOU_GO)
                && flexible_http_requests_enabled
            {
                PricingVersion::PayAsYouGo
            } else {
                PricingVersion::Legacy
            };

            let own_subnet = subnet_test_id(1);
            let caller_canister = canister_test_id(10);
            let builder = ExecutionTestBuilder::new()
                .with_own_subnet_id(own_subnet)
                .with_caller(own_subnet, caller_canister);
            let builder = if flexible_http_requests_enabled {
                builder.with_flexible_http_requests_enabled()
            } else {
                builder.with_flexible_http_requests_disabled()
            };
            let mut test = builder.build();
            std::sync::Arc::make_mut(&mut test.state_mut().metadata.own_subnet_info)
                .subnet_features
                .http_requests = true;

            let args = http_request_args_with_pricing_version(caller_canister, pricing_version);
            test.inject_call_to_ic00(
                Method::HttpRequest,
                args.encode(),
                Cycles::new(1_000_000_000),
            );
            test.execute_all();

            let canister_http_request_contexts = &test
                .state()
                .metadata
                .subnet_call_context_manager
                .canister_http_request_contexts;
            assert_eq!(canister_http_request_contexts.len(), 1);
            let http_request_context = canister_http_request_contexts
                .get(&CallbackId::from(0))
                .unwrap();
            assert_eq!(
                http_request_context.pricing_version, expected,
                "unexpected pricing version for pricing_version={pricing_version:?} with \
                 flexible_http_requests enabled={flexible_http_requests_enabled}"
            );

            // The outcall is only counted once its response is delivered, so the
            // counter is still zero here. Every (pricing version, replication, class)
            // series is registered nonetheless, so none of them read as missing.
            let delivered = fetch_int_counter_vec(
                test.metrics_registry(),
                "execution_http_outcalls_delivered_total",
            );
            assert_eq!(
                delivered.len(),
                12,
                "unexpected delivered series for pricing_version={pricing_version:?} with \
                 flexible_http_requests enabled={flexible_http_requests_enabled}"
            );
            assert!(
                nonzero_values(delivered).is_empty(),
                "admitting an outcall should not count it as delivered, for \
                 pricing_version={pricing_version:?} with \
                 flexible_http_requests enabled={flexible_http_requests_enabled}"
            );

            // Delivering the response counts the outcall under the version it was
            // priced with. It is fully replicated, `is_replicated` being unset above.
            test.deliver_consensus_response(CallbackId::from(0), Payload::Data(vec![]));
            assert_eq!(
                nonzero_values(fetch_int_counter_vec(
                    test.metrics_registry(),
                    "execution_http_outcalls_delivered_total"
                )),
                metric_vec(&[(
                    &[
                        ("pricing_version", expected.as_str()),
                        ("replication", "fully_replicated"),
                        ("class", "guaranteed response"),
                    ],
                    1
                )]),
                "unexpected delivered metric for pricing_version={pricing_version:?} with \
                 flexible_http_requests enabled={flexible_http_requests_enabled}"
            );
        }
    }
}

#[test]
fn delivered_http_outcalls_are_counted_by_call_class() {
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_caller(own_subnet, caller_canister)
        .build();
    std::sync::Arc::make_mut(&mut test.state_mut().metadata.own_subnet_info)
        .subnet_features
        .http_requests = true;

    let args = http_request_args_with_pricing_version(caller_canister, None);
    for _ in 0..2 {
        test.inject_call_to_ic00(
            Method::HttpRequest,
            args.encode(),
            Cycles::new(1_000_000_000),
        );
    }
    test.execute_all();

    // Make the second outcall a bounded-wait one.
    let contexts = &mut test
        .state_mut()
        .metadata
        .subnet_call_context_manager
        .canister_http_request_contexts;
    Arc::make_mut(&mut contexts.get_mut(&CallbackId::from(1)).unwrap().request).deadline =
        CoarseTime::from_secs_since_unix_epoch(1);

    test.deliver_consensus_response(CallbackId::from(0), Payload::Data(vec![]));
    test.deliver_consensus_response(CallbackId::from(1), Payload::Data(vec![]));
    let legacy = PricingVersion::Legacy.as_str();
    assert_eq!(
        nonzero_values(fetch_int_counter_vec(
            test.metrics_registry(),
            "execution_http_outcalls_delivered_total"
        )),
        metric_vec(&[
            (
                &[
                    ("pricing_version", legacy),
                    ("replication", "fully_replicated"),
                    ("class", "guaranteed response"),
                ],
                1
            ),
            (
                &[
                    ("pricing_version", legacy),
                    ("replication", "fully_replicated"),
                    ("class", "best-effort"),
                ],
                1
            ),
        ]),
    );
}

#[test]
fn execute_flexible_canister_http_request_free_subnet_uses_pay_as_you_go() {
    // With the `flexible_http_requests` feature flag enabled, pay-as-you-go
    // applies to every subnet, free ones included. Pricing is moot there — a free
    // subnet charges nothing — but the request is still routed through the new
    // pricing model rather than the legacy fallback.
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_caller(own_subnet, caller_canister)
        .with_cost_schedule(CanisterCyclesCostSchedule::Free)
        .with_flexible_http_requests_enabled()
        .build();

    let args = flexible_http_request_args(caller_canister);
    let payment = Cycles::new(1_000_000_000);
    test.inject_call_to_ic00(Method::FlexibleHttpRequest, args.encode(), payment);
    test.execute_all();

    let canister_http_request_contexts = &test
        .state()
        .metadata
        .subnet_call_context_manager
        .canister_http_request_contexts;
    assert_eq!(canister_http_request_contexts.len(), 1);

    let http_request_context = canister_http_request_contexts
        .get(&CallbackId::from(0))
        .unwrap();
    assert_eq!(
        http_request_context.pricing_version,
        PricingVersion::PayAsYouGo
    );
    assert!(
        matches!(
            http_request_context.replication,
            Replication::Flexible { .. }
        ),
        "expected flexible replication, got {:?}",
        http_request_context.replication
    );

    // A free subnet charges nothing whatever the pricing model: the full payment
    // is retained (to be refunded when the response is delivered) and there is no
    // allowance to spend, hence nothing to refund out of one.
    assert_eq!(http_request_context.request.payment, payment);
    assert_eq!(
        http_request_context.refund_status.refundable_cycles,
        Cycles::new(0)
    );
    assert_eq!(
        http_request_context.refund_status.per_replica_allowance,
        Cycles::new(0)
    );
}

#[test]
fn execute_flexible_canister_http_request_system_subnet_uses_pay_as_you_go() {
    // System subnets charge nothing for HTTP outcalls despite a normal cost
    // schedule. Like a free subnet, they are still routed through pay-as-you-go
    // once the `flexible_http_requests` feature flag is enabled.
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_caller(own_subnet, caller_canister)
        .with_subnet_type(SubnetType::System)
        .with_flexible_http_requests_enabled()
        .build();

    let args = flexible_http_request_args(caller_canister);
    let payment = Cycles::new(1_000_000_000);
    test.inject_call_to_ic00(Method::FlexibleHttpRequest, args.encode(), payment);
    test.execute_all();

    let canister_http_request_contexts = &test
        .state()
        .metadata
        .subnet_call_context_manager
        .canister_http_request_contexts;
    assert_eq!(canister_http_request_contexts.len(), 1);

    let http_request_context = canister_http_request_contexts
        .get(&CallbackId::from(0))
        .unwrap();
    assert_eq!(
        http_request_context.pricing_version,
        PricingVersion::PayAsYouGo
    );
    assert!(
        matches!(
            http_request_context.replication,
            Replication::Flexible { .. }
        ),
        "expected flexible replication, got {:?}",
        http_request_context.replication
    );

    // A system subnet charges nothing for HTTP outcalls despite its normal cost
    // schedule, so `try_add_http_context_to_replicated_state` treats it as free
    // just like a free-cost-schedule subnet: the full payment is retained (to be
    // refunded when the response is delivered) and there is no allowance to
    // spend, hence nothing to refund out of one.
    assert_eq!(http_request_context.request.payment, payment);
    assert_eq!(
        http_request_context.refund_status.refundable_cycles,
        Cycles::new(0)
    );
    assert_eq!(
        http_request_context.refund_status.per_replica_allowance,
        Cycles::new(0)
    );
}

#[test]
fn execute_flexible_canister_http_request_explicit_replication() {
    // An explicit replication request with total_requests < subnet_size yields a
    // committee smaller than the subnet, so the per-replica allowance is split
    // across the committee rather than the whole subnet.
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_caller(own_subnet, caller_canister)
        .with_flexible_http_requests_enabled()
        .build();

    let total_requests = 4;
    let mut args = flexible_http_request_args(caller_canister);
    args.replication = Some(ReplicationCounts {
        total_requests,
        min_responses: 2,
        max_responses: 4,
    });
    let payment = Cycles::new(1_000_000_000);
    test.inject_call_to_ic00(Method::FlexibleHttpRequest, args.encode(), payment);
    test.execute_all();

    let canister_http_request_contexts = &test
        .state()
        .metadata
        .subnet_call_context_manager
        .canister_http_request_contexts;
    assert_eq!(canister_http_request_contexts.len(), 1);
    let http_request_context = canister_http_request_contexts
        .get(&CallbackId::from(0))
        .unwrap();

    let (committee_size, min_responses, max_responses) = match &http_request_context.replication {
        Replication::Flexible {
            committee,
            min_responses,
            max_responses,
        } => (committee.len(), *min_responses, *max_responses),
        other => panic!("expected flexible replication, got {other:?}"),
    };
    assert_eq!(committee_size, total_requests as usize);
    assert!(committee_size < test.subnet_size());
    assert_eq!(min_responses, 2);
    assert_eq!(max_responses, 4);

    // Pay-as-you-go takes the base fee plus the per-replica allowances upfront and
    // splits the refundable payment across the committee.
    let base_fee = test.http_request_base_fee(
        http_request_context.variable_parts_size(),
        &http_request_context.replication,
    );
    let refundable_payment = payment - base_fee.real();
    let expected_allowance = refundable_payment / committee_size.max(1);
    assert_eq!(
        http_request_context.refund_status.per_replica_allowance,
        expected_allowance
    );
    assert_eq!(
        http_request_context.refund_status.refundable_cycles,
        expected_allowance * committee_size.max(1)
    );
    assert_eq!(
        http_request_context.request.payment,
        refundable_payment - expected_allowance * committee_size.max(1)
    );
}

#[test]
fn execute_flexible_canister_http_request_insufficient_payment() {
    // Pay-as-you-go rejects a request whose payment does not cover the base fee.
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_caller(own_subnet, caller_canister)
        .with_flexible_http_requests_enabled()
        .build();

    let args = flexible_http_request_args(caller_canister);
    test.inject_call_to_ic00(Method::FlexibleHttpRequest, args.encode(), Cycles::new(1));
    test.execute_all();

    // The request is rejected and no context is added.
    let canister_http_request_contexts = &test
        .state()
        .metadata
        .subnet_call_context_manager
        .canister_http_request_contexts;
    assert_eq!(canister_http_request_contexts.len(), 0);
}

#[test]
fn execute_flexible_canister_http_request_disabled() {
    // On a paying subnet, flexible outcalls under pay-as-you-go pricing are
    // gated behind the `flexible_http_requests` feature flag: with the flag
    // disabled they are not offered at all.
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_caller(own_subnet, caller_canister)
        .with_flexible_http_requests_disabled()
        .build();

    let args = flexible_http_request_args(caller_canister);
    test.inject_call_to_ic00(
        Method::FlexibleHttpRequest,
        args.encode(),
        Cycles::new(1_000_000_000),
    );
    test.execute_all();

    // No context is added and the request is rejected specifically because the
    // feature is not available on this subnet (as opposed to any other
    // rejection reason).
    let canister_http_request_contexts = &test
        .state()
        .metadata
        .subnet_call_context_manager
        .canister_http_request_contexts;
    assert_eq!(canister_http_request_contexts.len(), 0);
    assert_eq!(
        get_reject_message(test.xnet_messages()[0].clone()),
        "This API is not enabled on this subnet"
    );
}

#[test]
fn execute_flexible_canister_http_request_disabled_falls_back_to_legacy_when_free() {
    // A disabled flag does not take flexible outcalls away from subnets where
    // they are free: there they fall back to legacy pricing, which is moot when
    // nothing is charged. These fallbacks are what still distinguishes the flag
    // being off from it being on.
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_caller(own_subnet, caller_canister)
        .with_cost_schedule(CanisterCyclesCostSchedule::Free)
        .with_flexible_http_requests_disabled()
        .build();

    let args = flexible_http_request_args(caller_canister);
    test.inject_call_to_ic00(
        Method::FlexibleHttpRequest,
        args.encode(),
        Cycles::new(1_000_000_000),
    );
    test.execute_all();

    let canister_http_request_contexts = &test
        .state()
        .metadata
        .subnet_call_context_manager
        .canister_http_request_contexts;
    assert_eq!(canister_http_request_contexts.len(), 1);
    assert_eq!(
        canister_http_request_contexts
            .get(&CallbackId::from(0))
            .unwrap()
            .pricing_version,
        PricingVersion::Legacy
    );
}

#[test]
fn execute_flexible_canister_http_request_disabled_falls_back_to_legacy_on_system_subnet() {
    // Same fallback as on a free cost schedule, via a different route: a system
    // subnet keeps a normal cost schedule but charges zero for HTTP outcalls, so
    // it is treated as free here. Flexible outcalls therefore remain available
    // with the flag disabled, under legacy pricing.
    let own_subnet = subnet_test_id(1);
    let caller_canister = canister_test_id(10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_caller(own_subnet, caller_canister)
        .with_subnet_type(SubnetType::System)
        .with_flexible_http_requests_disabled()
        .build();
    assert_eq!(
        test.state().get_own_cost_schedule(),
        CanisterCyclesCostSchedule::Normal
    );

    let args = flexible_http_request_args(caller_canister);
    test.inject_call_to_ic00(
        Method::FlexibleHttpRequest,
        args.encode(),
        Cycles::new(1_000_000_000),
    );
    test.execute_all();

    let canister_http_request_contexts = &test
        .state()
        .metadata
        .subnet_call_context_manager
        .canister_http_request_contexts;
    assert_eq!(canister_http_request_contexts.len(), 1);
    assert_eq!(
        canister_http_request_contexts
            .get(&CallbackId::from(0))
            .unwrap()
            .pricing_version,
        PricingVersion::Legacy
    );
}

#[test]
fn execute_flexible_canister_http_request_disabled_by_subnet_feature() {
    /// The configurations in which flexible outcalls would be available if the
    /// `http_requests` subnet feature were enabled.
    #[derive(Copy, Clone, Debug)]
    enum Available {
        /// The `flexible_http_requests` feature flag is enabled.
        FeatureFlag,
        /// The subnet is on a free cost schedule, so pricing is moot.
        FreeCostSchedule,
        /// A system subnet charges nothing for outcalls despite a normal
        /// cost schedule.
        SystemSubnet,
    }

    // Just like non-flexible outcalls, flexible outcalls are unavailable on a
    // subnet where the `http_requests` subnet feature is disabled — in every
    // configuration that would otherwise offer them.
    for available in [
        Available::FeatureFlag,
        Available::FreeCostSchedule,
        Available::SystemSubnet,
    ] {
        let own_subnet = subnet_test_id(1);
        let caller_canister = canister_test_id(10);
        let builder = ExecutionTestBuilder::new()
            .with_own_subnet_id(own_subnet)
            .with_caller(own_subnet, caller_canister);
        let mut test = match available {
            Available::FeatureFlag => builder.with_flexible_http_requests_enabled(),
            Available::FreeCostSchedule => {
                builder.with_cost_schedule(CanisterCyclesCostSchedule::Free)
            }
            Available::SystemSubnet => builder.with_subnet_type(SubnetType::System),
        }
        .build();
        std::sync::Arc::make_mut(&mut test.state_mut().metadata.own_subnet_info)
            .subnet_features
            .http_requests = false;

        let args = flexible_http_request_args(caller_canister);
        test.inject_call_to_ic00(
            Method::FlexibleHttpRequest,
            args.encode(),
            Cycles::new(1_000_000_000),
        );
        test.execute_all();

        // No context is added and the request is rejected specifically because
        // the feature is not available on this subnet (as opposed to any other
        // rejection reason).
        let canister_http_request_contexts = &test
            .state()
            .metadata
            .subnet_call_context_manager
            .canister_http_request_contexts;
        assert_eq!(
            canister_http_request_contexts.len(),
            0,
            "unexpected context for {available:?}"
        );
        assert_eq!(
            get_reject_message(test.xnet_messages()[0].clone()),
            "This API is not enabled on this subnet",
            "unexpected rejection message for {available:?}"
        );
    }
}

fn get_reject_message(response: RequestOrResponse) -> String {
    match response {
        RequestOrResponse::Request(_) => panic!("Expected Response"),
        RequestOrResponse::Response(resp) => match &resp.response_payload {
            Payload::Data(_) => panic!("Expected Reject"),
            Payload::Reject(reject) => reject.message().clone(),
        },
    }
}

fn make_ecdsa_key(name: &str) -> MasterPublicKeyId {
    MasterPublicKeyId::Ecdsa(EcdsaKeyId {
        curve: EcdsaCurve::Secp256k1,
        name: name.to_string(),
    })
}

fn make_ed25519_key(name: &str) -> MasterPublicKeyId {
    MasterPublicKeyId::Schnorr(SchnorrKeyId {
        algorithm: SchnorrAlgorithm::Ed25519,
        name: name.to_string(),
    })
}

fn make_bip340_key(name: &str) -> MasterPublicKeyId {
    MasterPublicKeyId::Schnorr(SchnorrKeyId {
        algorithm: SchnorrAlgorithm::Bip340Secp256k1,
        name: name.to_string(),
    })
}

fn make_vetkd_key(name: &str) -> MasterPublicKeyId {
    MasterPublicKeyId::VetKd(VetKdKeyId {
        curve: VetKdCurve::Bls12_381_G2,
        name: name.to_string(),
    })
}

fn into_inner_ecdsa(key_id: MasterPublicKeyId) -> EcdsaKeyId {
    match key_id {
        MasterPublicKeyId::Ecdsa(key) => key,
        _ => panic!("unexpected key_id type"),
    }
}

fn into_inner_schnorr(key_id: MasterPublicKeyId) -> SchnorrKeyId {
    match key_id {
        MasterPublicKeyId::Schnorr(key) => key,
        _ => panic!("unexpected key_id type"),
    }
}

fn into_inner_vetkd(key_id: MasterPublicKeyId) -> VetKdKeyId {
    match key_id {
        MasterPublicKeyId::VetKd(key) => key,
        _ => panic!("unexpected key_id type"),
    }
}

#[test]
fn canister_output_queue_does_not_overflow_when_calling_ic00() {
    let own_subnet = subnet_test_id(1);
    let other_subnet = subnet_test_id(2);
    let other_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_nns_subnet_id(own_subnet)
        .with_caller(other_subnet, other_canister)
        .with_initial_canister_cycles(1_000_000_000_000_000_000)
        .with_manual_execution()
        .build();

    let uc = test.universal_canister().unwrap();

    for i in 1..=2 * DEFAULT_QUEUE_CAPACITY {
        let target = if i < DEFAULT_QUEUE_CAPACITY / 2 {
            other_subnet.get()
        } else {
            ic00::IC_00.get()
        };
        let args = Encode!(&CanisterIdRecord::from(other_canister)).unwrap();
        let payload = wasm()
            .call_simple(
                target,
                Method::CanisterStatus,
                call_args().other_side(args.clone()),
            )
            .build();
        let (message_id, _) = test.ingress_raw(uc, "update", payload);
        test.execute_message(uc);
        if i > DEFAULT_QUEUE_CAPACITY {
            let IngressState::Failed(ingress_state) = test.ingress_state(&message_id) else {
                panic!("Unexpected state {:?}", test.ingress_state(&message_id));
            };
            ingress_state.assert_contains(
                ErrorCode::CanisterCalledTrap,
                &format!(
                    "Error from Canister {uc}: Canister called `ic0.trap` \
                    with message: 'call_perform failed"
                ),
            );
        } else {
            assert_eq!(test.ingress_state(&message_id), IngressState::Processing);
        }
        let system_state = &mut test.canister_state_mut(uc).system_state;
        assert_eq!(1, system_state.queues().output_queues_len());
        assert_eq!(
            i.min(DEFAULT_QUEUE_CAPACITY),
            system_state.queues().output_queues_message_count()
        );
    }
}

fn send_messages_to_bitcoin_canister_until_capacity(
    test: &mut ExecutionTest,
    bitcoin_canister: CanisterId,
    network: NetworkInRequest,
) {
    let uc = test.universal_canister().unwrap();

    for i in 1..=2 * DEFAULT_QUEUE_CAPACITY {
        let target = if i < DEFAULT_QUEUE_CAPACITY / 2 {
            bitcoin_canister.get()
        } else {
            ic00::IC_00.get()
        };
        let args = Encode!(&BitcoinGetUtxosArgs {
            network,
            address: String::from(""),
            filter: None,
        })
        .unwrap();
        let payload = wasm()
            .call_simple(
                target,
                Method::BitcoinGetUtxos,
                call_args().other_side(args.clone()),
            )
            .build();
        let (message_id, _) = test.ingress_raw(uc, "update", payload);
        test.execute_message(uc);
        if i > DEFAULT_QUEUE_CAPACITY {
            let IngressState::Failed(ingress_state) = test.ingress_state(&message_id) else {
                panic!("Unexpected state {:?}", test.ingress_state(&message_id));
            };
            ingress_state.assert_contains(
                ErrorCode::CanisterCalledTrap,
                &format!(
                    "Error from Canister {uc}: Canister called `ic0.trap` \
                    with message: 'call_perform failed"
                ),
            );
        } else {
            assert_eq!(test.ingress_state(&message_id), IngressState::Processing);
        }
        let system_state = &mut test.canister_state_mut(uc).system_state;
        assert_eq!(1, system_state.queues().output_queues_len());
        assert_eq!(
            i.min(DEFAULT_QUEUE_CAPACITY),
            system_state.queues().output_queues_message_count()
        );
    }
}

#[test]
fn canister_output_queue_does_not_overflow_when_calling_bitcoin_mainnet_canister() {
    let own_subnet = subnet_test_id(1);
    let bitcoin_mainnet_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_nns_subnet_id(own_subnet)
        .with_initial_canister_cycles(1_000_000_000_000_000_000)
        .with_bitcoin_mainnet_canister_id(Some(bitcoin_mainnet_canister))
        .with_manual_execution()
        .build();

    send_messages_to_bitcoin_canister_until_capacity(
        &mut test,
        bitcoin_mainnet_canister,
        NetworkInRequest::Mainnet,
    );
}

#[test]
fn canister_output_queue_does_not_overflow_when_calling_bitcoin_testnet_canister() {
    let own_subnet = subnet_test_id(1);
    let bitcoin_testnet_canister = canister_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_nns_subnet_id(own_subnet)
        .with_initial_canister_cycles(1_000_000_000_000_000_000)
        .with_bitcoin_testnet_canister_id(Some(bitcoin_testnet_canister))
        .with_manual_execution()
        .build();

    send_messages_to_bitcoin_canister_until_capacity(
        &mut test,
        bitcoin_testnet_canister,
        NetworkInRequest::Testnet,
    );
}

#[test]
fn can_refund_cycles_after_successful_provisional_create_canister() {
    let mut test = ExecutionTestBuilder::new()
        .with_provisional_whitelist_all()
        .build();
    let canister = test.universal_canister().unwrap();
    let payment = 10_000_000_000_u128;
    let args = Encode!(&ProvisionalCreateCanisterWithCyclesArgs::new(None, None)).unwrap();
    let create_canister = wasm()
        .call_with_cycles(
            ic00::IC_00,
            Method::ProvisionalCreateCanisterWithCycles,
            call_args().other_side(args),
            Cycles::from(payment),
        )
        .build();

    let initial_cycles_balance = test.canister_state(canister).system_state.balance();

    let result = test.ingress(canister, "update", create_canister).unwrap();
    let new_canister = match result {
        WasmResult::Reply(bytes) => Decode!(&bytes, CanisterIdRecord).unwrap(),
        WasmResult::Reject(err) => {
            panic!("Expected ProvisionalCreateCanisterWithCycles to succeed but got {err}")
        }
    };
    assert_eq!(
        CanisterStatusType::Running,
        test.canister_state(new_canister.get_canister_id()).status(),
    );
    assert_balance_equals(
        initial_cycles_balance,
        test.canister_state(canister).system_state.balance(),
        BALANCE_EPSILON,
    );
}

fn create_canister_with_specified_id(
    test: &mut ExecutionTest,
    canister: &CanisterId,
    specified_id: Option<PrincipalId>,
) -> CanisterIdRecord {
    let args = Encode!(&ProvisionalCreateCanisterWithCyclesArgs::new(
        None,
        specified_id
    ))
    .unwrap();

    let create_canister = wasm()
        .call_with_cycles(
            ic00::IC_00,
            Method::ProvisionalCreateCanisterWithCycles,
            call_args().other_side(args),
            Cycles::from(10_000_000_000_u128),
        )
        .build();

    let result = test.ingress(*canister, "update", create_canister).unwrap();
    match result {
        WasmResult::Reply(bytes) => Decode!(&bytes, CanisterIdRecord).unwrap(),
        WasmResult::Reject(err) => {
            panic!("Expected ProvisionalCreateCanisterWithCycles to succeed but got {err}")
        }
    }
}

#[test]
fn can_create_canister_with_specified_id() {
    let mut test = ExecutionTestBuilder::new()
        .with_provisional_whitelist_all()
        .build_with_routing_table_for_specified_ids();

    let canister = test.universal_canister().unwrap();

    let range = CanisterIdRange {
        start: CanisterId::from(0),
        end: CanisterId::from(u64::MAX / 2),
    };

    let specified_id = range.end;

    let new_canister =
        create_canister_with_specified_id(&mut test, &canister, Some(specified_id.get()));

    assert_eq!(specified_id, new_canister.get_canister_id());

    // creating a canister with the same `specified_id` again is an error
    let args = Encode!(&ProvisionalCreateCanisterWithCyclesArgs::new(
        None,
        Some(specified_id.into()),
    ))
    .unwrap();
    let err = test
        .subnet_message("provisional_create_canister_with_cycles", args)
        .unwrap_err();
    assert_eq!(ErrorCode::CanisterAlreadyInstalled, err.code());
    assert!(
        err.description()
            .contains(&format!("Canister {specified_id} is already installed."))
    );
}

// Returns CanisterId by formula 'range_start + (range_end - range_start) * percentile'
fn get_canister_id_as_percentile_of_range(
    range_start: CanisterId,
    range_end: CanisterId,
    percentile: &f64,
) -> CanisterId {
    let start_u64 = canister_id_into_u64(range_start);
    let end_u64 = canister_id_into_u64(range_end);
    let shift = ((end_u64 - start_u64) as f64 * percentile) as u64;
    (start_u64 + shift).into()
}

fn inc(canister_id: CanisterId) -> CanisterId {
    (canister_id_into_u64(canister_id) + 1).into()
}

#[test]
fn create_multiple_canisters_with_specified_id() {
    let mut test = ExecutionTestBuilder::new()
        .with_provisional_whitelist_all()
        .build_with_routing_table_for_specified_ids();

    let canister = test.universal_canister().unwrap();

    // At the start create the canister without a specified ID.
    let first_canister_without_specified_id =
        create_canister_with_specified_id(&mut test, &canister, None);

    let range = CanisterIdRange {
        start: CanisterId::from(0),
        end: CanisterId::from(u64::MAX / 2),
    };

    // Percentiles of the range [start, end] that will be used to get their
    // respective CanisterIds for the creation of canisters with specified Ids.
    let percentiles = [0.0, 0.1, 0.3, 0.5, 0.6, 0.9];

    for percentile in percentiles.iter() {
        let specified_id =
            get_canister_id_as_percentile_of_range(range.start, range.end, percentile);
        let new_canister =
            create_canister_with_specified_id(&mut test, &canister, Some(specified_id.get()));
        assert_eq!(specified_id, new_canister.get_canister_id());
    }

    // Create the second canister without a specified ID, and
    // check if the first and second have consecutive Canister IDs.
    let second_canister_without_specified_id =
        create_canister_with_specified_id(&mut test, &canister, None);

    assert_eq!(
        inc(first_canister_without_specified_id.get_canister_id()),
        second_canister_without_specified_id.get_canister_id()
    );
}

#[test]
fn create_canister_with_invalid_specified_id() {
    // First determine an invalid `specified_id` by creating a canister on a test instance
    // whose canister ID belongs to the canister allocation ranges of the test instance.
    let mut test = ExecutionTestBuilder::new()
        .with_provisional_whitelist_all()
        .build_with_routing_table_for_specified_ids();
    let _proxy_canister_id = test.universal_canister().unwrap();
    let specified_id = test.universal_canister().unwrap();
    drop(test);

    // Now create a fresh test instance with the same topology.
    let mut test = ExecutionTestBuilder::new()
        .with_provisional_whitelist_all()
        .build_with_routing_table_for_specified_ids();

    // Using the invalid `specified_id` should result in an error.
    let args = Encode!(&ProvisionalCreateCanisterWithCyclesArgs::new(
        None,
        Some(specified_id.into()),
    ))
    .unwrap();
    let expected_err = format!(
        "The `specified_id` {specified_id} is invalid because it belongs to the canister allocation ranges of the test environment.\nUse a `specified_id` that matches a canister ID on the ICP mainnet and a test environment that supports canister creation with `specified_id` (e.g., PocketIC)."
    );

    // Both in an ingress message to create a canister
    let err = test
        .subnet_message("provisional_create_canister_with_cycles", args.clone())
        .unwrap_err();
    assert_eq!(ErrorCode::InvalidManagementPayload, err.code());
    assert_eq!(err.description(), expected_err,);

    // as well as in an inter-canister call to create a canister.
    let create_canister = wasm()
        .call_simple(
            ic00::IC_00,
            Method::ProvisionalCreateCanisterWithCycles,
            call_args()
                .other_side(args)
                .on_reject(wasm().reject_message().reject()),
        )
        .build();

    let proxy_canister_id = test.universal_canister().unwrap();
    let result = test
        .ingress(proxy_canister_id, "update", create_canister)
        .unwrap();
    match result {
        WasmResult::Reply(bytes) => panic!("Unexpected reply: {bytes:?}"),
        WasmResult::Reject(err) => assert_eq!(err, expected_err),
    };
}

#[test]
fn can_refund_cycles_after_successful_provisional_topup_canister() {
    let mut test = ExecutionTestBuilder::new()
        .with_provisional_whitelist_all()
        .build();
    let canister_1 = test.universal_canister().unwrap();
    let canister_2 = test.universal_canister().unwrap();
    let payment = 10_000_000_000_u128;
    let top_up = 1_000_000_000;
    let args = Encode!(&ProvisionalTopUpCanisterArgs::new(canister_2, top_up)).unwrap();
    let top_up_canister = wasm()
        .call_with_cycles(
            ic00::IC_00,
            Method::ProvisionalTopUpCanister,
            call_args().other_side(args),
            Cycles::from(payment),
        )
        .build();

    let initial_cycles_balance_1 = test.canister_state(canister_1).system_state.balance();
    let initial_cycles_balance_2 = test.canister_state(canister_2).system_state.balance();

    let result = test.ingress(canister_1, "update", top_up_canister).unwrap();

    assert_eq!(result, WasmResult::Reply(EmptyBlob.encode()));
    assert_balance_equals(
        initial_cycles_balance_1,
        test.canister_state(canister_1).system_state.balance(),
        BALANCE_EPSILON,
    );

    assert_balance_equals(
        initial_cycles_balance_2 + Cycles::new(top_up),
        test.canister_state(canister_2).system_state.balance(),
        BALANCE_EPSILON,
    );
}

#[test]
fn bitcoin_get_successors_cannot_be_called_by_non_bitcoin_canisters() {
    let mut test = ExecutionTestBuilder::new()
        .with_provisional_whitelist_all()
        .build();
    let uni = test.universal_canister().unwrap();
    let call = wasm()
        .call_simple(
            ic00::IC_00,
            Method::BitcoinGetSuccessors,
            call_args()
                .other_side(vec![])
                .on_reject(wasm().reject_message().reject()),
        )
        .build();

    let result = test.ingress(uni, "update", call).unwrap();
    assert_eq!(result, WasmResult::Reject("Permission denied.".to_string()));
}

#[test]
fn replicated_query_refunds_all_sent_cycles() {
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let initial_cycles = Cycles::new(1_000_000_000_000);
    let a_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let b_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let transferred_cycles = Cycles::from(1_000_000_u128);

    let b_callback = wasm().message_payload().append_and_reply().build();

    let a_payload = wasm()
        .call_with_cycles(
            b_id,
            "query",
            call_args().other_side(b_callback.clone()),
            transferred_cycles,
        )
        .build();

    let (message_id, _) = test.ingress_raw(a_id, "update", a_payload);

    test.execute_message(a_id);
    test.induct_messages();
    test.execute_message(b_id);

    let system_state = &mut test.canister_state_mut(b_id).system_state;

    assert_eq!(1, system_state.queues().output_queues_len());
    assert_eq!(1, system_state.queues().output_queues_message_count());

    let message = system_state
        .queues_mut()
        .clone()
        .pop_canister_output(&a_id)
        .unwrap();

    if let RequestOrResponse::Response(msg) = message {
        assert_eq!(msg.originator, a_id);
        assert_eq!(msg.respondent, b_id);
        assert_eq!(msg.refund, transferred_cycles);
        assert!(matches!(msg.response_payload, Payload::Data(..)));
    } else {
        panic!("unexpected message popped: {message:?}");
    }

    test.induct_messages();
    test.execute_message(a_id);

    let ingress_state = test.ingress_state(&message_id);

    if let IngressState::Completed(wasm_result) = ingress_state {
        match wasm_result {
            WasmResult::Reject(result) => panic!("unexpected result {result}"),
            WasmResult::Reply(_) => (),
        }
    } else {
        panic!("unexpected ingress state {ingress_state:?}");
    }

    // Canister A gets a refund for all transferred cycles.
    assert_eq!(
        test.canister_state(a_id).system_state.balance(),
        initial_cycles
            - test.canister_execution_cost(a_id).real()
            - test.call_fee("query", &b_callback).real()
            - test.reply_fee(&b_callback).real()
    );

    // Canister B doesn't get the transferred cycles.
    assert_eq!(
        test.canister_state(b_id).system_state.balance(),
        initial_cycles - test.canister_execution_cost(b_id).real()
    );
}

#[test]
fn replicated_query_can_accept_cycles() {
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let initial_cycles = Cycles::new(1_000_000_000_000);
    let a_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let b_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let transferred_cycles = Cycles::from(1_000_000_u128);

    // Canister B attempts to accept cycles in a replicated query. Should succeed.
    let b_callback = wasm()
        .accept_cycles(transferred_cycles)
        .message_payload()
        .append_and_reply()
        .build();

    let a_payload = wasm()
        .call_with_cycles(
            b_id,
            "query",
            call_args().other_side(b_callback.clone()),
            transferred_cycles,
        )
        .build();

    let (message_id, _) = test.ingress_raw(a_id, "update", a_payload);

    test.execute_message(a_id);
    test.induct_messages();
    test.execute_message(b_id);

    let system_state = &mut test.canister_state_mut(b_id).system_state;

    assert_eq!(1, system_state.queues().output_queues_len());
    assert_eq!(1, system_state.queues().output_queues_message_count());

    let message = system_state
        .queues_mut()
        .clone()
        .pop_canister_output(&a_id)
        .unwrap();

    let response_payload = if let RequestOrResponse::Response(msg) = message {
        assert_eq!(msg.originator, a_id);
        assert_eq!(msg.respondent, b_id);
        assert_eq!(msg.refund, Cycles::zero());
        if let Payload::Data(payload) = msg.response_payload.clone() {
            payload
        } else {
            panic!("unexpected response: {msg:?}");
        }
    } else {
        panic!("unexpected message popped: {message:?}");
    };

    test.induct_messages();
    test.execute_message(a_id);

    let ingress_state = test.ingress_state(&message_id);

    if let IngressState::Completed(wasm_result) = ingress_state {
        match wasm_result {
            WasmResult::Reject(_) => panic!("expected result"),
            WasmResult::Reply(_) => (),
        }
    } else {
        panic!("unexpected ingress state {ingress_state:?}");
    };

    // Canister A loses `transferred_cycles` since B accepted all cycles.
    assert_eq!(
        test.canister_state(a_id).system_state.balance(),
        initial_cycles
            - test.canister_execution_cost(a_id).real()
            - test.call_fee("query", &b_callback).real()
            - test.reply_fee(&response_payload).real()
            - transferred_cycles
    );

    // Canister B gets the transferred cycles.
    assert_eq!(
        test.canister_state(b_id).system_state.balance(),
        initial_cycles - test.canister_execution_cost(b_id).real() + transferred_cycles
    );
}

#[test]
fn replicated_query_does_not_accept_cycles_on_trap() {
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let initial_cycles = Cycles::new(1_000_000_000_000);
    let a_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let b_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let transferred_cycles = Cycles::from(1_000_000_u128);

    // Canister B attempts to accept cycles in a replicated query. Should succeed.
    let b_callback = wasm()
        .accept_cycles(transferred_cycles)
        .message_payload()
        .append_and_reply()
        .trap()
        .build();

    let a_payload = wasm()
        .call_with_cycles(
            b_id,
            "query",
            call_args().other_side(b_callback.clone()),
            transferred_cycles,
        )
        .build();

    let (message_id, _) = test.ingress_raw(a_id, "update", a_payload);

    test.execute_message(a_id);
    test.induct_messages();
    test.execute_message(b_id);

    let system_state = &mut test.canister_state_mut(b_id).system_state;

    assert_eq!(1, system_state.queues().output_queues_len());
    assert_eq!(1, system_state.queues().output_queues_message_count());

    let message = system_state
        .queues_mut()
        .clone()
        .pop_canister_output(&a_id)
        .unwrap();

    let reject_message = if let RequestOrResponse::Response(msg) = message {
        assert_eq!(msg.originator, a_id);
        assert_eq!(msg.respondent, b_id);
        assert_eq!(msg.refund, transferred_cycles);
        if let Payload::Reject(context) = msg.response_payload.clone() {
            context.message().clone()
        } else {
            panic!("unexpected response: {msg:?}");
        }
    } else {
        panic!("unexpected message popped: {message:?}");
    };

    test.induct_messages();
    test.execute_message(a_id);

    let ingress_state = test.ingress_state(&message_id);

    if let IngressState::Completed(wasm_result) = ingress_state {
        match wasm_result {
            WasmResult::Reject(_) => (),
            WasmResult::Reply(_) => panic!("expected reject"),
        }
    } else {
        panic!("unexpected ingress state {ingress_state:?}");
    };

    // Canister A does not lose `transferred_cycles` since B trapped after accepting.
    assert_eq!(
        test.canister_state(a_id).system_state.balance(),
        initial_cycles
            - test.canister_execution_cost(a_id).real()
            - test.call_fee("query", &b_callback).real()
            - test.reject_fee(reject_message).real()
    );

    // Canister B does not get any cycles.
    assert_eq!(
        test.canister_state(b_id).system_state.balance(),
        initial_cycles - test.canister_execution_cost(b_id).real()
    );
}

#[test]
fn replicated_query_can_burn_cycles() {
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let initial_cycles = Cycles::new(1_000_000_000_000);
    let canister_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let cycles_to_burn = Cycles::new(10_000_000_u128);

    let payload = wasm().cycles_burn128(cycles_to_burn).reply().build();
    let (message_id, _) = test.ingress_raw(canister_id, "query", payload);
    test.execute_message(canister_id);

    let ingress_state = test.ingress_state(&message_id);
    if let IngressState::Completed(wasm_result) = ingress_state {
        match wasm_result {
            WasmResult::Reject(_) => panic!("expected result"),
            WasmResult::Reply(_) => (),
        }
    } else {
        panic!("unexpected ingress state {ingress_state:?}");
    };

    // Canister A loses `cycles_to_burn` from its balance (in addition to execution cost)...
    assert_eq!(
        test.canister_state(canister_id).system_state.balance(),
        initial_cycles - test.canister_execution_cost(canister_id).real() - cycles_to_burn
    );

    // ...and the burned cycles are accounted for in the canister's metrics.
    let burned_cycles = *test
        .canister_state(canister_id)
        .system_state
        .canister_metrics()
        .consumed_cycles_by_use_cases()
        .get(&CyclesUseCase::BurnedCycles)
        .unwrap();
    assert_eq!(burned_cycles, NominalCycles::new(cycles_to_burn.get()));
    let burned_cycles_monotonic = *test
        .canister_state(canister_id)
        .system_state
        .canister_metrics()
        .consumed_cycles_by_use_cases_monotonic()
        .get(&CyclesUseCase::BurnedCycles)
        .unwrap();
    assert_eq!(burned_cycles_monotonic, burned_cycles);
}

#[test]
fn replicated_query_does_not_burn_cycles_on_trap() {
    let mut test = ExecutionTestBuilder::new().with_manual_execution().build();
    let initial_cycles = Cycles::new(1_000_000_000_000);
    let canister_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let cycles_to_burn = Cycles::new(10_000_000_u128);

    let payload = wasm().cycles_burn128(cycles_to_burn).reply().trap().build();
    let (message_id, _) = test.ingress_raw(canister_id, "query", payload);
    test.execute_message(canister_id);

    let ingress_state = test.ingress_state(&message_id);
    if let IngressState::Failed(user_error) = ingress_state {
        assert_eq!(user_error.code(), ErrorCode::CanisterCalledTrap);
        assert!(
            user_error
                .description()
                .contains("Canister called `ic0.trap`"),
        );
    } else {
        panic!("unexpected ingress state {ingress_state:?}");
    };

    // Canister A only loses cycles due to executing but not `cycles_to_burn` (since it trapped)...
    assert_eq!(
        test.canister_state(canister_id).system_state.balance(),
        initial_cycles - test.canister_execution_cost(canister_id).real()
    );

    // ...and no burned cycles are accounted for in the canister's metrics.
    assert!(
        test.canister_state(canister_id)
            .system_state
            .canister_metrics()
            .consumed_cycles_by_use_cases()
            .get(&CyclesUseCase::BurnedCycles)
            .is_none()
    );
    assert!(
        test.canister_state(canister_id)
            .system_state
            .canister_metrics()
            .consumed_cycles_by_use_cases_monotonic()
            .get(&CyclesUseCase::BurnedCycles)
            .is_none()
    );
}

#[test]
fn canister_init_can_burn_cycles() {
    let mut test = ExecutionTestBuilder::new().build();
    let initial_cycles = Cycles::new(1_000_000_000_000);
    let canister_id = test.create_canister(initial_cycles);
    let cycles_to_burn = Cycles::new(10_000_000_u128);

    let init_payload = wasm().cycles_burn128(cycles_to_burn).build();
    test.install_canister_with_args(canister_id, UNIVERSAL_CANISTER_WASM.to_vec(), init_payload)
        .unwrap();

    // Canister loses `cycles_to_burn` from its balance (in addition to execution cost).
    assert_eq!(
        test.canister_state(canister_id).system_state.balance(),
        initial_cycles - test.canister_execution_cost(canister_id).real() - cycles_to_burn
    );

    // The burned cycles are accounted for in the canister's metrics.
    let burned_cycles = *test
        .canister_state(canister_id)
        .system_state
        .canister_metrics()
        .consumed_cycles_by_use_cases()
        .get(&CyclesUseCase::BurnedCycles)
        .unwrap();
    assert_eq!(burned_cycles, NominalCycles::new(cycles_to_burn.get()));
}

#[test]
fn canister_post_upgrade_can_burn_cycles() {
    let mut test = ExecutionTestBuilder::new().build();
    let initial_cycles = Cycles::new(1_000_000_000_000);
    let canister_id = test.create_canister(initial_cycles);
    let cycles_to_burn = Cycles::new(10_000_000_u128);

    test.install_canister_with_args(canister_id, UNIVERSAL_CANISTER_WASM.to_vec(), vec![])
        .unwrap();
    let post_upgrade_payload = wasm().cycles_burn128(cycles_to_burn).build();
    test.upgrade_canister_with_args(
        canister_id,
        UNIVERSAL_CANISTER_WASM.to_vec(),
        post_upgrade_payload,
    )
    .unwrap();

    assert_eq!(
        test.canister_state(canister_id).system_state.balance(),
        initial_cycles - test.canister_execution_cost(canister_id).real() - cycles_to_burn
    );

    let burned_cycles = *test
        .canister_state(canister_id)
        .system_state
        .canister_metrics()
        .consumed_cycles_by_use_cases()
        .get(&CyclesUseCase::BurnedCycles)
        .unwrap();
    assert_eq!(burned_cycles, NominalCycles::new(cycles_to_burn.get()));
}

#[test]
fn canister_pre_upgrade_can_burn_cycles() {
    let mut test = ExecutionTestBuilder::new().build();
    let initial_cycles = Cycles::new(1_000_000_000_000);
    let canister_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let cycles_to_burn = Cycles::new(10_000_000_u128);

    test.ingress(
        canister_id,
        "update",
        wasm()
            .set_pre_upgrade(wasm().cycles_burn128(cycles_to_burn))
            .reply()
            .build(),
    )
    .unwrap();
    test.upgrade_canister(canister_id, UNIVERSAL_CANISTER_WASM.to_vec())
        .unwrap();

    assert_eq!(
        test.canister_state(canister_id).system_state.balance(),
        initial_cycles - test.canister_execution_cost(canister_id).real() - cycles_to_burn
    );

    let burned_cycles = *test
        .canister_state(canister_id)
        .system_state
        .canister_metrics()
        .consumed_cycles_by_use_cases()
        .get(&CyclesUseCase::BurnedCycles)
        .unwrap();
    assert_eq!(burned_cycles, NominalCycles::new(cycles_to_burn.get()));
}

#[test]
fn reply_callback_can_burn_cycles() {
    let mut test = ExecutionTestBuilder::new().build();
    let initial_cycles = Cycles::new(1_000_000_000_000);
    let caller_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let callee_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let cycles_to_burn = Cycles::new(10_000_000_u128);

    test.ingress(
        caller_id,
        "update",
        wasm()
            .inter_update(
                callee_id,
                call_args()
                    .other_side(wasm().reply())
                    .on_reply(wasm().cycles_burn128(cycles_to_burn).reply()),
            )
            .build(),
    )
    .unwrap();

    let use_cases = test
        .canister_state(caller_id)
        .system_state
        .canister_metrics()
        .consumed_cycles_by_use_cases()
        .clone();
    let transmission_cost = Cycles::new(
        use_cases
            .get(&CyclesUseCase::RequestAndResponseTransmission)
            .map(|c| c.get())
            .unwrap_or(0),
    );
    assert_eq!(
        test.canister_state(caller_id).system_state.balance(),
        initial_cycles
            - test.canister_execution_cost(caller_id).real()
            - transmission_cost
            - cycles_to_burn
    );

    let burned_cycles = *use_cases.get(&CyclesUseCase::BurnedCycles).unwrap();
    assert_eq!(burned_cycles, NominalCycles::new(cycles_to_burn.get()));
}

#[test]
fn reject_callback_can_burn_cycles() {
    let mut test = ExecutionTestBuilder::new().build();
    let initial_cycles = Cycles::new(1_000_000_000_000);
    let caller_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let callee_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let cycles_to_burn = Cycles::new(10_000_000_u128);

    test.ingress(
        caller_id,
        "update",
        wasm()
            .inter_update(
                callee_id,
                call_args()
                    .other_side(wasm().trap())
                    .on_reject(wasm().cycles_burn128(cycles_to_burn).reply()),
            )
            .build(),
    )
    .unwrap();

    let use_cases = test
        .canister_state(caller_id)
        .system_state
        .canister_metrics()
        .consumed_cycles_by_use_cases()
        .clone();
    let transmission_cost = Cycles::new(
        use_cases
            .get(&CyclesUseCase::RequestAndResponseTransmission)
            .map(|c| c.get())
            .unwrap_or(0),
    );
    assert_eq!(
        test.canister_state(caller_id).system_state.balance(),
        initial_cycles
            - test.canister_execution_cost(caller_id).real()
            - transmission_cost
            - cycles_to_burn
    );

    let burned_cycles = *use_cases.get(&CyclesUseCase::BurnedCycles).unwrap();
    assert_eq!(burned_cycles, NominalCycles::new(cycles_to_burn.get()));
}

#[test]
fn cleanup_callback_can_burn_cycles() {
    let mut test = ExecutionTestBuilder::new().build();
    let initial_cycles = Cycles::new(1_000_000_000_000);
    let caller_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let callee_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let cycles_to_burn = Cycles::new(10_000_000_u128);

    // The reply callback traps, triggering the cleanup callback.
    // The ingress fails because the reply callback trapped.
    test.ingress(
        caller_id,
        "update",
        wasm()
            .inter_update(
                callee_id,
                call_args()
                    .other_side(wasm().reply())
                    .on_reply(wasm().trap())
                    .on_cleanup(wasm().cycles_burn128(cycles_to_burn)),
            )
            .build(),
    )
    .unwrap_err();

    let use_cases = test
        .canister_state(caller_id)
        .system_state
        .canister_metrics()
        .consumed_cycles_by_use_cases()
        .clone();
    let transmission_cost = Cycles::new(
        use_cases
            .get(&CyclesUseCase::RequestAndResponseTransmission)
            .map(|c| c.get())
            .unwrap_or(0),
    );
    assert_eq!(
        test.canister_state(caller_id).system_state.balance(),
        initial_cycles
            - test.canister_execution_cost(caller_id).real()
            - transmission_cost
            - cycles_to_burn
    );

    let burned_cycles = *use_cases.get(&CyclesUseCase::BurnedCycles).unwrap();
    assert_eq!(burned_cycles, NominalCycles::new(cycles_to_burn.get()));
}

#[test]
fn heartbeat_can_burn_cycles() {
    let mut test = ExecutionTestBuilder::new().build();
    let initial_cycles = Cycles::new(1_000_000_000_000);
    let canister_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let cycles_to_burn = Cycles::new(10_000_000_u128);

    test.ingress(
        canister_id,
        "update",
        wasm()
            .set_heartbeat(wasm().cycles_burn128(cycles_to_burn))
            .reply()
            .build(),
    )
    .unwrap();
    test.canister_task(canister_id, CanisterTask::Heartbeat);

    assert_eq!(
        test.canister_state(canister_id).system_state.balance(),
        initial_cycles - test.canister_execution_cost(canister_id).real() - cycles_to_burn
    );

    let burned_cycles = *test
        .canister_state(canister_id)
        .system_state
        .canister_metrics()
        .consumed_cycles_by_use_cases()
        .get(&CyclesUseCase::BurnedCycles)
        .unwrap();
    assert_eq!(burned_cycles, NominalCycles::new(cycles_to_burn.get()));
}

#[test]
fn test_consumed_cycles_by_use_case_with_refund() {
    for cost_schedule in [
        CanisterCyclesCostSchedule::Normal,
        CanisterCyclesCostSchedule::Free,
    ] {
        let mut test = ExecutionTestBuilder::new()
            .with_cost_schedule(cost_schedule)
            .with_manual_execution()
            .build();
        let initial_cycles = Cycles::new(1_000_000_000_000);
        let a_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
        let b_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
        let transferred_cycles = Cycles::new(1_000_000);

        let b_callback = wasm()
            .accept_cycles(transferred_cycles)
            .message_payload()
            .append_and_reply()
            .build();

        let a_payload = wasm()
            .call_with_cycles(
                b_id,
                "update",
                call_args().other_side(b_callback.clone()),
                transferred_cycles,
            )
            .build();

        let instruction_consumption_initial_counters = *test
            .canister_state(a_id)
            .system_state
            .canister_metrics()
            .consumed_cycles_by_use_cases_monotonic()
            .get(&CyclesUseCase::Instructions)
            .unwrap();
        let execution_cost_initial = test.canister_execution_cost(a_id);

        let (message_id, _) = test.ingress_raw(a_id, "update", a_payload);
        // Canister A sends the message to canister B.
        test.execute_message(a_id);
        let instruction_consumption_after_message_execution_counters = *test
            .canister_state(a_id)
            .system_state
            .canister_metrics()
            .consumed_cycles_by_use_cases_monotonic()
            .get(&CyclesUseCase::Instructions)
            .unwrap();
        let execution_cost_after_message = test.canister_execution_cost(a_id);
        assert_eq!(
            instruction_consumption_after_message_execution_counters,
            instruction_consumption_initial_counters
                + (execution_cost_after_message - execution_cost_initial).nominal(),
        );
        test.induct_messages();
        test.execute_message(b_id);

        let system_state = &mut test.canister_state_mut(b_id).system_state;
        // Check that canister B has produced the response.
        assert_eq!(1, system_state.queues().output_queues_len());
        assert_eq!(1, system_state.queues().output_queues_message_count());

        let message = system_state
            .queues_mut()
            .clone()
            .pop_canister_output(&a_id)
            .unwrap();

        if let RequestOrResponse::Response(msg) = message {
            assert_eq!(msg.originator, a_id);
            assert_eq!(msg.respondent, b_id);
            assert!(matches!(msg.response_payload, Payload::Data(..)));
        } else {
            panic!("unexpected message popped: {message:?}");
        }

        // Get consumption for 'RequestAndResponseTransmission' and 'Instructions'
        // before receiving a response on canister A for gauges.
        let transmission_consumption_before_response = *test
            .canister_state(a_id)
            .system_state
            .canister_metrics()
            .consumed_cycles_by_use_cases()
            .get(&CyclesUseCase::RequestAndResponseTransmission)
            .unwrap();
        let instruction_consumption_before_response = *test
            .canister_state(a_id)
            .system_state
            .canister_metrics()
            .consumed_cycles_by_use_cases()
            .get(&CyclesUseCase::Instructions)
            .unwrap();

        assert_gt!(transmission_consumption_before_response.get(), 0);
        assert_gt!(instruction_consumption_before_response.get(), 0);

        // // Get consumption for 'RequestAndResponseTransmission' and 'Instructions'
        // before receiving a response on canister A for counters.
        let transmission_consumption_before_response_counters = *test
            .canister_state(a_id)
            .system_state
            .canister_metrics()
            .consumed_cycles_by_use_cases_monotonic()
            .get(&CyclesUseCase::RequestAndResponseTransmission)
            .unwrap();
        let instruction_consumption_before_response_counters = *test
            .canister_state(a_id)
            .system_state
            .canister_metrics()
            .consumed_cycles_by_use_cases_monotonic()
            .get(&CyclesUseCase::Instructions)
            .unwrap();

        assert_eq!(
            transmission_consumption_before_response_counters,
            NominalCycles::zero()
        );
        assert_eq!(
            instruction_consumption_after_message_execution_counters,
            instruction_consumption_before_response_counters,
        );

        // Canister A executed the response.
        test.induct_messages();
        test.execute_message(a_id);

        let ingress_state = test.ingress_state(&message_id);

        if let IngressState::Completed(wasm_result) = ingress_state {
            match wasm_result {
                WasmResult::Reject(result) => panic!("unexpected result {result}"),
                WasmResult::Reply(_) => (),
            }
        } else {
            panic!("unexpected ingress state {ingress_state:?}");
        }

        let transmission_cost = test.call_fee("update", &b_callback) + test.reply_fee(&b_callback);

        let execution_cost_after_response = test.canister_execution_cost(a_id);

        // Check that canister A's balance is updated correctly.
        assert_eq!(
            test.canister_state(a_id).system_state.balance(),
            initial_cycles
                - execution_cost_after_response.real()
                - transmission_cost.real()
                - transferred_cycles
        );

        assert_eq!(
            test.canister_state(a_id)
                .system_state
                .canister_metrics()
                .consumed_cycles_by_use_cases()
                .len(),
            2
        );

        let transmission_consumption_after_response = *test
            .canister_state(a_id)
            .system_state
            .canister_metrics()
            .consumed_cycles_by_use_cases()
            .get(&CyclesUseCase::RequestAndResponseTransmission)
            .unwrap();
        let instruction_consumption_after_response = *test
            .canister_state(a_id)
            .system_state
            .canister_metrics()
            .consumed_cycles_by_use_cases()
            .get(&CyclesUseCase::Instructions)
            .unwrap();

        let transmission_consumption_after_response_counters = *test
            .canister_state(a_id)
            .system_state
            .canister_metrics()
            .consumed_cycles_by_use_cases_monotonic()
            .get(&CyclesUseCase::RequestAndResponseTransmission)
            .unwrap();
        let instruction_consumption_after_response_counters = *test
            .canister_state(a_id)
            .system_state
            .canister_metrics()
            .consumed_cycles_by_use_cases_monotonic()
            .get(&CyclesUseCase::Instructions)
            .unwrap();

        // Check that consumed cycles are correct for both use cases.
        assert_eq!(
            transmission_consumption_after_response,
            transmission_cost.nominal(),
        );

        assert_eq!(
            instruction_consumption_after_response,
            execution_cost_after_response.nominal(),
        );

        // Consumed cycles after the response should be smaller than before
        // the response because we expect a refund for prepaid cycles.
        assert_lt!(
            transmission_consumption_after_response,
            transmission_consumption_before_response
        );
        assert_lt!(
            instruction_consumption_after_response,
            instruction_consumption_before_response
        );

        // Check that consumed cycles are correct for both use cases for counter metrics.
        assert_eq!(
            transmission_consumption_after_response_counters,
            transmission_consumption_before_response_counters + transmission_cost.nominal(),
        );

        assert_eq!(
            instruction_consumption_after_response_counters,
            instruction_consumption_before_response_counters
                + (execution_cost_after_response - execution_cost_after_message).nominal(),
        );

        // Both the gauge and counter metrics should show the same consumption.
        assert_eq!(
            transmission_consumption_after_response,
            transmission_consumption_after_response_counters,
        );
        assert_eq!(
            instruction_consumption_after_response,
            instruction_consumption_after_response_counters,
        );

        // Check that canister B's balance is updated correctly.
        assert_eq!(
            test.canister_state(b_id).system_state.balance(),
            initial_cycles - test.canister_execution_cost(b_id).real() + transferred_cycles
        );

        // Check that consumed cycles are correct only for the `Instructions` use case.
        assert_eq!(
            test.canister_state(b_id)
                .system_state
                .canister_metrics()
                .consumed_cycles_by_use_cases()
                .len(),
            1
        );

        assert_eq!(
            *test
                .canister_state(b_id)
                .system_state
                .canister_metrics()
                .consumed_cycles_by_use_cases()
                .get(&CyclesUseCase::Instructions)
                .unwrap(),
            test.canister_execution_cost(b_id).nominal(),
        );
    }
}

#[test]
fn output_requests_on_application_subnets_update_subnet_available_memory_reserved() {
    let mut test = ExecutionTestBuilder::new()
        .with_subnet_execution_memory(ONE_GIB)
        .with_subnet_memory_reservation(0)
        .with_subnet_guaranteed_response_message_memory(ONE_GIB)
        .with_resource_saturation_scaling(1)
        .with_manual_execution()
        .with_initial_canister_cycles(1_000_000_000_000_000)
        .build();
    let canister_id = test.canister_from_wat(CALL_SIMPLE_WAT).unwrap();
    test.canister_update_allocations_settings(canister_id, None, Some(1_000_000))
        .unwrap();
    test.ingress_raw(canister_id, "test", vec![]);
    test.execute_message(canister_id);
    let subnet_message_memory = test
        .subnet_available_memory()
        .get_guaranteed_response_message_memory();
    let system_state = &mut test.canister_state_mut(canister_id).system_state;
    // There should be one response memory reservation in the queues.
    assert_eq!(
        1,
        system_state
            .queues()
            .guaranteed_response_memory_reservations()
    );
    assert_eq!(
        (ONE_GIB - MAX_RESPONSE_COUNT_BYTES as u64) as i64,
        subnet_message_memory
    );
    assert_correct_request(system_state, canister_id);
}

#[test]
fn test_canister_settings_log_visibility_default_controllers() {
    // Arrange.
    let mut test = ExecutionTestBuilder::new().build();
    let canister_id = test.create_canister(Cycles::new(1_000_000_000_000));
    // Act.
    let canister_status = test.canister_status(canister_id).unwrap();
    // Assert.
    assert_eq!(
        canister_status.settings().log_visibility(),
        &LogVisibilityV2::Controllers
    );
}

#[test]
fn test_canister_settings_log_visibility_create_with_settings() {
    // Arrange.
    let mut test = ExecutionTestBuilder::new().build();
    // Act.
    let canister_id = test
        .create_canister_with_settings(
            Cycles::new(1_000_000_000_000),
            ic00::CanisterSettingsArgsBuilder::new()
                .with_log_visibility(LogVisibilityV2::Public)
                .build(),
        )
        .unwrap();
    let canister_status = test.canister_status(canister_id).unwrap();
    // Assert.
    assert_eq!(
        canister_status.settings().log_visibility(),
        &LogVisibilityV2::Public
    );
}

#[test]
fn test_canister_settings_log_visibility_set_to_public() {
    // Arrange.
    let mut test = ExecutionTestBuilder::new().build();
    let canister_id = test.create_canister(Cycles::new(1_000_000_000_000));
    // Act.
    test.set_log_visibility(canister_id, LogVisibilityV2::Public)
        .unwrap();
    let canister_status = test.canister_status(canister_id).unwrap();
    // Assert.
    assert_eq!(
        canister_status.settings().log_visibility(),
        &LogVisibilityV2::Public
    );
}

#[test]
fn test_fetch_canister_logs_should_accept_ingress_message() {
    // Arrange.
    // Set the log visibility to public so any user can read the logs.
    let mut test = ExecutionTestBuilder::new().build();
    let canister_id = test.universal_canister().unwrap();
    let not_a_controller = user_test_id(42);
    test.set_log_visibility(canister_id, LogVisibilityV2::Public)
        .unwrap();
    // Act.
    test.set_user_id(not_a_controller);
    let result = test.should_accept_ingress_message(
        IC_00,
        Method::FetchCanisterLogs,
        FetchCanisterLogsRequest::new(canister_id).encode(),
    );
    // Assert.
    // Expect error since `fetch_canister_logs` can not be called via ingress messages.
    assert_eq!(
        result,
        Err(UserError::new(
            ErrorCode::CanisterRejectedMessage,
            "ic00 method fetch_canister_logs can not be called via ingress messages"
        ))
    );
}

#[test]
fn test_sign_with_schnorr_api_is_enabled() {
    // TODO(EXC-1629): upgrade to more of e2e test with mocking the response
    // from consensus and producing the response to the canister.

    let test_cases = [
        make_ed25519_key("correct_ed25519_key"),
        make_bip340_key("correct_bip340_key"),
    ];

    for key_id in &test_cases {
        // Arrange.
        let own_subnet = subnet_test_id(1);
        let nns_subnet = subnet_test_id(2);
        let nns_canister = canister_test_id(0x10);
        let mut test = ExecutionTestBuilder::new()
            .with_own_subnet_id(own_subnet)
            .with_nns_subnet_id(nns_subnet)
            .with_caller(nns_subnet, nns_canister)
            .with_chain_key(key_id.clone())
            .build();
        let canister_id = test.universal_canister().unwrap();
        // Check that the SubnetCallContextManager is empty.
        assert_eq!(
            test.state()
                .metadata
                .subnet_call_context_manager
                .sign_with_threshold_contexts_count(key_id),
            0
        );

        // Act.
        let method = Method::SignWithSchnorr;
        let run = wasm()
            .call_with_cycles(
                ic00::IC_00,
                method,
                call_args()
                    .other_side(sign_with_threshold_key_payload(method, key_id.clone()))
                    .on_reject(wasm().reject_message().reject()),
                Cycles::from(100_000_000_000_u128),
            )
            .build();
        let (_, ingress_status) = test.ingress_raw(canister_id, "update", run);

        // Assert.
        // Check that the request is accepted and processing.
        assert_eq!(
            ingress_status,
            IngressStatus::Known {
                receiver: canister_id.get(),
                user_id: test.user_id(),
                time: test.time(),
                state: IngressState::Processing,
            }
        );
        // Check that the SubnetCallContextManager contains the request.
        assert_eq!(
            test.state()
                .metadata
                .subnet_call_context_manager
                .sign_with_threshold_contexts_count(key_id),
            1
        );
    }
}

#[test]
fn test_ecdsa_public_key_api_is_enabled() {
    let key_id = make_ecdsa_key("correct_key");
    let own_subnet = subnet_test_id(1);
    let nns_subnet = subnet_test_id(2);
    let nns_canister = canister_test_id(0x10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_nns_subnet_id(nns_subnet)
        .with_caller(nns_subnet, nns_canister)
        .with_chain_key(key_id.clone())
        .build();

    let nonexistent_key_id = into_inner_ecdsa(make_ecdsa_key("nonexistent_key_id"));
    test.inject_call_to_ic00(
        Method::ECDSAPublicKey,
        ic00::ECDSAPublicKeyArgs {
            canister_id: None,
            derivation_path: DerivationPath::default(),
            key_id: nonexistent_key_id.clone(),
        }
        .encode(),
        Cycles::new(0),
    );
    test.inject_call_to_ic00(
        Method::ECDSAPublicKey,
        ic00::ECDSAPublicKeyArgs {
            canister_id: None,
            derivation_path: DerivationPath::default(),
            key_id: into_inner_ecdsa(key_id),
        }
        .encode(),
        Cycles::new(0),
    );
    test.execute_all();

    // Check, that call fails for a key that doesn't exist
    let response = test.xnet_messages()[0].clone();
    assert_eq!(
        get_reject_message(response),
        format!("Subnet {own_subnet} does not hold threshold key ecdsa:{nonexistent_key_id}."),
    );

    let response = test.xnet_messages()[1].clone();
    let RequestOrResponse::Response(response) = response else {
        panic!("expected a response");
    };
    assert_eq!(response.originator, nns_canister);
    assert_eq!(response.respondent, own_subnet.into());
}

#[test]
fn test_schnorr_public_key_api_is_enabled() {
    let test_cases = [
        (
            make_bip340_key("correct_key"),
            make_bip340_key("nonexistent_key_id"),
        ),
        (
            make_ed25519_key("correct_key"),
            make_ed25519_key("nonexistent_key_id"),
        ),
    ];

    for (key_id, nonexistent_key_id) in test_cases {
        let own_subnet = subnet_test_id(1);
        let nns_subnet = subnet_test_id(2);
        let nns_canister = canister_test_id(0x10);
        let mut test = ExecutionTestBuilder::new()
            .with_own_subnet_id(own_subnet)
            .with_nns_subnet_id(nns_subnet)
            .with_caller(nns_subnet, nns_canister)
            .with_chain_key(key_id.clone())
            .build();

        let nonexistent_key_id = into_inner_schnorr(nonexistent_key_id);
        test.inject_call_to_ic00(
            Method::SchnorrPublicKey,
            ic00::SchnorrPublicKeyArgs {
                canister_id: None,
                derivation_path: DerivationPath::default(),
                key_id: nonexistent_key_id.clone(),
            }
            .encode(),
            Cycles::new(0),
        );
        test.inject_call_to_ic00(
            Method::SchnorrPublicKey,
            ic00::SchnorrPublicKeyArgs {
                canister_id: None,
                derivation_path: DerivationPath::default(),
                key_id: into_inner_schnorr(key_id),
            }
            .encode(),
            Cycles::new(0),
        );
        test.execute_all();

        // Check, that call fails for a key that doesn't exist
        let response = test.xnet_messages()[0].clone();
        assert_eq!(
            get_reject_message(response),
            format!(
                "Subnet {own_subnet} does not hold threshold key schnorr:{nonexistent_key_id}."
            ),
        );

        let response = test.xnet_messages()[1].clone();
        let RequestOrResponse::Response(response) = response else {
            panic!("expected a response");
        };
        assert_eq!(response.originator, nns_canister);
        assert_eq!(response.respondent, own_subnet.into());
    }
}

#[test]
fn derivation_path_metrics() {
    let ecdsa_key_id = make_ecdsa_key("correct_key");
    let schnorr_key_id = make_bip340_key("correct_key");
    let own_subnet = subnet_test_id(1);
    let nns_subnet = subnet_test_id(2);
    let nns_canister = canister_test_id(0x10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_nns_subnet_id(nns_subnet)
        .with_caller(nns_subnet, nns_canister)
        .with_chain_key(ecdsa_key_id.clone())
        .with_chain_key(schnorr_key_id.clone())
        .build();

    let path = |elements: Vec<Vec<u8>>| {
        DerivationPath::new(
            elements
                .into_iter()
                .map(serde_bytes::ByteBuf::from)
                .collect(),
        )
    };

    // `ecdsa_public_key`: one call with 3 elements of 1 + 29 + 32 = 62 bytes
    // and one call with 2 elements of 0 + 10 = 10 bytes.
    for derivation_path in [
        path(vec![vec![1], vec![2; 29], vec![3; 32]]),
        path(vec![vec![], vec![4; 10]]),
    ] {
        test.inject_call_to_ic00(
            Method::ECDSAPublicKey,
            ic00::ECDSAPublicKeyArgs {
                canister_id: None,
                derivation_path,
                key_id: into_inner_ecdsa(ecdsa_key_id.clone()),
            }
            .encode(),
            Cycles::new(0),
        );
    }
    // `schnorr_public_key`: one call with an empty derivation path.
    test.inject_call_to_ic00(
        Method::SchnorrPublicKey,
        ic00::SchnorrPublicKeyArgs {
            canister_id: None,
            derivation_path: DerivationPath::default(),
            key_id: into_inner_schnorr(schnorr_key_id.clone()),
        }
        .encode(),
        Cycles::new(0),
    );
    // `sign_with_ecdsa`: one call with 1 element of 5 bytes.
    test.inject_call_to_ic00(
        Method::SignWithECDSA,
        ic00::SignWithECDSAArgs {
            message_hash: [1; 32],
            derivation_path: path(vec![vec![5; 5]]),
            key_id: into_inner_ecdsa(ecdsa_key_id.clone()),
        }
        .encode(),
        Cycles::new(0),
    );
    // `sign_with_schnorr`: one call with 3 elements of 0 + 7 + 3 = 10 bytes.
    test.inject_call_to_ic00(
        Method::SignWithSchnorr,
        ic00::SignWithSchnorrArgs {
            message: vec![6; 32],
            derivation_path: path(vec![vec![], vec![7; 7], vec![8; 3]]),
            key_id: into_inner_schnorr(schnorr_key_id),
            aux: None,
        }
        .encode(),
        Cycles::new(0),
    );
    // Calls for a key that the subnet does not hold are rejected before
    // the derivation and thus not observed.
    test.inject_call_to_ic00(
        Method::SchnorrPublicKey,
        ic00::SchnorrPublicKeyArgs {
            canister_id: None,
            derivation_path: path(vec![vec![9; 100]]),
            key_id: into_inner_schnorr(make_bip340_key("nonexistent_key_id")),
        }
        .encode(),
        Cycles::new(0),
    );
    test.inject_call_to_ic00(
        Method::SignWithECDSA,
        ic00::SignWithECDSAArgs {
            message_hash: [1; 32],
            derivation_path: path(vec![vec![9; 100]]),
            key_id: into_inner_ecdsa(make_ecdsa_key("nonexistent_key_id")),
        }
        .encode(),
        Cycles::new(0),
    );
    test.execute_all();
    // The public key calls and the calls for a nonexistent key are answered immediately
    // while the signing calls are still processing (i.e., they were not rejected).
    assert_eq!(test.xnet_messages().len(), 5);
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .sign_with_threshold_contexts_count(&ecdsa_key_id),
        1
    );

    let expected = |stats: [(&str, u64, f64); 4]| {
        let labels = stats.map(|(method_name, _, _)| [("method_name", method_name)]);
        let entries: Vec<_> = labels
            .iter()
            .zip(stats)
            .map(|(labels, (_, count, sum))| (&labels[..], HistogramStats { count, sum }))
            .collect();
        metric_vec(&entries)
    };
    assert_eq!(
        fetch_histogram_vec_stats(
            test.metrics_registry(),
            "execution_threshold_derivation_path_length"
        ),
        expected([
            ("ic00_ecdsa_public_key", 2, 5.0),
            ("ic00_schnorr_public_key", 1, 0.0),
            ("ic00_sign_with_ecdsa", 1, 1.0),
            ("ic00_sign_with_schnorr", 1, 3.0),
        ])
    );
    assert_eq!(
        fetch_histogram_vec_stats(
            test.metrics_registry(),
            "execution_threshold_derivation_path_bytes"
        ),
        expected([
            ("ic00_ecdsa_public_key", 2, 72.0),
            ("ic00_schnorr_public_key", 1, 0.0),
            ("ic00_sign_with_ecdsa", 1, 5.0),
            ("ic00_sign_with_schnorr", 1, 10.0),
        ])
    );
    assert_eq!(
        fetch_histogram_stats(
            test.metrics_registry(),
            "execution_sign_with_schnorr_message_bytes"
        ),
        Some(HistogramStats {
            count: 1,
            sum: 32.0
        })
    );
}

#[test]
fn vetkd_context_metrics() {
    let key_id = make_vetkd_key("correct_key");
    let own_subnet = subnet_test_id(1);
    let nns_subnet = subnet_test_id(2);
    let nns_canister = canister_test_id(0x10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_nns_subnet_id(nns_subnet)
        .with_caller(nns_subnet, nns_canister)
        .with_chain_key(key_id.clone())
        .build();

    // `vetkd_public_key`: two calls with contexts of 0 + 32 = 32 bytes.
    for context in [vec![], vec![1; 32]] {
        test.inject_call_to_ic00(
            Method::VetKdPublicKey,
            ic00::VetKdPublicKeyArgs {
                canister_id: None,
                context,
                key_id: into_inner_vetkd(key_id.clone()),
            }
            .encode(),
            Cycles::new(0),
        );
    }
    // `vetkd_derive_key`: one call with a context of 20 bytes and an input of 50 bytes.
    let mut derive_key_args = ic00::VetKdDeriveKeyArgs::decode(&sign_with_threshold_key_payload(
        Method::VetKdDeriveKey,
        key_id.clone(),
    ))
    .unwrap();
    derive_key_args.context = vec![2; 20];
    derive_key_args.input = vec![4; 50];
    test.inject_call_to_ic00(
        Method::VetKdDeriveKey,
        derive_key_args.encode(),
        Cycles::new(0),
    );
    // Calls for a key that the subnet does not hold are rejected before
    // the derivation and thus not observed.
    test.inject_call_to_ic00(
        Method::VetKdPublicKey,
        ic00::VetKdPublicKeyArgs {
            canister_id: None,
            context: vec![3; 100],
            key_id: into_inner_vetkd(make_vetkd_key("nonexistent_key_id")),
        }
        .encode(),
        Cycles::new(0),
    );
    test.execute_all();
    // The public key calls and the call for a nonexistent key are answered immediately
    // while the `vetkd_derive_key` call is still processing (i.e., it was not rejected).
    assert_eq!(test.xnet_messages().len(), 3);
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .sign_with_threshold_contexts_count(&key_id),
        1
    );

    assert_eq!(
        fetch_histogram_vec_stats(test.metrics_registry(), "execution_vetkd_context_bytes"),
        metric_vec(&[
            (
                &[("method_name", "ic00_vetkd_public_key")],
                HistogramStats {
                    count: 2,
                    sum: 32.0
                },
            ),
            (
                &[("method_name", "ic00_vetkd_derive_key")],
                HistogramStats {
                    count: 1,
                    sum: 20.0
                },
            ),
        ])
    );
    assert_eq!(
        fetch_histogram_stats(
            test.metrics_registry(),
            "execution_vetkd_derive_key_input_bytes"
        ),
        Some(HistogramStats {
            count: 1,
            sum: 50.0
        })
    );
}

#[test]
fn test_vetkd_public_key_api_is_enabled() {
    let key_id = make_vetkd_key("correct_key");
    let own_subnet = subnet_test_id(1);
    let nns_subnet = subnet_test_id(2);
    let nns_canister = canister_test_id(0x10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_nns_subnet_id(nns_subnet)
        .with_caller(nns_subnet, nns_canister)
        .with_chain_key(key_id.clone())
        .build();

    let nonexistent_key_id = into_inner_vetkd(make_vetkd_key("nonexistent_key_id"));
    test.inject_call_to_ic00(
        Method::VetKdPublicKey,
        ic00::VetKdPublicKeyArgs {
            canister_id: None,
            context: vec![],
            key_id: nonexistent_key_id.clone(),
        }
        .encode(),
        Cycles::new(0),
    );
    test.inject_call_to_ic00(
        Method::VetKdPublicKey,
        ic00::VetKdPublicKeyArgs {
            canister_id: None,
            context: vec![],
            key_id: into_inner_vetkd(key_id),
        }
        .encode(),
        Cycles::new(0),
    );
    test.execute_all();

    // Check, that call fails for a key that doesn't exist
    let response = test.xnet_messages()[0].clone();
    assert_eq!(
        get_reject_message(response),
        format!("Subnet {own_subnet} does not hold threshold key vetkd:{nonexistent_key_id}."),
    );

    let response = test.xnet_messages()[1].clone();
    let RequestOrResponse::Response(response) = response else {
        panic!("expected a response");
    };
    assert_eq!(response.originator, nns_canister);
    assert_eq!(response.respondent, own_subnet.into());
}

#[test]
fn test_vetkd_derive_key_api_is_disabled_without_key() {
    let own_subnet = subnet_test_id(1);
    let nns_subnet = subnet_test_id(2);
    let nns_canister = canister_test_id(0x10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_nns_subnet_id(nns_subnet)
        .with_caller(nns_subnet, nns_canister)
        .build();
    let method = Method::VetKdDeriveKey;
    test.inject_call_to_ic00(
        method,
        sign_with_threshold_key_payload(method, make_vetkd_key("some_key")),
        Cycles::new(0),
    );
    test.execute_all();
    let response = test.xnet_messages()[0].clone();
    assert_eq!(
        get_reject_message(response),
        "Subnet yndj2-3ybaa-aaaaa-aaaap-yai does not hold threshold key vetkd:Bls12_381_G2:some_key.",
    )
}

#[test]
fn test_vetkd_derive_key_rejects_invalid_transport_keys() {
    let key_id = make_vetkd_key("some_key");
    let own_subnet = subnet_test_id(1);
    let nns_subnet = subnet_test_id(2);
    let nns_canister = canister_test_id(0x10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_nns_subnet_id(nns_subnet)
        .with_caller(nns_subnet, nns_canister)
        .with_chain_key(key_id.clone())
        .build();
    let method = Method::VetKdDeriveKey;
    let args = ic00::VetKdDeriveKeyArgs {
        input: vec![],
        // invalid transport key
        transport_public_key: [1; 48],
        context: vec![],
        key_id: into_inner_vetkd(key_id),
    };
    test.inject_call_to_ic00(method, args.encode(), Cycles::new(0));
    test.execute_all();
    let response = test.xnet_messages()[0].clone();
    assert_eq!(
        get_reject_message(response),
        "The provided transport public key is invalid.",
    )
}

#[test]
fn test_vetkd_derive_key_api_is_enabled() {
    // Arrange.
    let key_id = make_vetkd_key("some_key");
    let own_subnet = subnet_test_id(1);
    let nns_subnet = subnet_test_id(2);
    let nns_canister = canister_test_id(0x10);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_nns_subnet_id(nns_subnet)
        .with_caller(nns_subnet, nns_canister)
        .with_chain_key(key_id.clone())
        .build();
    let canister_id = test.universal_canister().unwrap();
    // Check that the SubnetCallContextManager is empty.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .sign_with_threshold_contexts_count(&key_id),
        0
    );

    // Act.
    let method = Method::VetKdDeriveKey;
    let run = wasm()
        .call_with_cycles(
            ic00::IC_00,
            method,
            call_args()
                .other_side(sign_with_threshold_key_payload(method, key_id.clone()))
                .on_reject(wasm().reject_message().reject()),
            Cycles::from(100_000_000_000_u128),
        )
        .build();
    let (_, ingress_status) = test.ingress_raw(canister_id, "update", run);

    // Assert.
    // Check that the request is accepted and processing.
    assert_eq!(
        ingress_status,
        IngressStatus::Known {
            receiver: canister_id.get(),
            user_id: test.user_id(),
            time: test.time(),
            state: IngressState::Processing,
        }
    );
    // Check that the SubnetCallContextManager contains the request.
    assert_eq!(
        test.state()
            .metadata
            .subnet_call_context_manager
            .sign_with_threshold_contexts_count(&key_id),
        1
    );
}

#[test]
fn reshare_chain_key_api_is_disabled() {
    let own_subnet = subnet_test_id(1);
    let nns_subnet = subnet_test_id(2);
    let nns_canister = canister_test_id(0x10);
    let nodes = vec![node_test_id(1), node_test_id(2)].into_iter().collect();
    let registry_version = RegistryVersion::from(100);
    let mut test = ExecutionTestBuilder::new()
        .with_own_subnet_id(own_subnet)
        .with_nns_subnet_id(nns_subnet)
        .with_caller(nns_subnet, nns_canister)
        .build();
    let method = Method::ReshareChainKey;
    let key = make_vetkd_key("some_key");
    test.inject_call_to_ic00(
        method,
        ic00::ReshareChainKeyArgs::new(key.clone(), nns_subnet, nodes, registry_version).encode(),
        Cycles::new(0),
    );
    test.execute_all();
    let response = test.xnet_messages()[0].clone();
    assert_eq!(
        get_reject_message(response),
        format!("Subnet {own_subnet} does not hold threshold key {key}."),
    )
}

#[test]
fn cannot_accept_cycles_after_replying() {
    let mut test = ExecutionTestBuilder::new()
        .with_manual_execution()
        .with_subnet_type(SubnetType::System)
        .build();
    let initial_cycles = Cycles::new(1_000_000_000_000);
    let a_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let b_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let c_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let d_id = test.universal_canister_with_cycles(initial_cycles).unwrap();
    let transferred_cycles = Cycles::from(1_000_000_u128);

    // Canister C and D simply reply with the payload they were called with.
    let c_callback = wasm().message_payload().append_and_reply().build();
    let d_callback = wasm().message_payload().append_and_reply().build();

    // Canister B accepts half of the cycles when receiving a call, then calls C and D,
    // then replies to A and finally tries to accept the remaining cycles after replying.
    // It should not be able to accept any more cycles after replying.
    let b_callback = wasm()
        .accept_cycles(transferred_cycles / 2_u64)
        .message_payload()
        .append_and_reply()
        .call_simple(
            c_id,
            "update",
            call_args()
                .other_side(c_callback)
                .on_reply(wasm().accept_cycles(transferred_cycles / 2_u64).build()),
        )
        .call_simple(d_id, "update", call_args().other_side(d_callback))
        .build();

    let a_payload = wasm()
        .call_with_cycles(
            b_id,
            "update",
            call_args()
                .other_side(b_callback)
                .on_reply(wasm().msg_cycles_refunded().reply_int64().build()),
            transferred_cycles,
        )
        .build();

    let _ = test.ingress_raw(a_id, "update", a_payload);

    test.execute_message(a_id);
    test.induct_messages();
    test.execute_message(b_id);
    test.induct_messages();
    // B replied to A and called C and D.
    test.execute_message(a_id);
    test.execute_message(c_id);
    test.induct_messages();
    // C replied to B, try to accept more cycles. Should not be able to.
    test.execute_message(b_id);

    // Execute remaining messages.
    test.execute_all();

    // Canister A loses `transferred_cycles / 2` since B accepted half of them before replying.
    // The remaining was refunded as part of the reply delivered to A.
    assert_eq!(
        test.canister_state(a_id).system_state.balance(),
        initial_cycles - (transferred_cycles / 2_u64)
    );

    // Canister B gets half of transferred_cycles that it accepted before replying.
    assert_eq!(
        test.canister_state(b_id).system_state.balance(),
        initial_cycles + (transferred_cycles / 2_u64)
    );
}

#[test]
fn get_dynamic_signature_queue_size_vetkd_returns_registry_max() {
    // Keys that don't use pre-signatures (e.g. VetKd) get the registry max queue size.
    let key_id = make_vetkd_key("vetkd_key");
    let stashes: BTreeMap<IDkgMasterPublicKeyId, PreSignatureStash> = BTreeMap::new();
    assert_eq!(
        super::get_dynamic_signature_queue_size(&stashes, 50, &key_id),
        50
    );
    assert_eq!(
        super::get_dynamic_signature_queue_size(&stashes, 200, &key_id),
        200
    );
}

#[test]
fn get_dynamic_signature_queue_size_idkg_empty_stash_returns_min_of_registry_and_cap() {
    // Ecdsa/Schnorr key with no stash: queue size is min(registry, MAX_PAIRED_PRE_SIGNATURES).
    let key_id = make_ecdsa_key("ecdsa_test_key");
    let stashes: BTreeMap<IDkgMasterPublicKeyId, PreSignatureStash> = BTreeMap::new();

    // Registry < constant → result is registry limit.
    let max_queue_size_registry = MAX_PAIRED_PRE_SIGNATURES as u32 - 50;
    assert_eq!(
        super::get_dynamic_signature_queue_size(&stashes, max_queue_size_registry, &key_id),
        max_queue_size_registry as usize
    );
    // Registry > contant → result is the constant (capped).
    let max_queue_size_registry = MAX_PAIRED_PRE_SIGNATURES as u32 + 50;
    assert_eq!(
        super::get_dynamic_signature_queue_size(&stashes, max_queue_size_registry, &key_id),
        MAX_PAIRED_PRE_SIGNATURES
    );
}

/// Efficiently creates a pre-signature stash of the given size, for testing.
/// All pre-signatures are identical, but this is fine for our purposes.
fn make_pre_signature_stash(key_id: &IDkgMasterPublicKeyId, size: u64) -> PreSignatureStash {
    let pre_signature = pre_signature_for_tests(key_id);
    PreSignatureStash {
        key_transcript: Arc::new(key_transcript_for_tests(key_id)),
        pre_signatures: BTreeMap::from_iter(
            (0..size).map(|i| (PreSigId(i), pre_signature.clone())),
        ),
    }
}

#[test]
fn get_dynamic_signature_queue_size_idkg_stash_size_within_range() {
    // Stash size in [max_queue_size, MAX_PAIRED_PRE_SIGNATURES] is returned as-is.
    let ecdsa_key_id = IDkgMasterPublicKeyId::try_from(make_ecdsa_key("ecdsa_stash_test")).unwrap();
    let key_id = ecdsa_key_id.inner();
    let pre_signature_count = 30;
    let stash = make_pre_signature_stash(&ecdsa_key_id, pre_signature_count);
    let stashes = BTreeMap::from([(ecdsa_key_id.clone(), stash)]);

    // Registry 20, stash 30 → max_queue_size=20, result = clamp(30, 20, 100) = 30.
    assert_eq!(
        super::get_dynamic_signature_queue_size(&stashes, 20, key_id),
        pre_signature_count as usize
    );
}

#[test]
fn get_dynamic_signature_queue_size_idkg_stash_size_capped_at_max_paired() {
    // Stash size > MAX_PAIRED_PRE_SIGNATURES is capped.
    let ecdsa_key_id =
        IDkgMasterPublicKeyId::try_from(make_ecdsa_key("ecdsa_large_stash")).unwrap();
    let key_id = ecdsa_key_id.inner();
    let stash = make_pre_signature_stash(&ecdsa_key_id, MAX_PAIRED_PRE_SIGNATURES as u64 + 3);
    let stashes = BTreeMap::from([(ecdsa_key_id.clone(), stash)]);
    assert_eq!(
        super::get_dynamic_signature_queue_size(&stashes, 20, key_id),
        MAX_PAIRED_PRE_SIGNATURES
    );
}

#[test]
fn get_dynamic_signature_queue_size_idkg_stash_below_floor_returns_floor() {
    // Stash size < max_queue_size → result is max_queue_size (floor).
    let ecdsa_key_id =
        IDkgMasterPublicKeyId::try_from(make_ecdsa_key("ecdsa_small_stash")).unwrap();
    let key_id = ecdsa_key_id.inner();
    let stash = make_pre_signature_stash(&ecdsa_key_id, 5);
    let stashes = BTreeMap::from([(ecdsa_key_id.clone(), stash)]);

    // Registry 50, stash 5 → max_queue_size=50, result = clamp(5, 50, 100) = 50.
    assert_eq!(
        super::get_dynamic_signature_queue_size(&stashes, 50, key_id),
        50
    );
}

/// Runbook:
/// - The proxy canister makes a `stop_canister` call to stop `canister_id` attaching 1T cycles to the call.
/// - The total cycles balance of the proxy canister and `canister_id` must not increase and can only decrease by at most 1B cycles.
///
/// Returns the result of the `stop_canister` call as reported by the proxy canister (universal canister forwarding the call to the mgmt canister).
fn stop_canister_refunds_cycles(
    test: &mut ExecutionTest,
    proxy: CanisterId,
    canister_id: CanisterId,
) -> Result<WasmResult, UserError> {
    let cycles = |test: &mut ExecutionTest| {
        test.canister_state(proxy).system_state.balance()
            + test.canister_state(canister_id).system_state.balance()
    };
    let cycles_before = cycles(test);

    let canister_id_record: CanisterIdRecord = canister_id.into();
    let ingress_id = test
        .ingress_raw(
            proxy,
            "update",
            wasm()
                .call_with_cycles(
                    CanisterId::ic_00(),
                    "stop_canister",
                    call_args().other_side(Encode!(&canister_id_record).unwrap()),
                    Cycles::new(1_000_000_000_000),
                )
                .build(),
        )
        .0;
    test.process_stopping_canisters();
    test.execute_all();

    let cycles_after = cycles(test);
    assert_le!(cycles_after, cycles_before);
    assert_le!(cycles_before, cycles_after + Cycles::new(1_000_000_000));

    check_ingress_status(test.ingress_status(&ingress_id))
}

#[test]
fn stopping_running_canister_refunds_cycles() {
    let mut test = ExecutionTestBuilder::new().build();

    let proxy = test.universal_canister().unwrap();
    let canister_id = test.universal_canister().unwrap();

    assert_eq!(
        test.canister_state(canister_id).system_state.status(),
        CanisterStatusType::Running
    );
    test.set_controller(canister_id, proxy.get()).unwrap();
    let res = stop_canister_refunds_cycles(&mut test, proxy, canister_id);
    let _ = get_reply(res);
}

#[test]
fn stopping_stopping_canister_refunds_cycles() {
    let mut test = ExecutionTestBuilder::new().build();

    let proxy = test.universal_canister().unwrap();
    let canister_id = test.universal_canister().unwrap();

    test.stop_canister(canister_id);

    assert_eq!(
        test.canister_state(canister_id).system_state.status(),
        CanisterStatusType::Stopping
    );
    test.set_controller(canister_id, proxy.get()).unwrap();
    let res = stop_canister_refunds_cycles(&mut test, proxy, canister_id);
    let _ = get_reply(res);
}

#[test]
fn stopping_stopped_canister_refunds_cycles() {
    let mut test = ExecutionTestBuilder::new().build();

    let proxy = test.universal_canister().unwrap();
    let canister_id = test.universal_canister().unwrap();

    test.stop_canister(canister_id);
    test.process_stopping_canisters();

    assert_eq!(
        test.canister_state(canister_id).system_state.status(),
        CanisterStatusType::Stopped
    );
    test.set_controller(canister_id, proxy.get()).unwrap();
    let res = stop_canister_refunds_cycles(&mut test, proxy, canister_id);
    let _ = get_reply(res);
}

#[test]
fn stopping_canister_not_controlled_by_caller_refunds_cycles() {
    let mut test = ExecutionTestBuilder::new().build();

    let proxy = test.universal_canister().unwrap();
    let canister_id = test.universal_canister().unwrap();

    assert_eq!(
        test.canister_state(canister_id).system_state.status(),
        CanisterStatusType::Running
    );
    let res = stop_canister_refunds_cycles(&mut test, proxy, canister_id);
    let _ = get_reject(res);
}

// `list_canisters` can only be called via an inter-canister call; an ingress
// message is rejected by the ingress filter before execution, since
// `list_canisters` is not among the ic00 methods allowed via ingress, even if
// the caller is a subnet admin.
#[test]
fn list_canisters_via_ingress_fails_at_ingress_filter() {
    let admin = user_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_cost_schedule(CanisterCyclesCostSchedule::Free)
        .with_subnet_admins(vec![admin.get()])
        .build();
    test.set_user_id(admin);

    let result =
        test.should_accept_ingress_message(IC_00, Method::ListCanisters, EmptyBlob.encode());
    assert_eq!(
        result,
        Err(UserError::new(
            ErrorCode::CanisterRejectedMessage,
            "ic00 method list_canisters can not be called via ingress messages"
        ))
    );
}

// Even if an ingress message reaches `execute_subnet_message`, `list_canisters`
// is still rejected: it can only be called via an inter-canister call, even by
// a subnet admin.
#[test]
fn list_canisters_via_ingress_fails_at_execution() {
    let admin = user_test_id(1);
    let mut test = ExecutionTestBuilder::new()
        .with_cost_schedule(CanisterCyclesCostSchedule::Free)
        .with_subnet_admins(vec![admin.get()])
        .build();
    test.set_user_id(admin);

    let err = test
        .subnet_message(Method::ListCanisters, EmptyBlob.encode())
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::CanisterContractViolation);
    assert!(
        err.description()
            .contains("list_canisters cannot be called by a user")
    );
}

/// Snapshot of the cycles and instruction counters of a canister that are needed
/// to check the accounting of a paused execution that fails to resume.
#[derive(Clone, Copy)]
struct ExecutionAccounting {
    /// The counter metric is used because it only records the cycles consumed
    /// for instructions when the prepaid execution cycles are refunded at the
    /// end of a message execution: unlike the gauge metric, which is bumped
    /// already by the prepayment, it thus does not depend on whether the
    /// snapshot is taken before or after the prepayment.
    consumed_cycles: NominalCycles,
    /// The instructions executed by all the slices of the canister, including
    /// slices of an execution that was paused and did not finish (yet).
    executed_instructions: NumInstructions,
}

impl ExecutionAccounting {
    fn take(test: &ExecutionTest, canister_id: CanisterId) -> Self {
        Self {
            consumed_cycles: test
                .canister_state(canister_id)
                .system_state
                .canister_metrics()
                .consumed_cycles_by_use_cases_monotonic()
                .get(&CyclesUseCase::Instructions)
                .cloned()
                .unwrap_or_default(),
            executed_instructions: test.canister_executed_instructions(canister_id),
        }
    }
}

/// Executes the first slice of the next execution of the given canister, which
/// must pause, then decreases the cycles balance of that canister and resumes
/// the execution, which must fail.
///
/// Asserts that the canister is charged for exactly the instructions that the
/// slices of the failed execution had executed.
fn paused_execution_fails_to_resume_after_cycles_decrease(
    test: &mut ExecutionTest,
    canister_id: CanisterId,
) {
    let before = ExecutionAccounting::take(test, canister_id);

    test.execute_slice(canister_id);
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::ContinueLong,
    );

    test.canister_state_mut(canister_id)
        .system_state
        .remove_cycles(Cycles::new(1));

    test.execute_slice(canister_id);
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None,
    );

    let after = ExecutionAccounting::take(test, canister_id);

    // The cycles consumed for instructions, which the execution derives from the
    // instructions it reports as used, match the cost of the instructions
    // executed by the slices: resuming failed before resuming the Wasm
    // execution, so no further instructions were executed after the last pause.
    let executed_instructions = after.executed_instructions - before.executed_instructions;
    let expected_cost = test
        .cycles_account_manager()
        .execution_cost(
            executed_instructions,
            test.get_own_subnet_cycles_config(),
            WasmExecutionMode::Wasm32,
        )
        .nominal();
    assert_eq!(
        after.consumed_cycles - before.consumed_cycles,
        expected_cost
    );
}

/// A canister that is about to start a long-running execution: the first slice
/// of that execution exceeds the slice instruction limit and hence pauses.
///
/// Shared by the tests that decrease and increase the cycles balance of the
/// canister while its execution is paused.
struct LongRunningExecution {
    test: ExecutionTest,
    /// The canister whose long-running execution pauses.
    canister_id: CanisterId,
    /// The ingress message whose status reflects the outcome of the long-running
    /// execution; `None` for canister tasks, which have no ingress status.
    ingress_id: Option<MessageId>,
}

/// Sets up a long-running update call, or a long-running replicated query if
/// `replicated_query` is set.
fn long_running_call(replicated_query: bool) -> LongRunningExecution {
    let mut test = ExecutionTestBuilder::new()
        .with_instruction_limit(1_000_000)
        .with_slice_instruction_limit(200_000)
        .with_manual_execution()
        .build();

    let a_id = test.universal_canister().unwrap();

    let a = wasm()
        .instruction_counter_is_at_least(200_000)
        .message_payload()
        .append_and_reply()
        .build();

    let method = if replicated_query { "query" } else { "update" };
    let (ingress_id, _) = test.ingress_raw(a_id, method, a);

    LongRunningExecution {
        test,
        canister_id: a_id,
        ingress_id: Some(ingress_id),
    }
}

/// Sets up a long-running response callback, or a long-running cleanup callback
/// if `cleanup` is set. In the latter case the response callback traps, so that
/// the long-running callback is the cleanup one.
fn long_running_callback(cleanup: bool) -> LongRunningExecution {
    let mut test = ExecutionTestBuilder::new()
        .with_instruction_limit(100_000_000)
        .with_slice_instruction_limit(1_000_000)
        .with_manual_execution()
        .build();

    let a_id = test.universal_canister().unwrap();
    let b_id = test.universal_canister().unwrap();

    let b = wasm().message_payload().append_and_reply().build();

    let long_execution = wasm()
        .instruction_counter_is_at_least(1_000_000)
        .message_payload()
        .append_and_reply()
        .build();
    let call_args = if cleanup {
        call_args()
            .other_side(b)
            .on_reply(wasm().trap())
            .on_cleanup(long_execution)
    } else {
        call_args().other_side(b).on_reply(long_execution)
    };
    let a = wasm().call_simple(b_id, "update", call_args).build();

    let (ingress_id, _) = test.ingress_raw(a_id, "update", a);

    // Canister A calls canister B, which replies.
    test.execute_message(a_id);
    test.induct_messages();
    test.execute_message(b_id);
    test.induct_messages();

    LongRunningExecution {
        test,
        canister_id: a_id,
        ingress_id: Some(ingress_id),
    }
}

/// Sets up a long-running canister task: the heartbeat. It grows the stable
/// memory before the execution is paused, so that its state changes can be
/// checked to be either dropped or kept, depending on whether resuming the
/// execution fails or succeeds.
fn long_running_heartbeat() -> LongRunningExecution {
    let mut test = ExecutionTestBuilder::new()
        .with_instruction_limit(100_000_000)
        .with_slice_instruction_limit(1_000_000)
        .with_manual_execution()
        .build();

    let canister_id = test.universal_canister().unwrap();
    let (ingress_id, _) = test.ingress_raw(
        canister_id,
        "update",
        wasm()
            .set_heartbeat(
                wasm()
                    .stable_grow(1)
                    .instruction_counter_is_at_least(1_000_000)
                    .build(),
            )
            .reply()
            .build(),
    );
    test.execute_message(canister_id);
    check_ingress_status(test.ingress_status(&ingress_id)).unwrap();

    test.canister_state_mut(canister_id)
        .system_state
        .task_queue
        .enqueue(ExecutionTask::Heartbeat);

    LongRunningExecution {
        test,
        canister_id,
        ingress_id: None,
    }
}

/// Every kind of paused execution re-creates its helper from the current clean
/// canister state when it is resumed, so it relies on the cycles balance of that
/// state not decreasing while the execution is paused. This test covers all of
/// them: update calls, replicated queries, response callbacks, cleanup
/// callbacks, and canister tasks (heartbeat). The `install_code` case is covered
/// by `dts_install_code_resume_fails_due_to_cycles_decrease`.
#[test]
fn dts_resume_fails_due_to_cycles_decrease() {
    // 1. Update calls and replicated queries.
    for replicated_query in [false, true] {
        let LongRunningExecution {
            mut test,
            canister_id,
            ingress_id,
        } = long_running_call(replicated_query);

        paused_execution_fails_to_resume_after_cycles_decrease(&mut test, canister_id);

        let err = check_ingress_status(test.ingress_status(&ingress_id.unwrap())).unwrap_err();
        let message = if replicated_query {
            "a replicated query"
        } else {
            "an update call"
        };
        err.assert_contains(
            ErrorCode::CanisterWasmEngineError,
            &format!(
                "Error from Canister {canister_id}: Canister encountered a Wasm engine error: \
                 Failed to apply system changes: Mismatch in cycles \
                 balance when resuming {message}"
            ),
        );
    }

    // 2. Response and cleanup callbacks.
    for cleanup in [false, true] {
        let LongRunningExecution {
            mut test,
            canister_id,
            ingress_id,
        } = long_running_callback(cleanup);

        paused_execution_fails_to_resume_after_cycles_decrease(&mut test, canister_id);

        let err = check_ingress_status(test.ingress_status(&ingress_id.unwrap())).unwrap_err();
        let code = if cleanup {
            // The error of the trapping response callback takes precedence.
            ErrorCode::CanisterCalledTrap
        } else {
            ErrorCode::CanisterWasmEngineError
        };
        assert_eq!(err.code(), code);
        assert!(
            err.description().contains(
                "Failed to apply system changes: Mismatch in cycles \
                 balance when resuming a response call"
            ),
            "unexpected error: {err}"
        );
    }

    // 3. Canister tasks, e.g. the heartbeat.
    {
        let LongRunningExecution {
            mut test,
            canister_id,
            ..
        } = long_running_heartbeat();
        let stable_memory_size = test.execution_state(canister_id).stable_memory.size;

        paused_execution_fails_to_resume_after_cycles_decrease(&mut test, canister_id);

        // A canister task has no ingress status and the failure is not recorded
        // in the canister log, but the state changes of the heartbeat must have
        // been dropped along with the failed execution.
        assert_eq!(
            test.execution_state(canister_id).stable_memory.size,
            stable_memory_size
        );
    }
}

/// The cycles added to the cycles balance of a canister while its execution is
/// paused.
const CYCLES_ADDED_WHILE_PAUSED: Cycles = Cycles::new(1_234_567_890);

/// Executes the first slice of the next execution of the given canister, which
/// must pause, then adds `CYCLES_ADDED_WHILE_PAUSED` to the cycles balance of
/// that canister if `add_cycles` is set, and finally executes all the remaining
/// slices of that execution.
///
/// Asserts that resuming the paused execution did not fail: a failed resume
/// aborts the paused Wasm execution without executing any further instructions,
/// so the instructions executed by the remaining slices witness that the Wasm
/// execution was resumed.
///
/// Returns the cycles balance of the canister after the execution has finished.
fn paused_execution_resumes_after_cycles_increase(
    test: &mut ExecutionTest,
    canister_id: CanisterId,
    add_cycles: bool,
) -> Cycles {
    test.execute_slice(canister_id);
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::ContinueLong,
    );
    let executed_instructions_when_paused = test.canister_executed_instructions(canister_id);

    if add_cycles {
        test.canister_state_mut(canister_id)
            .system_state
            .add_cycles(CYCLES_ADDED_WHILE_PAUSED);
    }

    while test.canister_state(canister_id).next_execution() == NextExecution::ContinueLong {
        test.execute_slice(canister_id);
    }
    assert_eq!(
        test.canister_state(canister_id).next_execution(),
        NextExecution::None,
    );
    assert_gt!(
        test.canister_executed_instructions(canister_id),
        executed_instructions_when_paused
    );

    test.canister_state(canister_id).system_state.balance()
}

/// Counterpart of `dts_resume_fails_due_to_cycles_decrease`: while resuming a
/// paused execution fails if the cycles balance of the canister decreased in the
/// meantime, an increase of that balance is tolerated and the additional cycles
/// are not lost when the execution completes. This test covers the same kinds of
/// paused executions; the `install_code` case is covered by
/// `dts_install_code_resume_succeeds_after_cycles_increase`.
///
/// Every scenario is executed twice, once without adding any cycles and once
/// with adding `CYCLES_ADDED_WHILE_PAUSED` while the execution is paused. The
/// two runs are identical otherwise, so the final cycles balances must differ by
/// exactly the added cycles.
#[test]
fn dts_resume_succeeds_after_cycles_increase() {
    // 1. Update calls and replicated queries.
    for replicated_query in [false, true] {
        let mut balances = vec![];
        for add_cycles in [false, true] {
            let LongRunningExecution {
                mut test,
                canister_id,
                ingress_id,
            } = long_running_call(replicated_query);

            balances.push(paused_execution_resumes_after_cycles_increase(
                &mut test,
                canister_id,
                add_cycles,
            ));

            // The execution completed successfully.
            let result = check_ingress_status(test.ingress_status(&ingress_id.unwrap())).unwrap();
            assert_matches!(result, WasmResult::Reply(_));
        }
        assert_eq!(balances[1], balances[0] + CYCLES_ADDED_WHILE_PAUSED);
    }

    // 2. Response and cleanup callbacks.
    for cleanup in [false, true] {
        let mut balances = vec![];
        for add_cycles in [false, true] {
            let LongRunningExecution {
                mut test,
                canister_id,
                ingress_id,
            } = long_running_callback(cleanup);

            balances.push(paused_execution_resumes_after_cycles_increase(
                &mut test,
                canister_id,
                add_cycles,
            ));

            let status = check_ingress_status(test.ingress_status(&ingress_id.unwrap()));
            if cleanup {
                // The response callback traps, but the cleanup callback resumed
                // and completed successfully.
                let err = status.unwrap_err();
                assert_eq!(err.code(), ErrorCode::CanisterCalledTrap);
            } else {
                assert_matches!(status.unwrap(), WasmResult::Reply(_));
            }
        }
        assert_eq!(balances[1], balances[0] + CYCLES_ADDED_WHILE_PAUSED);
    }

    // 3. Canister tasks, e.g. the heartbeat.
    {
        let mut balances = vec![];
        for add_cycles in [false, true] {
            let LongRunningExecution {
                mut test,
                canister_id,
                ..
            } = long_running_heartbeat();
            let stable_memory_size = test.execution_state(canister_id).stable_memory.size;

            balances.push(paused_execution_resumes_after_cycles_increase(
                &mut test,
                canister_id,
                add_cycles,
            ));

            // A canister task has no ingress status, but the state changes of
            // the heartbeat must have been kept.
            assert_gt!(
                test.execution_state(canister_id).stable_memory.size,
                stable_memory_size
            );
        }
        assert_eq!(balances[1], balances[0] + CYCLES_ADDED_WHILE_PAUSED);
    }
}
