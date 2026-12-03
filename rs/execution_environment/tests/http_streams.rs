//! Tests of the HTTP stream methods of the management canister and of how
//! execution applies the updates that answer stream slots.
use ic_config::{
    execution_environment::Config as ExecutionConfig, flag_status::FlagStatus,
    subnet_config::SubnetConfig,
};
use ic_error_types::{ErrorCode, RejectCode};
use ic_management_canister_types_private::{
    BoundedHttpHeaders, HttpHeader, HttpMethod, HttpStreamArgs, HttpStreamHead, HttpStreamInfo,
    HttpStreamItem, HttpStreamOpenArgs, HttpStreamOpenResult, HttpStreamReadArgs,
    HttpStreamReadResult, HttpStreamStatus, HttpStreamWriteArgs, IC_00, Method, Payload,
};
use ic_registry_subnet_type::SubnetType;
use ic_state_machine_tests::{
    PayloadBuilder, StateMachine, StateMachineBuilder, StateMachineConfig,
};
use ic_types::{
    CanisterId,
    canister_http::{CanisterHttpContextKind, HttpStreamId, HttpStreamUpdate, Replication},
    ingress::WasmResult,
    messages::CallbackId,
};
use ic_types_cycles::Cycles;
use ic_universal_canister::{UNIVERSAL_CANISTER_WASM, call_args, wasm};

const T: u128 = 1_000_000_000_000;

fn env(http_streams: FlagStatus) -> StateMachine {
    let subnet_type = SubnetType::Application;
    let execution_config = ExecutionConfig {
        http_streams,
        ..Default::default()
    };
    StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            SubnetConfig::new(subnet_type),
            execution_config,
        )))
        .with_subnet_type(subnet_type)
        .build()
}

fn universal_canister(env: &StateMachine) -> CanisterId {
    env.install_canister_with_cycles(
        UNIVERSAL_CANISTER_WASM.to_vec(),
        vec![],
        None,
        Cycles::new(100 * T),
    )
    .unwrap()
}

/// Calls `method` of the management canister from `canister`, attaching
/// `cycles`, and returns the reply or the reject message.
fn call(
    env: &StateMachine,
    canister: CanisterId,
    method: Method,
    args: Vec<u8>,
    cycles: u128,
) -> Result<Vec<u8>, String> {
    let payload = wasm()
        .call_with_cycles(
            IC_00,
            method,
            call_args()
                .other_side(args)
                .on_reply(wasm().message_payload().append_and_reply())
                .on_reject(wasm().reject_message().reject()),
            Cycles::new(cycles),
        )
        .build();
    match env.execute_ingress(canister, "update", payload) {
        Ok(WasmResult::Reply(reply)) => Ok(reply),
        Ok(WasmResult::Reject(message)) => Err(message),
        Err(err) => Err(err.description().to_string()),
    }
}

fn open_args(body: Option<Vec<u8>>, body_complete: bool) -> HttpStreamOpenArgs {
    HttpStreamOpenArgs {
        url: "https://example.com/events".to_string(),
        method: HttpMethod::POST,
        headers: BoundedHttpHeaders::new(vec![HttpHeader {
            name: "accept".to_string(),
            value: "text/event-stream".to_string(),
        }]),
        body,
        body_complete,
        inbox_capacity: None,
        outbox_capacity: Some(100),
    }
}

fn open(env: &StateMachine, canister: CanisterId, args: HttpStreamOpenArgs) -> u64 {
    let reply = call(env, canister, Method::HttpStreamOpen, args.encode(), 50 * T).unwrap();
    HttpStreamOpenResult::decode(&reply).unwrap().stream
}

fn read(env: &StateMachine, canister: CanisterId, stream: u64) -> HttpStreamReadResult {
    let args = HttpStreamReadArgs {
        stream,
        max_bytes: None,
    };
    let reply = call(env, canister, Method::HttpStreamRead, args.encode(), 0).unwrap();
    HttpStreamReadResult::decode(&reply).unwrap()
}

fn write(
    env: &StateMachine,
    canister: CanisterId,
    stream: u64,
    data: &[u8],
    complete: bool,
) -> Result<HttpStreamInfo, String> {
    let args = HttpStreamWriteArgs {
        stream,
        data: data.to_vec(),
        complete,
    };
    call(env, canister, Method::HttpStreamWrite, args.encode(), 0)
        .map(|reply| HttpStreamInfo::decode(&reply).unwrap())
}

/// The open slot of `stream`.
fn slot(env: &StateMachine, stream: u64) -> CallbackId {
    let slots: Vec<_> = env
        .http_stream_slots()
        .into_iter()
        .filter(|(_, context)| {
            context.kind
                == CanisterHttpContextKind::StreamSlot {
                    stream: HttpStreamId::from(stream),
                }
        })
        .collect();
    assert_eq!(
        slots.len(),
        1,
        "expected exactly one slot of stream {stream}"
    );
    slots[0].0
}

fn answer(env: &StateMachine, stream: u64, update: HttpStreamUpdate) {
    let slot = slot(env, stream);
    env.execute_payload(PayloadBuilder::new().http_stream_update(slot, &update));
}

fn head() -> HttpStreamHead {
    HttpStreamHead {
        status: 200,
        headers: vec![HttpHeader {
            name: "content-type".to_string(),
            value: "text/event-stream".to_string(),
        }],
    }
}

#[test]
fn streams_are_disabled_by_default() {
    let env = env(FlagStatus::Disabled);
    let canister = universal_canister(&env);
    let err = call(
        &env,
        canister,
        Method::HttpStreamOpen,
        open_args(None, true).encode(),
        50 * T,
    )
    .unwrap_err();
    assert!(err.contains("not enabled"), "{err}");
}

#[test]
fn stream_delivers_response_and_sends_request_body() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(Some(b"hello".to_vec()), false));

    // The first slot lets the node deliver a whole inbox, on a node of the subnet.
    let slots = env.http_stream_slots();
    let (_, context) = slots.first_key_value().unwrap();
    assert_eq!(context.max_response_bytes.unwrap().get(), 1 << 20);
    assert!(matches!(context.replication, Replication::NonReplicated(_)));
    assert_eq!(context.url, "https://example.com/events");

    // Nothing arrived yet.
    let result = read(&env, canister, stream);
    assert!(result.items.is_empty());
    assert_eq!(result.info.status, HttpStreamStatus::Connecting);
    assert_eq!(result.info.outbox_free, 95);

    // The node sent the first body bytes and got the response head and some data.
    answer(
        &env,
        stream,
        HttpStreamUpdate {
            head: Some(head()),
            data: b"data: 1\n\n".to_vec(),
            sent: 5,
            end: false,
        },
    );
    let result = read(&env, canister, stream);
    assert_eq!(
        result.items,
        vec![
            HttpStreamItem::Head(head()),
            HttpStreamItem::Data(b"data: 1\n\n".to_vec())
        ]
    );
    assert_eq!(result.info.status, HttpStreamStatus::Open);
    assert_eq!(result.info.outbox_free, 100);

    // More of the request body goes out, and the response ends.
    let info = write(&env, canister, stream, b" world", true).unwrap();
    assert_eq!(info.outbox_free, 94);
    let err = write(&env, canister, stream, b"!", false).unwrap_err();
    assert!(err.contains("already complete"), "{err}");
    answer(
        &env,
        stream,
        HttpStreamUpdate {
            head: None,
            data: b"data: 2\n\n".to_vec(),
            sent: 11,
            end: true,
        },
    );
    assert!(env.http_stream_slots().is_empty());

    // Reading the last data removes the stream and refunds its budget.
    let balance = env.cycle_balance(canister);
    let result = read(&env, canister, stream);
    assert_eq!(
        result.items,
        vec![HttpStreamItem::Data(b"data: 2\n\n".to_vec())]
    );
    assert_eq!(result.info.status, HttpStreamStatus::Ended);
    env.tick();
    assert!(env.cycle_balance(canister) > balance + T);
    let err = call(
        &env,
        canister,
        Method::HttpStreamRead,
        HttpStreamReadArgs {
            stream,
            max_bytes: None,
        }
        .encode(),
        0,
    )
    .unwrap_err();
    assert!(err.contains("has no HTTP stream"), "{err}");
}

#[test]
fn reject_fails_stream() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    let slot = slot(&env, stream);
    env.execute_payload(PayloadBuilder::new().http_response_failure(
        slot,
        RejectCode::SysTransient,
        "connection reset",
    ));
    let result = read(&env, canister, stream);
    match result.info.status {
        HttpStreamStatus::Failed(failure) => {
            assert_eq!(failure.code, RejectCode::SysTransient as u32);
            assert_eq!(failure.message, "connection reset");
        }
        status => panic!("unexpected status {status:?}"),
    }
    assert!(env.http_stream_slots().is_empty());
}

#[test]
fn invalid_update_fails_stream() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    // Data before the response head.
    answer(
        &env,
        stream,
        HttpStreamUpdate {
            head: None,
            data: b"data".to_vec(),
            sent: 0,
            end: false,
        },
    );
    let result = read(&env, canister, stream);
    match result.info.status {
        HttpStreamStatus::Failed(failure) => {
            assert_eq!(failure.code, RejectCode::SysFatal as u32);
            assert!(failure.message.contains("data before the response head"));
        }
        status => panic!("unexpected status {status:?}"),
    }
}

#[test]
fn update_reporting_unwritten_bytes_as_sent_fails_stream() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(Some(b"abc".to_vec()), false));
    answer(
        &env,
        stream,
        HttpStreamUpdate {
            head: None,
            data: vec![],
            sent: 4,
            end: false,
        },
    );
    let result = read(&env, canister, stream);
    assert!(matches!(result.info.status, HttpStreamStatus::Failed(_)));
}

#[test]
fn only_the_owner_can_use_a_stream() {
    let env = env(FlagStatus::Enabled);
    let owner = universal_canister(&env);
    let other = universal_canister(&env);
    let stream = open(&env, owner, open_args(None, true));
    let err = call(
        &env,
        other,
        Method::HttpStreamClose,
        HttpStreamArgs { stream }.encode(),
        0,
    )
    .unwrap_err();
    assert!(err.contains("has no HTTP stream"), "{err}");
}

#[test]
fn open_requires_cycles_for_a_slot() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let balance = env.cycle_balance(canister);
    let err = call(
        &env,
        canister,
        Method::HttpStreamOpen,
        open_args(None, true).encode(),
        1_000_000,
    )
    .unwrap_err();
    assert!(err.contains("cycles are required"), "{err}");
    // The cycles were refunded, apart from the cost of the calls.
    assert!(env.cycle_balance(canister) > balance - T / 1000);
}

#[test]
fn close_refunds_the_budget() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    let balance = env.cycle_balance(canister);
    call(
        &env,
        canister,
        Method::HttpStreamClose,
        HttpStreamArgs { stream }.encode(),
        0,
    )
    .unwrap();
    env.tick();
    // The budget minus the open slot's allowance, which is settled later.
    assert!(env.cycle_balance(canister) > balance + 30 * T);
    // The slot stays until it is answered; its answer is dropped.
    let slot = slot(&env, stream);
    env.execute_payload(
        PayloadBuilder::new().http_stream_update(slot, &HttpStreamUpdate::default()),
    );
    assert!(env.http_stream_slots().is_empty());
}

#[test]
fn stopping_the_owner_closes_its_streams() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    env.stop_canister(canister).unwrap();
    env.tick();
    env.start_canister(canister).unwrap();
    let err = call(
        &env,
        canister,
        Method::HttpStreamRead,
        HttpStreamReadArgs {
            stream,
            max_bytes: None,
        }
        .encode(),
        0,
    )
    .unwrap_err();
    assert!(err.contains("has no HTTP stream"), "{err}");
}

#[test]
fn reinstall_closes_streams_but_upgrade_does_not() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));

    env.upgrade_canister(canister, UNIVERSAL_CANISTER_WASM.to_vec(), vec![])
        .unwrap();
    env.tick();
    assert_eq!(
        read(&env, canister, stream).info.status,
        HttpStreamStatus::Connecting
    );

    env.reinstall_canister(canister, UNIVERSAL_CANISTER_WASM.to_vec(), vec![])
        .unwrap();
    env.tick();
    let err = call(
        &env,
        canister,
        Method::HttpStreamRead,
        HttpStreamReadArgs {
            stream,
            max_bytes: None,
        }
        .encode(),
        0,
    )
    .unwrap_err();
    assert!(err.contains("has no HTTP stream"), "{err}");
}

#[test]
fn ingress_cannot_open_streams() {
    let env = env(FlagStatus::Enabled);
    let err = env
        .execute_ingress(
            CanisterId::ic_00(),
            Method::HttpStreamOpen,
            open_args(None, true).encode(),
        )
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::CanisterRejectedMessage);
}
