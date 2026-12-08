//! Tests of the HTTP stream methods of the management canister and of how
//! execution applies the updates that answer stream slots.
use ic_config::{
    execution_environment::Config as ExecutionConfig, flag_status::FlagStatus,
    subnet_config::SubnetConfig,
};
use ic_error_types::{ErrorCode, RejectCode};
use ic_management_canister_types_private::{
    BoundedHttpHeaders, CanisterHttpRequestArgs, HTTP_STREAM_TAG_MAX_SIZE, HttpHeader, HttpMethod,
    HttpStreamArgs, HttpStreamHead, HttpStreamInfo, HttpStreamOpenArgs, HttpStreamOpenResult,
    HttpStreamReadArgs, HttpStreamReadResult, HttpStreamStatus, HttpStreamWriteArgs, IC_00,
    LoadCanisterSnapshotArgs, Method, Payload, TakeCanisterSnapshotArgs,
};
use ic_registry_subnet_features::SubnetFeatures;
use ic_registry_subnet_type::SubnetType;
use ic_state_machine_tests::{
    PayloadBuilder, StateMachine, StateMachineBuilder, StateMachineConfig,
};
use ic_types::{
    CanisterId, PrincipalId,
    canister_http::{
        CanisterHttpContextKind, CanisterHttpRequestContext, HTTP_STREAM_SLOT_TIMEOUT,
        HttpStreamId, HttpStreamUpdate, Replication,
    },
    ingress::WasmResult,
    messages::CallbackId,
};
use ic_types_cycles::Cycles;
use ic_universal_canister::{UNIVERSAL_CANISTER_WASM, call_args, wasm};
use std::time::Duration;

const T: u128 = 1_000_000_000_000;
const MIB: usize = 1024 * 1024;

fn config(execution_config: ExecutionConfig) -> StateMachineConfig {
    StateMachineConfig::new(SubnetConfig::new(SubnetType::Application), execution_config)
}

fn env_with(execution_config: ExecutionConfig) -> StateMachine {
    StateMachineBuilder::new()
        .with_config(Some(config(execution_config)))
        .with_subnet_type(SubnetType::Application)
        .build()
}

fn env(http_streams: FlagStatus) -> StateMachine {
    env_with(ExecutionConfig {
        http_streams,
        ..Default::default()
    })
}

fn universal_canister(env: &StateMachine) -> CanisterId {
    env.install_canister_with_cycles(
        UNIVERSAL_CANISTER_WASM.to_vec(),
        vec![],
        None,
        Cycles::new(1_000 * T),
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
        tag: None,
    }
}

fn open(env: &StateMachine, canister: CanisterId, args: HttpStreamOpenArgs) -> u64 {
    let reply = call(env, canister, Method::HttpStreamOpen, args.encode(), 50 * T).unwrap();
    HttpStreamOpenResult::decode(&reply).unwrap().stream
}

fn try_read(
    env: &StateMachine,
    canister: CanisterId,
    stream: u64,
    ack: u64,
    max_bytes: Option<u64>,
) -> Result<HttpStreamReadResult, String> {
    let args = HttpStreamReadArgs {
        stream,
        ack,
        max_bytes,
    };
    call(env, canister, Method::HttpStreamRead, args.encode(), 0)
        .map(|reply| HttpStreamReadResult::decode(&reply).unwrap())
}

fn read(env: &StateMachine, canister: CanisterId, stream: u64, ack: u64) -> HttpStreamReadResult {
    try_read(env, canister, stream, ack, None).unwrap()
}

fn write(
    env: &StateMachine,
    canister: CanisterId,
    stream: u64,
    offset: u64,
    data: &[u8],
    complete: bool,
) -> Result<HttpStreamInfo, String> {
    let args = HttpStreamWriteArgs {
        stream,
        offset,
        data: data.to_vec(),
        complete,
    };
    call(env, canister, Method::HttpStreamWrite, args.encode(), 0)
        .map(|reply| HttpStreamInfo::decode(&reply).unwrap())
}

fn close(env: &StateMachine, canister: CanisterId, stream: u64) {
    call(
        env,
        canister,
        Method::HttpStreamClose,
        HttpStreamArgs { stream }.encode(),
        0,
    )
    .unwrap();
}

fn budget(info: &HttpStreamInfo) -> u128 {
    u128::try_from(info.budget.0.clone()).unwrap()
}

/// The open slot of `stream`.
fn slot(env: &StateMachine, stream: u64) -> (CallbackId, CanisterHttpRequestContext) {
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
    slots.into_iter().next().unwrap()
}

fn slot_bytes(env: &StateMachine, stream: u64) -> u64 {
    slot(env, stream).1.max_response_bytes.unwrap().get()
}

fn answer(env: &StateMachine, stream: u64, update: HttpStreamUpdate) {
    let (slot, _) = slot(env, stream);
    env.execute_payload(PayloadBuilder::new().http_stream_update(slot, &update));
}

/// Lets the open slot of `stream` time out the way consensus does.
fn time_out_slot(env: &StateMachine, stream: u64) {
    let (slot, _) = slot(env, stream);
    env.advance_time(HTTP_STREAM_SLOT_TIMEOUT);
    env.execute_payload(PayloadBuilder::new().http_response_failure(
        slot,
        RejectCode::SysTransient,
        "Canister http request timed out",
    ));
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

/// The inbox bytes `head()` takes: its name and value, and 32 bytes.
const HEAD_BYTES: u64 = 12 + 17 + 32;

fn data_update(head: Option<HttpStreamHead>, offset: u64, data: &[u8]) -> HttpStreamUpdate {
    HttpStreamUpdate {
        head,
        offset,
        data: data.to_vec(),
        sent: 0,
        end: false,
    }
}

fn assert_failed(status: HttpStreamStatus, code: RejectCode, message: &str) {
    match status {
        HttpStreamStatus::Failed(failure) => {
            assert_eq!(failure.code, code as u32);
            assert!(
                failure.message.contains(message),
                "unexpected message {}",
                failure.message
            );
        }
        status => panic!("unexpected status {status:?}"),
    }
}

fn assert_no_stream(env: &StateMachine, canister: CanisterId, stream: u64) {
    let err = try_read(env, canister, stream, 0, None).unwrap_err();
    assert!(err.contains("has no HTTP stream"), "{err}");
}

#[test]
fn streams_are_disabled_by_default() {
    let env = env_with(ExecutionConfig::default());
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
    let (_, context) = slot(&env, stream);
    assert_eq!(context.max_response_bytes.unwrap().get(), MIB as u64);
    assert!(matches!(context.replication, Replication::NonReplicated(_)));
    // The node takes the request from the stream, not from the slot.
    assert!(context.url.is_empty());
    assert!(context.headers.is_empty());

    // Nothing arrived yet.
    let result = read(&env, canister, stream, 0);
    assert_eq!(result.head, None);
    assert!(result.data.is_empty());
    assert_eq!(result.info.status, HttpStreamStatus::Connecting);
    assert_eq!(result.info.written, 5);
    assert_eq!(result.info.outbox_free, 95);

    // The node sent the first body bytes and got the response head and some data.
    answer(
        &env,
        stream,
        HttpStreamUpdate {
            head: Some(head()),
            offset: 0,
            data: b"data: 1\n\n".to_vec(),
            sent: 5,
            end: false,
        },
    );
    let result = read(&env, canister, stream, 0);
    assert_eq!(result.head, Some(head()));
    assert_eq!((result.offset, result.data), (0, b"data: 1\n\n".to_vec()));
    assert_eq!(result.info.status, HttpStreamStatus::Open);
    assert_eq!(result.info.received, 9);
    assert_eq!(result.info.outbox_free, 100);

    // More of the request body goes out, and the response ends. Once the body
    // is complete, a write can take nothing more.
    let info = write(&env, canister, stream, 5, b" world", true).unwrap();
    assert_eq!((info.written, info.sent, info.outbox_free), (11, 5, 0));
    let err = write(&env, canister, stream, 11, b"!", false).unwrap_err();
    assert!(err.contains("already complete"), "{err}");
    answer(
        &env,
        stream,
        HttpStreamUpdate {
            head: None,
            offset: 9,
            data: b"data: 2\n\n".to_vec(),
            sent: 11,
            end: true,
        },
    );
    assert!(env.http_stream_slots().is_empty());

    // The data that was not acknowledged stays readable after the end.
    let result = read(&env, canister, stream, 9);
    assert_eq!((result.offset, result.data), (9, b"data: 2\n\n".to_vec()));
    assert_eq!(result.info.status, HttpStreamStatus::Ended);
    // A repeat of the completing write is still accepted, e.g. as a retry.
    write(&env, canister, stream, 5, b" world", true).unwrap();
    let err = write(&env, canister, stream, 11, b"!", false).unwrap_err();
    assert!(err.contains("no longer running"), "{err}");

    // Acknowledging all data leaves the stream, e.g. for a retry of the read.
    let result = read(&env, canister, stream, 18);
    assert!(result.data.is_empty());
    assert_eq!(result.info.status, HttpStreamStatus::Ended);
    let result = read(&env, canister, stream, 18);
    assert_eq!(result.info.status, HttpStreamStatus::Ended);

    // It is removed a while later, and its budget refunded.
    let balance = env.cycle_balance(canister);
    env.advance_time(Duration::from_secs(5 * 60));
    env.tick();
    env.tick();
    assert!(env.cycle_balance(canister) > balance + T);
    assert_no_stream(&env, canister, stream);
}

#[test]
fn reads_return_the_head_until_body_bytes_are_acknowledged() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    assert_eq!(read(&env, canister, stream, 0).head, None);
    answer(&env, stream, data_update(Some(head()), 0, b"abc"));
    // Also when the read is repeated, e.g. because its reply was lost.
    assert_eq!(read(&env, canister, stream, 0).head, Some(head()));
    assert_eq!(read(&env, canister, stream, 0).head, Some(head()));
    assert_eq!(read(&env, canister, stream, 3).head, None);
}

#[test]
fn reads_acknowledge_by_offset() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    answer(&env, stream, data_update(Some(head()), 0, b"0123456789"));

    // A read returns at most `max_bytes`, and repeating it returns the same.
    for _ in 0..2 {
        let result = try_read(&env, canister, stream, 0, Some(4)).unwrap();
        assert_eq!((result.offset, result.data), (0, b"0123".to_vec()));
    }
    // Acknowledged bytes are dropped; an older acknowledgement changes nothing.
    let result = read(&env, canister, stream, 4);
    assert_eq!((result.offset, result.data), (4, b"456789".to_vec()));
    let result = read(&env, canister, stream, 2);
    assert_eq!((result.offset, result.data), (4, b"456789".to_vec()));
    // Bytes that were never received cannot be acknowledged.
    let err = try_read(&env, canister, stream, 11, None).unwrap_err();
    assert!(err.contains("only 10 were received"), "{err}");
}

#[test]
fn a_read_fits_into_a_reply() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(
        &env,
        canister,
        HttpStreamOpenArgs {
            inbox_capacity: Some(10 * MIB as u64),
            ..open_args(None, true)
        },
    );
    let chunk = vec![7; 3 * MIB / 2];
    answer(&env, stream, data_update(Some(head()), 0, &chunk));
    answer(&env, stream, data_update(None, chunk.len() as u64, &chunk));

    let reply = call(
        &env,
        canister,
        Method::HttpStreamRead,
        HttpStreamReadArgs {
            stream,
            ack: 0,
            max_bytes: None,
        }
        .encode(),
        0,
    )
    .unwrap();
    assert!(reply.len() <= 2 * MIB, "{}", reply.len());
    let result = HttpStreamReadResult::decode(&reply).unwrap();
    assert!(result.data.len() > 2 * MIB - 1024, "{}", result.data.len());
    assert_eq!(result.info.received, 3 * MIB as u64);
}

#[test]
fn updates_can_be_repeated() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(Some(b"abc".to_vec()), true));
    let first = HttpStreamUpdate {
        sent: 2,
        ..data_update(Some(head()), 0, b"data: 1\n\n")
    };
    answer(&env, stream, first.clone());
    // The same update again, e.g. because the node did not see the first one
    // in the state yet, changes nothing.
    answer(&env, stream, first);
    let result = read(&env, canister, stream, 0);
    assert_eq!((result.offset, result.data), (0, b"data: 1\n\n".to_vec()));
    assert_eq!(result.info.status, HttpStreamStatus::Open);

    // An update that repeats data and brings more appends only the new bytes.
    answer(
        &env,
        stream,
        HttpStreamUpdate {
            sent: 3,
            ..data_update(None, 0, b"data: 1\n\ndata: 2\n\n")
        },
    );
    let result = read(&env, canister, stream, 0);
    assert_eq!(result.data, b"data: 1\n\ndata: 2\n\n".to_vec());
    assert_eq!(result.info.received, 18);
}

#[test]
fn writes_name_their_offset() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(Some(b"abc".to_vec()), false));

    // A repeat of written bytes is accepted, and new bytes are appended.
    let info = write(&env, canister, stream, 0, b"abc", false).unwrap();
    assert_eq!((info.written, info.outbox_free), (3, 97));
    let info = write(&env, canister, stream, 3, b"def", false).unwrap();
    assert_eq!((info.written, info.outbox_free), (6, 94));
    let info = write(&env, canister, stream, 3, b"def", false).unwrap();
    assert_eq!((info.written, info.outbox_free), (6, 94));

    // A write past the end of the body leaves a gap.
    let err = write(&env, canister, stream, 7, b"g", false).unwrap_err();
    assert!(
        err.contains("only 6 request body bytes were written"),
        "{err}"
    );
    // A write must fit into the outbox.
    let err = write(&env, canister, stream, 6, &[0; 95], false).unwrap_err();
    assert!(err.contains("94 free outbox bytes"), "{err}");

    // Completing the body can be repeated too.
    write(&env, canister, stream, 6, b"", true).unwrap();
    let info = write(&env, canister, stream, 6, b"", true).unwrap();
    assert_eq!(info.written, 6);
}

#[test]
fn open_rejects_oversized_tags() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let err = call(
        &env,
        canister,
        Method::HttpStreamOpen,
        HttpStreamOpenArgs {
            tag: Some(vec![0; HTTP_STREAM_TAG_MAX_SIZE + 1]),
            ..open_args(None, true)
        }
        .encode(),
        50 * T,
    )
    .unwrap_err();
    assert!(err.contains("Error decoding candid"), "{err}");
}

#[test]
fn open_with_a_tag_in_use_returns_that_stream() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let other = universal_canister(&env);
    let args = HttpStreamOpenArgs {
        tag: Some(b"job 7".to_vec()),
        ..open_args(None, true)
    };
    let stream = open(&env, canister, args.clone());
    let before = budget(&read(&env, canister, stream, 0).info);

    // Another open with the tag, e.g. a retry, gets the same stream, whatever
    // its other arguments, and its cycles top up the budget.
    let again = open(
        &env,
        canister,
        HttpStreamOpenArgs {
            url: "https://example.com/other".to_string(),
            ..args.clone()
        },
    );
    assert_eq!(again, stream);
    assert_eq!(
        budget(&read(&env, canister, stream, 0).info),
        before + 50 * T
    );
    assert_eq!(env.http_stream_slots().len(), 1);

    // Tags are per canister.
    assert_ne!(open(&env, other, args.clone()), stream);

    // Once the stream is gone, the tag opens a new one.
    close(&env, canister, stream);
    assert_ne!(open(&env, canister, args), stream);
}

#[test]
fn reject_fails_stream() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    let (slot, _) = slot(&env, stream);
    env.execute_payload(PayloadBuilder::new().http_response_failure(
        slot,
        RejectCode::SysTransient,
        "connection reset",
    ));
    let result = read(&env, canister, stream, 0);
    assert_failed(
        result.info.status,
        RejectCode::SysTransient,
        "connection reset",
    );
    assert!(env.http_stream_slots().is_empty());
}

#[test]
fn slot_timeouts_open_new_slots_until_the_third_in_a_row() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));

    // Each timeout opens a new slot. The reads keep the stream active.
    let status_after_timeout = || {
        time_out_slot(&env, stream);
        read(&env, canister, stream, 0).info.status
    };

    // Two timeouts, then an update resets the count.
    assert_eq!(status_after_timeout(), HttpStreamStatus::Connecting);
    assert_eq!(status_after_timeout(), HttpStreamStatus::Connecting);
    answer(&env, stream, data_update(Some(head()), 0, b""));
    assert_eq!(status_after_timeout(), HttpStreamStatus::Open);
    assert_eq!(status_after_timeout(), HttpStreamStatus::Open);

    // The third timeout in a row fails the stream.
    let status = status_after_timeout();
    assert_failed(
        status,
        RejectCode::SysTransient,
        "node of the stream is unavailable",
    );
    assert!(env.http_stream_slots().is_empty());
}

#[test]
fn slots_carry_what_fits_into_the_inbox() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let capacity = 64 * 1024;
    let stream = open(
        &env,
        canister,
        HttpStreamOpenArgs {
            inbox_capacity: Some(capacity),
            ..open_args(None, true)
        },
    );
    assert_eq!(slot_bytes(&env, stream), capacity);

    // A full inbox still gets a slot, to report status and upload progress.
    let data = vec![1; (capacity - HEAD_BYTES) as usize];
    answer(&env, stream, data_update(Some(head()), 0, &data));
    assert_eq!(slot_bytes(&env, stream), 0);

    // Once the data is acknowledged, the next slot can take it again; the head
    // keeps its share of the inbox.
    read(&env, canister, stream, data.len() as u64);
    answer(&env, stream, data_update(None, data.len() as u64, b""));
    assert_eq!(slot_bytes(&env, stream), capacity - HEAD_BYTES);

    // An update that does not fit into the inbox fails the stream.
    let too_much = vec![1; (capacity - HEAD_BYTES + 1) as usize];
    answer(
        &env,
        stream,
        data_update(None, data.len() as u64, &too_much),
    );
    let result = read(&env, canister, stream, data.len() as u64);
    assert_failed(result.info.status, RejectCode::SysFatal, "do not fit");
}

#[test]
fn invalid_update_fails_stream() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    answer(&env, stream, data_update(None, 0, b"data"));
    let result = read(&env, canister, stream, 0);
    assert_failed(
        result.info.status,
        RejectCode::SysFatal,
        "data before the response head",
    );
}

#[test]
fn update_with_a_gap_fails_stream() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    answer(&env, stream, data_update(Some(head()), 0, b"abc"));
    answer(&env, stream, data_update(None, 4, b"e"));
    let result = read(&env, canister, stream, 0);
    assert_failed(
        result.info.status,
        RejectCode::SysFatal,
        "only 3 bytes were received",
    );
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
            sent: 4,
            ..Default::default()
        },
    );
    let result = read(&env, canister, stream, 0);
    assert_failed(
        result.info.status,
        RejectCode::SysFatal,
        "4 request body bytes reported as sent",
    );
}

#[test]
fn only_the_owner_can_use_a_stream() {
    let env = env(FlagStatus::Enabled);
    let owner = universal_canister(&env);
    let other = universal_canister(&env);
    let stream = open(&env, owner, open_args(None, true));
    assert_no_stream(&env, other, stream);
    let err = write(&env, other, stream, 0, b"", true).unwrap_err();
    assert!(err.contains("has no HTTP stream"), "{err}");
    // Closing a stream the caller does not have succeeds and changes nothing.
    close(&env, other, stream);
    assert_eq!(
        read(&env, owner, stream, 0).info.status,
        HttpStreamStatus::Connecting
    );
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

/// The cycles `http_stream_open` requires for `args`, taken from its reject.
fn required_cycles(env: &StateMachine, canister: CanisterId, args: &HttpStreamOpenArgs) -> u128 {
    let err = call(env, canister, Method::HttpStreamOpen, args.encode(), 1).unwrap_err();
    let required = err
        .split("but ")
        .nth(1)
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or_else(|| panic!("unexpected reject: {err}"));
    required.replace('_', "").parse().unwrap()
}

/// Opens a stream with `args` and only the cycles `http_stream_open` requires.
fn open_with_required_cycles(
    env: &StateMachine,
    canister: CanisterId,
    args: HttpStreamOpenArgs,
) -> u64 {
    let required = required_cycles(env, canister, &args);
    let reply = call(
        env,
        canister,
        Method::HttpStreamOpen,
        args.encode(),
        required,
    )
    .unwrap();
    HttpStreamOpenResult::decode(&reply).unwrap().stream
}

/// Opens a stream that can pay for its buffers but cannot fund another slot.
fn open_unfunded_stream(env: &StateMachine, canister: CanisterId) -> u64 {
    // The budget left after the first slot pays for 5 minutes of the 64 KiB
    // inbox, which is about as much as one slot's base fee.
    let args = HttpStreamOpenArgs {
        inbox_capacity: Some(64 * 1024),
        ..open_args(None, true)
    };
    let stream = open_with_required_cycles(env, canister, args);
    answer(env, stream, data_update(Some(head()), 0, b""));
    // The answered slot is settled a minute later. Its allowance comes back,
    // but not its base fee, and the inbox has been paid for since.
    env.advance_time(Duration::from_secs(61));
    env.tick();
    env.tick();
    assert!(env.http_stream_slots().is_empty());
    stream
}

#[test]
fn stream_that_cannot_fund_a_slot_fails() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open_unfunded_stream(&env, canister);

    // The stream has waited a minute for a slot so far.
    env.advance_time(Duration::from_secs(3 * 60));
    env.tick();
    assert_eq!(
        read(&env, canister, stream, 0).info.status,
        HttpStreamStatus::Open
    );
    env.advance_time(Duration::from_secs(60));
    env.tick();
    let result = read(&env, canister, stream, 0);
    assert_failed(
        result.info.status,
        RejectCode::SysTransient,
        "budget could not fund it",
    );
}

#[test]
fn topping_up_the_budget_opens_a_slot() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open_unfunded_stream(&env, canister);

    call(
        &env,
        canister,
        Method::HttpStreamRead,
        HttpStreamReadArgs {
            stream,
            ack: 0,
            max_bytes: None,
        }
        .encode(),
        T,
    )
    .unwrap();
    slot(&env, stream);
}

#[test]
fn streams_pay_for_their_buffers() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    // The body is complete at open, so by default the stream has no outbox and
    // reserves only its 1 MiB inbox.
    let args = HttpStreamOpenArgs {
        outbox_capacity: None,
        ..open_args(None, true)
    };
    let stream = open(&env, canister, args);
    let before = budget(&read(&env, canister, stream, 0).info);
    env.advance_time(Duration::from_secs(60));
    env.tick();
    let after = budget(&read(&env, canister, stream, 0).info);
    // On 13 nodes, a running stream pays 1,075,790,492 cycles an hour for its
    // place, and 27,314,992,968 an hour per MiB it reserves: here its 1 MiB
    // inbox and its 81-byte request head. For 60 s, charged every 10 s:
    assert_eq!(before - after, 473_214_890);
}

#[test]
fn stream_that_cannot_pay_for_its_buffers_fails() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    // The budget pays for the buffers for 5 minutes, beyond the open slot.
    let stream = open_with_required_cycles(&env, canister, open_args(None, true));
    env.advance_time(Duration::from_secs(4 * 60));
    env.tick();
    assert_eq!(
        read(&env, canister, stream, 0).info.status,
        HttpStreamStatus::Connecting
    );
    env.advance_time(Duration::from_secs(2 * 60));
    env.tick();
    let result = read(&env, canister, stream, 0);
    assert_failed(
        result.info.status,
        RejectCode::SysTransient,
        "could not pay its fees",
    );
}

#[test]
fn the_subnet_reserves_at_most_512_mib() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let args = |body_complete| HttpStreamOpenArgs {
        inbox_capacity: Some(10 * MIB as u64),
        outbox_capacity: Some(10 * MIB as u64),
        ..open_args(None, body_complete)
    };
    let try_open = |body_complete| {
        call(
            &env,
            canister,
            Method::HttpStreamOpen,
            args(body_complete).encode(),
            T,
        )
    };
    // A stream reserves its request head and its inbox and outbox capacity,
    // whether its body is complete or not: 25 streams of 20 MiB each take
    // 500 MiB of the 512 MiB a subnet can reserve, and another one does not
    // fit.
    for body_complete in [false, true].into_iter().cycle().take(25) {
        try_open(body_complete).unwrap();
    }
    let err = try_open(true).unwrap_err();
    assert!(err.contains("no room for the buffers"), "{err}");
}

#[test]
fn the_outbox_holds_only_a_body_that_is_complete_at_open() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let args = |body_complete| HttpStreamOpenArgs {
        outbox_capacity: None,
        ..open_args(Some(vec![1; 5]), body_complete)
    };
    // A stream that takes writes gets the default outbox.
    let writable = open(&env, canister, args(false));
    assert_eq!(
        read(&env, canister, writable, 0).info.outbox_free,
        MIB as u64 - 5
    );
    // A stream whose body is complete reserves no room for writes.
    let complete = open(&env, canister, args(true));
    assert_eq!(read(&env, canister, complete, 0).info.outbox_free, 0);
}

#[test]
fn close_refunds_the_budget() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    let balance = env.cycle_balance(canister);
    close(&env, canister, stream);
    // Closing again, e.g. as a retry, succeeds.
    close(&env, canister, stream);
    env.tick();
    // The budget minus the open slot's allowance, which is settled later.
    assert!(env.cycle_balance(canister) > balance + 30 * T);
    assert_no_stream(&env, canister, stream);
    // The slot stays until it is answered; its answer is dropped.
    answer(&env, stream, HttpStreamUpdate::default());
    assert!(env.http_stream_slots().is_empty());
}

#[test]
fn inactive_streams_are_closed() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    env.advance_time(Duration::from_secs(9 * 60));
    read(&env, canister, stream, 0);
    env.advance_time(Duration::from_secs(9 * 60));
    env.tick();
    read(&env, canister, stream, 0);

    let balance = env.cycle_balance(canister);
    env.advance_time(Duration::from_secs(10 * 60));
    env.tick();
    env.tick();
    assert!(env.cycle_balance(canister) > balance + 30 * T);
    assert_no_stream(&env, canister, stream);
}

#[test]
fn finished_streams_are_removed_5_minutes_after_they_finished() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    answer(
        &env,
        stream,
        HttpStreamUpdate {
            end: true,
            ..data_update(Some(head()), 0, b"unread")
        },
    );
    // Reads, also ones that leave data unread, do not keep a finished stream.
    env.advance_time(Duration::from_secs(4 * 60));
    assert_eq!(read(&env, canister, stream, 0).data, b"unread".to_vec());
    env.advance_time(Duration::from_secs(60));
    env.tick();
    assert_no_stream(&env, canister, stream);
}

#[test]
fn stopping_the_owner_closes_its_streams() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    env.stop_canister(canister).unwrap();
    env.tick();
    env.start_canister(canister).unwrap();
    assert_no_stream(&env, canister, stream);
}

/// The code of a canister whose memory was replaced cannot know the streams
/// it had, e.g. the tags it gave them, so they are closed. An upgrade keeps
/// them, since stable memory can keep what the canister knows of them.
#[test]
fn replacing_the_owners_memory_closes_its_streams_but_upgrading_does_not() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    env.upgrade_canister(canister, UNIVERSAL_CANISTER_WASM.to_vec(), vec![])
        .unwrap();
    env.tick();
    assert_eq!(
        read(&env, canister, stream, 0).info.status,
        HttpStreamStatus::Connecting
    );
    env.reinstall_canister(canister, UNIVERSAL_CANISTER_WASM.to_vec(), vec![])
        .unwrap();
    assert_no_stream(&env, canister, stream);

    // Loading a snapshot rolls the memory back.
    let snapshot = env
        .take_canister_snapshot(TakeCanisterSnapshotArgs::new(canister, None, None, None))
        .unwrap();
    let stream = open(&env, canister, open_args(None, true));
    env.load_canister_snapshot(LoadCanisterSnapshotArgs::new(
        canister,
        snapshot.snapshot_id(),
        None,
    ))
    .unwrap();
    assert_no_stream(&env, canister, stream);

    // So does uninstalling, which leaves no code.
    let stream = open(&env, canister, open_args(None, true));
    env.uninstall_code(canister).unwrap();
    env.tick();
    env.reinstall_canister(canister, UNIVERSAL_CANISTER_WASM.to_vec(), vec![])
        .unwrap();
    assert_no_stream(&env, canister, stream);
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

#[test]
fn body_bytes_cost_nothing_at_open() {
    // Request body bytes are paid for by the call that carries them, at open
    // as in a write.
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    assert_eq!(
        required_cycles(&env, canister, &open_args(Some(vec![1; 100]), false)),
        required_cycles(&env, canister, &open_args(None, false))
    );
}

#[test]
fn a_node_reject_before_the_slot_timeout_fails_the_stream() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    let (slot, _) = slot(&env, stream);
    // Well within the slot's 5 minutes, so not a timeout.
    env.advance_time(Duration::from_secs(2 * 60));
    env.execute_payload(PayloadBuilder::new().http_response_failure(
        slot,
        RejectCode::SysTransient,
        "Connection reset",
    ));
    assert_failed(
        read(&env, canister, stream, 0).info.status,
        RejectCode::SysTransient,
        "Connection reset",
    );
    assert!(env.http_stream_slots().is_empty());
}

#[test]
fn slots_do_not_count_against_the_outcall_limit() {
    let env = env_with(ExecutionConfig {
        http_streams: FlagStatus::Enabled,
        max_canister_http_requests_in_flight: 1,
        ..Default::default()
    });
    let canister = universal_canister(&env);
    open(&env, canister, open_args(None, true));
    assert_eq!(env.http_stream_slots().len(), 1);

    let args = CanisterHttpRequestArgs {
        url: "https://example.com".to_string(),
        max_response_bytes: None,
        headers: BoundedHttpHeaders::new(vec![]),
        body: None,
        method: HttpMethod::GET,
        transform: None,
        is_replicated: None,
        pricing_version: None,
    };
    let payload = wasm()
        .call_with_cycles(
            IC_00,
            Method::HttpRequest,
            call_args().other_side(args.encode()),
            Cycles::new(T),
        )
        .build();
    env.send_ingress(PrincipalId::new_anonymous(), canister, "update", payload);
    env.tick();
    env.tick();
    assert_eq!(env.canister_http_request_contexts().len(), 1);
}

#[test]
fn turning_streams_off_fails_running_ones_and_keeps_the_methods() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    env.checkpointed_tick();
    let env = env.restart_node_with_config(config(ExecutionConfig {
        http_streams: FlagStatus::Disabled,
        ..Default::default()
    }));
    env.tick();

    // No stream can be opened, but the ones there can be read and closed.
    let err = call(
        &env,
        canister,
        Method::HttpStreamOpen,
        open_args(None, true).encode(),
        50 * T,
    )
    .unwrap_err();
    assert!(err.contains("not enabled"), "{err}");
    assert_failed(
        read(&env, canister, stream, 0).info.status,
        RejectCode::SysTransient,
        "turned off",
    );
    close(&env, canister, stream);
    assert_no_stream(&env, canister, stream);
}

#[test]
fn streams_are_offered_only_where_outcalls_are_paid_for() {
    let subnet_type = SubnetType::System;
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            SubnetConfig::new(subnet_type),
            ExecutionConfig {
                http_streams: FlagStatus::Enabled,
                ..Default::default()
            },
        )))
        .with_subnet_type(subnet_type)
        .build();
    let canister = universal_canister(&env);
    let err = call(
        &env,
        canister,
        Method::HttpStreamOpen,
        open_args(None, true).encode(),
        50 * T,
    )
    .unwrap_err();
    assert!(err.contains("paid for"), "{err}");
}

#[test]
fn a_timed_out_slot_refunds_its_allowance_at_once() {
    let env = env(FlagStatus::Enabled);
    let canister = universal_canister(&env);
    let stream = open(&env, canister, open_args(None, true));
    let allowance = slot(&env, stream).1.refund_status.refundable_cycles.get();
    let before = budget(&read(&env, canister, stream, 0).info);
    time_out_slot(&env, stream);
    // The next slot took its base fee and allowance, and the timed-out slot's
    // allowance came back right away: the budget lost about one base fee and
    // the stream's fees for the 5 minutes the slot was open.
    let after = budget(&read(&env, canister, stream, 0).info);
    assert!(
        before - after < allowance / 2,
        "{before} {after} {allowance}"
    );
    slot(&env, stream);
    // The timed-out slot is not kept for late receipts, which would refund its
    // allowance a second time once the slot times out for receipts too.
    env.advance_time(Duration::from_secs(61));
    env.tick();
    env.tick();
    let later = budget(&read(&env, canister, stream, 0).info);
    assert!(later <= after, "{after} {later}");
    assert!(
        after - later < allowance / 10,
        "{after} {later} {allowance}"
    );
}

#[test]
fn streams_need_outcalls_on_the_subnet() {
    let env = StateMachineBuilder::new()
        .with_config(Some(config(ExecutionConfig {
            http_streams: FlagStatus::Enabled,
            ..Default::default()
        })))
        .with_features(SubnetFeatures {
            http_requests: false,
            ..Default::default()
        })
        .build();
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
