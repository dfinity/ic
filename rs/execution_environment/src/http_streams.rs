//! The HTTP stream methods of the management canister, and the upkeep of open
//! streams.
//!
//! A stream's node reports on the stream in updates, each answering a slot:
//! an outcall context of kind [`CanisterHttpContextKind::StreamSlot`] that
//! this module opens and funds from the stream's budget. See
//! [`ic_types::canister_http::HttpStreamUpdate`].
//!
//! A stream pays for what it holds of the subnet's two capacities for streams
//! (see [`ic_https_outcalls_pricing::fees::stream_fee`]): a place while it
//! runs, of [`MAX_RUNNING_HTTP_STREAMS_PER_NODE`] per node, and the bytes it
//! reserves, of [`MAX_HTTP_STREAM_RESERVED_BYTES`].
use ic_cycles_account_manager::CyclesAccountManager;
use ic_error_types::{ErrorCode, RejectCode, UserError};
use ic_interfaces::execution_environment::RegistryExecutionSettings;
use ic_management_canister_types_private::{
    CanisterStatusType, EmptyBlob, HttpStreamArgs, HttpStreamFailure, HttpStreamHead,
    HttpStreamInfo, HttpStreamOpenArgs, HttpStreamOpenResult, HttpStreamReadArgs,
    HttpStreamReadResult, HttpStreamStatus, HttpStreamWriteArgs, Payload as _,
};
use ic_registry_subnet_type::SubnetType;
use ic_replicated_state::{
    ReplicatedState,
    metadata_state::subnet_call_context_manager::{
        HttpStreamMut, SubnetCallContext,
        http_stream::{HttpStream, WriteError},
    },
};
use ic_types::{
    CanisterId, NodeId, NumBytes, NumberOfNodes, Time,
    canister_http::{
        CanisterHttpContextKind, CanisterHttpHeader, CanisterHttpMethod,
        CanisterHttpRequestContext, HTTP_STREAM_SLOT_TIMEOUT, HttpStreamId, HttpStreamRequest,
        HttpStreamUpdate, MAX_CANISTER_HTTP_RESPONSE_BYTES, MAX_HTTP_STREAM_RESERVED_BYTES,
        MAX_RUNNING_HTTP_STREAMS_PER_NODE, PricingVersion, RefundStatus, Replication,
        validate_http_headers_and_body,
    },
    messages::{CallbackId, NO_DEADLINE, Payload, Request},
};
use ic_types_cycles::{
    CanisterCyclesCostSchedule, CompoundCycles, Cycles, CyclesUseCase, HTTPOutcalls, NominalCycles,
};
use rand::{Rng, seq::IteratorRandom};
use std::{collections::BTreeSet, sync::Arc, time::Duration};

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

/// The inbox capacity of a stream that does not choose its own, and its outbox
/// capacity if its body is not complete at open.
pub(crate) const DEFAULT_BUFFER_BYTES: u64 = MIB;
/// The largest inbox or outbox a stream can choose.
pub(crate) const MAX_BUFFER_BYTES: u64 = 10 * MIB;
/// The smallest inbox a stream can choose: room for a large response head.
pub(crate) const MIN_INBOX_BYTES: u64 = 64 * KIB;
/// The most response bytes a single update can carry.
pub(crate) const MAX_SLOT_BYTES: u64 = MAX_CANISTER_HTTP_RESPONSE_BYTES;
/// The most running streams a canister can have.
pub(crate) const MAX_RUNNING_STREAMS_PER_CANISTER: usize = 100;
/// The most bytes a reply of the management canister can have.
const MAX_REPLY_BYTES: u64 = 2 * MIB;
/// How long a running stream may wait for its budget to fund a slot before it
/// fails.
pub(crate) const UNFUNDED_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// How long a stream may go without a read or write by its owner before it is
/// closed.
pub(crate) const INACTIVITY_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// How long an ended or failed stream is kept after it finished, for its owner
/// to read the rest of its data and to learn how it ended.
pub(crate) const FINISHED_RETENTION: Duration = Duration::from_secs(5 * 60);
/// How often streams pay their fees.
pub(crate) const FEE_INTERVAL: Duration = Duration::from_secs(10);
/// How long the budget must be able to pay the stream's fees beyond the slot
/// it opens, the first one included. Below that, the stream waits for funds
/// instead of failing at its next fee.
pub(crate) const FEE_RESERVE: Duration = Duration::from_secs(5 * 60);
/// How many slots in a row may time out before the stream fails.
pub(crate) const MAX_SLOT_TIMEOUTS: u32 = 3;

/// The method name of the stand-in request of a slot. Nothing replies to it.
const SLOT_METHOD_NAME: &str = "http_stream_slot";

/// What the stream functions need from the execution environment.
pub(crate) struct Env<'a> {
    pub cycles_account_manager: &'a CyclesAccountManager,
    pub own_subnet_type: SubnetType,
    pub registry_settings: &'a RegistryExecutionSettings,
    /// Whether streams are turned on: new ones can be opened, and running ones
    /// keep running.
    pub enabled: bool,
}

impl Env<'_> {
    /// Streams are offered only where outcalls are paid for: not on system
    /// subnets, where outcalls are free, and not on a free cost schedule.
    fn outcalls_paid(&self, state: &ReplicatedState) -> bool {
        self.own_subnet_type != SubnetType::System
            && state.get_own_cost_schedule() == CanisterCyclesCostSchedule::Normal
    }

    fn subnet_size(&self) -> NumberOfNodes {
        NumberOfNodes::from(self.registry_settings.node_ids.len() as u32)
    }

    /// What a slot of a stream run by `node` costs up front when its update
    /// carries at most `max_bytes`: the base fee of a non-replicated outcall
    /// without request bytes, and the allowance its node may spend.
    fn slot_cost(
        &self,
        state: &ReplicatedState,
        node: NodeId,
        max_bytes: u64,
    ) -> (CompoundCycles<HTTPOutcalls>, Cycles) {
        let base_fee = self.cycles_account_manager.http_request_base_fee(
            NumBytes::from(0),
            &Replication::NonReplicated(node),
            state.get_own_subnet_cycles_config(),
        );
        let allowance = self
            .cycles_account_manager
            .max_http_stream_slot_usage_fee(NumBytes::from(max_bytes), self.subnet_size());
        (base_fee, allowance)
    }

    /// What the budget of `stream` must hold to open its next slot: the slot's
    /// cost, and [`FEE_RESERVE`] of the stream's fees.
    fn next_slot_cost(&self, state: &ReplicatedState, stream: &HttpStream) -> Cycles {
        let (base_fee, allowance) =
            self.slot_cost(state, stream.node, MAX_SLOT_BYTES.min(stream.inbox_free()));
        let reserve = fee(self.cycles_account_manager, state, stream, FEE_RESERVE);
        base_fee.real() + allowance + reserve.real()
    }
}

/// The fee `stream` pays for `duration`: for its place while it runs, and for
/// the bytes it reserves.
fn fee(
    cycles_account_manager: &CyclesAccountManager,
    state: &ReplicatedState,
    stream: &HttpStream,
    duration: Duration,
) -> CompoundCycles<HTTPOutcalls> {
    cycles_account_manager.http_stream_fee(
        NumBytes::from(stream.reserved_bytes()),
        stream.is_running(),
        duration,
        state.get_own_subnet_cycles_config(),
    )
}

fn reject(message: impl ToString) -> UserError {
    UserError::new(ErrorCode::CanisterRejectedMessage, message)
}

fn info(env: &Env, state: &ReplicatedState, id: HttpStreamId) -> HttpStreamInfo {
    let stream = &state.metadata.subnet_call_context_manager.http_streams()[&id];
    let takes_writes = stream.is_running() && !stream.body_complete;
    HttpStreamInfo {
        status: stream.status.clone(),
        received: stream.received(),
        written: stream.written(),
        sent: stream.sent(),
        outbox_free: if takes_writes {
            stream.outbox_free()
        } else {
            0
        },
        budget: candid::Nat::from(stream.budget.get()),
        waiting_for_funds: stream.unfunded_since.is_some(),
        next_slot_cost: (stream.is_running() && stream.slot.is_none())
            .then(|| candid::Nat::from(env.next_slot_cost(state, stream).get())),
    }
}

/// Returns the stream `id` if `caller` owns it.
fn owned_stream(
    state: &mut ReplicatedState,
    caller: CanisterId,
    id: u64,
) -> Result<HttpStreamMut<'_>, UserError> {
    state
        .metadata
        .subnet_call_context_manager
        .http_stream_mut(&HttpStreamId::from(id))
        .filter(|stream| stream.owner == caller)
        .ok_or_else(|| reject(format!("Canister {caller} has no HTTP stream {id}.")))
}

/// Executes `http_stream_open`, paid with `payment`. On success the payment
/// becomes the stream's budget, which must fund the first slot and
/// [`FEE_RESERVE`] of the stream's fees. If the caller already has a stream
/// with the given tag, e.g. because the call is a retry, it gets that stream
/// back, and the payment tops up its budget.
pub(crate) fn open(
    env: &Env,
    state: &mut ReplicatedState,
    caller: CanisterId,
    payment: Cycles,
    args: HttpStreamOpenArgs,
    rng: &mut dyn Rng,
) -> Result<Vec<u8>, UserError> {
    let time = state.time();
    // Streams of an owner that is not on this subnet are closed as soon as
    // they are seen, so such a caller cannot open one.
    if state.canister_state(&caller).is_none() {
        return Err(reject(format!(
            "Canister {caller} is not on this subnet, so it cannot open HTTP streams here."
        )));
    }
    let index = state
        .metadata
        .subnet_call_context_manager
        .http_stream_index();
    if let Some(id) = args
        .tag
        .as_deref()
        .and_then(|tag| index.tagged(caller, tag))
    {
        let mut stream = state
            .metadata
            .subnet_call_context_manager
            .http_stream_mut(&id)
            .expect("the stream exists");
        stream.budget += payment;
        stream.last_owner_call = time;
        drop(stream);
        open_slot(env, state, id);
        return Ok(HttpStreamOpenResult { stream: id.get() }.encode());
    }

    if !env.outcalls_paid(state) {
        return Err(reject(
            "HTTP streams are offered only on subnets where HTTP outcalls are paid for.",
        ));
    }
    let method = CanisterHttpMethod::from(args.method);
    // Over HTTP/1.1, a GET or HEAD request whose body length is unknown goes
    // out without a body.
    if !args.body_complete && matches!(method, CanisterHttpMethod::GET | CanisterHttpMethod::HEAD) {
        return Err(reject(
            "The request body of a GET or HEAD stream must be complete at open.",
        ));
    }
    let headers = args.headers.get();
    validate_http_headers_and_body(headers, &[]).map_err(UserError::from)?;
    let body = args.body.unwrap_or_default();

    let inbox_capacity = args.inbox_capacity.unwrap_or(DEFAULT_BUFFER_BYTES);
    // A body that is complete at open needs no room for writes.
    let outbox_capacity = args.outbox_capacity.unwrap_or(if args.body_complete {
        body.len() as u64
    } else {
        DEFAULT_BUFFER_BYTES
    });
    if !(MIN_INBOX_BYTES..=MAX_BUFFER_BYTES).contains(&inbox_capacity) {
        return Err(reject(format!(
            "The inbox capacity must be between {MIN_INBOX_BYTES} and {MAX_BUFFER_BYTES} bytes."
        )));
    }
    if outbox_capacity > MAX_BUFFER_BYTES {
        return Err(reject(format!(
            "The outbox capacity must be at most {MAX_BUFFER_BYTES} bytes."
        )));
    }
    if body.len() as u64 > outbox_capacity {
        return Err(reject(format!(
            "The request body of {} bytes exceeds the outbox capacity of {outbox_capacity} bytes.",
            body.len()
        )));
    }

    let index = state
        .metadata
        .subnet_call_context_manager
        .http_stream_index();
    if index.running_of_owner(&caller) >= MAX_RUNNING_STREAMS_PER_CANISTER {
        return Err(reject(format!(
            "Canister {caller} already has the maximum of {MAX_RUNNING_STREAMS_PER_CANISTER} running HTTP streams."
        )));
    }
    let node = env
        .registry_settings
        .node_ids
        .iter()
        .copied()
        .filter(|node| index.running_on_node(node) < MAX_RUNNING_HTTP_STREAMS_PER_NODE)
        .choose(rng)
        .ok_or_else(|| reject("No node can take another HTTP stream."))?;

    let request = Arc::new(HttpStreamRequest {
        url: args.url,
        method,
        headers: Arc::new(
            headers
                .iter()
                .cloned()
                .map(CanisterHttpHeader::from)
                .collect(),
        ),
    });
    let mut stream = HttpStream::new(
        caller,
        args.tag,
        node,
        request,
        time,
        inbox_capacity,
        outbox_capacity,
        body,
        args.body_complete,
        Cycles::zero(),
    );
    if index.reserved_bytes() + stream.reserved_bytes() > MAX_HTTP_STREAM_RESERVED_BYTES {
        return Err(reject(
            "The subnet has no room for the buffers of another HTTP stream.",
        ));
    }

    let required = env.next_slot_cost(state, &stream);
    if payment < required {
        return Err(reject(format!(
            "http_stream_open was sent with {payment} cycles, but {required} cycles are required."
        )));
    }
    stream.budget = payment;
    let id = state
        .metadata
        .subnet_call_context_manager
        .push_http_stream(stream);
    open_slot(env, state, id);
    Ok(HttpStreamOpenResult { stream: id.get() }.encode())
}

/// Removes stream `id` and refunds its budget to its owner, after charging
/// the fees it owes since it last paid. A response can refund no more than its
/// call carried, so the budget goes back separately.
fn remove(
    cycles_account_manager: &CyclesAccountManager,
    state: &mut ReplicatedState,
    id: HttpStreamId,
) {
    let time = state.time();
    let cost_schedule = state.get_own_cost_schedule();
    let Some(stream) = state
        .metadata
        .subnet_call_context_manager
        .http_streams()
        .get(&id)
    else {
        return;
    };
    let owed = fee(
        cycles_account_manager,
        state,
        stream,
        time.saturating_duration_since(stream.fees_paid_until),
    );
    let stream = state
        .metadata
        .subnet_call_context_manager
        .remove_http_stream(&id)
        .expect("the stream exists");
    let paid = owed.real().min(stream.budget);
    observe_consumed_cycles(
        state,
        stream.owner,
        CompoundCycles::<HTTPOutcalls>::new(paid, cost_schedule).nominal(),
    );
    let refund = stream.budget - paid;
    if !refund.is_zero() {
        state.add_refund(stream.owner, refund);
    }
}

/// Closes the streams of `owner`, as when its memory was replaced and its code
/// cannot know them. Each slot open at that time is answered later, and its
/// unspent allowance goes to the owner.
pub(crate) fn close_streams_of(
    cycles_account_manager: &CyclesAccountManager,
    state: &mut ReplicatedState,
    owner: CanisterId,
) {
    let ids: Vec<_> = state
        .metadata
        .subnet_call_context_manager
        .http_streams()
        .iter()
        .filter(|(_, stream)| stream.owner == owner)
        .map(|(id, _)| *id)
        .collect();
    for id in ids {
        remove(cycles_account_manager, state, id);
    }
}

/// The reply of a read with `head` and the largest values of `status`'s info,
/// but no data, to size the data that fits.
fn read_reply_without_data(head: Option<HttpStreamHead>, status: HttpStreamStatus) -> usize {
    HttpStreamReadResult {
        head,
        offset: u64::MAX,
        data: vec![],
        info: HttpStreamInfo {
            status,
            received: u64::MAX,
            written: u64::MAX,
            sent: u64::MAX,
            outbox_free: u64::MAX,
            budget: candid::Nat::from(u128::MAX),
            waiting_for_funds: false,
            next_slot_cost: Some(candid::Nat::from(u128::MAX)),
        },
    }
    .encode()
    .len()
}

/// Executes `http_stream_read`. The payment tops up the stream's budget.
pub(crate) fn read(
    env: &Env,
    state: &mut ReplicatedState,
    caller: CanisterId,
    payment: Cycles,
    args: HttpStreamReadArgs,
) -> Result<Vec<u8>, UserError> {
    let time = state.time();
    let id = HttpStreamId::from(args.stream);
    let mut stream = owned_stream(state, caller, args.stream)?;
    // The owner has the head once it acknowledges body bytes.
    let head = if args.ack == 0 {
        stream.head().cloned()
    } else {
        None
    };
    // The data has to fit into the reply next to the head and the rest.
    let max_data = MAX_REPLY_BYTES
        .saturating_sub(read_reply_without_data(head.clone(), stream.status.clone()) as u64 + 16);
    let (offset, data) = stream
        .read(args.ack, args.max_bytes.unwrap_or(u64::MAX).min(max_data))
        .map_err(|received| {
            reject(format!(
                "Acknowledged {} response body bytes, but only {received} were received.",
                args.ack
            ))
        })?;
    stream.budget += payment;
    stream.last_owner_call = time;
    drop(stream);
    open_slot(env, state, id);
    Ok(HttpStreamReadResult {
        head,
        offset,
        data,
        info: info(env, state, id),
    }
    .encode())
}

/// Executes `http_stream_write`. The payment tops up the stream's budget.
pub(crate) fn write(
    env: &Env,
    state: &mut ReplicatedState,
    caller: CanisterId,
    payment: Cycles,
    args: HttpStreamWriteArgs,
) -> Result<Vec<u8>, UserError> {
    let time = state.time();
    let id = HttpStreamId::from(args.stream);
    let mut stream = owned_stream(state, caller, args.stream)?;
    stream
        .write(args.offset, &args.data, args.complete)
        .map_err(|err| match err {
            WriteError::Finished => {
                reject(format!("HTTP stream {} is no longer running.", args.stream))
            }
            WriteError::Gap { written } => reject(format!(
                "The write is at offset {}, but only {written} request body bytes were written.",
                args.offset
            )),
            WriteError::Complete => reject(format!(
                "The request body of HTTP stream {} is already complete.",
                args.stream
            )),
            WriteError::Full { free } => reject(format!(
                "The new bytes do not fit into the {free} free outbox bytes of HTTP stream {}.",
                args.stream
            )),
        })?;
    stream.budget += payment;
    stream.last_owner_call = time;
    drop(stream);
    open_slot(env, state, id);
    Ok(info(env, state, id).encode())
}

/// Executes `http_stream_close`, refunding the stream's budget. Closing a
/// stream the caller does not have, e.g. one it closed before, succeeds. An
/// open slot stays until its update or timeout arrives, which is then
/// discarded; its unspent allowance goes to the owner.
pub(crate) fn close(
    env: &Env,
    state: &mut ReplicatedState,
    caller: CanisterId,
    args: HttpStreamArgs,
) -> Vec<u8> {
    let id = HttpStreamId::from(args.stream);
    let owned = state
        .metadata
        .subnet_call_context_manager
        .http_streams()
        .get(&id)
        .is_some_and(|stream| stream.owner == caller);
    if owned {
        remove(env.cycles_account_manager, state, id);
    }
    EmptyBlob.encode()
}

/// Applies the answer to slot `callback` of stream `id`, opened at
/// `slot_opened`, and opens the stream's next slot.
pub(crate) fn apply_update(
    env: &Env,
    state: &mut ReplicatedState,
    id: HttpStreamId,
    callback: CallbackId,
    slot_opened: Time,
    payload: &Payload,
) {
    let time = state.time();
    // Consensus timed the slot out: the node did not answer it in time.
    let timed_out =
        matches!(payload, Payload::Reject(_)) && time >= slot_opened + HTTP_STREAM_SLOT_TIMEOUT;
    if timed_out {
        refund_timed_out_slot(state, id, callback);
    }
    let Some(mut stream) = state
        .metadata
        .subnet_call_context_manager
        .http_stream_mut(&id)
    else {
        // The stream was closed while the slot was open.
        return;
    };
    if stream.slot != Some(callback) {
        return;
    }
    stream.slot = None;
    // Nothing follows an end or a failure, e.g. when the node answered a slot
    // that was open when the stream failed.
    if !stream.is_running() {
        return;
    }
    match payload {
        Payload::Data(bytes) => {
            let applied = HttpStreamUpdate::decode(bytes)
                .map_err(|err| format!("could not decode the update: {err}"))
                .and_then(|update| stream.apply(update, time));
            match applied {
                Ok(()) => stream.slot_timeouts = 0,
                Err(err) => stream.finish(
                    HttpStreamStatus::Failed(HttpStreamFailure {
                        code: RejectCode::SysFatal as u32,
                        message: format!("The node of the stream sent an invalid update: {err}"),
                    }),
                    time,
                ),
            }
        }
        Payload::Reject(_) if timed_out => {
            stream.slot_timeouts += 1;
            if stream.slot_timeouts >= MAX_SLOT_TIMEOUTS {
                stream.finish(
                    HttpStreamStatus::Failed(HttpStreamFailure {
                        code: RejectCode::SysTransient as u32,
                        message: "The node of the stream is unavailable.".to_string(),
                    }),
                    time,
                );
            }
        }
        Payload::Reject(context) => stream.finish(
            HttpStreamStatus::Failed(HttpStreamFailure {
                code: context.code() as u32,
                message: context.message().clone(),
            }),
            time,
        ),
    }
    drop(stream);
    open_slot(env, state, id);
}

/// Refunds the allowance of slot `callback` of stream `id`, which consensus
/// timed out, to the stream's budget, or to its owner once the stream is gone,
/// and stops keeping the slot for late payment receipts. What the node would
/// have reported goes into the stream's next slot, so a late receipt for this
/// one would charge for it twice.
fn refund_timed_out_slot(state: &mut ReplicatedState, id: HttpStreamId, callback: CallbackId) {
    let manager = &mut state.metadata.subnet_call_context_manager;
    let Some(slot) = manager
        .delivered_canister_http_request_contexts
        .remove(&callback)
    else {
        return;
    };
    let refund = slot.refund_status.refundable_cycles - slot.refund_status.refunded_cycles;
    if let Some(mut stream) = manager.http_stream_mut(&id) {
        stream.budget += refund;
    } else {
        state.add_refund(slot.request.sender, refund);
    }
}

/// Opens a slot for stream `id` if it is running, has none and its budget
/// can fund one and [`FEE_RESERVE`] of its fees; otherwise marks the stream as
/// waiting for funds. A slot takes as many bytes as the inbox has room for, up
/// to [`MAX_SLOT_BYTES`]: the node answers a slot early only when the inbox
/// has grown since. While streams are turned off, no slot is opened.
fn open_slot(env: &Env, state: &mut ReplicatedState, id: HttpStreamId) {
    if !env.enabled {
        return;
    }
    let time = state.time();
    let cost_schedule = state.get_own_cost_schedule();
    let Some(stream) = state
        .metadata
        .subnet_call_context_manager
        .http_streams()
        .get(&id)
    else {
        return;
    };
    if !stream.is_running() || stream.slot.is_some() {
        return;
    }
    let node = stream.node;
    let max_bytes = MAX_SLOT_BYTES.min(stream.inbox_free());
    let (base_fee, allowance) = env.slot_cost(state, node, max_bytes);
    if env.next_slot_cost(state, stream) > stream.budget {
        state
            .metadata
            .subnet_call_context_manager
            .http_stream_mut(&id)
            .expect("the stream exists")
            .unfunded_since
            .get_or_insert(time);
        return;
    }
    let owner = stream.owner;
    // The node takes the request from the stream, so the slot carries no URL
    // and no headers. An outcall without a URL fails, so a replica that does
    // not know slots, e.g. after a rollback, cannot make a request from one.
    let context = CanisterHttpRequestContext {
        kind: CanisterHttpContextKind::StreamSlot { stream: id },
        request: Arc::new(Request {
            receiver: CanisterId::ic_00(),
            sender: owner,
            sender_reply_callback: state
                .metadata
                .subnet_call_context_manager
                .next_callback_id(),
            payment: Cycles::zero(),
            method_name: SLOT_METHOD_NAME.to_string(),
            method_payload: vec![],
            metadata: Default::default(),
            deadline: NO_DEADLINE,
            effective_canister_id: None,
        }),
        url: String::new(),
        max_response_bytes: Some(NumBytes::from(max_bytes)),
        headers: Arc::new(vec![]),
        body: None,
        http_method: stream.request.method,
        transform: None,
        time,
        replication: Replication::NonReplicated(stream.node),
        pricing_version: PricingVersion::PayAsYouGo,
        refund_status: RefundStatus {
            refundable_cycles: allowance,
            per_replica_allowance: allowance,
            refunded_cycles: Cycles::zero(),
            refunding_nodes: BTreeSet::new(),
        },
        registry_version: env.registry_settings.registry_version,
        subnet_size: env.subnet_size(),
        cost_schedule,
    };
    let callback = state
        .metadata
        .subnet_call_context_manager
        .push_context(SubnetCallContext::CanisterHttpRequest(context));
    let mut stream = state
        .metadata
        .subnet_call_context_manager
        .http_stream_mut(&id)
        .expect("the stream exists");
    stream.budget -= base_fee.real() + allowance;
    stream.slot = Some(callback);
    stream.unfunded_since = None;
    drop(stream);
    observe_consumed_cycles(state, owner, base_fee.nominal());
}

/// Records `nominal` cycles as consumed by `canister` for HTTP outcalls.
fn observe_consumed_cycles(
    state: &mut ReplicatedState,
    canister: CanisterId,
    nominal: NominalCycles,
) {
    state
        .metadata
        .subnet_metrics
        .observe_consumed_cycles_with_use_case(CyclesUseCase::HTTPOutcalls, nominal);
    if let Some(canister) = state.canister_state_make_mut(&canister) {
        canister
            .system_state
            .observe_consumed_cycles_for_https_outcall(nominal);
    }
}

/// Whether the owner of a stream is gone: deleted or moved to another subnet,
/// stopping or stopped, or without code, e.g. because it was uninstalled or
/// ran out of cycles. A reinstall, and loading a snapshot, close the owner's
/// streams right away, see [`close_streams_of`].
fn owner_gone(state: &ReplicatedState, owner: CanisterId) -> bool {
    state.canister_state(&owner).is_none_or(|canister| {
        canister.status() != CanisterStatusType::Running || canister.execution_state.is_none()
    })
}

/// Charges stream `id` the fees it owes since it last paid. A stream whose
/// budget cannot pay pays what it has and drops its buffered body bytes. It
/// fails if it was running, and an ended stream fails if the drop discarded
/// response bytes its owner had not read, so that the owner does not take a
/// cut-off response as complete. The head stays, so the owner still learns
/// the response status.
fn charge_fees(env: &Env, state: &mut ReplicatedState, id: HttpStreamId, time: Time) {
    let stream = &state.metadata.subnet_call_context_manager.http_streams()[&id];
    let owner = stream.owner;
    let owed = fee(
        env.cycles_account_manager,
        state,
        stream,
        time.saturating_duration_since(stream.fees_paid_until),
    );
    let cost_schedule = state.get_own_cost_schedule();
    let mut stream = state
        .metadata
        .subnet_call_context_manager
        .http_stream_mut(&id)
        .expect("the stream exists");
    stream.fees_paid_until = time;
    if owed.real() <= stream.budget {
        stream.budget -= owed.real();
        drop(stream);
        observe_consumed_cycles(state, owner, owed.nominal());
        return;
    }
    let paid =
        CompoundCycles::<HTTPOutcalls>::new(std::mem::take(&mut stream.budget), cost_schedule);
    let dropped_unread = stream.received() > stream.acknowledged();
    stream.drop_buffers();
    let failure = HttpStreamStatus::Failed(HttpStreamFailure {
        code: RejectCode::SysTransient as u32,
        message: "The stream's budget could not pay its fees.".to_string(),
    });
    if stream.is_running() {
        stream.finish(failure, time);
    } else if dropped_unread && stream.status == HttpStreamStatus::Ended {
        // Keeps the time it finished, and with it when it is removed.
        stream.status = failure;
    }
    drop(stream);
    observe_consumed_cycles(state, owner, paid.nominal());
}

/// Upkeep of all streams, once per round:
///  - closes the streams of owners that are gone (see [`owner_gone`]) or did
///    not read or write for [`INACTIVITY_TIMEOUT`];
///  - removes ended and failed streams [`FINISHED_RETENTION`] after they
///    finished;
///  - fails running streams while streams are turned off, and those whose node
///    left the subnet;
///  - every [`FEE_INTERVAL`], charges streams their fees;
///  - opens slots for running streams that have none, e.g. after a refund
///    topped up their budget;
///  - fails streams that waited too long for their budget to fund a slot.
///
/// Every removal refunds the stream's budget to its owner.
pub(crate) fn maintain(env: &Env, state: &mut ReplicatedState) {
    let time = state.time();
    let ids: Vec<_> = state
        .metadata
        .subnet_call_context_manager
        .http_streams()
        .keys()
        .copied()
        .collect();
    for id in ids {
        let stream = &state.metadata.subnet_call_context_manager.http_streams()[&id];
        let owner_gone = owner_gone(state, stream.owner);
        let inactive = time.saturating_duration_since(stream.last_owner_call) >= INACTIVITY_TIMEOUT;
        let expired = stream
            .finished_at
            .is_some_and(|finished| time.saturating_duration_since(finished) >= FINISHED_RETENTION);
        let fee_due = time.saturating_duration_since(stream.fees_paid_until) >= FEE_INTERVAL;
        if owner_gone || inactive || expired {
            remove(env.cycles_account_manager, state, id);
            continue;
        }
        let mut stream = state
            .metadata
            .subnet_call_context_manager
            .http_stream_mut(&id)
            .expect("the stream exists");
        if stream.is_running() {
            let failure = if !env.enabled {
                Some("HTTP streams were turned off on this subnet.")
            } else if !env.registry_settings.node_ids.contains(&stream.node) {
                // A finished stream needs no node: its owner can read the rest.
                Some("The node of the stream left the subnet.")
            } else {
                None
            };
            if let Some(message) = failure {
                stream.finish(
                    HttpStreamStatus::Failed(HttpStreamFailure {
                        code: RejectCode::SysTransient as u32,
                        message: message.to_string(),
                    }),
                    time,
                );
            }
        }
        drop(stream);
        if fee_due {
            charge_fees(env, state, id, time);
        }
        open_slot(env, state, id);
        let mut stream = state
            .metadata
            .subnet_call_context_manager
            .http_stream_mut(&id)
            .expect("the stream exists");
        if let Some(since) = stream.unfunded_since
            && time.saturating_duration_since(since) >= UNFUNDED_TIMEOUT
        {
            stream.finish(
                HttpStreamStatus::Failed(HttpStreamFailure {
                    code: RejectCode::SysTransient as u32,
                    message: "The stream's budget could not fund it for too long.".to_string(),
                }),
                time,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_management_canister_types_private::{BoundedHttpHeaders, HttpHeader, HttpMethod};
    use ic_test_utilities_execution_environment::{ExecutionTestBuilder, test_registry_settings};
    use ic_test_utilities_types::ids::{canister_test_id, node_test_id};
    use ic_types::canister_http::head_bytes;
    use rand::SeedableRng;

    const BUDGET: Cycles = Cycles::new(1_000_000_000_000);

    fn request(method: CanisterHttpMethod) -> Arc<HttpStreamRequest> {
        Arc::new(HttpStreamRequest {
            url: "https://example.com".to_string(),
            method,
            headers: Arc::new(vec![]),
        })
    }

    /// A state with a canister that has code, the canister's stream, which
    /// node 1 runs, and what execution charges with.
    fn state_with_stream() -> (
        ReplicatedState,
        CanisterId,
        HttpStreamId,
        CyclesAccountManager,
    ) {
        let mut test = ExecutionTestBuilder::new().build();
        let owner = test.universal_canister().unwrap();
        let cycles_account_manager = *test.cycles_account_manager();
        let mut state = test.state().clone();
        let time = state.time();
        let stream = state
            .metadata
            .subnet_call_context_manager
            .push_http_stream(HttpStream::new(
                owner,
                None,
                node_test_id(1),
                request(CanisterHttpMethod::GET),
                time,
                64 * KIB,
                0,
                vec![],
                true,
                BUDGET,
            ));
        (state, owner, stream, cycles_account_manager)
    }

    fn registry_settings(nodes: &[u64]) -> RegistryExecutionSettings {
        let mut registry_settings = test_registry_settings();
        registry_settings.node_ids = nodes.iter().map(|node| node_test_id(*node)).collect();
        registry_settings
    }

    /// The nodes of the subnet: nodes 1 and 2, or only node 2 once node 1 left.
    fn nodes(node_left: bool) -> &'static [u64] {
        if node_left { &[2] } else { &[1, 2] }
    }

    fn env<'a>(
        cycles_account_manager: &'a CyclesAccountManager,
        registry_settings: &'a RegistryExecutionSettings,
        enabled: bool,
    ) -> Env<'a> {
        Env {
            cycles_account_manager,
            own_subnet_type: SubnetType::Application,
            registry_settings,
            enabled,
        }
    }

    /// Runs the upkeep of streams, with node 1 in the subnet unless it left.
    fn maintain_with(
        state: &mut ReplicatedState,
        cycles_account_manager: &CyclesAccountManager,
        node_left: bool,
        enabled: bool,
    ) {
        let registry_settings = registry_settings(nodes(node_left));
        maintain(
            &env(cycles_account_manager, &registry_settings, enabled),
            state,
        );
    }

    fn stream(state: &ReplicatedState, stream: HttpStreamId) -> Option<&HttpStream> {
        state
            .metadata
            .subnet_call_context_manager
            .http_streams()
            .get(&stream)
    }

    fn stream_mut(state: &mut ReplicatedState, stream: HttpStreamId) -> HttpStreamMut<'_> {
        state
            .metadata
            .subnet_call_context_manager
            .http_stream_mut(&stream)
            .unwrap()
    }

    /// What stream `id` owes for `duration`, as it is now.
    fn owed(
        state: &ReplicatedState,
        cycles_account_manager: &CyclesAccountManager,
        id: HttpStreamId,
        duration: Duration,
    ) -> Cycles {
        fee(
            cycles_account_manager,
            state,
            stream(state, id).unwrap(),
            duration,
        )
        .real()
    }

    fn failure(stream: &HttpStream) -> &str {
        match &stream.status {
            HttpStreamStatus::Failed(failure) => &failure.message,
            status => panic!("unexpected status {status:?}"),
        }
    }

    fn head() -> HttpStreamHead {
        HttpStreamHead {
            status: 200,
            headers: vec![HttpHeader {
                name: "content-type".to_string(),
                value: "text/plain".to_string(),
            }],
        }
    }

    fn open_args(method: HttpMethod, body_complete: bool) -> HttpStreamOpenArgs {
        HttpStreamOpenArgs {
            url: "https://example.com".to_string(),
            method,
            headers: BoundedHttpHeaders::new(vec![]),
            body: None,
            body_complete,
            inbox_capacity: None,
            outbox_capacity: None,
            tag: None,
        }
    }

    fn open_with(
        state: &mut ReplicatedState,
        cycles_account_manager: &CyclesAccountManager,
        nodes: &[u64],
        caller: CanisterId,
        args: HttpStreamOpenArgs,
    ) -> Result<HttpStreamId, UserError> {
        let registry_settings = registry_settings(nodes);
        let mut rng = rand::rngs::StdRng::seed_from_u64(0);
        open(
            &env(cycles_account_manager, &registry_settings, true),
            state,
            caller,
            BUDGET,
            args,
            &mut rng,
        )
        .map(|reply| HttpStreamId::from(HttpStreamOpenResult::decode(&reply).unwrap().stream))
    }

    #[test]
    fn streams_stay_while_their_owner_and_node_do() {
        let (mut state, _, id, cycles_account_manager) = state_with_stream();
        maintain_with(&mut state, &cycles_account_manager, false, true);
        assert!(stream(&state, id).is_some());
    }

    #[test]
    fn running_streams_of_nodes_that_left_the_subnet_fail_and_finished_ones_stay() {
        let (mut state, _, id, cycles_account_manager) = state_with_stream();
        maintain_with(&mut state, &cycles_account_manager, true, true);
        assert!(failure(stream(&state, id).unwrap()).contains("left the subnet"));

        // Reading a finished stream needs no node.
        let (mut state, _, id, cycles_account_manager) = state_with_stream();
        let time = state.time();
        stream_mut(&mut state, id).finish(HttpStreamStatus::Ended, time);
        maintain_with(&mut state, &cycles_account_manager, true, true);
        assert_eq!(stream(&state, id).unwrap().status, HttpStreamStatus::Ended);
    }

    #[test]
    fn streams_of_owners_that_are_gone_are_closed() {
        // The owner was deleted, or a split moved it to another subnet.
        let (mut state, owner, id, cycles_account_manager) = state_with_stream();
        state.take_canister_state(&owner).unwrap();
        maintain_with(&mut state, &cycles_account_manager, false, true);
        assert!(stream(&state, id).is_none());
        assert_eq!(state.refunds().total(), BUDGET);
    }

    #[test]
    fn streams_of_owners_without_code_are_closed() {
        // As when the owner ran out of cycles: its code and history are gone,
        // but it is still running.
        let (mut state, owner, id, cycles_account_manager) = state_with_stream();
        let canister = state.canister_state_make_mut(&owner).unwrap();
        canister.execution_state = None;
        canister.system_state.clear_canister_history();
        maintain_with(&mut state, &cycles_account_manager, false, true);
        assert!(stream(&state, id).is_none());
    }

    #[test]
    fn closing_the_streams_of_an_owner_leaves_those_of_others() {
        let (mut state, owner, id, cycles_account_manager) = state_with_stream();
        let time = state.time();
        let other = state
            .metadata
            .subnet_call_context_manager
            .push_http_stream(HttpStream::new(
                canister_test_id(1_000),
                None,
                node_test_id(1),
                request(CanisterHttpMethod::GET),
                time,
                64 * KIB,
                0,
                vec![],
                true,
                BUDGET,
            ));
        close_streams_of(&cycles_account_manager, &mut state, owner);
        assert!(stream(&state, id).is_none());
        assert!(stream(&state, other).is_some());
        assert_eq!(state.refunds().total(), BUDGET);
    }

    #[test]
    fn turning_streams_off_fails_running_streams_and_opens_no_slots() {
        let (mut state, _, id, cycles_account_manager) = state_with_stream();
        maintain_with(&mut state, &cycles_account_manager, false, false);
        let failed = stream(&state, id).unwrap();
        assert!(failure(failed).contains("turned off"));
        assert_eq!(failed.slot, None);
        assert!(
            state
                .metadata
                .subnet_call_context_manager
                .canister_http_request_contexts
                .is_empty()
        );
    }

    #[test]
    fn finished_streams_are_removed_5_minutes_after_they_finished() {
        let (mut state, _, id, cycles_account_manager) = state_with_stream();
        let time = state.time();
        stream_mut(&mut state, id).finish(HttpStreamStatus::Ended, time);
        // The owner's reads do not keep the stream.
        state.metadata.batch_time += FINISHED_RETENTION - Duration::from_secs(1);
        let time = state.time();
        stream_mut(&mut state, id).last_owner_call = time;
        maintain_with(&mut state, &cycles_account_manager, false, true);
        // What is left after paying the fees until now.
        let budget = stream(&state, id).unwrap().budget;
        assert!(budget < BUDGET);
        let last_second = owed(&state, &cycles_account_manager, id, Duration::from_secs(1));
        state.metadata.batch_time += Duration::from_secs(1);
        maintain_with(&mut state, &cycles_account_manager, false, true);
        assert!(stream(&state, id).is_none());
        assert_eq!(state.refunds().total(), budget - last_second);
    }

    #[test]
    fn removal_charges_the_fees_owed_since_the_last_charge() {
        let (mut state, owner, id, cycles_account_manager) = state_with_stream();
        let elapsed = FEE_INTERVAL - Duration::from_secs(1);
        let owed = owed(&state, &cycles_account_manager, id, elapsed);
        assert!(owed > Cycles::zero());
        state.metadata.batch_time += elapsed;
        let registry_settings = registry_settings(nodes(false));
        close(
            &env(&cycles_account_manager, &registry_settings, true),
            &mut state,
            owner,
            HttpStreamArgs { stream: id.get() },
        );
        assert!(stream(&state, id).is_none());
        assert_eq!(state.refunds().total(), BUDGET - owed);
    }

    #[test]
    fn stream_that_cannot_pay_its_fees_fails() {
        let (mut state, _, id, cycles_account_manager) = state_with_stream();
        stream_mut(&mut state, id).budget = Cycles::new(1);
        state.metadata.batch_time += FEE_INTERVAL;
        maintain_with(&mut state, &cycles_account_manager, false, true);
        let failed = stream(&state, id).unwrap();
        assert_eq!(failed.budget, Cycles::zero());
        assert!(failure(failed).contains("fees"));
    }

    /// An ended stream whose owner has not read the response yet.
    fn ended_with_unread_data() -> (
        ReplicatedState,
        CanisterId,
        HttpStreamId,
        CyclesAccountManager,
    ) {
        let (mut state, owner, id, cycles_account_manager) = state_with_stream();
        let time = state.time();
        stream_mut(&mut state, id)
            .apply(
                HttpStreamUpdate {
                    head: Some(head()),
                    offset: 0,
                    data: vec![1; 1000],
                    sent: 0,
                    end: true,
                },
                time,
            )
            .unwrap();
        (state, owner, id, cycles_account_manager)
    }

    #[test]
    fn an_ended_stream_that_cannot_pay_fails_if_it_drops_unread_data() {
        let (mut state, _, id, cycles_account_manager) = ended_with_unread_data();
        stream_mut(&mut state, id).budget = Cycles::new(1);
        state.metadata.batch_time += FEE_INTERVAL;
        maintain_with(&mut state, &cycles_account_manager, false, true);
        let stream = stream(&state, id).unwrap();
        // The owner does not take the cut-off response as complete, and still
        // learns its status.
        assert!(failure(stream).contains("fees"));
        assert_eq!(stream.head(), Some(&head()));
        assert_eq!(stream.inbox_bytes(), head_bytes(&head()));
    }

    #[test]
    fn an_ended_stream_read_in_full_stays_ended_when_it_cannot_pay() {
        let (mut state, _, id, cycles_account_manager) = ended_with_unread_data();
        let mut ended = stream_mut(&mut state, id);
        ended.read(1000, u64::MAX).unwrap();
        ended.budget = Cycles::new(1);
        drop(ended);
        state.metadata.batch_time += FEE_INTERVAL;
        maintain_with(&mut state, &cycles_account_manager, false, true);
        assert_eq!(stream(&state, id).unwrap().status, HttpStreamStatus::Ended);
    }

    #[test]
    fn slots_open_only_with_a_reserve_for_the_fees() {
        let (mut state, _, id, cycles_account_manager) = state_with_stream();
        let registry_settings = registry_settings(nodes(false));
        let env = env(&cycles_account_manager, &registry_settings, true);
        let needed = env.next_slot_cost(&state, stream(&state, id).unwrap());
        let reserve = owed(&state, &cycles_account_manager, id, FEE_RESERVE);
        assert!(reserve > Cycles::zero());
        // Without the reserve, the stream waits for funds instead of opening a
        // slot that its next fee would then fail.
        stream_mut(&mut state, id).budget = needed - Cycles::new(1);
        maintain(&env, &mut state);
        let waiting = stream(&state, id).unwrap();
        assert_eq!(waiting.slot, None);
        assert!(waiting.unfunded_since.is_some());
        assert!(waiting.is_running());

        stream_mut(&mut state, id).budget = needed;
        maintain(&env, &mut state);
        let funded = stream(&state, id).unwrap();
        assert!(funded.slot.is_some());
        assert_eq!(funded.unfunded_since, None);
        assert!(funded.budget >= reserve);
    }

    #[test]
    fn an_answer_to_a_slot_open_when_the_stream_failed_is_ignored() {
        let (mut state, _, id, cycles_account_manager) = state_with_stream();
        maintain_with(&mut state, &cycles_account_manager, false, true);
        let slot = stream(&state, id).unwrap().slot.unwrap();
        let slot_opened = state.time();
        maintain_with(&mut state, &cycles_account_manager, false, false);
        assert!(failure(stream(&state, id).unwrap()).contains("turned off"));

        let update = HttpStreamUpdate {
            head: Some(head()),
            offset: 0,
            data: b"late".to_vec(),
            sent: 0,
            end: true,
        };
        let registry_settings = registry_settings(nodes(false));
        apply_update(
            &env(&cycles_account_manager, &registry_settings, false),
            &mut state,
            id,
            slot,
            slot_opened,
            &Payload::Data(update.encode()),
        );
        let failed = stream(&state, id).unwrap();
        assert!(failure(failed).contains("turned off"));
        assert_eq!(failed.received(), 0);
        assert_eq!(failed.head(), None);
        assert_eq!(failed.slot, None);
    }

    #[test]
    fn the_index_follows_streams_as_they_are_added_finish_and_are_removed() {
        let (mut state, owner, first, cycles_account_manager) = state_with_stream();
        let time = state.time();
        let manager = &mut state.metadata.subnet_call_context_manager;
        let tagged = manager.push_http_stream(HttpStream::new(
            owner,
            Some(b"tag".to_vec()),
            node_test_id(2),
            request(CanisterHttpMethod::POST),
            time,
            MIB,
            MIB,
            vec![],
            false,
            BUDGET,
        ));
        let index = manager.http_stream_index();
        assert_eq!(index.tagged(owner, b"tag"), Some(tagged));
        assert_eq!(index.running_of_owner(&owner), 2);
        assert_eq!(index.running_on_node(&node_test_id(1)), 1);
        assert_eq!(index.running_on_node(&node_test_id(2)), 1);
        let reserved = |manager: &ic_replicated_state::metadata_state::subnet_call_context_manager::SubnetCallContextManager| {
            manager
                .http_streams()
                .values()
                .map(HttpStream::reserved_bytes)
                .sum::<u64>()
        };
        assert_eq!(index.reserved_bytes(), reserved(manager));

        stream_mut(&mut state, tagged).finish(HttpStreamStatus::Ended, time);
        let index = state
            .metadata
            .subnet_call_context_manager
            .http_stream_index();
        assert_eq!(index.running_of_owner(&owner), 1);
        assert_eq!(index.running_on_node(&node_test_id(2)), 0);
        // A finished stream still reserves its bytes, and its tag.
        assert_eq!(
            index.reserved_bytes(),
            reserved(&state.metadata.subnet_call_context_manager)
        );
        assert_eq!(index.tagged(owner, b"tag"), Some(tagged));

        close_streams_of(&cycles_account_manager, &mut state, owner);
        let manager = &state.metadata.subnet_call_context_manager;
        assert!(manager.http_streams().is_empty());
        assert_eq!(manager.http_stream_index(), &Default::default());
        let _ = first;
    }

    #[test]
    fn open_requires_the_body_of_a_get_or_head_stream_at_open() {
        let (mut state, owner, _, cycles_account_manager) = state_with_stream();
        for method in [HttpMethod::GET, HttpMethod::HEAD] {
            let err = open_with(
                &mut state,
                &cycles_account_manager,
                &[1, 2],
                owner,
                open_args(method, false),
            )
            .unwrap_err();
            assert!(
                err.description().contains("must be complete at open"),
                "{err}"
            );
        }
        assert!(
            open_with(
                &mut state,
                &cycles_account_manager,
                &[1, 2],
                owner,
                open_args(HttpMethod::GET, true),
            )
            .is_ok()
        );
        assert!(
            open_with(
                &mut state,
                &cycles_account_manager,
                &[1, 2],
                owner,
                open_args(HttpMethod::POST, false),
            )
            .is_ok()
        );
    }

    #[test]
    fn open_rejects_callers_on_other_subnets() {
        let (mut state, _, _, cycles_account_manager) = state_with_stream();
        let err = open_with(
            &mut state,
            &cycles_account_manager,
            &[1, 2],
            canister_test_id(1_000),
            open_args(HttpMethod::GET, true),
        )
        .unwrap_err();
        assert!(err.description().contains("not on this subnet"), "{err}");
    }

    /// Pushes `count` running streams of `owner` that `node` runs.
    fn push_running(state: &mut ReplicatedState, owner: CanisterId, node: u64, count: usize) {
        let time = state.time();
        for _ in 0..count {
            state
                .metadata
                .subnet_call_context_manager
                .push_http_stream(HttpStream::new(
                    owner,
                    None,
                    node_test_id(node),
                    request(CanisterHttpMethod::GET),
                    time,
                    MIN_INBOX_BYTES,
                    0,
                    vec![],
                    true,
                    Cycles::zero(),
                ));
        }
    }

    #[test]
    fn open_limits_the_running_streams_of_a_node() {
        let (mut state, owner, first, cycles_account_manager) = state_with_stream();
        // Node 1 runs the first stream; others' streams fill it up.
        for owner in 0..(MAX_RUNNING_HTTP_STREAMS_PER_NODE as u64 - 1) / 50 + 1 {
            push_running(&mut state, canister_test_id(2_000 + owner), 1, 50);
        }
        let running = state
            .metadata
            .subnet_call_context_manager
            .http_stream_index()
            .running_on_node(&node_test_id(1));
        assert!(running >= MAX_RUNNING_HTTP_STREAMS_PER_NODE);
        let err = open_with(
            &mut state,
            &cycles_account_manager,
            &[1],
            owner,
            open_args(HttpMethod::GET, true),
        )
        .unwrap_err();
        assert!(err.description().contains("No node can take"), "{err}");

        // Finished streams hold no place.
        let time = state.time();
        let surplus = running + 1 - MAX_RUNNING_HTTP_STREAMS_PER_NODE;
        let ids: Vec<_> = state
            .metadata
            .subnet_call_context_manager
            .http_streams()
            .keys()
            .copied()
            .filter(|id| *id != first)
            .take(surplus)
            .collect();
        for id in ids {
            stream_mut(&mut state, id).finish(HttpStreamStatus::Ended, time);
        }
        assert!(
            open_with(
                &mut state,
                &cycles_account_manager,
                &[1],
                owner,
                open_args(HttpMethod::GET, true),
            )
            .is_ok()
        );
    }

    #[test]
    fn open_limits_the_running_streams_of_a_canister() {
        let (mut state, owner, first, cycles_account_manager) = state_with_stream();
        push_running(&mut state, owner, 2, MAX_RUNNING_STREAMS_PER_CANISTER - 1);
        let err = open_with(
            &mut state,
            &cycles_account_manager,
            &[1, 2],
            owner,
            open_args(HttpMethod::GET, true),
        )
        .unwrap_err();
        assert!(err.description().contains("running HTTP streams"), "{err}");

        let time = state.time();
        stream_mut(&mut state, first).finish(HttpStreamStatus::Ended, time);
        assert!(
            open_with(
                &mut state,
                &cycles_account_manager,
                &[1, 2],
                owner,
                open_args(HttpMethod::GET, true),
            )
            .is_ok()
        );
    }

    #[test]
    fn open_limits_the_bytes_streams_reserve() {
        let (mut state, owner, _, cycles_account_manager) = state_with_stream();
        let time = state.time();
        let reserved = state
            .metadata
            .subnet_call_context_manager
            .http_stream_index()
            .reserved_bytes();
        // A stream that reserves all but less than a new stream needs.
        state
            .metadata
            .subnet_call_context_manager
            .push_http_stream(HttpStream::new(
                canister_test_id(1_000),
                None,
                node_test_id(2),
                request(CanisterHttpMethod::GET),
                time,
                MAX_HTTP_STREAM_RESERVED_BYTES - reserved - DEFAULT_BUFFER_BYTES,
                0,
                vec![],
                true,
                Cycles::zero(),
            ));
        let err = open_with(
            &mut state,
            &cycles_account_manager,
            &[1, 2],
            owner,
            open_args(HttpMethod::GET, true),
        )
        .unwrap_err();
        assert!(
            err.description().contains("no room for the buffers"),
            "{err}"
        );
    }

    #[test]
    fn open_checks_the_buffers_it_is_asked_for() {
        let (mut state, owner, _, cycles_account_manager) = state_with_stream();
        let mut open = |args: HttpStreamOpenArgs| {
            open_with(&mut state, &cycles_account_manager, &[1, 2], owner, args)
        };
        let base = || open_args(HttpMethod::POST, false);
        let err = open(HttpStreamOpenArgs {
            body: Some(vec![0; 5]),
            outbox_capacity: Some(4),
            ..base()
        })
        .unwrap_err();
        assert!(
            err.description().contains("exceeds the outbox capacity"),
            "{err}"
        );
        for inbox_capacity in [MIN_INBOX_BYTES - 1, MAX_BUFFER_BYTES + 1] {
            let err = open(HttpStreamOpenArgs {
                inbox_capacity: Some(inbox_capacity),
                ..base()
            })
            .unwrap_err();
            assert!(err.description().contains("inbox capacity"), "{err}");
        }
        let err = open(HttpStreamOpenArgs {
            outbox_capacity: Some(MAX_BUFFER_BYTES + 1),
            ..base()
        })
        .unwrap_err();
        assert!(err.description().contains("outbox capacity"), "{err}");
    }

    #[test]
    fn replies_report_the_stream_after_the_slot_the_call_opened() {
        let (mut state, owner, id, cycles_account_manager) = state_with_stream();
        let registry_settings = registry_settings(nodes(false));
        let env = env(&cycles_account_manager, &registry_settings, true);
        stream_mut(&mut state, id).budget = Cycles::zero();
        maintain(&env, &mut state);
        let read_args = HttpStreamReadArgs {
            stream: id.get(),
            ack: 0,
            max_bytes: None,
        };
        let reply = read(&env, &mut state, owner, Cycles::zero(), read_args).unwrap();
        let info = HttpStreamReadResult::decode(&reply).unwrap().info;
        let needed = env.next_slot_cost(&state, stream(&state, id).unwrap());
        assert!(info.waiting_for_funds);
        assert_eq!(info.next_slot_cost, Some(candid::Nat::from(needed.get())));
        // The body is complete: no write can take anything.
        assert_eq!(info.outbox_free, 0);

        let reply = read(&env, &mut state, owner, needed, read_args).unwrap();
        let info = HttpStreamReadResult::decode(&reply).unwrap().info;
        let stream = stream(&state, id).unwrap();
        assert!(stream.slot.is_some());
        assert_eq!(info.budget, candid::Nat::from(stream.budget.get()));
        assert!(!info.waiting_for_funds);
        assert_eq!(info.next_slot_cost, None);
    }
}
