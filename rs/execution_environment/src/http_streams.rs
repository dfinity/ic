//! The HTTP stream methods of the management canister, and the upkeep of open
//! streams.
//!
//! A stream's node reports on the stream in updates, each answering a slot:
//! an outcall context of kind [`CanisterHttpContextKind::StreamSlot`] that
//! this module opens and funds from the stream's budget. See
//! [`ic_types::canister_http::HttpStreamUpdate`].
use ic_cycles_account_manager::CyclesAccountManager;
use ic_error_types::{ErrorCode, RejectCode, UserError};
use ic_interfaces::execution_environment::RegistryExecutionSettings;
use ic_management_canister_types_private::{
    CanisterChangeDetails, CanisterInstallMode, CanisterStatusType, EmptyBlob, HttpStreamArgs,
    HttpStreamFailure, HttpStreamInfo, HttpStreamListEntry, HttpStreamListResult,
    HttpStreamOpenArgs, HttpStreamOpenResult, HttpStreamReadArgs, HttpStreamReadResult,
    HttpStreamStatus, HttpStreamWriteArgs, Payload as _,
};
use ic_registry_subnet_type::SubnetType;
use ic_replicated_state::{
    ReplicatedState,
    metadata_state::subnet_call_context_manager::{
        SubnetCallContext,
        http_stream::{HttpStream, WriteError},
    },
};
use ic_types::{
    CanisterId, NodeId, NumBytes, NumberOfNodes, Time,
    canister_http::{
        CanisterHttpContextKind, CanisterHttpHeader, CanisterHttpRequestContext,
        HTTP_STREAM_SLOT_TIMEOUT, HttpStreamId, HttpStreamRequest, HttpStreamUpdate,
        MAX_CANISTER_HTTP_RESPONSE_BYTES, MAX_HTTP_STREAMS_PER_SUBNET, PricingVersion,
        RefundStatus, Replication, validate_http_headers_and_body,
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

/// The inbox and outbox capacity of a stream that does not choose its own.
pub(crate) const DEFAULT_BUFFER_BYTES: u64 = MIB;
/// The largest inbox or outbox a stream can choose.
pub(crate) const MAX_BUFFER_BYTES: u64 = 10 * MIB;
/// The smallest inbox a stream can choose: room for a large response head.
pub(crate) const MIN_INBOX_BYTES: u64 = 64 * KIB;
/// The most response bytes a single update can carry.
pub(crate) const MAX_SLOT_BYTES: u64 = MAX_CANISTER_HTTP_RESPONSE_BYTES;
pub(crate) const MAX_STREAMS_PER_CANISTER: usize = 100;
pub(crate) const MAX_STREAMS_PER_NODE: usize = 200;
/// The most buffer bytes all streams of a subnet can reserve.
pub(crate) const MAX_RESERVED_BYTES_PER_SUBNET: u64 = 256 * MIB;
/// The most bytes a reply of the management canister can have.
const MAX_REPLY_BYTES: u64 = 2 * MIB;
/// How long a running stream may wait for its budget to fund a slot before it
/// fails.
pub(crate) const UNFUNDED_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// How long a stream may go without a read or write by its owner before it is
/// closed.
pub(crate) const INACTIVITY_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// How long an ended or failed stream whose data was acknowledged is kept
/// after it finished or its owner last read or wrote, whichever is later.
pub(crate) const FINISHED_RETENTION: Duration = Duration::from_secs(5 * 60);
/// How often streams pay for the buffer bytes they reserve.
pub(crate) const BUFFER_FEE_INTERVAL: Duration = Duration::from_secs(10);
/// How long the budget of a new stream must be able to pay for its buffers,
/// on top of its first slot.
pub(crate) const OPEN_BUFFER_FEE_DURATION: Duration = Duration::from_secs(5 * 60);
/// How many slots in a row may time out before the stream fails.
pub(crate) const MAX_SLOT_TIMEOUTS: u32 = 3;

/// The method name of the stand-in request of a slot. Nothing replies to it.
const SLOT_METHOD_NAME: &str = "http_stream_slot";

/// What the stream functions need from the execution environment.
pub(crate) struct Env<'a> {
    pub cycles_account_manager: &'a CyclesAccountManager,
    pub own_subnet_type: SubnetType,
    pub registry_settings: &'a RegistryExecutionSettings,
}

impl Env<'_> {
    /// HTTP outcalls are free on system subnets, despite their normal cost
    /// schedule.
    fn cost_schedule(&self, state: &ReplicatedState) -> CanisterCyclesCostSchedule {
        match self.own_subnet_type {
            SubnetType::System => CanisterCyclesCostSchedule::Free,
            SubnetType::Application | SubnetType::VerifiedApplication | SubnetType::CloudEngine => {
                state.get_own_cost_schedule()
            }
        }
    }

    fn subnet_size(&self) -> NumberOfNodes {
        NumberOfNodes::from(self.registry_settings.node_ids.len() as u32)
    }

    /// The base fee of a non-replicated outcall with `request_bytes` request
    /// bytes, which is what opening a stream costs, and with none, which is
    /// what each slot costs on top of its allowance.
    fn base_fee(
        &self,
        state: &ReplicatedState,
        request_bytes: u64,
        node: NodeId,
    ) -> CompoundCycles<HTTPOutcalls> {
        let mut cycles_config = state.get_own_subnet_cycles_config();
        cycles_config.cost_schedule = self.cost_schedule(state);
        self.cycles_account_manager.http_request_base_fee(
            NumBytes::from(request_bytes),
            &Replication::NonReplicated(node),
            cycles_config,
        )
    }

    /// The fee for reserving `reserved_bytes` of buffers for `duration`.
    fn buffer_fee(
        &self,
        state: &ReplicatedState,
        reserved_bytes: u64,
        duration: Duration,
    ) -> CompoundCycles<HTTPOutcalls> {
        let mut cycles_config = state.get_own_subnet_cycles_config();
        cycles_config.cost_schedule = self.cost_schedule(state);
        self.cycles_account_manager.http_stream_buffer_fee(
            NumBytes::from(reserved_bytes),
            duration,
            cycles_config,
        )
    }

    /// What a slot of a stream run by `node` costs up front when its update
    /// carries at most `max_bytes`: its base fee, and the allowance its node
    /// may spend, which is nothing on a free cost schedule.
    fn slot_cost(
        &self,
        state: &ReplicatedState,
        node: NodeId,
        max_bytes: u64,
    ) -> (CompoundCycles<HTTPOutcalls>, Cycles) {
        let allowance = match self.cost_schedule(state) {
            CanisterCyclesCostSchedule::Free => Cycles::zero(),
            CanisterCyclesCostSchedule::Normal => self
                .cycles_account_manager
                .max_http_stream_slot_usage_fee(NumBytes::from(max_bytes), self.subnet_size()),
        };
        (self.base_fee(state, 0, node), allowance)
    }
}

fn reject(message: impl ToString) -> UserError {
    UserError::new(ErrorCode::CanisterRejectedMessage, message)
}

fn info(stream: &HttpStream) -> HttpStreamInfo {
    HttpStreamInfo {
        status: stream.status.clone(),
        received: stream.received(),
        written: stream.written(),
        outbox_free: stream.outbox_free(),
        budget: candid::Nat::from(stream.budget.get()),
    }
}

/// Returns the stream `id` if `caller` owns it.
fn owned_stream(
    state: &mut ReplicatedState,
    caller: CanisterId,
    id: u64,
) -> Result<&mut HttpStream, UserError> {
    state
        .metadata
        .subnet_call_context_manager
        .http_streams
        .get_mut(&HttpStreamId::from(id))
        .filter(|stream| stream.owner == caller)
        .ok_or_else(|| reject(format!("Canister {caller} has no HTTP stream {id}.")))
}

/// Returns the caller's stream with `tag`, if any.
fn tagged_stream(state: &ReplicatedState, caller: CanisterId, tag: &[u8]) -> Option<HttpStreamId> {
    state
        .metadata
        .subnet_call_context_manager
        .http_streams
        .iter()
        .find(|(_, stream)| stream.owner == caller && stream.tag.as_deref() == Some(tag))
        .map(|(id, _)| *id)
}

/// Executes `http_stream_open`, paid with `payment`. On success the payment,
/// minus the open fee, becomes the stream's budget. If the caller already has
/// a stream with the given tag, e.g. because the call is a retry, it gets that
/// stream back, and the payment tops up its budget.
pub(crate) fn open(
    env: &Env,
    state: &mut ReplicatedState,
    caller: CanisterId,
    payment: Cycles,
    args: HttpStreamOpenArgs,
    rng: &mut dyn Rng,
) -> Result<Vec<u8>, UserError> {
    let time = state.time();
    if let Some(id) = args
        .tag
        .as_deref()
        .and_then(|tag| tagged_stream(state, caller, tag))
    {
        let stream = state
            .metadata
            .subnet_call_context_manager
            .http_streams
            .get_mut(&id)
            .expect("the stream exists");
        stream.budget += payment;
        stream.last_owner_call = time;
        open_slot(env, state, id);
        return Ok(HttpStreamOpenResult { stream: id.get() }.encode());
    }

    let headers = args.headers.get();
    validate_http_headers_and_body(headers, &[]).map_err(UserError::from)?;
    let body = args.body.unwrap_or_default();

    let inbox_capacity = args.inbox_capacity.unwrap_or(DEFAULT_BUFFER_BYTES);
    let outbox_capacity = args.outbox_capacity.unwrap_or(DEFAULT_BUFFER_BYTES);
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

    let streams = &state.metadata.subnet_call_context_manager.http_streams;
    if streams.len() >= MAX_HTTP_STREAMS_PER_SUBNET {
        return Err(reject(format!(
            "The subnet already has the maximum of {MAX_HTTP_STREAMS_PER_SUBNET} HTTP streams."
        )));
    }
    if streams
        .values()
        .filter(|stream| stream.owner == caller)
        .count()
        >= MAX_STREAMS_PER_CANISTER
    {
        return Err(reject(format!(
            "Canister {caller} already has the maximum of {MAX_STREAMS_PER_CANISTER} HTTP streams."
        )));
    }
    let reserved: u64 = streams.values().map(HttpStream::reserved_bytes).sum();
    let node = env
        .registry_settings
        .node_ids
        .iter()
        .copied()
        .filter(|node| {
            streams
                .values()
                .filter(|stream| stream.node == *node)
                .count()
                < MAX_STREAMS_PER_NODE
        })
        .choose(rng)
        .ok_or_else(|| reject("No node can take another HTTP stream."))?;
    let owner_version = state
        .canister_state(&caller)
        .map(|canister| canister.system_state.canister_version())
        .ok_or_else(|| reject(format!("Canister {caller} not found.")))?;

    let request_bytes = args.url.len() as u64
        + headers
            .iter()
            .map(|header| (header.name.len() + header.value.len()) as u64)
            .sum::<u64>()
        + body.len() as u64;
    let request = Arc::new(HttpStreamRequest {
        url: args.url,
        method: args.method.into(),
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
        owner_version,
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
    if reserved + stream.reserved_bytes() > MAX_RESERVED_BYTES_PER_SUBNET {
        return Err(reject(
            "The subnet has no room for the buffers of another HTTP stream.",
        ));
    }

    let open_fee = env.base_fee(state, request_bytes, node);
    let (slot_base_fee, slot_allowance) =
        env.slot_cost(state, node, MAX_SLOT_BYTES.min(inbox_capacity));
    let buffer_fee = env.buffer_fee(state, stream.reserved_bytes(), OPEN_BUFFER_FEE_DURATION);
    let required = open_fee.real() + slot_base_fee.real() + slot_allowance + buffer_fee.real();
    if payment < required {
        return Err(reject(format!(
            "http_stream_open was sent with {payment} cycles, but {required} cycles are required."
        )));
    }
    stream.budget = payment - open_fee.real();
    observe_consumed_cycles(state, caller, open_fee.nominal());
    let id = state
        .metadata
        .subnet_call_context_manager
        .push_http_stream(stream);
    open_slot(env, state, id);
    Ok(HttpStreamOpenResult { stream: id.get() }.encode())
}

/// Removes stream `id` and refunds its budget to its owner. A response can
/// refund no more than its call carried, so the budget goes back separately.
fn remove(state: &mut ReplicatedState, id: HttpStreamId) {
    if let Some(stream) = state
        .metadata
        .subnet_call_context_manager
        .http_streams
        .remove(&id)
        && !stream.budget.is_zero()
    {
        state.add_refund(stream.owner, stream.budget);
    }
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
    let stream = owned_stream(state, caller, args.stream)?;
    // The owner has the head once it acknowledges body bytes.
    let head = if args.ack == 0 {
        stream.head().cloned()
    } else {
        None
    };
    // The data has to fit into the reply next to the head and the rest.
    let empty_reply = HttpStreamReadResult {
        head: head.clone(),
        offset: u64::MAX,
        data: vec![],
        info: HttpStreamInfo {
            budget: candid::Nat::from(u128::MAX),
            ..info(stream)
        },
    };
    let max_data = MAX_REPLY_BYTES.saturating_sub(empty_reply.encode().len() as u64 + 16);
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
    let info = info(stream);
    open_slot(env, state, HttpStreamId::from(args.stream));
    Ok(HttpStreamReadResult {
        head,
        offset,
        data,
        info,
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
    let stream = owned_stream(state, caller, args.stream)?;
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
    let response = info(stream).encode();
    open_slot(env, state, HttpStreamId::from(args.stream));
    Ok(response)
}

/// Executes `http_stream_close`, refunding the stream's budget. Closing a
/// stream the caller does not have, e.g. one it closed before, succeeds. An
/// open slot stays until its update or timeout arrives, which is then
/// discarded; its unspent allowance goes to the owner.
pub(crate) fn close(
    state: &mut ReplicatedState,
    caller: CanisterId,
    args: HttpStreamArgs,
) -> Vec<u8> {
    let id = HttpStreamId::from(args.stream);
    let owned = state
        .metadata
        .subnet_call_context_manager
        .http_streams
        .get(&id)
        .is_some_and(|stream| stream.owner == caller);
    if owned {
        remove(state, id);
    }
    EmptyBlob.encode()
}

/// Executes `http_stream_list`: the caller's streams.
pub(crate) fn list(state: &ReplicatedState, caller: CanisterId) -> Vec<u8> {
    HttpStreamListResult(
        state
            .metadata
            .subnet_call_context_manager
            .http_streams
            .iter()
            .filter(|(_, stream)| stream.owner == caller)
            .map(|(id, stream)| HttpStreamListEntry {
                stream: id.get(),
                tag: stream.tag.clone(),
                status: stream.status.clone(),
            })
            .collect(),
    )
    .encode()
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
    let Some(stream) = state
        .metadata
        .subnet_call_context_manager
        .http_streams
        .get_mut(&id)
    else {
        // The stream was closed while the slot was open.
        return;
    };
    if stream.slot != Some(callback) {
        return;
    }
    stream.slot = None;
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
        // Consensus timed the slot out: the node did not answer it in time.
        Payload::Reject(_) if time >= slot_opened + HTTP_STREAM_SLOT_TIMEOUT => {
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
    open_slot(env, state, id);
}

/// Opens a slot for stream `id` if it is running, has none and its budget
/// can fund one; otherwise marks the stream as waiting for funds. A slot
/// takes as many bytes as the inbox has room for, up to [`MAX_SLOT_BYTES`]:
/// the node answers a slot early only when the inbox has grown since.
fn open_slot(env: &Env, state: &mut ReplicatedState, id: HttpStreamId) {
    let time = state.time();
    let cost_schedule = env.cost_schedule(state);
    let Some(stream) = state
        .metadata
        .subnet_call_context_manager
        .http_streams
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
    if base_fee.real() + allowance > stream.budget {
        let stream = state
            .metadata
            .subnet_call_context_manager
            .http_streams
            .get_mut(&id)
            .expect("the stream exists");
        stream.unfunded_since.get_or_insert(time);
        return;
    }
    let owner = stream.owner;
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
        url: stream.request.url.clone(),
        max_response_bytes: Some(NumBytes::from(max_bytes)),
        headers: Arc::clone(&stream.request.headers),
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
    let stream = state
        .metadata
        .subnet_call_context_manager
        .http_streams
        .get_mut(&id)
        .expect("the stream exists");
    stream.budget -= base_fee.real() + allowance;
    stream.slot = Some(callback);
    stream.unfunded_since = None;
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

/// Whether `canister`'s code was removed or replaced, other than by an
/// upgrade, after its canister version was `version`.
fn code_replaced_since(state: &ReplicatedState, canister: CanisterId, version: u64) -> bool {
    let Some(canister) = state.canister_state(&canister) else {
        return true;
    };
    canister
        .system_state
        .get_canister_history()
        .get_changes(usize::MAX)
        .filter(|change| change.canister_version() > version)
        .any(|change| match change.details() {
            CanisterChangeDetails::CanisterCodeUninstall
            | CanisterChangeDetails::CanisterLoadSnapshot(_) => true,
            CanisterChangeDetails::CanisterCodeDeployment(deployment) => {
                deployment.mode() != CanisterInstallMode::Upgrade
            }
            CanisterChangeDetails::CanisterCreation(_)
            | CanisterChangeDetails::CanisterControllersChange(_)
            | CanisterChangeDetails::CanisterSettingsChange(_)
            | CanisterChangeDetails::CanisterRename(_) => false,
        })
}

/// Charges stream `id` for the buffer bytes it reserved since it last paid. A
/// stream whose budget cannot pay drops its buffers, so that it reserves
/// nothing more, and fails if it has not failed yet.
fn charge_buffer_fee(env: &Env, state: &mut ReplicatedState, id: HttpStreamId, time: Time) {
    let stream = &state.metadata.subnet_call_context_manager.http_streams[&id];
    let owner = stream.owner;
    let fee = env.buffer_fee(
        state,
        stream.reserved_bytes(),
        time.saturating_duration_since(stream.fees_paid_until),
    );
    let stream = state
        .metadata
        .subnet_call_context_manager
        .http_streams
        .get_mut(&id)
        .expect("the stream exists");
    stream.fees_paid_until = time;
    if fee.real() > stream.budget {
        stream.drop_buffers();
        if !matches!(stream.status, HttpStreamStatus::Failed(_)) {
            stream.finish(
                HttpStreamStatus::Failed(HttpStreamFailure {
                    code: RejectCode::SysTransient as u32,
                    message: "The stream's budget could not pay for its buffers.".to_string(),
                }),
                time,
            );
        }
        return;
    }
    stream.budget -= fee.real();
    observe_consumed_cycles(state, owner, fee.nominal());
}

/// Upkeep of all streams, once per round:
///  - closes the streams of owners that were deleted or stopped, or whose
///    code was removed or replaced other than by an upgrade, of owners that
///    did not read or write for [`INACTIVITY_TIMEOUT`], and of nodes that left
///    the subnet;
///  - removes ended and failed streams whose data the owner acknowledged,
///    [`FINISHED_RETENTION`] after they finished or the owner last read or
///    wrote, whichever is later;
///  - every [`BUFFER_FEE_INTERVAL`], charges streams for their buffers;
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
        .http_streams
        .keys()
        .copied()
        .collect();
    for id in ids {
        let stream = &state.metadata.subnet_call_context_manager.http_streams[&id];
        let owner = stream.owner;
        let owner_gone = match state.canister_state(&owner) {
            None => true,
            Some(canister) => {
                canister.status() != CanisterStatusType::Running
                    || code_replaced_since(state, owner, stream.owner_version)
            }
        };
        let inactive = time.saturating_duration_since(stream.last_owner_call) >= INACTIVITY_TIMEOUT;
        let node_left = !env.registry_settings.node_ids.contains(&stream.node);
        let expired = stream.finished_at.is_some_and(|finished| {
            stream.all_acknowledged()
                && time.saturating_duration_since(finished.max(stream.last_owner_call))
                    >= FINISHED_RETENTION
        });
        let fee_due = time.saturating_duration_since(stream.fees_paid_until) >= BUFFER_FEE_INTERVAL;
        if owner_gone || inactive || node_left || expired {
            remove(state, id);
            continue;
        }
        if fee_due {
            charge_buffer_fee(env, state, id, time);
        }
        open_slot(env, state, id);
        let stream = state
            .metadata
            .subnet_call_context_manager
            .http_streams
            .get_mut(&id)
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
