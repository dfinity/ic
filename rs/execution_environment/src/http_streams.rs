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
    CanisterState, ReplicatedState,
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
/// How long an ended or failed stream is kept: once its data was
/// acknowledged, after it finished or its owner last read or wrote, whichever
/// is later; and after it finished if its budget ran out or streams are turned
/// off.
pub(crate) const FINISHED_RETENTION: Duration = Duration::from_secs(5 * 60);
/// How often streams pay for the buffer bytes they reserve and, once they
/// ended or failed, for their place.
pub(crate) const FEE_INTERVAL: Duration = Duration::from_secs(10);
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
    /// Whether streams are turned on: new ones can be opened, and running ones
    /// keep running.
    pub enabled: bool,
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

    /// The base fee of a non-replicated outcall without request bytes, which is
    /// what each slot costs on top of its allowance.
    fn slot_base_fee(&self, state: &ReplicatedState, node: NodeId) -> CompoundCycles<HTTPOutcalls> {
        let mut cycles_config = state.get_own_subnet_cycles_config();
        cycles_config.cost_schedule = self.cost_schedule(state);
        self.cycles_account_manager.http_request_base_fee(
            NumBytes::from(0),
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

    /// The fee for keeping a stream that ended or failed for `duration`.
    fn place_fee(
        &self,
        state: &ReplicatedState,
        duration: Duration,
    ) -> CompoundCycles<HTTPOutcalls> {
        let mut cycles_config = state.get_own_subnet_cycles_config();
        cycles_config.cost_schedule = self.cost_schedule(state);
        self.cycles_account_manager
            .http_stream_place_fee(duration, cycles_config)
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
        (self.slot_base_fee(state, node), allowance)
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

/// Executes `http_stream_open`, paid with `payment`. On success the payment
/// becomes the stream's budget, which must fund the first slot and pay for the
/// stream's buffers for [`OPEN_BUFFER_FEE_DURATION`]. If the caller already
/// has a stream with the given tag, e.g. because the call is a retry, it gets
/// that stream back, and the payment tops up its budget.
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
    let owner_changes = state
        .canister_state(&caller)
        .map(|canister| {
            canister
                .system_state
                .get_canister_history()
                .get_total_num_changes()
        })
        .ok_or_else(|| reject(format!("Canister {caller} not found.")))?;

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
        owner_changes,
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

    let (slot_base_fee, slot_allowance) =
        env.slot_cost(state, node, MAX_SLOT_BYTES.min(inbox_capacity));
    let buffer_fee = env.buffer_fee(state, stream.reserved_bytes(), OPEN_BUFFER_FEE_DURATION);
    let required = slot_base_fee.real() + slot_allowance + buffer_fee.real();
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

/// Whether the owner of a stream opened when its canister history had recorded
/// `changes` changes is gone: deleted or moved to another subnet, stopping or
/// stopped, without code, or with its code removed or replaced other than by
/// an upgrade since. A history that no longer holds all changes since, as it
/// keeps only the latest ones, counts as replaced.
fn owner_gone(state: &ReplicatedState, owner: CanisterId, changes: u64) -> bool {
    let Some(canister) = state.canister_state(&owner) else {
        return true;
    };
    canister.status() != CanisterStatusType::Running
        || canister.execution_state.is_none()
        || code_replaced_since(canister, changes)
}

fn code_replaced_since(canister: &CanisterState, changes: u64) -> bool {
    let history = canister.system_state.get_canister_history();
    let new = history.get_total_num_changes().saturating_sub(changes) as usize;
    let recent: Vec<_> = history.get_changes(new).collect();
    recent.len() < new
        || recent.iter().any(|change| match change.details() {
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

/// Charges stream `id` for the buffer bytes it reserved since it last paid
/// and, if it ended or failed, for its place. A stream whose budget cannot pay
/// pays what it has, drops its buffers, so that it reserves nothing more, and
/// fails if it has not failed yet.
fn charge_fees(env: &Env, state: &mut ReplicatedState, id: HttpStreamId, time: Time) {
    let stream = &state.metadata.subnet_call_context_manager.http_streams[&id];
    let owner = stream.owner;
    let duration = time.saturating_duration_since(stream.fees_paid_until);
    let mut fee = env.buffer_fee(state, stream.reserved_bytes(), duration);
    if !stream.is_running() {
        fee += env.place_fee(state, duration);
    }
    let stream = state
        .metadata
        .subnet_call_context_manager
        .http_streams
        .get_mut(&id)
        .expect("the stream exists");
    stream.fees_paid_until = time;
    if fee.real() > stream.budget {
        // On a free cost schedule fees are nothing, so this is a normal one.
        let paid = CompoundCycles::<HTTPOutcalls>::new(
            std::mem::take(&mut stream.budget),
            CanisterCyclesCostSchedule::Normal,
        );
        stream.drop_buffers();
        if !matches!(stream.status, HttpStreamStatus::Failed(_)) {
            stream.finish(
                HttpStreamStatus::Failed(HttpStreamFailure {
                    code: RejectCode::SysTransient as u32,
                    message: "The stream's budget could not pay its fees.".to_string(),
                }),
                time,
            );
        }
        observe_consumed_cycles(state, owner, paid.nominal());
        return;
    }
    stream.budget -= fee.real();
    observe_consumed_cycles(state, owner, fee.nominal());
}

/// Upkeep of all streams, once per round:
///  - closes the streams of owners that are gone (see [`owner_gone`]) or did
///    not read or write for [`INACTIVITY_TIMEOUT`], and of nodes that left
///    the subnet;
///  - removes ended and failed streams [`FINISHED_RETENTION`] after they
///    finished or the owner last read or wrote, whichever is later, once the
///    owner acknowledged their data; and [`FINISHED_RETENTION`] after they
///    finished if their budget ran out or streams are turned off;
///  - fails running streams if streams are turned off;
///  - every [`FEE_INTERVAL`], charges streams for their buffers and, once
///    they ended or failed, for their place;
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
        let owner_gone = owner_gone(state, stream.owner, stream.owner_changes);
        let inactive = time.saturating_duration_since(stream.last_owner_call) >= INACTIVITY_TIMEOUT;
        let node_left = !env.registry_settings.node_ids.contains(&stream.node);
        let expired = stream.finished_at.is_some_and(|finished| {
            let read = stream.all_acknowledged()
                && time.saturating_duration_since(finished.max(stream.last_owner_call))
                    >= FINISHED_RETENTION;
            let ran_out = (stream.budget.is_zero() || !env.enabled)
                && time.saturating_duration_since(finished) >= FINISHED_RETENTION;
            read || ran_out
        });
        let fee_due = time.saturating_duration_since(stream.fees_paid_until) >= FEE_INTERVAL;
        if owner_gone || inactive || node_left || expired {
            remove(state, id);
            continue;
        }
        if !env.enabled && stream.is_running() {
            state
                .metadata
                .subnet_call_context_manager
                .http_streams
                .get_mut(&id)
                .expect("the stream exists")
                .finish(
                    HttpStreamStatus::Failed(HttpStreamFailure {
                        code: RejectCode::SysTransient as u32,
                        message: "HTTP streams were turned off on this subnet.".to_string(),
                    }),
                    time,
                );
        }
        if fee_due {
            charge_fees(env, state, id, time);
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

#[cfg(test)]
mod tests {
    use super::*;
    use ic_limits::MAX_CANISTER_HISTORY_CHANGES;
    use ic_management_canister_types_private::CanisterChangeOrigin;
    use ic_test_utilities_execution_environment::{ExecutionTestBuilder, test_registry_settings};
    use ic_test_utilities_types::ids::{node_test_id, user_test_id};
    use ic_types::canister_http::CanisterHttpMethod;

    const BUDGET: Cycles = Cycles::new(1_000_000_000_000);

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
        let changes = state
            .canister_state(&owner)
            .unwrap()
            .system_state
            .get_canister_history()
            .get_total_num_changes();
        let time = state.time();
        let stream = state
            .metadata
            .subnet_call_context_manager
            .push_http_stream(HttpStream::new(
                owner,
                changes,
                None,
                node_test_id(1),
                Arc::new(HttpStreamRequest {
                    url: "https://example.com".to_string(),
                    method: CanisterHttpMethod::GET,
                    headers: Arc::new(vec![]),
                }),
                time,
                64 * KIB,
                0,
                vec![],
                true,
                BUDGET,
            ));
        (state, owner, stream, cycles_account_manager)
    }

    fn registry_settings(node_left: bool) -> RegistryExecutionSettings {
        let mut registry_settings = test_registry_settings();
        registry_settings.node_ids = if node_left {
            BTreeSet::from([node_test_id(2)])
        } else {
            BTreeSet::from([node_test_id(1), node_test_id(2)])
        };
        registry_settings
    }

    /// Runs the upkeep of streams, with node 1 in the subnet unless it left.
    fn maintain_with(
        state: &mut ReplicatedState,
        cycles_account_manager: &CyclesAccountManager,
        node_left: bool,
        enabled: bool,
    ) {
        let registry_settings = registry_settings(node_left);
        let env = Env {
            cycles_account_manager,
            own_subnet_type: SubnetType::Application,
            registry_settings: &registry_settings,
            enabled,
        };
        maintain(&env, state);
    }

    fn stream(state: &ReplicatedState, stream: HttpStreamId) -> Option<&HttpStream> {
        state
            .metadata
            .subnet_call_context_manager
            .http_streams
            .get(&stream)
    }

    fn stream_mut(state: &mut ReplicatedState, stream: HttpStreamId) -> &mut HttpStream {
        state
            .metadata
            .subnet_call_context_manager
            .http_streams
            .get_mut(&stream)
            .unwrap()
    }

    #[test]
    fn streams_stay_while_their_owner_and_node_do() {
        let (mut state, _, id, cycles_account_manager) = state_with_stream();
        maintain_with(&mut state, &cycles_account_manager, false, true);
        assert!(stream(&state, id).is_some());
    }

    #[test]
    fn streams_of_nodes_that_left_the_subnet_are_closed() {
        let (mut state, _, id, cycles_account_manager) = state_with_stream();
        maintain_with(&mut state, &cycles_account_manager, true, true);
        assert!(stream(&state, id).is_none());
        assert_eq!(state.refunds().total(), BUDGET);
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
    fn streams_are_closed_once_the_owner_history_no_longer_reaches_back() {
        let (mut state, owner, id, cycles_account_manager) = state_with_stream();
        let time = state.time();
        let change = |state: &mut ReplicatedState| {
            state
                .canister_state_make_mut(&owner)
                .unwrap()
                .system_state
                .add_canister_change(
                    time,
                    CanisterChangeOrigin::from_user(user_test_id(1).get()),
                    CanisterChangeDetails::controllers_change(vec![]),
                );
        };
        // Changes other than to the code keep the stream.
        for _ in 0..5 {
            change(&mut state);
        }
        maintain_with(&mut state, &cycles_account_manager, false, true);
        assert!(stream(&state, id).is_some());
        // Once more changes happened than the history keeps, a reinstall may
        // be among those it dropped.
        for _ in 0..MAX_CANISTER_HISTORY_CHANGES {
            change(&mut state);
        }
        maintain_with(&mut state, &cycles_account_manager, false, true);
        assert!(stream(&state, id).is_none());
    }

    #[test]
    fn turning_streams_off_fails_them_and_removes_them_later() {
        let (mut state, _, id, cycles_account_manager) = state_with_stream();
        maintain_with(&mut state, &cycles_account_manager, false, false);
        match &stream(&state, id).unwrap().status {
            HttpStreamStatus::Failed(failure) => {
                assert!(failure.message.contains("turned off"), "{failure:?}")
            }
            status => panic!("unexpected status {status:?}"),
        }
        // The owner reads, which keeps a finished stream with unread data only
        // while streams are on.
        state.metadata.batch_time += FINISHED_RETENTION - Duration::from_secs(1);
        let time = state.time();
        stream_mut(&mut state, id).last_owner_call = time;
        maintain_with(&mut state, &cycles_account_manager, false, false);
        assert!(stream(&state, id).is_some());
        state.metadata.batch_time += Duration::from_secs(1);
        maintain_with(&mut state, &cycles_account_manager, false, false);
        assert!(stream(&state, id).is_none());
    }

    #[test]
    fn finished_streams_whose_budget_ran_out_are_removed_later() {
        let (mut state, _, id, cycles_account_manager) = state_with_stream();
        let time = state.time();
        stream_mut(&mut state, id).finish(HttpStreamStatus::Ended, time);
        stream_mut(&mut state, id).budget = Cycles::new(1);
        // The place fee for 10 seconds exceeds the budget: the stream pays
        // what it has and fails.
        state.metadata.batch_time += FEE_INTERVAL;
        maintain_with(&mut state, &cycles_account_manager, false, true);
        let failed = stream(&state, id).unwrap();
        assert_eq!(failed.budget, Cycles::zero());
        assert!(matches!(failed.status, HttpStreamStatus::Failed(_)));
        // It stays for a while, so that the owner learns why.
        state.metadata.batch_time += FINISHED_RETENTION - Duration::from_secs(1);
        let time = state.time();
        stream_mut(&mut state, id).last_owner_call = time;
        maintain_with(&mut state, &cycles_account_manager, false, true);
        assert!(stream(&state, id).is_some());
        state.metadata.batch_time += Duration::from_secs(1);
        maintain_with(&mut state, &cycles_account_manager, false, true);
        assert!(stream(&state, id).is_none());
    }
}
