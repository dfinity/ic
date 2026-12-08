//! The HTTP sessions of the streams this node runs.
//!
//! Each stream has a session task that holds an `HttpsStream` call to the
//! adapter, on a connection of its own. The task passes request body bytes
//! from the outbox to the adapter and buffers what the adapter reports back:
//! the response head, response body bytes, how much of the request body was
//! sent, and the end or an error. When the stream's slot arrives, the task
//! answers it with an [`HttpStreamUpdate`] as soon as it has anything to
//! report that the state does not show yet, or with an empty one
//! [`HEARTBEAT_INTERVAL`] after the slot was opened, so that the slot does not
//! time out. It keeps response bytes and the head until the state shows them
//! received, so an update whose slot timed out is sent again.
//!
//! A node runs sessions only for streams opened after it started, as far as
//! its consensus pool shows. It may have sent the request of an older stream
//! before it restarted, and the response of that session is lost, so the
//! stream fails. A session also fails its stream if the state shows progress
//! the session did not report.
use crate::client::ConnectToAdapter;
use futures::stream::unfold;
use ic_error_types::RejectCode;
use ic_http_endpoints_async_utils::{AbortTasksOnDrop, TaskGroup};
use ic_https_outcalls_pricing::{NetworkUsage, PricingFactory};
use ic_https_outcalls_service::{
    CanisterHttpErrorKind, HttpHeader, HttpMethod, HttpsStreamClientMessage, HttpsStreamOpen,
    HttpsStreamServerMessage, https_outcalls_service_client::HttpsOutcallsServiceClient,
    https_stream_client_message, https_stream_server_message,
};
use ic_logger::{ReplicaLogger, info};
use ic_management_canister_types_private::{HttpHeader as StreamHeader, HttpStreamHead};
use ic_types::{
    NumBytes,
    canister_http::{
        CanisterHttpMethod, CanisterHttpPaymentReceipt, CanisterHttpReject, CanisterHttpRequest,
        CanisterHttpResponse, CanisterHttpResponseContent, HTTP_STREAM_SLOT_TIMEOUT, HttpStreamId,
        HttpStreamSync, HttpStreamUpdate, MAX_HTTP_STREAM_RESPONSE_HEADER_BYTES,
        MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES, head_bytes,
    },
};
use ic_utils::str::StrEllipsize;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    runtime::Handle,
    sync::{Notify, mpsc},
    time::{Instant, sleep_until},
};
use tonic::Streaming;

/// How long a slot waits when there is nothing to report before it is
/// answered with an empty update, well within the 5 minutes after which an
/// unanswered slot times out.
pub(crate) const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(4 * 60);

/// How many messages to the adapter may wait to be sent.
const ADAPTER_MESSAGES: usize = 16;

/// The most request body bytes a message to the adapter carries.
const MAX_BODY_MESSAGE_BYTES: usize = 64 * 1024;

/// How long the adapter may take to accept a session's call.
const ADAPTER_CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// What a session counts against the inbox for each response message it
/// buffers, beyond the message's bytes.
const MESSAGE_OVERHEAD_BYTES: u64 = 64;

type Answer = (CanisterHttpResponse, CanisterHttpPaymentReceipt);

/// The sessions of the streams this node runs.
pub(crate) struct StreamSessions {
    rt_handle: Handle,
    /// Opens the channel of a new session.
    connect: ConnectToAdapter,
    responses: mpsc::Sender<Answer>,
    pricing_factory: PricingFactory,
    log: ReplicaLogger,
    /// The response time to charge instead of the time a slot actually
    /// waited, if any.
    charged_response_time: Option<Duration>,
    sessions: Mutex<BTreeMap<HttpStreamId, Arc<SessionHandle>>>,
}

impl StreamSessions {
    pub(crate) fn new(
        rt_handle: Handle,
        connect: ConnectToAdapter,
        responses: mpsc::Sender<Answer>,
        pricing_factory: PricingFactory,
        log: ReplicaLogger,
    ) -> Self {
        Self {
            rt_handle,
            connect,
            responses,
            pricing_factory,
            log,
            charged_response_time: None,
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    pub(crate) fn charge_response_time(&mut self, response_time: Duration) {
        self.charged_response_time = Some(response_time);
    }

    /// Opens sessions for new streams, passes the rest on to their sessions
    /// and closes the sessions of streams missing from `streams`.
    pub(crate) fn sync(&self, streams: Vec<HttpStreamSync>) {
        let mut sessions = self.sessions.lock().unwrap();
        let ids: BTreeSet<_> = streams.iter().map(|stream| stream.id).collect();
        sessions.retain(|id, handle| {
            let keep = ids.contains(id);
            if !keep {
                handle.close();
            }
            keep
        });
        for stream in streams {
            if let Some(handle) = sessions.get(&stream.id) {
                handle.sync(stream);
                continue;
            }
            let handle = Arc::new(SessionHandle::default());
            sessions.insert(stream.id, Arc::clone(&handle));
            let session = Session::new(self, &stream, handle);
            if stream.opened_before_start {
                info!(
                    self.log,
                    "HTTP stream {} was opened before this node started; failing it.", stream.id
                );
                self.rt_handle.spawn(session.run_lost());
            } else {
                self.rt_handle.spawn(session.run(stream));
            }
        }
    }

    /// Hands `slot`, a slot of `stream`, to the stream's session.
    pub(crate) fn slot(&self, stream: HttpStreamId, slot: CanisterHttpRequest) {
        if let Some(handle) = self.sessions.lock().unwrap().get(&stream) {
            handle.slot(slot);
            return;
        }
        // The stream is no longer running on this node, e.g. it was closed.
        // Answering right away refunds the slot's allowance.
        let responses = self.responses.clone();
        let answer = reject(
            &self.pricing_factory,
            &slot,
            RejectCode::SysTransient,
            "The HTTP stream is not running on this node.".to_string(),
        );
        self.rt_handle.spawn(async move {
            let _ = responses.send(answer).await;
        });
    }
}

/// What `sync` and `slot` hand over to a session.
#[derive(Default)]
struct Handover {
    /// The latest sync, without its request body bytes.
    sync: Option<HttpStreamSync>,
    /// Request body bytes to pass on to the adapter, in order.
    body: VecDeque<Vec<u8>>,
    slot: Option<CanisterHttpRequest>,
    closed: bool,
}

/// Where a session's task picks up what it is handed.
#[derive(Default)]
struct SessionHandle {
    handover: Mutex<Handover>,
    notify: Notify,
}

impl SessionHandle {
    fn sync(&self, mut stream: HttpStreamSync) {
        let mut handover = self.handover.lock().unwrap();
        push_body(&mut handover.body, std::mem::take(&mut stream.outbox));
        handover.sync = Some(stream);
        drop(handover);
        self.notify.notify_one();
    }

    fn slot(&self, slot: CanisterHttpRequest) {
        // A slot handed over before was dropped by consensus.
        self.handover.lock().unwrap().slot = Some(slot);
        self.notify.notify_one();
    }

    fn close(&self) {
        self.handover.lock().unwrap().closed = true;
        self.notify.notify_one();
    }
}

/// A slot waiting to be answered.
struct OpenSlot {
    request: CanisterHttpRequest,
    /// When this node got the slot, from when the slot's time is charged.
    since: Instant,
    /// When the slot is answered at the latest: [`HEARTBEAT_INTERVAL`] after
    /// it was opened, as far as the state the slot came with shows.
    heartbeat_at: Instant,
}

impl OpenSlot {
    fn new(request: CanisterHttpRequest) -> Self {
        let since = Instant::now();
        let age = request
            .dispatch_time
            .saturating_duration_since(request.context.time);
        Self {
            request,
            since,
            heartbeat_at: since + HEARTBEAT_INTERVAL.saturating_sub(age),
        }
    }
}

impl OpenSlot {
    /// The most bytes the encoded update may take.
    fn max_bytes(&self) -> u64 {
        self.request
            .context
            .max_response_bytes
            .map_or(0, |bytes| bytes.get())
    }
}

/// The state of one stream's session.
struct Session {
    id: HttpStreamId,
    handle: Arc<SessionHandle>,
    connect: ConnectToAdapter,
    responses: mpsc::Sender<Answer>,
    pricing_factory: PricingFactory,
    log: ReplicaLogger,
    charged_response_time: Option<Duration>,
    /// The response head, once received.
    head: Option<HttpStreamHead>,
    /// Response body bytes the state does not show as received, starting at
    /// body offset `data_offset`.
    data: Vec<u8>,
    data_offset: u64,
    /// The body offset at which each message buffered in `data` ends, oldest
    /// first: buffering counts [`MESSAGE_OVERHEAD_BYTES`] for each.
    message_ends: VecDeque<u64>,
    /// The request body bytes sent so far, as last reported by the adapter.
    sent: u64,
    /// Whether the server finished the response.
    end: bool,
    /// Why the exchange failed, if it did.
    error: Option<(RejectCode, String)>,
    /// What the state shows, as of the latest sync.
    head_in_state: bool,
    sent_in_state: u64,
    body_complete: bool,
    inbox_capacity: u64,
    inbox_free: u64,
    slot: Option<OpenSlot>,
    /// The most this session reported: whether it reported the head, the
    /// response body bytes up to the end of the data it reported, and the
    /// request body bytes sent. The state cannot show more, unless another
    /// session reported on the stream.
    reported_head: bool,
    reported_received: u64,
    reported_sent: u64,
    /// Whether the state showed progress this session did not report.
    lost: bool,
}

impl Session {
    fn new(sessions: &StreamSessions, stream: &HttpStreamSync, handle: Arc<SessionHandle>) -> Self {
        Self {
            id: stream.id,
            handle,
            connect: Arc::clone(&sessions.connect),
            responses: sessions.responses.clone(),
            pricing_factory: sessions.pricing_factory.clone(),
            log: sessions.log.clone(),
            charged_response_time: sessions.charged_response_time,
            head: None,
            data: Vec::new(),
            data_offset: stream.received,
            message_ends: VecDeque::new(),
            sent: stream.sent,
            end: false,
            error: None,
            head_in_state: stream.head_received,
            sent_in_state: stream.sent,
            body_complete: stream.body_complete,
            inbox_capacity: stream.inbox_capacity,
            inbox_free: stream.inbox_free,
            slot: None,
            reported_head: false,
            reported_received: 0,
            reported_sent: 0,
            lost: false,
        }
    }

    /// Whether the state, as `sync` shows it, has progress this session did
    /// not report.
    fn shows_unreported_progress(&self, sync: &HttpStreamSync) -> bool {
        (sync.head_received && !self.reported_head)
            || sync.received > self.reported_received
            || sync.sent > self.reported_sent
    }

    /// Takes over what was handed over since the last time. Returns false
    /// once the session is closed.
    fn take_handover(&mut self, body: &mut VecDeque<Vec<u8>>) -> bool {
        let mut handover = self.handle.handover.lock().unwrap();
        if let Some(slot) = handover.slot.take() {
            self.slot = Some(OpenSlot::new(slot));
        }
        if handover.closed {
            return false;
        }
        body.extend(handover.body.drain(..));
        if let Some(sync) = handover.sync.take() {
            self.lost |= self.shows_unreported_progress(&sync);
            self.inbox_capacity = sync.inbox_capacity;
            self.inbox_free = sync.inbox_free;
            self.body_complete = sync.body_complete;
            self.head_in_state = sync.head_received;
            self.sent_in_state = sync.sent;
            // Drop the data the state shows as received.
            if sync.received > self.data_offset {
                let received = ((sync.received - self.data_offset) as usize).min(self.data.len());
                self.data.drain(..received);
                self.data_offset += received as u64;
                while self
                    .message_ends
                    .front()
                    .is_some_and(|end| *end <= self.data_offset)
                {
                    self.message_ends.pop_front();
                }
            }
        }
        true
    }

    /// Answers every slot with an error, for a stream whose session was lost.
    async fn run_lost(mut self) {
        let mut body = VecDeque::new();
        while self.take_handover(&mut body) {
            body.clear();
            if let Some(slot) = self.slot.take() {
                let answer = reject(
                    &self.pricing_factory,
                    &slot.request,
                    RejectCode::SysTransient,
                    "The node lost the session of the HTTP stream, e.g. because it restarted."
                        .to_string(),
                );
                let _ = self.responses.send(answer).await;
            }
            self.handle.notify.notified().await;
        }
        self.answer_closed().await;
    }

    /// Answers the slot held when the stream left this node's sync, e.g.
    /// because it was closed, so that its allowance is refunded right away.
    async fn answer_closed(&mut self) {
        if let Some(slot) = self.slot.take() {
            let answer = reject(
                &self.pricing_factory,
                &slot.request,
                RejectCode::SysTransient,
                "The HTTP stream is not running on this node.".to_string(),
            );
            let _ = self.responses.send(answer).await;
        }
    }

    /// Runs the stream's HTTP session until the stream is gone from the state.
    async fn run(mut self, mut stream: HttpStreamSync) {
        if self.shows_unreported_progress(&stream) {
            return self.run_lost().await;
        }
        let (to_adapter, outbound) = mpsc::channel(ADAPTER_MESSAGES);
        // A complete body is announced with its length, which the server gets
        // as the content length.
        let initial_body = std::mem::take(&mut stream.outbox);
        let open = client_message(https_stream_client_message::Message::Open(
            HttpsStreamOpen {
                url: stream.request.url.clone(),
                headers: stream
                    .request
                    .headers
                    .iter()
                    .map(|header| HttpHeader {
                        name: header.name.clone(),
                        value: header.value.clone(),
                    })
                    .collect(),
                method: http_method(stream.request.method) as i32,
                socks_proxy_addrs: stream.socks_proxy_addrs.to_vec(),
                body_length: stream.body_complete.then_some(initial_body.len() as u64),
            },
        ));
        let _ = to_adapter.try_send(open);
        let mut body_end_sent = stream.body_complete;
        let mut body = VecDeque::new();
        push_body(&mut body, initial_body);
        let mut adapter_takes_body = true;

        let outbound = unfold(outbound, |mut outbound| async move {
            outbound.recv().await.map(|message| (message, outbound))
        });
        // The session's connection is closed when it ends, even if the adapter
        // does not read the request body bytes still on their way.
        let tasks = TaskGroup::new(Handle::current());
        let close_connection = AbortTasksOnDrop(tasks.clone());
        let mut client = HttpsOutcallsServiceClient::new((self.connect)(tasks));
        let mut inbound: Option<Streaming<HttpsStreamServerMessage>> =
            match tokio::time::timeout(ADAPTER_CALL_TIMEOUT, client.https_stream(outbound)).await {
                Ok(Ok(response)) => Some(response.into_inner()),
                Ok(Err(status)) => {
                    self.error = Some((
                        RejectCode::SysTransient,
                        format!(
                            "Failed to reach the HTTPS outcalls adapter: {}",
                            status.message()
                        ),
                    ));
                    None
                }
                Err(_) => {
                    self.error = Some((
                        RejectCode::SysTransient,
                        "The HTTPS outcalls adapter did not accept the stream.".to_string(),
                    ));
                    None
                }
            };

        while self.take_handover(&mut body) {
            if self.lost {
                info!(
                    self.log,
                    "The state shows progress of HTTP stream {} that this node did not report; \
                     failing it.",
                    self.id
                );
                drop((client, to_adapter, inbound, close_connection));
                return self.run_lost().await;
            }
            self.answer_if_due().await;
            let receiving = inbound.is_some() && self.can_buffer();
            let forwarding =
                adapter_takes_body && (!body.is_empty() || (self.body_complete && !body_end_sent));
            let heartbeat = self.slot.as_ref().map(|slot| slot.heartbeat_at);
            tokio::select! {
                _ = self.handle.notify.notified() => {}
                permit = to_adapter.reserve(), if forwarding => {
                    let Ok(permit) = permit else {
                        adapter_takes_body = false;
                        continue;
                    };
                    match body.pop_front() {
                        Some(bytes) => permit.send(client_message(
                            https_stream_client_message::Message::Body(bytes),
                        )),
                        None => {
                            body_end_sent = true;
                            permit.send(client_message(
                                https_stream_client_message::Message::BodyEnd(true),
                            ));
                        }
                    }
                }
                message = next_message(&mut inbound), if receiving => match message {
                    Ok(Some(message)) => self.receive(message),
                    Ok(None) => {
                        inbound = None;
                        if !self.end && self.error.is_none() {
                            self.error = Some((
                                RejectCode::SysTransient,
                                "The HTTPS outcalls adapter closed the stream.".to_string(),
                            ));
                        }
                    }
                    Err(status) => {
                        inbound = None;
                        self.error = Some((
                            RejectCode::SysTransient,
                            format!("The HTTPS outcalls adapter failed: {}", status.message()),
                        ));
                    }
                },
                _ = sleep_until(heartbeat.unwrap_or_else(Instant::now)), if heartbeat.is_some() => {}
            }
        }
        // Closing the connection to the adapter ends the call and the adapter's
        // connection to the server.
        drop((client, to_adapter, inbound, close_connection));
        self.answer_closed().await;
    }

    /// Whether to read more from the adapter: at most an inbox worth of the
    /// response is buffered, counting [`MESSAGE_OVERHEAD_BYTES`] per message,
    /// so that a response sent in tiny pieces makes no more messages to handle
    /// than its bytes are worth.
    fn can_buffer(&self) -> bool {
        let buffered =
            self.data.len() as u64 + self.message_ends.len() as u64 * MESSAGE_OVERHEAD_BYTES;
        !self.end && self.error.is_none() && buffered < self.inbox_capacity
    }

    fn receive(&mut self, message: HttpsStreamServerMessage) {
        use https_stream_server_message::Message;
        match message.message {
            Some(Message::Head(head)) if self.head.is_none() => {
                let head = HttpStreamHead {
                    status: u16::try_from(head.status).unwrap_or(u16::MAX),
                    headers: head
                        .headers
                        .into_iter()
                        .map(|header| StreamHeader {
                            name: header.name,
                            value: header.value,
                        })
                        .collect(),
                };
                let with_head = HttpStreamUpdate {
                    head: Some(head.clone()),
                    ..Default::default()
                };
                if head_bytes(&head) > MAX_HTTP_STREAM_RESPONSE_HEADER_BYTES
                    || reported_size(&with_head) > self.inbox_capacity
                {
                    self.error = Some((
                        RejectCode::SysFatal,
                        format!(
                            "The response headers exceed {MAX_HTTP_STREAM_RESPONSE_HEADER_BYTES} bytes \
                             or the inbox capacity."
                        ),
                    ));
                } else {
                    self.head = Some(head);
                }
            }
            Some(Message::Data(data)) => {
                self.data.extend(data);
                self.message_ends
                    .push_back(self.data_offset + self.data.len() as u64);
            }
            Some(Message::Sent(sent)) => self.sent = self.sent.max(sent),
            Some(Message::End(_)) => self.end = true,
            Some(Message::Error(error)) => {
                let code = match CanisterHttpErrorKind::try_from(error.kind)
                    .unwrap_or(CanisterHttpErrorKind::Unspecified)
                {
                    CanisterHttpErrorKind::Connection | CanisterHttpErrorKind::Internal => {
                        RejectCode::SysTransient
                    }
                    CanisterHttpErrorKind::InvalidInput
                    | CanisterHttpErrorKind::LimitExceeded
                    | CanisterHttpErrorKind::Unspecified => RejectCode::SysFatal,
                };
                self.error = Some((code, error.message));
            }
            Some(Message::Head(_)) | None => {
                self.error = Some((
                    RejectCode::SysFatal,
                    "The HTTPS outcalls adapter sent an unexpected message.".to_string(),
                ));
            }
        }
    }

    /// The head to report: the response head unless the state has it.
    fn unreported_head(&self) -> Option<&HttpStreamHead> {
        self.head.as_ref().filter(|_| !self.head_in_state)
    }

    /// Answers the open slot if there is anything to report that the state
    /// does not show yet, or once the slot is [`HEARTBEAT_INTERVAL`] old. An
    /// error is reported after the data and the head before it, so that a
    /// full inbox does not turn every slot into an empty update.
    async fn answer_if_due(&mut self) {
        let Some(slot) = &self.slot else {
            return;
        };
        let max_bytes = slot.max_bytes();
        let with_head = HttpStreamUpdate {
            head: self.unreported_head().cloned(),
            ..Default::default()
        };
        let head_size = reported_size(&with_head);
        let head_fits = head_size <= max_bytes;
        // An update can report data once the head is in the state or with it.
        let reportable_data = (self.head_in_state || (self.head.is_some() && head_fits))
            && !self.data.is_empty()
            && max_bytes > head_size;
        // The slot is too small for what is buffered, and the inbox has room
        // for more by now: answer it right away so that the next slot is
        // bigger.
        let too_small =
            head_size + self.data.len() as u64 > max_bytes && self.inbox_free > max_bytes;
        let reportable_error =
            self.error.is_some() && self.data.is_empty() && self.unreported_head().is_none();
        let due = reportable_error
            || (self.unreported_head().is_some() && head_fits)
            || reportable_data
            || self.sent > self.sent_in_state
            || (self.end && self.data.is_empty())
            || too_small
            || Instant::now() >= slot.heartbeat_at;
        if !due {
            return;
        }
        let slot = self.slot.take().expect("checked above");
        let answer = if self.data.is_empty()
            && self.unreported_head().is_none()
            && let Some((code, message)) = self.error.clone()
        {
            reject(&self.pricing_factory, &slot.request, code, message)
        } else {
            self.update(slot)
        };
        let _ = self.responses.send(answer).await;
    }

    /// Answers `slot` with an update that reports as much as fits. The data
    /// stays buffered until the state shows it received.
    fn update(&mut self, slot: OpenSlot) -> Answer {
        let max_bytes = slot.max_bytes();
        let mut update = HttpStreamUpdate {
            head: self.unreported_head().cloned(),
            offset: self.data_offset,
            data: Vec::new(),
            sent: self.sent,
            end: false,
        };
        if reported_size(&update) > max_bytes {
            update.head = None;
        }
        if self.head_in_state || update.head.is_some() {
            let room = max_bytes.saturating_sub(reported_size(&update)) as usize;
            let take = room.min(self.data.len());
            update.data = self.data[..take].to_vec();
            update.end = self.end && take == self.data.len();
        }
        self.reported_head |= update.head.is_some();
        self.reported_received = self
            .reported_received
            .max(update.offset + update.data.len() as u64);
        self.reported_sent = self.reported_sent.max(update.sent);
        let content = update.encode();
        // The allowance covers a slot's whole lifetime. An answer given later
        // arrives after the slot timed out and is dropped.
        let response_time = self
            .charged_response_time
            .unwrap_or_else(|| slot.since.elapsed())
            .min(HTTP_STREAM_SLOT_TIMEOUT);
        let mut tracker = self.pricing_factory.new_tracker(&slot.request.context);
        let charged = tracker
            .subtract_network_usage(NetworkUsage {
                response_size: NumBytes::from(update.inbox_bytes()),
                response_time,
            })
            .and_then(|()| tracker.subtract_gossip_usage(NumBytes::from(content.len() as u64)));
        let content = match charged {
            Ok(()) => CanisterHttpResponseContent::Success(content),
            Err(_) => {
                info!(
                    self.log,
                    "The allowance of a slot of HTTP stream {} did not cover its update.", self.id
                );
                CanisterHttpResponseContent::Reject(CanisterHttpReject {
                    reject_code: RejectCode::SysTransient,
                    message: "The slot's allowance did not cover the update.".to_string(),
                })
            }
        };
        (
            CanisterHttpResponse {
                id: slot.request.id,
                content,
            },
            tracker.create_payment_receipt(),
        )
    }
}

/// The size of the encoded update.
fn encoded_size(update: &HttpStreamUpdate) -> u64 {
    update.encode().len() as u64
}

/// What an update without data takes of a slot: the larger of its encoding,
/// with the 5 bytes a blob's length takes at most, which consensus bounds, and
/// the inbox bytes of its head, which execution bounds.
fn reported_size(update: &HttpStreamUpdate) -> u64 {
    (encoded_size(update) + 5).max(update.head.as_ref().map_or(0, head_bytes))
}

/// Queues `bytes` as request body messages of at most
/// [`MAX_BODY_MESSAGE_BYTES`].
fn push_body(body: &mut VecDeque<Vec<u8>>, bytes: Vec<u8>) {
    if bytes.len() <= MAX_BODY_MESSAGE_BYTES {
        if !bytes.is_empty() {
            body.push_back(bytes);
        }
        return;
    }
    body.extend(bytes.chunks(MAX_BODY_MESSAGE_BYTES).map(<[u8]>::to_vec));
}

/// Answers `slot` with a reject, charging nothing.
fn reject(
    pricing_factory: &PricingFactory,
    slot: &CanisterHttpRequest,
    reject_code: RejectCode,
    message: String,
) -> Answer {
    let tracker = pricing_factory.new_tracker(&slot.context);
    (
        CanisterHttpResponse {
            id: slot.id,
            content: CanisterHttpResponseContent::Reject(CanisterHttpReject {
                reject_code,
                message: message.ellipsize(MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES, 75),
            }),
        },
        tracker.create_payment_receipt(),
    )
}

fn client_message(message: https_stream_client_message::Message) -> HttpsStreamClientMessage {
    HttpsStreamClientMessage {
        message: Some(message),
    }
}

async fn next_message(
    inbound: &mut Option<Streaming<HttpsStreamServerMessage>>,
) -> Result<Option<HttpsStreamServerMessage>, tonic::Status> {
    match inbound {
        Some(inbound) => inbound.message().await,
        None => std::future::pending().await,
    }
}

fn http_method(method: CanisterHttpMethod) -> HttpMethod {
    match method {
        CanisterHttpMethod::GET => HttpMethod::Get,
        CanisterHttpMethod::POST => HttpMethod::Post,
        CanisterHttpMethod::HEAD => HttpMethod::Head,
        CanisterHttpMethod::PUT => HttpMethod::Put,
        CanisterHttpMethod::DELETE => HttpMethod::Delete,
        CanisterHttpMethod::PATCH => HttpMethod::Patch,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_https_outcalls_pricing::fees::max_stream_slot_usage_fee;
    use ic_https_outcalls_service::{
        CanisterHttpError, HttpsOutcallRequest, HttpsOutcallResult, HttpsStreamHead,
        https_outcalls_service_server::{HttpsOutcallsService, HttpsOutcallsServiceServer},
    };
    use ic_logger::replica_logger::no_op_logger;
    use ic_metrics::MetricsRegistry;
    use ic_test_utilities_types::ids::{canister_test_id, node_test_id};
    use ic_test_utilities_types::messages::RequestBuilder;
    use ic_types::{
        NumberOfNodes, RegistryVersion, Time,
        canister_http::{
            CanisterHttpContextKind, CanisterHttpRequestContext, HttpStreamRequest, PricingVersion,
            RefundStatus, Replication,
        },
        messages::CallbackId,
    };
    use ic_types_cycles::{CanisterCyclesCostSchedule, Cycles};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::sync::mpsc::{Receiver, Sender, channel};
    use tonic::{
        Request, Response, Status,
        transport::{Endpoint, Server, Uri},
    };
    use tower::service_fn;

    /// An adapter whose streams send `messages` and then stay open.
    #[derive(Clone)]
    struct ScriptedAdapter {
        messages: Vec<HttpsStreamServerMessage>,
    }

    #[tonic::async_trait]
    impl HttpsOutcallsService for ScriptedAdapter {
        async fn https_outcall(
            &self,
            _request: Request<HttpsOutcallRequest>,
        ) -> Result<Response<HttpsOutcallResult>, Status> {
            Err(Status::unimplemented(
                "only streams are served by this mock",
            ))
        }

        type HttpsStreamStream =
            futures::stream::BoxStream<'static, Result<HttpsStreamServerMessage, Status>>;

        async fn https_stream(
            &self,
            _request: Request<tonic::Streaming<HttpsStreamClientMessage>>,
        ) -> Result<Response<Self::HttpsStreamStream>, Status> {
            use futures::StreamExt;
            let messages = futures::stream::iter(self.messages.clone().into_iter().map(Ok));
            Ok(Response::new(
                messages.chain(futures::stream::pending()).boxed(),
            ))
        }
    }

    /// The server end of an in-memory connection, which counts the connections
    /// that are open.
    struct CountedConnection {
        io: tokio::io::DuplexStream,
        open: Arc<AtomicUsize>,
    }

    impl Drop for CountedConnection {
        fn drop(&mut self) {
            self.open.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl tonic::transport::server::Connected for CountedConnection {
        type ConnectInfo = ();

        fn connect_info(&self) -> Self::ConnectInfo {}
    }

    impl tokio::io::AsyncRead for CountedConnection {
        fn poll_read(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
        }
    }

    impl tokio::io::AsyncWrite for CountedConnection {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
        }

        fn poll_flush(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.io).poll_flush(cx)
        }

        fn poll_shutdown(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
        }
    }

    /// Serves `adapter` on a new in-memory connection for every channel that
    /// the returned function opens, and counts the connections that are open
    /// in `connections`.
    fn serve_counting<A: HttpsOutcallsService + Clone>(
        adapter: A,
        connections: Arc<AtomicUsize>,
    ) -> ConnectToAdapter {
        Arc::new(move |tasks: TaskGroup| {
            connections.fetch_add(1, Ordering::SeqCst);
            let (client, server) = tokio::io::duplex(1 << 16);
            let server = CountedConnection {
                io: server,
                open: Arc::clone(&connections),
            };
            let adapter = adapter.clone();
            tokio::spawn(async move {
                Server::builder()
                    .add_service(HttpsOutcallsServiceServer::new(adapter))
                    .serve_with_incoming(futures::stream::iter(vec![Ok::<_, std::io::Error>(
                        server,
                    )]))
                    .await
            });
            let mut client = Some(client);
            Endpoint::try_from("http://[::]:50051")
                .unwrap()
                .executor(tasks)
                .connect_with_connector_lazy(service_fn(move |_: Uri| {
                    let client = client.take();
                    async move {
                        client
                            .map(hyper_util::rt::TokioIo::new)
                            .ok_or_else(|| std::io::Error::other("Client already taken"))
                    }
                }))
        })
    }

    fn serve<A: HttpsOutcallsService + Clone>(adapter: A) -> ConnectToAdapter {
        serve_counting(adapter, Arc::new(AtomicUsize::new(0)))
    }

    /// An adapter whose streams send a head and then `messages` data messages
    /// of one byte each, counting the messages taken.
    #[derive(Clone)]
    struct TricklingAdapter {
        messages: usize,
        taken: Arc<AtomicUsize>,
    }

    #[tonic::async_trait]
    impl HttpsOutcallsService for TricklingAdapter {
        async fn https_outcall(
            &self,
            _request: Request<HttpsOutcallRequest>,
        ) -> Result<Response<HttpsOutcallResult>, Status> {
            Err(Status::unimplemented(
                "only streams are served by this mock",
            ))
        }

        type HttpsStreamStream =
            futures::stream::BoxStream<'static, Result<HttpsStreamServerMessage, Status>>;

        async fn https_stream(
            &self,
            _request: Request<tonic::Streaming<HttpsStreamClientMessage>>,
        ) -> Result<Response<Self::HttpsStreamStream>, Status> {
            use futures::StreamExt;
            use https_stream_server_message::Message;
            let head = futures::stream::iter(vec![Ok(message(Message::Head(HttpsStreamHead {
                status: 200,
                headers: vec![],
            })))]);
            let taken = Arc::clone(&self.taken);
            let data = futures::stream::iter(0..self.messages).map(move |_| {
                taken.fetch_add(1, Ordering::SeqCst);
                Ok(message(Message::Data(vec![7])))
            });
            Ok(Response::new(
                head.chain(data).chain(futures::stream::pending()).boxed(),
            ))
        }
    }

    /// An adapter that records the messages its streams get, sends nothing,
    /// and, if `accepts` is false, never accepts a stream's call.
    #[derive(Clone)]
    struct RecordingAdapter {
        received: Arc<Mutex<Vec<https_stream_client_message::Message>>>,
        accepts: bool,
    }

    impl RecordingAdapter {
        fn new() -> Self {
            Self {
                received: Arc::new(Mutex::new(Vec::new())),
                accepts: true,
            }
        }

        fn received(&self) -> Vec<https_stream_client_message::Message> {
            self.received.lock().unwrap().clone()
        }
    }

    #[tonic::async_trait]
    impl HttpsOutcallsService for RecordingAdapter {
        async fn https_outcall(
            &self,
            _request: Request<HttpsOutcallRequest>,
        ) -> Result<Response<HttpsOutcallResult>, Status> {
            Err(Status::unimplemented(
                "only streams are served by this mock",
            ))
        }

        type HttpsStreamStream =
            futures::stream::BoxStream<'static, Result<HttpsStreamServerMessage, Status>>;

        async fn https_stream(
            &self,
            request: Request<tonic::Streaming<HttpsStreamClientMessage>>,
        ) -> Result<Response<Self::HttpsStreamStream>, Status> {
            use futures::StreamExt;
            if !self.accepts {
                return std::future::pending().await;
            }
            let received = Arc::clone(&self.received);
            let mut messages = request.into_inner();
            tokio::spawn(async move {
                while let Ok(Some(message)) = messages.message().await {
                    if let Some(message) = message.message {
                        received.lock().unwrap().push(message);
                    }
                }
            });
            Ok(Response::new(futures::stream::pending().boxed()))
        }
    }

    fn sessions(connect: ConnectToAdapter) -> (StreamSessions, Receiver<Answer>) {
        let (responses, receiver) = channel_for_responses();
        let sessions = StreamSessions::new(
            Handle::current(),
            connect,
            responses,
            PricingFactory::new(&MetricsRegistry::new(), no_op_logger()),
            no_op_logger(),
        );
        (sessions, receiver)
    }

    fn channel_for_responses() -> (Sender<Answer>, Receiver<Answer>) {
        channel(16)
    }

    const STREAM: u64 = 3;

    /// A sync of the stream, opened before the node started or after.
    fn sync(opened_before_start: bool) -> HttpStreamSync {
        HttpStreamSync {
            id: HttpStreamId::from(STREAM),
            request: Arc::new(HttpStreamRequest {
                url: "https://example.com".to_string(),
                method: CanisterHttpMethod::POST,
                headers: Arc::new(vec![]),
            }),
            opened_before_start,
            head_received: false,
            received: 0,
            sent: 0,
            outbox: b"hello".to_vec(),
            outbox_offset: 0,
            body_complete: true,
            inbox_capacity: 1 << 20,
            inbox_free: 1 << 20,
            socks_proxy_addrs: Arc::new(vec![]),
        }
    }

    fn slot(id: u64) -> CanisterHttpRequest {
        CanisterHttpRequest {
            id: CallbackId::from(id),
            context: CanisterHttpRequestContext {
                kind: CanisterHttpContextKind::StreamSlot {
                    stream: HttpStreamId::from(STREAM),
                },
                request: RequestBuilder::default()
                    .sender(canister_test_id(1))
                    .build_arc(),
                url: "https://example.com".to_string(),
                max_response_bytes: Some(NumBytes::from(1 << 20)),
                headers: Arc::new(vec![]),
                body: None,
                http_method: CanisterHttpMethod::POST,
                transform: None,
                time: Time::from_nanos_since_unix_epoch(0),
                replication: Replication::NonReplicated(node_test_id(1)),
                pricing_version: PricingVersion::PayAsYouGo,
                refund_status: RefundStatus {
                    refundable_cycles: Cycles::new(1 << 40),
                    per_replica_allowance: Cycles::new(1 << 40),
                    refunded_cycles: Cycles::zero(),
                    refunding_nodes: Default::default(),
                },
                registry_version: RegistryVersion::from(1),
                subnet_size: NumberOfNodes::from(13),
                cost_schedule: CanisterCyclesCostSchedule::Normal,
            },
            socks_proxy_addrs: vec![],
            dispatch_time: Time::from_nanos_since_unix_epoch(0),
        }
    }

    fn message(message: https_stream_server_message::Message) -> HttpsStreamServerMessage {
        HttpsStreamServerMessage {
            message: Some(message),
        }
    }

    /// Answers slots like execution would, applying each update to a model of
    /// the stream state and syncing that back, until the end is reported.
    async fn run_to_end(
        sessions: &StreamSessions,
        responses: &mut Receiver<Answer>,
    ) -> (Option<HttpStreamHead>, Vec<u8>, u64) {
        let mut head = None;
        let mut data = Vec::new();
        let mut sent = 0;
        for id in 0.. {
            sessions.slot(HttpStreamId::from(STREAM), slot(id));
            let (response, receipt) = responses.recv().await.unwrap();
            assert_eq!(response.id, CallbackId::from(id));
            assert!(receipt.spent > Cycles::zero());
            let CanisterHttpResponseContent::Success(content) = response.content else {
                panic!("unexpected reject {:?}", response.content);
            };
            let update = HttpStreamUpdate::decode(&content).unwrap();
            head = head.or(update.head);
            let skip = (data.len() as u64 - update.offset) as usize;
            data.extend_from_slice(&update.data[skip.min(update.data.len())..]);
            sent = update.sent;
            if update.end {
                break;
            }
            sessions.sync(vec![HttpStreamSync {
                head_received: head.is_some(),
                received: data.len() as u64,
                sent,
                outbox: vec![],
                ..sync(false)
            }]);
        }
        (head, data, sent)
    }

    fn delivering_adapter() -> ScriptedAdapter {
        use https_stream_server_message::Message;
        ScriptedAdapter {
            messages: vec![
                message(Message::Sent(5)),
                message(Message::Head(HttpsStreamHead {
                    status: 200,
                    headers: vec![HttpHeader {
                        name: "a".to_string(),
                        value: "b".to_string(),
                    }],
                })),
                message(Message::Data(b"abc".to_vec())),
                message(Message::Data(b"def".to_vec())),
                message(Message::End(true)),
            ],
        }
    }

    #[tokio::test]
    async fn slots_report_what_the_adapter_delivers() {
        let (sessions, mut responses) = sessions(serve(delivering_adapter()));
        sessions.sync(vec![sync(false)]);
        let (head, data, sent) = run_to_end(&sessions, &mut responses).await;
        assert_eq!(head.unwrap().status, 200);
        assert_eq!(data, b"abcdef");
        assert_eq!(sent, 5);
    }

    #[tokio::test]
    async fn data_is_reported_again_until_the_state_has_it() {
        let (sessions, mut responses) = sessions(serve(delivering_adapter()));
        sessions.sync(vec![sync(false)]);
        // Wait until the end has arrived and is reported.
        let first = loop {
            sessions.slot(HttpStreamId::from(STREAM), slot(1));
            let (response, _) = responses.recv().await.unwrap();
            let CanisterHttpResponseContent::Success(content) = response.content else {
                panic!("unexpected reject");
            };
            let update = HttpStreamUpdate::decode(&content).unwrap();
            if update.end {
                break update;
            }
        };
        // The slot timed out, so the state did not change: the next slot gets
        // the same report.
        sessions.slot(HttpStreamId::from(STREAM), slot(2));
        let (response, _) = responses.recv().await.unwrap();
        let CanisterHttpResponseContent::Success(content) = response.content else {
            panic!("unexpected reject");
        };
        assert_eq!(HttpStreamUpdate::decode(&content).unwrap(), first);
        assert_eq!(first.offset, 0);
        assert_eq!(first.data, b"abcdef");
    }

    #[tokio::test]
    async fn slots_of_a_lost_session_are_rejected() {
        let (sessions, mut responses) = sessions(serve(ScriptedAdapter { messages: vec![] }));
        sessions.sync(vec![sync(true)]);
        sessions.slot(HttpStreamId::from(STREAM), slot(1));
        let (response, receipt) = responses.recv().await.unwrap();
        let CanisterHttpResponseContent::Reject(reject) = response.content else {
            panic!("expected a reject");
        };
        assert!(reject.message.contains("lost the session"), "{reject:?}");
        assert_eq!(receipt.spent, Cycles::zero());
    }

    #[tokio::test]
    async fn slots_of_unknown_streams_are_rejected() {
        let (sessions, mut responses) = sessions(serve(ScriptedAdapter { messages: vec![] }));
        sessions.slot(HttpStreamId::from(STREAM), slot(1));
        let (response, _) = responses.recv().await.unwrap();
        let CanisterHttpResponseContent::Reject(reject) = response.content else {
            panic!("expected a reject");
        };
        assert!(reject.message.contains("not running"), "{reject:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn slot_held_when_the_stream_is_closed_is_answered_at_once() {
        let (sessions, mut responses) = sessions(serve(ScriptedAdapter { messages: vec![] }));
        let mut quiet = sync(false);
        quiet.outbox.clear();
        sessions.sync(vec![quiet]);
        let start = Instant::now();
        sessions.slot(HttpStreamId::from(STREAM), slot(1));
        sessions.sync(vec![]);
        let (response, receipt) = responses.recv().await.unwrap();
        assert!(start.elapsed() < HEARTBEAT_INTERVAL);
        assert_eq!(response.id, CallbackId::from(1));
        let CanisterHttpResponseContent::Reject(reject) = response.content else {
            panic!("expected a reject");
        };
        assert!(reject.message.contains("not running"), "{reject:?}");
        assert_eq!(receipt.spent, Cycles::zero());
    }

    #[tokio::test(start_paused = true)]
    async fn quiet_stream_answers_its_slot_after_the_heartbeat_interval() {
        let (sessions, mut responses) = sessions(serve(ScriptedAdapter { messages: vec![] }));
        let mut quiet = sync(false);
        quiet.outbox.clear();
        // The inbox is full, so the slot takes no data and the allowance
        // covers little more than the time the slot is held.
        quiet.inbox_free = 0;
        sessions.sync(vec![quiet]);
        let mut slot = slot(1);
        slot.context.max_response_bytes = Some(NumBytes::from(0));
        let allowance = max_stream_slot_usage_fee(NumBytes::from(0), NumberOfNodes::from(13));
        slot.context.refund_status.refundable_cycles = allowance;
        slot.context.refund_status.per_replica_allowance = allowance;
        let start = Instant::now();
        sessions.slot(HttpStreamId::from(STREAM), slot);
        let (response, receipt) = responses.recv().await.unwrap();
        assert!(start.elapsed() >= HEARTBEAT_INTERVAL);
        assert!(receipt.spent <= allowance);
        let CanisterHttpResponseContent::Success(content) = response.content else {
            panic!("unexpected reject {:?}", response.content);
        };
        assert_eq!(
            HttpStreamUpdate::decode(&content).unwrap(),
            HttpStreamUpdate::default()
        );
    }

    #[tokio::test]
    async fn each_session_has_a_connection_of_its_own() {
        let connections = Arc::new(AtomicUsize::new(0));
        let (sessions, mut responses) = sessions(serve_counting(
            delivering_adapter(),
            Arc::clone(&connections),
        ));
        let other = HttpStreamId::from(STREAM + 1);
        sessions.sync(vec![
            sync(false),
            HttpStreamSync {
                id: other,
                ..sync(false)
            },
        ]);
        for (stream, id) in [(HttpStreamId::from(STREAM), 1), (other, 2)] {
            sessions.slot(stream, slot(id));
            let (response, _) = responses.recv().await.unwrap();
            assert!(
                matches!(response.content, CanisterHttpResponseContent::Success(_)),
                "{response:?}"
            );
        }
        assert_eq!(connections.load(Ordering::SeqCst), 2);
    }

    /// A session that ends closes its connection, also when the adapter does
    /// not read the request body bytes still on their way, which would keep
    /// the call, and so the connection, open.
    #[tokio::test]
    async fn a_session_that_ends_closes_its_connection() {
        let connections = Arc::new(AtomicUsize::new(0));
        let (sessions, _responses) = sessions(serve_counting(
            ScriptedAdapter { messages: vec![] },
            Arc::clone(&connections),
        ));
        // More body bytes than the adapter takes without reading them.
        let mut upload = sync(false);
        upload.outbox = vec![1; 4 << 20];
        upload.body_complete = false;
        sessions.sync(vec![upload]);
        tokio::time::timeout(Duration::from_secs(10), async {
            while connections.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;

        sessions.sync(vec![]);
        tokio::time::timeout(Duration::from_secs(10), async {
            while connections.load(Ordering::SeqCst) > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the connection of the session stayed open");
    }

    #[tokio::test]
    async fn progress_the_session_did_not_report_fails_the_stream() {
        let (sessions, mut responses) = sessions(serve(ScriptedAdapter { messages: vec![] }));
        let mut quiet = sync(false);
        quiet.outbox.clear();
        sessions.sync(vec![quiet.clone()]);
        // The state shows a head that this session never reported, e.g. one
        // that the node reported before it restarted.
        sessions.sync(vec![HttpStreamSync {
            head_received: true,
            ..quiet
        }]);
        sessions.slot(HttpStreamId::from(STREAM), slot(1));
        let (response, receipt) = responses.recv().await.unwrap();
        let CanisterHttpResponseContent::Reject(reject) = response.content else {
            panic!("expected a reject");
        };
        assert!(reject.message.contains("lost the session"), "{reject:?}");
        assert_eq!(receipt.spent, Cycles::zero());
    }

    #[tokio::test(start_paused = true)]
    async fn an_error_waits_for_the_data_before_it() {
        use https_stream_server_message::Message;
        let adapter = ScriptedAdapter {
            messages: vec![
                message(Message::Head(HttpsStreamHead {
                    status: 200,
                    headers: vec![],
                })),
                message(Message::Data(b"0123456789".to_vec())),
                message(Message::Error(CanisterHttpError {
                    kind: CanisterHttpErrorKind::Connection as i32,
                    message: "reset".to_string(),
                })),
            ],
        };
        let (sessions, mut responses) = sessions(serve(adapter));
        let full = HttpStreamSync {
            outbox: vec![],
            inbox_capacity: 1_000,
            inbox_free: 0,
            ..sync(false)
        };
        sessions.sync(vec![full.clone()]);
        // The inbox is full, so the slot takes nothing, and it waits instead of
        // being answered with an empty update right away.
        let mut empty = slot(1);
        empty.context.max_response_bytes = Some(NumBytes::from(0));
        sessions.slot(HttpStreamId::from(STREAM), empty);
        assert!(
            tokio::time::timeout(Duration::from_secs(60), responses.recv())
                .await
                .is_err()
        );

        // Once the owner read, the head and the data go first, then the error.
        let read = HttpStreamSync {
            inbox_free: 1_000,
            ..full.clone()
        };
        sessions.sync(vec![read.clone()]);
        sessions.slot(HttpStreamId::from(STREAM), slot(2));
        let (response, _) = responses.recv().await.unwrap();
        let CanisterHttpResponseContent::Success(content) = response.content else {
            panic!("unexpected reject {:?}", response.content);
        };
        let update = HttpStreamUpdate::decode(&content).unwrap();
        assert_eq!(update.head.unwrap().status, 200);
        assert_eq!(update.data, b"0123456789");
        sessions.sync(vec![HttpStreamSync {
            head_received: true,
            received: 10,
            ..read
        }]);
        sessions.slot(HttpStreamId::from(STREAM), slot(3));
        let (response, _) = responses.recv().await.unwrap();
        let CanisterHttpResponseContent::Reject(reject) = response.content else {
            panic!("expected a reject");
        };
        assert_eq!(reject.message, "reset");
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_counts_from_when_the_slot_was_opened() {
        let (sessions, mut responses) = sessions(serve(ScriptedAdapter { messages: vec![] }));
        let mut quiet = sync(false);
        quiet.outbox.clear();
        sessions.sync(vec![quiet]);
        // The slot was opened 3 minutes before the state this node got it from.
        let mut old = slot(1);
        old.dispatch_time = old.context.time + Duration::from_secs(3 * 60);
        let start = Instant::now();
        sessions.slot(HttpStreamId::from(STREAM), old);
        let (response, _) = responses.recv().await.unwrap();
        let waited = start.elapsed();
        assert!(
            waited >= Duration::from_secs(60) && waited < Duration::from_secs(61),
            "{waited:?}"
        );
        assert!(matches!(
            response.content,
            CanisterHttpResponseContent::Success(_)
        ));
    }

    /// A session that finds the state showing progress it did not report
    /// closes its connection, and answers its slots with errors from then on.
    #[tokio::test]
    async fn a_lost_session_closes_its_connection() {
        let connections = Arc::new(AtomicUsize::new(0));
        let (sessions, mut responses) = sessions(serve_counting(
            ScriptedAdapter { messages: vec![] },
            Arc::clone(&connections),
        ));
        let mut quiet = sync(false);
        quiet.outbox.clear();
        sessions.sync(vec![quiet.clone()]);
        tokio::time::timeout(Duration::from_secs(10), async {
            while connections.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        sessions.sync(vec![HttpStreamSync {
            head_received: true,
            ..quiet
        }]);
        tokio::time::timeout(Duration::from_secs(10), async {
            while connections.load(Ordering::SeqCst) > 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the lost session kept its connection");
        sessions.slot(HttpStreamId::from(STREAM), slot(1));
        let (response, _) = responses.recv().await.unwrap();
        assert!(matches!(
            response.content,
            CanisterHttpResponseContent::Reject(_)
        ));
    }

    /// An update fits its slot both as consensus counts it, by its encoding,
    /// and as execution counts it against the inbox, with 32 bytes per
    /// response header.
    #[tokio::test(start_paused = true)]
    async fn updates_fit_the_slot_as_execution_counts_them() {
        use https_stream_server_message::Message;
        let headers: Vec<_> = (0..20)
            .map(|i| HttpHeader {
                name: format!("x-header-{i}"),
                value: "value".to_string(),
            })
            .collect();
        let adapter = ScriptedAdapter {
            messages: vec![
                message(Message::Head(HttpsStreamHead {
                    status: 200,
                    headers,
                })),
                message(Message::Data(vec![7; 2 << 20])),
            ],
        };
        let (sessions, mut responses) = sessions(serve(adapter));
        let max_bytes = 1 << 20;
        sessions.sync(vec![HttpStreamSync {
            outbox: vec![],
            inbox_capacity: max_bytes,
            inbox_free: max_bytes,
            ..sync(false)
        }]);
        // Wait until the session holds the head and an inbox of data: with the
        // clock paused, the sleep ends once all tasks are idle.
        tokio::time::sleep(Duration::from_millis(500)).await;
        sessions.slot(HttpStreamId::from(STREAM), slot(1));
        let (response, _) = responses.recv().await.unwrap();
        let CanisterHttpResponseContent::Success(content) = response.content else {
            panic!("unexpected reject {:?}", response.content);
        };
        assert!(content.len() as u64 <= max_bytes);
        let update = HttpStreamUpdate::decode(&content).unwrap();
        let head = update.head.as_ref().expect("the update carries the head");
        assert_eq!(
            head_bytes(head) + update.data.len() as u64,
            max_bytes,
            "the update fills the slot exactly"
        );
    }

    /// A slot too small for the data the session holds, because the inbox was
    /// full when it was opened, is answered as soon as the owner made room, so
    /// that execution opens a larger one, not only at the heartbeat.
    #[tokio::test(start_paused = true)]
    async fn a_slot_too_small_for_the_data_is_answered_once_the_inbox_has_room() {
        use https_stream_server_message::Message;
        let adapter = ScriptedAdapter {
            messages: vec![
                message(Message::Head(HttpsStreamHead {
                    status: 200,
                    headers: vec![],
                })),
                message(Message::Data(vec![1; 400])),
                message(Message::Data(vec![2; 300])),
            ],
        };
        let (sessions, mut responses) = sessions(serve(adapter));
        let state = HttpStreamSync {
            outbox: vec![],
            inbox_capacity: 1_000,
            inbox_free: 1_000,
            ..sync(false)
        };
        sessions.sync(vec![state.clone()]);
        tokio::time::sleep(Duration::from_millis(100)).await;
        // The first slot takes the head and part of the data.
        let mut first = slot(1);
        first.context.max_response_bytes = Some(NumBytes::from(500));
        sessions.slot(HttpStreamId::from(STREAM), first);
        let (response, _) = responses.recv().await.unwrap();
        let CanisterHttpResponseContent::Success(content) = response.content else {
            panic!("unexpected reject {:?}", response.content);
        };
        let reported = HttpStreamUpdate::decode(&content).unwrap().data.len() as u64;
        assert!(0 < reported && reported < 700);

        // The owner has not read, so the next slot takes nothing, and it waits.
        let full = HttpStreamSync {
            head_received: true,
            received: reported,
            inbox_free: 0,
            ..state
        };
        sessions.sync(vec![full.clone()]);
        let mut empty = slot(2);
        empty.context.max_response_bytes = Some(NumBytes::from(0));
        sessions.slot(HttpStreamId::from(STREAM), empty);
        assert!(
            tokio::time::timeout(Duration::from_secs(60), responses.recv())
                .await
                .is_err()
        );
        // The owner read: the slot is answered at once, with nothing in it.
        sessions.sync(vec![HttpStreamSync {
            inbox_free: 1_000,
            ..full
        }]);
        let (response, _) = tokio::time::timeout(Duration::from_secs(1), responses.recv())
            .await
            .expect("the slot waited for the heartbeat")
            .unwrap();
        assert_eq!(response.id, CallbackId::from(2));
        let CanisterHttpResponseContent::Success(content) = response.content else {
            panic!("unexpected reject {:?}", response.content);
        };
        assert!(HttpStreamUpdate::decode(&content).unwrap().data.is_empty());
    }

    /// A session stops reading from the adapter once it holds an inbox's worth
    /// of the response, counting 64 bytes for each message, so that a response
    /// sent in tiny pieces is held back by the server's flow control as soon.
    #[tokio::test(start_paused = true)]
    async fn a_session_stops_reading_once_it_holds_an_inbox_counting_each_message() {
        let taken = Arc::new(AtomicUsize::new(0));
        let messages = 1_000_000;
        let adapter = TricklingAdapter {
            messages,
            taken: Arc::clone(&taken),
        };
        let (sessions, mut responses) = sessions(serve(adapter));
        let inbox = 64 * 1024;
        sessions.sync(vec![HttpStreamSync {
            outbox: vec![],
            inbox_capacity: inbox,
            inbox_free: inbox,
            ..sync(false)
        }]);
        // With the clock paused, the sleep ends once all tasks are idle, i.e.
        // once the session stopped reading and the adapter is held back.
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(taken.load(Ordering::SeqCst) < messages / 2);

        let mut slot = slot(1);
        slot.context.max_response_bytes = Some(NumBytes::from(inbox));
        sessions.slot(HttpStreamId::from(STREAM), slot);
        let (response, _) = responses.recv().await.unwrap();
        let CanisterHttpResponseContent::Success(content) = response.content else {
            panic!("unexpected reject {:?}", response.content);
        };
        let data = HttpStreamUpdate::decode(&content).unwrap().data;
        // Each one-byte message counts 65 bytes.
        assert!(!data.is_empty());
        assert!(data.len() as u64 <= inbox / 65 + 1, "{}", data.len());
    }

    fn open_message(received: &[https_stream_client_message::Message]) -> &HttpsStreamOpen {
        match &received[0] {
            https_stream_client_message::Message::Open(open) => open,
            other => panic!("unexpected first message {other:?}"),
        }
    }

    /// A body complete at the first sync goes out with its length, in pieces
    /// of at most 64 KiB, and needs no end.
    #[tokio::test(start_paused = true)]
    async fn a_complete_body_goes_out_with_its_length_in_pieces() {
        use https_stream_client_message::Message;
        let adapter = RecordingAdapter::new();
        let (sessions, _responses) = sessions(serve(adapter.clone()));
        let body = vec![1; 3 * MAX_BODY_MESSAGE_BYTES + 5];
        sessions.sync(vec![HttpStreamSync {
            outbox: body.clone(),
            body_complete: true,
            ..sync(false)
        }]);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let received = adapter.received();
        assert_eq!(open_message(&received).body_length, Some(body.len() as u64));
        let pieces: Vec<_> = received[1..]
            .iter()
            .map(|message| match message {
                Message::Body(piece) => piece.len(),
                other => panic!("unexpected {other:?}"),
            })
            .collect();
        assert_eq!(
            pieces,
            vec![
                MAX_BODY_MESSAGE_BYTES,
                MAX_BODY_MESSAGE_BYTES,
                MAX_BODY_MESSAGE_BYTES,
                5
            ]
        );
    }

    /// A body completed by a later write goes out without a length, and ends
    /// with an explicit end once the owner completed it.
    #[tokio::test(start_paused = true)]
    async fn a_body_completed_later_goes_out_without_a_length_and_ends_explicitly() {
        use https_stream_client_message::Message;
        let adapter = RecordingAdapter::new();
        let (sessions, _responses) = sessions(serve(adapter.clone()));
        let open = HttpStreamSync {
            outbox: b"hello".to_vec(),
            body_complete: false,
            ..sync(false)
        };
        sessions.sync(vec![open.clone()]);
        tokio::time::sleep(Duration::from_secs(1)).await;
        sessions.sync(vec![HttpStreamSync {
            outbox: b" world".to_vec(),
            outbox_offset: 5,
            body_complete: true,
            ..open
        }]);
        tokio::time::sleep(Duration::from_secs(1)).await;
        let received = adapter.received();
        assert_eq!(open_message(&received).body_length, None);
        assert_eq!(
            received[1..].to_vec(),
            vec![
                Message::Body(b"hello".to_vec()),
                Message::Body(b" world".to_vec()),
                Message::BodyEnd(true),
            ]
        );
    }

    /// A session whose call the adapter does not take within 10 s fails its
    /// stream.
    #[tokio::test(start_paused = true)]
    async fn a_call_the_adapter_does_not_take_fails_the_stream() {
        let adapter = RecordingAdapter {
            accepts: false,
            ..RecordingAdapter::new()
        };
        let (sessions, mut responses) = sessions(serve(adapter));
        sessions.sync(vec![sync(false)]);
        sessions.slot(HttpStreamId::from(STREAM), slot(1));
        let start = Instant::now();
        let (response, _) = responses.recv().await.unwrap();
        assert!(start.elapsed() >= ADAPTER_CALL_TIMEOUT);
        let CanisterHttpResponseContent::Reject(reject) = response.content else {
            panic!("expected a reject");
        };
        assert!(
            reject.message.contains("did not accept"),
            "{}",
            reject.message
        );
    }
}
