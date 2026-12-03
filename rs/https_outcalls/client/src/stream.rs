//! The HTTP sessions of the streams this node runs.
//!
//! Each stream has a session task that holds an `HttpsStream` call to the
//! adapter. The task passes request body bytes from the outbox to the adapter
//! and buffers what the adapter reports back: the response head, response body
//! bytes, how much of the request body was sent, and the end or an error. When
//! the stream's slot arrives, the task answers it with an [`HttpStreamUpdate`]
//! as soon as it has anything to report, or with an empty one after
//! [`HEARTBEAT_INTERVAL`] so that the slot does not time out.
use futures::channel::mpsc as futures_mpsc;
use ic_error_types::RejectCode;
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
        CanisterHttpResponse, CanisterHttpResponseContent, HttpStreamId, HttpStreamSync,
        HttpStreamUpdate, MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES,
    },
};
use ic_utils::str::StrEllipsize;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
    time::Duration,
};
use tokio::{
    runtime::Handle,
    sync::mpsc::{Sender, UnboundedReceiver, UnboundedSender, unbounded_channel},
    time::{Instant, sleep_until},
};
use tonic::{Streaming, transport::Channel};

/// How long a slot waits when there is nothing to report before it is
/// answered with an empty update, well within the 60 s after which an
/// unanswered slot times out and fails its stream.
pub(crate) const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// What a session task is told.
enum Command {
    Sync(HttpStreamSync),
    Slot(CanisterHttpRequest),
}

/// The sessions of the streams this node runs.
pub(crate) struct StreamSessions {
    rt_handle: Handle,
    grpc_channel: Channel,
    responses: Sender<(CanisterHttpResponse, CanisterHttpPaymentReceipt)>,
    pricing_factory: PricingFactory,
    log: ReplicaLogger,
    /// The response time to charge instead of the time a slot actually
    /// waited, if any.
    charged_response_time: Option<Duration>,
    sessions: Mutex<BTreeMap<HttpStreamId, UnboundedSender<Command>>>,
}

impl StreamSessions {
    pub(crate) fn new(
        rt_handle: Handle,
        grpc_channel: Channel,
        responses: Sender<(CanisterHttpResponse, CanisterHttpPaymentReceipt)>,
        pricing_factory: PricingFactory,
        log: ReplicaLogger,
    ) -> Self {
        Self {
            rt_handle,
            grpc_channel,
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
        // Dropping the command sender ends the session.
        sessions.retain(|id, _| ids.contains(id));
        for stream in streams {
            if let Some(commands) = sessions.get(&stream.id)
                && commands.send(Command::Sync(stream.clone())).is_ok()
            {
                continue;
            }
            let (commands, receiver) = unbounded_channel();
            sessions.insert(stream.id, commands);
            let session = Session::new(self, &stream);
            if stream.made_progress {
                // The stream got past opening, but this node has no session for
                // it, e.g. because it restarted. It cannot be resumed.
                info!(
                    self.log,
                    "No session for HTTP stream {}, which already made progress; failing it.",
                    stream.id
                );
                self.rt_handle.spawn(session.run_lost(receiver));
            } else {
                self.rt_handle.spawn(session.run(stream, receiver));
            }
        }
    }

    /// Hands `slot`, a slot of `stream`, to the stream's session.
    pub(crate) fn slot(&self, stream: HttpStreamId, slot: CanisterHttpRequest) {
        let sessions = self.sessions.lock().unwrap();
        let slot = match sessions.get(&stream) {
            Some(commands) => match commands.send(Command::Slot(slot)) {
                Ok(()) => return,
                Err(err) => match err.0 {
                    Command::Slot(slot) => slot,
                    Command::Sync(_) => unreachable!("a slot was sent"),
                },
            },
            None => slot,
        };
        // The stream is no longer running on this node, e.g. it was closed.
        // Answering right away refunds the slot's allowance.
        let responses = self.responses.clone();
        let pricing_factory = self.pricing_factory.clone();
        self.rt_handle.spawn(async move {
            let answer = reject(
                &pricing_factory,
                &slot,
                RejectCode::SysTransient,
                "The HTTP stream is not running on this node.".to_string(),
            );
            let _ = responses.send(answer).await;
        });
    }
}

/// A slot waiting to be answered.
struct OpenSlot {
    request: CanisterHttpRequest,
    since: Instant,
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
    grpc_channel: Channel,
    responses: Sender<(CanisterHttpResponse, CanisterHttpPaymentReceipt)>,
    pricing_factory: PricingFactory,
    log: ReplicaLogger,
    charged_response_time: Option<Duration>,
    /// The response head, received but not yet reported.
    head: Option<HttpStreamHead>,
    head_reported: bool,
    /// Response body bytes received but not yet reported.
    data: Vec<u8>,
    /// The request body bytes sent so far, as last reported by the adapter.
    sent: u64,
    sent_reported: u64,
    /// Whether the server finished the response.
    end: bool,
    /// Why the exchange failed, if it did.
    error: Option<(RejectCode, String)>,
    inbox_capacity: u64,
    inbox_free: u64,
    slot: Option<OpenSlot>,
}

impl Session {
    fn new(sessions: &StreamSessions, stream: &HttpStreamSync) -> Self {
        Self {
            id: stream.id,
            grpc_channel: sessions.grpc_channel.clone(),
            responses: sessions.responses.clone(),
            pricing_factory: sessions.pricing_factory.clone(),
            log: sessions.log.clone(),
            charged_response_time: sessions.charged_response_time,
            head: None,
            head_reported: false,
            data: Vec::new(),
            sent: 0,
            sent_reported: 0,
            end: false,
            error: None,
            inbox_capacity: stream.inbox_capacity,
            inbox_free: stream.inbox_free,
            slot: None,
        }
    }

    /// Answers every slot with an error, for a stream whose session was lost.
    async fn run_lost(self, mut commands: UnboundedReceiver<Command>) {
        while let Some(command) = commands.recv().await {
            if let Command::Slot(slot) = command {
                let answer = reject(
                    &self.pricing_factory,
                    &slot,
                    RejectCode::SysTransient,
                    "The node lost the session of the HTTP stream, e.g. because it restarted."
                        .to_string(),
                );
                let _ = self.responses.send(answer).await;
            }
        }
    }

    /// Runs the stream's HTTP session until the stream is gone from the state,
    /// i.e. until `commands` is closed.
    async fn run(mut self, stream: HttpStreamSync, mut commands: UnboundedReceiver<Command>) {
        let (to_adapter, outbound) = futures_mpsc::unbounded();
        // The body so far goes with the request head, so that a complete body is
        // sent with its length.
        let _ = to_adapter.unbounded_send(client_message(
            https_stream_client_message::Message::Open(HttpsStreamOpen {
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
                socks_proxy_addrs: stream.socks_proxy_addrs.clone(),
                body: stream.outbox.clone(),
                body_complete: stream.body_complete,
            }),
        ));
        let mut body_end_sent = stream.body_complete;

        let mut client = HttpsOutcallsServiceClient::new(self.grpc_channel.clone());
        let mut inbound: Option<Streaming<HttpsStreamServerMessage>> =
            match client.https_stream(outbound).await {
                Ok(response) => Some(response.into_inner()),
                Err(status) => {
                    self.error = Some((
                        RejectCode::SysTransient,
                        format!(
                            "Failed to reach the HTTPS outcalls adapter: {}",
                            status.message()
                        ),
                    ));
                    None
                }
            };

        loop {
            self.answer_if_due().await;
            let receiving = inbound.is_some() && self.can_buffer();
            let heartbeat = self
                .slot
                .as_ref()
                .map(|slot| slot.since + HEARTBEAT_INTERVAL);
            tokio::select! {
                command = commands.recv() => match command {
                    None => break,
                    Some(Command::Sync(stream)) => {
                        self.inbox_capacity = stream.inbox_capacity;
                        self.inbox_free = stream.inbox_free;
                        forward_body(&to_adapter, &stream, &mut body_end_sent);
                    }
                    Some(Command::Slot(slot)) => {
                        self.slot = Some(OpenSlot { request: slot, since: Instant::now() });
                    }
                },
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
        // Dropping `to_adapter` and `inbound` ends the call to the adapter,
        // which closes the connection to the server.
    }

    /// Whether to read more from the adapter: at most an inbox worth of the
    /// response is buffered.
    fn can_buffer(&self) -> bool {
        !self.end && self.error.is_none() && (self.data.len() as u64) < self.inbox_capacity
    }

    fn receive(&mut self, message: HttpsStreamServerMessage) {
        use https_stream_server_message::Message;
        match message.message {
            Some(Message::Head(head)) if self.head.is_none() && !self.head_reported => {
                self.head = Some(HttpStreamHead {
                    status: u16::try_from(head.status).unwrap_or(u16::MAX),
                    headers: head
                        .headers
                        .into_iter()
                        .map(|header| StreamHeader {
                            name: header.name,
                            value: header.value,
                        })
                        .collect(),
                });
            }
            Some(Message::Data(data)) => self.data.extend(data),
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

    /// Answers the open slot if there is anything to report, or if the slot
    /// waited for [`HEARTBEAT_INTERVAL`].
    async fn answer_if_due(&mut self) {
        let Some(slot) = &self.slot else {
            return;
        };
        let max_bytes = slot.max_bytes();
        let head_bytes = self.head.as_ref().map_or(0, |head| {
            encoded_size(&HttpStreamUpdate {
                head: Some(head.clone()),
                ..Default::default()
            })
        });
        if self.head.is_some() && head_bytes > max_bytes && head_bytes > self.inbox_capacity {
            self.error = Some((
                RejectCode::SysFatal,
                format!(
                    "The response head of {head_bytes} bytes exceeds the inbox capacity of {} bytes.",
                    self.inbox_capacity
                ),
            ));
            self.head = None;
            self.data.clear();
        }
        // An update without data, reporting the head if it fits.
        let empty_update_bytes = if self.head.is_some() && head_bytes <= max_bytes {
            head_bytes
        } else {
            encoded_size(&HttpStreamUpdate::default())
        };
        // The slot has room for some of the buffered data.
        let reportable_data = (self.head_reported || self.head.is_some())
            && !self.data.is_empty()
            && max_bytes > empty_update_bytes + 5;
        // The slot is too small for what is buffered, and the inbox has room
        // for more by now: answer it right away so that the next slot is
        // bigger.
        let too_small =
            (head_bytes + self.data.len() as u64) > max_bytes && self.inbox_free > max_bytes;
        let due = self.error.is_some()
            || (self.head.is_some() && head_bytes <= max_bytes)
            || reportable_data
            || self.sent > self.sent_reported
            || (self.end && self.data.is_empty())
            || too_small
            || slot.since.elapsed() >= HEARTBEAT_INTERVAL;
        if !due {
            return;
        }
        let slot = self.slot.take().expect("checked above");
        let answer = if self.data.is_empty()
            && self.head.is_none()
            && let Some((code, message)) = self.error.take()
        {
            reject(&self.pricing_factory, &slot.request, code, message)
        } else {
            self.update(slot)
        };
        let _ = self.responses.send(answer).await;
    }

    /// Answers `slot` with an update that reports as much as fits.
    fn update(&mut self, slot: OpenSlot) -> (CanisterHttpResponse, CanisterHttpPaymentReceipt) {
        let max_bytes = slot.max_bytes();
        let mut update = HttpStreamUpdate {
            head: None,
            data: Vec::new(),
            sent: self.sent,
            end: false,
        };
        if let Some(head) = self.head.take() {
            update.head = Some(head);
            if encoded_size(&update) <= max_bytes {
                self.head_reported = true;
            } else {
                self.head = update.head.take();
            }
        }
        if self.head_reported {
            // A blob is encoded as its length, at most 5 bytes for a slot, and
            // its bytes.
            let room = max_bytes.saturating_sub(encoded_size(&update) + 5) as usize;
            let take = room.min(self.data.len());
            update.data = self.data.drain(..take).collect();
            update.end = self.end && self.data.is_empty();
        }
        self.sent_reported = self.sent;
        let content = update.encode();
        let response_time = self
            .charged_response_time
            .unwrap_or_else(|| slot.since.elapsed());
        let reported_bytes = update.inbox_bytes();
        let mut tracker = self.pricing_factory.new_tracker(&slot.request.context);
        let charged = tracker
            .subtract_network_usage(NetworkUsage {
                response_size: NumBytes::from(reported_bytes),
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

/// Answers `slot` with a reject, charging nothing.
fn reject(
    pricing_factory: &PricingFactory,
    slot: &CanisterHttpRequest,
    reject_code: RejectCode,
    message: String,
) -> (CanisterHttpResponse, CanisterHttpPaymentReceipt) {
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

/// Passes the request body bytes of `stream` that the adapter was not given
/// yet on to it, and the end of the body once the body is complete.
fn forward_body(
    to_adapter: &futures_mpsc::UnboundedSender<HttpsStreamClientMessage>,
    stream: &HttpStreamSync,
    body_end_sent: &mut bool,
) {
    if !stream.outbox.is_empty() {
        let _ = to_adapter.unbounded_send(client_message(
            https_stream_client_message::Message::Body(stream.outbox.clone()),
        ));
    }
    if stream.body_complete && !*body_end_sent {
        *body_end_sent = true;
        let _ = to_adapter.unbounded_send(client_message(
            https_stream_client_message::Message::BodyEnd(true),
        ));
    }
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
    use ic_https_outcalls_service::{
        HttpsOutcallRequest, HttpsOutcallResult, HttpsStreamHead,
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
    use std::sync::Arc;
    use tokio::sync::mpsc::{Receiver, channel};
    use tonic::{
        Request, Response, Status,
        transport::{Endpoint, Server, Uri},
    };
    use tower::service_fn;

    /// An adapter whose streams send `messages` and then stay open.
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

    async fn serve(adapter: ScriptedAdapter) -> Channel {
        let (client, server) = tokio::io::duplex(1 << 16);
        tokio::spawn(async move {
            Server::builder()
                .add_service(HttpsOutcallsServiceServer::new(adapter))
                .serve_with_incoming(futures::stream::iter(vec![Ok::<_, std::io::Error>(server)]))
                .await
        });
        let mut client = Some(client);
        Endpoint::try_from("http://[::]:50051")
            .unwrap()
            .connect_with_connector(service_fn(move |_: Uri| {
                let client = client.take();
                async move {
                    client
                        .map(hyper_util::rt::TokioIo::new)
                        .ok_or_else(|| std::io::Error::other("Client already taken"))
                }
            }))
            .await
            .unwrap()
    }

    fn sessions(
        channel: Channel,
    ) -> (
        StreamSessions,
        Receiver<(CanisterHttpResponse, CanisterHttpPaymentReceipt)>,
    ) {
        let (responses, receiver) = channel_for_responses();
        let sessions = StreamSessions::new(
            Handle::current(),
            channel,
            responses,
            PricingFactory::new(&MetricsRegistry::new(), no_op_logger()),
            no_op_logger(),
        );
        (sessions, receiver)
    }

    fn channel_for_responses() -> (
        Sender<(CanisterHttpResponse, CanisterHttpPaymentReceipt)>,
        Receiver<(CanisterHttpResponse, CanisterHttpPaymentReceipt)>,
    ) {
        channel(16)
    }

    const STREAM: u64 = 3;

    fn sync(made_progress: bool) -> HttpStreamSync {
        HttpStreamSync {
            id: HttpStreamId::from(STREAM),
            request: Arc::new(HttpStreamRequest {
                url: "https://example.com".to_string(),
                method: CanisterHttpMethod::POST,
                headers: Arc::new(vec![]),
            }),
            made_progress,
            outbox: b"hello".to_vec(),
            outbox_offset: 0,
            body_complete: true,
            inbox_capacity: 1 << 20,
            inbox_free: 1 << 20,
            socks_proxy_addrs: vec![],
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

    #[tokio::test]
    async fn slots_report_what_the_adapter_delivers() {
        use https_stream_server_message::Message;
        let adapter = ScriptedAdapter {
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
        };
        let (sessions, mut responses) = sessions(serve(adapter).await);
        sessions.sync(vec![sync(false)]);

        // Answer slots until the end is reported, like execution opening the
        // next slot after each update.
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
            data.extend(update.data);
            sent = update.sent;
            if update.end {
                break;
            }
        }
        assert_eq!(head.unwrap().status, 200);
        assert_eq!(data, b"abcdef");
        assert_eq!(sent, 5);
    }

    #[tokio::test]
    async fn slots_of_a_lost_session_are_rejected() {
        let (sessions, mut responses) = sessions(serve(ScriptedAdapter { messages: vec![] }).await);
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
        let (sessions, mut responses) = sessions(serve(ScriptedAdapter { messages: vec![] }).await);
        sessions.slot(HttpStreamId::from(STREAM), slot(1));
        let (response, _) = responses.recv().await.unwrap();
        let CanisterHttpResponseContent::Reject(reject) = response.content else {
            panic!("expected a reject");
        };
        assert!(reject.message.contains("not running"), "{reject:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn quiet_stream_answers_its_slot_after_the_heartbeat_interval() {
        let (sessions, mut responses) = sessions(serve(ScriptedAdapter { messages: vec![] }).await);
        let mut quiet = sync(false);
        quiet.outbox.clear();
        sessions.sync(vec![quiet]);
        let start = Instant::now();
        sessions.slot(HttpStreamId::from(STREAM), slot(1));
        let (response, _) = responses.recv().await.unwrap();
        assert!(start.elapsed() >= HEARTBEAT_INTERVAL);
        let CanisterHttpResponseContent::Success(content) = response.content else {
            panic!("unexpected reject {:?}", response.content);
        };
        assert_eq!(
            HttpStreamUpdate::decode(&content).unwrap(),
            HttpStreamUpdate::default()
        );
    }
}
