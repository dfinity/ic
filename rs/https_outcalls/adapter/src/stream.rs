//! HTTP requests whose request and response bodies are streamed, served by the
//! `HttpsStream` call.
//!
//! The replica sends the request head, then request body bytes as the stream's
//! owner writes them. The adapter sends back the response head, response body
//! bytes as they arrive, how many request body bytes it handed to the
//! connection so far, and the end or an error. The replica ending the call
//! aborts the request.
//!
//! Each stream gets a connection to the server of its own. Streams on one
//! HTTP/2 connection would share its flow control window, so a stream whose
//! owner does not read would hold up the others.
use crate::metrics::{
    AdapterMetrics, LABEL_CONNECT, LABEL_DOWNLOAD, LABEL_HTTP_METHOD, LABEL_REQUEST_HEADERS,
    LABEL_RESPONSE_HEADERS, LABEL_UPLOAD, LABEL_URL_PARSE,
};
use crate::rpc_server::{
    MAX_SOCKS_PROXY_TRIES, add_fallback_user_agent_header, client_builder, http_connector,
    https_connector, validate_headers,
};
use futures::{FutureExt, Stream};
use http::{HeaderMap, Method, Uri};
use http_body_util::BodyExt;
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper_rustls::HttpsConnector;
use hyper_socks2::SocksConnector;
use hyper_util::{
    client::legacy::{Builder, Client, connect::HttpConnector},
    rt::TokioTimer,
};
use ic_http_endpoints_async_utils::{AbortTasksOnDrop, TaskGroup};
use ic_https_outcalls_service::{
    CanisterHttpError, CanisterHttpErrorKind, HttpHeader, HttpMethod, HttpsStreamClientMessage,
    HttpsStreamHead, HttpsStreamOpen, HttpsStreamServerMessage, https_stream_client_message,
    https_stream_server_message,
};
use ic_logger::{ReplicaLogger, debug};
use parking_lot::{Mutex, RwLock};
use rand::seq::SliceRandom;
use std::{
    collections::{BTreeMap, VecDeque},
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::{mpsc, oneshot, watch};
use tonic::{Status, Streaming};

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// The messages sent back to the replica.
pub(crate) type Outbound =
    Pin<Box<dyn Stream<Item = Result<HttpsStreamServerMessage, Status>> + Send>>;

type OutboundSender = mpsc::Sender<Result<HttpsStreamServerMessage, Status>>;

/// How many messages to the replica may wait to be sent, which with
/// [`MAX_DATA_MESSAGE_BYTES`] bounds the response bytes they hold. Once they
/// are full, the response is no longer read, which slows the server down.
const OUTBOUND_CAPACITY: usize = 4;

/// The most response body bytes a message to the replica carries, which bounds
/// what the messages waiting to be sent hold.
const MAX_DATA_MESSAGE_BYTES: usize = 64 * 1024;

/// The HTTP/2 flow-control windows of a stream's connection to the server:
/// how much of the response may be on its way beyond what the adapter read.
/// 1 MiB carries the about 2.5 MB/s a stream delivers at round trips of up to
/// 400 ms.
const SERVER_WINDOW_BYTES: u32 = 1024 * 1024;

/// How often a stream's connection to the server is checked while it is
/// quiet, with TCP keepalive and HTTP/2 pings: a session has no request
/// timeout, so a server that is gone without closing the connection would
/// otherwise keep the stream open.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);

/// How long an HTTP/2 ping may take to be answered.
const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(20);

/// How many TCP keepalive probes may go unanswered.
const KEEPALIVE_RETRIES: u32 = 3;

/// The TCP connector of streams: [`http_connector`] with keepalive. Through a
/// SOCKS proxy, it checks only the connection to the proxy.
fn stream_http_connector(connect_timeout_secs: u64) -> HttpConnector {
    let mut connector = http_connector(connect_timeout_secs);
    connector.set_keepalive(Some(KEEPALIVE_INTERVAL));
    connector.set_keepalive_interval(Some(KEEPALIVE_INTERVAL));
    connector.set_keepalive_retries(Some(KEEPALIVE_RETRIES));
    connector
}

/// The client settings of streams, with `connection` running a stream's
/// connection: [`client_builder`], with smaller flow-control windows and
/// HTTP/2 pings.
fn stream_client_builder(connection: &TaskGroup) -> Builder {
    let mut builder = client_builder(connection.clone());
    builder
        .http2_initial_stream_window_size(SERVER_WINDOW_BYTES)
        .http2_initial_connection_window_size(SERVER_WINDOW_BYTES)
        .http2_keep_alive_interval(Some(KEEPALIVE_INTERVAL))
        .http2_keep_alive_timeout(KEEPALIVE_TIMEOUT)
        .http2_keep_alive_while_idle(true)
        // HTTP/2 pings need a timer.
        .timer(TokioTimer::new());
    builder
}

/// How many request body chunks may wait for the connection.
const BODY_CHUNKS: usize = 16;

/// A connector that gives up connecting, TLS handshake included, after a
/// deadline.
#[derive(Clone)]
pub(crate) struct ConnectDeadline<C> {
    inner: C,
    deadline: Duration,
}

impl<C> tower::Service<Uri> for ConnectDeadline<C>
where
    C: tower::Service<Uri>,
    C::Response: Send + 'static,
    C::Future: Send + 'static,
    C::Error: Into<BoxError>,
{
    type Response = C::Response;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<C::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.inner.poll_ready(cx).map_err(Into::into)
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let connecting = self.inner.call(uri);
        let deadline = self.deadline;
        Box::pin(async move {
            match tokio::time::timeout(deadline, connecting).await {
                Ok(connected) => connected.map_err(Into::into),
                Err(_) => Err(format!("Connecting took longer than {deadline:?}.").into()),
            }
        })
    }
}

/// The error of a request body that was cut off: the stream ended before its
/// owner completed the body.
#[derive(Debug)]
pub(crate) struct BodyAborted;

impl std::fmt::Display for BodyAborted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "The request body was cut off.")
    }
}

impl std::error::Error for BodyAborted {}

/// A request body fed from a channel, after the chunks a connection attempt
/// replays. Counts the bytes it hands to the connection. It ends when its
/// owner completed it; if the channel closes before, the body fails, so that
/// the server does not take a cut-off body as complete.
pub(crate) struct ChannelBody {
    replay: VecDeque<Bytes>,
    chunks: mpsc::Receiver<Bytes>,
    sent: Arc<watch::Sender<u64>>,
    /// The length of the body, if it was known when the attempt started.
    len: Option<u64>,
    feed: Arc<Mutex<BodyFeed>>,
    /// Whether the connection took any of the body yet.
    polled: bool,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = BodyAborted;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BodyAborted>>> {
        if !self.polled {
            // A connection that takes the body was made, so no other one will
            // be tried.
            self.polled = true;
            self.feed.lock().connected();
        }
        let chunk = match self.replay.pop_front() {
            Some(chunk) => chunk,
            None => match self.chunks.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => chunk,
                Poll::Ready(None) if self.feed.lock().ended => return Poll::Ready(None),
                Poll::Ready(None) => return Poll::Ready(Some(Err(BodyAborted))),
                Poll::Pending => return Poll::Pending,
            },
        };
        let len = chunk.len() as u64;
        self.sent.send_modify(|sent| *sent += len);
        Poll::Ready(Some(Ok(Frame::data(chunk))))
    }

    fn is_end_stream(&self) -> bool {
        self.len == Some(0)
    }

    fn size_hint(&self) -> SizeHint {
        match self.len {
            Some(len) => SizeHint::with_exact(len),
            None => SizeHint::default(),
        }
    }
}

/// The request body received from the replica so far, fed to the body of the
/// current connection attempt.
#[derive(Default)]
pub(crate) struct BodyFeed {
    /// Every chunk so far, while connecting: an attempt to connect through
    /// another route replays them. Connecting fails before any body byte is
    /// sent.
    replay: Option<Vec<Bytes>>,
    /// The length of the body, once known: from the start if it was complete
    /// then, or when the replica ends it.
    length: Option<u64>,
    /// The body bytes received so far.
    received: u64,
    /// Whether all of the body was received.
    ended: bool,
    current: Option<mpsc::Sender<Bytes>>,
}

impl BodyFeed {
    fn connecting(length: Option<u64>) -> Self {
        Self {
            replay: Some(Vec::new()),
            length,
            ended: length == Some(0),
            ..Default::default()
        }
    }

    /// Records `chunk` for replay while connecting and returns where to send
    /// it, if a connection attempt takes more of the body.
    fn push(&mut self, chunk: Bytes) -> Option<mpsc::Sender<Bytes>> {
        self.received += chunk.len() as u64;
        if let Some(replay) = &mut self.replay {
            replay.push(chunk);
        }
        let current = self.current.clone();
        if self.length == Some(self.received) {
            self.ended = true;
            self.current = None;
        }
        current
    }

    fn finish(&mut self) {
        self.length = Some(self.received);
        self.ended = true;
        self.current = None;
    }

    /// Stops feeding the body. Unless all of it was received, the connection
    /// attempt sees it fail.
    fn abort(&mut self) {
        self.current = None;
    }

    fn connected(&mut self) {
        self.replay = None;
    }
}

/// A body for a new connection attempt, starting with the chunks so far.
fn attach(feed: &Arc<Mutex<BodyFeed>>, sent: &Arc<watch::Sender<u64>>) -> ChannelBody {
    let mut guard = feed.lock();
    let (sender, chunks) = mpsc::channel(BODY_CHUNKS);
    let replay: VecDeque<Bytes> = guard.replay.iter().flatten().cloned().collect();
    // Without a sender the body ends after the chunks so far.
    guard.current = (!guard.ended).then_some(sender);
    ChannelBody {
        replay,
        chunks,
        sent: Arc::clone(sent),
        len: guard.length,
        feed: Arc::clone(feed),
        polled: false,
    }
}

/// Aborts feeding the body when dropped, i.e. when the stream ends.
struct AbortFeedOnDrop(Arc<Mutex<BodyFeed>>);

impl Drop for AbortFeedOnDrop {
    fn drop(&mut self) {
        self.0.lock().abort();
    }
}

/// The parsed request head.
struct RequestHead {
    uri: Uri,
    method: Method,
    headers: HeaderMap,
}

impl RequestHead {
    fn request(&self, body: ChannelBody) -> http::Request<ChannelBody> {
        let mut request = http::Request::new(body);
        *request.method_mut() = self.method.clone();
        *request.uri_mut() = self.uri.clone();
        *request.headers_mut() = self.headers.clone();
        request
    }
}

type DirectConnector = ConnectDeadline<HttpsConnector<HttpConnector>>;
type ProxyConnector = ConnectDeadline<HttpsConnector<SocksConnector<HttpConnector>>>;

/// Makes the requests of streams, each on a connection of its own.
pub(crate) struct Streams {
    direct: DirectConnector,
    /// The connectors through each SOCKS proxy used so far.
    proxies: RwLock<BTreeMap<String, ProxyConnector>>,
    http_connect_timeout_secs: u64,
    /// How long connecting to the server, directly or through one proxy, may
    /// take.
    connect_deadline: Duration,
    logger: ReplicaLogger,
    metrics: AdapterMetrics,
}

impl Streams {
    pub(crate) fn new(
        http_connect_timeout_secs: u64,
        connect_deadline: Duration,
        logger: ReplicaLogger,
        metrics: AdapterMetrics,
    ) -> Self {
        Self {
            direct: ConnectDeadline {
                inner: https_connector(stream_http_connector(http_connect_timeout_secs)),
                deadline: connect_deadline,
            },
            proxies: RwLock::new(BTreeMap::new()),
            http_connect_timeout_secs,
            connect_deadline,
            logger,
            metrics,
        }
    }

    /// Serves a stream: runs its request in the background and returns the
    /// messages for the replica.
    pub(crate) fn serve(
        self: &Arc<Self>,
        inbound: Streaming<HttpsStreamClientMessage>,
    ) -> Outbound {
        let (outbound, receiver) = mpsc::channel(OUTBOUND_CAPACITY);
        let streams = Arc::clone(self);
        tokio::spawn(async move { streams.run(inbound, outbound).await });
        Box::pin(futures::stream::unfold(receiver, |mut receiver| async {
            receiver.recv().await.map(|message| (message, receiver))
        }))
    }

    /// Runs a stream until it ends, fails, or the replica ends the call, which
    /// it notices in every wait.
    async fn run(
        &self,
        mut inbound: Streaming<HttpsStreamClientMessage>,
        outbound: OutboundSender,
    ) {
        self.metrics.streams.inc();
        let _open_stream = OpenStream::new(&self.metrics);

        let open = match inbound.message().await {
            Ok(Some(HttpsStreamClientMessage {
                message: Some(https_stream_client_message::Message::Open(open)),
            })) => open,
            _ => {
                let _ = send(
                    &outbound,
                    error(
                        CanisterHttpErrorKind::InvalidInput,
                        "The first message of a stream must open it.".to_string(),
                    ),
                )
                .await;
                return;
            }
        };
        let head = match self.request_head(&open) {
            Ok(head) => head,
            Err(err) => {
                let _ = send(
                    &outbound,
                    server_message(https_stream_server_message::Message::Error(err)),
                )
                .await;
                return;
            }
        };

        // Passes the request body on, and notices when the replica ends the
        // stream.
        let feed = Arc::new(Mutex::new(BodyFeed::connecting(open.body_length)));
        let _abort_feed = AbortFeedOnDrop(Arc::clone(&feed));
        // The connection to the server is closed when the stream ends, even if
        // the server does not read the request body bytes still on their way.
        let connection = TaskGroup::new(tokio::runtime::Handle::current());
        let _close_connection = AbortTasksOnDrop(connection.clone());
        let (ended, mut stream_ended) = oneshot::channel::<()>();
        let forwarder = tokio::spawn({
            let feed = Arc::clone(&feed);
            async move {
                while let Ok(Some(message)) = inbound.message().await {
                    match message.message {
                        Some(https_stream_client_message::Message::Body(body)) => {
                            let chunk = Bytes::from(body);
                            let sender = feed.lock().push(chunk.clone());
                            // A full body channel holds up reading from the
                            // replica, which slows its writes down.
                            if let Some(sender) = sender {
                                let _ = sender.send(chunk).await;
                            }
                        }
                        Some(https_stream_client_message::Message::BodyEnd(_)) => {
                            feed.lock().finish()
                        }
                        Some(https_stream_client_message::Message::Open(_)) | None => {}
                    }
                }
                drop(ended);
            }
        });
        let _forwarder = AbortOnDrop(forwarder);

        let (sent, mut sent_changes) = watch::channel(0_u64);
        let sent = Arc::new(sent);
        let mut reported_sent = 0;

        let response = {
            let connect = self.connect(&connection, &head, &feed, &sent, open.socks_proxy_addrs);
            tokio::pin!(connect);
            loop {
                tokio::select! {
                    response = &mut connect => break response,
                    _ = &mut stream_ended => return,
                    _ = outbound.closed() => return,
                    Ok(()) = sent_changes.changed() => {
                        if self.report_sent(&sent_changes, &mut reported_sent, &outbound).await.is_err() {
                            return;
                        }
                    }
                }
            }
        };
        feed.lock().connected();
        let response = match response {
            Ok(response) => response,
            Err(message) => {
                self.metrics
                    .request_errors
                    .with_label_values(&[LABEL_CONNECT])
                    .inc();
                let _ = send(&outbound, error(CanisterHttpErrorKind::Connection, message)).await;
                return;
            }
        };

        let mut headers = Vec::new();
        let mut header_bytes = 0;
        for (name, value) in response.headers() {
            let Ok(value) = value.to_str() else {
                self.metrics
                    .request_errors
                    .with_label_values(&[LABEL_RESPONSE_HEADERS])
                    .inc();
                let _ = send(
                    &outbound,
                    error(
                        CanisterHttpErrorKind::Internal,
                        format!("Failed to parse the value of response header {name}."),
                    ),
                )
                .await;
                return;
            };
            header_bytes += name.as_str().len() + value.len();
            headers.push(HttpHeader {
                name: name.to_string(),
                value: value.to_string(),
            });
        }
        self.metrics
            .network_traffic
            .with_label_values(&[LABEL_DOWNLOAD])
            .inc_by(header_bytes as u64);
        let head_message = https_stream_server_message::Message::Head(HttpsStreamHead {
            status: response.status().as_u16() as u32,
            headers,
        });
        if send(&outbound, server_message(head_message)).await.is_err() {
            return;
        }

        let mut body = response.into_body();
        loop {
            tokio::select! {
                frame = body.frame() => match frame {
                    Some(Ok(frame)) => {
                        let Ok(first) = frame.into_data() else {
                            continue;
                        };
                        // The frames that are there already go into the same
                        // message, so that a response sent in tiny frames makes
                        // few messages to the replica.
                        let mut data = first.to_vec();
                        let mut next = None;
                        while data.len() < MAX_DATA_MESSAGE_BYTES {
                            match body.frame().now_or_never() {
                                Some(Some(Ok(frame))) => {
                                    if let Ok(more) = frame.into_data() {
                                        data.extend_from_slice(&more);
                                    }
                                }
                                Some(end_or_error) => {
                                    next = Some(end_or_error);
                                    break;
                                }
                                None => break,
                            }
                        }
                        self.metrics
                            .network_traffic
                            .with_label_values(&[LABEL_DOWNLOAD])
                            .inc_by(data.len() as u64);
                        for piece in data.chunks(MAX_DATA_MESSAGE_BYTES) {
                            let message = https_stream_server_message::Message::Data(piece.to_vec());
                            if send(&outbound, server_message(message)).await.is_err() {
                                return;
                            }
                        }
                        match next {
                            Some(Some(Err(err))) => {
                                let _ = send(
                                    &outbound,
                                    error(
                                        CanisterHttpErrorKind::Connection,
                                        format!("Failed to fetch the response body: {err}"),
                                    ),
                                )
                                .await;
                                return;
                            }
                            Some(None) => {
                                if self.report_sent(&sent_changes, &mut reported_sent, &outbound).await.is_ok() {
                                    let _ = send(&outbound, server_message(https_stream_server_message::Message::End(true))).await;
                                }
                                return;
                            }
                            Some(Some(Ok(_))) | None => {}
                        }
                    }
                    Some(Err(err)) => {
                        let _ = send(
                            &outbound,
                            error(
                                CanisterHttpErrorKind::Connection,
                                format!("Failed to fetch the response body: {err}"),
                            ),
                        )
                        .await;
                        return;
                    }
                    None => {
                        if self.report_sent(&sent_changes, &mut reported_sent, &outbound).await.is_ok() {
                            let _ = send(&outbound, server_message(https_stream_server_message::Message::End(true))).await;
                        }
                        return;
                    }
                },
                _ = &mut stream_ended => return,
                _ = outbound.closed() => return,
                Ok(()) = sent_changes.changed() => {
                    if self.report_sent(&sent_changes, &mut reported_sent, &outbound).await.is_err() {
                        return;
                    }
                }
            }
        }
    }

    /// Reports the request body bytes sent since the last report, if any.
    async fn report_sent(
        &self,
        sent: &watch::Receiver<u64>,
        reported: &mut u64,
        outbound: &OutboundSender,
    ) -> Result<(), StreamGone> {
        let sent = *sent.borrow();
        if sent <= *reported {
            return Ok(());
        }
        self.metrics
            .network_traffic
            .with_label_values(&[LABEL_UPLOAD])
            .inc_by(sent - *reported);
        *reported = sent;
        send(
            outbound,
            server_message(https_stream_server_message::Message::Sent(sent)),
        )
        .await
    }

    fn request_head(&self, open: &HttpsStreamOpen) -> Result<RequestHead, CanisterHttpError> {
        let uri = open.url.parse::<Uri>().map_err(|err| {
            self.metrics
                .request_errors
                .with_label_values(&[LABEL_URL_PARSE])
                .inc();
            CanisterHttpError {
                kind: CanisterHttpErrorKind::InvalidInput as i32,
                message: format!("Failed to parse URL: {err}"),
            }
        })?;
        #[cfg(not(feature = "http"))]
        if uri.scheme() != Some(&http::uri::Scheme::HTTPS) {
            use crate::metrics::LABEL_HTTP_SCHEME;
            self.metrics
                .request_errors
                .with_label_values(&[LABEL_HTTP_SCHEME])
                .inc();
            return Err(CanisterHttpError {
                kind: CanisterHttpErrorKind::InvalidInput as i32,
                message: "Url need to specify https scheme".to_string(),
            });
        }
        let method = match HttpMethod::try_from(open.method) {
            Ok(HttpMethod::Get) => Method::GET,
            Ok(HttpMethod::Post) => Method::POST,
            Ok(HttpMethod::Head) => Method::HEAD,
            Ok(HttpMethod::Put) => Method::PUT,
            Ok(HttpMethod::Delete) => Method::DELETE,
            Ok(HttpMethod::Patch) => Method::PATCH,
            Ok(HttpMethod::Unspecified) | Err(_) => {
                self.metrics
                    .request_errors
                    .with_label_values(&[LABEL_HTTP_METHOD])
                    .inc();
                return Err(CanisterHttpError {
                    kind: CanisterHttpErrorKind::InvalidInput as i32,
                    message: format!("Unsupported HTTP method {}", open.method),
                });
            }
        };
        let mut headers = validate_headers(open.headers.clone()).map_err(|err| {
            self.metrics
                .request_errors
                .with_label_values(&[LABEL_REQUEST_HEADERS])
                .inc();
            CanisterHttpError {
                kind: CanisterHttpErrorKind::InvalidInput as i32,
                message: format!("Invalid headers: {}", err.message()),
            }
        })?;
        add_fallback_user_agent_header(&mut headers);
        Ok(RequestHead {
            uri,
            method,
            headers,
        })
    }

    /// Sends the request on a connection of its own, made directly or, if
    /// that fails, through the SOCKS proxies.
    async fn connect(
        &self,
        connection: &TaskGroup,
        head: &RequestHead,
        feed: &Arc<Mutex<BodyFeed>>,
        sent: &Arc<watch::Sender<u64>>,
        mut socks_proxy_addrs: Vec<String>,
    ) -> Result<http::Response<Incoming>, String> {
        let client: Client<_, ChannelBody> =
            stream_client_builder(connection).build(self.direct.clone());
        let body = attach(feed, sent);
        let direct_err = match client.request(head.request(body)).await {
            Ok(response) => return Ok(response),
            Err(err) if !err.is_connect() => return Err(format!("Request failed: {err:?}")),
            Err(err) => err,
        };
        self.metrics.requests_socks.inc();
        socks_proxy_addrs.shuffle(&mut rand::rng());
        let mut socks_err = None;
        for socks_proxy_addr in socks_proxy_addrs
            .iter()
            .filter_map(|addr| addr.parse::<Uri>().ok())
            .take(MAX_SOCKS_PROXY_TRIES)
        {
            let client: Client<_, ChannelBody> =
                stream_client_builder(connection).build(self.proxy_connector(socks_proxy_addr));
            let body = attach(feed, sent);
            match client.request(head.request(body)).await {
                Ok(response) => return Ok(response),
                Err(err) if !err.is_connect() => return Err(format!("Request failed: {err:?}")),
                Err(err) => {
                    debug!(self.logger, "Failed to connect through SOCKS: {:?}", err);
                    socks_err = Some(err);
                }
            }
        }
        Err(format!(
            "Connecting to {:.50} failed: direct connect {direct_err:?} and connect through socks {socks_err:?}",
            head.uri.host().unwrap_or("")
        ))
    }

    fn proxy_connector(&self, proxy_addr: Uri) -> ProxyConnector {
        if let Some(connector) = self.proxies.read().get(&proxy_addr.to_string()) {
            return connector.clone();
        }
        let connector = ConnectDeadline {
            inner: https_connector(SocksConnector {
                proxy_addr: proxy_addr.clone(),
                auth: None,
                connector: stream_http_connector(self.http_connect_timeout_secs),
            }),
            deadline: self.connect_deadline,
        };
        self.proxies
            .write()
            .insert(proxy_addr.to_string(), connector.clone());
        connector
    }
}

/// Counts a stream as open while it lives.
struct OpenStream<'a>(&'a AdapterMetrics);

impl<'a> OpenStream<'a> {
    fn new(metrics: &'a AdapterMetrics) -> Self {
        metrics.open_streams.inc();
        Self(metrics)
    }
}

impl Drop for OpenStream<'_> {
    fn drop(&mut self) {
        self.0.open_streams.dec();
    }
}

/// Aborts a task when dropped.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn server_message(message: https_stream_server_message::Message) -> HttpsStreamServerMessage {
    HttpsStreamServerMessage {
        message: Some(message),
    }
}

fn error(kind: CanisterHttpErrorKind, message: String) -> HttpsStreamServerMessage {
    server_message(https_stream_server_message::Message::Error(
        CanisterHttpError {
            kind: kind as i32,
            message,
        },
    ))
}

/// The replica ended the call of a stream.
pub(crate) struct StreamGone;

async fn send(
    outbound: &OutboundSender,
    message: HttpsStreamServerMessage,
) -> Result<(), StreamGone> {
    outbound.send(Ok(message)).await.map_err(|_| StreamGone)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::FutureExt;

    /// A feed of a body of unknown length that received `body`.
    fn feed(body: &[u8]) -> Arc<Mutex<BodyFeed>> {
        let feed = Arc::new(Mutex::new(BodyFeed::connecting(None)));
        let _ = feed.lock().push(Bytes::copy_from_slice(body));
        feed
    }

    #[test]
    fn the_replay_is_dropped_once_a_connection_takes_the_body() {
        let feed = feed(b"first");
        let sent = Arc::new(watch::channel(0).0);
        let mut body = attach(&feed, &sent);
        assert!(feed.lock().replay.is_some());
        let frame = body.frame().now_or_never().unwrap().unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"first"));
        assert!(feed.lock().replay.is_none());
        // Later chunks are no longer kept for another connection attempt.
        let _sender = feed.lock().push(Bytes::from_static(b"second"));
        assert!(feed.lock().replay.is_none());
    }

    #[tokio::test]
    async fn a_body_that_was_not_completed_fails() {
        let feed = feed(b"part");
        let sent = Arc::new(watch::channel(0).0);
        let mut body = attach(&feed, &sent);
        assert!(body.frame().await.unwrap().is_ok());
        feed.lock().abort();
        assert!(matches!(body.frame().await, Some(Err(BodyAborted))));
    }

    #[tokio::test]
    async fn a_completed_body_ends() {
        let feed = feed(b"part");
        let sent = Arc::new(watch::channel(0).0);
        let mut body = attach(&feed, &sent);
        assert!(body.frame().await.unwrap().is_ok());
        feed.lock().finish();
        assert!(body.frame().await.is_none());
        assert_eq!(*sent.borrow(), 4);
    }

    #[tokio::test]
    async fn a_body_of_known_length_ends_once_it_all_came() {
        let feed = Arc::new(Mutex::new(BodyFeed::connecting(Some(6))));
        let sent = Arc::new(watch::channel(0).0);
        let mut body = attach(&feed, &sent);
        assert_eq!(body.size_hint().exact(), Some(6));
        for part in [&b"abc"[..], &b"def"[..]] {
            let sender = feed.lock().push(Bytes::copy_from_slice(part)).unwrap();
            sender.send(Bytes::copy_from_slice(part)).await.unwrap();
        }
        assert!(body.frame().await.unwrap().is_ok());
        assert!(body.frame().await.unwrap().is_ok());
        assert!(body.frame().await.is_none());
        assert_eq!(*sent.borrow(), 6);
    }
}
