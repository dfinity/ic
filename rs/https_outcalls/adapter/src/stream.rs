//! HTTP requests whose request and response bodies are streamed, served by the
//! `HttpsStream` call.
//!
//! The replica sends the request head, then request body bytes as the stream's
//! owner writes them. The adapter sends back the response head, response body
//! bytes as they arrive, how many request body bytes it handed to the
//! connection so far, and the end or an error. The replica ending the call
//! aborts the request.
use crate::metrics::{
    AdapterMetrics, LABEL_CONNECT, LABEL_DOWNLOAD, LABEL_HTTP_METHOD, LABEL_REQUEST_HEADERS,
    LABEL_RESPONSE_HEADERS, LABEL_UPLOAD, LABEL_URL_PARSE,
};
use crate::rpc_server::{
    MAX_SOCKS_PROXY_TRIES, add_fallback_user_agent_header, build_client, http_connector,
    validate_headers,
};
use futures::{SinkExt, channel::mpsc as futures_mpsc};
use http::{HeaderMap, Method, Uri};
use http_body_util::BodyExt;
use hyper::body::{Body, Bytes, Frame, Incoming, SizeHint};
use hyper_rustls::HttpsConnector;
use hyper_socks2::SocksConnector;
use hyper_util::client::legacy::{Client, connect::HttpConnector};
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
    convert::Infallible,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::sync::{mpsc, oneshot, watch};
use tonic::{Status, Streaming};

/// The messages sent back to the replica.
pub(crate) type Outbound = futures_mpsc::Receiver<Result<HttpsStreamServerMessage, Status>>;

/// How many messages to the replica may wait to be sent. Once they are full,
/// the response is no longer read, which slows the server down.
const OUTBOUND_CAPACITY: usize = 16;

/// How many request body chunks may wait for the connection.
const BODY_CHUNKS: usize = 16;

/// A request body fed from a channel, after the chunks a connection attempt
/// replays. Counts the bytes it hands to the connection.
pub(crate) struct ChannelBody {
    replay: VecDeque<Bytes>,
    chunks: mpsc::Receiver<Bytes>,
    sent: Arc<watch::Sender<u64>>,
    /// The length of the body, if it was complete when the attempt started.
    len: Option<u64>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let chunk = match self.replay.pop_front() {
            Some(chunk) => chunk,
            None => match self.chunks.poll_recv(cx) {
                Poll::Ready(Some(chunk)) => chunk,
                Poll::Ready(None) => return Poll::Ready(None),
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
struct BodyFeed {
    /// Every chunk so far, while connecting: an attempt to connect through
    /// another route replays them. Connecting fails before any body byte is
    /// sent.
    replay: Option<Vec<Bytes>>,
    complete: bool,
    current: Option<mpsc::Sender<Bytes>>,
}

impl BodyFeed {
    fn connecting(body: Vec<u8>, complete: bool) -> Self {
        let mut feed = Self {
            replay: Some(Vec::new()),
            ..Default::default()
        };
        if !body.is_empty() {
            feed.push(Bytes::from(body));
        }
        feed.complete = complete;
        feed
    }

    /// Records `chunk` for replay while connecting and returns where to send
    /// it, if a connection attempt takes more of the body.
    fn push(&mut self, chunk: Bytes) -> Option<mpsc::Sender<Bytes>> {
        if let Some(replay) = &mut self.replay {
            replay.push(chunk);
        }
        self.current.clone()
    }

    fn finish(&mut self) {
        self.complete = true;
        self.current = None;
    }

    /// A body for a new connection attempt, starting with the chunks so far.
    fn attach(&mut self, sent: &Arc<watch::Sender<u64>>) -> ChannelBody {
        let (sender, chunks) = mpsc::channel(BODY_CHUNKS);
        let replay: VecDeque<Bytes> = self.replay.iter().flatten().cloned().collect();
        // Without a sender the body ends after the chunks so far.
        self.current = (!self.complete).then_some(sender);
        let len = self
            .complete
            .then(|| replay.iter().map(|chunk| chunk.len() as u64).sum());
        ChannelBody {
            replay,
            chunks,
            sent: Arc::clone(sent),
            len,
        }
    }

    fn connected(&mut self) {
        self.replay = None;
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

type SocksClient = Client<HttpsConnector<SocksConnector<HttpConnector>>, ChannelBody>;

/// Makes the requests of streams.
pub(crate) struct Streams {
    client: Client<HttpsConnector<HttpConnector>, ChannelBody>,
    socks_clients: RwLock<BTreeMap<String, SocksClient>>,
    http_connect_timeout_secs: u64,
    logger: ReplicaLogger,
    metrics: AdapterMetrics,
}

impl Streams {
    pub(crate) fn new(
        http_connect_timeout_secs: u64,
        logger: ReplicaLogger,
        metrics: AdapterMetrics,
    ) -> Self {
        Self {
            client: build_client(http_connector(http_connect_timeout_secs)),
            socks_clients: RwLock::new(BTreeMap::new()),
            http_connect_timeout_secs,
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
        let (outbound, receiver) = futures_mpsc::channel(OUTBOUND_CAPACITY);
        let streams = Arc::clone(self);
        tokio::spawn(async move { streams.run(inbound, outbound).await });
        receiver
    }

    async fn run(
        &self,
        mut inbound: Streaming<HttpsStreamClientMessage>,
        mut outbound: futures_mpsc::Sender<Result<HttpsStreamServerMessage, Status>>,
    ) {
        self.metrics.streams.inc();
        let _open_stream = OpenStream::new(&self.metrics);

        let open = match inbound.message().await {
            Ok(Some(HttpsStreamClientMessage {
                message: Some(https_stream_client_message::Message::Open(open)),
            })) => open,
            _ => {
                let _ = send(
                    &mut outbound,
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
                    &mut outbound,
                    server_message(https_stream_server_message::Message::Error(err)),
                )
                .await;
                return;
            }
        };

        // Passes the request body on, and notices when the replica ends the
        // stream.
        let feed = Arc::new(Mutex::new(BodyFeed::connecting(
            open.body.clone(),
            open.body_complete,
        )));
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
            let connect = self.connect(&head, &feed, &sent, open.socks_proxy_addrs);
            tokio::pin!(connect);
            loop {
                tokio::select! {
                    response = &mut connect => break response,
                    _ = &mut stream_ended => return,
                    Ok(()) = sent_changes.changed() => {
                        if self.report_sent(&sent_changes, &mut reported_sent, &mut outbound).await.is_err() {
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
                let _ = send(
                    &mut outbound,
                    error(CanisterHttpErrorKind::Connection, message),
                )
                .await;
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
                    &mut outbound,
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
        if send(&mut outbound, server_message(head_message))
            .await
            .is_err()
        {
            return;
        }

        let mut body = response.into_body();
        loop {
            tokio::select! {
                frame = body.frame() => match frame {
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data() {
                            self.metrics
                                .network_traffic
                                .with_label_values(&[LABEL_DOWNLOAD])
                                .inc_by(data.len() as u64);
                            let message = https_stream_server_message::Message::Data(data.to_vec());
                            if send(&mut outbound, server_message(message)).await.is_err() {
                                return;
                            }
                        }
                    }
                    Some(Err(err)) => {
                        let _ = send(
                            &mut outbound,
                            error(
                                CanisterHttpErrorKind::Connection,
                                format!("Failed to fetch the response body: {err}"),
                            ),
                        )
                        .await;
                        return;
                    }
                    None => {
                        if self.report_sent(&sent_changes, &mut reported_sent, &mut outbound).await.is_ok() {
                            let _ = send(&mut outbound, server_message(https_stream_server_message::Message::End(true))).await;
                        }
                        return;
                    }
                },
                _ = &mut stream_ended => return,
                Ok(()) = sent_changes.changed() => {
                    if self.report_sent(&sent_changes, &mut reported_sent, &mut outbound).await.is_err() {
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
        outbound: &mut futures_mpsc::Sender<Result<HttpsStreamServerMessage, Status>>,
    ) -> Result<(), futures_mpsc::SendError> {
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

    /// Sends the request, directly or, if connecting directly fails, through
    /// the SOCKS proxies.
    async fn connect(
        &self,
        head: &RequestHead,
        feed: &Mutex<BodyFeed>,
        sent: &Arc<watch::Sender<u64>>,
        mut socks_proxy_addrs: Vec<String>,
    ) -> Result<http::Response<Incoming>, String> {
        let body = feed.lock().attach(sent);
        let direct_err = match self.client.request(head.request(body)).await {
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
            let client = self.socks_client(socks_proxy_addr);
            let body = feed.lock().attach(sent);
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

    fn socks_client(&self, proxy_addr: Uri) -> SocksClient {
        if let Some(client) = self.socks_clients.read().get(&proxy_addr.to_string()) {
            return client.clone();
        }
        let client = build_client(SocksConnector {
            proxy_addr: proxy_addr.clone(),
            auth: None,
            connector: http_connector(self.http_connect_timeout_secs),
        });
        self.socks_clients
            .write()
            .insert(proxy_addr.to_string(), client.clone());
        client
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

async fn send(
    outbound: &mut futures_mpsc::Sender<Result<HttpsStreamServerMessage, Status>>,
    message: HttpsStreamServerMessage,
) -> Result<(), futures_mpsc::SendError> {
    outbound.send(Ok(message)).await
}
