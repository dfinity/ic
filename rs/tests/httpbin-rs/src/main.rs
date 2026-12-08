use std::{
    convert::Infallible,
    future::Future,
    io::Write,
    net::{Ipv6Addr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    str::FromStr,
    sync::Arc,
    task::{Context, Poll, ready},
};

use axum::{
    Router,
    body::{Body, Bytes},
    extract::{ConnectInfo, Path, Request},
    http::{HeaderMap, HeaderName, Method, StatusCode},
    middleware::map_response,
    response::{Html, IntoResponse, Redirect, Response},
    routing::{get, post},
};
use clap::Parser;
use hyper::body::{Body as _, Frame, Incoming, SizeHint};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
};
use rand::RngExt;
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde_json::json;
use tokio::{
    net::TcpListener,
    select, signal,
    time::{Duration, sleep},
};
use tokio_rustls::TlsAcceptor;
use tower::Service;

const DETERMINISTIC_HEADERS: [(&str, &str); 3] = [
    ("access-control-allow-origin", "*"),
    ("access-control-allow-credentials", "true"),
    ("date", "Jan 1 1970 00:00:00 GMT"),
];

/// Set a very large limit for the headers to accept.
const MAX_HEADER_LIST_SIZE: u32 = 1024 * 1024; // 1MiB

/// Returns a normal HTML response
async fn root_handler() -> Html<&'static str> {
    Html(
        "<!DOCTYPE html>
<html lang=\"en\">
<head>
  <title>httpbin</title>
</head>
<body>
  <h1>httpbin</h1>
</body>
</html>",
    )
}

/// Returns the requester's IP address.
async fn ip_handler(ConnectInfo(addr): ConnectInfo<SocketAddr>) -> String {
    addr.ip().to_string()
}

/// Returns a body of size `size`
async fn bytes_or_equal_bytes_handler(Path(size): Path<usize>) -> Vec<u8> {
    "x".repeat(size).as_bytes().to_vec()
}

/// Returns the body specified in the path as the body of the response
async fn ascii_handler(Path(body): Path<String>) -> Vec<u8> {
    body.as_bytes().to_vec()
}

/// Returns the response after a delay of `d` seconds
async fn delay_handler(Path(d): Path<u64>) -> Vec<u8> {
    sleep(Duration::from_secs(d)).await;
    "".as_bytes().to_vec()
}

/// A body of `n` lines `line <i>\n`, the first at once and then one every
/// `interval`.
struct DripBody {
    next: usize,
    n: usize,
    interval: Duration,
    pause: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl hyper::body::Body for DripBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.next == self.n {
            return Poll::Ready(None);
        }
        if let Some(pause) = self.pause.as_mut() {
            ready!(pause.as_mut().poll(cx));
        }
        let line = format!("line {}\n", self.next);
        self.next += 1;
        self.pause = Some(Box::pin(sleep(self.interval)));
        Poll::Ready(Some(Ok(Frame::data(Bytes::from(line)))))
    }
}

/// Returns `n` lines, one every `interval_ms` milliseconds, each sent as it is
/// made.
async fn drip_handler(Path((n, interval_ms)): Path<(usize, u64)>) -> Body {
    Body::new(DripBody {
        next: 0,
        n,
        interval: Duration::from_millis(interval_ms),
        pause: None,
    })
}

/// Byte `i` of the test pattern. It has no short period, so a lost, repeated or
/// reordered piece shows.
fn pattern_byte(i: u64) -> u8 {
    (i.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 56) as u8
}

/// A body of `size` bytes of the test pattern, made as it is sent.
struct PatternBody {
    sent: u64,
    size: u64,
}

impl hyper::body::Body for PatternBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        if self.sent == self.size {
            return Poll::Ready(None);
        }
        let end = self.size.min(self.sent + 64 * 1024);
        let chunk: Vec<u8> = (self.sent..end).map(pattern_byte).collect();
        self.sent = end;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from(chunk)))))
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.size - self.sent)
    }
}

/// Returns `size` bytes of the test pattern.
async fn pattern_handler(Path(size): Path<u64>) -> Body {
    Body::new(PatternBody { sent: 0, size })
}

/// Checks a request body against the test pattern as it arrives, and returns
/// its length and the offset of its first byte that differs, if any.
async fn check_pattern_handler(mut body: Body) -> String {
    let mut bytes = 0;
    let mut first_mismatch = None;
    while let Some(Ok(frame)) = std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await
    {
        if let Ok(data) = frame.into_data() {
            if first_mismatch.is_none() {
                first_mismatch = data
                    .iter()
                    .zip(bytes..)
                    .find(|(byte, i)| **byte != pattern_byte(*i))
                    .map(|(_, i)| i);
            }
            bytes += data.len() as u64;
        }
    }
    json!({ "bytes": bytes, "first_mismatch": first_mismatch }).to_string()
}

/// Sends the request body back as the response body, each piece as soon as it
/// arrives.
async fn echo_handler(body: Body) -> Body {
    body
}

/// Returns a redirect response based on the number specified in the path
async fn redirect_handler(Path(n): Path<u64>) -> impl IntoResponse {
    if n == 0 {
        return (StatusCode::NO_CONTENT, "".as_bytes().to_vec()).into_response();
    }

    let loc = if n == 1 {
        "/anything".to_string()
    } else {
        format!("/relative-redirect/{}", n - 1)
    };

    Redirect::to(&loc).into_response()
}

/// Builds the response body using the request
async fn anything_handler(method: Method, headers: HeaderMap, body: String) -> Vec<u8> {
    let headers = headers
        .iter()
        .map(|h| (h.0.to_string(), h.1.to_str().unwrap().to_string()))
        .collect::<Vec<(String, String)>>();

    let body = json!({
        "method": method.to_string(),
        "headers": headers,
        "data": body,
    })
    .to_string();

    body.as_bytes().to_vec()
}

/// Returns the size of the request
async fn request_size_handler(headers: HeaderMap, body: String) -> String {
    let headers_size: usize = headers.iter().map(|h| h.0.as_str().len() + h.1.len()).sum();
    let total_size = headers_size + body.len();
    total_size.to_string()
}

/// Adds `size` headers in the response
async fn many_response_headers_handler(Path(size): Path<usize>) -> (HeaderMap, String) {
    let mut headers = HeaderMap::new();

    for i in 0..size {
        headers.insert(
            HeaderName::from_str(&format!("Name{i:?}")).unwrap(),
            format!("value{i:?}").parse().unwrap(),
        );
    }

    (headers, "".to_string())
}

/// Adds a header name of size `size` in the response
async fn long_response_header_name_handler(Path(size): Path<usize>) -> (HeaderMap, String) {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_str(&"x".repeat(size)).unwrap(),
        "value".parse().unwrap(),
    );
    (headers, "".to_string())
}

/// Adds a header value of size `size` in the response
async fn long_response_header_value_handler(Path(size): Path<usize>) -> (HeaderMap, String) {
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_str("name").unwrap(),
        "x".repeat(size).parse().unwrap(),
    );
    (headers, "".to_string())
}

/// Makes a response with a total header size of `m`.
/// Each header has a size of 2 * `n` (unless the total size is reached)
async fn large_response_total_header_size_handler(
    Path((n, m)): Path<(usize, usize)>,
) -> impl IntoResponse {
    if n < 8 {
        return Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Body::empty())
            .unwrap();
    }

    let mut builder = Response::builder()
        .header("Content-Type", "text/plain")
        .header("Content-Length", 0);

    let mut total_size: usize = DETERMINISTIC_HEADERS
        .iter()
        .map(|h| h.0.len() + h.1.len())
        .sum::<usize>()
        + builder
            .headers_ref()
            .unwrap()
            .into_iter()
            .map(|h| h.0.as_str().len() + h.1.len())
            .sum::<usize>();

    let mut i = 0;

    while total_size < m {
        let mut name = format!("{:08}{}", i, "x".repeat(n - 8));
        name.truncate(m - total_size);
        total_size += name.len();
        let value = "x".repeat(n.min(m - total_size));
        total_size += value.len();
        builder = builder.header(name, value);
        i += 1;
    }

    builder.body(Body::empty()).unwrap()
}

async fn random_handler() -> String {
    let mut rng = rand::rng();
    let random_number: u32 = rng.random_range(1..=1000000000);
    random_number.to_string()
}

async fn fallback() -> Redirect {
    Redirect::to("/anything")
}

#[derive(Parser)]
struct Cli {
    /// The port to listen on.
    #[clap(long)]
    port: Option<u16>,
    /// The path to cert.pem file.
    #[clap(long)]
    cert_file: Option<std::path::PathBuf>,
    /// The path to key.pem file.
    #[clap(long)]
    key_file: Option<std::path::PathBuf>,
    /// The file to which the httpbin server port should be written
    #[clap(long)]
    port_file: Option<PathBuf>,
}

/// The headers must be deterministic because the compliance tests are making use
/// of the total size of the response headers. Setting them here prevents hyper
/// from adding non-deterministic ones.
async fn add_deterministic_headers(res: Response) -> impl IntoResponse {
    (DETERMINISTIC_HEADERS, res)
}

fn router() -> Router {
    Router::new()
        .route("/", get(root_handler))
        .route("/ip", get(ip_handler))
        .route("/bytes/{size}", get(bytes_or_equal_bytes_handler))
        .route("/equal_bytes/{size}", get(bytes_or_equal_bytes_handler))
        .route("/ascii/{body}", get(ascii_handler))
        .route("/delay/{d}", get(delay_handler))
        .route("/drip/{n}/{interval_ms}", get(drip_handler))
        .route("/pattern/{size}", get(pattern_handler))
        .route("/check_pattern", post(check_pattern_handler))
        .route("/echo", post(echo_handler))
        .route("/redirect/{n}", get(redirect_handler))
        .route("/relative-redirect/{n}", get(redirect_handler))
        .route("/post", post(anything_handler))
        .route("/request_size", post(request_size_handler))
        .route(
            "/many_response_headers/{size}",
            get(many_response_headers_handler),
        )
        .route(
            "/long_response_header_name/{size}",
            get(long_response_header_name_handler),
        )
        .route(
            "/long_response_header_value/{size}",
            get(long_response_header_value_handler),
        )
        .route(
            "/anything",
            get(anything_handler)
                .post(anything_handler)
                .head(anything_handler)
                .put(anything_handler)
                .delete(anything_handler)
                .patch(anything_handler),
        )
        .route(
            "/anything/{*key}",
            get(anything_handler)
                .post(anything_handler)
                .head(anything_handler),
        )
        .route(
            "/large_response_total_header_size/{n}/{m}",
            get(large_response_total_header_size_handler),
        )
        .route("/random", get(random_handler))
        .fallback(fallback)
        .layer(map_response(add_deterministic_headers))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let args = Cli::parse();

    let addr = SocketAddr::from((Ipv6Addr::UNSPECIFIED, args.port.unwrap_or(0)));
    let listener = TcpListener::bind(&addr).await?;

    if let Some(port_file) = args.port_file {
        let mut port_file = std::fs::File::create(port_file)?;
        let real_port = listener.local_addr()?.port();
        port_file.write_all(real_port.to_string().as_bytes())?;
    }

    let mut pinned_shutdown_signal = std::pin::pin!(shutdown_signal());

    match (args.cert_file, args.key_file) {
        (Some(cert_file), Some(key_file)) => {
            // Load public certificate.
            let cert_file = tokio::fs::read(cert_file).await?;
            let certs =
                CertificateDer::pem_slice_iter(&cert_file).collect::<Result<Vec<_>, _>>()?;

            // Load private key.
            let key_file = tokio::fs::read(key_file).await?;
            let key = PrivateKeyDer::from_pem_slice(&key_file)?;

            let mut config = ServerConfig::builder()
                .with_no_client_auth()
                .with_single_cert(certs, key)?;

            config.alpn_protocols =
                vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"http/1.0".to_vec()];
            let tls_acceptor = TlsAcceptor::from(Arc::new(config));

            loop {
                select! {
                    connection = listener.accept() => {
                        let (tcp_stream, remote_addr) = connection?;
                        let tls_acceptor = tls_acceptor.clone();

                        let router = router();

                        tokio::spawn(async move {
                            let tls_stream = match tls_acceptor.accept(tcp_stream).await {
                                Ok(tls_stream) => tls_stream,
                                Err(err) => {
                                    eprintln!("failed to perform tls handshake: {err:#}");
                                    return;
                                }
                            };

                            let hyper_service =
                                hyper::service::service_fn(move |mut request: Request<Incoming>| {
                                    request.extensions_mut().insert(ConnectInfo(remote_addr));
                                    router.clone().call(request)
                                });

                            if let Err(err) = Builder::new(TokioExecutor::new())
                                .http2()
                                .max_header_list_size(MAX_HEADER_LIST_SIZE)
                                .serve_connection(TokioIo::new(tls_stream), hyper_service)
                                .await
                            {
                                eprintln!("failed to serve connection: {err:#}");
                            }
                        });
                    }
                    _ = &mut pinned_shutdown_signal => {
                        break;
                    }
                };
            }
        }
        _ => {
            axum::serve(
                listener,
                router().into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal())
            .await?
        }
    };
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    let terminate = async {
        signal::unix::signal(signal::unix::SignalKind::terminate())
            .expect("failed to install signal handler")
            .recv()
            .await;
    };

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
