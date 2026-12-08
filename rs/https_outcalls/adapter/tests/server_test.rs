// These tests rely on being able to set SSL_CERT_FILE environment variable to trust
// a self signed certificate.
// We use `hyper-rustls` which uses Rustls, which supports the SSL_CERT_FILE variable.
mod test {
    use axum::{
        Router,
        body::Body,
        http::{HeaderValue, StatusCode},
        response::Response,
        routing::{delete, get, head, patch, post, put},
    };
    use axum_server::tls_rustls::RustlsConfig;
    use bytes::Bytes;
    use futures::StreamExt;
    use http_body_util::Full;
    use hyper::Request;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use ic_http_endpoints_async_utils::TaskGroup;
    use ic_https_outcalls_adapter::{Config, IncomingSource, POOL_IDLE_TIMEOUT};
    use ic_https_outcalls_service::{
        CanisterHttpAdapterMetrics, CanisterHttpError, CanisterHttpErrorKind, HttpMethod,
        HttpsOutcallRequest, HttpsOutcallResponse, HttpsOutcallResult, HttpsStreamClientMessage,
        HttpsStreamOpen, HttpsStreamServerMessage, https_outcall_result,
        https_outcalls_service_client::HttpsOutcallsServiceClient, https_stream_client_message,
        https_stream_server_message,
    };
    use ic_logger::replica_logger::no_op_logger;
    use ic_metrics::MetricsRegistry;
    use rstest::rstest;
    use rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };
    use std::{
        convert::TryFrom,
        env,
        io::Write,
        path::Path,
        sync::{Arc, OnceLock},
    };
    use tempfile::TempDir;
    use tokio::net::{TcpSocket, UnixStream};
    use tokio_rustls::TlsAcceptor;
    use tonic::transport::{Channel, Endpoint, Uri};
    use tower::service_fn;
    use uuid::Uuid;

    #[cfg(feature = "http")]
    use socks5_impl::{
        Address, AsyncStreamOperation,
        protocol::{
            AuthMethod, Reply, Request as Socks5Request, Response as Socks5Response, handshake,
        },
    };
    #[cfg(feature = "http")]
    use std::io;
    #[cfg(feature = "http")]
    use std::net::IpAddr;
    #[cfg(feature = "http")]
    use std::net::SocketAddr;
    #[cfg(feature = "http")]
    use tokio::{
        io::AsyncWriteExt,
        net::{TcpListener, TcpStream},
    };

    fn unwrap_response(
        response: tonic::Response<HttpsOutcallResult>,
    ) -> (HttpsOutcallResponse, CanisterHttpAdapterMetrics) {
        let inner = response.into_inner();
        let metrics = inner.metrics.expect("Metrics must be present");
        let result = inner.result.expect("Result must be present");
        match result {
            https_outcall_result::Result::Response(r) => (r, metrics),
            https_outcall_result::Result::Error(e) => {
                panic!(
                    "Expected Http Response, got Error: {:?} - {}",
                    e.kind, e.message
                )
            }
        }
    }

    fn unwrap_error(
        response: tonic::Response<HttpsOutcallResult>,
    ) -> (CanisterHttpError, CanisterHttpAdapterMetrics) {
        let inner = response.into_inner();
        let metrics = inner.metrics.expect("Metrics must be present");
        let result = inner.result.expect("Result must be present");
        match result {
            https_outcall_result::Result::Error(e) => (e, metrics),
            https_outcall_result::Result::Response(r) => {
                panic!("Expected Error, got Success Response: status {}", r.status)
            }
        }
    }

    // Selfsigned localhost cert
    const CERT: &str = "
-----BEGIN CERTIFICATE-----
MIIBUjCB+aADAgECAgkA0o0zHUCaNowwCgYIKoZIzj0EAwIwITEfMB0GA1UEAwwW
cmNnZW4gc2VsZiBzaWduZWQgY2VydDAgFw03NTAxMDEwMDAwMDBaGA80MDk2MDEw
MTAwMDAwMFowITEfMB0GA1UEAwwWcmNnZW4gc2VsZiBzaWduZWQgY2VydDBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABKFLbf6iV/TZxpVezAru8FxA45RrIJb+Cy00
+lZ0SUjiGjOOl7DwOUoLHK0RIOEisq9fccZRWCvvgTp/3hkZgXajGDAWMBQGA1Ud
EQQNMAuCCWxvY2FsaG9zdDAKBggqhkjOPQQDAgNIADBFAiAx6PyM2bCvJhkSOWdp
ovZtltEexwXglIabATfV0rbH2wIhAPC8Dpm4seHz+NzU7ci8PGbFmaNsz5cnaYIW
4hzjIv//
-----END CERTIFICATE-----
";

    // Corresponding private key
    const KEY: &str = "
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgob29X4H4m2XOkSZE
7ZxcVthhssKkdRD+cMgD+wPseKShRANCAAShS23+olf02caVXswK7vBcQOOUayCW
/gstNPpWdElI4hozjpew8DlKCxytESDhIrKvX3HGUVgr74E6f94ZGYF2
-----END PRIVATE KEY-----
";

    const INVALID_HEADER_KEY: &str = "invalid-ascii-value";
    const INVALID_HEADER_VALUE: &str = "x√ab c";
    const VALID_HEADER_KEY: &str = "valid-ascii-value";
    const VALID_HEADER_VALUE: &str = "abc";

    // Variable that stores the directory of our cert/key files.
    // This is a oncecell because we don't want each test to call
    // `generate_certs` and generate a race on the SSL_CERT_FILE
    // environment variable and the cert/key file.
    static CERT_INIT: OnceLock<TempDir> = OnceLock::new();

    fn generate_certs() -> TempDir {
        let dir = tempfile::tempdir().unwrap();
        // Store self signed cert
        let cert_file_path = dir.path().join("cert.crt");
        let mut cert_file = std::fs::File::create(cert_file_path).unwrap();
        writeln!(cert_file, "{CERT}").unwrap();
        let key_file_path = dir.path().join("key.pem");
        let mut key_file = std::fs::File::create(key_file_path).unwrap();
        writeln!(key_file, "{KEY}").unwrap();

        // The Nix environment with OpenSSL set NIX_SSL_CERT_FILE which seems to take presedence over SSL_CERT_FILE.
        // https://github.com/NixOS/nixpkgs/blob/master/pkgs/development/libraries/openssl/1.1/nix-ssl-cert-file.patch
        // SSL_CERT_FILE is respected by OpenSSL and Rustls.
        // Rustlts: https://github.com/rustls/rustls/issues/540
        // OpenSSL: https://www.openssl.org/docs/man1.1.1/man3/SSL_CTX_set_default_verify_paths.html
        // TODO: Audit that the environment access only happens in single-threaded code.
        unsafe { env::set_var("SSL_CERT_FILE", dir.path().join("cert.crt")) };
        // TODO: Audit that the environment access only happens in single-threaded code.
        unsafe { env::remove_var("NIX_SSL_CERT_FILE") };
        dir
    }

    async fn handle_post(body: Bytes) -> Bytes {
        body
    }

    async fn handle_get() -> axum::Json<&'static str> {
        axum::Json("Hello")
    }

    async fn handle_invalid() -> Response {
        // The test deliberately emits a header whose value is not valid ASCII to
        // exercise the adapter's handling of it, hence `_unchecked`.
        let invalid_value =
            unsafe { HeaderValue::from_maybe_shared_unchecked(INVALID_HEADER_VALUE.as_bytes()) };
        let valid_value =
            unsafe { HeaderValue::from_maybe_shared_unchecked(VALID_HEADER_VALUE.as_bytes()) };
        Response::builder()
            .header(INVALID_HEADER_KEY, invalid_value)
            .header(VALID_HEADER_KEY, valid_value)
            .body(Body::from("hi"))
            .unwrap()
    }

    async fn handle_size(body: String) -> Vec<u8> {
        let size = body.parse::<usize>().unwrap();
        vec![0_u8; size]
    }

    /// Sends a body of the requested size in chunks of 256 bytes, then fails the body.
    async fn handle_body_error(body: String) -> Body {
        let size = body.parse::<usize>().unwrap();
        let chunks: Vec<Result<Bytes, std::io::Error>> = vec![0_u8; size]
            .chunks(256)
            .map(|chunk| Ok(Bytes::copy_from_slice(chunk)))
            .collect();
        let error = futures::stream::once(async {
            // Let the chunks reach the client before the body fails.
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            Err(std::io::Error::other("body error"))
        });
        Body::from_stream(futures::stream::iter(chunks).chain(error))
    }

    async fn handle_delay(body: String) -> StatusCode {
        let delay = body.parse::<u64>().unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
        StatusCode::OK
    }

    async fn handle_head() -> StatusCode {
        StatusCode::OK
    }

    async fn handle_put(body: Bytes) -> Bytes {
        body
    }

    async fn handle_delete() -> &'static str {
        "deleted"
    }

    async fn handle_patch(body: Bytes) -> Bytes {
        body
    }

    /// Streams three events, `delay_ms` apart.
    async fn handle_events(delay_ms: String) -> Body {
        let delay = std::time::Duration::from_millis(delay_ms.parse().unwrap());
        Body::from_stream(futures::stream::iter(1..=3).then(move |event| async move {
            tokio::time::sleep(delay).await;
            Ok::<_, std::io::Error>(Bytes::from(format!("data: {event}\n\n")))
        }))
    }

    /// A response of 1,000 bytes, each in a chunk of its own.
    async fn handle_tiny() -> Body {
        Body::from_stream(futures::stream::iter(
            (0..1_000).map(|_| Ok::<_, std::io::Error>(Bytes::from_static(b"x"))),
        ))
    }

    /// Streams the request body back as it arrives.
    async fn handle_echo(body: Body) -> Body {
        Body::from_stream(body.into_data_stream())
    }

    static ZEROS: [u8; 16 * 1024] = [0; 16 * 1024];

    /// A 20 MB response, made in chunks of 16 KiB as it is read.
    async fn handle_big() -> Body {
        Body::from_stream(
            futures::stream::repeat(Bytes::from_static(&ZEROS))
                .take(1280)
                .map(Ok::<_, std::convert::Infallible>),
        )
    }

    /// The bytes `/endless` responses have made so far.
    static ENDLESS_BYTES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// A response that never ends, made in chunks of 16 KiB as it is read.
    async fn handle_endless() -> Body {
        Body::from_stream(
            futures::stream::repeat(Bytes::from_static(&ZEROS)).map(|chunk| {
                ENDLESS_BYTES.fetch_add(chunk.len() as u64, std::sync::atomic::Ordering::Relaxed);
                Ok::<_, std::convert::Infallible>(chunk)
            }),
        )
    }

    /// How the request bodies of `/upload/{id}` ended: with their length, or
    /// cut off.
    fn uploads() -> &'static std::sync::Mutex<std::collections::BTreeMap<String, Option<usize>>> {
        static UPLOADS: OnceLock<
            std::sync::Mutex<std::collections::BTreeMap<String, Option<usize>>>,
        > = OnceLock::new();
        UPLOADS.get_or_init(Default::default)
    }

    /// Reads the request body and records how it ended under `id`.
    async fn handle_upload(axum::extract::Path(id): axum::extract::Path<String>, body: Body) {
        let len = http_body_util::BodyExt::collect(body)
            .await
            .ok()
            .map(|collected| collected.to_bytes().len());
        uploads().lock().unwrap().insert(id, len);
    }

    /// Returns the length the request announced, if any.
    async fn handle_content_length(headers: axum::http::HeaderMap) -> String {
        headers
            .get(axum::http::header::CONTENT_LENGTH)
            .map_or("none".to_string(), |len| len.to_str().unwrap().to_string())
    }

    fn router() -> Router {
        Router::new()
            .route("/events", post(handle_events))
            .route("/tiny", post(handle_tiny))
            .route("/echo", post(handle_echo))
            .route("/big", post(handle_big))
            .route("/endless", post(handle_endless))
            .route("/upload/{id}", post(handle_upload))
            .route("/content_length", post(handle_content_length))
            .route("/post", post(handle_post))
            .route("/get", get(handle_get))
            .route("/invalid", get(handle_invalid))
            .route("/size", get(handle_size))
            .route("/body_error", get(handle_body_error))
            .route("/delay", get(handle_delay))
            .route("/head", head(handle_head))
            .route("/put", put(handle_put))
            .route("/delete", delete(handle_delete))
            .route("/patch", patch(handle_patch))
    }

    fn cert_path(cert_dir: &TempDir) -> impl AsRef<Path> + use<> {
        cert_dir.path().join("cert.crt")
    }

    fn key_path(cert_dir: &TempDir) -> impl AsRef<Path> + use<> {
        cert_dir.path().join("key.pem")
    }

    /// Returns the TLS config of a server with the self-signed `localhost` certificate that
    /// advertises `alpn_protocols`.
    async fn tls_server_config(alpn_protocols: Vec<Vec<u8>>) -> ServerConfig {
        let cert_dir = CERT_INIT.get_or_init(generate_certs);

        let cert_file = tokio::fs::read(cert_path(cert_dir)).await.unwrap();
        let certs = CertificateDer::pem_slice_iter(&cert_file)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();

        let key_file = tokio::fs::read(key_path(cert_dir)).await.unwrap();
        let key = PrivateKeyDer::from_pem_slice(&key_file).unwrap();

        let mut server_config = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
        server_config.alpn_protocols = alpn_protocols;
        server_config
    }

    /// Spawns a minimal forwarding SOCKS5 server on `bind_addr` in the background.
    /// All requests will be forwarded to `url`, regardless of the destination in the request.
    /// Returns the actual local address that the server ended up binding to.
    /// This is not an actual proxy because setting up an IT environment where direct requests
    /// fail, but the ones through the proxy succeed is infeasible.
    /// The general testing setup is to make direct request to an unreachable URL, which fail,
    /// and that makes the adapter try the socks proxy, which always connects to the "good" URL.
    #[cfg(feature = "http")]
    pub async fn spawn_forward_socks5_server(
        bind_addr: &str,
        url: String,
    ) -> io::Result<SocketAddr> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;

        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((stream, _client_addr)) => {
                        let url = url.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_client(stream, url).await {
                                eprintln!("[SOCKS5] Error in client handler: {e:?}");
                            }
                        });
                    }
                    Err(e) => {
                        eprintln!("[SOCKS5] Error accepting: {e:?}");
                        break;
                    }
                }
            }
        });

        Ok(local_addr)
    }

    #[cfg(feature = "http")]
    pub async fn handle_client(stream: TcpStream, url: String) -> io::Result<()> {
        // 1) Perform SOCKS5 handshake
        let mut stream = stream;
        let handshake_req = handshake::Request::retrieve_from_async_stream(&mut stream).await?;
        if handshake_req.evaluate_method(AuthMethod::NoAuth) {
            // Accept "no auth"
            handshake::Response::new(AuthMethod::NoAuth)
                .write_to_async_stream(&mut stream)
                .await?;
        } else {
            // If the client doesn't support "no auth", reject.
            handshake::Response::new(AuthMethod::NoAcceptableMethods)
                .write_to_async_stream(&mut stream)
                .await?;
            stream.shutdown().await?;
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "No supported authentication method",
            ));
        }

        // 2) Read the SOCKS request
        // Even though we don't use it, this is necessary to unstuck the client.
        let _req = match Socks5Request::retrieve_from_async_stream(&mut stream).await {
            Ok(req) => req,
            Err(e) => {
                Socks5Response::new(Reply::GeneralFailure, Address::unspecified_v4())
                    .write_to_async_stream(&mut stream)
                    .await?;
                stream.shutdown().await?;
                return Err(e);
            }
        };

        // Connect to the target server (constant  url, not the one from the request)
        let remote_stream = TcpStream::connect(url.clone()).await?;

        // 3) Send "Succeeded" to the client
        let local_sock = remote_stream.local_addr()?;
        Socks5Response::new(Reply::Succeeded, Address::SocketAddress(local_sock))
            .write_to_async_stream(&mut stream)
            .await?;

        // Perform "proxying":
        let (client_read, client_write) = stream.into_split();
        let (remote_read, remote_write) = remote_stream.into_split();

        // Forward client -> remote in a background task
        tokio::spawn(async move {
            let mut client_read = client_read;
            let mut remote_write = remote_write;
            let _ = tokio::io::copy(&mut client_read, &mut remote_write).await;
            let _ = remote_write.shutdown().await;
        });

        // Forward remote -> client in the current task
        {
            let mut remote_read = remote_read;
            let mut client_write = client_write;
            let _ = tokio::io::copy(&mut remote_read, &mut client_write).await;
            let _ = client_write.shutdown().await;
        }

        Ok(())
    }

    /// Starts a server like [`start_server`] that offers only `alpn_protocols`.
    async fn start_server_with_alpn(alpn_protocols: Vec<Vec<u8>>) -> String {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let tls_config =
            RustlsConfig::from_config(Arc::new(tls_server_config(alpn_protocols).await));
        tokio::spawn(async move {
            axum_server::from_tcp_rustls(listener, tls_config)
                .unwrap()
                .serve(router().into_make_service())
                .await
                .unwrap();
        });
        format!("localhost:{}", port)
    }

    fn start_server(cert_dir: &TempDir) -> String {
        // Bind synchronously so the ephemeral port is known before returning.
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();

        let cert_path = cert_path(cert_dir);
        let key_path = key_path(cert_dir);
        tokio::spawn(async move {
            // `from_pem_file` advertises h2 and http/1.1 via ALPN.
            let tls_config = RustlsConfig::from_pem_file(cert_path, key_path)
                .await
                .unwrap();
            axum_server::from_tcp_rustls(listener, tls_config)
                .unwrap()
                .serve(router().into_make_service())
                .await
                .unwrap();
        });

        format!("localhost:{}", port)
    }

    #[cfg(feature = "http")]
    fn start_http_server(ip: IpAddr) -> String {
        let listener = std::net::TcpListener::bind((ip, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();

        tokio::spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            axum::serve(listener, router().into_make_service())
                .await
                .unwrap();
        });

        format!("{}:{}", ip, addr.port())
    }

    #[cfg(feature = "http")]
    #[tokio::test]
    /// This test sets up an http server at 127.0.0.1, and a socks server that forwards all requests to the http server.
    /// The direct request is made to an unreachable URL and thus fallsback to using the sock proxy.
    /// This tests the socks proxy passed to the adapter via the request.
    async fn test_canister_http_api_bn_socks_server() {
        let url = start_http_server("127.0.0.1".parse().unwrap());

        // ipv6 socks proxy.
        let socks_addr = spawn_forward_socks5_server("[::1]:0", url.clone())
            .await
            .expect("Failed to bind socks");

        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        // Suppose the server does not have a socks client set.
        let server_config = Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };
        let mut client = spawn_grpc_server(server_config);
        let unreachable_url = "10.255.255.1:9999";

        // Make a request without socks proxy.
        let request = tonic::Request::new(HttpsOutcallRequest {
            url: format!("http://{}/get", unreachable_url),
            headers: Vec::new(),
            method: HttpMethod::Get as i32,
            body: "hello".to_string().as_bytes().to_vec(),
            max_response_size_bytes: 512,
            ..Default::default()
        });
        // Everything should fail.
        let response = client.https_outcall(request).await.unwrap();
        let (error, _) = unwrap_error(response);
        assert_eq!(error.kind, CanisterHttpErrorKind::Connection as i32);

        // Make a request with socks proxy/
        let request = tonic::Request::new(HttpsOutcallRequest {
            url: format!("http://{}/get", unreachable_url),
            headers: Vec::new(),
            method: HttpMethod::Get as i32,
            body: "hello".to_string().as_bytes().to_vec(),
            max_response_size_bytes: 512,
            // Suppose there are two socks proxies passed, one broken, and one working.
            socks_proxy_addrs: vec![
                format!("socks5://{}", unreachable_url),
                format!("socks5://[{0}]:{1}", socks_addr.ip(), socks_addr.port()),
            ],
        });
        // The requests succeeds.
        let response = client.https_outcall(request).await.unwrap();
        let (http_response, _) = unwrap_response(response);
        assert_eq!(http_response.status, StatusCode::OK.as_u16() as u32);
    }

    #[tokio::test]
    async fn test_metrics_on_connection_failure() {
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        let server_config = Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };
        let mut client = spawn_grpc_server(server_config);

        let request = tonic::Request::new(HttpsOutcallRequest {
            url: "https://127.0.0.1:54321".to_string(), // Random closed port
            headers: Vec::new(),
            method: HttpMethod::Get as i32,
            body: "hello".to_string().as_bytes().to_vec(),
            max_response_size_bytes: 512,
            ..Default::default()
        });

        let response = client.https_outcall(request).await.unwrap();
        let (error, metrics) = unwrap_error(response);

        assert_eq!(error.kind, CanisterHttpErrorKind::Connection as i32);
        assert_eq!(metrics.downloaded_bytes, 0);
    }

    #[tokio::test]
    async fn test_canister_http_server() {
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        let server_config = Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };
        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(server_config);

        let request = tonic::Request::new(HttpsOutcallRequest {
            url: format!("https://{url}/get"),
            headers: Vec::new(),
            method: HttpMethod::Get as i32,
            body: "hello".to_string().as_bytes().to_vec(),
            max_response_size_bytes: 512,
            ..Default::default()
        });
        let response = client.https_outcall(request).await.unwrap();
        let (http_response, metrics) = unwrap_response(response);
        assert_eq!(http_response.status, StatusCode::OK.as_u16() as u32);

        let headers_size: u64 = http_response
            .headers
            .iter()
            .map(|h| (h.name.len() + h.value.len()) as u64)
            .sum();
        // Check that downloaded bytes includes headers + body.
        assert_eq!(
            metrics.downloaded_bytes,
            http_response.content.len() as u64 + headers_size
        );
    }

    #[cfg(not(feature = "http"))]
    #[tokio::test]
    async fn test_canister_http_http_protocol() {
        // Check that error is returned if a `http` url is specified.
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        let server_config = Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };

        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(server_config);

        let request = tonic::Request::new(HttpsOutcallRequest {
            url: format!("http://{}/get", url),
            headers: Vec::new(),
            method: HttpMethod::Get as i32,
            body: "hello".to_string().as_bytes().to_vec(),
            max_response_size_bytes: 512,
            ..Default::default()
        });
        let response: tonic::Response<HttpsOutcallResult> =
            client.https_outcall(request).await.unwrap();
        let (error, _) = unwrap_error(response);

        assert_eq!(error.kind, CanisterHttpErrorKind::InvalidInput as i32);
        assert!(error.message.contains("Url need to specify https scheme"));
    }

    #[cfg(feature = "http")]
    #[tokio::test]
    async fn test_canister_http_http_protocol_allowed() {
        // Check that error is returned if a `http` url is specified.
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        let server_config = Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };

        let url = start_http_server("127.0.0.1".parse().unwrap());
        let mut client = spawn_grpc_server(server_config);

        let request = tonic::Request::new(HttpsOutcallRequest {
            url: format!("http://{}/get", url),
            headers: Vec::new(),
            method: HttpMethod::Get as i32,
            body: "hello".to_string().as_bytes().to_vec(),
            max_response_size_bytes: 512,
            ..Default::default()
        });
        let response = client.https_outcall(request).await.unwrap();
        let (http_response, _) = unwrap_response(response);
        assert_eq!(http_response.status, StatusCode::OK.as_u16() as u32);
    }

    #[tokio::test]
    async fn test_canister_http_server_post() {
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        let server_config = Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };

        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(server_config);

        let request = tonic::Request::new(HttpsOutcallRequest {
            url: format!("https://{}/post", url),
            headers: Vec::new(),
            method: HttpMethod::Post as i32,
            body: "420".to_string().as_bytes().to_vec(),
            max_response_size_bytes: 512,
            ..Default::default()
        });

        let response = client.https_outcall(request).await.unwrap();
        let (http_response, _) = unwrap_response(response);
        assert_eq!(http_response.status, StatusCode::OK.as_u16() as u32);
        assert_eq!(String::from_utf8_lossy(&http_response.content), "420");
    }

    #[tokio::test]
    async fn test_canister_http_server_head() {
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        let server_config = Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };

        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(server_config);

        let request = tonic::Request::new(HttpsOutcallRequest {
            url: format!("https://{}/head", url),
            headers: Vec::new(),
            method: HttpMethod::Head as i32,
            body: "".to_string().as_bytes().to_vec(),
            max_response_size_bytes: 512,
            ..Default::default()
        });

        let response = client.https_outcall(request).await.unwrap();
        let (http_response, _) = unwrap_response(response);
        assert_eq!(http_response.status, StatusCode::OK.as_u16() as u32);
    }

    #[tokio::test]
    async fn test_canister_http_server_put() {
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        let server_config = Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };

        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(server_config);

        let body = b"put-body";
        let request = tonic::Request::new(HttpsOutcallRequest {
            url: format!("https://{url}/put"),
            headers: Vec::new(),
            method: HttpMethod::Put as i32,
            body: body.to_vec(),
            max_response_size_bytes: 512,
            ..Default::default()
        });

        let response = client.https_outcall(request).await.unwrap();
        let (http_response, _) = unwrap_response(response);
        assert_eq!(http_response.status, StatusCode::OK.as_u16() as u32);
        assert_eq!(http_response.content, body);
    }

    #[tokio::test]
    async fn test_canister_http_server_delete() {
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        let server_config = Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };

        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(server_config);

        let request = tonic::Request::new(HttpsOutcallRequest {
            url: format!("https://{url}/delete"),
            headers: Vec::new(),
            method: HttpMethod::Delete as i32,
            body: vec![],
            max_response_size_bytes: 512,
            ..Default::default()
        });

        let response = client.https_outcall(request).await.unwrap();
        let (http_response, _) = unwrap_response(response);
        assert_eq!(http_response.status, StatusCode::OK.as_u16() as u32);
        assert_eq!(String::from_utf8_lossy(&http_response.content), "deleted");
    }

    #[tokio::test]
    async fn test_canister_http_server_patch() {
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        let server_config = Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };

        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(server_config);

        let body = b"patch-body";
        let request = tonic::Request::new(HttpsOutcallRequest {
            url: format!("https://{url}/patch"),
            headers: Vec::new(),
            method: HttpMethod::Patch as i32,
            body: body.to_vec(),
            max_response_size_bytes: 512,
            ..Default::default()
        });

        let response = client.https_outcall(request).await.unwrap();
        let (http_response, _) = unwrap_response(response);
        assert_eq!(http_response.status, StatusCode::OK.as_u16() as u32);
        assert_eq!(http_response.content, body);
    }

    #[tokio::test]
    async fn test_response_limit_exceeded() {
        // Check if response with higher than allowed response limit is rejected.
        let response_limit: u64 = 512;
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        let server_config = Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };

        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(server_config);

        let request = tonic::Request::new(HttpsOutcallRequest {
            url: format!("https://{}/size", url),
            headers: Vec::new(),
            method: HttpMethod::Get as i32,
            body: format!("{}", response_limit + 1).as_bytes().to_vec(),
            max_response_size_bytes: response_limit,
            ..Default::default()
        });

        let response = client.https_outcall(request).await.unwrap();
        let (error, metrics) = unwrap_error(response);

        assert_eq!(error.kind, CanisterHttpErrorKind::LimitExceeded as i32);
        assert!(error.message.contains("Http body exceeds size limit of"));

        // Check that we report we've downloaded the response, even though the final result is an error.
        assert!(metrics.downloaded_bytes >= response_limit);
    }

    #[tokio::test]
    async fn test_within_response_limit() {
        let response_size: u64 = 512;
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        let server_config = Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };

        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(server_config);

        let request = tonic::Request::new(HttpsOutcallRequest {
            url: format!("https://{}/size", url),
            headers: Vec::new(),
            method: HttpMethod::Get as i32,
            body: format!("{response_size}").as_bytes().to_vec(),
            max_response_size_bytes: response_size * 2,
            ..Default::default()
        });

        let response = client.https_outcall(request).await.unwrap();
        let (http_response, _) = unwrap_response(response);
        assert_eq!(http_response.status, StatusCode::OK.as_u16() as u32);
    }

    #[tokio::test]
    async fn test_body_error_reports_received_bytes() {
        let body_size: u64 = 1024;
        let response_limit: u64 = 4 * body_size;
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        let server_config = Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };

        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(server_config);

        let request = tonic::Request::new(HttpsOutcallRequest {
            url: format!("https://{url}/body_error"),
            headers: Vec::new(),
            method: HttpMethod::Get as i32,
            body: format!("{body_size}").as_bytes().to_vec(),
            max_response_size_bytes: response_limit,
            ..Default::default()
        });

        let response = client.https_outcall(request).await.unwrap();
        let (error, metrics) = unwrap_error(response);

        assert_eq!(error.kind, CanisterHttpErrorKind::Connection as i32);
        // The body bytes received before the error count as downloaded.
        assert!(metrics.downloaded_bytes >= body_size);
        assert!(metrics.downloaded_bytes < response_limit);
    }

    #[tokio::test]
    async fn test_request_timeout() {
        // Check if response with higher than allowed response limit is rejected.
        let delay: u64 = 512;
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        let server_config = Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };

        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(server_config);

        let request = tonic::Request::new(HttpsOutcallRequest {
            url: format!("https://{}/delay", url),
            headers: Vec::new(),
            method: HttpMethod::Get as i32,
            body: format!("{delay}").as_bytes().to_vec(),
            max_response_size_bytes: 512,
            ..Default::default()
        });

        let response = client.https_outcall(request).await;
        assert_eq!(
            response.as_ref().unwrap_err().code(),
            tonic::Code::Cancelled
        );
        assert!(
            response
                .unwrap_err()
                .message()
                .contains(&"Timeout expired".to_string())
        );
    }

    #[tokio::test]
    async fn test_connect_timeout() {
        // Test that adapter hits connect timeout when connecting to a host that
        // accepts no new connections (simulates an unreachable host).
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        let server_config = Config {
            http_connect_timeout_secs: 1,
            // Set to high value to make sure connect timeout kicks in.
            http_request_timeout_secs: 6000,
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };

        // Connect to a loopback listener whose accept queue is saturated, so
        // the connect hangs until the adapter's timeout fires. This exercises
        // the connect-timeout path using only loopback, so the test does not
        // require network egress. `_saturated` must stay alive for the duration
        // of the test to keep the address unconnectable.
        let _saturated = ic_test_utilities_net::saturated_loopback_listener().await;
        let addr = _saturated.addr();

        let mut client = spawn_grpc_server(server_config);

        // Connecting to the saturated listener hangs and triggers the connect timeout.
        let request = tonic::Request::new(HttpsOutcallRequest {
            url: format!("https://{addr}"),
            headers: Vec::new(),
            method: HttpMethod::Head as i32,
            body: "hello".to_string().as_bytes().to_vec(),
            max_response_size_bytes: 64,
            ..Default::default()
        });
        let response = client.https_outcall(request).await.unwrap();
        let (error, _) = unwrap_error(response);

        assert_eq!(error.kind, CanisterHttpErrorKind::Connection as i32);

        let actual_error_message = error.message;
        // Newer `hyper_util` versions embed the target socket address in the
        // `ConnectError`, so we only check the stable prefix and suffix.
        let expected_error_message_prefix = "Error(Connect, ConnectError(\"tcp connect error\", ";
        let expected_error_message_suffix = "Custom { kind: TimedOut, error: Elapsed(()) }))";

        assert!(
            actual_error_message.contains(expected_error_message_prefix)
                && actual_error_message.contains(expected_error_message_suffix),
            "Expected error message to contain {expected_error_message_prefix} and \
             {expected_error_message_suffix}, got: {actual_error_message}"
        );
    }

    #[tokio::test]
    async fn test_nonascii_header() {
        let response_limit: u64 = 512;
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        let server_config = Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };

        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(server_config);

        let request = tonic::Request::new(HttpsOutcallRequest {
            url: format!("https://{}/invalid", url),
            headers: Vec::new(),
            method: HttpMethod::Get as i32,
            body: "hello".as_bytes().to_vec(),
            max_response_size_bytes: response_limit,
            ..Default::default()
        });

        let response = client.https_outcall(request).await.unwrap();
        let (error, metrics) = unwrap_error(response);

        assert_eq!(error.kind, CanisterHttpErrorKind::Internal as i32);
        assert!(error.message.contains("Failed to parse headers"));

        // Important: check that even though parsing headers failed and the adapter returned an error,
        // we still report how much data was downloaded (all the headers)
        let minimum_expected_downloaded_bytes = (INVALID_HEADER_KEY.len()
            + INVALID_HEADER_VALUE.len()
            + VALID_HEADER_KEY.len()
            + VALID_HEADER_VALUE.len()) as u64;
        assert!(metrics.downloaded_bytes >= minimum_expected_downloaded_bytes);
    }

    #[tokio::test]
    async fn test_missing_protocol() {
        // Test that missing http protocol specification returns error.
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        let server_config = Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        };

        let _url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(server_config);

        let request = tonic::Request::new(HttpsOutcallRequest {
            url: "127.0.0.1".to_string(),
            headers: Vec::new(),
            method: HttpMethod::Get as i32,
            body: "hello".to_string().as_bytes().to_vec(),
            max_response_size_bytes: 512,
            ..Default::default()
        });
        let response = client.https_outcall(request).await.unwrap();
        let (_, _) = unwrap_error(response);
    }

    #[rstest]
    #[case(hyper::Version::HTTP_2, vec![b"h3".to_vec(), b"h2".to_vec(), b"http/1.1".to_vec()])]
    #[case(hyper::Version::HTTP_2, vec![b"h2".to_vec(), b"http/1.1".to_vec()])]
    #[case(hyper::Version::HTTP_2, vec![b"h2".to_vec()])]
    #[case(hyper::Version::HTTP_11, vec![b"http/1.1".to_vec()])]
    /// Tests that the outcalls adapter enables HTTP/2 and HTTP/1.1. The test spawns a server that
    /// responds with OK if the HTTP protocol corresponds to the negotiated ALPN protocol.
    fn test_http_protocols_are_supported_and_alpn_header_is_set(
        #[case] expected_negotiated_http_protocol: hyper::Version,
        #[case] server_advertised_alpn_protocols: Vec<Vec<u8>>,
    ) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let socket = TcpSocket::new_v4().unwrap();
                socket.set_reuseport(false).unwrap();
                socket.set_reuseaddr(false).unwrap();
                socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
                let listener = socket.listen(1024).unwrap();

                let addr = listener.local_addr().unwrap();

                let server_config = tls_server_config(server_advertised_alpn_protocols).await;

                // Spawn a server that responds with OK if the HTTP protocol corresponds to the negotiated
                // ALPN protocol.
                tokio::spawn(async move {
                    let service = hyper::service::service_fn(
                        |req: Request<hyper::body::Incoming>| async move {
                            let status = if req.version() == expected_negotiated_http_protocol {
                                hyper::StatusCode::OK
                            } else {
                                hyper::StatusCode::BAD_REQUEST
                            };

                            Ok::<_, String>(
                                http::response::Response::builder()
                                    .status(status)
                                    .body(Full::<Bytes>::from(""))
                                    .unwrap(),
                            )
                        },
                    );

                    let (tcp_stream, _socket) = listener.accept().await.unwrap();

                    let tls_stream = TlsAcceptor::from(Arc::new(server_config))
                        .accept(tcp_stream)
                        .await
                        .unwrap();

                    let stream = TokioIo::new(tls_stream);

                    hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .http2()
                        .serve_connection_with_upgrades(stream, service)
                        .await
                });

                let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
                let server_config = Config {
                    incoming_source: IncomingSource::Path(path.into()),
                    ..Default::default()
                };
                let mut client = spawn_grpc_server(server_config);

                let request = tonic::Request::new(HttpsOutcallRequest {
                    url: format!("https://localhost:{}", addr.port()),
                    headers: Vec::new(),
                    method: HttpMethod::Get as i32,
                    body: "hello".to_string().as_bytes().to_vec(),
                    max_response_size_bytes: 512,
                    ..Default::default()
                });

                let response = client.https_outcall(request).await.unwrap();

                let (http_response, _) = unwrap_response(response);
                assert_eq!(http_response.status, StatusCode::OK.as_u16() as u32);
            });
    }

    /// Spawns a TLS server on 127.0.0.1 that advertises `alpn_protocols`, adds `response_headers` to
    /// its responses and serves a single connection until the client closes it. Returns the
    /// server's address and a receiver that completes once that connection is closed.
    async fn spawn_single_connection_tls_server(
        alpn_protocols: Vec<Vec<u8>>,
        response_headers: http::HeaderMap,
    ) -> (std::net::SocketAddr, tokio::sync::oneshot::Receiver<()>) {
        let socket = TcpSocket::new_v4().unwrap();
        socket.set_reuseport(false).unwrap();
        socket.set_reuseaddr(false).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1024).unwrap();

        let addr = listener.local_addr().unwrap();

        let server_config = tls_server_config(alpn_protocols).await;

        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let service = hyper::service::service_fn(move |_: Request<hyper::body::Incoming>| {
                let mut response = http::response::Response::new(Full::<Bytes>::from(""));
                *response.headers_mut() = response_headers.clone();
                async move { Ok::<_, String>(response) }
            });

            let (tcp_stream, _) = listener.accept().await.unwrap();

            let tls_stream = TlsAcceptor::from(Arc::new(server_config))
                .accept(tcp_stream)
                .await
                .unwrap();

            // Returns once the client has closed the connection.
            let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls_stream), service)
                .await;
            let _ = closed_tx.send(());
        });

        (addr, closed_rx)
    }

    /// Spawns a TLS server on 127.0.0.1 that advertises `alpn_protocols` and
    /// takes a single connection, on which it never reads request bodies.
    /// With `send_head`, it answers with a response head and a body that never
    /// comes; otherwise it does not answer at all. Returns the server's address
    /// and a receiver that completes once that connection is closed.
    async fn spawn_unread_body_tls_server(
        alpn_protocols: Vec<Vec<u8>>,
        send_head: bool,
    ) -> (std::net::SocketAddr, tokio::sync::oneshot::Receiver<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_config = tls_server_config(alpn_protocols).await;
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let service = hyper::service::service_fn(
                move |request: Request<hyper::body::Incoming>| async move {
                    if !send_head {
                        std::future::pending::<()>().await;
                    }
                    // Keep the request body, unread, while the response lasts.
                    let body = futures::stream::once(async move {
                        let _request = request;
                        std::future::pending::<Result<hyper::body::Frame<Bytes>, String>>().await
                    });
                    Ok::<_, String>(http::Response::new(http_body_util::StreamBody::new(body)))
                },
            );
            let (tcp_stream, _) = listener.accept().await.unwrap();
            let tls_stream = TlsAcceptor::from(Arc::new(server_config))
                .accept(tcp_stream)
                .await
                .unwrap();
            let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(tls_stream), service)
                .await;
            let _ = closed_tx.send(());
        });
        (addr, closed_rx)
    }

    /// Returns a port on 127.0.0.1 that nothing listens on.
    fn closed_local_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[rstest]
    #[case(vec![b"h2".to_vec()])]
    #[case(vec![b"http/1.1".to_vec()])]
    /// Tests that the outcalls adapter closes a connection that has been idle in its pool for a
    /// while. The test spawns a server that keeps the connection open until the client closes it.
    fn test_idle_connection_is_closed(#[case] server_advertised_alpn_protocols: Vec<Vec<u8>>) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (addr, closed_rx) = spawn_single_connection_tls_server(
                    server_advertised_alpn_protocols,
                    http::HeaderMap::new(),
                )
                .await;

                let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
                let server_config = Config {
                    incoming_source: IncomingSource::Path(path.into()),
                    ..Default::default()
                };
                let mut client = spawn_grpc_server(server_config);

                let request = tonic::Request::new(HttpsOutcallRequest {
                    url: format!("https://localhost:{}", addr.port()),
                    headers: Vec::new(),
                    method: HttpMethod::Get as i32,
                    body: Vec::new(),
                    max_response_size_bytes: 512,
                    ..Default::default()
                });

                let response = client.https_outcall(request).await.unwrap();

                let (http_response, _) = unwrap_response(response);
                assert_eq!(http_response.status, StatusCode::OK.as_u16() as u32);

                // The pool closes idle connections between one and two timeouts after their last use.
                tokio::time::timeout(3 * POOL_IDLE_TIMEOUT, closed_rx)
                    .await
                    .expect("Idle connection was not closed")
                    .unwrap();
            });
    }

    #[cfg(feature = "http")]
    #[rstest]
    #[case(vec![b"h2".to_vec()])]
    #[case(vec![b"http/1.1".to_vec()])]
    /// Tests that the outcalls adapter closes a connection through a SOCKS proxy that has been idle
    /// in its pool for a while.
    fn test_idle_socks_connection_is_closed(
        #[case] server_advertised_alpn_protocols: Vec<Vec<u8>>,
    ) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let (addr, closed_rx) = spawn_single_connection_tls_server(
                    server_advertised_alpn_protocols,
                    http::HeaderMap::new(),
                )
                .await;
                let socks_addr = spawn_forward_socks5_server("127.0.0.1:0", addr.to_string())
                    .await
                    .expect("Failed to bind socks");

                let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
                let server_config = Config {
                    incoming_source: IncomingSource::Path(path.into()),
                    ..Default::default()
                };
                let mut client = spawn_grpc_server(server_config);

                // The direct connection fails, so the adapter goes through the SOCKS proxy.
                let request = tonic::Request::new(HttpsOutcallRequest {
                    url: format!("https://localhost:{}", closed_local_port()),
                    headers: Vec::new(),
                    method: HttpMethod::Get as i32,
                    body: Vec::new(),
                    max_response_size_bytes: 512,
                    socks_proxy_addrs: vec![format!("socks5://{socks_addr}")],
                });

                let response = client.https_outcall(request).await.unwrap();

                let (http_response, _) = unwrap_response(response);
                assert_eq!(http_response.status, StatusCode::OK.as_u16() as u32);

                // The pool closes idle connections between one and two timeouts after their last use.
                tokio::time::timeout(3 * POOL_IDLE_TIMEOUT, closed_rx)
                    .await
                    .expect("Idle connection was not closed")
                    .unwrap();
            });
    }

    #[cfg(feature = "http")]
    #[rstest]
    #[case::direct(false)]
    #[case::socks(true)]
    /// Tests that the outcalls adapter accepts HTTP/2 responses with more than hyper's default of
    /// 16 KiB of headers, both on direct connections and through a SOCKS proxy.
    fn test_large_http2_response_headers(#[case] through_socks_proxy: bool) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                const NUM_LARGE_HEADERS: usize = 24;
                let mut response_headers = http::HeaderMap::new();
                for i in 0..NUM_LARGE_HEADERS {
                    response_headers.insert(
                        http::HeaderName::try_from(format!("x-large-header-{i}")).unwrap(),
                        http::HeaderValue::from_str(&"a".repeat(1_000)).unwrap(),
                    );
                }
                let (addr, _closed_rx) =
                    spawn_single_connection_tls_server(vec![b"h2".to_vec()], response_headers)
                        .await;

                let (url, socks_proxy_addrs) = if through_socks_proxy {
                    let socks_addr = spawn_forward_socks5_server("127.0.0.1:0", addr.to_string())
                        .await
                        .expect("Failed to bind socks");
                    // The direct connection fails, so the adapter goes through the SOCKS proxy.
                    (
                        format!("https://localhost:{}", closed_local_port()),
                        vec![format!("socks5://{socks_addr}")],
                    )
                } else {
                    (format!("https://localhost:{}", addr.port()), Vec::new())
                };

                let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
                let server_config = Config {
                    incoming_source: IncomingSource::Path(path.into()),
                    ..Default::default()
                };
                let mut client = spawn_grpc_server(server_config);

                let request = tonic::Request::new(HttpsOutcallRequest {
                    url,
                    headers: Vec::new(),
                    method: HttpMethod::Get as i32,
                    body: Vec::new(),
                    max_response_size_bytes: 64 * 1024,
                    socks_proxy_addrs,
                });

                let response = client.https_outcall(request).await.unwrap();

                let (http_response, _) = unwrap_response(response);
                assert_eq!(http_response.status, StatusCode::OK.as_u16() as u32);
                assert_eq!(
                    http_response
                        .headers
                        .iter()
                        .filter(|header| header.name.starts_with("x-large-header-"))
                        .count(),
                    NUM_LARGE_HEADERS
                );
            });
    }

    /// Opens a stream and returns the sender of further client messages and the
    /// server messages.
    async fn open_stream(
        client: &mut HttpsOutcallsServiceClient<Channel>,
        url: String,
        body: &[u8],
        body_end: bool,
    ) -> (
        futures::channel::mpsc::Sender<HttpsStreamClientMessage>,
        tonic::Streaming<HttpsStreamServerMessage>,
    ) {
        let (mut sender, receiver) = futures::channel::mpsc::channel(16);
        sender
            .try_send(HttpsStreamClientMessage {
                message: Some(https_stream_client_message::Message::Open(
                    HttpsStreamOpen {
                        url,
                        headers: vec![],
                        method: HttpMethod::Post as i32,
                        socks_proxy_addrs: vec![],
                        body_length: body_end.then_some(body.len() as u64),
                    },
                )),
            })
            .unwrap();
        let messages = client.https_stream(receiver).await.unwrap().into_inner();
        // The body goes in pieces of at most 64 KiB, as the replica sends it.
        let pieces: Vec<_> = body.chunks(64 * 1024).map(<[u8]>::to_vec).collect();
        if pieces.len() < 16 {
            for piece in pieces {
                sender.try_send(body_message(piece)).unwrap();
            }
        } else {
            let mut pieces_sender = sender.clone();
            tokio::spawn(async move {
                use futures::SinkExt;
                for piece in pieces {
                    if pieces_sender.send(body_message(piece)).await.is_err() {
                        break;
                    }
                }
            });
        }
        (sender, messages)
    }

    /// What a stream reported, up to its end or failure.
    #[derive(Debug, Default)]
    struct Reported {
        status: Option<u32>,
        data: Vec<u8>,
        data_messages: usize,
        sent: u64,
        end: bool,
        error: Option<CanisterHttpError>,
    }

    async fn collect(mut messages: tonic::Streaming<HttpsStreamServerMessage>) -> Reported {
        use https_stream_server_message::Message;
        let mut reported = Reported::default();
        while let Some(message) = messages.message().await.unwrap() {
            match message.message.unwrap() {
                Message::Head(head) => reported.status = Some(head.status),
                Message::Data(data) => {
                    reported.data.extend(data);
                    reported.data_messages += 1;
                }
                Message::Sent(sent) => reported.sent = sent,
                Message::End(_) => {
                    reported.end = true;
                    break;
                }
                Message::Error(error) => {
                    reported.error = Some(error);
                    break;
                }
            }
        }
        reported
    }

    fn stream_config() -> Config {
        let path = "/tmp/canister-http-test-".to_string() + &Uuid::new_v4().to_string();
        Config {
            incoming_source: IncomingSource::Path(path.into()),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn test_stream_delivers_response_as_it_arrives() {
        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(stream_config());
        let (_sender, messages) =
            open_stream(&mut client, format!("https://{url}/events"), b"50", true).await;
        let reported = collect(messages).await;
        assert_eq!(reported.status, Some(StatusCode::OK.as_u16() as u32));
        assert_eq!(reported.data, b"data: 1\n\ndata: 2\n\ndata: 3\n\n");
        // The events arrive one by one.
        assert!(reported.data_messages >= 3, "{reported:?}");
        assert_eq!(reported.sent, 2);
        assert!(reported.end);
    }

    #[tokio::test]
    async fn test_stream_sends_request_body_as_it_is_written() {
        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(stream_config());
        let (mut sender, mut messages) =
            open_stream(&mut client, format!("https://{url}/echo"), b"hello", false).await;
        use https_stream_server_message::Message;
        // The server echoes the first part before the request body is complete.
        let mut echoed = Vec::new();
        while echoed.len() < 5 {
            match messages.message().await.unwrap().unwrap().message.unwrap() {
                Message::Data(data) => echoed.extend(data),
                Message::Head(_) | Message::Sent(_) => {}
                message => panic!("unexpected message {message:?}"),
            }
        }
        assert_eq!(echoed, b"hello");
        for message in [
            https_stream_client_message::Message::Body(b" world".to_vec()),
            https_stream_client_message::Message::BodyEnd(true),
        ] {
            sender
                .try_send(HttpsStreamClientMessage {
                    message: Some(message),
                })
                .unwrap();
        }
        let reported = collect(messages).await;
        assert_eq!(reported.data, b" world");
        assert_eq!(reported.sent, 11);
        assert!(reported.end);
    }

    /// Over HTTP/1.1, a body of unknown length goes out chunked, as the
    /// owner writes it, and ends only with an explicit end.
    #[tokio::test]
    async fn test_stream_sends_request_body_as_it_is_written_over_http_1_1() {
        let url = start_server_with_alpn(vec![b"http/1.1".to_vec()]).await;
        let mut client = spawn_grpc_server(stream_config());
        let (mut sender, messages) =
            open_stream(&mut client, format!("https://{url}/echo"), b"hello", false).await;
        for message in [
            https_stream_client_message::Message::Body(b" world".to_vec()),
            https_stream_client_message::Message::BodyEnd(true),
        ] {
            sender
                .try_send(HttpsStreamClientMessage {
                    message: Some(message),
                })
                .unwrap();
        }
        let reported = collect(messages).await;
        assert_eq!(reported.status, Some(StatusCode::OK.as_u16() as u32));
        assert_eq!(reported.data, b"hello world");
        assert_eq!(reported.sent, 11);
        assert!(reported.end);
    }

    #[tokio::test]
    async fn test_stream_announces_the_length_of_a_complete_body_over_http_1_1() {
        let url = start_server_with_alpn(vec![b"http/1.1".to_vec()]).await;
        let mut client = spawn_grpc_server(stream_config());
        let (_sender, messages) = open_stream(
            &mut client,
            format!("https://{url}/content_length"),
            b"abc",
            true,
        )
        .await;
        assert_eq!(collect(messages).await.data, b"3");
    }

    /// Frames that arrive together go to the replica in one message, so that a
    /// response sent in tiny frames makes few messages.
    #[tokio::test]
    async fn test_stream_merges_frames_that_arrive_together() {
        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(stream_config());
        let (_sender, messages) =
            open_stream(&mut client, format!("https://{url}/tiny"), b"", true).await;
        let reported = collect(messages).await;
        assert_eq!(reported.data, vec![b'x'; 1_000]);
        assert!(reported.end);
        assert!(
            reported.data_messages < 500,
            "{} messages for 1,000 frames",
            reported.data_messages
        );
    }

    /// A stream whose server cannot be reached directly goes through a SOCKS
    /// proxy.
    #[cfg(feature = "http")]
    #[tokio::test]
    async fn test_stream_falls_back_to_socks() {
        let url = start_http_server("127.0.0.1".parse().unwrap());
        let socks_addr = spawn_forward_socks5_server("[::1]:0", url)
            .await
            .expect("Failed to bind socks");
        let mut client = spawn_grpc_server(stream_config());
        let (mut sender, receiver) = futures::channel::mpsc::channel(16);
        sender
            .try_send(HttpsStreamClientMessage {
                message: Some(https_stream_client_message::Message::Open(
                    HttpsStreamOpen {
                        url: "http://10.255.255.1:9999/events".to_string(),
                        headers: vec![],
                        method: HttpMethod::Post as i32,
                        socks_proxy_addrs: vec![format!(
                            "socks5://[{}]:{}",
                            socks_addr.ip(),
                            socks_addr.port()
                        )],
                        body_length: Some(1),
                    },
                )),
            })
            .unwrap();
        sender.try_send(body_message(b"5".to_vec())).unwrap();
        let messages = client.https_stream(receiver).await.unwrap().into_inner();
        let reported = collect(messages).await;
        assert_eq!(reported.status, Some(StatusCode::OK.as_u16() as u32));
        assert_eq!(reported.data, b"data: 1\n\ndata: 2\n\ndata: 3\n\n");
        assert!(reported.end);
    }

    #[tokio::test]
    async fn test_stream_announces_the_length_of_a_complete_body() {
        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(stream_config());
        let (_sender, messages) = open_stream(
            &mut client,
            format!("https://{url}/content_length"),
            b"abc",
            true,
        )
        .await;
        assert_eq!(collect(messages).await.data, b"3");
    }

    #[tokio::test]
    async fn test_stream_outlives_request_timeout() {
        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(Config {
            http_request_timeout_secs: 1,
            ..stream_config()
        });
        let (_sender, messages) =
            open_stream(&mut client, format!("https://{url}/events"), b"600", true).await;
        let reported = collect(messages).await;
        assert_eq!(reported.data, b"data: 1\n\ndata: 2\n\ndata: 3\n\n");
        assert!(reported.end);
    }

    #[tokio::test]
    async fn test_stream_reports_connection_failure() {
        let mut client = spawn_grpc_server(stream_config());
        let (_sender, messages) = open_stream(
            &mut client,
            format!("https://127.0.0.1:{}/events", closed_local_port()),
            b"",
            true,
        )
        .await;
        let reported = collect(messages).await;
        assert_eq!(
            reported.error.unwrap().kind,
            CanisterHttpErrorKind::Connection as i32
        );
    }

    /// Accepts TCP connections and never answers the TLS handshake. Returns its
    /// port.
    fn stalling_tls_server() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut held = Vec::new();
            for connection in listener.incoming() {
                held.push(connection);
            }
        });
        port
    }

    fn body_message(bytes: Vec<u8>) -> HttpsStreamClientMessage {
        HttpsStreamClientMessage {
            message: Some(https_stream_client_message::Message::Body(bytes)),
        }
    }

    /// The number of streams the adapter serves.
    fn open_streams(metrics: &MetricsRegistry) -> f64 {
        metrics
            .prometheus_registry()
            .gather()
            .into_iter()
            .find(|family| family.name() == "open_streams")
            .map_or(0.0, |family| family.get_metric()[0].get_gauge().value())
    }

    #[tokio::test]
    async fn test_stream_closed_mid_upload_does_not_complete_the_body() {
        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(stream_config());
        let id = Uuid::new_v4().to_string();
        let (mut sender, mut messages) = open_stream(
            &mut client,
            format!("https://{url}/upload/{id}"),
            b"part",
            false,
        )
        .await;
        // Wait until the server got the first part of the body.
        loop {
            use https_stream_server_message::Message;
            match messages.message().await.unwrap().unwrap().message.unwrap() {
                Message::Sent(sent) if sent >= 4 => break,
                Message::Sent(_) => {}
                message => panic!("unexpected message {message:?}"),
            }
        }
        sender.try_send(body_message(b" more".to_vec())).unwrap();
        // The replica closes the stream before the body is complete.
        drop((sender, messages, client));
        let outcome = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            loop {
                if let Some(outcome) = uploads().lock().unwrap().get(&id) {
                    return *outcome;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the server did not see the request end");
        assert_eq!(outcome, None, "the server took a cut-off body as complete");
    }

    /// A stream ends once the replica closes its connection, also while the
    /// adapter is connecting and holds request body bytes it cannot pass on.
    #[tokio::test]
    async fn test_stream_dropped_while_connecting_ends() {
        let stall_port = stalling_tls_server();
        let metrics = MetricsRegistry::default();
        let config = stream_config();
        let _ = spawn_grpc_server_with_metrics(config.clone(), &metrics);
        // A connection of its own, as the replica gives each stream.
        let connection = TaskGroup::new(tokio::runtime::Handle::current());
        let mut client = connect_in(&config, connection.clone());
        let (mut sender, messages) = open_stream(
            &mut client,
            format!("https://127.0.0.1:{stall_port}/upload"),
            b"",
            false,
        )
        .await;
        // Fill up what the adapter buffers for a connection that is not made.
        let filling = tokio::spawn(async move {
            use futures::SinkExt;
            for _ in 0..64 {
                if sender.send(body_message(vec![0; 64 * 1024])).await.is_err() {
                    break;
                }
            }
            sender
        });
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        assert_eq!(open_streams(&metrics), 1.0);
        // The replica's session ends, which closes its connection.
        connection.abort();
        filling.abort();
        drop((messages, client));
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while open_streams(&metrics) > 0.0 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the adapter kept serving a stream the replica dropped");
    }

    #[tokio::test]
    async fn test_stream_gives_up_connecting_after_the_deadline() {
        let stall_port = stalling_tls_server();
        let mut client = spawn_grpc_server(Config {
            http_request_timeout_secs: 1,
            ..stream_config()
        });
        let (_sender, messages) = open_stream(
            &mut client,
            format!("https://127.0.0.1:{stall_port}/events"),
            b"",
            true,
        )
        .await;
        let reported = tokio::time::timeout(std::time::Duration::from_secs(10), collect(messages))
            .await
            .expect("connecting did not give up");
        let error = reported.error.unwrap();
        assert_eq!(error.kind, CanisterHttpErrorKind::Connection as i32);
        assert!(error.message.contains("took longer"), "{error:?}");
    }

    #[tokio::test]
    async fn test_stream_sends_a_large_complete_body_with_its_length() {
        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(stream_config());
        let body = vec![1; 5 * 1024 * 1024];
        let (_sender, messages) = open_stream(
            &mut client,
            format!("https://{url}/content_length"),
            &body,
            true,
        )
        .await;
        assert_eq!(collect(messages).await.data, b"5242880");
    }

    /// When the replica ends a stream whose server stopped reading the request
    /// body, the adapter closes its connection to the server, although body
    /// bytes are still on their way, which would otherwise keep it open.
    #[tokio::test]
    async fn test_stream_closes_its_server_connection_when_it_ends() {
        let (addr, closed) = spawn_unread_body_tls_server(vec![b"h2".to_vec()], false).await;
        let config = stream_config();
        let _ = spawn_grpc_server(config.clone());
        let connection = TaskGroup::new(tokio::runtime::Handle::current());
        let mut client = connect_in(&config, connection.clone());
        let (mut sender, messages) = open_stream(
            &mut client,
            format!("https://localhost:{}/upload", addr.port()),
            b"",
            false,
        )
        .await;
        // More body than the server's flow control lets through.
        let filling = tokio::spawn(async move {
            use futures::SinkExt;
            for _ in 0..256 {
                if sender.send(body_message(vec![0; 64 * 1024])).await.is_err() {
                    break;
                }
            }
            sender
        });
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        connection.abort();
        filling.abort();
        drop((messages, client));
        tokio::time::timeout(std::time::Duration::from_secs(10), closed)
            .await
            .expect("the adapter kept its connection to the server")
            .unwrap();
    }

    /// A stream ends once the replica closes its connection while the response
    /// body comes in, also while the adapter holds request body bytes the
    /// server does not take, which keep it from seeing the call end otherwise.
    #[tokio::test]
    async fn test_stream_dropped_while_receiving_the_body_ends() {
        let (addr, _closed) = spawn_unread_body_tls_server(vec![b"h2".to_vec()], true).await;
        let metrics = MetricsRegistry::default();
        let config = stream_config();
        let _ = spawn_grpc_server_with_metrics(config.clone(), &metrics);
        let connection = TaskGroup::new(tokio::runtime::Handle::current());
        let mut client = connect_in(&config, connection.clone());
        let (mut sender, mut messages) = open_stream(
            &mut client,
            format!("https://localhost:{}/upload", addr.port()),
            b"",
            false,
        )
        .await;
        loop {
            use https_stream_server_message::Message;
            match messages.message().await.unwrap().unwrap().message.unwrap() {
                Message::Head(_) => break,
                Message::Sent(_) => {}
                message => panic!("unexpected message {message:?}"),
            }
        }
        // More body than the server's flow control lets through.
        let filling = tokio::spawn(async move {
            use futures::SinkExt;
            for _ in 0..256 {
                if sender.send(body_message(vec![0; 64 * 1024])).await.is_err() {
                    break;
                }
            }
            sender
        });
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert_eq!(open_streams(&metrics), 1.0);
        connection.abort();
        filling.abort();
        drop((messages, client));
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while open_streams(&metrics) > 0.0 {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the adapter kept serving a stream the replica dropped");
    }

    /// Streams whose owners do not read do not hold up other streams to the
    /// same server: each stream has a connection to the server of its own.
    #[tokio::test]
    async fn test_streams_to_one_server_do_not_hold_each_other_up() {
        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let config = stream_config();
        let _ = spawn_grpc_server(config.clone());
        let mut unread = Vec::new();
        for _ in 0..3 {
            // Each on a connection to the adapter of its own, as the replica
            // does it.
            let mut client = connect(&config);
            let opened = open_stream(&mut client, format!("https://{url}/big"), b"", true).await;
            unread.push((client, opened));
        }
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let mut client = connect(&config);
        let (_sender, messages) =
            open_stream(&mut client, format!("https://{url}/post"), b"hello", true).await;
        let reported = tokio::time::timeout(std::time::Duration::from_secs(10), collect(messages))
            .await
            .expect("the stream was held up");
        assert_eq!(reported.data, b"hello");
        assert!(reported.end);
    }

    /// A stream whose replica does not read stops reading from the server: the
    /// adapter holds a few messages, and the flow-control windows bound what
    /// is on its way.
    #[tokio::test]
    async fn test_stream_stops_reading_a_response_the_replica_does_not_read() {
        use https_stream_server_message::Message;
        let url = start_server(CERT_INIT.get_or_init(generate_certs));
        let mut client = spawn_grpc_server(stream_config());
        let (_sender, mut messages) =
            open_stream(&mut client, format!("https://{url}/endless"), b"", true).await;
        while !matches!(
            messages.message().await.unwrap().unwrap().message,
            Some(Message::Head(_))
        ) {}
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        let made = ENDLESS_BYTES.load(std::sync::atomic::Ordering::Relaxed);
        assert!(made > 0);
        assert!(
            made < 16 * 1024 * 1024,
            "the server made {made} bytes of a response nobody reads"
        );
    }

    /// A client on a new connection to the adapter that `config` sets up.
    fn connect(config: &Config) -> HttpsOutcallsServiceClient<Channel> {
        connect_with(config, Endpoint::try_from("http://[::]:50151").unwrap())
    }

    /// A client on a new connection whose tasks run in `connection`, so that
    /// aborting it closes the connection.
    fn connect_in(config: &Config, connection: TaskGroup) -> HttpsOutcallsServiceClient<Channel> {
        connect_with(
            config,
            Endpoint::try_from("http://[::]:50151")
                .unwrap()
                .executor(connection),
        )
    }

    fn connect_with(config: &Config, endpoint: Endpoint) -> HttpsOutcallsServiceClient<Channel> {
        let IncomingSource::Path(path) = config.incoming_source.clone() else {
            panic!("Bad incoming path.");
        };
        // port can be ignored
        let channel = endpoint.connect_with_connector_lazy(service_fn(move |_: Uri| {
            let path = path.clone();
            async move {
                // Connect to a Uds socket
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(
                    UnixStream::connect(path).await?,
                ))
            }
        }));
        HttpsOutcallsServiceClient::new(channel)
    }

    // Spawn grpc server and return canister http client
    fn spawn_grpc_server(config: Config) -> HttpsOutcallsServiceClient<Channel> {
        spawn_grpc_server_with_metrics(config, &MetricsRegistry::default())
    }

    fn spawn_grpc_server_with_metrics(
        config: Config,
        metrics: &MetricsRegistry,
    ) -> HttpsOutcallsServiceClient<Channel> {
        ic_https_outcalls_adapter::start_server(
            &no_op_logger(),
            metrics,
            &tokio::runtime::Handle::current(),
            config.clone(),
        );
        connect(&config)
    }
}
