mod client;
mod metrics;
mod stream;

pub use crate::client::{CanisterHttpAdapterClientImpl, ConnectToAdapter};

use crate::client::BrokenCanisterHttpClient;
use ic_adapter_metrics_client::AdapterMetrics;
use ic_config::adapters::AdaptersConfig;
use ic_http_endpoints_async_utils::{ExecuteOnTokioRuntime, TaskGroup};
use ic_interfaces::{
    canister_http::CanisterHttpClient, execution_environment::TransformExecutionService,
};
use ic_logger::{ReplicaLogger, error, info};
use ic_metrics::MetricsRegistry;
use std::{convert::TryFrom, sync::Arc};
use tokio::net::UnixStream;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

/// The HTTP/2 flow-control windows of a session's connection to the adapter:
/// how much of the response may be on its way to the session beyond what the
/// session read.
const SESSION_WINDOW_BYTES: u32 = 256 * 1024;

/// How to reach the HTTPS outcalls adapter: a channel that outcalls share, and
/// a way to open channels of their own for the sessions of HTTP streams.
#[derive(Clone)]
pub struct AdapterChannels {
    pub shared: Channel,
    pub connect: ConnectToAdapter,
}

/// Channels to the HTTPS outcalls adapter, or `None` if none is configured.
/// They connect lazily, on first use.
pub fn setup_canister_http_channel(
    rt_handle: tokio::runtime::Handle,
    metrics_registry: &MetricsRegistry,
    adapter_config: &AdaptersConfig,
    log: &ReplicaLogger,
) -> Option<AdapterChannels> {
    let uds_path = match &adapter_config.https_outcalls_uds_path {
        None => {
            error!(
                log,
                "Unable to connect to the canister http adapter. No UDS path provided."
            );
            return None;
        }
        Some(uds_path) => uds_path.clone(),
    };

    info!(
        log,
        "Starting Canister Http client. Connecting to Canister Http adapter: {:?}", uds_path
    );

    // We will ignore this uri because uds does not use it.
    let endpoint = match Endpoint::try_from("http://[::]:50151") {
        Ok(endpoint) => endpoint,
        Err(e) => {
            error!(
                log,
                "Unable to connect to the canister http adapter. Failed to create endpoint. {}", e
            );
            return None;
        }
    };

    let channel = move |endpoint: Endpoint| {
        let uds_path = uds_path.clone();
        endpoint.connect_with_connector_lazy(service_fn(move |_: Uri| {
            let uds_path = uds_path.clone();
            async move {
                // Connect to a Uds socket
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(
                    UnixStream::connect(uds_path).await?,
                ))
            }
        }))
    };
    let shared = channel(
        endpoint
            .clone()
            .executor(ExecuteOnTokioRuntime(rt_handle.clone())),
    );
    // A session reads only as much as its stream's inbox has room for, so its
    // connection needs no large flow-control windows, which would only buffer
    // more of the response outside the inbox. The adapter is on this machine,
    // so small windows cost no throughput.
    let session_endpoint = endpoint
        .initial_stream_window_size(SESSION_WINDOW_BYTES)
        .initial_connection_window_size(SESSION_WINDOW_BYTES);
    let connect: ConnectToAdapter =
        Arc::new(move |tasks: TaskGroup| channel(session_endpoint.clone().executor(tasks)));

    // Register canister http adapter metrics with replica metrics. The adapter exposes a
    // UDS metrics endpoint that can be scraped by the replica process.
    if let Some(metrics_uds_path) = &adapter_config.https_outcalls_uds_metrics_path {
        metrics_registry.register_adapter(AdapterMetrics::new(
            "canisterhttp",
            metrics_uds_path.clone(),
            rt_handle,
        ));
    }

    Some(AdapterChannels { shared, connect })
}

/// The client that consensus uses to make HTTP outcalls. `channels` of `None`
/// yield one that reports a broken connection for every request.
pub fn setup_canister_http_client(
    rt_handle: tokio::runtime::Handle,
    channels: Option<AdapterChannels>,
    transform_handler: TransformExecutionService,
    max_canister_http_requests_in_flight: usize,
    metrics_registry: &MetricsRegistry,
    log: ReplicaLogger,
) -> Box<dyn CanisterHttpClient> {
    match channels {
        None => Box::new(BrokenCanisterHttpClient {}),
        Some(channels) => Box::new(CanisterHttpAdapterClientImpl::new(
            rt_handle,
            channels.shared,
            channels.connect,
            transform_handler,
            max_canister_http_requests_in_flight,
            metrics_registry.clone(),
            log,
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_https_outcalls_service::{
        HttpsOutcallRequest, HttpsOutcallResult, HttpsStreamClientMessage,
        HttpsStreamServerMessage,
        https_outcalls_service_client::HttpsOutcallsServiceClient,
        https_outcalls_service_server::{HttpsOutcallsService, HttpsOutcallsServiceServer},
    };
    use ic_logger::replica_logger::no_op_logger;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tonic::{Request, Response, Status, transport::Server};

    #[derive(Clone)]
    struct Unavailable;

    #[tonic::async_trait]
    impl HttpsOutcallsService for Unavailable {
        async fn https_outcall(
            &self,
            _request: Request<HttpsOutcallRequest>,
        ) -> Result<Response<HttpsOutcallResult>, Status> {
            Err(Status::unavailable("a mock"))
        }

        type HttpsStreamStream = futures::stream::Empty<Result<HttpsStreamServerMessage, Status>>;

        async fn https_stream(
            &self,
            _request: Request<tonic::Streaming<HttpsStreamClientMessage>>,
        ) -> Result<Response<Self::HttpsStreamStream>, Status> {
            Err(Status::unavailable("a mock"))
        }
    }

    /// The replica gives each session a connection to the adapter of its own.
    #[tokio::test]
    async fn each_session_channel_connects_on_its_own() {
        // A Unix socket path must be short, so it is not in the test's own
        // temporary directory.
        let path = std::path::PathBuf::from(format!(
            "/tmp/https-outcalls-client-{}.socket",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(
                    Server::builder()
                        .add_service(HttpsOutcallsServiceServer::new(Unavailable))
                        .serve_with_incoming(futures::stream::iter(vec![Ok::<_, std::io::Error>(
                            stream,
                        )])),
                );
            }
        });
        let config = AdaptersConfig {
            https_outcalls_uds_path: Some(path.clone()),
            ..Default::default()
        };
        let channels = setup_canister_http_channel(
            tokio::runtime::Handle::current(),
            &MetricsRegistry::new(),
            &config,
            &no_op_logger(),
        )
        .unwrap();
        for _ in 0..2 {
            let channel = (channels.connect)(TaskGroup::new(tokio::runtime::Handle::current()));
            let mut client = HttpsOutcallsServiceClient::new(channel);
            let _ = client.https_outcall(HttpsOutcallRequest::default()).await;
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        let _ = std::fs::remove_file(&path);
    }
}
