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
    let connect: ConnectToAdapter =
        Arc::new(move |tasks: TaskGroup| channel(endpoint.clone().executor(tasks)));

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
        Some(channels) => Box::new(
            CanisterHttpAdapterClientImpl::new(
                rt_handle,
                channels.shared,
                transform_handler,
                max_canister_http_requests_in_flight,
                metrics_registry.clone(),
                log,
            )
            .with_session_channels(channels.connect),
        ),
    }
}
