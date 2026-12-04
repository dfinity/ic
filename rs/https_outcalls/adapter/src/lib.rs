//! The HTTP adapter makes http calls to the outside on behalf of the replica
//! This is part of the http calls from canister feature

/// Main module of HTTP adapter. Receives gRPC calls from replica and makes outgoing requests
mod rpc_server;

/// Serves requests whose bodies are streamed.
mod stream;

/// This module contains the basic configuration struct used to start up an adapter instance.
mod config;

/// Adapter metrics
mod metrics;

pub use config::{Config, IncomingSource};
pub use rpc_server::POOL_IDLE_TIMEOUT;

use futures::StreamExt;
use ic_http_endpoints_async_utils::{incoming_from_nth_systemd_socket, incoming_from_path};
use ic_https_outcalls_service::https_outcalls_service_server::HttpsOutcallsServiceServer;
use ic_logger::ReplicaLogger;
use ic_metrics::MetricsRegistry;
use rpc_server::CanisterHttp;
use std::time::Duration;
use tonic::transport::Server;

/// The most bytes a message from the replica may take. The message that opens
/// a stream, and each one that passes its request body on, carries up to the
/// stream's outbox capacity of at most 10 MiB, besides the request head.
const MAX_MESSAGE_BYTES: usize = 12 * 1024 * 1024;

pub fn start_server(
    log: &ReplicaLogger,
    metrics_registry: &MetricsRegistry,
    rt_handle: &tokio::runtime::Handle,
    config: config::Config,
) {
    let log = log.clone();
    let metrics_registry = metrics_registry.clone();
    let canister_http = CanisterHttp::new(config.clone(), log, &metrics_registry);

    let server = Server::builder()
        .timeout(Duration::from_secs(config.http_request_timeout_secs))
        .add_service(
            HttpsOutcallsServiceServer::new(canister_http)
                .max_decoding_message_size(MAX_MESSAGE_BYTES),
        );

    let incoming = match config.incoming_source {
        IncomingSource::Path(uds_path) => incoming_from_path(uds_path).boxed(),

        IncomingSource::Systemd =>
        // SAFETY: We are manged by systemd that is configured to pass socket as FD(3).
        // Additionally, this is the only call to connect with the systemd socket and
        // therefore we are sole owner.
        {
            unsafe { incoming_from_nth_systemd_socket(1) }.boxed()
        }
    };

    rt_handle.spawn(async move {
        server
            .serve_with_incoming(incoming)
            .await
            .expect("gRPC server crashed")
    });
}
