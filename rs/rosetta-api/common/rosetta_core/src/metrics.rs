use actix_web::dev::ServiceRequest;
use actix_web::http::Method as ActixMethod;
use actix_web_prom::{PrometheusMetrics, PrometheusMetricsBuilder};
use axum::{
    body::Body,
    extract::{MatchedPath, Request},
    http::StatusCode,
    response::{IntoResponse, Response},
};
use bytes::{Bytes, BytesMut};
use http_body_util::{BodyExt, LengthLimitError, Limited};
use prometheus::{
    Encoder, GaugeVec, HistogramTimer, HistogramVec, IntCounterVec, IntGaugeVec, Registry,
    register_gauge_vec, register_histogram_vec, register_int_counter_vec, register_int_gauge_vec,
};
use serde::Deserialize;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use tower::{Layer, Service};

use lazy_static::lazy_static;

#[cfg(test)]
mod tests;

/// Endpoint label used for requests that do not match any registered route.
pub const UNMATCHED_ENDPOINT_LABEL: &str = "UNMATCHED";

/// Method label used for requests whose HTTP method is not a standard one.
pub const OTHER_METHOD_LABEL: &str = "OTHER";

/// Largest request body the axum metrics middleware buffers. The middleware buffers the body
/// before the handler runs, so this cap is what bounds the memory an unauthenticated request can
/// make the server allocate. A server using the middleware should set its handlers' body limit
/// (`DefaultBodyLimit`) to this same value, so that the two cannot diverge.
pub const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Maps an HTTP method to a label value from a fixed set, so that the
/// number of distinct `method` label values stays bounded.
pub fn http_method_label(method: &str) -> &'static str {
    match method {
        "GET" => "GET",
        "HEAD" => "HEAD",
        "POST" => "POST",
        "PUT" => "PUT",
        "DELETE" => "DELETE",
        "CONNECT" => "CONNECT",
        "OPTIONS" => "OPTIONS",
        "TRACE" => "TRACE",
        "PATCH" => "PATCH",
        _ => OTHER_METHOD_LABEL,
    }
}

/// Replaces a non-standard HTTP method of an actix request with
/// [`OTHER_METHOD_LABEL`], so that the `method` label recorded by the actix
/// HTTP metrics middleware stays bounded. Must run before that middleware.
pub fn normalize_http_method(req: &mut ServiceRequest) {
    if http_method_label(req.method().as_str()) == OTHER_METHOD_LABEL {
        req.head_mut().method = OTHER_METHOD.clone();
    }
}

lazy_static! {
    static ref OTHER_METHOD: ActixMethod =
        ActixMethod::from_bytes(OTHER_METHOD_LABEL.as_bytes()).unwrap();

    static ref ENDPOINTS_METRICS: RosettaEndpointsMetrics = RosettaEndpointsMetrics::new();

    static ref VERIFIED_HEIGHT: IntGaugeVec = register_int_gauge_vec!(
        "rosetta_verified_block_height",
        "Verified block height (index of the most recent block verified locally by Rosetta - all blocks with lower index will also have been verified)",
        &["token_display_name"]
    ).unwrap();
    static ref SYNCED_HEIGHT: IntGaugeVec = register_int_gauge_vec!(
        "rosetta_synched_block_height",
        "Synced block height (index of the most recent block synced by Rosetta - note that there may be gaps in the database)",
        &["token_display_name"]
    ).unwrap();
    static ref TARGET_HEIGHT: IntGaugeVec = register_int_gauge_vec!(
        "rosetta_target_block_height",
        "Target height / tip (the index of the most recent block in the ledger)",
        &["token_display_name"]
    ).unwrap();
    static ref SYNC_ERR_COUNTER: IntCounterVec = register_int_counter_vec!(
        "blockchain_sync_errors_total",
        "Number of times synchronization failed",
        &["token_display_name"],
    )
    .unwrap();
    static ref OUT_OF_SYNC_TIME: GaugeVec = register_gauge_vec!(
        "ledger_sync_attempt_duration_seconds",
        "Number of seconds since the last successful sync",
        &["token_display_name"],
    )
    .unwrap();
    static ref OUT_OF_SYNC_TIME_HIST: HistogramVec = register_histogram_vec!(
        "ledger_sync_attempt_duration_seconds_hist",
        "Number of seconds since last successful sync",
        &["token_display_name"],
        vec![0.5, 1.0, 1.5, 2.0, 2.5, 3.0, 5.0, 10.0, 15.0],
    )
    .unwrap();
    static ref BLOCKS_FETCHED_COUNTER: IntCounterVec = register_int_counter_vec!(
        "ledger_sync_blocks_fetched_total",
        "Number of blocks fetched from the ledger",
        &["token_display_name"],
    ).unwrap();
    // Counter for number of retries when fetching blocks from the canister.
    static ref BLOCKS_FETCH_RETRIES_COUNTER: IntCounterVec = register_int_counter_vec!(
        "ledger_sync_blocks_fetch_retries_total",
        "Number of retries when fetching blocks from the ledger",
        &["token_display_name"],
    ).unwrap();

    pub static ref SYNC_THREAD_RESTARTS: IntCounterVec = register_int_counter_vec!(
        "blockchain_sync_thread_restarts_total",
        "Number of times the sync thread has been restarted",
        &["token_display_name"],
    )
    .unwrap();

    static ref METRICS: Mutex<Option<PrometheusMetrics>> = Mutex::new(None);

    // Map that associates canister ID strings with their display names
    static ref CANISTER_DISPLAY_NAMES: Mutex<HashMap<String, String>> = Mutex::new(HashMap::new());
}

struct RosettaEndpointsMetrics {
    pub request_duration: HistogramVec,
    pub rosetta_api_status_total: IntCounterVec,
}

impl RosettaEndpointsMetrics {
    pub fn new() -> Self {
        Self {
            request_duration: register_histogram_vec!(
                "rosetta_http_request_duration_seconds",
                "HTTP request latency in seconds",
                &["token_display_name", "endpoint", "method", "status"]
            )
            .unwrap(),
            rosetta_api_status_total: register_int_counter_vec!(
                "rosetta_api_status_total",
                "Response status for ic-rosetta-api endpoints",
                &["token_display_name", "status_code"]
            )
            .unwrap(),
        }
    }
}

/// Metrics accessor for the Rosetta endpoints.
/// This format is consistent across both Axum and Actix middleware implementations.
#[derive(Clone, Debug)]
pub struct RosettaMetrics {
    token_display_name: String,
    canister_id: String,
}

impl RosettaMetrics {
    pub fn new(token_display_name: String, canister_id: String) -> Self {
        // Add entry to map associating the canister ID with the display name
        let mut map = CANISTER_DISPLAY_NAMES.lock().unwrap();
        map.insert(canister_id.clone(), token_display_name.clone());

        Self {
            token_display_name,
            canister_id,
        }
    }

    pub fn token_display_name(&self) -> &str {
        &self.token_display_name
    }

    pub fn canister_id(&self) -> &str {
        &self.canister_id
    }

    pub fn inc_api_status_count(&self, status: &str) {
        let labels = &[self.token_display_name.as_str(), status];
        ENDPOINTS_METRICS
            .rosetta_api_status_total
            .with_label_values(labels)
            .inc();
    }

    // This method is deprecated and will be removed in a future version
    // It's kept for backward compatibility with existing code
    pub fn start_request_duration_timer(&self, endpoint: &str) -> HistogramTimer {
        let labels = &[
            self.token_display_name.as_str(),
            endpoint,
            "unknown",
            "unknown",
        ];
        ENDPOINTS_METRICS
            .request_duration
            .with_label_values(labels)
            .start_timer()
    }

    // New method to record request duration directly
    pub fn observe_request_duration(
        &self,
        endpoint: &str,
        method: &str,
        status: &str,
        duration: f64,
    ) {
        let labels = &[self.token_display_name.as_str(), endpoint, method, status];
        ENDPOINTS_METRICS
            .request_duration
            .with_label_values(labels)
            .observe(duration);
    }

    pub fn set_target_height(&self, height: u64) {
        TARGET_HEIGHT
            .with_label_values(&[self.token_display_name.as_str()])
            .set(height.try_into().unwrap());
    }

    pub fn set_synced_height(&self, height: u64) {
        SYNCED_HEIGHT
            .with_label_values(&[self.token_display_name.as_str()])
            .set(height.try_into().unwrap());
    }

    pub fn set_verified_height(&self, height: u64) {
        VERIFIED_HEIGHT
            .with_label_values(&[self.token_display_name.as_str()])
            .set(height.try_into().unwrap());
    }

    pub fn set_out_of_sync_time(&self, seconds: f64) {
        OUT_OF_SYNC_TIME
            .with_label_values(&[self.token_display_name.as_str()])
            .set(seconds);
        OUT_OF_SYNC_TIME_HIST
            .with_label_values(&[self.token_display_name.as_str()])
            .observe(seconds);
    }

    pub fn add_blocks_fetched(&self, count: u64) {
        BLOCKS_FETCHED_COUNTER
            .with_label_values(&[self.token_display_name.as_str()])
            .inc_by(count);
    }

    pub fn inc_fetch_retries(&self) {
        BLOCKS_FETCH_RETRIES_COUNTER
            .with_label_values(&[self.token_display_name.as_str()])
            .inc();
    }

    pub fn inc_sync_errors(&self) {
        SYNC_ERR_COUNTER
            .with_label_values(&[self.token_display_name.as_str()])
            .inc();
    }

    pub fn inc_sync_thread_restarts(&self) {
        SYNC_THREAD_RESTARTS
            .with_label_values(&[self.token_display_name.as_str()])
            .inc();
    }

    pub fn http_metrics_wrapper(expose: bool) -> PrometheusMetrics {
        let mut metrics_guard = METRICS.lock().unwrap();
        if let Some(metrics) = &*metrics_guard {
            return metrics.clone();
        }

        let metrics = http_metrics_builder(prometheus::default_registry().clone());

        let metrics = if expose {
            metrics.endpoint("/metrics").build().unwrap()
        } else {
            metrics.build().unwrap()
        };

        *metrics_guard = Some(metrics.clone());
        metrics
    }

    /// Creates a metrics middleware layer
    pub fn metrics_layer(&self) -> RosettaMetricsLayer {
        RosettaMetricsLayer {
            default_metrics: self.clone(),
        }
    }

    /// Registers a mapping between canister ID and display name in the global registry.
    /// This can be used to associate readable names with canister IDs for metrics.
    pub fn register_canister_display_name(canister_id: String, display_name: String) {
        let mut map = CANISTER_DISPLAY_NAMES.lock().unwrap();
        map.insert(canister_id, display_name);
    }

    fn registered_for_canister_id(canister_id: String) -> Option<Self> {
        let map = CANISTER_DISPLAY_NAMES.lock().unwrap();
        map.get(&canister_id).map(|display_name| Self {
            token_display_name: display_name.clone(),
            canister_id,
        })
    }
}

fn http_metrics_builder(registry: Registry) -> PrometheusMetricsBuilder {
    PrometheusMetricsBuilder::new("rosetta")
        .registry(registry)
        .mask_unmatched_patterns(UNMATCHED_ENDPOINT_LABEL)
}

// Axum middleware implementation for Rosetta metrics
#[derive(Clone)]
pub struct RosettaMetricsLayer {
    default_metrics: RosettaMetrics,
}

impl<S> Layer<S> for RosettaMetricsLayer {
    type Service = RosettaMetricsMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        RosettaMetricsMiddleware {
            inner,
            default_metrics: self.default_metrics.clone(),
        }
    }
}

#[derive(Clone)]
pub struct RosettaMetricsMiddleware<S> {
    inner: S,
    default_metrics: RosettaMetrics,
}

impl<S> Service<Request<Body>> for RosettaMetricsMiddleware<S>
where
    S: Service<Request<Body>, Response = Response> + Send + 'static + Clone,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        // If this is a metrics request, handle it directly
        if req.uri().path() == "/metrics" {
            // Gather metrics from the default registry which includes our metrics
            let encoder = prometheus::TextEncoder::new();
            let metric_families = prometheus::default_registry().gather();
            let mut buffer = Vec::new();
            encoder
                .encode(&metric_families, &mut buffer)
                .unwrap_or_default();

            // Build response
            let response = Response::builder()
                .header("Content-Type", "text/plain; version=0.0.4")
                .header("Cache-Control", "no-store")
                .body(Body::from(buffer))
                .unwrap();

            // Return the metrics response
            return Box::pin(async { Ok(response) });
        }

        let path = req
            .extensions()
            .get::<MatchedPath>()
            .map(|matched_path| matched_path.as_str().to_owned())
            .unwrap_or_else(|| UNMATCHED_ENDPOINT_LABEL.to_owned());
        let method = http_method_label(req.method().as_str());
        let default_metrics = self.default_metrics.clone();
        let mut inner = self.inner.clone();

        Box::pin(async move {
            // The duration includes reading the body, so that a rejected request is timed too.
            let start_time = std::time::Instant::now();

            // Buffer the body to extract the canister ID, then hand the buffered body on.
            let (parts, body) = req.into_parts();
            let (canister_id, body) = match buffer_body(body).await {
                BufferedBody::Complete(bytes) => (canister_id_from_body(&bytes), Body::from(bytes)),
                BufferedBody::Unreadable => (None, Body::empty()),
                BufferedBody::TooLarge => {
                    let result = Ok((
                        StatusCode::PAYLOAD_TOO_LARGE,
                        format!("Request body exceeds the limit of {MAX_REQUEST_BODY_BYTES} bytes"),
                    )
                        .into_response());
                    let duration = start_time.elapsed().as_secs_f64();
                    record_result(&default_metrics, &path, method, &result, duration);
                    return result;
                }
            };

            // Use the registered display name, or the default for unknown canister IDs
            let metrics = canister_id
                .and_then(RosettaMetrics::registered_for_canister_id)
                .unwrap_or(default_metrics);

            let req = Request::from_parts(parts, body);
            let result = inner.call(req).await;
            let duration = start_time.elapsed().as_secs_f64();
            record_result(&metrics, &path, method, &result, duration);

            result
        })
    }
}

fn record_result<E>(
    metrics: &RosettaMetrics,
    path: &str,
    method: &str,
    result: &Result<Response, E>,
    duration: f64,
) {
    let status = match result {
        Ok(response) => response.status().as_u16().to_string(),
        Err(_) => "error".to_string(),
    };
    metrics.inc_api_status_count(&status);
    metrics.observe_request_duration(path, method, &status, duration);
}

enum BufferedBody {
    Complete(Bytes),
    /// The body exceeds `MAX_REQUEST_BODY_BYTES`; at most that many bytes of it were read.
    TooLarge,
    /// Reading the body failed for another reason, e.g. the client disconnected.
    Unreadable,
}

/// Copies each frame of the body into one buffer as it arrives. A frame can be a slice of a much
/// larger read buffer of the HTTP server, so keeping the frames themselves until the body ends
/// could hold far more memory than the body's length.
async fn buffer_body(body: Body) -> BufferedBody {
    let mut body = Limited::new(body, MAX_REQUEST_BODY_BYTES);
    let mut buffer = BytesMut::new();
    while let Some(frame) = body.frame().await {
        match frame {
            Ok(frame) => {
                if let Some(data) = frame.data_ref() {
                    buffer.extend_from_slice(data);
                }
            }
            Err(err) if err.is::<LengthLimitError>() => return BufferedBody::TooLarge,
            Err(_) => return BufferedBody::Unreadable,
        }
    }
    BufferedBody::Complete(buffer.freeze())
}

/// The only part of a Rosetta request body the metrics middleware reads. Deserializing into it
/// skips every other field instead of building a JSON tree of the whole body.
#[derive(Deserialize)]
struct RequestNetwork {
    network_identifier: Option<NetworkOfRequest>,
}

#[derive(Deserialize)]
struct NetworkOfRequest {
    network: String,
}

/// Returns the `network_identifier.network` of a JSON request body, which holds the canister ID.
fn canister_id_from_body(bytes: &[u8]) -> Option<String> {
    serde_json::from_slice::<RequestNetwork>(bytes)
        .ok()?
        .network_identifier
        .map(|network_identifier| network_identifier.network)
}
