use super::*;
use actix_web::dev::Service as _;
use axum::{Router, http::Method, routing::post};
use prometheus::proto::MetricFamily;
use tower::ServiceExt;

const NUM_REQUESTS: usize = 20;

fn label_value<'a>(metric: &'a prometheus::proto::Metric, name: &str) -> Option<&'a str> {
    metric
        .get_label()
        .iter()
        .find(|label| label.name() == name)
        .map(|label| label.value())
}

fn series<'a>(
    families: &'a [MetricFamily],
    family_name: &str,
) -> Vec<&'a prometheus::proto::Metric> {
    families
        .iter()
        .filter(|family| family.name() == family_name)
        .flat_map(|family| family.get_metric().iter())
        .collect()
}

fn axum_series_labels(token_display_name: &str) -> Vec<(String, String)> {
    let families = prometheus::default_registry().gather();
    series(&families, "rosetta_http_request_duration_seconds")
        .into_iter()
        .filter(|metric| label_value(metric, "token_display_name") == Some(token_display_name))
        .map(|metric| {
            (
                label_value(metric, "endpoint").unwrap().to_string(),
                label_value(metric, "method").unwrap().to_string(),
            )
        })
        .collect()
}

fn axum_router(token_display_name: &str) -> Router {
    let metrics = RosettaMetrics::new(
        token_display_name.to_string(),
        format!("{token_display_name}_canister"),
    );
    Router::new()
        .route("/block", post(|| async { "ok" }))
        .layer(metrics.metrics_layer())
}

async fn send_axum_request(router: &Router, method: Method, path: &str) {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .body(Body::empty())
        .unwrap();
    router.clone().oneshot(request).await.unwrap();
}

#[tokio::test]
async fn axum_registered_route_keeps_its_labels() {
    let token = "axum_registered_route_keeps_its_labels";
    let router = axum_router(token);

    send_axum_request(&router, Method::POST, "/block").await;

    assert_eq!(
        axum_series_labels(token),
        vec![("/block".to_string(), "POST".to_string())]
    );
}

#[tokio::test]
async fn axum_unmatched_paths_share_a_single_label() {
    let token = "axum_unmatched_paths_share_a_single_label";
    let router = axum_router(token);

    for i in 0..NUM_REQUESTS {
        send_axum_request(&router, Method::POST, &format!("/unknown/{i}")).await;
    }

    assert_eq!(
        axum_series_labels(token),
        vec![(UNMATCHED_ENDPOINT_LABEL.to_string(), "POST".to_string())]
    );
}

#[tokio::test]
async fn axum_non_standard_methods_share_a_single_label() {
    let token = "axum_non_standard_methods_share_a_single_label";
    let router = axum_router(token);

    for i in 0..NUM_REQUESTS {
        let method = Method::from_bytes(format!("CUSTOM{i}").as_bytes()).unwrap();
        send_axum_request(&router, method, "/block").await;
    }

    assert_eq!(
        axum_series_labels(token),
        vec![("/block".to_string(), OTHER_METHOD_LABEL.to_string())]
    );
}

fn token_display_names_for_endpoint(endpoint: &str) -> Vec<String> {
    let families = prometheus::default_registry().gather();
    series(&families, "rosetta_http_request_duration_seconds")
        .into_iter()
        .filter(|metric| label_value(metric, "endpoint") == Some(endpoint))
        .map(|metric| {
            label_value(metric, "token_display_name")
                .unwrap()
                .to_string()
        })
        .collect()
}

async fn send_axum_request_for_network(router: &Router, path: &str, network: &str) {
    let body = serde_json::json!({
        "network_identifier": { "blockchain": "Internet Computer", "network": network }
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri(path)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    router.clone().oneshot(request).await.unwrap();
}

fn axum_router_on(token_display_name: &str, path: &str) -> Router {
    let metrics = RosettaMetrics::new(
        token_display_name.to_string(),
        format!("{token_display_name}_canister"),
    );
    Router::new()
        .route(path, post(|| async { "ok" }))
        .layer(metrics.metrics_layer())
}

#[tokio::test]
async fn axum_unregistered_networks_use_the_default_token_label() {
    let token = "axum_unregistered_networks_use_the_default_token_label";
    let path = "/unregistered-networks";
    let router = axum_router_on(token, path);

    let networks: Vec<String> = (0..NUM_REQUESTS)
        .map(|i| format!("unregistered-network-{i}"))
        .collect();
    for network in &networks {
        send_axum_request_for_network(&router, path, network).await;
    }

    assert_eq!(token_display_names_for_endpoint(path), vec![token]);
    let display_names = CANISTER_DISPLAY_NAMES.lock().unwrap();
    assert!(
        networks
            .iter()
            .all(|network| !display_names.contains_key(network))
    );
}

#[tokio::test]
async fn axum_registered_network_uses_its_display_name() {
    let token = "axum_registered_network_uses_its_display_name";
    let path = "/registered-network";
    let router = axum_router_on(token, path);
    let registered_canister_id = "registered-network-canister";
    let registered_display_name = "registered-network-token";
    RosettaMetrics::register_canister_display_name(
        registered_canister_id.to_string(),
        registered_display_name.to_string(),
    );

    send_axum_request_for_network(&router, path, registered_canister_id).await;

    assert_eq!(
        token_display_names_for_endpoint(path),
        vec![registered_display_name]
    );
}

fn actix_series_labels(registry: &Registry) -> Vec<(String, String)> {
    let families = registry.gather();
    let mut labels: Vec<_> = series(&families, "rosetta_http_requests_total")
        .into_iter()
        .map(|metric| {
            (
                label_value(metric, "endpoint").unwrap().to_string(),
                label_value(metric, "method").unwrap().to_string(),
            )
        })
        .collect();
    labels.sort();
    labels
}

async fn actix_series_after_requests(
    requests: impl IntoIterator<Item = (ActixMethod, String)>,
) -> Vec<(String, String)> {
    let registry = Registry::new();
    let prometheus_metrics = http_metrics_builder(registry.clone()).build().unwrap();
    let app = actix_web::test::init_service(
        actix_web::App::new()
            .wrap(prometheus_metrics)
            .wrap_fn(|mut req, srv| {
                normalize_http_method(&mut req);
                srv.call(req)
            })
            .service(
                actix_web::web::resource("/block")
                    .route(actix_web::web::post().to(|| async { "ok" })),
            ),
    )
    .await;

    for (method, path) in requests {
        let request = actix_web::test::TestRequest::with_uri(&path)
            .method(method)
            .to_request();
        let response = actix_web::test::call_service(&app, request).await;
        actix_web::test::read_body(response).await;
    }

    actix_series_labels(&registry)
}

#[actix_web::test]
async fn actix_registered_route_keeps_its_labels() {
    let labels = actix_series_after_requests([(ActixMethod::POST, "/block".to_string())]).await;

    assert_eq!(labels, vec![("/block".to_string(), "POST".to_string())]);
}

#[actix_web::test]
async fn actix_unmatched_paths_share_a_single_label() {
    let labels = actix_series_after_requests(
        (0..NUM_REQUESTS).map(|i| (ActixMethod::POST, format!("/unknown/{i}"))),
    )
    .await;

    assert_eq!(
        labels,
        vec![(UNMATCHED_ENDPOINT_LABEL.to_string(), "POST".to_string())]
    );
}

#[actix_web::test]
async fn actix_non_standard_methods_share_a_single_label() {
    let labels = actix_series_after_requests((0..NUM_REQUESTS).map(|i| {
        (
            ActixMethod::from_bytes(format!("CUSTOM{i}").as_bytes()).unwrap(),
            "/block".to_string(),
        )
    }))
    .await;

    assert_eq!(
        labels,
        vec![("/block".to_string(), OTHER_METHOD_LABEL.to_string())]
    );
}

#[test]
fn standard_methods_keep_their_label() {
    for method in [
        "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH",
    ] {
        assert_eq!(http_method_label(method), method);
    }
    assert_eq!(http_method_label("get"), OTHER_METHOD_LABEL);
    assert_eq!(http_method_label("CUSTOM"), OTHER_METHOD_LABEL);
}

mod request_body_limit {
    use super::*;
    use axum::{body::to_bytes, extract::DefaultBodyLimit, http::StatusCode};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    /// A router whose handler counts its calls and replies with the length of the body it got.
    fn body_length_router(token_display_name: &str, calls: Arc<AtomicUsize>) -> Router {
        let metrics = RosettaMetrics::new(
            token_display_name.to_string(),
            format!("{token_display_name}_canister"),
        );
        Router::new()
            .route(
                "/block",
                post(move |body: Bytes| async move {
                    calls.fetch_add(1, Ordering::SeqCst);
                    body.len().to_string()
                }),
            )
            // Without a limit of its own, the handler accepts any body that the metrics middleware
            // hands on, so a rejected body can only have been rejected by the middleware.
            .layer(DefaultBodyLimit::disable())
            .layer(metrics.metrics_layer())
    }

    async fn send(router: &Router, body: Body) -> (StatusCode, Bytes) {
        let request = Request::builder()
            .method(Method::POST)
            .uri("/block")
            .body(body)
            .unwrap();
        let response = router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        (
            status,
            to_bytes(response.into_body(), usize::MAX).await.unwrap(),
        )
    }

    /// A body without a known length, as a chunked request sends it.
    fn chunked_body(len: usize) -> Body {
        const CHUNK_LEN: usize = 64 * 1024;
        let chunks = (0..len.div_ceil(CHUNK_LEN)).map(move |i| {
            let chunk_len = CHUNK_LEN.min(len - i * CHUNK_LEN);
            Ok::<_, std::convert::Infallible>(Bytes::from(vec![b'x'; chunk_len]))
        });
        Body::from_stream(futures::stream::iter(chunks))
    }

    fn status_counts(token_display_name: &str, status_code: &str) -> u64 {
        let families = prometheus::default_registry().gather();
        series(&families, "rosetta_api_status_total")
            .into_iter()
            .filter(|metric| {
                label_value(metric, "token_display_name") == Some(token_display_name)
                    && label_value(metric, "status_code") == Some(status_code)
            })
            .map(|metric| metric.get_counter().value() as u64)
            .sum()
    }

    #[tokio::test]
    async fn a_body_at_the_limit_reaches_the_handler_unchanged() {
        let token = "a_body_at_the_limit_reaches_the_handler_unchanged";
        let calls = Arc::new(AtomicUsize::new(0));
        let router = body_length_router(token, calls.clone());

        for body in [
            Body::from(vec![b'x'; MAX_REQUEST_BODY_BYTES]),
            chunked_body(MAX_REQUEST_BODY_BYTES),
        ] {
            let (status, reply) = send(&router, body).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(reply, MAX_REQUEST_BODY_BYTES.to_string());
        }
        assert_eq!(calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_body_over_the_limit_is_rejected_before_the_handler() {
        let token = "a_body_over_the_limit_is_rejected_before_the_handler";
        let calls = Arc::new(AtomicUsize::new(0));
        let router = body_length_router(token, calls.clone());

        for body in [
            Body::from(vec![b'x'; MAX_REQUEST_BODY_BYTES + 1]),
            chunked_body(MAX_REQUEST_BODY_BYTES + 1),
        ] {
            let (status, _) = send(&router, body).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert_eq!(status_counts(token, "413"), 2);
    }
}

#[test]
fn canister_id_is_read_from_the_network_identifier() {
    let body = |json: serde_json::Value| json.to_string().into_bytes();

    assert_eq!(
        canister_id_from_body(&body(serde_json::json!({
            "network_identifier": { "blockchain": "Internet Computer", "network": "canister" },
            "block_identifier": { "index": 7 },
        }))),
        Some("canister".to_string())
    );
    for no_canister_id in [
        body(serde_json::json!({ "block_identifier": { "index": 7 } })),
        body(serde_json::json!({ "network_identifier": { "blockchain": "Internet Computer" } })),
        body(serde_json::json!({ "network_identifier": { "network": 7 } })),
        b"not json".to_vec(),
        vec![],
    ] {
        assert_eq!(canister_id_from_body(&no_canister_id), None);
    }
}
