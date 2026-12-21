// Using a `pub mod` works around spurious dead code warnings; see
// https://users.rust-lang.org/t/invalid-dead-code-warning-for-submodule-in-integration-test/80259/2 and
// https://github.com/rust-lang/rust/issues/46379
pub mod common;

use crate::common::nns_delegation_builder;
use crate::common::{
    DelegatedSubnet, HttpEndpointBuilder, UpdateEndpoint, basic_state_manager_mock,
    complete_message_in_latest_state, create_conn_and_send_request, default_get_latest_state,
    default_read_certified_state, get_free_localhost_socket_addr, modify_latest_state,
    query_endpoint,
};
use axum::body::Body;
use bytes::Bytes;
use futures_util::{FutureExt, StreamExt, future::BoxFuture};
use http_body::Frame;
use http_body_util::StreamBody;
use hyper::{Method, Request, StatusCode};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use ic_canonical_state::encoding::types::{Cycles, SubnetMetrics};
use ic_certification_test_utils::{
    Certificate as TestCertificate, CertificateBuilder, CertificateData, serialize_to_cbor,
};
use ic_config::http_handler::Config;
use ic_crypto_temp_crypto::{NodeKeysToGenerate, TempCryptoComponent};
use ic_crypto_tree_hash::{Digest, Label, LabeledTree, MixedHashTree, Path, Witness, flatmap};
use ic_error_types::{ErrorCode, RejectCode, UserError};
use ic_http_endpoints_public::{query, read_state};
use ic_http_endpoints_test_agent::{
    self, APPLICATION_CBOR, Call, CallSubnet, IngressMessage, Query, ReadState,
    wait_for_status_healthy,
};
use ic_interfaces::execution_environment::QueryExecutionError;
use ic_interfaces_mocks::consensus_pool::MockConsensusPoolCache;
use ic_interfaces_registry_mocks::MockRegistryClient;
use ic_interfaces_state_manager::CertifiedStateSnapshot;
use ic_interfaces_state_manager::Labeled;
use ic_interfaces_state_manager_mocks::MockStateManager;
use ic_metrics::MetricsRegistry;
use ic_nns_delegation_manager::{
    DelegationValidationError, DelegationVerificationError, NNSDelegationBuilder,
};
use ic_protobuf::registry::crypto::v1::{
    AlgorithmId as AlgorithmIdProto, PublicKey as PublicKeyProto,
};
use ic_read_state_response_parser::parse_subnet_read_state_response;
use ic_registry_keys::make_crypto_threshold_signing_pubkey_key;
use ic_replicated_state::{
    ReplicatedState,
    metadata_state::testing::{NetworkTopologyTesting, SystemMetadataTesting},
};
use ic_test_utilities_metrics::{HistogramStats, MetricVec, fetch_histogram_vec_stats, metric_vec};
use ic_test_utilities_types::ids::{NODE_1, canister_test_id, subnet_test_id, user_test_id};
use ic_types::{
    CanisterId, CryptoHashOfPartialState, Height, NumBytes, PrincipalId, RegistryVersion,
    artifact::UnvalidatedArtifactMutation,
    consensus::certification::{Certification, CertificationContent},
    crypto::{
        CombinedThresholdSig, CombinedThresholdSigOf, CryptoHash, Signed,
        threshold_sig::{
            ThresholdSigPublicKey,
            ni_dkg::{NiDkgId, NiDkgTag, NiDkgTargetSubnet},
        },
    },
    ingress::WasmResult,
    malicious_flags::MaliciousFlags,
    messages::{
        Blob, Certificate, CertificateDelegation, HttpReadState, HttpReadStateContent,
        HttpRequestEnvelope, RawSignedSenderInfo,
    },
    signature::ThresholdSignature,
    time::current_time,
};
use ic_types::{PlatformVersion, ReplicaVersion};
use prost::Message;
use reqwest::header::CONTENT_TYPE;
use rstest::rstest;
use rustls::{
    ClientConfig, DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use serde_bytes::ByteBuf;
use serde_cbor_2::value::Value as CBOR;
use std::{
    collections::BTreeMap,
    convert::Infallible,
    net::TcpStream,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    net::TcpSocket,
    runtime::Runtime,
    sync::watch,
    time::{Duration, sleep},
};
use tokio_rustls::TlsConnector;

const TEXT_PLAIN: &str = "text/plain; charset=utf-8";

#[test]
fn test_healthy_behind() {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    let guestos_version = ReplicaVersion::try_from("guestos-version-under-test").unwrap();
    let replica_version = ReplicaVersion::try_from("replica-version-under-test").unwrap();

    // We use this atomic to make sure that the health transition is from healthy -> certified_state_behind
    let healthy = Arc::new(AtomicBool::new(false));
    let healthy_c = healthy.clone();
    let mut mock_consensus_cache = MockConsensusPoolCache::new();
    mock_consensus_cache
        .expect_is_replica_behind()
        .returning(move |_| healthy_c.load(Ordering::SeqCst));

    let mut mock_registry_client = MockRegistryClient::new();
    mock_registry_client
        .expect_get_latest_version()
        .return_const(RegistryVersion::from(1));
    mock_registry_client
        .expect_get_value()
        .withf(move |key, version| {
            key == make_crypto_threshold_signing_pubkey_key(subnet_test_id(1)).as_str()
                && version == &RegistryVersion::from(1)
        })
        .return_const({
            let pk = PublicKeyProto {
                algorithm: AlgorithmIdProto::ThresBls12381 as i32,
                key_value: [42; ThresholdSigPublicKey::SIZE].to_vec(),
                version: 0,
                proof_data: None,
                timestamp: Some(42),
            };
            let mut v = Vec::new();
            pk.encode(&mut v).unwrap();
            Ok(Some(v))
        });

    HttpEndpointBuilder::new(rt.handle().clone(), config)
        .with_registry_client(mock_registry_client)
        .with_consensus_cache(mock_consensus_cache)
        .with_platform_version(PlatformVersion {
            guestos_version: guestos_version.clone(),
            replica_version: replica_version.clone(),
        })
        .run();

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
        healthy.store(true, Ordering::SeqCst);

        let url = format!("http://{addr}/api/v2/status");

        let response = reqwest::Client::new()
            .get(url)
            .header(CONTENT_TYPE, APPLICATION_CBOR)
            .send()
            .await
            .unwrap();

        assert_eq!(StatusCode::OK, response.status());

        let response_body = response.bytes().await.unwrap();

        let replica_status = serde_cbor_2::from_slice::<CBOR>(&response_body)
            .expect("Status endpoint is a valid CBOR.");

        let CBOR::Map(replica_status) = replica_status else {
            panic!("Expected a map, got {replica_status:?}");
        };

        let replica_health_status = replica_status
            .get(&CBOR::Text("replica_health_status".to_string()))
            .expect("replica_health_status is present.");

        assert_eq!(
            replica_health_status,
            &CBOR::Text("certified_state_behind".to_string())
        );

        assert_eq!(
            replica_status.get(&CBOR::Text("impl_version".to_string())),
            Some(&CBOR::Text(replica_version.to_string()))
        );
        assert_eq!(
            replica_status.get(&CBOR::Text("guestos_version".to_string())),
            Some(&CBOR::Text(guestos_version.to_string()))
        );
    })
}

// Check spec enforcement for read_state requests. https://internetcomputer.org/docs/current/references/ic-interface-spec#http-read-state
// Paths containing `.../canister_id/..` require the `canister_id` to be the same as the effective canister id
// specified through the url `/api/{v2,v3}/canister/<effective_canister_id>/read_state`. Read state requests that request paths
// with different canister ids should be rejected.
#[rstest]
fn test_unauthorized_controller(
    #[values(read_state::Version::V2, read_state::Version::V3)] version: read_state::Version,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    let canister1: PrincipalId = "223xb-saaaa-aaaaf-arlqa-cai".parse().unwrap();
    let canister2: PrincipalId = "224lq-3aaaa-aaaaf-ase7a-cai".parse().unwrap();

    let path: Path = vec![
        "canister".into(),
        canister2.as_slice().into(),
        "metadata".into(),
        "time".into(),
    ]
    .into();

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();

        let response = ReadState::new(vec![path], canister1, version)
            .read_state(addr)
            .await;

        assert_eq!(StatusCode::BAD_REQUEST, response.status());
        assert_eq!(TEXT_PLAIN, response.headers().get(CONTENT_TYPE).unwrap());
        assert_eq!(
            format!(
                "Effective principal id in URL {canister1} does not match requested principal id: {canister2}."
            ),
            response.text().await.unwrap()
        );
    });
}

// Test that that http endpoint rejects queries with mismatch between canister id an effective canister id.
#[rstest]
fn test_unauthorized_query(
    #[values(query::Version::V2, query::Version::V3)] version: query::Version,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    let canister1 = "223xb-saaaa-aaaaf-arlqa-cai".parse().unwrap();
    let canister2 = "224lq-3aaaa-aaaaf-ase7a-cai".parse().unwrap();

    // Query mock that returns empty Ok("success") response.
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.query_execution.next_request().await.unwrap();
            resp.send_response(Ok((
                Ok(WasmResult::Reply("success".into())),
                current_time(),
            )))
        }
    });

    rt.block_on(async {
        wait_for_status_healthy(&addr)
            .await
            .expect("Service should become healthy");
    });

    // Valid query call with canister_id = effective_canister_id
    rt.block_on(async move {
        let response = Query::new(canister1, canister1, version).query(addr).await;

        assert_eq!(StatusCode::OK, response.status());
    });

    // Invalid query call with canister_id != effective_canister_id
    rt.block_on(async move {
        let response = Query::new(canister1, canister2, version).query(addr).await;

        assert_eq!(StatusCode::BAD_REQUEST, response.status());

        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .expect("Content type is set.");

        assert_eq!(TEXT_PLAIN, content_type);

        assert_eq!(
            format!(
                "Specified canister ID {canister1} does not match effective canister ID in URL {canister2}"
            ),
            response.text().await.unwrap()
        )
    });
}

/// Tests that the HTTP endpoints accepts update calls to the management canister,
/// regardless of the effective canister id.
#[rstest]
fn test_update_call_to_management_canister(
    #[values(Call::V2, Call::V3, Call::V4)] endpoint: Call,
    #[values(PrincipalId::default(), "224lq-3aaaa-aaaaf-ase7a-cai")]
    effective_canister_id: PrincipalId,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        // We set the timeout to 0, such that the replica responds with ACCEPTED instead of OK.
        ingress_message_certificate_timeout_seconds: 0,
        ..Default::default()
    };

    let management_canister = PrincipalId::default();

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    // Ingress filter mock that returns empty Ok(()) response.
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.ingress_filter.next_request().await.unwrap();
            resp.send_response(Ok(Ok(())))
        }
    });

    // Wait for the endpoint to be healthy.
    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
        let message =
            IngressMessage::default().with_canister_id(management_canister, effective_canister_id);
        let response = endpoint.call(addr, message).await;

        assert_eq!(
            StatusCode::ACCEPTED,
            response.status(),
            "Update call to management canister failed."
        );
    });
}

// Test that that http endpoint rejects calls with mismatch between canister id an effective canister id.
#[rstest]
fn test_unauthorized_call(#[values(Call::V2, Call::V3, Call::V4)] endpoint: Call) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        ingress_message_certificate_timeout_seconds: 0,
        listen_addr: addr,
        ..Default::default()
    };

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    let canister1 = "223xb-saaaa-aaaaf-arlqa-cai".parse().unwrap();
    let canister2 = "224lq-3aaaa-aaaaf-ase7a-cai".parse().unwrap();

    // Ingress filter mock that returns empty Ok(()) response.
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.ingress_filter.next_request().await.unwrap();
            resp.send_response(Ok(Ok(())))
        }
    });

    // Wait for the endpoint to be healthy.
    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
    });

    // Valid update call with canister_id = effective_canister_id
    rt.block_on(async move {
        let message = IngressMessage::default().with_canister_id(canister1, canister1);
        let valid_update_call = endpoint.call(addr, message).await;

        assert_eq!(
            StatusCode::ACCEPTED,
            valid_update_call.status(),
            "Valid update with, canister_id = effective_canister_id, failed."
        );
    });

    // Invalid update call with canister_id != effective_canister_id
    rt.block_on(async move {
        let message = IngressMessage::default().with_canister_id(canister1, canister2);
        let invalid_update_call = endpoint.call(addr, message).await;

        assert_eq!(StatusCode::BAD_REQUEST, invalid_update_call.status());

        let content_type = invalid_update_call
            .headers()
            .get(CONTENT_TYPE)
            .expect("Content type is set.");

        assert_eq!(TEXT_PLAIN, content_type);

        assert_eq!(
            format!(
                "Specified canister ID {canister1} does not match effective canister ID in URL {canister2}"
            ),
            invalid_update_call.text().await.unwrap()
        );
    });
}

/// Once no bytes are read for the duration of 'connection_read_timeout_seconds', then
/// the connection is dropped.
#[tokio::test]
async fn test_connection_read_timeout() {
    let rt_handle = tokio::runtime::Handle::current();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        connection_read_timeout_seconds: 2,
        ..Default::default()
    };

    HttpEndpointBuilder::new(rt_handle.clone(), config.clone()).run();

    let (mut request_sender, status_code) = create_conn_and_send_request(addr).await;
    assert!(status_code == StatusCode::OK);

    sleep(Duration::from_secs(
        config.connection_read_timeout_seconds + 1,
    ))
    .await;
    assert!(request_sender.ready().await.err().unwrap().is_closed());
}

/// If the downstream service is stuck return 504.
#[rstest]
fn test_request_timeout(
    #[values(query::Version::V2, query::Version::V3, query::Version::SubnetV3)]
    version: query::Version,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let request_timeout_seconds = 2;
    let config = Config {
        listen_addr: addr,
        request_timeout_seconds,
        ..Default::default()
    };

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.query_execution.next_request().await.unwrap();
            sleep(Duration::from_secs(request_timeout_seconds + 1)).await;
            resp.send_response(Ok((
                Ok(WasmResult::Reply("success".into())),
                current_time(),
            )))
        }
    });

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
        let response = query_endpoint(version, addr).await;
        assert_eq!(StatusCode::GATEWAY_TIMEOUT, response.status());
    });
}

/// Iff a http request body is greater than the configured limit, the endpoints responds with `413`.
#[test]
fn test_payload_too_large() {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        max_request_size_bytes: 2048,
        ..Default::default()
    };

    HttpEndpointBuilder::new(rt.handle().clone(), config.clone()).run();

    let request = |body: Vec<u8>| {
        rt.block_on(async {
            wait_for_status_healthy(&addr).await.unwrap();

            let client = Client::builder(TokioExecutor::new()).build_http();

            let req = Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "http://{}/api/v2/canister/{}/query",
                    addr, "223xb-saaaa-aaaaf-arlqa-cai"
                ))
                .header("Content-Type", "application/cbor")
                .body(Body::from(body))
                .expect("request builder");

            let response = client.request(req).await.unwrap();

            response.status()
        })
    };

    let mut body = vec![0; config.max_request_size_bytes.try_into().unwrap()];
    assert_ne!(StatusCode::PAYLOAD_TOO_LARGE, request(body.clone()));

    body.push(1);
    assert_eq!(StatusCode::PAYLOAD_TOO_LARGE, request(body.clone()));
}

// /// Iff a http request body is slower to arrive than the configured limit, the endpoints responds with `408`.
#[test]
fn test_request_too_slow() {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        request_timeout_seconds: 1,
        ..Default::default()
    };
    HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
        let initial_fut: BoxFuture<'static, Result<Frame<Bytes>, Infallible>> =
            async { Ok(Frame::data(Bytes::from("hello".as_bytes()))) }.boxed();
        let body =
            StreamBody::new(futures::stream::once(initial_fut).chain(futures::stream::pending()));
        let client = Client::builder(TokioExecutor::new()).build_http();

        let req = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{}/api/v2/canister/{}/query",
                addr, "223xb-saaaa-aaaaf-arlqa-cai"
            ))
            .header("Content-Type", "application/cbor")
            .body(body)
            .expect("request builder");

        let response = client.request(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
    })
}

#[rstest]
#[case(UpdateEndpoint::Canister(Call::V2), CBOR::Map(BTreeMap::from([
            (
                CBOR::Text("error_code".to_string()),
                CBOR::Text("IC0204".to_string()),
            ),
            (
                CBOR::Text("reject_message".to_string()),
                CBOR::Text("Test reject message".to_string()),
            ),
            (
                CBOR::Text("reject_code".to_string()),
                CBOR::Integer(RejectCode::SysTransient as i128),
            ),
        ])))]
#[case(UpdateEndpoint::Canister(Call::V3), CBOR::Map(BTreeMap::from([
            (
                CBOR::Text("status".to_string()),
                CBOR::Text("non_replicated_rejection".to_string()),
            ),
            (
                CBOR::Text("error_code".to_string()),
                CBOR::Text("IC0204".to_string()),
            ),
            (
                CBOR::Text("reject_message".to_string()),
                CBOR::Text("Test reject message".to_string()),
            ),
            (
                CBOR::Text("reject_code".to_string()),
                CBOR::Integer(RejectCode::SysTransient as i128),
            ),
        ])))]
#[case(UpdateEndpoint::Canister(Call::V4), CBOR::Map(BTreeMap::from([
    (
        CBOR::Text("status".to_string()),
        CBOR::Text("non_replicated_rejection".to_string()),
    ),
    (
        CBOR::Text("error_code".to_string()),
        CBOR::Text("IC0204".to_string()),
    ),
    (
        CBOR::Text("reject_message".to_string()),
        CBOR::Text("Test reject message".to_string()),
    ),
    (
        CBOR::Text("reject_code".to_string()),
        CBOR::Integer(RejectCode::SysTransient as i128),
    ),
])))]
#[case(UpdateEndpoint::Subnet(CallSubnet::V4(subnet_test_id(1).get())), CBOR::Map(BTreeMap::from([
    (
        CBOR::Text("status".to_string()),
        CBOR::Text("non_replicated_rejection".to_string()),
    ),
    (
        CBOR::Text("error_code".to_string()),
        CBOR::Text("IC0204".to_string()),
    ),
    (
        CBOR::Text("reject_message".to_string()),
        CBOR::Text("Test reject message".to_string()),
    ),
    (
        CBOR::Text("reject_code".to_string()),
        CBOR::Integer(RejectCode::SysTransient as i128),
    ),
])))]
fn test_status_code_when_ingress_filter_fails(
    #[case] endpoint: UpdateEndpoint,
    #[case] expected_response: CBOR,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    // handle the update call
    rt.spawn(async move {
        let request = handlers.ingress_filter.next_request().await;
        let (_, send_response) = request.unwrap();

        let response = UserError::new(ErrorCode::IngressHistoryFull, "Test reject message");
        send_response.send_response(Ok(Err(response)));
    });

    rt.block_on(async move {
        wait_for_status_healthy(&addr).await.unwrap();
        let message = endpoint.default_ingress_message();
        let call_response = endpoint.call(addr, message).await;
        assert_eq!(
            call_response.status(),
            StatusCode::OK,
            "{:?}",
            call_response.text().await.unwrap()
        );

        let response_body = call_response.bytes().await.unwrap();
        let cbor_decoded_body = serde_cbor_2::from_slice::<CBOR>(&response_body)
            .expect("Failed to decode response body.");

        assert_eq!(expected_response, cbor_decoded_body)
    });
}

/// This test verifies that the endpoint can be shutdown gracefully by dropping the runtime.
/// If the shutdown process is not graceful, the test will timeout and fail as dropping the
/// runtime will block until all tasks (including the endpoint) are completed.
#[test]
fn test_graceful_shutdown_of_the_endpoint() {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    rt.block_on(wait_for_status_healthy(&addr)).unwrap();

    let connection_to_endpoint = TcpStream::connect(addr);
    assert!(
        connection_to_endpoint.is_ok(),
        "Connecting to endpoint failed: {connection_to_endpoint:?}."
    );

    // If the shutdown of the endpoint is not "graceful" then the test will timeout
    // because the thread initiating the shutdown blocks until all spawned work has
    // been stopped. This is not ideal.
    // It is unclear if it is possible to set a deadline on the drop operation in order
    // to fail the test instead of timing out.
    drop(rt);

    let connection_to_endpoint = TcpStream::connect(addr);
    assert!(
        connection_to_endpoint.is_err(),
        "Connected to endpoint after shutting down the runtime."
    );
}

/// If a requested path is too long, the endpoint should return early with 404 (NOT FOUND) status code.
#[rstest]
fn test_too_long_paths_are_rejected(
    #[values(read_state::Version::V2, read_state::Version::V3)] version: read_state::Version,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    let long_path: Path = (0..100)
        .map(|i| format!("hallo{i}").into())
        .collect::<Vec<Label>>()
        .into();

    rt.block_on(async move {
        wait_for_status_healthy(&addr).await.unwrap();

        let response = ReadState::new(vec![long_path], PrincipalId::default(), version)
            .read_state(addr)
            .await;

        assert_eq!(StatusCode::NOT_FOUND, response.status());
        assert_eq!(TEXT_PLAIN, response.headers().get(CONTENT_TYPE).unwrap());
        assert_eq!("Invalid path requested.", response.text().await.unwrap());
    });
}

/// This test verifies that the http endpoint returns 503 (SERVICE_UNAVAILABLE) when the
/// per canister certified state is unavailable. I.e. when the
/// [`QueryExecutionService`](ic_interfaces::execution_environment::QueryExecutionService)
/// returns [QueryExecutionError::CertifiedStateUnavailable`].
#[rstest]
fn test_query_endpoint_returns_service_unavailable_on_missing_state(
    #[values(query::Version::V2, query::Version::V3, query::Version::SubnetV3)]
    version: query::Version,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    // Mock the query handler to return CertifiedStateUnavailable.
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.query_execution.next_request().await.unwrap();
            resp.send_response(Err(QueryExecutionError::CertifiedStateUnavailable))
        }
    });

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();

        let response = query_endpoint(version, addr).await;
        let expected_status_code = StatusCode::SERVICE_UNAVAILABLE;

        assert_eq!(expected_status_code, response.status());
    })
}

/// The `query` endpoints reply with `503 SERVICE_UNAVAILABLE` when the query
/// handler reports that the delegation could not be verified against the certified
/// state, i.e. when the
/// [`QueryExecutionService`](ic_interfaces::execution_environment::QueryExecutionService)
/// returns [`QueryExecutionError::DelegationInconsistentWithState`].
#[rstest]
#[case(
    QueryExecutionError::DelegationInconsistentWithState(
        DelegationVerificationError::Inconsistent
    ),
    "This replica's delegation is inconsistent with its state. Please try again."
)]
#[case(
    QueryExecutionError::DelegationInconsistentWithState(DelegationVerificationError::Validation(
        DelegationValidationError::UnexpectedTreeShape("missing public_key leaf".to_string())
    )),
    "This replica has an invalid delegation. Please try again."
)]
fn test_query_endpoint_returns_service_unavailable_on_delegation_mismatch(
    #[values(query::Version::V2, query::Version::V3, query::Version::SubnetV3)]
    version: query::Version,
    #[case] query_execution_error: QueryExecutionError,
    #[case] expected_message: &str,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    // The query execution service reports that the delegation is out of sync with
    // the certified state.
    rt.spawn(async move {
        let (_, resp) = handlers.query_execution.next_request().await.unwrap();
        resp.send_response(Err(query_execution_error));
    });

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();

        let response = query_endpoint(version, addr).await;

        assert_eq!(StatusCode::SERVICE_UNAVAILABLE, response.status());
        assert_eq!(expected_message, response.text().await.unwrap());
    });
}

#[rstest]
fn can_retrieve_subnet_metrics(
    #[values(read_state::Version::V2, read_state::Version::V3)] version: read_state::Version,
) {
    use ic_crypto_tree_hash::MatchPatternPath;

    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        max_request_size_bytes: 2048,
        ..Default::default()
    };

    let subnet_id = subnet_test_id(1);

    let expected_subnet_metrics = SubnetMetrics {
        num_canisters: 100,
        canister_state_bytes: 5 * 1024 * 1024,
        consumed_cycles_total: Cycles {
            low: 40_000_000_000,
            high: Some(0),
        },
        update_transactions_total: 4235,
    };

    let delegation_from_nns = CertificateBuilder::new(CertificateData::SubnetData {
        subnet_id,
        canister_id_ranges: vec![(canister_test_id(0), canister_test_id(10))],
    });

    let subnet_certificate_builder = CertificateBuilder::new(CertificateData::CustomTree(
        LabeledTree::SubTree(flatmap![
            Label::from("subnet") => LabeledTree::SubTree(flatmap![
                Label::from(subnet_id.get_ref().to_vec()) => LabeledTree::SubTree(flatmap![
                    Label::from("metrics") => LabeledTree::Leaf(serialize_to_cbor(&expected_subnet_metrics)),
                ])
            ]),
        ]),
    ));
    let subnet_public_key = subnet_certificate_builder.get_root_public_key();
    let (certificate, root_pk, _cbor) = subnet_certificate_builder
        .with_delegation(delegation_from_nns)
        .build();

    let mock_certified_state = move |certificate: TestCertificate| {
        let hash_tree = certificate.clone().tree();

        let mut state = (**default_get_latest_state().get_ref()).clone();
        DelegatedSubnet::default()
            .with_public_key(subnet_public_key)
            .record_in(&mut state);
        let certification = Certification {
            height: Height::from(1),
            height_witness: Witness::new_for_testing(Digest([0; 32])),
            signed: Signed {
                signature: ThresholdSignature {
                    signer: NiDkgId {
                        start_block_height: Height::from(0),
                        dealer_subnet: subnet_test_id(0),
                        dkg_tag: NiDkgTag::HighThreshold,
                        target_subnet: NiDkgTargetSubnet::Local,
                    },
                    signature: CombinedThresholdSigOf::new(CombinedThresholdSig(
                        certificate.signature().to_vec(),
                    )),
                },
                content: CertificationContent::new(CryptoHashOfPartialState::from(
                    CryptoHash::from(hash_tree.digest().0),
                )),
            },
        };

        (Arc::new(state), hash_tree, certification)
    };

    let mut mock_state_manager = MockStateManager::new();

    let state = Arc::new(default_get_latest_state());

    let state_clone = state.clone();
    mock_state_manager
        .expect_get_latest_state()
        .returning(move || (*state_clone).clone());

    let cloned_certificate = certificate.clone();
    mock_state_manager
        .expect_read_certified_state()
        .returning(move |_| Some(mock_certified_state(cloned_certificate.clone())));

    let state_clone = state.clone();
    mock_state_manager
        .expect_latest_certified_height()
        .returning(move || state_clone.height());

    let cloned_certificate = certificate.clone();
    mock_state_manager
        .expect_get_certified_state_snapshot()
        .returning(move || {
            struct FakeCertifiedStateSnapshot(Arc<ReplicatedState>, MixedHashTree, Certification);

            impl CertifiedStateSnapshot for FakeCertifiedStateSnapshot {
                type State = ReplicatedState;

                fn get_state(&self) -> &ReplicatedState {
                    &self.0
                }

                fn get_height(&self) -> Height {
                    self.2.height
                }

                fn read_certified_state_with_exclusion(
                    &self,
                    _paths: &LabeledTree<()>,
                    _exclusion: Option<&MatchPatternPath>,
                ) -> Option<(MixedHashTree, Certification)> {
                    Some((self.1.clone(), self.2.clone()))
                }
            }

            let (state, hash_tree, certification) = mock_certified_state(certificate.clone());

            Some(Box::new(FakeCertifiedStateSnapshot(
                state,
                hash_tree,
                certification,
            )))
        });

    HttpEndpointBuilder::new(rt.handle().clone(), config)
        .with_state_manager(mock_state_manager)
        .with_delegation_from_nns(
            cloned_certificate
                .delegation()
                .map(|d| CertificateDelegation {
                    subnet_id: d.subnet_id,
                    certificate: d.certificate,
                })
                .expect("Delegation should be present."),
        )
        .run();

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();

        let response = ReadState::new_subnet(
            vec![Path::new(vec![
                Label::from("subnet"),
                ByteBuf::from(subnet_id.get().to_vec()).into(),
                Label::from("metrics"),
            ])],
            subnet_id.get(),
            version,
        )
        .read_state(addr)
        .await;
        assert_eq!(StatusCode::OK, response.status());

        let subnet_metrics = parse_subnet_read_state_response(
            &subnet_id,
            Some(&root_pk),
            serde_cbor_2::from_slice(&response.bytes().await.unwrap()).unwrap(),
        )
        .unwrap();
        assert_eq!(expected_subnet_metrics, subnet_metrics);
    });
}

#[rstest]
fn subnet_metrics_not_supported_via_canister_read_state(
    #[values(read_state::Version::V2, read_state::Version::V3)] version: read_state::Version,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        max_request_size_bytes: 2048,
        ..Default::default()
    };

    HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    let subnet_id = subnet_test_id(1);
    let canister_id: PrincipalId = "223xb-saaaa-aaaaf-arlqa-cai".parse().unwrap();

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();

        let response = ReadState::new(
            vec![Path::new(vec![
                Label::from("subnet"),
                ByteBuf::from(subnet_id.get().to_vec()).into(),
                Label::from("metrics"),
            ])],
            canister_id,
            version,
        )
        .read_state(addr)
        .await;
        assert_eq!(StatusCode::NOT_FOUND, response.status());
    });
}

/// Regression test: all four read_state endpoints (canister/subnet × V2/V3) validate
/// request signatures. A non-anonymous sender without a signature must be rejected.
#[rstest]
fn test_read_state_rejects_missing_signature(
    #[values(read_state::Version::V2, read_state::Version::V3)] version: read_state::Version,
    #[values(read_state::Target::Canister, read_state::Target::Subnet)] target: read_state::Target,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    let ingress_expiry = (current_time() + Duration::from_secs(300)).as_nanos_since_unix_epoch();

    let content = HttpReadStateContent::ReadState {
        read_state: HttpReadState {
            sender: Blob(user_test_id(1).get().into_vec()),
            paths: vec![Path::new(vec![Label::from("time")])],
            nonce: None,
            ingress_expiry,
        },
    };

    let envelope: HttpRequestEnvelope<HttpReadStateContent> = HttpRequestEnvelope {
        content,
        sender_pubkey: None,
        sender_sig: None,
        sender_delegation: None,
    };

    let body = serde_cbor_2::to_vec(&envelope).unwrap();

    let target_segment = match target {
        read_state::Target::Canister => "canister/223xb-saaaa-aaaaf-arlqa-cai".to_string(),
        read_state::Target::Subnet => format!("subnet/{}", subnet_test_id(1)),
    };
    let version_str = match version {
        read_state::Version::V2 => "v2",
        read_state::Version::V3 => "v3",
    };

    rt.block_on(async move {
        wait_for_status_healthy(&addr).await.unwrap();

        let client = Client::builder(TokioExecutor::new()).build_http();
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!(
                "http://{addr}/api/{version_str}/{target_segment}/read_state"
            ))
            .header("Content-Type", "application/cbor")
            .body(Body::from(body))
            .expect("request builder");

        let response = client.request(req).await.unwrap();
        assert_eq!(StatusCode::BAD_REQUEST, response.status());
    });
}

/// Assert that the endpoint accepts HTTP/2 requests.
#[test]
fn test_http_2_requests_are_accepted() {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    let client = reqwest::ClientBuilder::new()
        .http2_prior_knowledge()
        .build()
        .unwrap();

    let response = rt.block_on(async move {
        wait_for_status_healthy(&addr).await.unwrap();

        client
            .get(format!("http://{addr}/api/v2/status"))
            .header("Content-Type", "application/cbor")
            .send()
            .await
            .unwrap()
    });

    assert!(
        response.status().is_success(),
        "Response was not successful: {response:?}."
    );
    assert_eq!(response.version(), reqwest::Version::HTTP_2);
}

/// Assert that the ALPN protocol negotiation works for HTTP2 and HTTP/1.1.
#[rstest]
#[case("h2", vec![b"h3".to_vec(), b"h2".to_vec(), b"http/1.1".to_vec()])]
#[case("h2", vec![b"h2".to_vec(), b"http/1.1".to_vec()])]
#[case("http/1.1", vec![b"http/1.1".to_vec()])]
fn test_http_alpn_header_is_set(
    #[case] expected_alpn_protocol: &str,
    #[case] client_advertised_alpn_protocols: Vec<Vec<u8>>,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    let server_crypto = TempCryptoComponent::builder()
        .with_node_id(NODE_1)
        .with_keys(NodeKeysToGenerate::only_tls_key_and_cert())
        .build();
    HttpEndpointBuilder::new(rt.handle().clone(), config)
        .with_tls_config(server_crypto)
        .run();

    let socket = TcpSocket::new_v4().unwrap();

    #[derive(Debug)]
    struct NoVerify;
    impl ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _end_entity: &CertificateDer,
            _intermediates: &[CertificateDer],
            _server_name: &ServerName,
            _ocsp_response: &[u8],
            _now: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _: &[u8],
            _: &CertificateDer<'_>,
            _: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![SignatureScheme::ED25519]
        }
    }

    let mut accept_any_config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();

    accept_any_config.alpn_protocols = client_advertised_alpn_protocols;

    rt.block_on(async move {
        let stream = socket.connect(addr).await.unwrap();
        let tls_connector = TlsConnector::from(Arc::new(accept_any_config));
        let tls = tls_connector
            .connect("lgtm".try_into().unwrap(), stream)
            .await
            .unwrap();
        let tls_data = tls.into_inner().1;
        let negotiated_alpn_protocol = std::str::from_utf8(
            tls_data
                .alpn_protocol()
                .expect("An ALPN protocol is negotiated."),
        )
        .unwrap();

        assert_eq!(
            negotiated_alpn_protocol, expected_alpn_protocol,
            "Negotiated ALPN protocol is not expected."
        );
    });
}

/// Assert that the endpoint accepts HTTP/1.1 requests.
#[test]
fn test_http_1_requests_are_accepted() {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    let client = reqwest::ClientBuilder::new().http1_only().build().unwrap();

    let response = rt.block_on(async move {
        wait_for_status_healthy(&addr).await.unwrap();

        client
            .get(format!("http://{addr}/api/v2/status"))
            .header("Content-Type", "application/cbor")
            .send()
            .await
            .unwrap()
    });

    assert!(
        response.status().is_success(),
        "Response was not successful: {response:?}."
    );
    assert_eq!(response.version(), reqwest::Version::HTTP_11);
}

/// Test that the sync call endpoints return early without submitting the ingress message to the
/// unvalidated pool if the message is already in the certified state. The endpoint should also
/// return the certificate in the response with a 200 status code.
#[rstest]
fn test_call_handler_returns_early_for_ingress_message_already_in_certified_state(
    #[values(
        UpdateEndpoint::Canister(Call::V3),
        UpdateEndpoint::Canister(Call::V4),
        UpdateEndpoint::Subnet(CallSubnet::V4(subnet_test_id(1).get())),
    )]
    endpoint: UpdateEndpoint,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    let (state_manager, latest_state) = basic_state_manager_mock();
    let message = endpoint.default_ingress_message();
    complete_message_in_latest_state(&latest_state, &message);

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config)
        .with_state_manager(state_manager)
        .run();

    // Mock ingress filter to always accept the message.
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.ingress_filter.next_request().await.unwrap();
            resp.send_response(Ok(Ok(())))
        }
    });

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();

        let response = endpoint.call(addr, message).await;

        assert_eq!(
            StatusCode::OK,
            response.status(),
            "{:?}",
            response.text().await
        );

        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            APPLICATION_CBOR,
        );

        let response_body = response.bytes().await.unwrap();
        let response =
            serde_cbor_2::from_slice::<CBOR>(&response_body).expect("Response is a valid CBOR.");

        let CBOR::Map(response_map) = response else {
            panic!("Expected a map, got {response:?}");
        };

        assert_eq!(
            response_map.get(&CBOR::Text("status".to_string())),
            Some(&CBOR::Text("replied".to_string()))
        );

        let certificate = match response_map.get(&CBOR::Text("certificate".to_string())) {
            Some(CBOR::Bytes(certificate)) => certificate,
            Some(content) => panic!("Expected bytes for Certificate. Got {content:?} instead"),
            _ => panic!("Reply is missing."),
        };

        let _: Certificate = serde_cbor_2::from_slice(certificate).expect("Valid certificate");

        assert!(
            handlers.ingress_rx.is_empty(),
            "No ingress messages should be sent to unvalidated pool."
        );
    });
}

/// Test that the sync call endpoints handle multiple requests with the same ingress message,
/// by returning `202` for subsequent concurrent requests.
#[rstest]
fn test_duplicate_concurrent_requests_return_early(
    #[values(
        UpdateEndpoint::Canister(Call::V3),
        UpdateEndpoint::Canister(Call::V4),
        UpdateEndpoint::Subnet(CallSubnet::V4(subnet_test_id(1).get())),
    )]
    endpoint: UpdateEndpoint,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    let (state_manager, latest_state) = basic_state_manager_mock();

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config)
        .with_state_manager(state_manager)
        .run();
    let message = endpoint.default_ingress_message();

    // Mock ingress filter to always accept the message.
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.ingress_filter.next_request().await.unwrap();
            resp.send_response(Ok(Ok(())))
        }
    });

    let first_request_submitted_to_ingress = Arc::new(tokio::sync::Notify::new());
    let first_request_submitted_to_ingress_clone = first_request_submitted_to_ingress.clone();

    let message_id = message.message_id();
    rt.spawn(async move {
        loop {
            let new_ingress = handlers.ingress_rx.recv().await.unwrap();
            let UnvalidatedArtifactMutation::Insert((sent_message, _)) = new_ingress else {
                panic!("Expected Insert");
            };
            assert_eq!(sent_message.id(), message_id);

            first_request_submitted_to_ingress_clone.notify_one();
        }
    });

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();

        let first_request_join_handle = rt.spawn(endpoint.call(addr, message.clone()));
        first_request_submitted_to_ingress.notified().await;

        let second_request = endpoint.call(addr, message.clone()).await;

        assert_eq!(StatusCode::ACCEPTED, second_request.status());
        assert_eq!(
            second_request.text().await.unwrap(),
            "Duplicate request. Message is already being tracked and executed."
        );

        let message_id = message.message_id();

        // set the ingress to the terminal state in the certified state
        // we can only do that now, otherwise the second call would get OK
        // for a completed request
        let (height, mut state) = {
            let state_and_height = latest_state.lock().unwrap();
            (
                state_and_height.height(),
                (**state_and_height.get_ref()).clone(),
            )
        };
        state.set_ingress_status(
            message_id.clone(),
            message.known_ingress_status(),
            NumBytes::new(4 << 30), // INGRESS_HISTORY_MEMORY_CAPACITY
            |_| {},
        );
        let new_height = Height::new(height.get() + 1);
        *latest_state.lock().unwrap() = Labeled::new(new_height, Arc::new(state));
        handlers
            .terminal_state_ingress_messages
            .try_send((message_id, new_height))
            .unwrap();
        handlers.certified_height_watcher.send(new_height).unwrap();

        let first_request = first_request_join_handle.await.unwrap();

        assert_eq!(
            StatusCode::OK,
            first_request.status(),
            "{:?}",
            first_request.text().await
        );

        let response_body = first_request.bytes().await.unwrap();
        let response =
            serde_cbor_2::from_slice::<CBOR>(&response_body).expect("Response is a valid CBOR.");

        let CBOR::Map(response_map) = response else {
            panic!("Expected a map, got {response:?}");
        };

        assert_eq!(
            response_map.get(&CBOR::Text("status".to_string())),
            Some(&CBOR::Text("replied".to_string()))
        );
    });
}

/// Tests that the endpoint responds with a certificate for ingress messages submitted
/// to the synchronous call.
#[rstest]
/// The message is certified after certified state transition.
#[case(Height::from(0), Some(Height::from(1)), Height::from(1))]
/// The message is already certified.
#[case(Height::from(1), None, Height::from(1))]
#[case(Height::from(1), Some(Height::from(0)), Height::from(1))]
fn test_sync_call_endpoint_responds_with_certificate(
    #[values(
        UpdateEndpoint::Canister(Call::V3),
        UpdateEndpoint::Canister(Call::V4),
        UpdateEndpoint::Subnet(CallSubnet::V4(subnet_test_id(1).get())),
    )]
    endpoint: UpdateEndpoint,
    #[case] initial_certified_height: Height,
    #[case] transitioned_certified_height: Option<Height>,
    #[case] message_finalization_height: Height,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    let (state_manager, latest_state) = basic_state_manager_mock();

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config)
        .with_certified_height(initial_certified_height)
        .with_state_manager(state_manager)
        .run();

    let message = endpoint.default_ingress_message();

    // Mock ingress filter to always accept the message.
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.ingress_filter.next_request().await.unwrap();
            resp.send_response(Ok(Ok(())))
        }
    });

    let message_id = message.message_id();
    let message_clone = message.clone();
    rt.spawn(async move {
        let new_ingress = handlers.ingress_rx.recv().await.unwrap();
        let UnvalidatedArtifactMutation::Insert((sent_message, _)) = new_ingress else {
            panic!("Expected Insert");
        };
        assert_eq!(sent_message.id(), message_clone.message_id());

        // set the ingress to the terminal state in the certified state
        // this is needed since the HTTP handler would return 202 otherwise
        let (_height, mut state) = {
            let state_and_height = latest_state.lock().unwrap();
            (
                state_and_height.height(),
                (**state_and_height.get_ref()).clone(),
            )
        };
        state.set_ingress_status(
            message_clone.message_id(),
            message_clone.known_ingress_status(),
            NumBytes::new(4 << 30), // INGRESS_HISTORY_MEMORY_CAPACITY
            |_| {},
        );
        *latest_state.lock().unwrap() = Labeled::new(message_finalization_height, Arc::new(state));

        handlers
            .terminal_state_ingress_messages
            .try_send((message_id, message_finalization_height))
            .unwrap();

        if let Some(transitioned_certified_height) = transitioned_certified_height {
            handlers
                .certified_height_watcher
                .send(transitioned_certified_height)
                .unwrap();
        }
    });

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
        let response = endpoint.call(addr, message).await;

        assert_eq!(
            StatusCode::OK,
            response.status(),
            "{:?}",
            response.text().await
        );

        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            APPLICATION_CBOR,
        );

        let response_body = response.bytes().await.unwrap();
        let response =
            serde_cbor_2::from_slice::<CBOR>(&response_body).expect("Response is a valid CBOR.");

        let CBOR::Map(response_map) = response else {
            panic!("Expected a map, got {response:?}");
        };

        assert_eq!(
            response_map.get(&CBOR::Text("status".to_string())),
            Some(&CBOR::Text("replied".to_string()))
        );

        let certificate = match response_map.get(&CBOR::Text("certificate".to_string())) {
            Some(CBOR::Bytes(certificate)) => certificate,
            Some(content) => panic!("Expected bytes for Certificate. Got {content:?} instead"),
            _ => panic!("Reply is missing."),
        };

        let _: Certificate = serde_cbor_2::from_slice(certificate).expect("Valid certificate");
    });
}

/// Tests that the sync call endpoints respond with `202 ACCEPTED` for
/// ingress messages that complete execution, but its height never
/// gets certified.
#[rstest]
fn test_synchronous_call_endpoint_no_certification(
    #[values(
        UpdateEndpoint::Canister(Call::V3),
        UpdateEndpoint::Canister(Call::V4),
        UpdateEndpoint::Subnet(CallSubnet::V4(subnet_test_id(1).get())),
    )]
    endpoint: UpdateEndpoint,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ingress_message_certificate_timeout_seconds: 2,
        ..Default::default()
    };

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config)
        .with_certified_height(Height::from(0))
        .run();

    let message = endpoint.default_ingress_message();

    // Mock ingress filter to always accept the message.
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.ingress_filter.next_request().await.unwrap();
            resp.send_response(Ok(Ok(())))
        }
    });

    rt.spawn(async move {
        let new_ingress = handlers.ingress_rx.recv().await.unwrap();
        let UnvalidatedArtifactMutation::Insert((message, _)) = new_ingress else {
            panic!("Expected Insert");
        };
        let message_id = message.id();

        handlers
            .terminal_state_ingress_messages
            .try_send((message_id, Height::from(1)))
            .unwrap();
    });

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
        let response = endpoint.call(addr, message).await;

        assert_eq!(
            StatusCode::ACCEPTED,
            response.status(),
            "{:?}",
            response.text().await
        );
    });
}

/// Tests that the sync call endpoints respond with `202 ACCEPTED` for
/// ingress messages that complete execution and certification
/// but the state reader fails to read the certified state.
#[rstest]
fn test_call_response_when_state_reader_fails(
    #[values(
        UpdateEndpoint::Canister(Call::V3),
        UpdateEndpoint::Canister(Call::V4),
        UpdateEndpoint::Subnet(CallSubnet::V4(subnet_test_id(1).get())),
    )]
    endpoint: UpdateEndpoint,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        max_request_size_bytes: 2048,
        ..Default::default()
    };

    let mut mock_state_manager = MockStateManager::new();

    let state = default_get_latest_state();

    mock_state_manager
        .expect_latest_certified_height()
        .return_const(state.height());

    // The endpoint reads the certified state once to start serving requests...
    mock_state_manager
        .expect_read_certified_state()
        .times(1)
        .returning(move |labeled_tree| default_read_certified_state(labeled_tree, state.clone()));
    // ...but fails to read it afterwards.
    mock_state_manager
        .expect_read_certified_state()
        .returning(|_| None);

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config)
        .with_state_manager(mock_state_manager)
        .run();

    let message = endpoint.default_ingress_message();

    // Mock ingress filter to always accept the message.
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.ingress_filter.next_request().await.unwrap();
            resp.send_response(Ok(Ok(())))
        }
    });

    rt.spawn(async move {
        let new_ingress = handlers.ingress_rx.recv().await.unwrap();
        let UnvalidatedArtifactMutation::Insert((message, _)) = new_ingress else {
            panic!("Expected Insert");
        };
        let message_id = message.id();

        // Execute the ingress and certify it.
        handlers
            .terminal_state_ingress_messages
            .try_send((message_id, Height::from(1)))
            .unwrap();
        handlers
            .certified_height_watcher
            .send(Height::from(1))
            .unwrap();
    });

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
        let response = endpoint.call(addr, message).await;
        let status = response.status();
        let text = response.text().await;
        assert_eq!(StatusCode::ACCEPTED, status, "{:?}", text.unwrap());

        assert_eq!(
            "Certified state is not available. Please try /read_state.",
            text.unwrap()
        )
    });
}

/// Tests that the HTTP endpoint return `INTERNAL_SERVER_ERROR`
/// if the call handler is unable to submit the ingress message to
/// P2P.
#[rstest]
fn test_call_response_when_p2p_not_running(
    #[values(
        UpdateEndpoint::Canister(Call::V2),
        UpdateEndpoint::Canister(Call::V3),
        UpdateEndpoint::Canister(Call::V4),
        UpdateEndpoint::Subnet(CallSubnet::V4(subnet_test_id(1).get())),
    )]
    call_agent: UpdateEndpoint,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        // We set the timeout to 0, to avoid waiting for subscription.
        ingress_message_certificate_timeout_seconds: 0,
        ..Default::default()
    };

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    // Ingress filter mock that returns empty Ok(()) response.
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.ingress_filter.next_request().await.unwrap();
            resp.send_response(Ok(Ok(())))
        }
    });

    // Wait for the endpoint to be healthy.
    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
        // Drop the P2P receiver to simulate P2P not running.
        drop(handlers.ingress_rx);

        let response = call_agent
            .call(addr, call_agent.default_ingress_message())
            .await;

        assert_eq!(
            StatusCode::INTERNAL_SERVER_ERROR,
            response.status(),
            "{:?}",
            response.text().await
        );

        assert_eq!(
            "P2P is not running on this node.",
            response.text().await.unwrap()
        );
    });
}

/// Tests that /api/v4/subnet/../call rejects a request whose URL subnet ID does not match
/// the node's own subnet ID.
#[test]
fn test_call_v4_subnet_wrong_subnet_id() {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ingress_message_certificate_timeout_seconds: 0,
        ..Default::default()
    };

    // HttpEndpointBuilder configures the node with subnet_test_id(1).
    let node_subnet_id = subnet_test_id(1).get();
    let wrong_subnet_id = subnet_test_id(2).get();

    // Ingress filter is never reached; spawn a dummy handler so the loop doesn't hang.
    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config).run();
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.ingress_filter.next_request().await.unwrap();
            resp.send_response(Ok(Ok(())))
        }
    });

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
        let response = CallSubnet::V4(wrong_subnet_id)
            .call(addr, IngressMessage::default())
            .await;

        assert_eq!(StatusCode::BAD_REQUEST, response.status());
        assert_eq!(
            format!(
                "Specified subnet ID {wrong_subnet_id} does not match the subnet ID of this node {node_subnet_id}"
            ),
            response.text().await.unwrap()
        );
    });
}

/// Tests that /api/v4/subnet/../call accepts a request whose URL subnet ID matches
/// the node's own subnet ID.
#[rstest]
#[case::create_canister("create_canister")]
#[case::provisional_create_canister_with_cycles("provisional_create_canister_with_cycles")]
fn test_call_v4_subnet_correct_subnet_id(#[case] method_name: &str) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ingress_message_certificate_timeout_seconds: 0,
        ..Default::default()
    };

    let subnet_id = subnet_test_id(1).get();

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config).run();
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.ingress_filter.next_request().await.unwrap();
            resp.send_response(Ok(Ok(())))
        }
    });

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
        let response = CallSubnet::V4(subnet_id)
            .call(
                addr,
                IngressMessage::default()
                    .with_canister_id(
                        ic_types::CanisterId::ic_00().get(),
                        ic_types::CanisterId::ic_00().get(),
                    )
                    .with_method_name(method_name.to_string()),
            )
            .await;

        assert_eq!(
            StatusCode::ACCEPTED,
            response.status(),
            "{:?}",
            response.text().await
        );
    });
}

/// Tests that /api/v3/subnet/../query rejects a request whose URL subnet ID does not match
/// the node's own subnet ID.
#[test]
fn test_query_v3_subnet_wrong_subnet_id() {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    // HttpEndpointBuilder configures the node with subnet_test_id(1).
    let node_subnet_id = subnet_test_id(1).get();
    let wrong_subnet_id = subnet_test_id(2).get();

    let _handlers = HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
        let response = Query::new_subnet(wrong_subnet_id).query(addr).await;

        assert_eq!(StatusCode::BAD_REQUEST, response.status());
        assert_eq!(
            format!(
                "Specified subnet ID {wrong_subnet_id} does not match the subnet ID of this node {node_subnet_id}"
            ),
            response.text().await.unwrap()
        );
    });
}

/// Tests that /api/v3/subnet/../query accepts a valid list_canisters query to the management
/// canister when the URL subnet ID matches the node's own subnet ID.
#[test]
fn test_query_v3_subnet_correct_subnet_id() {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    let subnet_id = subnet_test_id(1).get();

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config).run();
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.query_execution.next_request().await.unwrap();
            resp.send_response(Ok((Ok(WasmResult::Reply(vec![])), current_time())))
        }
    });

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
        let response = Query::new_subnet(subnet_id).query(addr).await;

        assert_eq!(
            StatusCode::OK,
            response.status(),
            "{:?}",
            response.text().await
        );
    });
}

/// Tests that /api/v3/subnet/../query rejects calls to non-management canisters (even with
/// method "list_canisters") and calls to IC_00 methods other than "list_canisters".
#[rstest]
#[case::wrong_canister_id(canister_test_id(1).get(), "list_canisters")]
#[case::wrong_method_name(CanisterId::ic_00().get(), "install_code")]
fn test_query_v3_subnet_wrong_canister_or_method(
    #[case] canister_id: PrincipalId,
    #[case] method_name: &str,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    let subnet_id = subnet_test_id(1).get();

    let _handlers = HttpEndpointBuilder::new(rt.handle().clone(), config).run();

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
        let response = Query::new_subnet(subnet_id)
            .with_canister_id(canister_id)
            .with_method_name(method_name.to_string())
            .query(addr)
            .await;

        assert_eq!(StatusCode::BAD_REQUEST, response.status());
        let body = response.text().await.unwrap();
        assert_eq!(
            body,
            format!(
                "Subnet query endpoint only accepts queries to the management canister ({}) 'list_canisters' method, got canister_id={} method_name='{}'",
                CanisterId::ic_00(),
                CanisterId::unchecked_from_principal(canister_id),
                method_name,
            )
        );
    });
}

/// Tests that /api/v4/subnet/../call rejects calls to non-management canisters (even with
/// method "create_canister") and calls to IC_00 methods other than "create_canister" or
/// "provisional_create_canister_with_cycles".
#[rstest]
#[case::wrong_canister_id(canister_test_id(1).get(), "create_canister")]
#[case::wrong_method_name(CanisterId::ic_00().get(), "install_code")]
fn test_call_v4_subnet_wrong_canister_or_method(
    #[case] canister_id: PrincipalId,
    #[case] method_name: &str,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ingress_message_certificate_timeout_seconds: 0,
        ..Default::default()
    };

    let subnet_id = subnet_test_id(1).get();

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config).run();
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.ingress_filter.next_request().await.unwrap();
            resp.send_response(Ok(Ok(())))
        }
    });

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
        let response = CallSubnet::V4(subnet_id)
            .call(
                addr,
                IngressMessage::default()
                    .with_canister_id(canister_id, canister_id)
                    .with_method_name(method_name.to_string()),
            )
            .await;

        assert_eq!(StatusCode::BAD_REQUEST, response.status());
        let body = response.text().await.unwrap();
        assert_eq!(
            body,
            format!(
                "Subnet call endpoint only accepts canister creation calls to the management canister ({}), got canister_id={} method_name='{}'",
                CanisterId::ic_00(),
                CanisterId::unchecked_from_principal(canister_id),
                method_name,
            )
        );
    });
}

const VALIDATED_SENDER_INFO_SIZE_METRIC: &str = "replica_http_validated_sender_info_size_bytes";
const SENDER_INFO_SIZE: usize = 42;

fn sender_info() -> RawSignedSenderInfo {
    RawSignedSenderInfo {
        info: Blob(vec![1; SENDER_INFO_SIZE]),
        signer: Blob(canister_test_id(42).get().into_vec()),
        sig: Blob(vec![2; 3]),
    }
}

/// Returns the stats of the histogram of validated `sender_info` sizes, by request type.
fn validated_sender_info_size_stats(metrics: &MetricsRegistry) -> MetricVec<HistogramStats> {
    fetch_histogram_vec_stats(metrics, VALIDATED_SENDER_INFO_SIZE_METRIC)
}

/// Returns the expected stats of the histogram of validated `sender_info` sizes:
/// a single observation of `SENDER_INFO_SIZE` with the given request type, if `observed`.
fn expected_validated_sender_info_size_stats(
    request_type: &str,
    observed: bool,
) -> MetricVec<HistogramStats> {
    if observed {
        metric_vec(&[(
            &[("request_type", request_type)],
            HistogramStats {
                count: 1,
                sum: SENDER_INFO_SIZE as f64,
            },
        )])
    } else {
        MetricVec::new()
    }
}

fn malicious_flags(disable_ingress_validation: bool) -> MaliciousFlags {
    MaliciousFlags {
        maliciously_disable_ingress_validation: disable_ingress_validation,
        ..Default::default()
    }
}

/// Tests that the size of the `info` blob of `sender_info` is observed (under
/// `request_type="call"`) only for update calls that passed validation.
///
/// A valid `sender_info` requires canister signatures, so ingress validation is
/// disabled (via malicious flags) to let a request with `sender_info` pass validation.
#[rstest]
#[case::no_sender_info(false, false, StatusCode::ACCEPTED, false)]
#[case::rejected_sender_info(true, false, StatusCode::BAD_REQUEST, false)]
#[case::validated_sender_info(true, true, StatusCode::ACCEPTED, true)]
fn test_call_validated_sender_info_size_metric(
    #[case] with_sender_info: bool,
    #[case] disable_ingress_validation: bool,
    #[case] expected_status: StatusCode,
    #[case] expect_observed: bool,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config)
        .with_malicious_flags(malicious_flags(disable_ingress_validation))
        .run();
    let metrics = handlers.metrics.clone();
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.ingress_filter.next_request().await.unwrap();
            resp.send_response(Ok(Ok(())))
        }
    });

    let mut message = IngressMessage::default();
    if with_sender_info {
        message = message.with_sender_info(sender_info());
    }

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
        let response = Call::V2.call(addr, message).await;

        assert_eq!(
            expected_status,
            response.status(),
            "{:?}",
            response.text().await
        );
    });

    assert_eq!(
        validated_sender_info_size_stats(&metrics),
        expected_validated_sender_info_size_stats("call", expect_observed)
    );
}

/// Tests that the size of the `info` blob of `sender_info` is observed (under
/// `request_type="query"`) only for queries that passed validation.
///
/// A valid `sender_info` requires canister signatures, so ingress validation is
/// disabled (via malicious flags) to let a request with `sender_info` pass validation.
#[rstest]
#[case::no_sender_info(false, false, StatusCode::OK, false)]
#[case::rejected_sender_info(true, false, StatusCode::BAD_REQUEST, false)]
#[case::validated_sender_info(true, true, StatusCode::OK, true)]
fn test_query_validated_sender_info_size_metric(
    #[case] with_sender_info: bool,
    #[case] disable_ingress_validation: bool,
    #[case] expected_status: StatusCode,
    #[case] expect_observed: bool,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config)
        .with_malicious_flags(malicious_flags(disable_ingress_validation))
        .run();
    let metrics = handlers.metrics.clone();
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.query_execution.next_request().await.unwrap();
            resp.send_response(Ok((Ok(WasmResult::Reply(vec![])), current_time())))
        }
    });

    let mut query = Query::new(
        PrincipalId::default(),
        PrincipalId::default(),
        query::Version::V2,
    );
    if with_sender_info {
        query = query.with_sender_info(sender_info());
    }

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();
        let response = query.query(addr).await;

        assert_eq!(
            expected_status,
            response.status(),
            "{:?}",
            response.text().await
        );
    });

    assert_eq!(
        validated_sender_info_size_stats(&metrics),
        expected_validated_sender_info_size_stats("query", expect_observed)
    );
}

// ---------------------------------------------------------------------------
// NNS delegation vs. certified state: the `call` and `read_state` endpoints must not
// serve a certificate whose NNS delegation does not match the certified state which
// the certificate is built from, as the client could not verify the certificate.
// Instead, the `read_state` endpoints reply with `503 SERVICE_UNAVAILABLE`, while the
// sync call endpoints, for which the message was already submitted, reply with
// `202 ACCEPTED` so that the client polls the status of the message. The two drift
// apart e.g. around subnet splits and canister migrations, until the replica fetches
// a new delegation from the NNS.
// ---------------------------------------------------------------------------

/// What changes about the subnet under test, so that the NNS delegation and the
/// certified state disagree.
#[derive(Clone, Copy, Debug)]
enum DelegationDrift {
    /// The threshold public key of the subnet changes, as e.g. on a subnet split.
    SubnetPublicKey,
    /// The canister which the requests target, `canister_test_id(0)`, is migrated to
    /// another subnet.
    CanisterMigration,
}

/// Which of the NNS delegation and the certified state reflects the change first.
#[derive(Clone, Copy, Debug)]
enum DriftingSide {
    /// The endpoint receives a new NNS delegation, while its certified state does not
    /// reflect the change yet.
    NnsDelegation,
    /// The certified state changes, while the endpoint still serves the previous NNS
    /// delegation.
    CertifiedState,
}

/// A threshold public key different from the one of the subnet under test.
fn fresh_threshold_public_key() -> ThresholdSigPublicKey {
    // Reuse the randomly generated root key of a throw-away certificate builder.
    CertificateBuilder::new(CertificateData::CustomTree(LabeledTree::Leaf(vec![])))
        .get_root_public_key()
}

/// Makes the NNS delegation served by an endpoint and the endpoint's certified state,
/// which both start as the default [`DelegatedSubnet`], disagree according to `drift`,
/// by changing `side`.
fn drift_delegation_from_certified_state(
    drift: DelegationDrift,
    side: DriftingSide,
    nns_delegation_watcher: &watch::Sender<Option<Arc<NNSDelegationBuilder>>>,
    latest_state: &Mutex<Labeled<Arc<ReplicatedState>>>,
) {
    let drifted_subnet = match drift {
        DelegationDrift::SubnetPublicKey => {
            DelegatedSubnet::default().with_public_key(fresh_threshold_public_key())
        }
        DelegationDrift::CanisterMigration => {
            DelegatedSubnet::default().with_canister_migrated(canister_test_id(0))
        }
    };

    match side {
        DriftingSide::NnsDelegation => {
            nns_delegation_watcher
                .send(Some(nns_delegation_builder(
                    drifted_subnet.nns_delegation(),
                )))
                .expect("The NNS delegation receiver should be alive.");
        }
        DriftingSide::CertifiedState => {
            modify_latest_state(latest_state, |state| drifted_subnet.record_in(state))
        }
    }
}

/// Removes the subnet under test from the network topology of the certified state, so that the
/// NNS delegation cannot be verified against it at all (as opposed to being found inconsistent
/// with it).
fn forget_subnet_in_certified_state(latest_state: &Mutex<Labeled<Arc<ReplicatedState>>>) {
    modify_latest_state(latest_state, |state| {
        state.metadata.modify_network_topology(|topology| {
            topology.subnets_mut().remove(&subnet_test_id(1));
        });
    });
}

/// The `read_state` endpoints answer a request while the NNS delegation matches the certified
/// state, but reply with `503 SERVICE_UNAVAILABLE` once the two drift apart in a way which the
/// endpoint verifies.
#[rstest]
fn test_read_state_endpoint_becomes_unavailable_when_delegation_drifts_from_state(
    #[values(read_state::Version::V2, read_state::Version::V3)] version: read_state::Version,
    #[values(read_state::Target::Canister, read_state::Target::Subnet)] target: read_state::Target,
    #[values(DelegationDrift::SubnetPublicKey, DelegationDrift::CanisterMigration)]
    drift: DelegationDrift,
    #[values(DriftingSide::NnsDelegation, DriftingSide::CertifiedState)] side: DriftingSide,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    let (state_manager, latest_state) = basic_state_manager_mock();

    let handlers = HttpEndpointBuilder::new(rt.handle().clone(), config)
        .with_state_manager(state_manager)
        .with_delegation_from_nns(DelegatedSubnet::default().nns_delegation())
        .run();

    let read_state_request = || {
        let paths = vec![Path::from(Label::from("time"))];
        match target {
            read_state::Target::Canister => {
                ReadState::new(paths, canister_test_id(0).get(), version)
            }
            read_state::Target::Subnet => {
                ReadState::new_subnet(paths, subnet_test_id(1).get(), version)
            }
        }
        .read_state(addr)
    };

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();

        // While the delegation matches the certified state, the request succeeds.
        let response = read_state_request().await;
        assert_eq!(
            StatusCode::OK,
            response.status(),
            "{:?}",
            response.text().await
        );

        drift_delegation_from_certified_state(
            drift,
            side,
            &handlers.nns_delegation_watcher,
            &latest_state,
        );

        let response = read_state_request().await;
        match (target, drift) {
            // The subnet endpoints do not verify the canister ranges, so the request still
            // succeeds.
            (read_state::Target::Subnet, DelegationDrift::CanisterMigration) => {
                assert_eq!(
                    StatusCode::OK,
                    response.status(),
                    "{:?}",
                    response.text().await
                );
            }
            // The same request now fails, because the delegation no longer matches.
            _ => {
                assert_eq!(StatusCode::SERVICE_UNAVAILABLE, response.status());
                assert_eq!(
                    "This replica's delegation is inconsistent with its state. Please try again.",
                    response.text().await.unwrap(),
                );
            }
        }
    });
}

/// The sync call endpoints serve the certificate of a message while the NNS delegation
/// matches the certified state, but reply with `202 ACCEPTED` once the two drift apart in a
/// way which the endpoint verifies.
#[rstest]
fn test_sync_call_endpoint_replies_accepted_when_delegation_drifts_from_state(
    #[values(
        UpdateEndpoint::Canister(Call::V3),
        UpdateEndpoint::Canister(Call::V4),
        UpdateEndpoint::Subnet(CallSubnet::V4(subnet_test_id(1).get())),
    )]
    endpoint: UpdateEndpoint,
    #[values(DelegationDrift::SubnetPublicKey, DelegationDrift::CanisterMigration)]
    drift: DelegationDrift,
    #[values(DriftingSide::NnsDelegation, DriftingSide::CertifiedState)] side: DriftingSide,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    // The message already completed, so the endpoint serves its certificate right away.
    let (state_manager, latest_state) = basic_state_manager_mock();
    let message = endpoint.default_ingress_message();
    complete_message_in_latest_state(&latest_state, &message);

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config)
        .with_state_manager(state_manager)
        .with_delegation_from_nns(DelegatedSubnet::default().nns_delegation())
        .run();

    // Mock ingress filter to always accept the message.
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.ingress_filter.next_request().await.unwrap();
            resp.send_response(Ok(Ok(())))
        }
    });

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();

        // While the delegation matches the certified state, the certificate is served.
        let response = endpoint.call(addr, message.clone()).await;
        assert_eq!(
            StatusCode::OK,
            response.status(),
            "{:?}",
            response.text().await
        );

        drift_delegation_from_certified_state(
            drift,
            side,
            &handlers.nns_delegation_watcher,
            &latest_state,
        );

        let response = endpoint.call(addr, message).await;
        match (endpoint, drift) {
            // The subnet endpoints do not verify the canister ranges, so the request still
            // succeeds.
            (UpdateEndpoint::Subnet(_), DelegationDrift::CanisterMigration) => {
                assert_eq!(
                    StatusCode::OK,
                    response.status(),
                    "{:?}",
                    response.text().await
                );
            }
            // The certificate is no longer served, because the delegation no longer matches.
            _ => {
                assert_eq!(StatusCode::ACCEPTED, response.status());
                assert_eq!(
                    "This replica's delegation is inconsistent with its certified state. Please try /read_state.",
                    response.text().await.unwrap(),
                );
            }
        }
    });
}

/// The sync call endpoints verify the NNS delegation only when they serve a certificate,
/// i.e. when the certified state contains the status of the message. A delegation which does
/// not match the certified state does not prevent the message from being submitted, and once
/// the message's status is certified, the endpoint replies with `202 ACCEPTED` instead of
/// serving the certificate.
#[rstest]
#[case::status_not_certified(
    false,
    "Certified state does not contain request status. Please try /read_state."
)]
#[case::status_certified(
    true,
    "This replica's delegation is inconsistent with its certified state. Please try /read_state."
)]
fn test_sync_call_endpoint_verifies_delegation_only_when_serving_certificate(
    #[values(
        UpdateEndpoint::Canister(Call::V3),
        UpdateEndpoint::Canister(Call::V4),
        UpdateEndpoint::Subnet(CallSubnet::V4(subnet_test_id(1).get())),
    )]
    endpoint: UpdateEndpoint,
    #[case] is_status_certified: bool,
    #[case] expected_text: &str,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    let (state_manager, latest_state) = basic_state_manager_mock();

    // The endpoint serves a delegation certifying another public key than the certified state.
    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config)
        .with_state_manager(state_manager)
        .with_delegation_from_nns(
            DelegatedSubnet::default()
                .with_public_key(fresh_threshold_public_key())
                .nns_delegation(),
        )
        .run();

    let message = endpoint.default_ingress_message();

    // Mock ingress filter to always accept the message.
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.ingress_filter.next_request().await.unwrap();
            resp.send_response(Ok(Ok(())))
        }
    });

    // Once submitted, the message completes execution and gets certified.
    let message_clone = message.clone();
    rt.spawn(async move {
        let new_ingress = handlers.ingress_rx.recv().await.unwrap();
        let UnvalidatedArtifactMutation::Insert((sent_message, _)) = new_ingress else {
            panic!("Expected Insert");
        };
        assert_eq!(sent_message.id(), message_clone.message_id());

        if is_status_certified {
            complete_message_in_latest_state(&latest_state, &message_clone);
        }
        handlers
            .terminal_state_ingress_messages
            .try_send((sent_message.id(), Height::from(1)))
            .unwrap();
        handlers
            .certified_height_watcher
            .send(Height::from(1))
            .unwrap();
    });

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();

        let response = endpoint.call(addr, message).await;
        assert_eq!(StatusCode::ACCEPTED, response.status());
        assert_eq!(expected_text, response.text().await.unwrap());
    });
}

/// The `read_state` endpoints reply with `503 SERVICE_UNAVAILABLE` when the NNS delegation
/// cannot be verified against the certified state at all, here because the latter does not know
/// the subnet under test.
#[rstest]
fn test_read_state_endpoint_becomes_unavailable_when_delegation_cannot_be_verified(
    #[values(read_state::Version::V2, read_state::Version::V3)] version: read_state::Version,
    #[values(read_state::Target::Canister, read_state::Target::Subnet)] target: read_state::Target,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    let (state_manager, latest_state) = basic_state_manager_mock();
    forget_subnet_in_certified_state(&latest_state);

    let _handlers = HttpEndpointBuilder::new(rt.handle().clone(), config)
        .with_state_manager(state_manager)
        .with_delegation_from_nns(DelegatedSubnet::default().nns_delegation())
        .run();

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();

        let paths = vec![Path::from(Label::from("time"))];
        let response = match target {
            read_state::Target::Canister => {
                ReadState::new(paths, canister_test_id(0).get(), version)
            }
            read_state::Target::Subnet => {
                ReadState::new_subnet(paths, subnet_test_id(1).get(), version)
            }
        }
        .read_state(addr)
        .await;

        assert_eq!(StatusCode::SERVICE_UNAVAILABLE, response.status());
        assert_eq!(
            "This replica has an invalid delegation. Please try again.",
            response.text().await.unwrap(),
        );
    });
}

/// The sync call endpoints reply with `202 ACCEPTED` instead of serving the certificate of a
/// message when the NNS delegation cannot be verified against the certified state at all, here
/// because the latter does not know the subnet under test.
#[rstest]
fn test_sync_call_endpoint_replies_accepted_when_delegation_cannot_be_verified(
    #[values(
        UpdateEndpoint::Canister(Call::V3),
        UpdateEndpoint::Canister(Call::V4),
        UpdateEndpoint::Subnet(CallSubnet::V4(subnet_test_id(1).get())),
    )]
    endpoint: UpdateEndpoint,
) {
    let rt = Runtime::new().unwrap();
    let addr = get_free_localhost_socket_addr();
    let config = Config {
        listen_addr: addr,
        ..Default::default()
    };

    // The message already completed, so the endpoint would serve its certificate right away.
    let (state_manager, latest_state) = basic_state_manager_mock();
    let message = endpoint.default_ingress_message();
    complete_message_in_latest_state(&latest_state, &message);
    forget_subnet_in_certified_state(&latest_state);

    let mut handlers = HttpEndpointBuilder::new(rt.handle().clone(), config)
        .with_state_manager(state_manager)
        .with_delegation_from_nns(DelegatedSubnet::default().nns_delegation())
        .run();

    // Mock ingress filter to always accept the message.
    rt.spawn(async move {
        loop {
            let (_, resp) = handlers.ingress_filter.next_request().await.unwrap();
            resp.send_response(Ok(Ok(())))
        }
    });

    rt.block_on(async {
        wait_for_status_healthy(&addr).await.unwrap();

        let response = endpoint.call(addr, message).await;
        assert_eq!(StatusCode::ACCEPTED, response.status());
        assert_eq!(
            "This replica has an invalid delegation. Please try /read_state.",
            response.text().await.unwrap(),
        );
    });
}
