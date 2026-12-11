#![allow(clippy::disallowed_types)]
/// This module contains the core state of the PocketIc server.
/// Axum handlers operate on a global state of type ApiState, whose
/// interface guarantees consistency and determinism.
use crate::pocket_ic::{
    AdvanceTimeAndTick, ApiResponse, EffectivePrincipal, PocketIc, ProcessCanisterHttpInternal,
    SetCertifiedTime,
};
use crate::{InstanceId, OpId, Operation};
use async_trait::async_trait;
use axum::{
    Router,
    extract::{Request as AxumRequest, State},
    response::{IntoResponse, Response},
    routing::get,
};
use axum_server::Handle;
use axum_server::tls_rustls::RustlsConfig;
use base64::prelude::*;
use clap::Parser;
use fqdn::fqdn;
use futures::future::Shared;
use http::{
    Method, StatusCode,
    header::{
        ACCEPT_RANGES, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, COOKIE, DNT,
        IF_MODIFIED_SINCE, IF_NONE_MATCH, RANGE, USER_AGENT,
    },
};
use ic_gateway::ic_bn_lib::http::{
    client::{Client, ClientOptions},
    server::conn::ConnInfo,
};
use ic_gateway::{
    Cli, ProvidesCustomDomains,
    ic_bn_lib::{
        custom_domains::LocalFileProvider,
        dns::resolvers::Resolver,
        health::HealthManager,
        http::{
            headers::{X_IC_CANISTER_ID, X_REQUEST_ID, X_REQUESTED_WITH},
            proxy::proxy,
        },
        ic_agent::agent::route_provider::RoundRobinRouteProvider,
    },
    routing::domain::CustomDomainStorage,
    setup_router,
};
use ic_types::{CanisterId, NodeId, PrincipalId, SubnetId, canister_http::CanisterHttpRequestId};
use itertools::Itertools;
use pocket_ic::RejectResponse;
use pocket_ic::common::rest::{
    AutoProgressConfig, CanisterHttpRequest, HttpGatewayBackend, HttpGatewayConfig,
    HttpGatewayDetails, HttpGatewayInfo, InstanceHttpGatewayConfig, Topology,
};
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    sync::atomic::AtomicU64,
    time::{Duration, SystemTime},
};
use tokio::{
    sync::mpsc::Receiver,
    sync::mpsc::error::TryRecvError,
    sync::{Mutex, Notify, OwnedSemaphorePermit, RwLock, Semaphore, mpsc, oneshot},
    task::{JoinHandle, JoinSet, spawn, spawn_blocking},
    time::{self, sleep},
};
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;
use tower_http::cors::{Any, CorsLayer};
use tracing::{debug, error, trace};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::reload;

// The maximum wait time for a computation to finish synchronously.
pub(crate) const DEFAULT_SYNC_WAIT_DURATION: Duration = Duration::from_secs(10);

// The timeout for executing an operation in auto progress mode.
const AUTO_PROGRESS_OPERATION_TIMEOUT: Duration = Duration::from_secs(10);
// The minimum delay between consecutive attempts to run an operation in auto progress mode.
const MIN_OPERATION_DELAY: Duration = Duration::from_millis(100);
// The minimum delay between consecutive attempts to read the graph in auto progress mode.
const READ_GRAPH_DELAY: Duration = Duration::from_millis(100);

// Produced by the HTTP gateway upon HTTP errors from the backend.
const UPSTREAM_ERROR: &str = "error: upstream_error";

pub const STATE_LABEL_HASH_SIZE: usize = 16;

/// Uniquely identifies a state.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Default)]
pub struct StateLabel(pub [u8; STATE_LABEL_HASH_SIZE]);

impl StateLabel {
    pub fn new(seed: u64) -> Self {
        let mut seq_no: u128 = seed.into();
        seq_no <<= 64;
        Self(seq_no.to_le_bytes())
    }

    pub fn bump(&mut self) {
        let mut seq_no: u128 = u128::from_le_bytes(self.0);
        seq_no += 1;
        self.0 = seq_no.to_le_bytes();
    }
}

// The only error condition is if the vector has the wrong size.
pub struct InvalidSize;

impl std::fmt::Debug for StateLabel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StateLabel(")?;
        self.0.iter().try_for_each(|b| write!(f, "{b:02X}"))?;
        write!(f, ")")
    }
}

impl std::convert::TryFrom<Vec<u8>> for StateLabel {
    // The input vector having the wrong size is the only possible error condition.
    type Error = InvalidSize;

    fn try_from(v: Vec<u8>) -> Result<StateLabel, InvalidSize> {
        if v.len() != STATE_LABEL_HASH_SIZE {
            return Err(InvalidSize);
        }

        let mut res = StateLabel::default();
        res.0[0..STATE_LABEL_HASH_SIZE].clone_from_slice(v.as_slice());
        Ok(res)
    }
}

struct ProgressThread {
    handle: JoinHandle<()>,
    sender: mpsc::Sender<()>,
}

struct Instance {
    progress_thread: Option<ProgressThread>,
    state: InstanceState,
    // An operation is executed on the instance while holding the only permit of this semaphore.
    // Queued operations (see `ApiState::update_instances_queued`) wait for the permit
    // in the order in which they arrive; other operations only try to acquire the permit.
    turn: Arc<Semaphore>,
    // Notified whenever an operation submitting an ingress message completes
    // so that the auto progress loop (without an artificial delay) executes its next round right away.
    ingress_submitted: Arc<Notify>,
}

impl Instance {
    fn new(pocket_ic: PocketIc) -> Self {
        Self {
            progress_thread: None,
            state: InstanceState::Available(pocket_ic),
            turn: Arc::new(Semaphore::new(1)),
            ingress_submitted: Arc::new(Notify::new()),
        }
    }
}

struct HttpGateway {
    details: HttpGatewayDetails,
    shutdown_handle: Handle<SocketAddr>,
}

impl HttpGateway {
    fn new(details: HttpGatewayDetails, shutdown_handle: Handle<SocketAddr>) -> Self {
        Self {
            details,
            shutdown_handle,
        }
    }
}

impl Drop for HttpGateway {
    fn drop(&mut self) {
        self.shutdown_handle.shutdown();
    }
}

#[derive(Default)]
struct Graph(HashMap<(StateLabel, OpId), (StateLabel, OpOut)>);

impl Graph {
    fn store_result(
        &mut self,
        old_state_label: StateLabel,
        op_id: OpId,
        result: (StateLabel, OpOut),
    ) {
        self.0.insert((old_state_label, op_id), result);
    }

    fn read_result(&self, old_state_label: StateLabel, op_id: OpId) -> Option<(StateLabel, OpOut)> {
        self.0.get(&(old_state_label, op_id)).cloned()
    }

    fn prune_result(&mut self, state_label: StateLabel, op_id: OpId) -> Option<()> {
        self.0.remove(&(state_label, op_id)).map(|_| ())
    }
}

/// The state of the PocketIC API.
pub struct ApiState {
    // impl note: If locks are acquired on both fields, acquire first on `instances` and then on `graph`.
    instances: Arc<RwLock<Vec<Mutex<Instance>>>>,
    graph: Arc<RwLock<Graph>>,
    seed: AtomicU64,
    // PocketIC server port
    port: Option<u16>,
    // HTTP gateway infos (`None` = stopped)
    http_gateways: Arc<RwLock<Vec<Option<HttpGateway>>>>,
}

#[derive(Default)]
pub struct PocketIcApiStateBuilder {
    initial_instances: Vec<PocketIc>,
    port: Option<u16>,
}

impl PocketIcApiStateBuilder {
    pub fn new() -> Self {
        Default::default()
    }

    pub fn with_port(self, port: u16) -> Self {
        Self {
            port: Some(port),
            ..self
        }
    }

    /// Will make the given instance available in the initial state.
    pub fn add_initial_instance(mut self, instance: PocketIc) -> Self {
        self.initial_instances.push(instance);
        self
    }

    pub fn build(self) -> Arc<ApiState> {
        let instances: Vec<_> = self
            .initial_instances
            .into_iter()
            .map(|instance| Mutex::new(Instance::new(instance)))
            .collect();
        let instances = Arc::new(RwLock::new(instances));

        Arc::new(ApiState {
            instances,
            graph: Arc::new(RwLock::new(Graph::default())),
            seed: AtomicU64::new(0),
            port: self.port,
            http_gateways: Arc::new(RwLock::new(Vec::new())),
        })
    }
}

#[derive(Clone)]
pub enum OpOut {
    NoOutput,
    Time(u64),
    CanisterResult(Result<Vec<u8>, RejectResponse>),
    CanisterId(CanisterId),
    Controllers(Vec<PrincipalId>),
    Cycles(u128),
    Bytes(Vec<u8>),
    StableMemBytes(Vec<u8>),
    MaybeSubnetId(Option<SubnetId>),
    Error(PocketIcError),
    RawResponse(Shared<ApiResponse>),
    MessageId((EffectivePrincipal, Vec<u8>)),
    Topology(Topology),
    CanisterHttp(Vec<CanisterHttpRequest>),
    CanisterSnapshotId(Vec<u8>),
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Debug, Deserialize, Serialize)]
pub enum PocketIcError {
    CanisterNotFound(CanisterId),
    CanisterIsEmpty(CanisterId),
    BadIngressMessage(String),
    SubnetNotFound(candid::Principal),
    CanisterRequestRoutingError(String),
    SubnetRequestRoutingError(String),
    InvalidCanisterHttpRequestId((SubnetId, CanisterHttpRequestId)),
    InvalidMockCanisterHttpResponses((usize, usize)),
    NotAFlexibleCanisterHttpRequest((SubnetId, CanisterHttpRequestId)),
    TooManyMockCanisterHttpResponses((usize, usize)),
    InvalidRejectCode(u64),
    CanisterHttpRejectMessageTooLong((usize, usize)),
    SettingTimeIntoPast((u64, u64)),
    Forbidden(String),
    BlockmakerNotFound(NodeId),
    BlockmakerContainedInFailed(NodeId),
    InvalidCanisterSnapshotDirectory(String),
    CanisterSnapshotError(String),
}

impl std::fmt::Debug for OpOut {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpOut::NoOutput => write!(f, "NoOutput"),
            OpOut::Time(x) => write!(f, "Time({x})"),
            OpOut::Topology(t) => write!(f, "Topology({t:?})"),
            OpOut::CanisterId(cid) => write!(f, "CanisterId({cid})"),
            OpOut::Controllers(controllers) => write!(
                f,
                "Controllers({})",
                controllers.iter().map(|c| c.to_string()).join(",")
            ),
            OpOut::Cycles(x) => write!(f, "Cycles({x})"),
            OpOut::CanisterResult(Ok(x)) => write!(f, "CanisterResult: Ok({x:?})"),
            OpOut::CanisterResult(Err(x)) => write!(f, "CanisterResult: Err({x})"),
            OpOut::Error(PocketIcError::CanisterNotFound(cid)) => {
                write!(f, "CanisterNotFound({cid})")
            }
            OpOut::Error(PocketIcError::CanisterIsEmpty(cid)) => {
                write!(f, "CanisterIsEmpty({cid})")
            }
            OpOut::Error(PocketIcError::BadIngressMessage(msg)) => {
                write!(f, "BadIngressMessage({msg})")
            }
            OpOut::Error(PocketIcError::SubnetNotFound(sid)) => {
                write!(f, "SubnetNotFound({sid})")
            }
            OpOut::Error(PocketIcError::BlockmakerNotFound(nid)) => {
                write!(f, "BlockmakerNotFound({nid})")
            }
            OpOut::Error(PocketIcError::BlockmakerContainedInFailed(nid)) => {
                write!(f, "BlockmakerContainedInFailed({nid})")
            }
            OpOut::Error(PocketIcError::CanisterRequestRoutingError(msg)) => {
                write!(f, "CanisterRequestRoutingError({msg:?})")
            }
            OpOut::Error(PocketIcError::SubnetRequestRoutingError(msg)) => {
                write!(f, "SubnetRequestRoutingError({msg:?})")
            }
            OpOut::Error(PocketIcError::InvalidCanisterHttpRequestId((
                subnet_id,
                canister_http_request_id,
            ))) => {
                write!(
                    f,
                    "InvalidCanisterHttpRequestId({subnet_id},{canister_http_request_id:?})"
                )
            }
            OpOut::Error(PocketIcError::InvalidMockCanisterHttpResponses((actual, expected))) => {
                write!(
                    f,
                    "InvalidMockCanisterHttpResponses(actual={actual},expected={expected})"
                )
            }
            OpOut::Error(PocketIcError::NotAFlexibleCanisterHttpRequest((
                subnet_id,
                canister_http_request_id,
            ))) => {
                write!(
                    f,
                    "NotAFlexibleCanisterHttpRequest({subnet_id},{canister_http_request_id:?})"
                )
            }
            OpOut::Error(PocketIcError::TooManyMockCanisterHttpResponses((actual, max))) => {
                write!(
                    f,
                    "TooManyMockCanisterHttpResponses(actual={actual},max={max})"
                )
            }
            OpOut::Error(PocketIcError::InvalidRejectCode(code)) => {
                write!(f, "InvalidRejectCode({code})")
            }
            OpOut::Error(PocketIcError::CanisterHttpRejectMessageTooLong((actual, max))) => {
                write!(
                    f,
                    "CanisterHttpRejectMessageTooLong(actual={actual},max={max})"
                )
            }
            OpOut::Error(PocketIcError::SettingTimeIntoPast((current, set))) => {
                write!(f, "SettingTimeIntoPast(current={current},set={set})")
            }
            OpOut::Error(PocketIcError::Forbidden(msg)) => {
                write!(f, "Forbidden({msg})")
            }
            OpOut::Error(PocketIcError::InvalidCanisterSnapshotDirectory(msg)) => {
                write!(f, "InvalidSnapshotDirectory({msg})")
            }
            OpOut::Error(PocketIcError::CanisterSnapshotError(msg)) => {
                write!(f, "CanisterSnapshotError({msg})")
            }
            OpOut::Bytes(bytes) => write!(f, "Bytes({})", BASE64_STANDARD.encode(bytes)),
            OpOut::StableMemBytes(bytes) => {
                write!(f, "StableMemory({})", BASE64_STANDARD.encode(bytes))
            }
            OpOut::MaybeSubnetId(Some(subnet_id)) => write!(f, "SubnetId({subnet_id})"),
            OpOut::MaybeSubnetId(None) => write!(f, "NoSubnetId"),
            OpOut::RawResponse(fut) => {
                write!(
                    f,
                    "ApiResp({:?})",
                    fut.peek().map(|(status, headers, bytes)| format!(
                        "{}:{:?}:{}",
                        status,
                        headers,
                        BASE64_STANDARD.encode(bytes)
                    ))
                )
            }
            OpOut::MessageId((effective_principal, message_id)) => {
                write!(
                    f,
                    "MessageId({:?},{})",
                    effective_principal,
                    hex::encode(message_id)
                )
            }
            OpOut::CanisterHttp(canister_http_reqeusts) => {
                write!(f, "CanisterHttp({canister_http_reqeusts:?})")
            }
            OpOut::CanisterSnapshotId(snapshot_id) => {
                write!(f, "CanisterSnapshotId({})", hex::encode(snapshot_id))
            }
        }
    }
}

/// The PocketIcApiState has a vector with elements of InstanceState.
/// When an operation is bound to an instance, the corresponding element in the
/// vector is replaced by a Busy variant which contains information about the
/// computation that is currently running. Afterwards, the instance is put back as
/// Available.
#[allow(clippy::large_enum_variant)]
pub enum InstanceState {
    Busy {
        state_label: StateLabel,
        op_id: OpId,
    },
    Available(PocketIc),
    Deleted,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UpdateError {
    message: String,
}

pub type UpdateResult = std::result::Result<UpdateReply, UpdateError>;

/// An operation bound to an instance can be dispatched, which updates the instance.
/// If the instance is already busy with an operation, the initial state and that operation
/// are returned.
/// If the result can be read from a cache, or if the computation is a fast read, an Output is
/// returned directly.
/// If the computation can be run and takes longer, a Started variant is returned, containing the
/// requested op and the initial state.
#[derive(Debug)]
pub enum UpdateReply {
    /// The requested instance is busy executing another update.
    Busy {
        state_label: StateLabel,
        op_id: OpId,
    },
    /// The requested instance is busy executing this current update.
    Started {
        state_label: StateLabel,
        op_id: OpId,
    },
    // This request is either cached or quickly executable, so we return
    // the output immediately.
    Output(OpOut),
}

impl UpdateReply {
    pub fn get_in_progress(&self) -> Option<(StateLabel, OpId)> {
        match self {
            Self::Busy { state_label, op_id } => Some((state_label.clone(), op_id.clone())),
            Self::Started { state_label, op_id } => Some((state_label.clone(), op_id.clone())),
            _ => None,
        }
    }
}

/// This trait lets us put a mock of the pocket_ic into the PocketIcApiState.
pub trait HasStateLabel {
    fn get_state_label(&self) -> StateLabel;
}

fn received_stop_signal(rx: &mut Receiver<()>) -> bool {
    match rx.try_recv() {
        Ok(_) | Err(TryRecvError::Disconnected) => true,
        Err(TryRecvError::Empty) => false,
    }
}

// ADAPTED from ic-gateway

const MINUTE: Duration = Duration::from_secs(60);

fn layer(methods: &[Method]) -> CorsLayer {
    CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(methods.to_vec())
        .expose_headers([
            ACCEPT_RANGES,
            CONTENT_LENGTH,
            CONTENT_RANGE,
            X_REQUEST_ID,
            X_IC_CANISTER_ID,
        ])
        .allow_headers([
            USER_AGENT,
            DNT,
            IF_NONE_MATCH,
            IF_MODIFIED_SINCE,
            CACHE_CONTROL,
            CONTENT_TYPE,
            RANGE,
            COOKIE,
            X_REQUESTED_WITH,
            X_IC_CANISTER_ID,
        ])
        .max_age(10 * MINUTE)
}

#[derive(Clone)]
struct ErrorCause(String);

impl IntoResponse for ErrorCause {
    fn into_response(self) -> Response {
        (StatusCode::SERVICE_UNAVAILABLE, self.0).into_response()
    }
}

#[derive(Debug)]
struct ReqwestClient(reqwest::Client);

impl ReqwestClient {
    pub fn new(client: reqwest::Client) -> Self {
        Self(client)
    }
}

#[async_trait]
impl Client for ReqwestClient {
    async fn execute(&self, req: reqwest::Request) -> Result<reqwest::Response, reqwest::Error> {
        self.0.execute(req).await
    }
}

// END ADAPTED from ic-gateway

impl ApiState {
    // Helper function for auto progress mode.
    // Executes an operation to completion and returns its `OpOut`
    // or `None` if the auto progress mode received a stop signal.
    async fn execute_operation(
        instances: Arc<RwLock<Vec<Mutex<Instance>>>>,
        graph: Arc<RwLock<Graph>>,
        instance_id: InstanceId,
        op: impl Operation + Send + Sync + 'static,
        rx: &mut Receiver<()>,
    ) -> Option<OpOut> {
        // The auto progress loop waits for its turn like the operations of other clients
        // and stops waiting if it receives a stop signal.
        let reply = Self::update_instances_queued(
            instances,
            graph.clone(),
            Arc::new(op),
            instance_id,
            Some(AUTO_PROGRESS_OPERATION_TIMEOUT),
            rx.recv(),
        )
        .await?;
        // It is safe to unwrap as there can only be an error if the instance does not exist
        // and there cannot be a progress thread for a non-existing instance (progress threads
        // are stopped before an instance is deleted).
        match reply.unwrap() {
            UpdateReply::Started { state_label, op_id } => loop {
                sleep(READ_GRAPH_DELAY).await;
                if let Some((_, op_out)) =
                    Self::read_result(graph.clone(), state_label.clone(), op_id.clone()).await
                {
                    Self::prune_result(graph.clone(), state_label.clone(), op_id.clone()).await;
                    break Some(op_out);
                }
                if received_stop_signal(rx) {
                    break None;
                }
            },
            UpdateReply::Busy { .. } => {
                unreachable!("A queued operation never finds the instance busy.")
            }
            UpdateReply::Output(op_out) => Some(op_out),
        }
    }

    async fn read_result(
        graph: Arc<RwLock<Graph>>,
        state_label: StateLabel,
        op_id: OpId,
    ) -> Option<(StateLabel, OpOut)> {
        let graph_guard = graph.read().await;
        graph_guard.read_result(state_label, op_id)
    }

    /// For polling:
    /// The client lib dispatches a long running operation and gets a Started {state_label, op_id}.
    /// It then polls on that via this state tree api function.
    pub async fn read_graph(
        &self,
        state_label: StateLabel,
        op_id: OpId,
    ) -> Option<(StateLabel, OpOut)> {
        Self::read_result(self.graph.clone(), state_label, op_id).await
    }

    async fn prune_result(
        graph: Arc<RwLock<Graph>>,
        state_label: StateLabel,
        op_id: OpId,
    ) -> Option<()> {
        let mut graph_guard = graph.write().await;
        graph_guard.prune_result(state_label, op_id)
    }

    /// After polling:
    /// The client lib dispatches a long running operation and gets a Started {state_label, op_id}.
    /// It then polls on that via this state tree api function.
    /// Finally, it prunes the result to release memory on the server.
    pub async fn prune_graph(&self, state_label: StateLabel, op_id: OpId) -> Option<()> {
        Self::prune_result(self.graph.clone(), state_label, op_id).await
    }

    pub async fn add_instance<F>(
        &self,
        create_instance: F,
        auto_progress: Option<AutoProgressConfig>,
        instance_http_gateway_config: Option<InstanceHttpGatewayConfig>,
    ) -> Result<(InstanceId, Topology, Option<HttpGatewayInfo>), String>
    where
        F: FnOnce(u64, Option<u16>) -> Result<PocketIc, String> + std::marker::Send + 'static,
    {
        let seed = self.seed.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let listener = if let Some(ref instance_http_gateway_config) = instance_http_gateway_config
        {
            Some(self.create_http_gateway_listener(
                instance_http_gateway_config.ip_addr.clone(),
                instance_http_gateway_config.port,
            )?)
        } else {
            None
        };
        let gateway_port = listener
            .as_ref()
            .map(|listener| listener.local_addr().unwrap().port());
        // create the instance using `spawn_blocking` before acquiring a lock
        let instance = tokio::task::spawn_blocking(move || create_instance(seed, gateway_port))
            .await
            .expect("Failed to create PocketIC instance")?;
        let topology = instance.topology();
        let mut instances = self.instances.write().await;
        let instance_id = instances.len();
        instances.push(Mutex::new(Instance::new(instance)));
        drop(instances);
        if let Some(config) = auto_progress {
            // safe to unwrap here because the instance is fresh and thus auto progress
            // cannot be enabled already
            self.auto_progress(instance_id, config.artificial_delay_ms)
                .await
                .unwrap();
        }
        let http_gateway_info =
            if let Some(instance_http_gateway_config) = instance_http_gateway_config {
                let http_gateway_config = HttpGatewayConfig {
                    ip_addr: instance_http_gateway_config.ip_addr,
                    port: instance_http_gateway_config.port,
                    forward_to: HttpGatewayBackend::PocketIcInstance(instance_id),
                    domains: instance_http_gateway_config.domains,
                    https_config: instance_http_gateway_config.https_config,
                    domain_custom_provider_local_file: instance_http_gateway_config
                        .domain_custom_provider_local_file,
                };
                let res = self
                    .create_http_gateway(http_gateway_config, listener.unwrap())
                    .await;
                match res {
                    Ok(http_gateway_info) => Some(http_gateway_info),
                    Err(e) => {
                        self.delete_instance(instance_id).await;
                        return Err(e);
                    }
                }
            } else {
                None
            };
        Ok((instance_id, topology, http_gateway_info))
    }

    pub async fn delete_instance(&self, instance_id: InstanceId) {
        // stop all HTTP gateways for the instance
        // to release their resources
        // (since such HTTP gateways won't work once the instance is deleted)
        let mut http_gateways = self.http_gateways.write().await;
        for maybe_http_gateway in http_gateways.iter_mut() {
            if let Some(http_gateway) = maybe_http_gateway
                && http_gateway.details.forward_to
                    == HttpGatewayBackend::PocketIcInstance(instance_id)
            {
                *maybe_http_gateway = None;
            }
        }
        // release the lock on HTTP gateways before acquiring a lock on instances
        // to prevent deadlocks
        drop(http_gateways);

        // stop progress on the instance
        // so that the instance is not permanently busy
        // and can be actually deleted
        self.stop_progress(instance_id).await;

        // finally, delete the instance
        loop {
            let instances = self.instances.read().await;
            let mut instance = instances[instance_id].lock().await;
            match &instance.state {
                InstanceState::Available(_) => {
                    let _ = std::mem::replace(&mut instance.state, InstanceState::Deleted);
                    break;
                }
                InstanceState::Deleted => {
                    break;
                }
                InstanceState::Busy { .. } => {}
            }
            // release locks before sleeping so that the instance can actually finish
            // its computation while we're sleeping
            drop(instance);
            drop(instances);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    pub async fn delete_all_instances(arc_self: Arc<ApiState>) {
        let mut tasks = JoinSet::new();
        let instances = arc_self.instances.read().await;
        let num_instances = instances.len();
        drop(instances);
        for instance_id in 0..num_instances {
            let arc_self_clone = arc_self.clone();
            tasks.spawn(async move { arc_self_clone.delete_instance(instance_id).await });
        }
        tasks.join_all().await;
    }

    pub(crate) fn create_http_gateway_listener(
        &self,
        ip_addr: Option<String>,
        port: Option<u16>,
    ) -> Result<std::net::TcpListener, String> {
        let ip_addr = ip_addr.clone().unwrap_or("127.0.0.1".to_string());
        let port = port.unwrap_or_default();
        let addr = format!("{ip_addr}:{port}");
        std::net::TcpListener::bind(&addr)
            .map_err(|e| format!("Failed to bind to address {addr}: {e}"))
    }

    pub(crate) async fn create_http_gateway(
        &self,
        http_gateway_config: HttpGatewayConfig,
        listener: std::net::TcpListener,
    ) -> Result<HttpGatewayInfo, String> {
        async fn proxy_handler(
            State((replica_url, client)): State<(String, Arc<dyn Client>)>,
            request: AxumRequest,
        ) -> Result<Response, ErrorCause> {
            let url = format!(
                "{}{}",
                replica_url,
                request
                    .uri()
                    .path_and_query()
                    .map(|p| p.as_str())
                    .unwrap_or_default()
            );
            proxy(Url::parse(&url).unwrap(), request, &client)
                .await
                .map_err(|_| ErrorCause(UPSTREAM_ERROR.to_string()))
        }

        let https_config = if let Some(ref https_config) = http_gateway_config.https_config {
            Some(
                RustlsConfig::from_pem_file(
                    PathBuf::from(https_config.cert_path.clone()),
                    PathBuf::from(https_config.key_path.clone()),
                )
                .await
                .map_err(|e| format!("TLS config could not be created: {e}"))?,
            )
        } else {
            None
        };

        let pocket_ic_server_port = self.port.unwrap();
        let replica_url = match http_gateway_config.forward_to {
            HttpGatewayBackend::Replica(ref replica_url) => replica_url.clone(),
            HttpGatewayBackend::PocketIcInstance(instance_id) => {
                format!("http://127.0.0.1:{pocket_ic_server_port}/instances/{instance_id}/")
            }
        };
        let agent = ic_agent::Agent::builder()
            .with_url(replica_url.clone())
            .build()
            .unwrap();
        agent
            .fetch_root_key()
            .await
            .map_err(|e| format!("{UPSTREAM_ERROR} ({e})"))?;

        let handle = Handle::new();
        let axum_handle = handle.clone();
        let domain_custom_provider_local_file = http_gateway_config
            .domain_custom_provider_local_file
            .clone();
        let raw_domains = http_gateway_config.domains.clone();
        spawn(async move {
            let router = {
                let mut args = vec!["".to_string()];
                if raw_domains.is_none() {
                    args.push("--domain-skip-authority-validation".to_string());
                }
                let domains: Vec<_> = raw_domains
                    .clone()
                    .unwrap_or(vec!["localhost".to_string()])
                    .iter()
                    .map(|d| fqdn!(d))
                    .collect();
                for d in &domains {
                    args.push("--domain".to_string());
                    args.push(d.to_string());
                }
                if !domains.contains(&fqdn!("127.0.0.1")) {
                    args.push("--domain".to_string());
                    args.push("127.0.0.1".to_string());
                }
                args.push("--domain-canister-id-from-query-params".to_string());
                args.push("--domain-canister-id-from-referer".to_string());
                let custom_domain_providers: Vec<Arc<dyn ProvidesCustomDomains>> =
                    domain_custom_provider_local_file
                        .map(|path| {
                            Arc::new(LocalFileProvider::new(path.into(), 0, None))
                                as Arc<dyn ProvidesCustomDomains>
                        })
                        .into_iter()
                        .collect();
                args.push("--domain-custom-provider-poll-interval".to_string());
                args.push("1s".to_string());
                args.push("--ic-unsafe-root-key-fetch".to_string());
                // hickory >= 0.26.2 fails lookups on (false) DNSSEC-bogus
                // answers, see hickory-dns#3963.
                // TODO: remove this once we upgrade to a hickory-dns that includes
                // https://github.com/hickory-dns/hickory-dns/pull/4062.
                args.push("--dns-dnssec-disabled".to_string());
                let cli = Cli::parse_from(args);

                let resolver = Resolver::new((&cli.dns).into()).unwrap();

                let http_client_opts: ClientOptions = (&cli.http_client).into();
                let http_client = Arc::new(
                    ic_gateway::ic_bn_lib::http::ReqwestClient::new(
                        http_client_opts.clone(),
                        Some(resolver.clone()),
                    )
                    .unwrap(),
                );
                let http_client_hyper = Arc::new(ic_gateway::ic_bn_lib::http::HyperClient::new(
                    http_client_opts,
                    resolver,
                ));

                let route_provider =
                    RoundRobinRouteProvider::new(vec![replica_url.clone()]).unwrap();

                let mut tasks = ic_gateway::ic_bn_lib::tasks::TaskManager::new();

                let (_, reload_handle) = reload::Layer::new(EnvFilter::new("warn"));
                let health_manager = Arc::new(HealthManager::default());
                let registry = ic_gateway::ic_bn_lib::prometheus::Registry::new();
                let custom_domain_storage =
                    Arc::new(CustomDomainStorage::new(custom_domain_providers, &registry));
                tasks.add_interval(
                    "custom_domain_storage",
                    custom_domain_storage.clone(),
                    cli.domain.domain_custom_provider_poll_interval,
                );
                let ic_gateway_router = setup_router(
                    &cli,
                    custom_domain_storage,
                    reload_handle,
                    &mut tasks,
                    health_manager,
                    http_client,
                    http_client_hyper,
                    Arc::new(route_provider),
                    &registry,
                    CancellationToken::new(),
                    None,
                    None,
                    None,
                    None,
                )
                .await
                .unwrap();

                tasks.start();

                let backend_client = Arc::new(ReqwestClient::new(reqwest::Client::new()));
                let cors_get = layer(&[Method::HEAD, Method::GET]);
                Router::new()
                    .nest(
                        "/_",
                        Router::new()
                            .route("/dashboard", get(proxy_handler).layer(cors_get.clone()))
                            .route("/topology", get(proxy_handler).layer(cors_get.clone()))
                            .with_state((
                                format!("{}/_", replica_url.trim_end_matches('/')),
                                backend_client,
                            )),
                    )
                    .fallback(|mut request: AxumRequest| async move {
                        let conn_info = ConnInfo::default();
                        request.extensions_mut().insert(Arc::new(conn_info));
                        ic_gateway_router.oneshot(request).await
                    })
                    .into_make_service()
            };

            match https_config {
                Some(config) => {
                    axum_server::from_tcp_rustls(listener, config)
                        .unwrap()
                        .handle(axum_handle)
                        .serve(router)
                        .await
                        .unwrap();
                }
                None => {
                    axum_server::from_tcp(listener)
                        .unwrap()
                        .handle(axum_handle)
                        .serve(router)
                        .await
                        .unwrap();
                }
            }

            debug!("Terminating HTTP gateway.");
        });

        // Wait until the HTTP gateway starts listening.
        let real_port = loop {
            if let Some(socket_addr) = handle.listening().await {
                break socket_addr.port();
            }
            sleep(Duration::from_millis(20)).await;
        };

        let mut http_gateways = self.http_gateways.write().await;
        let instance_id = http_gateways.len();
        let http_gateway_details = HttpGatewayDetails {
            instance_id,
            port: real_port,
            forward_to: http_gateway_config.forward_to.clone(),
            domains: http_gateway_config.domains.clone(),
            https_config: http_gateway_config.https_config.clone(),
        };
        let shutdown_handle = handle.clone();
        let http_gateway = HttpGateway::new(http_gateway_details, shutdown_handle);
        http_gateways.push(Some(http_gateway));
        drop(http_gateways);

        Ok(HttpGatewayInfo {
            instance_id,
            port: real_port,
        })
    }

    pub async fn stop_http_gateway(&self, instance_id: InstanceId) {
        let mut http_gateways = self.http_gateways.write().await;
        if instance_id < http_gateways.len() {
            http_gateways[instance_id] = None;
        }
    }

    pub async fn stop_all_http_gateways(&self) {
        let mut http_gateways = self.http_gateways.write().await;
        for i in 0..http_gateways.len() {
            http_gateways[i] = None;
        }
    }

    pub async fn auto_progress(
        &self,
        instance_id: InstanceId,
        artificial_delay_ms: Option<u64>,
    ) -> Result<(), String> {
        let artificial_delay = Duration::from_millis(artificial_delay_ms.unwrap_or_default());
        let instances_clone = self.instances.clone();
        let graph = self.graph.clone();
        let instances = self.instances.read().await;
        let mut instance = instances[instance_id].lock().await;
        if instance.progress_thread.is_none() {
            let (tx, mut rx) = mpsc::channel::<()>(1);
            // Without an artificial delay, a round is executed as soon as an ingress message
            // has been submitted instead of after the (idle) delay between rounds.
            let ingress_submitted = artificial_delay
                .is_zero()
                .then(|| instance.ingress_submitted.clone());
            // Used to signal that the certified time has been set for the first time
            // so that this function only returns after that happened.
            let (certified_time_tx, certified_time_rx) = oneshot::channel::<()>();
            let handle = spawn(async move {
                let mut now = SystemTime::now();
                let time = ic_types::Time::from_nanos_since_unix_epoch(
                    now.duration_since(SystemTime::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_nanos() as u64,
                );
                let op = SetCertifiedTime { time };
                if Self::execute_operation(
                    instances_clone.clone(),
                    graph.clone(),
                    instance_id,
                    op,
                    &mut rx,
                )
                .await
                .is_some()
                {
                    // The receiver is dropped if the `auto_progress` future was cancelled
                    // (e.g., because the client disconnected) and thus we ignore the result.
                    let _ = certified_time_tx.send(());
                    debug!("Starting auto progress for instance {}.", instance_id);
                    loop {
                        let old = std::mem::replace(&mut now, SystemTime::now());
                        let op = AdvanceTimeAndTick(now.duration_since(old).unwrap_or_default());
                        if Self::execute_operation(
                            instances_clone.clone(),
                            graph.clone(),
                            instance_id,
                            op,
                            &mut rx,
                        )
                        .await
                        .is_none()
                        {
                            break;
                        }
                        let op = ProcessCanisterHttpInternal;
                        if Self::execute_operation(
                            instances_clone.clone(),
                            graph.clone(),
                            instance_id,
                            op,
                            &mut rx,
                        )
                        .await
                        .is_none()
                        {
                            break;
                        }
                        let sleep_duration = std::cmp::max(artificial_delay, MIN_OPERATION_DELAY);
                        match &ingress_submitted {
                            Some(ingress_submitted) => {
                                tokio::select! {
                                    _ = sleep(sleep_duration) => {}
                                    _ = ingress_submitted.notified() => {}
                                }
                            }
                            None => sleep(sleep_duration).await,
                        }
                        if received_stop_signal(&mut rx) {
                            break;
                        }
                    }
                    debug!("Stopping auto progress for instance {}.", instance_id);
                }
            });
            instance.progress_thread = Some(ProgressThread { handle, sender: tx });
            // Drop the locks so that the progress thread can execute its first operation
            // setting the certified time.
            drop(instance);
            drop(instances);
            // Wait until the certified time has been set for the first time.
            // The sender is dropped without sending if the progress thread stopped
            // before setting the certified time and thus we ignore the result.
            let _ = certified_time_rx.await;
            Ok(())
        } else {
            Err("Auto progress mode has already been enabled.".to_string())
        }
    }

    pub async fn get_auto_progress(&self, instance_id: InstanceId) -> bool {
        let instances = self.instances.read().await;
        let instance = instances[instance_id].lock().await;
        instance.progress_thread.is_some()
    }

    pub async fn stop_progress(&self, instance_id: InstanceId) {
        let instances = self.instances.read().await;
        let mut instance = instances[instance_id].lock().await;
        let progress_thread = instance.progress_thread.take();
        // drop locks otherwise we might end up with a deadlock
        drop(instance);
        drop(instances);
        if let Some(t) = progress_thread {
            t.sender.send(()).await.unwrap();
            t.handle.await.unwrap();
        }
    }

    pub async fn list_instance_states(&self) -> Vec<String> {
        let instances = self.instances.read().await;
        let mut res = vec![];

        for instance in &*instances {
            let instance = &*instance.lock().await;
            match &instance.state {
                InstanceState::Busy { state_label, op_id } => {
                    res.push(format!("Busy({state_label:?}, {op_id:?})"))
                }
                InstanceState::Available(_) => res.push("Available".to_string()),
                InstanceState::Deleted => res.push("Deleted".to_string()),
            }
        }
        res
    }

    pub async fn list_http_gateways(&self) -> Vec<HttpGatewayDetails> {
        self.http_gateways
            .read()
            .await
            .iter()
            .filter_map(|gateway| gateway.as_ref().map(|g| g.details.clone()))
            .collect()
    }

    /// An operation bound to an instance (a Computation) can update the PocketIC state.
    ///
    /// * If the instance is busy executing an operation, the call returns [UpdateReply::Busy]
    ///   immediately. In that case, the state label and operation id contained in the result
    ///   indicate that the instance is busy with a previous operation.
    ///
    /// * If the instance is available and the computation exceeds a (short) timeout,
    ///   [UpdateReply::Started] is returned.
    ///
    /// * If the computation finished within the timeout or no timeout is provided,
    ///   [UpdateReply::Output] is returned containing the result.
    ///
    /// Operations are _not_ queued by this function. Thus, if the instance is busy with an existing operation,
    /// the client has to retry until the operation is done. Operations for which the client
    /// might be unable to retry are queued by [Self::update_with_timeout_queued] instead.
    pub async fn update_with_timeout<O>(
        &self,
        op: Arc<O>,
        instance_id: InstanceId,
        sync_wait_time: Option<Duration>,
    ) -> UpdateResult
    where
        O: Operation + Send + Sync + 'static,
    {
        Self::update_instances_with_timeout(
            self.instances.clone(),
            self.graph.clone(),
            op,
            instance_id,
            sync_wait_time,
            None,
        )
        .await
    }

    /// Same as [Self::update_with_timeout] except that, if the instance is busy,
    /// the operation waits for its turn instead of returning [UpdateReply::Busy].
    /// Operations waiting for their turn are executed in the order in which they arrived
    /// (operations that are not queued, see [Self::update_with_timeout], find the instance busy
    /// while queued operations are waiting for their turn).
    ///
    /// Returns `None` if `abort` completes before the operation starts.
    pub async fn update_with_timeout_queued<O>(
        &self,
        op: Arc<O>,
        instance_id: InstanceId,
        sync_wait_time: Option<Duration>,
        abort: impl Future,
    ) -> Option<UpdateResult>
    where
        O: Operation + Send + Sync + 'static,
    {
        Self::update_instances_queued(
            self.instances.clone(),
            self.graph.clone(),
            op,
            instance_id,
            sync_wait_time,
            abort,
        )
        .await
    }

    async fn update_instances_queued<O>(
        instances: Arc<RwLock<Vec<Mutex<Instance>>>>,
        graph: Arc<RwLock<Graph>>,
        op: Arc<O>,
        instance_id: InstanceId,
        sync_wait_time: Option<Duration>,
        abort: impl Future,
    ) -> Option<UpdateResult>
    where
        O: Operation + Send + Sync + 'static,
    {
        let turn = {
            let instances_locked = instances.read().await;
            let Some(instance_mutex) = instances_locked.get(instance_id) else {
                return Some(Err(UpdateError {
                    message: "Instance not found".to_string(),
                }));
            };
            instance_mutex.lock().await.turn.clone()
        };
        let permit = tokio::select! {
            permit = turn.acquire_owned() => permit.expect("The semaphore of an instance is never closed."),
            _ = abort => return None,
        };
        Some(
            Self::update_instances_with_timeout(
                instances,
                graph,
                op,
                instance_id,
                sync_wait_time,
                Some(permit),
            )
            .await,
        )
    }

    /// Acquires the turn on the instance without waiting for queued operations:
    /// returns [UpdateReply::Busy] (as an error) if the instance is busy or queued operations
    /// are waiting for their turn.
    async fn try_acquire_turn(
        instances: &RwLock<Vec<Mutex<Instance>>>,
        instance_id: InstanceId,
    ) -> Result<OwnedSemaphorePermit, UpdateResult> {
        loop {
            let instances_locked = instances.read().await;
            let Some(instance_mutex) = instances_locked.get(instance_id) else {
                return Err(Err(UpdateError {
                    message: "Instance not found".to_string(),
                }));
            };
            let instance = instance_mutex.lock().await;
            if let Ok(permit) = instance.turn.clone().try_acquire_owned() {
                return Ok(permit);
            }
            match &instance.state {
                InstanceState::Deleted => {
                    return Err(Err(UpdateError {
                        message: "Instance was deleted".to_string(),
                    }));
                }
                // If this instance is busy, return the running op and initial state
                InstanceState::Busy { state_label, op_id } => {
                    return Err(Ok(UpdateReply::Busy {
                        state_label: state_label.clone(),
                        op_id: op_id.clone(),
                    }));
                }
                // A queued operation has its turn, but has not started yet:
                // wait until it has started (so that the instance is busy with it).
                InstanceState::Available(_) => {}
            }
            drop(instance);
            drop(instances_locked);
            tokio::task::yield_now().await;
        }
    }

    /// Same as [Self::update] except that the timeout can be specified manually. This is useful in
    /// cases when clients want to enforce a long-running blocking call.
    /// The operation is executed while holding the given permit (the turn on the instance)
    /// or, if no permit is given, a permit acquired without waiting
    /// ([UpdateReply::Busy] is returned if no permit is available).
    async fn update_instances_with_timeout<O>(
        instances: Arc<RwLock<Vec<Mutex<Instance>>>>,
        graph: Arc<RwLock<Graph>>,
        op: Arc<O>,
        instance_id: InstanceId,
        sync_wait_time: Option<Duration>,
        permit: Option<OwnedSemaphorePermit>,
    ) -> UpdateResult
    where
        O: Operation + Send + Sync + 'static,
    {
        let op_id = op.id();
        trace!(
            "update_with_timeout::start instance_id={} op_id={}",
            instance_id, op_id,
        );
        let permit = match permit {
            Some(permit) => permit,
            None => match Self::try_acquire_turn(&instances, instance_id).await {
                Ok(permit) => permit,
                Err(update_result) => return update_result,
            },
        };
        let instances_cloned = instances.clone();
        let instances_locked = instances_cloned.read().await;
        let (bg_task, state_label) = if let Some(instance_mutex) = instances_locked.get(instance_id)
        {
            let mut instance = instance_mutex.lock().await;
            match &instance.state {
                InstanceState::Deleted => {
                    return Err(UpdateError {
                        message: "Instance was deleted".to_string(),
                    });
                }
                InstanceState::Busy { .. } => {
                    unreachable!("An instance is never busy if a permit is available.")
                }
                InstanceState::Available(pocket_ic) => {
                    // move pocket_ic out

                    let state_label = pocket_ic.get_state_label();
                    let busy = InstanceState::Busy {
                        state_label: state_label.clone(),
                        op_id: op_id.clone(),
                    };
                    let InstanceState::Available(mut pocket_ic) =
                        std::mem::replace(&mut instance.state, busy)
                    else {
                        unreachable!()
                    };

                    let bg_task = {
                        let old_state_label = state_label.clone();
                        let op_id = op_id.clone();
                        let graph = graph.clone();
                        move || {
                            trace!(
                                "bg_task::start instance_id={} state_label={:?} op_id={}",
                                instance_id, old_state_label, op_id,
                            );
                            let result = op.compute(&mut pocket_ic);
                            pocket_ic.sync_registry_from_canister();
                            pocket_ic.bump_state_label();
                            let new_state_label = pocket_ic.get_state_label();
                            // add result to graph, but grab instance lock first!
                            let instances = instances.blocking_read();
                            let mut graph_guard = graph.blocking_write();
                            graph_guard.store_result(
                                old_state_label,
                                op_id.clone(),
                                (new_state_label, result.clone()),
                            );
                            drop(graph_guard);
                            let mut instance = instances[instance_id].blocking_lock();
                            if let InstanceState::Deleted = &instance.state {
                                error!(
                                    "The instance is deleted immediately after an operation. This is a bug!"
                                );
                                std::mem::drop(pocket_ic);
                            } else {
                                instance.state = InstanceState::Available(pocket_ic);
                                if op.submits_ingress_message() {
                                    instance.ingress_submitted.notify_one();
                                }
                            }
                            trace!("bg_task::end instance_id={} op_id={}", instance_id, op_id);
                            // The next operation can start once this operation has completed.
                            drop(permit);
                            result
                        }
                    };

                    (bg_task, state_label)
                }
            }
        } else {
            return Err(UpdateError {
                message: "Instance not found".to_string(),
            });
        };
        // drop lock, otherwise we end up with a deadlock
        std::mem::drop(instances_locked);

        // We schedule a blocking background task on the tokio runtime. Note that if all
        // blocking workers are busy, the task is put on a queue (which is what we want).
        //
        // Note: One issue here is that we drop the join handle "on the floor". Threads
        // that are not awaited upon before exiting the process are known to cause spurios
        // issues. This should not be a problem as the tokio Executor will wait
        // indefinitively for threads to return, unless a shutdown timeout is configured.
        //
        // See: https://docs.rs/tokio/latest/tokio/task/fn.spawn_blocking.html
        let bg_handle = spawn_blocking(bg_task);

        // if the operation returns "in time" or there's no timeout, we return the result,
        // otherwise we indicate to the client that the operation has started.
        //
        // note: this assumes that cancelling the JoinHandle does not stop the execution of the
        // background task. This only works because the background thread, in this case, is a
        // kernel thread.
        let maybe_sync_result = if let Some(sync_wait_time) = sync_wait_time {
            time::timeout(sync_wait_time, bg_handle).await.ok()
        } else {
            Some(bg_handle.await)
        };
        if let Some(sync_result) = maybe_sync_result {
            trace!(
                "update_with_timeout::synchronous instance_id={} op_id={}",
                instance_id, op_id,
            );
            let mut graph_guard = graph.write().await;
            graph_guard.prune_result(state_label, op_id);
            drop(graph_guard);
            return Ok(UpdateReply::Output(sync_result.unwrap()));
        }

        trace!(
            "update_with_timeout::timeout instance_id={} op_id={}",
            instance_id, op_id,
        );
        Ok(UpdateReply::Started { state_label, op_id })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_registry_routing_table::RoutingTable;
    use ic_types::malicious_flags::MaliciousFlags;
    use pocket_ic::common::rest::{ExtendedSubnetConfigSet, IcpConfig, SubnetSpec};
    use std::sync::{Condvar, Mutex as StdMutex};
    use tokio::runtime::Runtime;

    #[derive(Default)]
    struct Gate {
        open: StdMutex<bool>,
        condvar: Condvar,
    }

    impl Gate {
        fn open(&self) {
            *self.open.lock().unwrap() = true;
            self.condvar.notify_all();
        }

        fn wait(&self) {
            let mut open = self.open.lock().unwrap();
            while !*open {
                open = self.condvar.wait(open).unwrap();
            }
        }
    }

    /// An operation that waits for its gate to be opened and then records its index.
    struct Gated {
        index: usize,
        gate: Arc<Gate>,
        executed: Arc<StdMutex<Vec<usize>>>,
    }

    impl Operation for Gated {
        fn compute(&self, _pocket_ic: &mut PocketIc) -> OpOut {
            self.gate.wait();
            self.executed.lock().unwrap().push(self.index);
            OpOut::NoOutput
        }

        fn retry_if_busy(&self) -> bool {
            true
        }

        fn id(&self) -> OpId {
            OpId(format!("gated({})", self.index))
        }
    }

    /// Queued operations are executed in the order in which they arrived,
    /// queued operations that stop waiting do not prevent the remaining operations
    /// from being executed, and an operation that is not queued finds the instance busy
    /// with the queued operation that has its turn.
    #[test]
    fn queued_operations_execute_in_arrival_order() {
        let runtime = Runtime::new().unwrap();
        // A PocketIC instance must be created and dropped in a blocking context of a Tokio runtime.
        let pocket_ic = runtime
            .block_on(async {
                spawn_blocking(|| {
                    PocketIc::try_new(
                        Arc::new(Runtime::new().unwrap()),
                        RoutingTable::new(),
                        0,
                        ExtendedSubnetConfigSet {
                            application: vec![SubnetSpec::default()],
                            ..Default::default()
                        },
                        None,
                        IcpConfig::default(),
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        false,
                        None,
                        false,
                        MaliciousFlags::default(),
                    )
                })
                .await
            })
            .unwrap()
            .unwrap();
        let api_state = PocketIcApiStateBuilder::new()
            .add_initial_instance(pocket_ic)
            .build();
        let instance_id = 0;

        runtime.block_on(async {
            const NUM_OPS: usize = 6;
            let executed = Arc::new(StdMutex::new(vec![]));
            let gated = |index: usize, gate: &Arc<Gate>| {
                Arc::new(Gated {
                    index,
                    gate: gate.clone(),
                    executed: executed.clone(),
                })
            };

            // keep the instance busy
            let first_gate = Arc::new(Gate::default());
            let reply = api_state
                .update_with_timeout(
                    gated(NUM_OPS, &first_gate),
                    instance_id,
                    Some(Duration::ZERO),
                )
                .await
                .unwrap();
            assert!(matches!(reply, UpdateReply::Started { .. }));

            // queue operations in a known order: polling a queued operation for the first time
            // makes it arrive in the queue
            let gate = Arc::new(Gate::default());
            let (abort_senders, abort_receivers): (Vec<_>, Vec<_>) =
                (0..NUM_OPS).map(|_| oneshot::channel::<()>()).unzip();
            let mut ops: Vec<_> = abort_receivers
                .into_iter()
                .enumerate()
                .map(|(i, abort)| {
                    Box::pin(api_state.update_with_timeout_queued(
                        gated(i, &gate),
                        instance_id,
                        None,
                        abort,
                    ))
                })
                .collect();
            for op in ops.iter_mut() {
                assert!(futures::poll!(op.as_mut()).is_pending());
            }

            // the first and the third operation stop waiting
            let mut abort_senders: Vec<_> = abort_senders.into_iter().map(Some).collect();
            for i in [0, 2] {
                abort_senders[i].take().unwrap().send(()).unwrap();
                assert!(matches!(
                    futures::poll!(ops[i].as_mut()),
                    std::task::Poll::Ready(None)
                ));
            }
            let remaining: Vec<_> = ops
                .into_iter()
                .enumerate()
                .filter(|(i, _)| ![0, 2].contains(i))
                .map(|(_, op)| op)
                .collect();

            // the operation keeping the instance busy completes
            first_gate.open();

            // An operation that is not queued finds the instance busy with the second operation
            // which has its turn next (and waits at its gate). The remaining operations are polled
            // in the reverse order, but executed in the order in which they arrived.
            let (busy_op_id, replies) = tokio::join!(
                async {
                    let busy_op_id = loop {
                        match api_state
                            .update_with_timeout(gated(NUM_OPS + 1, &gate), instance_id, None)
                            .await
                            .unwrap()
                        {
                            // the operation keeping the instance busy has not completed yet
                            UpdateReply::Busy { op_id, .. }
                                if op_id == gated(NUM_OPS, &gate).id() =>
                            {
                                tokio::task::yield_now().await
                            }
                            UpdateReply::Busy { op_id, .. } => break op_id,
                            reply => panic!("Unexpected reply: {reply:?}"),
                        }
                    };
                    gate.open();
                    busy_op_id
                },
                futures::future::join_all(remaining.into_iter().rev()),
            );
            assert_eq!(busy_op_id, gated(1, &gate).id());
            for reply in replies {
                assert!(matches!(
                    reply,
                    Some(Ok(UpdateReply::Output(OpOut::NoOutput)))
                ));
            }
            assert_eq!(*executed.lock().unwrap(), vec![NUM_OPS, 1, 3, 4, 5]);
        });

        runtime
            .block_on(async { spawn_blocking(move || drop(api_state)).await })
            .unwrap();
    }
}
