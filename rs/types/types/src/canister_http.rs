//! Types necessary for consensus to perform http requests.
//!
//! The lifecycle of a request looks as follows:
//!
//! 1a. When a canister makes a http request, the [`CanisterHttpRequestContext`] is stored in the state.
//!     The canister http pool manager (which is a thread that continuously checks for requests)
//!     will take the request and pass it to the network layer to make the actual request.
//!
//! 1b. The response may be passed to a transform function, which can make arbitrary changes to the response.
//!     The purpose of the transform function is to give the canister developer the ability to shrink the response to
//!     only contain the data that they are interested in. Furthermore, it allows the canister developer to remove
//!     non-determistic parts of the response (such as timestamps) from the response, to help reaching consensus on
//!     the response.
//!     Afterwards it is returned to the consensus layer as a [`CanisterHttpResponseContent`].
//!
//! 2. Now we need to get consensus of the content. Since the actual [`CanisterHttpResponseContent`] could be large and we
//!    require n-to-n communication, we will turn the content into a much smaller [`CanisterHttpResponseMetadata`] object,
//!    that contains all the the important information (such as the response hash) required to achieve consensus.
//!
//! 3a. We sign the metadata to get the [`CanisterHttpResponseShare`] and store it in the pool.
//!
//! 3b. We gossip [`CanisterHttpResponseShare`]s, until we have enough shares to aggregate them into a
//!     [`CanisterHttpResponseProof`]. Together with the content, this artifact forms the [`CanisterHttpResponseWithConsensus`],
//!     which is the artifact we can include into the block to prove consensus on the response.
//!
//! 4a. Once the [`CanisterHttpResponseWithConsensus`] has made it into a finalized block, the response is delivered
//!     to execution to resume the initial call.
//!
//! 4b. Since there is no guarantee that all nodes will get the same [`CanisterHttpResponseContent`] back from the server,
//!     there is no guarantee to reach consensus on a single [`CanisterHttpResponseMetadata`] either.
//!     This can often be detected by the block maker, allowing to return an error as soon as possible
//!     to the canister, such that execution to resume faster.
//!     The blockmaker compiles a [`CanisterHttpResponseDivergence`] proof and includes it in it's payload.
//!     Once the proof has made it into a finalized block, the request is answered with an error message.
//!
//! Early detection of non-deterministic server responses is not guaranteed to work if malicious nodes are present,
//! which sign multiple different responses for the same request.
//! In that case, the non-determisitic server responses will time out using the timeout mechanism (see 4c).
//!
//! 4c. If neither 4a nor 4b yield a result after a certrain amount of time, the timeout mechanism ends the request.
//! The blockmaker indicates, which requests have timed out, i.e. the blocktime of the latest finalized block is higher than
//! the timestamp of a request plus the timeout interval. This condition is verifiable by the other nodes in the network.
//! Once a timeout has made it into a finalized block, the request is answered with an error message.
use crate::{
    CountBytes, NumberOfNodes, RegistryVersion, ReplicaVersion, Time,
    artifact::{CanisterHttpResponseId, IdentifiableArtifact, PbArtifact},
    batch::{
        MAX_BOUNDED_WAIT_FLEXIBLE_CANISTER_HTTP_RESPONSES_SIZE,
        MAX_FLEXIBLE_CANISTER_HTTP_RESPONSES_SIZE,
    },
    consensus::get_faults_tolerated,
    crypto::{BasicSigOf, CryptoHashOf, crypto_hash},
    messages::{CallbackId, NO_DEADLINE, RejectContext, Request},
    node_id_into_protobuf, node_id_try_from_protobuf,
    signature::*,
};
use ic_base_types::{NodeId, NumBytes, PrincipalId};
use ic_error_types::{ErrorCode, RejectCode, UserError};
#[cfg(test)]
use ic_exhaustive_derive::ExhaustiveSet;
use ic_management_canister_types_private::{
    ALLOWED_HTTP_OUTCALLS_PRICING_VERSIONS,
    ALLOWED_HTTP_OUTCALLS_PRICING_VERSIONS_WITH_PAY_AS_YOU_GO, CanisterHttpRequestArgs,
    DEFAULT_HTTP_OUTCALLS_PRICING_VERSION, FlexibleCanisterHttpRequestArgs, HttpHeader, HttpMethod,
    PRICING_VERSION_LEGACY, PRICING_VERSION_PAY_AS_YOU_GO, ReplicationCounts, TransformContext,
};
use ic_protobuf::{
    proxy::{ProxyDecodeError, try_from_option_field},
    registry::subnet::v1::CanisterCyclesCostSchedule as CanisterCyclesCostScheduleProto,
    state::system_metadata::v1 as pb_metadata,
};
use ic_types_cycles::{CanisterCyclesCostSchedule, Cycles};
use rand::RngCore;
use rand::seq::IteratorRandom;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    convert::{TryFrom, TryInto},
    mem::size_of,
    sync::Arc,
    time::Duration,
};
use strum::FromRepr;
use strum_macros::{EnumCount, EnumIter};

/// Time after which a response is considered timed out and a timeout error will be returned to execution
pub const CANISTER_HTTP_TIMEOUT_INTERVAL: Duration = Duration::from_secs(60);

/// Number of CanisterHttpResponses to be included in a block.
///
/// Limiting the number of responses can improve performance, as otherwise validation times
/// could become too large. Timeouts, which are cheap to validate, do not count towards this
/// limit. Neither do asynchronous receipts, as the response they belong to already did.
pub const CANISTER_HTTP_MAX_RESPONSES_PER_BLOCK: usize = 500;

/// Maximum number of request bytes for a canister http request, other than one
/// made by a bounded-wait call from a canister on the same subnet.
pub const MAX_CANISTER_HTTP_REQUEST_BYTES: u64 = 2_000_000;

/// Maximum number of response bytes for a canister http request, other than one
/// made by a bounded-wait call from a canister on the same subnet, so that the
/// response fits into the memory reserved for an unbounded-wait call.
pub const MAX_CANISTER_HTTP_RESPONSE_BYTES: u64 = 2_000_000;

/// Maximum number of request bytes for a canister http request made by a
/// bounded-wait call from a canister on the same subnet.
pub const MAX_BOUNDED_WAIT_CANISTER_HTTP_REQUEST_BYTES: u64 = 4_000_000;

/// Maximum number of response bytes for a canister http request made by a
/// bounded-wait call from a canister on the same subnet, whose response has no
/// memory reserved for it.
pub const MAX_BOUNDED_WAIT_CANISTER_HTTP_RESPONSE_BYTES: u64 = 4_000_000;

/// The `max_response_bytes` of a canister http request that does not set it.
pub const DEFAULT_CANISTER_HTTP_MAX_RESPONSE_BYTES: u64 = 2_000_000;

/// Maximum size of a canister http reject message.
pub const MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES: usize = 1024; // 1KB

/// The [`count_bytes`](CanisterHttpReject::count_bytes) of the largest
/// [`CanisterHttpReject`] there is: a reject code plus a message of the maximum
/// length.
///
/// Unlike a successful response, a reject is *not* bounded by the request's
/// `max_response_bytes` (see
/// [`CanisterHttpRequestContext::max_http_outcall_content_size`]), so this is the
/// response size any outcall may end up delivering, whatever size it asked for.
pub const MAX_CANISTER_HTTP_REJECT_BYTES: u64 =
    CanisterHttpReject::count_bytes_from_parts(MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES) as u64;

/// Bytes reserved on top of a request's `max_response_bytes` for the Candid
/// encoding of the response, since `max_response_bytes` is enforced on the
/// response before it is encoded.
pub const CANDID_OVERHEAD_RESERVE_BYTES: u64 = 1024; // 1KB

/// Maximum number of bytes to represent URL for a canister http request.
pub const MAX_CANISTER_HTTP_URL_SIZE: usize = 8192;

/// Maximum number of all HTTP headers.
pub const MAX_CANISTER_HTTP_HEADER_NUM: usize = 64;

/// Maximum number of bytes to represent one HTTP header name.
pub const MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH: usize = 8 * 1024;

/// Maximum total number of bytes to represent all HTTP header names and values.
pub const MAX_CANISTER_HTTP_HEADER_TOTAL_SIZE: usize = 48 * 1024;

/// In the context of canister http, the [`CallbackId`] of the request
/// is used to uniquely identify the request and it's associated artifacts.
pub type CanisterHttpRequestId = CallbackId;

#[derive(Clone, Eq, PartialEq, Hash, Debug, Deserialize, Serialize)]
pub struct Transform {
    pub method_name: String,
    #[serde(with = "serde_bytes")]
    pub context: Vec<u8>,
}

impl From<TransformContext> for Transform {
    fn from(item: TransformContext) -> Self {
        Transform {
            method_name: item.function.0.method,
            context: item.context,
        }
    }
}

#[derive(Clone, Eq, PartialEq, Hash, Debug)]
pub struct CanisterHttpRequestContext {
    pub request: Arc<Request>,
    pub url: String,
    pub max_response_bytes: Option<NumBytes>,
    pub headers: Arc<Vec<CanisterHttpHeader>>,
    pub body: Option<Arc<Vec<u8>>>,
    pub http_method: CanisterHttpMethod,
    pub transform: Option<Arc<Transform>>,
    pub time: Time,
    /// The replication strategy for this request.
    pub replication: Replication,
    pub pricing_version: PricingVersion,
    pub refund_status: RefundStatus,
    /// The registry version at which this request is being processed.
    pub registry_version: RegistryVersion,
    /// The subnet size at the registry version above.
    pub subnet_size: NumberOfNodes,
    /// The cycles cost schedule at the registry version above.
    pub cost_schedule: CanisterCyclesCostSchedule,
}

#[derive(Clone, Eq, PartialEq, Hash, Debug, Deserialize, Serialize)]
pub struct RefundStatus {
    /// The amount of cycles that are available to be refunded for this request.
    /// The amount is calculated based on the payment of the request.
    pub refundable_cycles: Cycles,
    /// The amount of cycles that are allowed to be refunded for this request.
    /// The allowance is calculated based on the committee size: per_replica_allowance = refundable_cycles / committee_size.
    pub per_replica_allowance: Cycles,
    /// The amount of cycles that have already been refunded for this request.
    /// Invariant: refunded_cycles <= refundable_cycles
    pub refunded_cycles: Cycles,
    pub refunding_nodes: BTreeSet<NodeId>,
}

impl Default for RefundStatus {
    fn default() -> Self {
        Self {
            refundable_cycles: Cycles::new(0),
            per_replica_allowance: Cycles::new(0),
            refunded_cycles: Cycles::new(0),
            refunding_nodes: BTreeSet::new(),
        }
    }
}

#[derive(Clone, Eq, PartialEq, Hash, Debug, Deserialize, Serialize)]
pub enum Replication {
    /// The request is fully replicated, i.e. all nodes will attempt the http request.
    FullyReplicated,
    /// The request is not replicated, i.e. only the node with the given `NodeId` will attempt the http request.
    NonReplicated(NodeId),
    /// The request is sent to a committee of nodes that all attempt the http request.
    /// The canister receives between `min_responses` and `max_responses` (potentially differing) responses.
    Flexible {
        committee: BTreeSet<NodeId>,
        min_responses: u32,
        max_responses: u32,
    },
}

impl Replication {
    /// Returns the [`ReplicationKind`] of this request.
    pub fn kind(&self) -> ReplicationKind {
        match self {
            Replication::FullyReplicated => ReplicationKind::FullyReplicated,
            Replication::NonReplicated(_) => ReplicationKind::NonReplicated,
            Replication::Flexible {
                committee,
                min_responses,
                max_responses,
            } => ReplicationKind::Flexible {
                total_requests: committee.len() as u32,
                min_responses: *min_responses,
                max_responses: *max_responses,
            },
        }
    }

    /// The number of nodes that will attempt the HTTP request. `subnet_size` is
    /// the size of the subnet at the time the request was made.
    ///
    /// This is both the divisor that splits a request's `refundable_cycles` into
    /// its `per_replica_allowance` and the number of allowances that have to be
    /// accounted for before the request is fully settled.
    pub fn node_count(&self, subnet_size: NumberOfNodes) -> usize {
        self.kind().node_count(subnet_size)
    }
}

/// The kind of replication of a request.
#[derive(Clone, Copy, Debug, EnumCount, Eq, PartialEq)]
pub enum ReplicationKind {
    FullyReplicated,
    Flexible {
        total_requests: u32,
        min_responses: u32,
        max_responses: u32,
    },
    NonReplicated,
}

impl ReplicationKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ReplicationKind::FullyReplicated => "fully_replicated",
            ReplicationKind::Flexible { .. } => "flexible",
            ReplicationKind::NonReplicated => "non_replicated",
        }
    }

    /// Every value [`Self::as_str`] can return, e.g. to initialize the label values
    /// of a metric labeled by replication kind.
    pub fn all_as_str() -> [&'static str; 3] {
        // A new variant has to be listed below, and the array's length bumped.
        const _: () = assert!(<ReplicationKind as strum::EnumCount>::COUNT == 3);
        [
            Self::FullyReplicated.as_str(),
            // `as_str` does not look at the counts, so they are irrelevant here.
            Self::Flexible {
                total_requests: 0,
                min_responses: 0,
                max_responses: 0,
            }
            .as_str(),
            Self::NonReplicated.as_str(),
        ]
    }

    /// The response counts for a flexible request that does not specify its own:
    /// Every node attempts the outcall and `floor(2/3 * N) + 1` responses are required.
    pub fn default_flexible_counts(subnet_size: NumberOfNodes) -> ReplicationCounts {
        let n = subnet_size.get();
        ReplicationCounts {
            total_requests: n,
            min_responses: (2 * n) / 3 + 1,
            max_responses: n,
        }
    }

    /// The response counts for a flexible request that does not specify its own:
    /// Every node attempts the outcall and `floor(2/3 * N) + 1` responses are required.
    pub fn default_flexible(subnet_size: NumberOfNodes) -> Self {
        Self::from(&Self::default_flexible_counts(subnet_size))
    }

    /// The number of replicas that will attempt the outcall, see
    /// [`Replication::node_count`].
    pub fn node_count(&self, subnet_size: NumberOfNodes) -> usize {
        match self {
            Self::FullyReplicated => (subnet_size.get() as usize).max(1),
            Self::NonReplicated => 1,
            Self::Flexible { total_requests, .. } => (*total_requests as usize).max(1),
        }
    }
}

/// The number of agreeing replicas required to deliver a fully-replicated HTTP outcall
/// response on a canister-http committee of `committee_size` nodes.
pub fn canister_http_threshold(committee_size: usize) -> usize {
    let committee_size = committee_size.max(1);
    committee_size - get_faults_tolerated(committee_size)
}

impl From<&ReplicationCounts> for ReplicationKind {
    fn from(counts: &ReplicationCounts) -> Self {
        Self::Flexible {
            total_requests: counts.total_requests,
            min_responses: counts.min_responses,
            max_responses: counts.max_responses,
        }
    }
}

#[derive(Clone, Eq, PartialEq, Hash, Debug, Deserialize, EnumIter, Serialize, FromRepr)]
#[repr(u32)]
pub enum PricingVersion {
    Legacy = PRICING_VERSION_LEGACY,
    PayAsYouGo = PRICING_VERSION_PAY_AS_YOU_GO,
}

impl PricingVersion {
    pub fn as_str(&self) -> &'static str {
        match self {
            PricingVersion::Legacy => "legacy",
            PricingVersion::PayAsYouGo => "pay_as_you_go",
        }
    }
}

impl From<&CanisterHttpRequestContext> for pb_metadata::CanisterHttpRequestContext {
    fn from(context: &CanisterHttpRequestContext) -> Self {
        let replication_type = match &context.replication {
            Replication::FullyReplicated => {
                pb_metadata::replication::ReplicationType::FullyReplicated(())
            }
            Replication::NonReplicated(node_id) => {
                pb_metadata::replication::ReplicationType::NonReplicated(node_id_into_protobuf(
                    *node_id,
                ))
            }
            Replication::Flexible {
                committee,
                min_responses,
                max_responses,
            } => pb_metadata::replication::ReplicationType::Flexible(
                pb_metadata::FlexibleReplication {
                    committee: committee
                        .iter()
                        .copied()
                        .map(node_id_into_protobuf)
                        .collect(),
                    min_responses: *min_responses,
                    max_responses: *max_responses,
                },
            ),
        };

        let replication_message = pb_metadata::Replication {
            replication_type: Some(replication_type),
        };

        let pricing_version = match context.pricing_version {
            PricingVersion::Legacy => pb_metadata::pricing_version::Version::Legacy(()),
            PricingVersion::PayAsYouGo => pb_metadata::pricing_version::Version::PayAsYouGo(()),
        };

        let pricing_message = pb_metadata::PricingVersion {
            version: Some(pricing_version),
        };

        let refund_status = pb_metadata::RefundStatus {
            refundable_cycles: Some(context.refund_status.refundable_cycles.into()),
            per_replica_allowance: Some(context.refund_status.per_replica_allowance.into()),
            refunded_cycles: Some(context.refund_status.refunded_cycles.into()),
            refunding_nodes: context
                .refund_status
                .refunding_nodes
                .iter()
                .copied()
                .map(node_id_into_protobuf)
                .collect(),
        };

        pb_metadata::CanisterHttpRequestContext {
            request: Some(context.request.as_ref().into()),
            url: context.url.clone(),
            max_response_bytes: context
                .max_response_bytes
                .map(|max_response_bytes| max_response_bytes.get()),
            headers: context
                .headers
                .iter()
                .map(|h| pb_metadata::HttpHeader {
                    name: h.name.clone(),
                    value: h.value.clone(),
                })
                .collect(),
            body: context.body.as_ref().map(|body| body.as_ref().clone()),
            transform_method_name: context
                .transform
                .as_ref()
                .map(|transform| transform.method_name.clone()),
            transform_context: context
                .transform
                .as_ref()
                .map(|transform| transform.context.clone()),
            http_method: pb_metadata::HttpMethod::from(&context.http_method).into(),
            time: context.time.as_nanos_since_unix_epoch(),
            replication: Some(replication_message),
            pricing_version: Some(pricing_message),
            refund_status: Some(refund_status),
            registry_version: context.registry_version.get(),
            subnet_size: context.subnet_size.get(),
            cost_schedule: i32::from(CanisterCyclesCostScheduleProto::from(context.cost_schedule)),
        }
    }
}

pub fn default_pricing_version() -> PricingVersion {
    PricingVersion::from_repr(DEFAULT_HTTP_OUTCALLS_PRICING_VERSION)
        .unwrap_or(PricingVersion::Legacy)
}

impl TryFrom<pb_metadata::CanisterHttpRequestContext> for CanisterHttpRequestContext {
    type Error = ProxyDecodeError;

    fn try_from(context: pb_metadata::CanisterHttpRequestContext) -> Result<Self, Self::Error> {
        let request: Request =
            try_from_option_field(context.request, "CanisterHttpRequestContext::request")?;

        let replication = match context.replication {
            Some(replication) => match replication.replication_type {
                Some(pb_metadata::replication::ReplicationType::FullyReplicated(_)) => {
                    Replication::FullyReplicated
                }
                Some(pb_metadata::replication::ReplicationType::NonReplicated(node_id)) => {
                    Replication::NonReplicated(node_id_try_from_protobuf(node_id)?)
                }
                Some(pb_metadata::replication::ReplicationType::Flexible(flexible)) => {
                    Replication::Flexible {
                        committee: flexible
                            .committee
                            .into_iter()
                            .map(node_id_try_from_protobuf)
                            .collect::<Result<BTreeSet<NodeId>, ProxyDecodeError>>()?,
                        min_responses: flexible.min_responses,
                        max_responses: flexible.max_responses,
                    }
                }
                None => Replication::FullyReplicated,
            },
            None => Replication::FullyReplicated,
        };

        let pricing_version = match context.pricing_version {
            Some(pricing_version) => match pricing_version.version {
                Some(pb_metadata::pricing_version::Version::Legacy(_)) => PricingVersion::Legacy,
                Some(pb_metadata::pricing_version::Version::PayAsYouGo(_)) => {
                    PricingVersion::PayAsYouGo
                }
                None => default_pricing_version(),
            },
            None => default_pricing_version(),
        };

        let refund_status = match context.refund_status {
            Some(refund_status) => RefundStatus {
                refundable_cycles: refund_status
                    .refundable_cycles
                    .map(Cycles::try_from)
                    .transpose()?
                    .unwrap_or_default(),
                per_replica_allowance: refund_status
                    .per_replica_allowance
                    .map(Cycles::try_from)
                    .transpose()?
                    .unwrap_or_default(),
                refunded_cycles: refund_status
                    .refunded_cycles
                    .map(Cycles::try_from)
                    .transpose()?
                    .unwrap_or_default(),
                refunding_nodes: refund_status
                    .refunding_nodes
                    .into_iter()
                    .map(node_id_try_from_protobuf)
                    .collect::<Result<BTreeSet<NodeId>, ProxyDecodeError>>()?,
            },
            None => RefundStatus::default(),
        };

        let transform_method_name = context.transform_method_name;
        let transform_context = context.transform_context;
        let transform = match (transform_method_name, transform_context) {
            (Some(method_name), Some(context)) => Some(Transform {
                method_name,
                context,
            }),
            // Might happen for an already serialized transform context that
            // contained only the method name, i.e. before the context field
            // was added. Can be squashed to the case below after the change
            // has been fully rolled out.
            (Some(method_name), None) => Some(Transform {
                method_name,
                context: vec![],
            }),
            (None, Some(_)) => {
                return Err(ProxyDecodeError::MissingField(
                    "CanisterHttpRequestContext is missing the transform method.",
                ));
            }
            (None, None) => None,
        };

        Ok(CanisterHttpRequestContext {
            request: Arc::new(request),
            url: context.url,
            max_response_bytes: context.max_response_bytes.map(NumBytes::from),
            headers: Arc::new(
                context
                    .headers
                    .into_iter()
                    .map(|h| CanisterHttpHeader {
                        name: h.name,
                        value: h.value,
                    })
                    .collect(),
            ),
            body: context.body.map(Arc::new),
            http_method: pb_metadata::HttpMethod::try_from(context.http_method)
                .map_err(|_| ProxyDecodeError::ValueOutOfRange {
                    typ: "ic_protobuf::state::system_metadata::v1::HttpMethod",
                    err: format!(
                        "{} is not one of the expected variants of HttpMethod",
                        context.http_method
                    ),
                })?
                .try_into()?,
            transform: transform.map(Arc::new),
            time: Time::from_nanos_since_unix_epoch(context.time),
            replication,
            pricing_version,
            refund_status,
            registry_version: RegistryVersion::from(context.registry_version),
            subnet_size: NumberOfNodes::from(context.subnet_size),
            cost_schedule: CanisterCyclesCostSchedule::from(
                CanisterCyclesCostScheduleProto::try_from(context.cost_schedule).map_err(|err| {
                    ProxyDecodeError::ValueOutOfRange {
                        typ: "CanisterCyclesCostSchedule",
                        err: format!(
                            "Failed to convert CanisterCyclesCostSchedule for CanisterHttpRequestContext: {err:?}"
                        ),
                    }
                })?,
            ),
        })
    }
}

/// Check that the headers and body of a request or response conform to the
/// [Interface Spec](https://ic-interface-spec.netlify.app/#ic-http_request), with
/// at most `max_total_bytes` of headers and body together.
pub fn validate_http_headers_and_body(
    headers: &[HttpHeader],
    body: &[u8],
    max_total_bytes: u64,
) -> Result<(), CanisterHttpRequestContextError> {
    let mut headers_num = 0;
    let mut headers_max_name_len = 0;
    let mut headers_max_value_len = 0;
    let mut headers_size_bytes = 0;
    for h in headers.iter() {
        headers_num += 1;
        let name_len = h.name.len();
        let value_len = h.value.len();
        headers_max_name_len = name_len.max(headers_max_name_len);
        headers_max_value_len = value_len.max(headers_max_value_len);
        headers_size_bytes += name_len + value_len;
    }

    if headers_num > MAX_CANISTER_HTTP_HEADER_NUM {
        return Err(CanisterHttpRequestContextError::TooManyHeaders(headers_num));
    }

    if headers_max_name_len > MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH {
        return Err(CanisterHttpRequestContextError::TooLongHeaderName(
            headers_max_name_len,
        ));
    }

    if headers_max_value_len > MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH {
        return Err(CanisterHttpRequestContextError::TooLongHeaderValue(
            headers_max_value_len,
        ));
    }

    if headers_size_bytes > MAX_CANISTER_HTTP_HEADER_TOTAL_SIZE {
        return Err(CanisterHttpRequestContextError::TooLargeHeaders(
            headers_size_bytes,
        ));
    }

    let body_size_bytes = body.len();
    let request_total_bytes = (headers_size_bytes + body_size_bytes) as u64;
    if request_total_bytes > max_total_bytes {
        return Err(CanisterHttpRequestContextError::TooLargeRequest {
            size: request_total_bytes,
            limit: max_total_bytes,
        });
    }

    Ok(())
}

fn validate_transform_principal(
    transform: &Option<TransformContext>,
    sender: PrincipalId,
) -> Result<(), CanisterHttpRequestContextError> {
    if let Some(tc) = transform {
        let actual = PrincipalId::from(tc.function.0.principal);
        if sender != actual {
            return Err(CanisterHttpRequestContextError::TransformPrincipalId(
                InvalidTransformPrincipalId {
                    expected_principal_id: sender,
                    actual_principal_id: actual,
                },
            ));
        }
    }
    Ok(())
}

fn validate_url_length(url: &str) -> Result<(), CanisterHttpRequestContextError> {
    let url_len = url.len();
    if url_len > MAX_CANISTER_HTTP_URL_SIZE {
        return Err(CanisterHttpRequestContextError::UrlTooLong(url_len));
    }
    Ok(())
}

/// Whether a canister http request made by `request` gets the larger limits of a
/// bounded-wait call. Its caller must be on this subnet (`caller_is_local`): only
/// there is a response above `MAX_INTER_CANISTER_PAYLOAD_IN_BYTES` delivered.
fn has_bounded_wait_limits(request: &Request, caller_is_local: bool) -> bool {
    request.is_best_effort() && caller_is_local
}

/// The largest request (headers and body) that a canister http request may send.
fn max_canister_http_request_bytes(bounded_wait_limits: bool) -> u64 {
    if bounded_wait_limits {
        MAX_BOUNDED_WAIT_CANISTER_HTTP_REQUEST_BYTES
    } else {
        MAX_CANISTER_HTTP_REQUEST_BYTES
    }
}

/// The largest `max_response_bytes` that a canister http request may ask for.
fn max_canister_http_response_bytes(bounded_wait_limits: bool) -> u64 {
    if bounded_wait_limits {
        MAX_BOUNDED_WAIT_CANISTER_HTTP_RESPONSE_BYTES
    } else {
        MAX_CANISTER_HTTP_RESPONSE_BYTES
    }
}

/// Validate the requested `max_response_bytes` and convert it to [`NumBytes`].
///
/// A value exceeding `max` is rejected; `None` (i.e. no limit specified by the
/// caller) is passed through unchanged.
fn validate_max_response_bytes(
    max_response_bytes: Option<u64>,
    max: u64,
) -> Result<Option<NumBytes>, CanisterHttpRequestContextError> {
    match max_response_bytes {
        Some(max_response_bytes) => {
            if max_response_bytes > max {
                Err(CanisterHttpRequestContextError::MaxResponseBytes(
                    InvalidMaxResponseBytes {
                        min: 0,
                        max,
                        given: max_response_bytes,
                    },
                ))
            } else {
                Ok(Some(NumBytes::from(max_response_bytes)))
            }
        }
        None => Ok(None),
    }
}

impl CanisterHttpRequestContext {
    /// Calculate the size of all unbounded struct elements.
    pub fn variable_parts_size(&self) -> NumBytes {
        let request_size = self.url.len()
            + self
                .headers
                .iter()
                .map(|header| header.name.len() + header.value.len())
                .sum::<usize>()
            + self.body.as_ref().map_or(0, |body| body.len())
            + self.transform.as_ref().map_or(0, |transform| {
                transform.method_name.len() + transform.context.len()
            });
        NumBytes::from(request_size as u64)
    }

    /// The time after which consensus times the request out: the protocol timeout or,
    /// for a bounded-wait call, a second past its deadline if that comes first. The
    /// extra second lets the caller's callback expire first, with `SYS_UNKNOWN`.
    pub fn effective_deadline(&self) -> Time {
        let protocol_timeout = self.time + CANISTER_HTTP_TIMEOUT_INTERVAL;
        if self.request.deadline == NO_DEADLINE {
            protocol_timeout
        } else {
            protocol_timeout.min(Time::from(self.request.deadline) + Duration::from_secs(1))
        }
    }

    /// Creates the context of an outcall made by `request`, whose caller is on this
    /// subnet if `caller_is_local`.
    pub fn generate_from_args(
        time: Time,
        request: &Request,
        args: CanisterHttpRequestArgs,
        node_ids: &BTreeSet<NodeId>,
        registry_version: RegistryVersion,
        cost_schedule: CanisterCyclesCostSchedule,
        rng: &mut dyn RngCore,
        pay_as_you_go_enabled: bool,
        caller_is_local: bool,
    ) -> Result<Self, CanisterHttpRequestContextError> {
        let bounded_wait_limits = has_bounded_wait_limits(request, caller_is_local);
        validate_transform_principal(&args.transform, request.sender.get())?;
        validate_url_length(&args.url)?;
        validate_http_headers_and_body(
            args.headers.get(),
            args.body.as_ref().unwrap_or(&vec![]),
            max_canister_http_request_bytes(bounded_wait_limits),
        )?;
        if node_ids.is_empty() {
            return Err(CanisterHttpRequestContextError::NoNodesAvailableForDelegation);
        }

        let max_response_bytes = validate_max_response_bytes(
            args.max_response_bytes,
            max_canister_http_response_bytes(bounded_wait_limits),
        )?;

        // Allow PUT, DELETE, and PATCH only in non-replicated mode to avoid
        // confusing race conditions that may occur.
        // For example, if first a DELETE outcall for resource R is made,
        // directly followed by a PUT, PATCH, or POST outcall for R, in
        // replicated mode it may happen that R is actually deleted after the
        // PUT/PATCH/POST outcall has finished, because the IC does not
        // necessarily wait for all outcalls to complete before a result is
        // delivered back to the canister: The IC only waits for sufficient
        // calls to complete to reach consensus on the result.
        if matches!(
            args.method,
            HttpMethod::PUT | HttpMethod::DELETE | HttpMethod::PATCH
        ) && args.is_replicated != Some(false)
        {
            return Err(CanisterHttpRequestContextError::DeterministicResponseCountRequired);
        }

        let replication = match args.is_replicated {
            Some(false) => {
                let delegated_node_id = node_ids
                    .iter()
                    .copied()
                    .choose(rng)
                    .ok_or(CanisterHttpRequestContextError::NoNodesAvailableForDelegation)?;

                Replication::NonReplicated(delegated_node_id)
            }
            _ => Replication::FullyReplicated,
        };

        Ok(CanisterHttpRequestContext {
            request: Arc::new(request.clone()),
            url: args.url,
            max_response_bytes,
            headers: Arc::new(args.headers.get().iter().cloned().map(From::from).collect()),
            body: args.body.map(Arc::new),
            http_method: args.method.into(),
            transform: args.transform.map(|transform| Arc::new(transform.into())),
            time,
            replication,
            pricing_version: {
                let allowed_versions = if pay_as_you_go_enabled {
                    ALLOWED_HTTP_OUTCALLS_PRICING_VERSIONS_WITH_PAY_AS_YOU_GO
                } else {
                    ALLOWED_HTTP_OUTCALLS_PRICING_VERSIONS
                };
                let final_version_u32 = args
                    .pricing_version
                    .filter(|v| allowed_versions.contains(v))
                    .unwrap_or(DEFAULT_HTTP_OUTCALLS_PRICING_VERSION);
                PricingVersion::from_repr(final_version_u32).unwrap_or(PricingVersion::Legacy)
            },
            // The refund status is populated in `try_add_http_context_to_replicated_state`
            // based on the request's payment and the base fee.
            refund_status: RefundStatus::default(),
            registry_version,
            subnet_size: NumberOfNodes::from(node_ids.len() as u32),
            cost_schedule,
        })
    }

    /// Creates the context of a flexible outcall made by `request`, whose caller is
    /// on this subnet if `caller_is_local`.
    pub fn generate_from_flexible_args(
        time: Time,
        request: &Request,
        args: FlexibleCanisterHttpRequestArgs,
        node_ids: &BTreeSet<NodeId>,
        registry_version: RegistryVersion,
        cost_schedule: CanisterCyclesCostSchedule,
        rng: &mut dyn RngCore,
        pricing_version: PricingVersion,
        caller_is_local: bool,
    ) -> Result<Self, CanisterHttpRequestContextError> {
        let bounded_wait_limits = has_bounded_wait_limits(request, caller_is_local);
        validate_transform_principal(&args.transform, request.sender.get())?;
        validate_url_length(&args.url)?;
        validate_http_headers_and_body(
            args.headers.get(),
            args.body.as_ref().unwrap_or(&vec![]),
            max_canister_http_request_bytes(bounded_wait_limits),
        )?;
        let max_response_bytes = validate_max_response_bytes(
            args.max_response_bytes,
            max_canister_http_response_bytes(bounded_wait_limits),
        )?;

        let n = node_ids.len() as u32;
        let ReplicationCounts {
            total_requests,
            min_responses,
            max_responses,
        } = match args.replication {
            Some(counts) => {
                let total = counts.total_requests;
                let min = counts.min_responses;
                let max = counts.max_responses;

                if total < 1 {
                    return Err(CanisterHttpRequestContextError::InvalidReplicationCounts(
                        format!("total_requests ({total}) must be at least 1"),
                    ));
                }
                if total > n {
                    return Err(CanisterHttpRequestContextError::InvalidReplicationCounts(
                        format!(
                            "total_requests ({total}) must not exceed the number of available nodes ({n})",
                        ),
                    ));
                }
                if min > max {
                    return Err(CanisterHttpRequestContextError::InvalidReplicationCounts(
                        format!("min_responses ({min}) must not exceed max_responses ({max})"),
                    ));
                }
                if max > total {
                    return Err(CanisterHttpRequestContextError::InvalidReplicationCounts(
                        format!("max_responses ({max}) must not exceed total_requests ({total})"),
                    ));
                }
                counts
            }
            None => {
                if n == 0 {
                    return Err(CanisterHttpRequestContextError::NoNodesAvailableForDelegation);
                }
                ReplicationKind::default_flexible_counts(NumberOfNodes::from(n))
            }
        };
        // From here, the following invariants are expected to hold:
        // 0 <= min_responses <= max_responses <= total_requests
        // 1 <= total_requests <= N
        debug_assert!(min_responses <= max_responses && max_responses <= total_requests);
        debug_assert!(1 <= total_requests && total_requests <= n);

        // Allow PUT, DELETE, and PATCH only if the response behavior is
        // deterministic, to avoid confusing race conditions that may occur.
        // For flexible outcalls this means all delegated requests must complete,
        // i.e. min_responses == max_responses == total_requests.
        // Otherwise, if first a DELETE outcall for resource R is made,
        // directly followed by a PUT, PATCH, or POST outcall for R, in a mode
        // where min_responses < total_requests, it may happen that R is actually
        // deleted after the PUT/PATCH/POST outcall has finished, because the IC
        // does not necessarily wait for all outcalls to complete before a result
        // is delivered back to the canister: The IC only waits for sufficient
        // calls to complete to reach consensus on the result.
        if matches!(
            args.method,
            HttpMethod::PUT | HttpMethod::DELETE | HttpMethod::PATCH
        ) && !(min_responses == max_responses && max_responses == total_requests)
        {
            return Err(CanisterHttpRequestContextError::DeterministicResponseCountRequired);
        }

        let committee: BTreeSet<_> = node_ids
            .iter()
            .copied()
            .choose_multiple(rng, total_requests as usize)
            .into_iter()
            .collect();

        Ok(CanisterHttpRequestContext {
            request: Arc::new(request.clone()),
            url: args.url,
            max_response_bytes,
            headers: Arc::new(args.headers.get().iter().cloned().map(Into::into).collect()),
            body: args.body.map(Arc::new),
            http_method: args.method.into(),
            transform: args.transform.map(|transform| Arc::new(transform.into())),
            time,
            replication: Replication::Flexible {
                committee,
                min_responses,
                max_responses,
            },
            pricing_version,
            // The refund status is populated in `try_add_http_context_to_replicated_state`
            // based on the request's payment and the base fee.
            refund_status: RefundStatus::default(),
            registry_version,
            subnet_size: NumberOfNodes::from(n),
            cost_schedule,
        })
    }
}

/// The error that occurs when an end-user specifies an invalid
/// `max_response_bytes`
#[derive(Debug)]
pub struct InvalidMaxResponseBytes {
    min: u64,
    max: u64,
    given: u64,
}

/// The error occurs when the [`PrincipalId`] of the transform
/// function is invalid
#[derive(Debug)]
pub struct InvalidTransformPrincipalId {
    expected_principal_id: PrincipalId,
    actual_principal_id: PrincipalId,
}

/// Errors that can occur when converting from (time, request, [`CanisterHttpRequestArgs`]) to
/// an [`CanisterHttpRequestContext`].
#[derive(Debug)]
pub enum CanisterHttpRequestContextError {
    MaxResponseBytes(InvalidMaxResponseBytes),
    TransformPrincipalId(InvalidTransformPrincipalId),
    UrlTooLong(usize),
    TooManyHeaders(usize),
    TooLongHeaderName(usize),
    TooLongHeaderValue(usize),
    TooLargeHeaders(usize),
    /// The headers and body of a request, or of a response, exceed `limit` bytes.
    TooLargeRequest {
        size: u64,
        limit: u64,
    },
    NoNodesAvailableForDelegation,
    DeterministicResponseCountRequired,
    InvalidReplicationCounts(String),
}

impl From<CanisterHttpRequestContextError> for UserError {
    fn from(err: CanisterHttpRequestContextError) -> Self {
        match err {
            CanisterHttpRequestContextError::MaxResponseBytes(err) => UserError::new(
                ErrorCode::CanisterRejectedMessage,
                format!(
                    "max_response_bytes expected to be in the range [{}..{}], got {}",
                    err.min, err.max, err.given
                ),
            ),
            CanisterHttpRequestContextError::TransformPrincipalId(err) => UserError::new(
                ErrorCode::CanisterRejectedMessage,
                format!(
                    "transform principal id expected to be {}, got {}",
                    err.expected_principal_id, err.actual_principal_id,
                ),
            ),
            CanisterHttpRequestContextError::UrlTooLong(url_size) => UserError::new(
                ErrorCode::CanisterRejectedMessage,
                format!("url size {url_size} exceeds {MAX_CANISTER_HTTP_URL_SIZE}"),
            ),
            CanisterHttpRequestContextError::TooManyHeaders(num_headers) => UserError::new(
                ErrorCode::CanisterRejectedMessage,
                format!(
                    "number of all http headers {num_headers} exceeds {MAX_CANISTER_HTTP_HEADER_NUM}"
                ),
            ),
            CanisterHttpRequestContextError::TooLongHeaderName(name_size) => UserError::new(
                ErrorCode::CanisterRejectedMessage,
                format!(
                    "number of bytes to represent some http header name {name_size} exceeds {MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH}"
                ),
            ),
            CanisterHttpRequestContextError::TooLongHeaderValue(value_size) => UserError::new(
                ErrorCode::CanisterRejectedMessage,
                format!(
                    "number of bytes to represent some http header value {value_size} exceeds {MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH}"
                ),
            ),
            CanisterHttpRequestContextError::TooLargeHeaders(total_header_size) => UserError::new(
                ErrorCode::CanisterRejectedMessage,
                format!(
                    "total number of bytes to represent all http header names and values {total_header_size} exceeds {MAX_CANISTER_HTTP_HEADER_TOTAL_SIZE}"
                ),
            ),
            CanisterHttpRequestContextError::TooLargeRequest { size, limit } => UserError::new(
                ErrorCode::CanisterRejectedMessage,
                format!(
                    "total number of bytes to represent all http header names and values and http body {size} exceeds {limit}"
                ),
            ),
            CanisterHttpRequestContextError::NoNodesAvailableForDelegation => UserError::new(
                ErrorCode::CanisterRejectedMessage,
                "No nodes available for delegation for non-replicated canister HTTP request."
                    .to_string(),
            ),
            CanisterHttpRequestContextError::DeterministicResponseCountRequired => UserError::new(
                ErrorCode::CanisterRejectedMessage,
                "The requested HTTP method is only allowed for non-replicated requests, \
                or flexible requests with min_responses = max_responses = total_requests."
                    .to_string(),
            ),
            CanisterHttpRequestContextError::InvalidReplicationCounts(msg) => {
                UserError::new(ErrorCode::CanisterRejectedMessage, msg)
            }
        }
    }
}

/// Contains the information that the pool manager hands to the canister http
/// client to make a request
#[derive(Clone, Eq, PartialEq, Hash, Debug)]
pub struct CanisterHttpRequest {
    /// This requests unique identifier
    pub id: CanisterHttpRequestId,
    /// The context of the request which captures all the metadata about this request
    pub context: CanisterHttpRequestContext,
    /// The most up to date api boundary nodes address that should be used as a socks proxy in the case of a request to an IPv4 address.
    /// The addresses should be sent in the following format: `socks5://[<ip>]:<port>`, for example:
    /// `socks5://[2602:fb2b:110:10:506f:cff:feff:fe69]:1080`
    pub socks_proxy_addrs: Vec<String>,
    /// The time of the replicated state the request was dispatched from.
    pub dispatch_time: Time,
}

/// The content of a response after the transformation
#[derive(Clone, Eq, PartialEq, Hash, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(ExhaustiveSet))]
pub struct CanisterHttpResponse {
    pub id: CanisterHttpRequestId,
    pub content: CanisterHttpResponseContent,
}

impl CanisterHttpResponse {
    /// Same calculation as `Self::count_bytes` but from decomposed parts.
    pub const fn count_bytes_from_parts(content_size: usize) -> usize {
        size_of::<CanisterHttpRequestId>() + content_size
    }
}

impl CountBytes for CanisterHttpResponse {
    fn count_bytes(&self) -> usize {
        let CanisterHttpResponse { id: _, content } = &self;
        Self::count_bytes_from_parts(content.count_bytes())
    }
}

/// Content of a [`CanisterHttpResponse`]
#[derive(Clone, Eq, PartialEq, Hash, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(ExhaustiveSet))]
pub enum CanisterHttpResponseContent {
    /// In the case of a success, this will be the data returned by the server.
    Success(Vec<u8>),
    /// In case of a reject, this will be a [`CanisterHttpReject`], indicating why the
    /// request was rejected.
    Reject(CanisterHttpReject),
}

impl CanisterHttpResponseContent {
    pub fn is_reject(&self) -> bool {
        match self {
            CanisterHttpResponseContent::Success(_) => false,
            CanisterHttpResponseContent::Reject(_) => true,
        }
    }
}

impl CountBytes for CanisterHttpResponseContent {
    fn count_bytes(&self) -> usize {
        match self {
            CanisterHttpResponseContent::Success(payload) => payload.len(),
            CanisterHttpResponseContent::Reject(err) => err.count_bytes(),
        }
    }
}

/// If a [`CanisterHttpRequest`] is rejected, the [`CanisterHttpReject`] provides additional
/// information about the rejection.
#[derive(Clone, Eq, PartialEq, Hash, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(ExhaustiveSet))]
pub struct CanisterHttpReject {
    /// The [`RejectCode`] of the request
    pub reject_code: RejectCode,
    /// Error message to provide additional information
    pub message: String,
}

impl From<&CanisterHttpReject> for RejectContext {
    fn from(value: &CanisterHttpReject) -> RejectContext {
        RejectContext::new(value.reject_code, &value.message)
    }
}

impl CanisterHttpReject {
    /// Same calculation as `Self::count_bytes` but from decomposed parts.
    pub const fn count_bytes_from_parts(message_len: usize) -> usize {
        size_of::<RejectCode>() + message_len
    }
}

impl CountBytes for CanisterHttpReject {
    fn count_bytes(&self) -> usize {
        let CanisterHttpReject {
            reject_code: _,
            message,
        } = &self;
        Self::count_bytes_from_parts(message.len())
    }
}

/// A header to be included in a [`CanisterHttpRequest`].
#[derive(Clone, Eq, PartialEq, Hash, Debug, Deserialize, Serialize)]
pub struct CanisterHttpHeader {
    pub name: String,
    pub value: String,
}

impl From<HttpHeader> for CanisterHttpHeader {
    fn from(header: HttpHeader) -> Self {
        CanisterHttpHeader {
            name: header.name,
            value: header.value,
        }
    }
}

/// Specifies the HTTP method that is used in the [`CanisterHttpRequest`].
#[derive(Clone, Copy, Eq, PartialEq, Hash, Debug, Deserialize, EnumIter, Serialize)]
pub enum CanisterHttpMethod {
    GET = 1,
    POST = 2,
    HEAD = 3,
    PUT = 4,
    DELETE = 5,
    PATCH = 6,
}

impl CanisterHttpMethod {
    pub fn as_str(&self) -> &'static str {
        match self {
            CanisterHttpMethod::GET => "GET",
            CanisterHttpMethod::POST => "POST",
            CanisterHttpMethod::HEAD => "HEAD",
            CanisterHttpMethod::PUT => "PUT",
            CanisterHttpMethod::DELETE => "DELETE",
            CanisterHttpMethod::PATCH => "PATCH",
        }
    }
}

impl From<&CanisterHttpMethod> for pb_metadata::HttpMethod {
    fn from(http_method: &CanisterHttpMethod) -> Self {
        match http_method {
            CanisterHttpMethod::GET => pb_metadata::HttpMethod::Get,
            CanisterHttpMethod::POST => pb_metadata::HttpMethod::Post,
            CanisterHttpMethod::HEAD => pb_metadata::HttpMethod::Head,
            CanisterHttpMethod::PUT => pb_metadata::HttpMethod::Put,
            CanisterHttpMethod::DELETE => pb_metadata::HttpMethod::Delete,
            CanisterHttpMethod::PATCH => pb_metadata::HttpMethod::Patch,
        }
    }
}

impl TryFrom<pb_metadata::HttpMethod> for CanisterHttpMethod {
    type Error = ProxyDecodeError;

    fn try_from(http_method: pb_metadata::HttpMethod) -> Result<Self, Self::Error> {
        match http_method {
            pb_metadata::HttpMethod::Get => Ok(CanisterHttpMethod::GET),
            pb_metadata::HttpMethod::Post => Ok(CanisterHttpMethod::POST),
            pb_metadata::HttpMethod::Head => Ok(CanisterHttpMethod::HEAD),
            pb_metadata::HttpMethod::Put => Ok(CanisterHttpMethod::PUT),
            pb_metadata::HttpMethod::Delete => Ok(CanisterHttpMethod::DELETE),
            pb_metadata::HttpMethod::Patch => Ok(CanisterHttpMethod::PATCH),
            pb_metadata::HttpMethod::Unspecified => Err(ProxyDecodeError::ValueOutOfRange {
                typ: "ic_protobuf::state::system_metadata::v1::HttpMethod",
                err: "Unspecified HttpMethod".to_string(),
            }),
        }
    }
}

impl From<HttpMethod> for CanisterHttpMethod {
    fn from(method: HttpMethod) -> Self {
        match method {
            HttpMethod::GET => CanisterHttpMethod::GET,
            HttpMethod::POST => CanisterHttpMethod::POST,
            HttpMethod::HEAD => CanisterHttpMethod::HEAD,
            HttpMethod::PUT => CanisterHttpMethod::PUT,
            HttpMethod::DELETE => CanisterHttpMethod::DELETE,
            HttpMethod::PATCH => CanisterHttpMethod::PATCH,
        }
    }
}

/// A proof that the replicas have reached consensus on some [`CanisterHttpResponseContent`].
#[derive(Clone, Eq, PartialEq, Hash, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(ExhaustiveSet))]
pub struct CanisterHttpResponseWithConsensus {
    pub content: CanisterHttpResponse,
    pub proof: CanisterHttpResponseProof,
    /// The total amount of cycles spent by the subnet to produce this response.
    pub initial_spent: Cycles,
}

impl CountBytes for CanisterHttpResponseWithConsensus {
    fn count_bytes(&self) -> usize {
        let CanisterHttpResponseWithConsensus {
            content,
            proof,
            initial_spent,
        } = &self;
        proof.count_bytes() + content.count_bytes() + size_of_val(initial_spent)
    }
}

/// A collection of signature shares supporting the same [`CallbackId`] with different hashes.
///
/// This can be used as a proof that consensus can not be reached for this call
/// as sufficiently many nodes have seen divergent content.
#[derive(Clone, Eq, PartialEq, Hash, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(ExhaustiveSet))]
pub struct CanisterHttpResponseDivergence {
    pub shares: Vec<CanisterHttpResponseShare>,
}

impl CountBytes for CanisterHttpResponseDivergence {
    fn count_bytes(&self) -> usize {
        let CanisterHttpResponseDivergence { shares } = &self;
        shares.iter().map(|share| share.count_bytes()).sum()
    }
}

/// A per-replica receipt describing the cycles accounting outcome for a
/// single canister HTTP outcall.
#[derive(Clone, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(ExhaustiveSet))]
pub struct CanisterHttpPaymentReceipt {
    /// The amount of cycles, out of the per-replica allowance, that the replica
    /// has spent. The cycles to refund to the caller are derived downstream as
    /// `per_replica_allowance - spent`. On free subnets it may exceed the (zero)
    /// allowance, since it is only used for cost accounting, but it may never
    /// exceed [`MAX_HTTP_OUTCALL_SPEND_FREE_SUBNET`].
    ///
    /// Encoded as a pair of `u64`s: this struct is part of the CBOR signed bytes
    /// of [`CanisterHttpResponseReceipt`], and CBOR cannot represent a bare
    /// `u128` above `u64::MAX`.
    #[serde(with = "ic_types_cycles::serde_as_u64_pair")]
    pub spent: Cycles,
}

impl CountBytes for CanisterHttpPaymentReceipt {
    fn count_bytes(&self) -> usize {
        let Self { spent } = self;
        size_of_val(spent)
    }
}

/// The maximum cycles a single replica may report having spent on an HTTP
/// outcall when the subnet uses a [`CanisterCyclesCostSchedule::Free`] schedule.
///
/// Free subnets charge nothing, so the reported spend (used only for cost
/// accounting) is not bounded by the per-replica allowance. To keep it from
/// being arbitrarily large, it is instead bounded by this constant, which is
/// above the largest per-replica cost the pay-as-you-go tracker can ever compute
/// for a single outcall.
///
/// That maximum cost (see the fee formula in `ic-https-outcalls-pricing`) is
/// reached by a full 4 MB response of a bounded-wait call, downloaded over the
/// 60 s cap, transformed with the 5 B-instruction query limit, then gossiped as
/// another 4 MB response to every node of the subnet:
///
/// ```text
///     50 cycles/byte * 4_000_000 B                       =        200_000_000  (download)
///   + 300 cycles/ms  * 60_000 ms                         =         18_000_000  (latency)
///   + 1/13 cycle/instr * 5_000_000_000 instr             =        384_615_384  (transform)
///   + 50 cycles/byte/node * 4_000_000 B * N nodes        =    200_000_000 * N  (gossip)
///                                                        ≈ 6 * 10^8 + 2 * 10^8 * N cycles
/// ```
///
/// At 10^12 (1 trillion) this bound is not reached for subnets up to ~5_000 nodes. Because
/// the producer ([`CanisterHttpPaymentReceipt`] creation) and the validators enforce
/// this same bound, honest shares are never rejected for any choice of the constant;
/// a too-tight value would only under-report the spend metric, never break validation.
///
pub const MAX_HTTP_OUTCALL_SPEND_FREE_SUBNET: Cycles = Cycles::new(1_000_000_000_000);

impl CanisterHttpRequestContext {
    /// Returns the maximum cycles a single replica may report having `spent` on
    /// this outcall, derived from the cost schedule and per-replica allowance
    /// pinned in the context.
    ///
    /// On a [`CanisterCyclesCostSchedule::Normal`] schedule this is the
    /// `per_replica_allowance` (a replica may never spend more than it was
    /// granted). On a [`CanisterCyclesCostSchedule::Free`] schedule nothing is
    /// charged, so the spend is instead bounded by
    /// [`MAX_HTTP_OUTCALL_SPEND_FREE_SUBNET`].
    pub fn max_http_outcall_spend(&self) -> Cycles {
        match self.cost_schedule {
            CanisterCyclesCostSchedule::Free => MAX_HTTP_OUTCALL_SPEND_FREE_SUBNET,
            CanisterCyclesCostSchedule::Normal => self.refund_status.per_replica_allowance,
        }
    }

    /// Returns the maximum [`CanisterHttpResponseMetadata::content_size`] a single
    /// replica's response to this outcall may have, i.e. the size of the largest
    /// [`CanisterHttpResponseContent`] it could legitimately have produced.
    pub fn max_http_outcall_content_size(&self, is_reject: bool) -> u64 {
        if is_reject {
            MAX_CANISTER_HTTP_REJECT_BYTES
        } else {
            max_http_outcall_response_size(self.max_response_bytes)
        }
    }

    /// The total [`CountBytes`] of OK responses up to which the payload builder
    /// delivers this flexible outcall's responses, while its caller is on this subnet
    /// if `caller_is_local`.
    pub fn max_flexible_responses_size(&self, caller_is_local: bool) -> usize {
        if has_bounded_wait_limits(&self.request, caller_is_local) {
            MAX_BOUNDED_WAIT_FLEXIBLE_CANISTER_HTTP_RESPONSES_SIZE
        } else {
            MAX_FLEXIBLE_CANISTER_HTTP_RESPONSES_SIZE
        }
    }
}

/// The largest [`CanisterHttpResponseContent::Success`] an outcall with the given
/// `max_response_bytes` may deliver.
///
/// A response is delivered Candid-encoded, so it may exceed `max_response_bytes` by
/// [`CANDID_OVERHEAD_RESERVE_BYTES`].
pub fn max_http_outcall_response_size(max_response_bytes: Option<NumBytes>) -> u64 {
    max_response_bytes
        .map_or(DEFAULT_CANISTER_HTTP_MAX_RESPONSE_BYTES, |bytes| {
            bytes.get()
        })
        .saturating_add(CANDID_OVERHEAD_RESERVE_BYTES)
}

/// Metadata about some [`CanisterHttpResponseContent`].
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(ExhaustiveSet))]
pub struct CanisterHttpResponseMetadata {
    pub id: CallbackId,
    pub content_hash: CryptoHashOf<CanisterHttpResponse>,
    pub content_size: u32,
    pub is_reject: bool,
    pub replica_version: ReplicaVersion,
}

impl CountBytes for CanisterHttpResponseMetadata {
    fn count_bytes(&self) -> usize {
        let Self {
            id,
            content_hash,
            content_size,
            is_reject,
            replica_version,
        } = self;
        size_of_val(id)
            + content_hash.get_ref().0.len()
            + size_of_val(content_size)
            + size_of_val(is_reject)
            + replica_version.as_ref().len()
    }
}

/// The content a single replica signs over: the shared
/// [`CanisterHttpResponseMetadata`] together with that replica's own
/// [`CanisterHttpPaymentReceipt`].
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd, Hash, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(ExhaustiveSet))]
pub struct CanisterHttpResponseReceipt {
    pub metadata: CanisterHttpResponseMetadata,
    pub payment_receipt: CanisterHttpPaymentReceipt,
}

impl CountBytes for CanisterHttpResponseReceipt {
    fn count_bytes(&self) -> usize {
        let Self {
            metadata,
            payment_receipt,
        } = self;
        metadata.count_bytes() + payment_receipt.count_bytes()
    }
}

impl CanisterHttpResponseReceipt {
    pub fn id(&self) -> CallbackId {
        self.metadata.id
    }

    pub fn content_hash(&self) -> &CryptoHashOf<CanisterHttpResponse> {
        &self.metadata.content_hash
    }

    pub fn content_size(&self) -> u32 {
        self.metadata.content_size
    }

    pub fn is_reject(&self) -> bool {
        self.metadata.is_reject
    }

    pub fn replica_version(&self) -> &ReplicaVersion {
        &self.metadata.replica_version
    }

    pub fn spent(&self) -> Cycles {
        self.payment_receipt.spent
    }
}

impl crate::crypto::SignedBytesWithoutDomainSeparator for CanisterHttpResponseReceipt {
    fn write_signed_bytes_without_domain_separator(&self, bytes: &mut Vec<u8>) {
        serde_cbor::to_writer(bytes, &self).unwrap();
    }
}

/// A single signer's contribution to an aggregated proof: the
/// [`CanisterHttpPaymentReceipt`] that signer signed over, together with
/// their basic signature on the corresponding
/// [`CanisterHttpResponseReceipt`].
#[derive(Clone, Eq, PartialEq, Hash, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(ExhaustiveSet))]
pub struct CanisterHttpResponseSignature {
    pub payment_receipt: CanisterHttpPaymentReceipt,
    pub signature: BasicSigOf<CanisterHttpResponseReceipt>,
}

impl CountBytes for CanisterHttpResponseSignature {
    fn count_bytes(&self) -> usize {
        let Self {
            payment_receipt,
            signature,
        } = self;
        payment_receipt.count_bytes() + signature.get_ref().count_bytes()
    }
}

/// An aggregated proof for a canister HTTP response with consensus.
///
/// Holds the shared [`CanisterHttpResponseMetadata`] together with, for
/// each contributing signer, the [`CanisterHttpPaymentReceipt`] they
/// signed over and their basic signature (see [`CanisterHttpResponseSignature`]).
#[derive(Clone, Eq, PartialEq, Hash, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(ExhaustiveSet))]
pub struct CanisterHttpResponseProof {
    pub metadata: CanisterHttpResponseMetadata,
    pub signatures: BTreeMap<NodeId, CanisterHttpResponseSignature>,
}

impl CountBytes for CanisterHttpResponseProof {
    fn count_bytes(&self) -> usize {
        let Self {
            metadata,
            signatures,
        } = self;
        metadata.count_bytes()
            + signatures
                .values()
                .map(|s| std::mem::size_of::<NodeId>() + s.count_bytes())
                .sum::<usize>()
    }
}

/// A signature share of [`CanisterHttpResponseReceipt`].
pub type CanisterHttpResponseShare = BasicSigned<CanisterHttpResponseReceipt>;

/// Contains a share and optionally the full response.
///
/// This is the artifact that will actually be gossiped.
#[derive(Clone, Debug, PartialEq)]
pub struct CanisterHttpResponseArtifact {
    pub share: CanisterHttpResponseShare,
    // The response should not be included in the case of fully replicated outcalls, where
    // every replica produces it itself; nor in the case of an outcall that has already been
    // responded to, where the share is nothing but a receipt for the cycles that were spent.
    pub response: Option<CanisterHttpResponse>,
}

impl IdentifiableArtifact for CanisterHttpResponseArtifact {
    const NAME: &'static str = "canisterhttp";
    type Id = CanisterHttpResponseId;
    fn id(&self) -> Self::Id {
        self.share.clone()
    }
}

impl PbArtifact for CanisterHttpResponseArtifact {
    type PbId = ic_protobuf::types::v1::CanisterHttpShare;
    type PbIdError = ProxyDecodeError;
    type PbMessage = ic_protobuf::types::v1::CanisterHttpArtifact;
    type PbMessageError = ProxyDecodeError;

    fn check_integrity(&self) -> bool {
        self.response
            .as_ref()
            .is_none_or(|response| &crypto_hash(response) == self.share.content.content_hash())
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        CanisterId,
        crypto::{BasicSig, CryptoHash, Signed, SignedBytesWithoutDomainSeparator},
        messages::NO_DEADLINE,
        time::{CoarseTime, UNIX_EPOCH},
    };

    use super::*;

    use assert_matches::assert_matches;
    use candid::Principal;
    use ic_crypto_test_utils_reproducible_rng::ReproducibleRng;
    use ic_management_canister_types_private::{
        BoundedHttpHeaders, CanisterHttpRequestArgs, FlexibleCanisterHttpRequestArgs, HttpHeader,
        HttpMethod, ReplicationCounts, TransformFunc,
    };
    use ic_types_test_utils::ids::node_test_id;
    use rstest::rstest;
    use std::str::FromStr;
    use strum::IntoEnumIterator;

    #[test]
    fn replication_kind_all_as_str_is_stable_and_distinct() {
        assert_eq!(
            ReplicationKind::all_as_str(),
            ["fully_replicated", "flexible", "non_replicated"]
        );

        let distinct: BTreeSet<&str> = ReplicationKind::all_as_str().into_iter().collect();
        assert_eq!(
            distinct.len(),
            <ReplicationKind as strum::EnumCount>::COUNT,
            "every replication kind must have its own label value"
        );
    }

    /// The signed bytes of a [`CanisterHttpResponseReceipt`] must round-trip, for
    /// any `spent` amount in the whole `Cycles` (`u128`) range.
    ///
    /// CBOR cannot represent a bare integer above `u64::MAX`, so a receipt holding
    /// a transparently serialized `Cycles` used to panic while being signed or
    /// verified.
    #[test]
    fn signed_bytes_of_exhaustive_receipts_round_trip() {
        use crate::exhaustive::ExhaustiveSet;
        use ic_crypto_test_utils_reproducible_rng::reproducible_rng;

        let mut rng = reproducible_rng();
        let receipts = CanisterHttpResponseReceipt::exhaustive_set(&mut rng);
        assert!(receipts.iter().any(|r| r.spent() > Cycles::from(u64::MAX)));

        for receipt in receipts {
            let mut bytes = Vec::new();
            receipt.write_signed_bytes_without_domain_separator(&mut bytes);
            assert!(!bytes.is_empty());

            let decoded: CanisterHttpResponseReceipt = serde_cbor::from_slice(&bytes)
                .unwrap_or_else(|err| panic!("failed to decode {receipt:?}: {err}"));
            assert_eq!(receipt, decoded);
        }
    }

    /// The signed bytes must distinguish receipts that differ only in `spent`,
    /// including beyond `u64::MAX`.
    #[test]
    fn signed_bytes_are_injective_in_spent() {
        let signed_bytes = |spent: Cycles| {
            let mut bytes = Vec::new();
            CanisterHttpResponseReceipt {
                metadata: CanisterHttpResponseMetadata {
                    id: CallbackId::new(1),
                    content_hash: CryptoHashOf::new(CryptoHash(vec![0; 32])),
                    content_size: 0,
                    is_reject: false,
                    replica_version: ReplicaVersion::from_str("foobar_version").unwrap(),
                },
                payment_receipt: CanisterHttpPaymentReceipt { spent },
            }
            .write_signed_bytes_without_domain_separator(&mut bytes);
            bytes
        };

        let amounts = [
            Cycles::zero(),
            Cycles::new(1),
            Cycles::from(u64::MAX),
            Cycles::from(u64::MAX) + Cycles::new(1),
            Cycles::new(u128::MAX),
        ];
        let encodings: BTreeSet<_> = amounts.iter().map(|spent| signed_bytes(*spent)).collect();
        assert_eq!(encodings.len(), amounts.len());
    }

    /// A share of `response`, as the replica that made the outcall would sign it.
    fn share_of(response: &CanisterHttpResponse) -> CanisterHttpResponseShare {
        Signed {
            content: CanisterHttpResponseReceipt {
                metadata: CanisterHttpResponseMetadata {
                    id: response.id,
                    content_hash: crypto_hash(response),
                    content_size: response.content.count_bytes() as u32,
                    is_reject: response.content.is_reject(),
                    replica_version: ReplicaVersion::from_str("foobar_version").unwrap(),
                },
                payment_receipt: CanisterHttpPaymentReceipt {
                    spent: Cycles::zero(),
                },
            },
            signature: BasicSignature {
                signature: BasicSigOf::new(BasicSig(vec![])),
                signer: node_test_id(1),
            },
        }
    }

    /// The share covers the response only by its hash, so an artifact passes the integrity check
    /// only with the response that hash is of, or without one.
    #[test]
    fn artifact_integrity_check_covers_the_response() {
        let response = CanisterHttpResponse {
            id: CallbackId::new(1),
            content: CanisterHttpResponseContent::Success(b"response".to_vec()),
        };
        let share = share_of(&response);
        let artifact = |response| CanisterHttpResponseArtifact {
            share: share.clone(),
            response,
        };
        let other_response = CanisterHttpResponse {
            id: CallbackId::new(1),
            content: CanisterHttpResponseContent::Success(b"other response".to_vec()),
        };

        assert!(artifact(Some(response)).check_integrity());
        assert!(artifact(None).check_integrity());
        assert!(!artifact(Some(other_response)).check_integrity());
    }

    #[test]
    fn canister_http_threshold_tolerates_a_third_of_the_committee() {
        // The concrete quorums, including the subnet sizes the pricing tests use.
        for (committee_size, expected) in [
            (0, 1),
            (1, 1),
            (2, 2),
            (3, 3),
            (4, 3),
            (7, 5),
            (13, 9),
            (28, 19),
            (34, 23),
            (40, 27),
        ] {
            assert_eq!(
                canister_http_threshold(committee_size),
                expected,
                "committee of {committee_size}"
            );
        }
        for committee_size in 0..=64 {
            let threshold = canister_http_threshold(committee_size);
            // Never zero, so that a fee can be split into that many shares ...
            assert!(threshold >= 1, "committee of {committee_size}");
            // ... never more than the committee that has to reach it ...
            assert!(
                threshold <= committee_size.max(1),
                "committee of {committee_size}"
            );
            // ... and always a strict majority, so two disjoint sets cannot both reach it.
            assert!(
                2 * threshold > committee_size,
                "committee of {committee_size}"
            );
        }
    }

    #[test]
    fn max_canister_http_reject_bytes_is_the_size_of_the_largest_reject() {
        // The pricing of an outcall floors every response size at this constant (see
        // `ic_https_outcalls_pricing::fees::max_consensus_fee`), so it has to be the
        // `content_size` of an actual maximally large reject rather than an
        // approximation of it.
        let largest = CanisterHttpResponseContent::Reject(CanisterHttpReject {
            reject_code: RejectCode::SysTransient,
            message: "x".repeat(MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES),
        });
        assert_eq!(largest.count_bytes() as u64, MAX_CANISTER_HTTP_REJECT_BYTES);
    }

    #[test]
    fn test_request_arg_variable_size() {
        let context = CanisterHttpRequestContext {
            url: "https://example.com".to_string(),
            headers: Arc::new(vec![CanisterHttpHeader {
                name: "hi".to_string(),
                value: "bye".to_string(),
            }]),
            body: Some(Arc::new(vec![0; 1024])),
            max_response_bytes: None,
            http_method: CanisterHttpMethod::GET,
            transform: Some(Arc::new(Transform {
                method_name: "willchange".to_string(),
                context: vec![],
            })),
            request: Arc::new(Request {
                receiver: CanisterId::ic_00(),
                sender: CanisterId::ic_00(),
                sender_reply_callback: CallbackId::from(3),
                payment: Cycles::new(10),
                method_name: "tansform".to_string(),
                method_payload: Vec::new(),
                metadata: Default::default(),
                deadline: NO_DEADLINE,
                effective_canister_id: None,
            }),
            time: UNIX_EPOCH,
            replication: Replication::FullyReplicated,
            pricing_version: PricingVersion::Legacy,
            refund_status: RefundStatus::default(),
            registry_version: RegistryVersion::from(1),
            subnet_size: NumberOfNodes::from(13),
            cost_schedule: CanisterCyclesCostSchedule::Normal,
        };

        let expected_size = context.url.len()
            + context
                .headers
                .iter()
                .map(|h| h.name.len() + h.value.len())
                .sum::<usize>()
            + context.body.as_ref().map_or(0, |b| b.len())
            + context.transform.as_ref().map_or(0, |transform| {
                transform.method_name.len() + transform.context.len()
            });

        assert_eq!(
            context.variable_parts_size(),
            NumBytes::from(expected_size as u64)
        );
    }

    #[test]
    fn effective_deadline_is_the_earlier_of_protocol_timeout_and_a_second_past_deadline() {
        let time = UNIX_EPOCH + Duration::from_secs(100);
        let with_deadline = |deadline| CanisterHttpRequestContext {
            url: "https://example.com".to_string(),
            headers: Arc::new(vec![]),
            body: None,
            max_response_bytes: None,
            http_method: CanisterHttpMethod::GET,
            transform: None,
            request: Arc::new(Request {
                receiver: CanisterId::ic_00(),
                sender: CanisterId::ic_00(),
                sender_reply_callback: CallbackId::from(3),
                payment: Cycles::new(10),
                method_name: "http_request".to_string(),
                method_payload: Vec::new(),
                metadata: Default::default(),
                deadline,
                effective_canister_id: None,
            }),
            time,
            replication: Replication::FullyReplicated,
            pricing_version: PricingVersion::Legacy,
            refund_status: RefundStatus::default(),
            registry_version: RegistryVersion::from(1),
            subnet_size: NumberOfNodes::from(13),
            cost_schedule: CanisterCyclesCostSchedule::Normal,
        };
        let protocol_timeout = time + CANISTER_HTTP_TIMEOUT_INTERVAL;

        assert_eq!(
            with_deadline(NO_DEADLINE).effective_deadline(),
            protocol_timeout
        );
        let early = CoarseTime::from_secs_since_unix_epoch(105);
        assert_eq!(
            with_deadline(early).effective_deadline(),
            Time::from(early) + Duration::from_secs(1)
        );
        let late = CoarseTime::from_secs_since_unix_epoch(1_000);
        assert_eq!(with_deadline(late).effective_deadline(), protocol_timeout);
    }

    #[test]
    fn test_request_arg_variable_size_some_empty() {
        let context = CanisterHttpRequestContext {
            url: "https://example.com".to_string(),
            headers: Arc::new(vec![]),
            body: None,
            max_response_bytes: None,
            http_method: CanisterHttpMethod::GET,
            transform: Some(Arc::new(Transform {
                method_name: "willchange".to_string(),
                context: vec![],
            })),
            request: Arc::new(Request {
                receiver: CanisterId::ic_00(),
                sender: CanisterId::ic_00(),
                sender_reply_callback: CallbackId::from(3),
                payment: Cycles::new(10),
                method_name: "tansform".to_string(),
                method_payload: Vec::new(),
                metadata: Default::default(),
                deadline: NO_DEADLINE,
                effective_canister_id: None,
            }),
            time: UNIX_EPOCH,
            replication: Replication::FullyReplicated,
            pricing_version: PricingVersion::Legacy,
            refund_status: RefundStatus::default(),
            registry_version: RegistryVersion::from(1),
            subnet_size: NumberOfNodes::from(13),
            cost_schedule: CanisterCyclesCostSchedule::Normal,
        };

        let expected_size = context.url.len()
            + context.transform.as_ref().map_or(0, |transform| {
                transform.method_name.len() + transform.context.len()
            });
        assert_eq!(
            context.variable_parts_size(),
            NumBytes::from(expected_size as u64)
        );
    }

    #[test]
    fn canister_http_method_proto_round_trip() {
        for initial in CanisterHttpMethod::iter() {
            let encoded = pb_metadata::HttpMethod::from(&initial);
            let round_trip = CanisterHttpMethod::try_from(encoded).unwrap();

            assert_eq!(initial, round_trip);
        }
    }

    #[test]
    fn compatibility_for_canister_http_method() {
        // If this fails, you are making a potentially incompatible change to `CanisterHttpMethod`.
        // See note [Handling changes to Enums in Replicated State] for how to proceed.
        assert_eq!(
            CanisterHttpMethod::iter()
                .map(|x| x as i32)
                .collect::<Vec<i32>>(),
            [1, 2, 3, 4, 5, 6]
        );
    }

    #[test]
    fn canister_http_request_context_proto_round_trip() {
        let replications = [
            Replication::FullyReplicated,
            Replication::NonReplicated(node_test_id(42)),
            Replication::Flexible {
                committee: BTreeSet::from([node_test_id(1), node_test_id(2), node_test_id(3)]),
                min_responses: 2,
                max_responses: 3,
            },
        ];

        for replication in replications {
            for pricing_version in [PricingVersion::Legacy, PricingVersion::PayAsYouGo] {
                let initial = CanisterHttpRequestContext {
                    url: "https://example.com".to_string(),
                    headers: Arc::new(vec![CanisterHttpHeader {
                        name: "Content-Type".to_string(),
                        value: "application/json".to_string(),
                    }]),
                    body: Some(Arc::new(b"{\"hello\":\"world\"}".to_vec())),
                    max_response_bytes: Some(NumBytes::from(1234)),
                    http_method: CanisterHttpMethod::POST,
                    transform: Some(Arc::new(Transform {
                        method_name: "transform_response".to_string(),
                        context: vec![1, 2, 3],
                    })),
                    request: Arc::new(Request {
                        receiver: CanisterId::ic_00(),
                        sender: CanisterId::ic_00(),
                        sender_reply_callback: CallbackId::from(3),
                        payment: Cycles::new(10),
                        method_name: "transform".to_string(),
                        method_payload: Vec::new(),
                        metadata: Default::default(),
                        deadline: NO_DEADLINE,
                        effective_canister_id: None,
                    }),
                    time: UNIX_EPOCH,
                    replication: replication.clone(),
                    pricing_version,
                    refund_status: RefundStatus {
                        refundable_cycles: Cycles::new(13_000_000),
                        per_replica_allowance: Cycles::new(1_000_000),
                        refunded_cycles: Cycles::new(123),
                        refunding_nodes: BTreeSet::from([node_test_id(1), node_test_id(2)]),
                    },
                    registry_version: RegistryVersion::from(7),
                    subnet_size: NumberOfNodes::from(13),
                    cost_schedule: CanisterCyclesCostSchedule::Free,
                };

                let pb: pb_metadata::CanisterHttpRequestContext = (&initial).into();
                let round_trip: CanisterHttpRequestContext = pb.try_into().unwrap();
                assert_eq!(initial, round_trip);
            }
        }
    }

    #[test]
    fn canister_http_request_context_cost_schedule_proto_round_trip() {
        let base = CanisterHttpRequestContext {
            request: Arc::new(Request {
                receiver: CanisterId::ic_00(),
                sender: CanisterId::ic_00(),
                sender_reply_callback: CallbackId::from(3),
                payment: Cycles::new(10),
                method_name: "transform".to_string(),
                method_payload: Vec::new(),
                metadata: Default::default(),
                deadline: NO_DEADLINE,
                effective_canister_id: None,
            }),
            url: "https://example.com".to_string(),
            max_response_bytes: None,
            headers: Arc::new(vec![]),
            body: None,
            http_method: CanisterHttpMethod::GET,
            transform: None,
            time: UNIX_EPOCH,
            replication: Replication::FullyReplicated,
            pricing_version: PricingVersion::Legacy,
            refund_status: RefundStatus::default(),
            registry_version: RegistryVersion::from(1),
            subnet_size: NumberOfNodes::from(13),
            cost_schedule: CanisterCyclesCostSchedule::Normal,
        };

        // Every populated cost schedule round-trips unchanged.
        for cost_schedule in [
            CanisterCyclesCostSchedule::Normal,
            CanisterCyclesCostSchedule::Free,
        ] {
            let initial = CanisterHttpRequestContext {
                cost_schedule,
                ..base.clone()
            };

            let pb: pb_metadata::CanisterHttpRequestContext = (&initial).into();
            let round_trip: CanisterHttpRequestContext = pb.try_into().unwrap();
            assert_eq!(round_trip.cost_schedule, cost_schedule);
            assert_eq!(initial, round_trip);
        }
    }

    #[rstest]
    #[case(HttpMethod::PUT)]
    #[case(HttpMethod::DELETE)]
    #[case(HttpMethod::PATCH)]
    fn put_delete_requires_non_replicated(#[case] method: HttpMethod) {
        let node_ids = BTreeSet::from([node_test_id(1)]);
        let expected_method: CanisterHttpMethod = method.into();

        // Method with is_replicated None -> rejected.
        let args = dummy_args(method, None);
        let result = generate_context(&node_ids, args);
        assert_matches!(
            result,
            Err(CanisterHttpRequestContextError::DeterministicResponseCountRequired)
        );

        // Method with is_replicated Some(true) -> rejected.
        let args = dummy_args(method, Some(true));
        let result = generate_context(&node_ids, args);
        assert_matches!(
            result,
            Err(CanisterHttpRequestContextError::DeterministicResponseCountRequired)
        );

        // Method with is_replicated Some(false) -> accepted.
        let args = dummy_args(method, Some(false));
        let result = generate_context(&node_ids, args);
        assert_matches!(
            result,
            Ok(ctx) => {
                assert_eq!(ctx.http_method, expected_method);
                assert_matches!(ctx.replication, Replication::NonReplicated(_));
            }
        );
    }

    #[test]
    fn rejects_invalid_transform_principal() {
        let node_ids = BTreeSet::from([node_test_id(1)]);
        let wrong_principal = PrincipalId::new_user_test_id(42);
        assert_ne!(dummy_request().sender.get(), wrong_principal);
        let mut args = dummy_args(HttpMethod::GET, None);
        args.transform = Some(TransformContext {
            function: TransformFunc(candid::Func {
                principal: Principal::from(wrong_principal),
                method: "transform".to_string(),
            }),
            context: vec![],
        });

        let result = generate_context(&node_ids, args);

        assert_matches!(
            result,
            Err(CanisterHttpRequestContextError::TransformPrincipalId(_))
        );
    }

    #[test]
    fn rejects_empty_node_ids() {
        let node_ids = BTreeSet::new();
        let args = dummy_args(HttpMethod::GET, None);

        let result = generate_context(&node_ids, args);

        assert_matches!(
            result,
            Err(CanisterHttpRequestContextError::NoNodesAvailableForDelegation)
        );
    }

    #[test]
    fn flexible_rejects_invalid_transform_principal() {
        let node_ids = BTreeSet::from([node_test_id(1)]);
        let wrong_principal = PrincipalId::new_user_test_id(42);
        assert_ne!(dummy_request().sender.get(), wrong_principal);
        let mut args = dummy_flexible_args(None);
        args.transform = Some(TransformContext {
            function: TransformFunc(candid::Func {
                principal: wrong_principal.into(),
                method: "transform".to_string(),
            }),
            context: vec![],
        });

        let result = generate_flexible_context(&node_ids, args);

        assert_matches!(
            result,
            Err(CanisterHttpRequestContextError::TransformPrincipalId(_))
        );
    }

    #[test]
    fn flexible_rejects_url_too_long() {
        let node_ids = BTreeSet::from([node_test_id(1)]);
        let mut args = dummy_flexible_args(None);
        args.url = "a".repeat(MAX_CANISTER_HTTP_URL_SIZE + 1);

        let result = generate_flexible_context(&node_ids, args);

        assert_matches!(result, Err(CanisterHttpRequestContextError::UrlTooLong(_)));
    }

    #[test]
    fn flexible_rejects_headers_too_large() {
        let node_ids = BTreeSet::from([node_test_id(1)]);

        let headers = vec![HttpHeader {
            name: "X-Big".to_string(),
            value: "v".repeat(MAX_CANISTER_HTTP_HEADER_TOTAL_SIZE + 1),
        }];
        let args = FlexibleCanisterHttpRequestArgs {
            url: "https://example.com".to_string(),
            max_response_bytes: None,
            headers: BoundedHttpHeaders::new(headers),
            body: None,
            method: HttpMethod::GET,
            transform: None,
            replication: None,
        };

        let result = generate_flexible_context(&node_ids, args);

        assert_matches!(
            result,
            Err(CanisterHttpRequestContextError::TooLongHeaderValue(_))
        );
    }

    #[test]
    fn flexible_rejects_total_requests_zero() {
        let node_ids = BTreeSet::from([node_test_id(1), node_test_id(2), node_test_id(3)]);
        let args = dummy_flexible_args(Some(ReplicationCounts {
            total_requests: 0,
            min_responses: 0,
            max_responses: 0,
        }));

        let result = generate_flexible_context(&node_ids, args);

        assert_matches!(
            result,
            Err(CanisterHttpRequestContextError::InvalidReplicationCounts(msg))
            if msg.contains("total_requests (0) must be at least 1")
        );
    }

    #[test]
    fn flexible_rejects_total_requests_greater_than_node_count() {
        let node_ids = BTreeSet::from([node_test_id(1), node_test_id(2)]);
        let args = dummy_flexible_args(Some(ReplicationCounts {
            total_requests: 3,
            min_responses: 1,
            max_responses: 3,
        }));

        let result = generate_flexible_context(&node_ids, args);

        assert_matches!(
            result,
            Err(CanisterHttpRequestContextError::InvalidReplicationCounts(msg))
            if msg.contains("total_requests (3) must not exceed the number of available nodes (2)")
        );
    }

    #[test]
    fn flexible_rejects_min_greater_than_max() {
        let node_ids = BTreeSet::from([node_test_id(1), node_test_id(2), node_test_id(3)]);
        let args = dummy_flexible_args(Some(ReplicationCounts {
            total_requests: 3,
            min_responses: 3,
            max_responses: 2,
        }));

        let result = generate_flexible_context(&node_ids, args);

        assert_matches!(
            result,
            Err(CanisterHttpRequestContextError::InvalidReplicationCounts(msg))
            if msg.contains("min_responses (3) must not exceed max_responses (2)")
        );
    }

    #[test]
    fn flexible_rejects_max_greater_than_total() {
        let node_ids = BTreeSet::from([node_test_id(1), node_test_id(2), node_test_id(3)]);
        let args = dummy_flexible_args(Some(ReplicationCounts {
            total_requests: 2,
            min_responses: 1,
            max_responses: 3,
        }));

        let result = generate_flexible_context(&node_ids, args);

        assert_matches!(
            result,
            Err(CanisterHttpRequestContextError::InvalidReplicationCounts(msg))
            if msg.contains("max_responses (3) must not exceed total_requests (2)")
        );
    }

    #[test]
    fn flexible_defaults_when_replication_is_none() {
        let node_ids: BTreeSet<NodeId> = (1..=13).map(node_test_id).collect();
        let n = node_ids.len() as u32;
        let args = dummy_flexible_args(None);

        let result = generate_flexible_context(&node_ids, args);

        assert_matches!(
            result,
            Ok(CanisterHttpRequestContext {
                replication: Replication::Flexible {
                    committee,
                    min_responses,
                    max_responses,
                },
                ..
            }) if committee.len() == n as usize
                && min_responses == (2 * n) / 3 + 1 // floor(2/3 * 13) + 1 = 8 + 1 = 9
                && max_responses == n
                && committee.is_subset(&node_ids)
        );
    }

    #[test]
    fn flexible_defaults_no_nodes_rejected() {
        let node_ids = BTreeSet::new();
        let args = dummy_flexible_args(None);

        let result = generate_flexible_context(&node_ids, args);

        assert_matches!(
            result,
            Err(CanisterHttpRequestContextError::NoNodesAvailableForDelegation)
        );
    }

    #[test]
    fn flexible_committee_selection() {
        let node_ids: BTreeSet<NodeId> = (1..=10).map(node_test_id).collect();
        let args = dummy_flexible_args(Some(ReplicationCounts {
            total_requests: 4,
            min_responses: 2,
            max_responses: 4,
        }));

        let ctx = generate_flexible_context(&node_ids, args);

        assert_matches!(
            ctx,
            Ok(CanisterHttpRequestContext {
                replication: Replication::Flexible {
                    committee,
                    min_responses,
                    max_responses,
                },
                ..
            }) if committee.len() == 4
                && min_responses == 2
                && max_responses == 4
                && committee.is_subset(&node_ids)
        );
    }

    #[test]
    fn flexible_max_response_bytes_defaults_to_none() {
        let node_ids = BTreeSet::from([node_test_id(1), node_test_id(2), node_test_id(3)]);
        let args = dummy_flexible_args(Some(ReplicationCounts {
            total_requests: 2,
            min_responses: 1,
            max_responses: 2,
        }));

        let ctx = generate_flexible_context(&node_ids, args);

        assert_matches!(
            ctx,
            Ok(CanisterHttpRequestContext {
                max_response_bytes: None,
                ..
            })
        );
    }

    #[test]
    fn flexible_accepts_max_response_bytes_at_limit() {
        let node_ids = BTreeSet::from([node_test_id(1), node_test_id(2), node_test_id(3)]);
        let mut args = dummy_flexible_args(Some(ReplicationCounts {
            total_requests: 2,
            min_responses: 1,
            max_responses: 2,
        }));
        args.max_response_bytes = Some(MAX_CANISTER_HTTP_RESPONSE_BYTES);

        let ctx = generate_flexible_context(&node_ids, args);

        assert_matches!(
            ctx,
            Ok(CanisterHttpRequestContext {
                max_response_bytes: Some(bytes),
                ..
            }) if bytes == NumBytes::from(MAX_CANISTER_HTTP_RESPONSE_BYTES)
        );
    }

    #[test]
    fn flexible_rejects_max_response_bytes_too_large() {
        let node_ids = BTreeSet::from([node_test_id(1), node_test_id(2), node_test_id(3)]);
        let mut args = dummy_flexible_args(Some(ReplicationCounts {
            total_requests: 2,
            min_responses: 1,
            max_responses: 2,
        }));
        args.max_response_bytes = Some(MAX_CANISTER_HTTP_RESPONSE_BYTES + 1);

        let result = generate_flexible_context(&node_ids, args);

        assert_matches!(
            result,
            Err(CanisterHttpRequestContextError::MaxResponseBytes(_))
        );
    }

    #[test]
    fn flexible_permits_zero_min_responses() {
        let node_ids = BTreeSet::from([node_test_id(1), node_test_id(2), node_test_id(3)]);

        let args = dummy_flexible_args(Some(ReplicationCounts {
            total_requests: 3,
            min_responses: 0,
            max_responses: 3,
        }));
        let ctx = generate_flexible_context(&node_ids, args);

        assert_matches!(
            ctx,
            Ok(CanisterHttpRequestContext {
                replication: Replication::Flexible {
                    min_responses,
                    max_responses,
                    committee,
                },
                ..
            }) if min_responses == 0
                 && max_responses == 3
                 && committee.len() == 3
                 && committee.is_subset(&node_ids)
        );
    }

    #[test]
    fn flexible_permits_zero_max_responses() {
        let node_ids = BTreeSet::from([node_test_id(1), node_test_id(2)]);

        for total_requests in 1..=node_ids.len() {
            let args = dummy_flexible_args(Some(ReplicationCounts {
                total_requests: total_requests as u32,
                min_responses: 0,
                max_responses: 0,
            }));
            let ctx = generate_flexible_context(&node_ids, args);
            assert_matches!(
                ctx,
                Ok(CanisterHttpRequestContext {
                    replication: Replication::Flexible {
                        min_responses,
                        max_responses,
                        committee,
                    },
                    ..
                }) if min_responses == 0 && max_responses == 0
                     && committee.len() == total_requests
                     && committee.is_subset(&node_ids)
            );
        }
    }

    #[test]
    fn flexible_permits_all_equal_replication_values() {
        let node_ids = BTreeSet::from([node_test_id(1), node_test_id(2), node_test_id(3)]);
        let args = dummy_flexible_args(Some(ReplicationCounts {
            total_requests: 3,
            min_responses: 3,
            max_responses: 3,
        }));

        let ctx = generate_flexible_context(&node_ids, args);

        assert_matches!(
            ctx,
            Ok(CanisterHttpRequestContext {
                replication: Replication::Flexible {
                    min_responses,
                    max_responses,
                    committee,
                },
                ..
            }) if min_responses == 3
                 && max_responses == 3
                 && committee.len() == 3
                 && committee.is_subset(&node_ids)
        );
    }

    #[rstest]
    #[case(HttpMethod::PUT, 3, 2, 3, false)]
    #[case(HttpMethod::DELETE, 3, 2, 3, false)]
    #[case(HttpMethod::PATCH, 3, 2, 3, false)]
    #[case(HttpMethod::PUT, 3, 3, 3, true)]
    #[case(HttpMethod::DELETE, 3, 3, 3, true)]
    #[case(HttpMethod::PATCH, 3, 3, 3, true)]
    #[case(HttpMethod::PUT, 3, 2, 2, false)]
    #[case(HttpMethod::DELETE, 3, 2, 2, false)]
    #[case(HttpMethod::PATCH, 3, 2, 2, false)]
    fn flexible_methods_require_deterministic_response_counts(
        #[case] method: HttpMethod,
        #[case] total_requests: u32,
        #[case] min_responses: u32,
        #[case] max_responses: u32,
        #[case] should_succeed: bool,
    ) {
        let node_ids = BTreeSet::from([node_test_id(1), node_test_id(2), node_test_id(3)]);
        let mut args = dummy_flexible_args(Some(ReplicationCounts {
            total_requests,
            min_responses,
            max_responses,
        }));
        args.method = method;

        let result = generate_flexible_context(&node_ids, args);

        if should_succeed {
            let expected_method: CanisterHttpMethod = method.into();
            assert_matches!(
                result,
                Ok(CanisterHttpRequestContext {
                    http_method,
                    replication: Replication::Flexible {
                        min_responses: actual_min,
                        max_responses: actual_max,
                        committee,
                    },
                    ..
                }) if http_method == expected_method
                    && actual_min == min_responses
                    && actual_max == max_responses
                    && committee.len() == total_requests as usize
                    && committee.is_subset(&node_ids)
            );
        } else {
            assert_matches!(
                result,
                Err(CanisterHttpRequestContextError::DeterministicResponseCountRequired)
            );
        }
    }

    fn dummy_request() -> Request {
        Request {
            receiver: CanisterId::ic_00(),
            sender: CanisterId::ic_00(),
            sender_reply_callback: CallbackId::from(3),
            payment: Cycles::new(10),
            method_name: "http_request".to_string(),
            method_payload: Vec::new(),
            metadata: Default::default(),
            deadline: NO_DEADLINE,
            effective_canister_id: None,
        }
    }

    fn dummy_args(method: HttpMethod, is_replicated: Option<bool>) -> CanisterHttpRequestArgs {
        CanisterHttpRequestArgs {
            url: "https://example.com".to_string(),
            max_response_bytes: None,
            headers: BoundedHttpHeaders::new(vec![]),
            body: None,
            method,
            transform: None,
            is_replicated,
            pricing_version: None,
        }
    }

    fn dummy_flexible_args(
        replication: Option<ReplicationCounts>,
    ) -> FlexibleCanisterHttpRequestArgs {
        FlexibleCanisterHttpRequestArgs {
            url: "https://example.com".to_string(),
            max_response_bytes: None,
            headers: BoundedHttpHeaders::new(vec![]),
            body: None,
            method: HttpMethod::GET,
            transform: None,
            replication,
        }
    }

    /// A bounded-wait call from a canister on this subnet gets the larger limits; any
    /// other call the smaller ones.
    #[test]
    fn bounded_wait_calls_have_larger_size_limits() {
        let node_ids = BTreeSet::from([node_test_id(1)]);
        let bounded_wait = Request {
            deadline: CoarseTime::from_secs_since_unix_epoch(1),
            ..dummy_request()
        };
        let unbounded_wait = dummy_request();
        let args = |body_bytes: u64, max_response_bytes: u64| CanisterHttpRequestArgs {
            body: Some(vec![0; body_bytes as usize]),
            max_response_bytes: Some(max_response_bytes),
            ..dummy_args(HttpMethod::POST, None)
        };
        let flexible_args =
            |body_bytes: u64, max_response_bytes: u64| FlexibleCanisterHttpRequestArgs {
                body: Some(vec![0; body_bytes as usize]),
                max_response_bytes: Some(max_response_bytes),
                ..dummy_flexible_args(None)
            };
        let generate = |(request, caller_is_local): (&Request, bool), args| {
            CanisterHttpRequestContext::generate_from_args(
                UNIX_EPOCH,
                request,
                args,
                &node_ids,
                RegistryVersion::from(1),
                CanisterCyclesCostSchedule::Normal,
                &mut ReproducibleRng::new(),
                /* pay_as_you_go_enabled = */ false,
                caller_is_local,
            )
        };
        let generate_flexible = |(request, caller_is_local): (&Request, bool), args| {
            CanisterHttpRequestContext::generate_from_flexible_args(
                UNIX_EPOCH,
                request,
                args,
                &node_ids,
                RegistryVersion::from(1),
                CanisterCyclesCostSchedule::Normal,
                &mut ReproducibleRng::new(),
                PricingVersion::PayAsYouGo,
                caller_is_local,
            )
        };

        for (request, max_request_bytes, max_response_bytes) in [
            (
                (&bounded_wait, true),
                MAX_BOUNDED_WAIT_CANISTER_HTTP_REQUEST_BYTES,
                MAX_BOUNDED_WAIT_CANISTER_HTTP_RESPONSE_BYTES,
            ),
            (
                (&bounded_wait, false),
                MAX_CANISTER_HTTP_REQUEST_BYTES,
                MAX_CANISTER_HTTP_RESPONSE_BYTES,
            ),
            (
                (&unbounded_wait, true),
                MAX_CANISTER_HTTP_REQUEST_BYTES,
                MAX_CANISTER_HTTP_RESPONSE_BYTES,
            ),
        ] {
            assert_matches!(
                generate(request, args(max_request_bytes, max_response_bytes)),
                Ok(_)
            );
            assert_matches!(
                generate(request, args(max_request_bytes + 1, 0)),
                Err(CanisterHttpRequestContextError::TooLargeRequest { limit, .. })
                if limit == max_request_bytes
            );
            assert_matches!(
                generate(request, args(0, max_response_bytes + 1)),
                Err(CanisterHttpRequestContextError::MaxResponseBytes(err))
                if err.max == max_response_bytes
            );

            assert_matches!(
                generate_flexible(
                    request,
                    flexible_args(max_request_bytes, max_response_bytes)
                ),
                Ok(_)
            );
            assert_matches!(
                generate_flexible(request, flexible_args(max_request_bytes + 1, 0)),
                Err(CanisterHttpRequestContextError::TooLargeRequest { limit, .. })
                if limit == max_request_bytes
            );
            assert_matches!(
                generate_flexible(request, flexible_args(0, max_response_bytes + 1)),
                Err(CanisterHttpRequestContextError::MaxResponseBytes(err))
                if err.max == max_response_bytes
            );
        }
    }

    /// Generates a context from `args` and `node_ids`, filling in dummy values
    /// for the time, request, registry version, cost schedule, and
    /// rng.
    fn generate_context(
        node_ids: &BTreeSet<NodeId>,
        args: CanisterHttpRequestArgs,
    ) -> Result<CanisterHttpRequestContext, CanisterHttpRequestContextError> {
        CanisterHttpRequestContext::generate_from_args(
            UNIX_EPOCH,
            &dummy_request(),
            args,
            node_ids,
            RegistryVersion::from(1),
            CanisterCyclesCostSchedule::Normal,
            &mut ReproducibleRng::new(),
            /* pay_as_you_go_enabled = */ false,
            /* caller_is_local = */ true,
        )
    }

    /// Generates a context from flexible `args` and `node_ids`, filling in dummy
    /// values for the time, request, registry version, cost
    /// schedule, and rng.
    fn generate_flexible_context(
        node_ids: &BTreeSet<NodeId>,
        args: FlexibleCanisterHttpRequestArgs,
    ) -> Result<CanisterHttpRequestContext, CanisterHttpRequestContextError> {
        CanisterHttpRequestContext::generate_from_flexible_args(
            UNIX_EPOCH,
            &dummy_request(),
            args,
            node_ids,
            RegistryVersion::from(1),
            CanisterCyclesCostSchedule::Normal,
            &mut ReproducibleRng::new(),
            PricingVersion::PayAsYouGo,
            /* caller_is_local = */ true,
        )
    }
}

#[cfg(test)]
mod validate_http_headers_and_body_tests {
    use super::*;
    use assert_matches::assert_matches;
    use ic_management_canister_types_private::HttpHeader;

    #[test]
    fn test_empty_request() {
        let empty_headers: Vec<HttpHeader> = vec![];
        let empty_body = b"";
        assert!(
            validate_http_headers_and_body(
                &empty_headers,
                empty_body,
                MAX_CANISTER_HTTP_REQUEST_BYTES
            )
            .is_ok()
        );
    }

    #[test]
    fn test_valid_request() {
        let headers = vec![HttpHeader {
            name: "Content-Type".to_string(),
            value: "application/json".to_string(),
        }];
        let body = b"Hello";
        assert!(
            validate_http_headers_and_body(&headers, body, MAX_CANISTER_HTTP_REQUEST_BYTES).is_ok()
        );
    }

    #[test]
    fn test_headers_at_max_count() {
        // Create exactly the maximum allowed number of headers
        let headers = (0..MAX_CANISTER_HTTP_HEADER_NUM)
            .map(|i| HttpHeader {
                name: format!("Header-{i}"),
                value: "value".to_string(),
            })
            .collect::<Vec<_>>();
        let body = b"";

        let result =
            validate_http_headers_and_body(&headers, body, MAX_CANISTER_HTTP_REQUEST_BYTES);
        assert!(result.is_ok());
    }

    #[test]
    fn test_header_name_at_max_length() {
        // Create a header with name exactly at the limit
        let headers = vec![HttpHeader {
            name: "a".repeat(MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH),
            value: "value".to_string(),
        }];
        let body = b"";

        let result =
            validate_http_headers_and_body(&headers, body, MAX_CANISTER_HTTP_REQUEST_BYTES);
        assert!(result.is_ok());
    }

    #[test]
    fn test_header_value_at_max_length() {
        // Create a header with value exactly at the limit
        let headers = vec![HttpHeader {
            name: "Header".to_string(),
            value: "b".repeat(MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH),
        }];
        let body = b"";

        let result =
            validate_http_headers_and_body(&headers, body, MAX_CANISTER_HTTP_REQUEST_BYTES);
        assert!(result.is_ok());
    }

    #[test]
    fn test_headers_at_max_total_size() {
        // We'll keep the size of the header name and value to sum up to MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH.
        let headers_needed =
            MAX_CANISTER_HTTP_HEADER_TOTAL_SIZE / MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH;

        let headers = (0..headers_needed)
            .map(|i| {
                let header_name = format!("Header-{i}");
                HttpHeader {
                    name: header_name.clone(),
                    // Going over a single byte for each header value should do it.
                    value: "a"
                        .repeat(MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH - header_name.len()),
                }
            })
            .collect::<Vec<_>>();
        let body = b"";

        let result =
            validate_http_headers_and_body(&headers, body, MAX_CANISTER_HTTP_REQUEST_BYTES);
        assert!(result.is_ok());
    }

    #[test]
    fn test_too_many_headers() {
        // Create more headers than allowed
        let headers = (0..=MAX_CANISTER_HTTP_HEADER_NUM)
            .map(|i| HttpHeader {
                name: format!("Header-{i}"),
                value: "value".to_string(),
            })
            .collect::<Vec<_>>();
        let body = b"";

        let result =
            validate_http_headers_and_body(&headers, body, MAX_CANISTER_HTTP_REQUEST_BYTES);
        assert_matches!(
            result,
            Err(CanisterHttpRequestContextError::TooManyHeaders(count))
            if count == MAX_CANISTER_HTTP_HEADER_NUM + 1
        );
    }

    #[test]
    fn test_header_name_too_long() {
        // Create a header with name exceeding the limit
        let headers = vec![HttpHeader {
            name: "a".repeat(MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH + 1),
            value: "value".to_string(),
        }];
        let body = b"";

        let result =
            validate_http_headers_and_body(&headers, body, MAX_CANISTER_HTTP_REQUEST_BYTES);
        assert_matches!(
            result,
            Err(CanisterHttpRequestContextError::TooLongHeaderName(size))
            if size == MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH + 1
        );
    }

    #[test]
    fn test_header_value_too_long() {
        // Create a header with value exceeding the limit
        let headers = vec![HttpHeader {
            name: "Header".to_string(),
            value: "b".repeat(MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH + 1),
        }];
        let body = b"";

        let result =
            validate_http_headers_and_body(&headers, body, MAX_CANISTER_HTTP_REQUEST_BYTES);
        assert_matches!(
            result,
            Err(CanisterHttpRequestContextError::TooLongHeaderValue(size))
            if size == MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH + 1
        );
    }

    #[test]
    fn test_headers_total_size_too_large() {
        let headers_needed =
            MAX_CANISTER_HTTP_HEADER_TOTAL_SIZE / MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH;

        let headers = (0..headers_needed)
            .map(|i| {
                let header_name = format!("Header-{i}");
                HttpHeader {
                    name: header_name.clone(),
                    // Going over a single byte for each header value should do it.
                    value: "a"
                        .repeat(MAX_CANISTER_HTTP_HEADER_NAME_VALUE_LENGTH - header_name.len() + 1),
                }
            })
            .collect::<Vec<_>>();
        let body = b"";

        let result =
            validate_http_headers_and_body(&headers, body, MAX_CANISTER_HTTP_REQUEST_BYTES);

        assert_matches!(
            result,
            Err(CanisterHttpRequestContextError::TooLargeHeaders(size))
            if size > MAX_CANISTER_HTTP_HEADER_TOTAL_SIZE
        );
    }
}
