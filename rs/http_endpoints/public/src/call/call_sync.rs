//! Module that deals with requests to /api/{v3,v4}/canister/.../call.

use super::{
    EffectiveDestination, IngressError, IngressValidator,
    ingress_watcher::{IngressWatcherHandle, SubscriptionError},
};
use crate::{
    HttpError,
    common::{Cbor, LOG_EVERY_N_SECONDS, WithTimeout, into_cbor},
    metrics::{
        CRITICAL_ERROR_SYNC_CALL_UNKNOWN_CERTIFICATE_STATUS, HttpHandlerMetrics,
        SYNC_CALL_EARLY_RESPONSE_CERTIFICATION_TIMEOUT,
        SYNC_CALL_EARLY_RESPONSE_DELEGATION_UNVERIFIED,
        SYNC_CALL_EARLY_RESPONSE_DUPLICATE_SUBSCRIPTION,
        SYNC_CALL_EARLY_RESPONSE_INGRESS_WATCHER_NOT_RUNNING,
        SYNC_CALL_EARLY_RESPONSE_MESSAGE_ALREADY_IN_CERTIFIED_STATE,
        SYNC_CALL_EARLY_RESPONSE_SUBSCRIPTION_TIMEOUT, SYNC_CALL_STATUS_DELEGATION_UNVERIFIED,
        SYNC_CALL_STATUS_IS_INVALID_UTF8, SYNC_CALL_STATUS_IS_NOT_LEAF,
    },
    verified_delegation_source::VerifiedDelegationSource,
};
use axum::{
    Router,
    body::Body,
    extract::{DefaultBodyLimit, State},
    response::{IntoResponse, Response},
};
use http::Request;
use hyper::StatusCode;
use ic_crypto_tree_hash::{
    Label, LabeledTree, LookupStatus, MixedHashTree, Path, sparse_labeled_tree_from_paths,
};
use ic_error_types::UserError;
use ic_interfaces_state_manager::StateReader;
use ic_logger::{error, warn};
use ic_nns_delegation_manager::{
    CanisterRangesFilter, DelegationVerificationError, NNSDelegationReader,
};
use ic_replicated_state::ReplicatedState;
use ic_types::{
    CanisterId, Height, PrincipalId, SubnetId,
    messages::{Blob, Certificate, HttpCallContent, HttpRequestEnvelope, MessageId},
};
use serde_cbor_2::Value as CBOR;
use std::{collections::BTreeMap, convert::Infallible, sync::Arc, time::Duration};
use tokio_util::time::FutureExt;
use tower::{ServiceBuilder, util::BoxCloneService};

/// The timeout duration used when creating a subscriber for the ingres message,
/// by calling [`IngressWatcherHandle::subscribe_for_certification`].
const SUBSCRIPTION_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Copy, Clone)]
pub enum Version {
    // Synchronous endpoint with the NNS delegation using the flat format of the canister ranges.
    V3,
    // Synchronous endpoint with the NNS delegation using the tree format of the canister ranges.
    V4,
    // Synchronous subnet endpoint with no canister ranges in the NNS delegation.
    SubnetV4,
}

enum SyncCallResponse {
    Certificate(Certificate),
    Accepted(&'static str),
    UserError(UserError),
    HttpError(HttpError),
}

#[derive(Clone)]
struct SynchronousCallHandlerState {
    ingress_watcher_handle: IngressWatcherHandle,
    verified_delegation_source: VerifiedDelegationSource,
    metrics: HttpHandlerMetrics,
    state_reader: Arc<dyn StateReader<State = ReplicatedState>>,
    ingress_message_certificate_timeout_seconds: u64,
    call_handler: IngressValidator,
    version: Version,
}

impl IntoResponse for SyncCallResponse {
    fn into_response(self) -> Response {
        match self {
            SyncCallResponse::Certificate(cert) => Cbor(CBOR::Map(BTreeMap::from([
                (
                    CBOR::Text("status".to_string()),
                    CBOR::Text("replied".to_string()),
                ),
                (
                    CBOR::Text("certificate".to_string()),
                    CBOR::Bytes(into_cbor(&cert)),
                ),
            ])))
            .into_response(),

            SyncCallResponse::UserError(user_err) => Cbor(CBOR::Map(BTreeMap::from([
                (
                    CBOR::Text("status".to_string()),
                    CBOR::Text("non_replicated_rejection".to_string()),
                ),
                (
                    CBOR::Text("error_code".to_string()),
                    CBOR::Text(user_err.code().to_string()),
                ),
                (
                    CBOR::Text("reject_message".to_string()),
                    CBOR::Text(user_err.description().to_string()),
                ),
                (
                    CBOR::Text("reject_code".to_string()),
                    CBOR::Integer(user_err.reject_code() as i128),
                ),
            ])))
            .into_response(),

            SyncCallResponse::Accepted(reason) => {
                (StatusCode::ACCEPTED, reason.to_string()).into_response()
            }

            SyncCallResponse::HttpError(HttpError { status, message }) => {
                (status, message).into_response()
            }
        }
    }
}

impl From<IngressError> for SyncCallResponse {
    fn from(err: IngressError) -> Self {
        match err {
            IngressError::UserError(user_err) => SyncCallResponse::UserError(user_err),
            IngressError::HttpError(http_err) => SyncCallResponse::HttpError(http_err),
        }
    }
}

pub(crate) fn route(version: Version) -> &'static str {
    match version {
        Version::V3 => "/api/v3/canister/{effective_canister_id}/call",
        Version::V4 => "/api/v4/canister/{effective_canister_id}/call",
        Version::SubnetV4 => "/api/v4/subnet/{effective_subnet_id}/call",
    }
}

pub(crate) fn new_router(
    call_handler: IngressValidator,
    ingress_watcher_handle: IngressWatcherHandle,
    metrics: HttpHandlerMetrics,
    ingress_message_certificate_timeout_seconds: u64,
    nns_delegation_reader: NNSDelegationReader,
    state_reader: Arc<dyn StateReader<State = ReplicatedState>>,
    version: Version,
) -> Router {
    let call_service = SynchronousCallHandlerState {
        ingress_watcher_handle,
        verified_delegation_source: VerifiedDelegationSource::new(
            nns_delegation_reader,
            call_handler.log.clone(),
            metrics.clone(),
            "call",
        ),
        metrics,
        ingress_message_certificate_timeout_seconds,
        call_handler,
        state_reader,
        version,
    };

    Router::new().route_service(
        route(version),
        axum::routing::post(call_sync)
            .with_state(call_service)
            .layer(ServiceBuilder::new().layer(DefaultBodyLimit::disable())),
    )
}

pub fn new_service(
    call_handler: IngressValidator,
    ingress_watcher_handle: IngressWatcherHandle,
    metrics: HttpHandlerMetrics,
    ingress_message_certificate_timeout_seconds: u64,
    nns_delegation_reader: NNSDelegationReader,
    state_reader: Arc<dyn StateReader<State = ReplicatedState>>,
    version: Version,
) -> BoxCloneService<Request<Body>, Response, Infallible> {
    let router = new_router(
        call_handler,
        ingress_watcher_handle,
        metrics,
        ingress_message_certificate_timeout_seconds,
        nns_delegation_reader,
        state_reader,
        version,
    );
    BoxCloneService::new(router.into_service())
}

/// Handles a call to /api/{v3,v4}/canister/../call and /api/v4/subnet/../call
async fn call_sync(
    axum::extract::Path(id): axum::extract::Path<PrincipalId>,
    State(SynchronousCallHandlerState {
        call_handler,
        ingress_watcher_handle,
        metrics,
        ingress_message_certificate_timeout_seconds,
        state_reader,
        verified_delegation_source,
        version,
    }): State<SynchronousCallHandlerState>,
    WithTimeout(Cbor(request)): WithTimeout<Cbor<HttpRequestEnvelope<HttpCallContent>>>,
) -> SyncCallResponse {
    let (effective_destination, canister_ranges_filter) = match version {
        Version::V3 => {
            let canister_id = CanisterId::unchecked_from_principal(id);
            (
                EffectiveDestination::Canister(canister_id),
                CanisterRangesFilter::CanisterFlat(canister_id),
            )
        }
        Version::V4 => {
            let canister_id = CanisterId::unchecked_from_principal(id);
            (
                EffectiveDestination::Canister(canister_id),
                CanisterRangesFilter::CanisterTree(canister_id),
            )
        }
        Version::SubnetV4 => (
            EffectiveDestination::Subnet(SubnetId::from(id)),
            CanisterRangesFilter::SubnetPruned,
        ),
    };
    let log = call_handler.log.clone();

    let ingress_submitter = match call_handler
        .validate_ingress_message(request, effective_destination)
        .await
    {
        Ok(ingress_submitter) => ingress_submitter,
        Err(ingress_error) => return SyncCallResponse::from(ingress_error),
    };

    let message_id = ingress_submitter.message_id();

    // Check if the message is already known.
    // If it is known, we can return the certificate without re-submitting the message
    // to the ingress pool.
    match lookup_message_certificate(
        state_reader.clone(),
        &message_id,
        &verified_delegation_source,
        canister_ranges_filter,
    )
    .await
    {
        MessageCertificateLookup::StatusKnown { certificate, .. } => {
            metrics
                .sync_call_early_response_trigger_total
                .with_label_values(&[SYNC_CALL_EARLY_RESPONSE_MESSAGE_ALREADY_IN_CERTIFIED_STATE])
                .inc();

            return SyncCallResponse::Certificate(certificate);
        }
        MessageCertificateLookup::StatusUnknown { .. }
        | MessageCertificateLookup::CertifiedStateUnavailable => (),
        // The message was already submitted, so we must report `Accepted` instead of an error.
        MessageCertificateLookup::DelegationUnverified(err) => {
            metrics
                .sync_call_early_response_trigger_total
                .with_label_values(&[SYNC_CALL_EARLY_RESPONSE_DELEGATION_UNVERIFIED])
                .inc();

            return SyncCallResponse::Accepted(delegation_unverified_reason(&err));
        }
    }

    let certification_subscriber = match ingress_watcher_handle
        .subscribe_for_certification(message_id.clone())
        .timeout(SUBSCRIPTION_TIMEOUT)
        .await
    {
        Ok(Ok(message_subscriber)) => Ok(message_subscriber),
        Ok(Err(SubscriptionError::DuplicateSubscriptionError)) => Err((
            "Duplicate request. Message is already being tracked and executed.",
            SYNC_CALL_EARLY_RESPONSE_DUPLICATE_SUBSCRIPTION,
        )),
        Ok(Err(SubscriptionError::IngressWatcherNotRunning { error_message })) => {
            error!(
                every_n_seconds => LOG_EVERY_N_SECONDS,
                log,
                "Error while waiting for subscriber of ingress message: {}", error_message
            );
            Err((
                "Could not track the ingress message. Please try /read_state for the status.",
                SYNC_CALL_EARLY_RESPONSE_INGRESS_WATCHER_NOT_RUNNING,
            ))
        }
        Err(_) => {
            warn!(
                every_n_seconds => LOG_EVERY_N_SECONDS,
                log,
                "Timed out while submitting a certification subscription.";
            );
            Err((
                "Could not track the ingress message. Please try /read_state for the status.",
                SYNC_CALL_EARLY_RESPONSE_SUBSCRIPTION_TIMEOUT,
            ))
        }
    };

    let ingres_submission = ingress_submitter.try_submit();

    if let Err(ingress_submission) = ingres_submission {
        return SyncCallResponse::HttpError(ingress_submission);
    }
    // The ingress message was submitted successfully.
    // From this point on we only return a certificate or `Accepted 202``.
    let certification_subscriber = match certification_subscriber {
        Ok(certification_subscriber) => certification_subscriber,
        Err((reason, metric_label)) => {
            metrics
                .sync_call_early_response_trigger_total
                .with_label_values(&[metric_label])
                .inc();
            return SyncCallResponse::Accepted(reason);
        }
    };

    match certification_subscriber
        .wait_for_certification()
        .timeout(Duration::from_secs(
            ingress_message_certificate_timeout_seconds,
        ))
        .await
    {
        Ok(()) => (),
        Err(_) => {
            metrics
                .sync_call_early_response_trigger_total
                .with_label_values(&[SYNC_CALL_EARLY_RESPONSE_CERTIFICATION_TIMEOUT])
                .inc();
            return SyncCallResponse::Accepted(
                "Message did not complete execution and certification within the replica defined timeout.",
            );
        }
    }

    match lookup_message_certificate(
        state_reader,
        &message_id,
        &verified_delegation_source,
        canister_ranges_filter,
    )
    .await
    {
        MessageCertificateLookup::StatusKnown {
            certificate,
            status,
        } => {
            metrics
                .sync_call_certificate_status_total
                .with_label_values(&[&status])
                .inc();

            SyncCallResponse::Certificate(certificate)
        }
        MessageCertificateLookup::StatusUnknown { height } => {
            metrics
                .sync_call_certificate_status_total
                .with_label_values(&["unknown"])
                .inc();
            error!(
                every_n_seconds => LOG_EVERY_N_SECONDS,
                log,
                "{}: Unknown status of call {} in the certificate at height {}.",
                CRITICAL_ERROR_SYNC_CALL_UNKNOWN_CERTIFICATE_STATUS, message_id, height
            );
            metrics
                .critical_error_sync_call_unknown_certificate_status
                .inc();

            SyncCallResponse::Accepted(
                "Certified state does not contain request status. Please try /read_state.",
            )
        }
        MessageCertificateLookup::CertifiedStateUnavailable => {
            SyncCallResponse::Accepted("Certified state is not available. Please try /read_state.")
        }
        MessageCertificateLookup::DelegationUnverified(err) => {
            metrics
                .sync_call_certificate_status_total
                .with_label_values(&[SYNC_CALL_STATUS_DELEGATION_UNVERIFIED])
                .inc();

            SyncCallResponse::Accepted(delegation_unverified_reason(&err))
        }
    }
}

/// The reason for replying `202 Accepted` instead of the certificate of a message whose status is
/// in the certified state, because the NNS delegation could not be verified against the latter.
fn delegation_unverified_reason(err: &DelegationVerificationError) -> &'static str {
    match err {
        DelegationVerificationError::Inconsistent => {
            "This replica's delegation is inconsistent with its certified state. Please try /read_state."
        }
        DelegationVerificationError::Validation(_) => {
            "This replica has an invalid delegation. Please try /read_state."
        }
    }
}

enum ParsedMessageStatus {
    Known(String),
    Unknown,
}

fn parsed_message_status(tree: &MixedHashTree, message_id: &MessageId) -> ParsedMessageStatus {
    let status_path = [&b"request_status"[..], message_id.as_ref(), &b"status"[..]];

    match tree.lookup(&status_path) {
        LookupStatus::Found(MixedHashTree::Leaf(status)) => ParsedMessageStatus::Known(
            String::from_utf8(status.clone())
                .unwrap_or_else(|_| SYNC_CALL_STATUS_IS_INVALID_UTF8.to_string()),
        ),
        LookupStatus::Found(_) => {
            ParsedMessageStatus::Known(SYNC_CALL_STATUS_IS_NOT_LEAF.to_string())
        }
        LookupStatus::Absent | LookupStatus::Unknown => ParsedMessageStatus::Unknown,
    }
}

/// Outcome of [`lookup_message_certificate`].
enum MessageCertificateLookup {
    /// The latest certified state contains the status of the message.
    StatusKnown {
        /// The certificate for the message's request status, with the NNS delegation verified to be
        /// consistent with the certified state.
        certificate: Certificate,
        /// The status of the message in the certified state.
        status: String,
    },
    /// The latest certified state does not contain the status of the message.
    StatusUnknown {
        /// The height of the certified state.
        height: Height,
    },
    /// The certificate could not be read from the latest certified state because there is no
    /// certified state yet.
    CertifiedStateUnavailable,
    /// The latest certified state contains the status of the message, but the NNS delegation could
    /// not be verified to be consistent with it.
    DelegationUnverified(DelegationVerificationError),
}

/// Reads the certificate for the given message from the latest certified state, looks up the
/// message's status in it, and returns the certificate (including the delegation, served with and
/// verified according to `canister_ranges_filter`) and the message's status if it is known. If the
/// message's status is not known, returns the height of the certified state.
async fn lookup_message_certificate(
    state_reader: Arc<dyn StateReader<State = ReplicatedState>>,
    message_id: &MessageId,
    verified_delegation_source: &VerifiedDelegationSource,
    canister_ranges_filter: CanisterRangesFilter,
) -> MessageCertificateLookup {
    // We always add time path to comply with the IC spec.
    let time_path = Path::from(Label::from("time"));
    let request_status_path = Path::from(vec![
        Label::from("request_status"),
        Label::from(message_id.clone()),
    ]);
    let paths: LabeledTree<()> = sparse_labeled_tree_from_paths(&[time_path, request_status_path])
        .expect("Path is within length bound.");

    let Ok(Some((certified_state, tree, certification))) =
        tokio::task::spawn_blocking(move || state_reader.read_certified_state(&paths)).await
    else {
        return MessageCertificateLookup::CertifiedStateUnavailable;
    };

    let ParsedMessageStatus::Known(status) = parsed_message_status(&tree, message_id) else {
        return MessageCertificateLookup::StatusUnknown {
            height: certification.height,
        };
    };

    let delegation =
        match verified_delegation_source.get_delegation(canister_ranges_filter, &certified_state) {
            Ok(delegation) => delegation,
            Err(err) => return MessageCertificateLookup::DelegationUnverified(err),
        };

    MessageCertificateLookup::StatusKnown {
        certificate: Certificate {
            tree,
            signature: Blob(certification.signed.signature.signature.get().0),
            delegation,
        },
        status,
    }
}
