use crate::{
    CountBytes, ReplicaVersion,
    canister_http::{
        CanisterHttpPaymentReceipt, CanisterHttpReject, CanisterHttpRequestId,
        CanisterHttpResponse, CanisterHttpResponseArtifact, CanisterHttpResponseContent,
        CanisterHttpResponseDivergence, CanisterHttpResponseMetadata, CanisterHttpResponseProof,
        CanisterHttpResponseReceipt, CanisterHttpResponseShare, CanisterHttpResponseSignature,
        CanisterHttpResponseWithConsensus,
    },
    crypto::{BasicSig, BasicSigOf, CryptoHash, CryptoHashOf, Signed},
    messages::CallbackId,
    signature::BasicSignature,
};
use ic_base_types::{NodeId, PrincipalId};
use ic_error_types::RejectCode;
#[cfg(test)]
use ic_exhaustive_derive::ExhaustiveSet;
use ic_protobuf::{
    proxy::{ProxyDecodeError, try_from_option_field},
    types::v1 as pb,
};
use ic_types_cycles::Cycles;
use serde::{Deserialize, Serialize};
use std::convert::TryFrom;

pub const MAX_CANISTER_HTTP_PAYLOAD_SIZE: usize = 2 * 1024 * 1024; // 2 MiB

/// The total [`CountBytes`] up to which the payload builder delivers a flexible outcall's
/// responses, so that the whole group still fits into a payload once encoded.
pub const MAX_FLEXIBLE_CANISTER_HTTP_RESPONSES_SIZE: usize =
    MAX_CANISTER_HTTP_PAYLOAD_SIZE - 64 * 1024;

/// The smallest response content that P2P strips from block proposals sent to peers.
pub const MIN_STRIPPED_CONTENT_BYTES: usize = 64;

/// The bytes that stripping saves on a response with the given content, estimated by the
/// content's [`CountBytes`]: everything above the largest content that is not stripped, so
/// that a larger content never counts for less on the wire.
pub fn stripping_savings(content: &CanisterHttpResponseContent) -> usize {
    content
        .count_bytes()
        .saturating_sub(MIN_STRIPPED_CONTENT_BYTES - 1)
}

/// Payload that contains CanisterHttpPayload messages.
#[derive(Clone, Eq, PartialEq, Hash, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(test, derive(ExhaustiveSet))]
pub struct CanisterHttpPayload {
    pub responses: Vec<CanisterHttpResponseWithConsensus>,
    pub timeouts: Vec<CallbackId>,
    pub divergence_responses: Vec<CanisterHttpResponseDivergence>,
    pub out_of_cycles: Vec<CanisterHttpOutOfCycles>,
    pub flexible_responses: Vec<FlexibleCanisterHttpResponses>,
    pub flexible_errors: Vec<FlexibleCanisterHttpError>,
    pub async_receipts: Vec<CanisterHttpResponseShare>,
}

/// A fully- or non-replicated HTTP outcall whose committee can no longer cover the
/// consensus cost of delivering a response, proved by the receipts it has signed so
/// far.
#[derive(Clone, Eq, PartialEq, Hash, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(ExhaustiveSet))]
pub struct CanisterHttpOutOfCycles {
    pub callback_id: CallbackId,
    /// The signed receipts seen so far, at most one per replica.
    pub shares: Vec<CanisterHttpResponseShare>,
    /// The least it can cost to deliver a response.
    pub min_cost: Cycles,
    /// What is left of the committee's collective allowance, counting a full allowance
    /// for every replica not among `shares`.
    pub unspent_allowance: Cycles,
}

impl CountBytes for CanisterHttpOutOfCycles {
    fn count_bytes(&self) -> usize {
        let Self {
            callback_id,
            shares,
            min_cost,
            unspent_allowance,
        } = self;
        callback_id.count_bytes()
            + shares.iter().map(|s| s.count_bytes()).sum::<usize>()
            + std::mem::size_of_val(min_cost)
            + std::mem::size_of_val(unspent_allowance)
    }
}

/// An error detected during flexible HTTP outcall processing.
///
/// Each variant carries only the data needed for consensus validation
/// and later Candid encoding into `FlexibleHttpRequestResult::Err`.
#[derive(Clone, Eq, PartialEq, Hash, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(ExhaustiveSet))]
pub enum FlexibleCanisterHttpError {
    Timeout {
        callback_id: CallbackId,
    },
    ResponsesTooLarge {
        callback_id: CallbackId,
        all_seen_shares: Vec<CanisterHttpResponseShare>,
        total_requests: u32,
        min_responses: u32,
    },
    TooManyRejects {
        callback_id: CallbackId,
        reject_responses: Vec<FlexibleCanisterHttpResponseWithProof>,
        /// Signed receipts from committee members whose responses are *not*
        /// delivered above, included only so that their unspent per-replica
        /// allowances help cover the consensus cost of this response.
        extra_shares: Vec<CanisterHttpResponseShare>,
        /// The total amount of cycles spent by the subnet to produce this response.
        initial_spent: Cycles,
    },
    OutOfCycles {
        callback_id: CallbackId,
        all_seen_shares: Vec<CanisterHttpResponseShare>,
        /// The least it can cost to deliver a response.
        min_cost: Cycles,
        /// What is left of the committee's collective allowance, counting a full
        /// allowance for every member not among `all_seen_shares`.
        unspent_allowance: Cycles,
    },
}

impl FlexibleCanisterHttpError {
    pub fn callback_id(&self) -> CallbackId {
        match self {
            Self::Timeout { callback_id }
            | Self::ResponsesTooLarge { callback_id, .. }
            | Self::TooManyRejects { callback_id, .. }
            | Self::OutOfCycles { callback_id, .. } => *callback_id,
        }
    }

    /// The kind of error this is, as a short stable name. Used as a metric
    /// label, so the returned set of values must stay small and fixed.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Timeout { .. } => "timeout",
            Self::ResponsesTooLarge { .. } => "responses_too_large",
            Self::TooManyRejects { .. } => "too_many_rejects",
            Self::OutOfCycles { .. } => "out_of_cycles",
        }
    }

    /// The signed receipts this error carries whose response body is *not* part of
    /// the payload: all of the evidence behind [`Self::ResponsesTooLarge`] and
    /// [`Self::OutOfCycles`], and the extra shares funding a
    /// [`Self::TooManyRejects`] (whose reject bodies *are* delivered, so their
    /// proofs are not included here). Empty for [`Self::Timeout`], which carries no
    /// shares at all.
    pub fn shares_without_delivered_response(&self) -> &[CanisterHttpResponseShare] {
        match self {
            Self::Timeout { .. } => &[],
            Self::ResponsesTooLarge {
                all_seen_shares, ..
            } => all_seen_shares,
            Self::TooManyRejects { extra_shares, .. } => extra_shares,
            Self::OutOfCycles {
                all_seen_shares, ..
            } => all_seen_shares,
        }
    }
}

/// A group of flexible HTTP outcall responses for a single callback.
///
/// Unlike regular outcalls, each response carries a single-signer share
/// rather than an aggregated threshold proof, because flexible responses
/// from individual committee members don't need to agree.
#[derive(Clone, Eq, PartialEq, Hash, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(ExhaustiveSet))]
pub struct FlexibleCanisterHttpResponses {
    pub callback_id: CallbackId,
    pub responses: Vec<FlexibleCanisterHttpResponseWithProof>,
    /// Signed receipts from committee members whose responses are *not*
    /// delivered, included only so that their unspent per-replica allowances
    /// help cover the consensus cost of this response group.
    pub extra_shares: Vec<CanisterHttpResponseShare>,
    /// The total amount of cycles spent by the subnet to produce this response.
    pub initial_spent: Cycles,
}

impl FlexibleCanisterHttpResponses {
    /// The serialized byte size of a response group carrying no responses and no
    /// extra shares: just the `callback_id` and `initial_spent` fields.
    /// Per-response sizes are added on top via
    /// [`FlexibleCanisterHttpResponseWithProof::count_bytes`], per-extra-share
    /// sizes via [`CanisterHttpResponseShare::count_bytes`].
    pub fn base_count_bytes() -> usize {
        std::mem::size_of::<CallbackId>() + std::mem::size_of::<Cycles>()
    }
}

impl CountBytes for FlexibleCanisterHttpResponses {
    fn count_bytes(&self) -> usize {
        let Self {
            callback_id: _,
            responses,
            extra_shares,
            initial_spent: _,
        } = self;
        Self::base_count_bytes()
            + responses.iter().map(|r| r.count_bytes()).sum::<usize>()
            + extra_shares.iter().map(|s| s.count_bytes()).sum::<usize>()
    }
}

/// A single flexible HTTP outcall response paired with its single-signer proof.
#[derive(Clone, Eq, PartialEq, Hash, Debug, Deserialize, Serialize)]
#[cfg_attr(test, derive(ExhaustiveSet))]
pub struct FlexibleCanisterHttpResponseWithProof {
    pub response: CanisterHttpResponse,
    pub proof: CanisterHttpResponseShare,
}

impl FlexibleCanisterHttpResponseWithProof {
    pub fn count_bytes(
        response: &CanisterHttpResponse,
        proof: &CanisterHttpResponseShare,
    ) -> usize {
        Self::count_bytes_from_parts(response.content.count_bytes(), proof)
    }

    /// Same calculation as [`Self::count_bytes`] but from decomposed parts.
    pub fn count_bytes_from_parts(content_size: usize, proof: &CanisterHttpResponseShare) -> usize {
        CanisterHttpResponse::count_bytes_from_parts(content_size) + proof.count_bytes()
    }
}

impl CountBytes for FlexibleCanisterHttpResponseWithProof {
    fn count_bytes(&self) -> usize {
        let Self { response, proof } = self;
        Self::count_bytes(response, proof)
    }
}

impl CountBytes for FlexibleCanisterHttpError {
    fn count_bytes(&self) -> usize {
        match self {
            Self::Timeout { callback_id } => callback_id.count_bytes(),
            Self::ResponsesTooLarge {
                callback_id,
                all_seen_shares,
                total_requests,
                min_responses,
            } => {
                callback_id.count_bytes()
                    + all_seen_shares
                        .iter()
                        .map(|s| s.count_bytes())
                        .sum::<usize>()
                    + std::mem::size_of_val(total_requests)
                    + std::mem::size_of_val(min_responses)
            }
            Self::TooManyRejects {
                callback_id,
                reject_responses,
                extra_shares,
                initial_spent,
            } => {
                callback_id.count_bytes()
                    + reject_responses
                        .iter()
                        .map(|r| r.count_bytes())
                        .sum::<usize>()
                    + extra_shares.iter().map(|s| s.count_bytes()).sum::<usize>()
                    + std::mem::size_of_val(initial_spent)
            }
            Self::OutOfCycles {
                callback_id,
                all_seen_shares,
                min_cost,
                unspent_allowance,
            } => {
                callback_id.count_bytes()
                    + all_seen_shares
                        .iter()
                        .map(|s| s.count_bytes())
                        .sum::<usize>()
                    + std::mem::size_of_val(min_cost)
                    + std::mem::size_of_val(unspent_allowance)
            }
        }
    }
}

impl CanisterHttpPayload {
    /// Returns the number of responses that this payload contains
    pub fn num_responses(&self) -> usize {
        let CanisterHttpPayload {
            responses,
            timeouts,
            divergence_responses,
            out_of_cycles,
            flexible_responses,
            flexible_errors,
            async_receipts,
        } = self;
        responses.len()
            + timeouts.len()
            + divergence_responses.len()
            + out_of_cycles.len()
            + flexible_responses.len()
            + flexible_errors.len()
            + async_receipts.len()
    }

    /// Returns true, if this is an empty payload
    pub fn is_empty(&self) -> bool {
        self.num_responses() == 0
    }
}

impl From<CanisterHttpPaymentReceipt> for pb::CanisterHttpPaymentReceipt {
    fn from(receipt: CanisterHttpPaymentReceipt) -> Self {
        pb::CanisterHttpPaymentReceipt {
            spent: Some(receipt.spent.into()),
        }
    }
}

impl TryFrom<pb::CanisterHttpPaymentReceipt> for CanisterHttpPaymentReceipt {
    type Error = ProxyDecodeError;
    fn try_from(receipt: pb::CanisterHttpPaymentReceipt) -> Result<Self, Self::Error> {
        Ok(CanisterHttpPaymentReceipt {
            spent: try_from_option_field(receipt.spent, "CanisterHttpPaymentReceipt::spent")?,
        })
    }
}

impl From<CanisterHttpResponseWithConsensus> for pb::CanisterHttpResponseWithConsensus {
    fn from(payload: CanisterHttpResponseWithConsensus) -> Self {
        let CanisterHttpResponseProof {
            metadata,
            signatures,
        } = payload.proof;
        pb::CanisterHttpResponseWithConsensus {
            response: Some(pb::CanisterHttpResponse {
                id: payload.content.id.get(),
                content: Some(pb::CanisterHttpResponseContent::from(
                    payload.content.content,
                )),
            }),
            hash: metadata.content_hash.get().into_vec(),
            replica_version: metadata.replica_version.into(),
            signatures: signatures
                .into_iter()
                .map(|(signer, sig)| pb::CanisterHttpResponseSignature {
                    signer: signer.get().into_vec(),
                    signature: sig.signature.get().0,
                    payment_receipt: Some(sig.payment_receipt.into()),
                })
                .collect(),
            content_size: metadata.content_size,
            is_reject: metadata.is_reject,
            initial_spent: Some(payload.initial_spent.into()),
        }
    }
}

impl From<CanisterHttpResponseDivergence> for pb::CanisterHttpResponseDivergence {
    fn from(payload: CanisterHttpResponseDivergence) -> Self {
        pb::CanisterHttpResponseDivergence {
            shares: payload.shares.into_iter().map(Into::into).collect(),
        }
    }
}

impl TryFrom<pb::CanisterHttpResponseWithConsensus> for CanisterHttpResponseWithConsensus {
    type Error = ProxyDecodeError;

    fn try_from(payload: pb::CanisterHttpResponseWithConsensus) -> Result<Self, Self::Error> {
        let response = payload
            .response
            .ok_or(ProxyDecodeError::MissingField("response"))?;
        let id = CanisterHttpRequestId::new(response.id);

        let signatures = crate::decode_map(payload.signatures, |signature| {
            let signer = NodeId::from(PrincipalId::try_from(signature.signer)?);
            let payment_receipt = try_from_option_field(
                signature.payment_receipt,
                "CanisterHttpResponseSignature::payment_receipt",
            )?;
            Ok((
                signer,
                CanisterHttpResponseSignature {
                    payment_receipt,
                    signature: BasicSigOf::new(BasicSig(signature.signature)),
                },
            ))
        })?;

        Ok(CanisterHttpResponseWithConsensus {
            content: CanisterHttpResponse {
                id,
                content: try_from_option_field(
                    response.content,
                    "CanisterHttpResponseWithConsensus::content",
                )?,
            },
            proof: CanisterHttpResponseProof {
                metadata: CanisterHttpResponseMetadata {
                    id,
                    content_hash: CryptoHashOf::<CanisterHttpResponse>::new(CryptoHash::try_from(
                        payload.hash,
                    )?),
                    content_size: payload.content_size,
                    is_reject: payload.is_reject,
                    replica_version: ReplicaVersion::try_from(payload.replica_version)
                        .map_err(|err| ProxyDecodeError::ReplicaVersionParseError(Box::new(err)))?,
                },
                signatures,
            },
            initial_spent: try_from_option_field(
                payload.initial_spent,
                "CanisterHttpResponseWithConsensus::initial_spent",
            )?,
        })
    }
}

impl TryFrom<pb::CanisterHttpResponseDivergence> for CanisterHttpResponseDivergence {
    type Error = ProxyDecodeError;

    fn try_from(
        divergence_response: pb::CanisterHttpResponseDivergence,
    ) -> Result<Self, Self::Error> {
        let shares = divergence_response
            .shares
            .into_iter()
            .map(TryFrom::try_from)
            .collect::<Result<Vec<CanisterHttpResponseShare>, ProxyDecodeError>>()?;
        Ok(CanisterHttpResponseDivergence { shares })
    }
}

impl From<CanisterHttpResponseContent> for pb::CanisterHttpResponseContent {
    fn from(content: CanisterHttpResponseContent) -> Self {
        let inner = match content {
            CanisterHttpResponseContent::Success(payload) => {
                pb::canister_http_response_content::Status::Success(payload)
            }
            CanisterHttpResponseContent::Reject(error) => {
                pb::canister_http_response_content::Status::Reject(pb::CanisterHttpReject {
                    message: error.message,
                    reject_code: pb::RejectCode::from(error.reject_code).into(),
                })
            }
        };

        pb::CanisterHttpResponseContent {
            status: Some(inner),
        }
    }
}

impl TryFrom<pb::CanisterHttpResponseContent> for CanisterHttpResponseContent {
    type Error = ProxyDecodeError;

    fn try_from(value: pb::CanisterHttpResponseContent) -> Result<Self, Self::Error> {
        Ok(
            match value
                .status
                .ok_or(ProxyDecodeError::MissingField("status"))?
            {
                pb::canister_http_response_content::Status::Success(payload) => {
                    CanisterHttpResponseContent::Success(payload)
                }
                pb::canister_http_response_content::Status::Reject(error) => {
                    CanisterHttpResponseContent::Reject(CanisterHttpReject {
                        reject_code: RejectCode::try_from(
                            pb::RejectCode::try_from(error.reject_code).map_err(|_| {
                                ProxyDecodeError::ValueOutOfRange {
                                    typ: "reject_code",
                                    err: format!("value out of range: {}", error.reject_code),
                                }
                            })?,
                        )?,
                        message: error.message,
                    })
                }
            },
        )
    }
}

impl From<CanisterHttpResponseShare> for pb::CanisterHttpShare {
    fn from(share: CanisterHttpResponseShare) -> Self {
        let CanisterHttpResponseReceipt {
            metadata,
            payment_receipt,
        } = share.content;
        pb::CanisterHttpShare {
            metadata: Some(pb::CanisterHttpResponseMetadata {
                id: metadata.id.get(),
                content_hash: metadata.content_hash.get().into_vec(),
                replica_version: metadata.replica_version.into(),
                content_size: metadata.content_size,
                is_reject: metadata.is_reject,
            }),
            signature: Some(pb::CanisterHttpResponseSignature {
                signer: share.signature.signer.get().into_vec(),
                signature: share.signature.signature.get().0,
                payment_receipt: Some(payment_receipt.into()),
            }),
        }
    }
}

impl TryFrom<pb::CanisterHttpShare> for CanisterHttpResponseShare {
    type Error = ProxyDecodeError;
    fn try_from(share: pb::CanisterHttpShare) -> Result<Self, Self::Error> {
        let metadata = share
            .metadata
            .ok_or(ProxyDecodeError::MissingField("share.metadata"))?;
        let id = CanisterHttpRequestId::new(metadata.id);
        let content_hash = CryptoHashOf::new(CryptoHash::try_from(metadata.content_hash)?);
        let replica_version = ReplicaVersion::try_from(metadata.replica_version)
            .map_err(|err| ProxyDecodeError::ReplicaVersionParseError(Box::new(err)))?;
        let signature = share
            .signature
            .ok_or(ProxyDecodeError::MissingField("share.signature"))?;
        let payment_receipt = try_from_option_field(
            signature.payment_receipt,
            "CanisterHttpResponseSignature::payment_receipt",
        )?;
        Ok(Signed {
            content: CanisterHttpResponseReceipt {
                metadata: CanisterHttpResponseMetadata {
                    id,
                    content_hash,
                    content_size: metadata.content_size,
                    is_reject: metadata.is_reject,
                    replica_version,
                },
                payment_receipt,
            },
            signature: BasicSignature {
                signer: NodeId::from(PrincipalId::try_from(signature.signer)?),
                signature: BasicSigOf::new(BasicSig(signature.signature)),
            },
        })
    }
}

impl From<FlexibleCanisterHttpResponseWithProof> for pb::FlexibleCanisterHttpResponseWithProof {
    fn from(entry: FlexibleCanisterHttpResponseWithProof) -> Self {
        pb::FlexibleCanisterHttpResponseWithProof {
            response: Some(pb::CanisterHttpResponse::from(entry.response)),
            proof: Some(pb::CanisterHttpShare::from(entry.proof)),
        }
    }
}

impl TryFrom<pb::FlexibleCanisterHttpResponseWithProof> for FlexibleCanisterHttpResponseWithProof {
    type Error = ProxyDecodeError;

    fn try_from(entry: pb::FlexibleCanisterHttpResponseWithProof) -> Result<Self, Self::Error> {
        Ok(FlexibleCanisterHttpResponseWithProof {
            response: try_from_option_field(
                entry.response,
                "FlexibleCanisterHttpResponseWithProof::response",
            )?,
            proof: try_from_option_field(
                entry.proof,
                "FlexibleCanisterHttpResponseWithProof::proof",
            )?,
        })
    }
}

impl From<CanisterHttpOutOfCycles> for pb::CanisterHttpOutOfCycles {
    fn from(out_of_cycles: CanisterHttpOutOfCycles) -> Self {
        pb::CanisterHttpOutOfCycles {
            callback_id: out_of_cycles.callback_id.get(),
            shares: out_of_cycles
                .shares
                .into_iter()
                .map(pb::CanisterHttpShare::from)
                .collect(),
            min_cost: Some(out_of_cycles.min_cost.into()),
            unspent_allowance: Some(out_of_cycles.unspent_allowance.into()),
        }
    }
}

impl TryFrom<pb::CanisterHttpOutOfCycles> for CanisterHttpOutOfCycles {
    type Error = ProxyDecodeError;

    fn try_from(out_of_cycles: pb::CanisterHttpOutOfCycles) -> Result<Self, Self::Error> {
        Ok(CanisterHttpOutOfCycles {
            callback_id: CallbackId::new(out_of_cycles.callback_id),
            shares: out_of_cycles
                .shares
                .into_iter()
                .map(CanisterHttpResponseShare::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            min_cost: try_from_option_field(
                out_of_cycles.min_cost,
                "CanisterHttpOutOfCycles::min_cost",
            )?,
            unspent_allowance: try_from_option_field(
                out_of_cycles.unspent_allowance,
                "CanisterHttpOutOfCycles::unspent_allowance",
            )?,
        })
    }
}

impl From<FlexibleCanisterHttpResponses> for pb::FlexibleCanisterHttpResponses {
    fn from(responses: FlexibleCanisterHttpResponses) -> Self {
        pb::FlexibleCanisterHttpResponses {
            callback_id: responses.callback_id.get(),
            responses: responses.responses.into_iter().map(Into::into).collect(),
            extra_shares: responses
                .extra_shares
                .into_iter()
                .map(pb::CanisterHttpShare::from)
                .collect(),
            initial_spent: Some(responses.initial_spent.into()),
        }
    }
}

impl TryFrom<pb::FlexibleCanisterHttpResponses> for FlexibleCanisterHttpResponses {
    type Error = ProxyDecodeError;

    fn try_from(responses: pb::FlexibleCanisterHttpResponses) -> Result<Self, Self::Error> {
        Ok(FlexibleCanisterHttpResponses {
            callback_id: CallbackId::new(responses.callback_id),
            responses: responses
                .responses
                .into_iter()
                .map(TryFrom::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            extra_shares: responses
                .extra_shares
                .into_iter()
                .map(CanisterHttpResponseShare::try_from)
                .collect::<Result<Vec<_>, _>>()?,
            initial_spent: try_from_option_field(
                responses.initial_spent,
                "FlexibleCanisterHttpResponses::initial_spent",
            )?,
        })
    }
}

impl From<FlexibleCanisterHttpError> for pb::FlexibleCanisterHttpError {
    fn from(error: FlexibleCanisterHttpError) -> Self {
        use pb::flexible_canister_http_error::ErrorDetails;
        let callback_id = error.callback_id().get();
        let error_details = match error {
            FlexibleCanisterHttpError::Timeout { .. } => {
                ErrorDetails::Timeout(pb::FlexibleCanisterHttpTimeout {})
            }
            FlexibleCanisterHttpError::ResponsesTooLarge {
                all_seen_shares,
                total_requests,
                min_responses,
                ..
            } => ErrorDetails::ResponsesTooLarge(pb::FlexibleCanisterHttpResponsesTooLarge {
                all_seen_shares: all_seen_shares
                    .into_iter()
                    .map(pb::CanisterHttpShare::from)
                    .collect(),
                total_requests,
                min_responses,
            }),
            FlexibleCanisterHttpError::TooManyRejects {
                reject_responses,
                extra_shares,
                initial_spent,
                ..
            } => ErrorDetails::TooManyRejects(pb::FlexibleCanisterHttpTooManyRejects {
                reject_responses: reject_responses
                    .into_iter()
                    .map(pb::FlexibleCanisterHttpResponseWithProof::from)
                    .collect(),
                extra_shares: extra_shares
                    .into_iter()
                    .map(pb::CanisterHttpShare::from)
                    .collect(),
                initial_spent: Some(initial_spent.into()),
            }),
            FlexibleCanisterHttpError::OutOfCycles {
                all_seen_shares,
                min_cost,
                unspent_allowance,
                ..
            } => ErrorDetails::OutOfCycles(pb::FlexibleCanisterHttpOutOfCycles {
                all_seen_shares: all_seen_shares
                    .into_iter()
                    .map(pb::CanisterHttpShare::from)
                    .collect(),
                min_cost: Some(min_cost.into()),
                unspent_allowance: Some(unspent_allowance.into()),
            }),
        };
        pb::FlexibleCanisterHttpError {
            callback_id,
            error_details: Some(error_details),
        }
    }
}

impl TryFrom<pb::FlexibleCanisterHttpError> for FlexibleCanisterHttpError {
    type Error = ProxyDecodeError;

    fn try_from(error: pb::FlexibleCanisterHttpError) -> Result<Self, Self::Error> {
        use pb::flexible_canister_http_error::ErrorDetails;
        let callback_id = CallbackId::new(error.callback_id);
        match error.error_details {
            Some(ErrorDetails::Timeout(_)) => {
                Ok(FlexibleCanisterHttpError::Timeout { callback_id })
            }
            Some(ErrorDetails::ResponsesTooLarge(details)) => {
                let all_seen_shares = details
                    .all_seen_shares
                    .into_iter()
                    .map(CanisterHttpResponseShare::try_from)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(FlexibleCanisterHttpError::ResponsesTooLarge {
                    callback_id,
                    all_seen_shares,
                    total_requests: details.total_requests,
                    min_responses: details.min_responses,
                })
            }
            Some(ErrorDetails::TooManyRejects(details)) => {
                let reject_responses = details
                    .reject_responses
                    .into_iter()
                    .map(FlexibleCanisterHttpResponseWithProof::try_from)
                    .collect::<Result<Vec<_>, _>>()?;
                let extra_shares = details
                    .extra_shares
                    .into_iter()
                    .map(CanisterHttpResponseShare::try_from)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(FlexibleCanisterHttpError::TooManyRejects {
                    callback_id,
                    reject_responses,
                    extra_shares,
                    initial_spent: try_from_option_field(
                        details.initial_spent,
                        "FlexibleCanisterHttpTooManyRejects::initial_spent",
                    )?,
                })
            }
            Some(ErrorDetails::OutOfCycles(details)) => {
                let all_seen_shares = details
                    .all_seen_shares
                    .into_iter()
                    .map(CanisterHttpResponseShare::try_from)
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(FlexibleCanisterHttpError::OutOfCycles {
                    callback_id,
                    all_seen_shares,
                    min_cost: try_from_option_field(
                        details.min_cost,
                        "FlexibleCanisterHttpOutOfCycles::min_cost",
                    )?,
                    unspent_allowance: try_from_option_field(
                        details.unspent_allowance,
                        "FlexibleCanisterHttpOutOfCycles::unspent_allowance",
                    )?,
                })
            }
            None => Err(ProxyDecodeError::MissingField(
                "FlexibleCanisterHttpError::error_details",
            )),
        }
    }
}

impl TryFrom<pb::CanisterHttpResponse> for CanisterHttpResponse {
    type Error = ProxyDecodeError;

    fn try_from(response: pb::CanisterHttpResponse) -> Result<Self, Self::Error> {
        let id = CanisterHttpRequestId::new(response.id);
        let content = try_from_option_field(response.content, "CanisterHttpResponse::content")?;
        Ok(CanisterHttpResponse { id, content })
    }
}

impl From<CanisterHttpResponse> for pb::CanisterHttpResponse {
    fn from(response: CanisterHttpResponse) -> Self {
        pb::CanisterHttpResponse {
            id: response.id.get(),
            content: Some(pb::CanisterHttpResponseContent::from(response.content)),
        }
    }
}

impl TryFrom<pb::CanisterHttpArtifact> for CanisterHttpResponseArtifact {
    type Error = ProxyDecodeError;

    fn try_from(artifact: pb::CanisterHttpArtifact) -> Result<Self, Self::Error> {
        let share = artifact.share.ok_or(ProxyDecodeError::MissingField(
            "CanisterHttpArtifact::share",
        ))?;

        Ok(CanisterHttpResponseArtifact {
            share: share.try_into()?,
            response: artifact
                .response
                .map(|response| response.try_into())
                .transpose()?,
        })
    }
}

impl From<CanisterHttpResponseArtifact> for pb::CanisterHttpArtifact {
    fn from(artifact: CanisterHttpResponseArtifact) -> Self {
        pb::CanisterHttpArtifact {
            share: Some(artifact.share.into()),
            response: artifact.response.map(|response| response.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exhaustive::ExhaustiveSet;
    use ic_crypto_test_utils_reproducible_rng::ReproducibleRng;
    use ic_types_cycles::Cycles;
    use std::collections::BTreeMap;

    /// A larger content never counts for less on the wire, also not across the threshold
    /// for stripping it.
    #[test]
    fn wire_size_of_content_never_shrinks() {
        let wire_size = |size: usize| {
            let content = CanisterHttpResponseContent::Success(vec![0; size]);
            content.count_bytes() - stripping_savings(&content)
        };
        for size in 0..2 * MIN_STRIPPED_CONTENT_BYTES {
            assert!(wire_size(size) <= wire_size(size + 1), "size {size}");
        }
        // Stripping still saves bytes on contents above the threshold.
        assert_eq!(
            wire_size(MIN_STRIPPED_CONTENT_BYTES),
            MIN_STRIPPED_CONTENT_BYTES - 1
        );
        assert_eq!(
            wire_size(10 * MIN_STRIPPED_CONTENT_BYTES),
            MIN_STRIPPED_CONTENT_BYTES - 1
        );
    }

    /// Tests that a roundtrip of protobuf conversions for `CanisterHttpResponse`
    /// works correctly.
    #[test]
    fn canister_http_response_conversion() {
        let response = CanisterHttpResponse {
            id: CanisterHttpRequestId::new(1),
            content: CanisterHttpResponseContent::Reject(CanisterHttpReject {
                reject_code: RejectCode::SysTransient,
                message: "test reject".to_string(),
            }),
        };

        let pb_response = pb::CanisterHttpResponse::from(response.clone());
        let new_response = CanisterHttpResponse::try_from(pb_response).unwrap();
        assert_eq!(response, new_response);
    }

    /// Tests that a roundtrip of protobuf conversions for `CanisterHttpResponseArtifact`
    /// works correctly, both with and without a full response.
    #[test]
    fn canister_http_response_artifact_conversion() {
        let signer = NodeId::from(PrincipalId::new_node_test_id(2));
        let share = Signed {
            content: CanisterHttpResponseReceipt {
                metadata: CanisterHttpResponseMetadata {
                    id: CanisterHttpRequestId::new(2),
                    content_hash: CryptoHashOf::<CanisterHttpResponse>::new(CryptoHash::for_test()),
                    content_size: 42,
                    is_reject: false,
                    replica_version: ReplicaVersion::try_from("test_replica_version").unwrap(),
                },
                payment_receipt: CanisterHttpPaymentReceipt {
                    spent: Cycles::new(42),
                },
            },
            signature: BasicSignature {
                signer,
                signature: BasicSigOf::new(BasicSig(vec![4, 5, 6, 7])),
            },
        };

        let response = CanisterHttpResponse {
            id: CanisterHttpRequestId::new(2),
            content: CanisterHttpResponseContent::Success(vec![1, 2, 3]),
        };

        // Case 1: Artifact with both share and response
        let artifact_with_response = CanisterHttpResponseArtifact {
            share: share.clone(),
            response: Some(response.clone()),
        };

        let pb_artifact_with_response =
            pb::CanisterHttpArtifact::from(artifact_with_response.clone());
        let new_artifact_with_response =
            CanisterHttpResponseArtifact::try_from(pb_artifact_with_response).unwrap();
        assert_eq!(artifact_with_response, new_artifact_with_response);

        // Case 2: Artifact with only a share
        let artifact_without_response = CanisterHttpResponseArtifact {
            share,
            response: None,
        };

        let pb_artifact_without_response =
            pb::CanisterHttpArtifact::from(artifact_without_response.clone());
        let new_artifact_without_response =
            CanisterHttpResponseArtifact::try_from(pb_artifact_without_response).unwrap();
        assert_eq!(artifact_without_response, new_artifact_without_response);
    }

    /// The signers of a response's proof must be distinct.
    #[test]
    fn canister_http_response_with_consensus_signers_are_distinct() {
        let id = CanisterHttpRequestId::new(1);
        let signer = NodeId::from(PrincipalId::new_node_test_id(1));
        let response = CanisterHttpResponseWithConsensus {
            content: CanisterHttpResponse {
                id,
                content: CanisterHttpResponseContent::Success(vec![1, 2, 3]),
            },
            proof: CanisterHttpResponseProof {
                metadata: CanisterHttpResponseMetadata {
                    id,
                    content_hash: CryptoHashOf::new(CryptoHash::from([0; CryptoHash::LEN])),
                    content_size: 3,
                    is_reject: false,
                    replica_version: ReplicaVersion::try_from("test_replica_version").unwrap(),
                },
                signatures: BTreeMap::from([(
                    signer,
                    CanisterHttpResponseSignature {
                        payment_receipt: CanisterHttpPaymentReceipt {
                            spent: Cycles::new(42),
                        },
                        signature: BasicSigOf::new(BasicSig(vec![1; 64])),
                    },
                )]),
            },
            initial_spent: Cycles::new(42),
        };
        let mut proto = pb::CanisterHttpResponseWithConsensus::from(response.clone());
        assert_eq!(
            CanisterHttpResponseWithConsensus::try_from(proto.clone()).unwrap(),
            response
        );

        let mut repeated = proto.signatures[0].clone();
        repeated.signature = vec![2; 64];
        proto.signatures.insert(0, repeated);

        assert_matches::assert_matches!(
            CanisterHttpResponseWithConsensus::try_from(proto),
            Err(ProxyDecodeError::DuplicateEntry { key, .. }) if key == format!("{signer:?}")
        );
    }

    #[test]
    fn canister_http_response_with_consensus_with_hash_of_wrong_length_is_rejected() {
        let id = CanisterHttpRequestId::new(1);
        let response = CanisterHttpResponseWithConsensus {
            content: CanisterHttpResponse {
                id,
                content: CanisterHttpResponseContent::Success(vec![1, 2, 3]),
            },
            proof: CanisterHttpResponseProof {
                metadata: CanisterHttpResponseMetadata {
                    id,
                    content_hash: CryptoHashOf::new(CryptoHash::for_test()),
                    content_size: 3,
                    is_reject: false,
                    replica_version: ReplicaVersion::try_from("test_replica_version").unwrap(),
                },
                signatures: BTreeMap::new(),
            },
            initial_spent: Cycles::new(42),
        };
        let proto = pb::CanisterHttpResponseWithConsensus::from(response.clone());
        assert_eq!(
            CanisterHttpResponseWithConsensus::try_from(proto.clone()).unwrap(),
            response
        );

        for len in [0, CryptoHash::LEN - 1, CryptoHash::LEN + 1] {
            let mut proto = proto.clone();
            proto.hash = vec![7; len];

            assert_matches::assert_matches!(
                CanisterHttpResponseWithConsensus::try_from(proto),
                Err(ProxyDecodeError::InvalidDigestLength { expected, actual })
                    if expected == CryptoHash::LEN && actual == len
            );
        }
    }

    #[test]
    fn canister_http_share_with_content_hash_of_wrong_length_is_rejected() {
        let share = Signed {
            content: CanisterHttpResponseReceipt {
                metadata: CanisterHttpResponseMetadata {
                    id: CanisterHttpRequestId::new(1),
                    content_hash: CryptoHashOf::new(CryptoHash::for_test()),
                    content_size: 3,
                    is_reject: false,
                    replica_version: ReplicaVersion::try_from("test_replica_version").unwrap(),
                },
                payment_receipt: CanisterHttpPaymentReceipt {
                    spent: Cycles::new(42),
                },
            },
            signature: BasicSignature {
                signer: NodeId::from(PrincipalId::new_node_test_id(1)),
                signature: BasicSigOf::new(BasicSig(vec![1; 64])),
            },
        };
        let proto = pb::CanisterHttpShare::from(share.clone());
        assert_eq!(
            CanisterHttpResponseShare::try_from(proto.clone()).unwrap(),
            share
        );

        for len in [0, CryptoHash::LEN - 1, CryptoHash::LEN + 1] {
            let mut proto = proto.clone();
            proto.metadata.as_mut().unwrap().content_hash = vec![7; len];

            assert_matches::assert_matches!(
                CanisterHttpResponseShare::try_from(proto),
                Err(ProxyDecodeError::InvalidDigestLength { expected, actual })
                    if expected == CryptoHash::LEN && actual == len
            );
        }
    }

    #[test]
    fn canister_http_payload_exhaustive_conversion() {
        let rng = &mut ReproducibleRng::new();

        for payload in CanisterHttpPayload::exhaustive_set(rng) {
            let CanisterHttpPayload {
                responses,
                divergence_responses,
                out_of_cycles,
                flexible_responses,
                flexible_errors,
                async_receipts,
                timeouts: _, // skipped because there is no dedicated protobuf conversion for this
            } = payload;

            for mut response in responses {
                // The protobuf format for CanisterHttpResponseWithConsensus doesn't
                // store the id separately in the metadata — it reuses the response's
                // value on deserialization. Normalize here so the roundtrip
                // comparison holds.
                response.proof.metadata.id = response.content.id;

                let pb = pb::CanisterHttpResponseWithConsensus::from(response.clone());
                let roundtripped = CanisterHttpResponseWithConsensus::try_from(pb).unwrap();
                assert_eq!(response, roundtripped);
            }
            for divergence in divergence_responses {
                let pb = pb::CanisterHttpResponseDivergence::from(divergence.clone());
                let roundtripped = CanisterHttpResponseDivergence::try_from(pb).unwrap();
                assert_eq!(divergence, roundtripped);
            }
            for flexible in flexible_responses {
                let pb = pb::FlexibleCanisterHttpResponses::from(flexible.clone());
                let roundtripped = FlexibleCanisterHttpResponses::try_from(pb).unwrap();
                assert_eq!(flexible, roundtripped);
            }
            for error in flexible_errors {
                let pb = pb::FlexibleCanisterHttpError::from(error.clone());
                let roundtripped = FlexibleCanisterHttpError::try_from(pb).unwrap();
                assert_eq!(error, roundtripped);
            }
            for error in out_of_cycles {
                let pb = pb::CanisterHttpOutOfCycles::from(error.clone());
                let roundtripped = CanisterHttpOutOfCycles::try_from(pb).unwrap();
                assert_eq!(error, roundtripped);
            }
            for share in async_receipts {
                let pb = pb::CanisterHttpShare::from(share.clone());
                let roundtripped = CanisterHttpResponseShare::try_from(pb).unwrap();
                assert_eq!(share, roundtripped);
            }
        }
    }
}
