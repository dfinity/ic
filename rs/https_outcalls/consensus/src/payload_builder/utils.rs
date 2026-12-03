use ic_consensus_features::HASHES_IN_BLOCKS_ENABLED;
use ic_crypto_sha2::Sha256;
use ic_https_outcalls_pricing::fees::{
    flexible_initial_spent, min_flexible_consensus_cost, min_non_flexible_consensus_cost,
    non_flexible_initial_spent,
};
use ic_interfaces::canister_http::{CanisterHttpPool, InvalidCanisterHttpPayloadReason};
use ic_logger::{ReplicaLogger, warn};
use ic_types::{
    CountBytes, NodeId, NumBytes, RegistryVersion,
    batch::{
        CanisterHttpOutOfCycles, FlexibleCanisterHttpError, FlexibleCanisterHttpResponseWithProof,
        FlexibleCanisterHttpResponses, MAX_FLEXIBLE_CANISTER_HTTP_RESPONSES_SIZE,
        stripping_savings,
    },
    canister_http::{
        CanisterHttpRequestContext, CanisterHttpResponse, CanisterHttpResponseContent,
        CanisterHttpResponseMetadata, CanisterHttpResponseProof, CanisterHttpResponseReceipt,
        CanisterHttpResponseShare, CanisterHttpResponseSignature,
        CanisterHttpResponseWithConsensus, PricingVersion,
    },
    crypto::{Signed, crypto_hash},
    messages::CallbackId,
    signature::{BasicSigBatchEntry, BasicSignature},
};
use ic_types_cycles::{CanisterCyclesCostSchedule, Cycles};
use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::{metrics::CanisterHttpPayloadBuilderMetrics, payload_builder::parse::PayloadMessage};

/// Checks whether the response is consistent
///
/// Consistency means:
/// - The signed metadata is the same as the metadata of the response
/// - The content_hash is the same as the hash of the content
/// - The content_size is the same as the size of the content
/// - The is_reject flag matches whether the content is a Reject
///
/// **NOTE**: The signature is not checked
pub(crate) fn check_response_consistency(
    response: &CanisterHttpResponseWithConsensus,
) -> Result<(), InvalidCanisterHttpPayloadReason> {
    check_metadata_matches_content(&response.proof.metadata, &response.content)
}

/// Checks that the `metadata` describes `content`: same callback id,
/// content hash, content size and `is_reject` flag.
pub(crate) fn check_metadata_matches_content(
    metadata: &CanisterHttpResponseMetadata,
    content: &CanisterHttpResponse,
) -> Result<(), InvalidCanisterHttpPayloadReason> {
    // Check metadata field consistency
    if metadata.id != content.id {
        return Err(InvalidCanisterHttpPayloadReason::InvalidMetadata {
            metadata_id: metadata.id,
            content_id: content.id,
        });
    }

    // Check the calculated hash matches the metadata hash
    let calculated_hash = crypto_hash(content);
    if calculated_hash != metadata.content_hash {
        return Err(InvalidCanisterHttpPayloadReason::ContentHashMismatch {
            metadata_hash: metadata.content_hash.clone(),
            calculated_hash,
        });
    }

    // Check the calculated size matches the metadata size
    let calculated_size = content.content.count_bytes() as u32;
    if calculated_size != metadata.content_size {
        return Err(InvalidCanisterHttpPayloadReason::ContentSizeMismatch {
            metadata_size: metadata.content_size,
            calculated_size,
        });
    }

    // Check the is_reject flag matches the response content type
    let calculated_is_reject = content.content.is_reject();
    if calculated_is_reject != metadata.is_reject {
        return Err(InvalidCanisterHttpPayloadReason::IsRejectMismatch {
            metadata_is_reject: metadata.is_reject,
            calculated_is_reject,
        });
    }

    Ok(())
}

/// Enforces what a signed `receipt` may claim for the request `context`: a spend of at
/// most [`CanisterHttpRequestContext::max_http_outcall_spend`], a content size of at most
/// [`CanisterHttpRequestContext::max_http_outcall_content_size`], and a content hash as
/// long as a SHA-256 digest.
pub(crate) fn check_receipt_bounds(
    receipt: &CanisterHttpResponseReceipt,
    context: &CanisterHttpRequestContext,
) -> Result<(), InvalidCanisterHttpPayloadReason> {
    let spent = receipt.spent();
    let limit = context.max_http_outcall_spend();
    if spent > limit {
        return Err(InvalidCanisterHttpPayloadReason::SpentExceedsLimit { spent, limit });
    }

    let content_size = receipt.content_size();
    let limit = context.max_http_outcall_content_size(receipt.is_reject());
    if content_size as u64 > limit {
        return Err(InvalidCanisterHttpPayloadReason::ContentSizeExceedsLimit {
            callback_id: receipt.id(),
            content_size,
            limit,
        });
    }

    let length = receipt.content_hash().get_ref().as_ref().len();
    if length != Sha256::DIGEST_LEN {
        return Err(InvalidCanisterHttpPayloadReason::InvalidContentHashLength {
            callback_id: receipt.id(),
            length,
        });
    }

    Ok(())
}

enum ConsensusCostAllowance {
    Legacy(Cycles),
    PayAsYouGo(Cycles),
    Free,
}

/// The per-replica allowance that will be used to cover the consensus cost of
/// delivering a response.
///
/// The consensus cost of legacy and free requests does not need to be covered
/// by the replicas' allowances.
fn per_replica_consensus_allowance(context: &CanisterHttpRequestContext) -> ConsensusCostAllowance {
    let allowance = context.refund_status.per_replica_allowance;
    match context.cost_schedule {
        CanisterCyclesCostSchedule::Free => ConsensusCostAllowance::Free,
        CanisterCyclesCostSchedule::Normal => match context.pricing_version {
            PricingVersion::Legacy => ConsensusCostAllowance::Legacy(allowance),
            PricingVersion::PayAsYouGo => ConsensusCostAllowance::PayAsYouGo(allowance),
        },
    }
}

/// Enforces that `initial_spent`, the collective spend of the `num_replicas`
/// replicas contributing to a response, stays within their collective allowance,
/// i.e. the sum of their [per-replica allowances](per_replica_consensus_allowance).
///
/// Unlike the per-replica spends, which are bounded individually by
/// [`check_receipt_bounds`], the collective spend also contains the consensus
/// cost of putting the response into a block. That cost is only covered if the
/// contributing replicas left enough of their allowances unspent, which is what
/// this check ensures.
pub(crate) fn check_initial_spent_within_limit(
    initial_spent: Cycles,
    num_replicas: usize,
    callback_id: CallbackId,
    context: &CanisterHttpRequestContext,
    obs: Option<(&ReplicaLogger, &CanisterHttpPayloadBuilderMetrics)>,
) -> Result<(), InvalidCanisterHttpPayloadReason> {
    match per_replica_consensus_allowance(context) {
        // Pay-as-you-go enforces that the collective spend must be covered
        // by the collective allowance of contributing replicas.
        ConsensusCostAllowance::PayAsYouGo(allowance)
            if initial_spent > allowance * num_replicas =>
        {
            Err(InvalidCanisterHttpPayloadReason::InitialSpentExceedsLimit {
                callback_id,
                initial_spent,
                per_replica_allowance: allowance,
                num_replicas,
            })
        }
        // Legacy requests do not enforce the collective spend limit, but we
        // log a warning if it is exceeded, to observe canister compatibility
        // with the new pricing.
        ConsensusCostAllowance::Legacy(allowance) if initial_spent > allowance * num_replicas => {
            if let Some((log, metrics)) = obs {
                metrics.initial_spent_exceeds_limit.inc();
                warn!(
                    log,
                    "Initial HTTP spent {} of {} replicas exceeds collective allowance {} \
                     for {} request {} of canister {}",
                    initial_spent,
                    num_replicas,
                    allowance * num_replicas,
                    context.replication.kind().as_str(),
                    callback_id,
                    context.request.sender,
                );
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// An outcall is out of cycles if its committee's unspent allowance
/// is smaller than the minimum cost required to deliver a response.
pub(crate) struct OutOfCyclesProof {
    /// The least it can cost to deliver a response.
    pub min_cost: Cycles,
    /// What is left of the committee's collective allowance.
    pub unspent_allowance: Cycles,
}

/// What is left of the committee's collective allowance, given the shares it has
/// produced so far.
///
/// `None` if the consensus cost of this outcall is not enforced against its per-replica
/// allowance (see [`per_replica_consensus_allowance`]).
fn unspent_committee_allowance<'a>(
    seen_shares: impl Iterator<Item = &'a CanisterHttpResponseShare>,
    committee_size: usize,
    context: &CanisterHttpRequestContext,
) -> Option<Cycles> {
    let ConsensusCostAllowance::PayAsYouGo(allowance) = per_replica_consensus_allowance(context)
    else {
        return None;
    };
    let spent: Cycles = seen_shares.map(|share| share.content.spent()).sum();
    Some(allowance * committee_size - spent)
}

/// An out of cycles error is produced once what is left of the allowance falls short
/// of the least a delivery can cost.
fn out_of_cycles_verdict(
    min_cost: Option<Cycles>,
    unspent_allowance: Option<Cycles>,
    callback_id: CallbackId,
) -> Result<OutOfCyclesProof, InvalidCanisterHttpPayloadReason> {
    match (min_cost, unspent_allowance) {
        (Some(min_cost), Some(unspent_allowance)) if unspent_allowance < min_cost => {
            Ok(OutOfCyclesProof {
                min_cost,
                unspent_allowance,
            })
        }
        _ => {
            debug_assert!(
                unspent_allowance
                    .map(|allowance| allowance >= min_cost.unwrap_or_default())
                    .unwrap_or(true),
                "expect unspent allowance {:?} >= min cost {:?}",
                unspent_allowance,
                min_cost
            );
            Err(InvalidCanisterHttpPayloadReason::NotOutOfCycles {
                callback_id,
                unspent_allowance,
                min_cost,
            })
        }
    }
}

/// Checks that a flexible outcall has run out of cycles, i.e. that its
/// committee's remaining allowances can no longer cover the consensus cost of
/// delivering any response.
pub(crate) fn check_flexible_out_of_cycles<'a>(
    seen_shares: impl Iterator<Item = &'a CanisterHttpResponseShare> + Clone,
    committee_size: usize,
    min_responses: u32,
    callback_id: CallbackId,
    context: &CanisterHttpRequestContext,
) -> Result<OutOfCyclesProof, InvalidCanisterHttpPayloadReason> {
    out_of_cycles_verdict(
        min_flexible_consensus_cost(
            seen_shares.clone(),
            context.subnet_size,
            committee_size,
            min_responses,
        ),
        unspent_committee_allowance(seen_shares, committee_size, context),
        callback_id,
    )
}

/// Checks that a fully- or non-replicated outcall has run out of cycles, i.e. that
/// its committee's remaining allowances can no longer cover the consensus cost of
/// delivering any response.
pub(crate) fn check_non_flexible_out_of_cycles<'a>(
    seen_shares: impl Iterator<Item = &'a CanisterHttpResponseShare> + Clone,
    committee_size: usize,
    threshold: usize,
    callback_id: CallbackId,
    context: &CanisterHttpRequestContext,
) -> Result<OutOfCyclesProof, InvalidCanisterHttpPayloadReason> {
    out_of_cycles_verdict(
        min_non_flexible_consensus_cost(
            seen_shares.clone(),
            context.subnet_size,
            committee_size,
            threshold,
        ),
        unspent_committee_allowance(seen_shares, committee_size, context),
        callback_id,
    )
}

/// Collects at most one share per committee member.
fn one_share_per_committee_member<'a>(
    grouped_shares: &BTreeMap<CanisterHttpResponseMetadata, Vec<&'a CanisterHttpResponseShare>>,
    committee: &BTreeSet<NodeId>,
) -> Vec<&'a CanisterHttpResponseShare> {
    let mut seen_signers = BTreeSet::new();
    grouped_shares
        .values()
        .flatten()
        .filter(|share| {
            let signer = share.signature.signer;
            committee.contains(&signer) && seen_signers.insert(signer)
        })
        .copied()
        .collect()
}

/// Reports a fully- or non-replicated outcall whose committee can no longer pay for
/// delivering a response, or `None` while it still can.
pub(crate) fn find_non_flexible_out_of_cycles(
    callback_id: CallbackId,
    grouped_shares: &BTreeMap<CanisterHttpResponseMetadata, Vec<&CanisterHttpResponseShare>>,
    committee: &BTreeSet<NodeId>,
    threshold: usize,
    context: &CanisterHttpRequestContext,
) -> Option<CanisterHttpOutOfCycles> {
    let shares = one_share_per_committee_member(grouped_shares, committee);
    let proof = check_non_flexible_out_of_cycles(
        shares.iter().copied(),
        committee.len(),
        threshold,
        callback_id,
        context,
    )
    .ok()?;
    Some(CanisterHttpOutOfCycles {
        callback_id,
        shares: shares.into_iter().cloned().collect(),
        min_cost: proof.min_cost,
        unspent_allowance: proof.unspent_allowance,
    })
}

/// The replicas of an already responded to outcall whose spend has been accounted
/// for, and that must therefore not be refunded a second time.
pub(crate) struct RefundedNodes<'a> {
    by_context: &'a BTreeSet<NodeId>,
    by_past_payload: Option<&'a HashSet<NodeId>>,
}

impl<'a> RefundedNodes<'a> {
    pub(crate) fn new(
        callback_id: CallbackId,
        context: &'a CanisterHttpRequestContext,
        past_payload_refunds: &'a BTreeMap<CallbackId, HashSet<NodeId>>,
    ) -> Self {
        Self {
            by_context: &context.refund_status.refunding_nodes,
            by_past_payload: past_payload_refunds.get(&callback_id),
        }
    }

    pub(crate) fn contains(&self, node_id: &NodeId) -> bool {
        self.by_context.contains(node_id)
            || self
                .by_past_payload
                .is_some_and(|nodes| nodes.contains(node_id))
    }
}

/// The receipts of the replicas that have contributed to an already responded to
/// outcall but have not been refunded yet, at most one per replica.
pub(crate) fn find_async_receipts<'a>(
    grouped_shares: &BTreeMap<CanisterHttpResponseMetadata, Vec<&'a CanisterHttpResponseShare>>,
    committee: &BTreeSet<NodeId>,
    already_refunded: &RefundedNodes,
) -> Vec<&'a CanisterHttpResponseShare> {
    one_share_per_committee_member(grouped_shares, committee)
        .into_iter()
        .filter(|share| !already_refunded.contains(&share.signature.signer))
        .collect()
}

/// Reconstructs, for every signer of an aggregated proof, the
/// [`CanisterHttpResponseShare`] that signer actually signed: the shared
/// [`CanisterHttpResponseMetadata`] combined with that signer's own
/// [`CanisterHttpPaymentReceipt`](ic_types::canister_http::CanisterHttpPaymentReceipt), paired
/// with that signer's basic signature.
pub(crate) fn reconstruct_individual_shares(
    proof: &CanisterHttpResponseProof,
) -> impl Iterator<Item = CanisterHttpResponseShare> {
    proof.signatures.iter().map(|(signer, sig)| Signed {
        content: CanisterHttpResponseReceipt {
            metadata: proof.metadata.clone(),
            payment_receipt: sig.payment_receipt.clone(),
        },
        signature: BasicSignature {
            signature: sig.signature.clone(),
            signer: *signer,
        },
    })
}

/// Assembles a [`CanisterHttpResponseProof`] from a slice of contributing
/// shares: the shared `metadata` together with, for each signer, the
/// basic signature and payment receipt taken directly from that signer's
/// share.
pub(crate) fn aggregate_shares(
    metadata: CanisterHttpResponseMetadata,
    shares: &[&CanisterHttpResponseShare],
) -> CanisterHttpResponseProof {
    let signatures = shares
        .iter()
        .map(|share| {
            (
                share.signature.signer,
                CanisterHttpResponseSignature {
                    payment_receipt: share.content.payment_receipt.clone(),
                    signature: share.signature.signature.clone(),
                },
            )
        })
        .collect();
    CanisterHttpResponseProof {
        metadata,
        signatures,
    }
}

/// Validates a single [`FlexibleCanisterHttpResponseWithProof`].
///
/// Checks share validity (using [`validate_response_share`]) and that the
/// signed metadata describes the response (using
/// [`check_metadata_matches_content`]).
///
/// **NOTE**: The signature on the share is not verified. Callers are expected
/// to batch-verify the signatures of all shares in the surrounding group via
/// [`BasicSigVerifier::verify_basic_sig_batch_multi_msg`].
pub(crate) fn validate_flexible_response_with_proof(
    response_with_proof: &FlexibleCanisterHttpResponseWithProof,
    callback_id: CallbackId,
    flex_committee: &BTreeSet<NodeId>,
    seen_signers: &mut HashSet<NodeId>,
    context: &CanisterHttpRequestContext,
) -> Result<(), InvalidCanisterHttpPayloadReason> {
    validate_response_share(
        &response_with_proof.proof,
        callback_id,
        flex_committee,
        seen_signers,
        context,
    )?;

    check_metadata_matches_content(
        &response_with_proof.proof.content.metadata,
        &response_with_proof.response,
    )
}

/// Validates a single [`CanisterHttpResponseShare`]'s metadata against the
/// `committee` the request was assigned to.
///
/// Checks callback-id consistency, duplicate signers, committee membership, the
/// per-replica spend limit, the response size limit, and the content hash length.
///
/// **NOTE**: The signature is not verified. Callers are expected to
/// batch-verify the signatures of all shares in the surrounding group via
/// [`BasicSigVerifier::verify_basic_sig_batch_multi_msg`].
pub(crate) fn validate_response_share(
    share: &CanisterHttpResponseShare,
    callback_id: CallbackId,
    committee: &BTreeSet<NodeId>,
    seen_signers: &mut HashSet<NodeId>,
    context: &CanisterHttpRequestContext,
) -> Result<(), InvalidCanisterHttpPayloadReason> {
    if share.content.id() != callback_id {
        return Err(InvalidCanisterHttpPayloadReason::ShareCallbackIdMismatch {
            callback_id,
            mismatched_id: share.content.id(),
        });
    }

    check_receipt_bounds(&share.content, context)?;

    let signer = share.signature.signer;
    if !seen_signers.insert(signer) {
        return Err(InvalidCanisterHttpPayloadReason::DuplicateShareSigner {
            callback_id,
            signer,
        });
    }
    if !committee.contains(&signer) {
        return Err(
            InvalidCanisterHttpPayloadReason::ShareSignerNotInCommittee {
                callback_id,
                signer,
            },
        );
    }

    Ok(())
}

/// A single signature input as consumed by
/// [`BasicSigVerifier::verify_basic_sig_batch_multi_msg`].
pub(crate) type ResponseShareSigInput<'a> = BasicSigBatchEntry<'a, CanisterHttpResponseReceipt>;

/// Maps response shares to the signature inputs consumed by
/// [`BasicSigVerifier::verify_basic_sig_batch_multi_msg`]. All shares produced
/// here belong to the same request, so they share the `registry_version`.
pub(crate) fn response_share_sig_inputs<'a, I>(
    shares: I,
    registry_version: RegistryVersion,
) -> impl Iterator<Item = ResponseShareSigInput<'a>>
where
    I: IntoIterator<Item = &'a CanisterHttpResponseShare>,
{
    shares.into_iter().map(move |share| BasicSigBatchEntry {
        signer: share.signature.signer,
        signature: &share.signature.signature,
        message: &share.content,
        registry_version,
    })
}

/// This function takes a mapping of response metadata to supporting shares
/// and determines, whether the divergence criterium is met.
///
/// The divergence criterium is met, if enough nodes support different responses,
/// such that the support of nodes who are missing from the set
/// (since their shares have not been received yet) can not bring any response
/// above the required threshold.
///
/// Specifically, what is done is as follows:
/// - The sets of shares are sorted from largest to smallest, and then the
///   largest set is removed.
/// - A new set of "diverging signers" is created by collecting every node id
///   that has signed a share not in the largest group.
/// - Finally any signers appearing in the largest group are
///   removed from the diverging signers group.
/// - If the size of this group exceeds the number of faults tolerated, then the
///   divergence criteria is met.
pub(crate) fn grouped_shares_meet_divergence_criteria(
    grouped_shares: &BTreeMap<CanisterHttpResponseMetadata, Vec<&CanisterHttpResponseShare>>,
    faults_tolerated: usize,
) -> bool {
    let mut share_for_content_signers: Vec<BTreeSet<NodeId>> = grouped_shares
        .values()
        .map(|shares| shares.iter().map(|share| share.signature.signer).collect())
        .collect();
    share_for_content_signers.sort_by_key(|b| core::cmp::Reverse(b.len()));
    if let Some(largest_signers) = share_for_content_signers.first() {
        let mut non_largest_signers = BTreeSet::new();
        for signer_group in share_for_content_signers.iter().skip(1) {
            for signer in signer_group.iter() {
                non_largest_signers.insert(*signer);
            }
        }
        let otherwise_committed_signer_count =
            non_largest_signers.difference(largest_signers).count();
        otherwise_committed_signer_count > faults_tolerated
    } else {
        false
    }
}

/// Groups shares by callback id and then by their shared metadata.
///
/// Shares from different replicas for the same outcall agree on the
/// shared metadata but each carry their own payment receipt. We key the
/// inner `BTreeMap` on the metadata (taken from
/// `share.content.metadata`), so each group holds all shares that voted
/// for the same response and differ only in their per-replica receipt.
pub(crate) fn group_shares_by_callback_id<
    'a,
    Shares: Iterator<Item = &'a CanisterHttpResponseShare>,
>(
    shares: Shares,
) -> BTreeMap<CallbackId, BTreeMap<CanisterHttpResponseMetadata, Vec<&'a CanisterHttpResponseShare>>>
{
    let mut map: BTreeMap<
        CallbackId,
        BTreeMap<CanisterHttpResponseMetadata, Vec<&'a CanisterHttpResponseShare>>,
    > = BTreeMap::new();
    for share in shares {
        map.entry(share.content.id())
            .or_default()
            .entry(share.content.metadata.clone())
            .or_default()
            .push(share);
    }
    map
}

/// Finds a fully-replicated HTTP outcall response ready for consensus.
///
/// Iterates over response shares grouped by metadata, looking for one
/// where at least `threshold` distinct replicas produced the same
/// response hash. If found, returns the assembled [`NonFlexibleCandidate`].
///
/// A response is only returned once the signing replicas left enough of their
/// allowances unspent to cover the consensus cost of putting it into a block
/// (see [`check_initial_spent_within_limit`]); otherwise it is held back until
/// further shares have arrived, each of which contributes another allowance.
/// If no further shares can be received that would add enough allowance, we
/// will generate an out-of-cycles error instead (see [`check_flexible_out_of_cycles`]).
pub(crate) fn find_fully_replicated_response<'a>(
    grouped_shares: &BTreeMap<CanisterHttpResponseMetadata, Vec<&CanisterHttpResponseShare>>,
    threshold: usize,
    context: &CanisterHttpRequestContext,
    pool_access: &'a dyn CanisterHttpPool,
    log: &ReplicaLogger,
    metrics: &CanisterHttpPayloadBuilderMetrics,
) -> Option<NonFlexibleCandidate<'a>> {
    grouped_shares.iter().find_map(|(metadata, shares)| {
        let signers: BTreeSet<_> = shares.iter().map(|share| share.signature.signer).collect();
        if signers.len() < threshold {
            return None;
        }
        let content = pool_access.get_response_content_by_hash(&metadata.content_hash)?;
        let proof = aggregate_shares(metadata.clone(), shares);
        assemble_non_flexible_response(content, proof, context, log, metrics)
    })
}

/// Finds a non-replicated HTTP outcall response from the designated node.
///
/// Looks through the grouped shares for one signed by `designated_node_id`.
/// If found, returns the assembled [`NonFlexibleCandidate`].
///
/// As for fully-replicated responses, the response is held back while its
/// collective spend exceeds the designated replica's allowance. In that case,
/// we will generate an out-of-cycles error instead (see [`check_flexible_out_of_cycles`]).
pub(crate) fn find_non_replicated_response<'a>(
    grouped_shares: &BTreeMap<CanisterHttpResponseMetadata, Vec<&CanisterHttpResponseShare>>,
    designated_node_id: &NodeId,
    context: &CanisterHttpRequestContext,
    pool_access: &'a dyn CanisterHttpPool,
    log: &ReplicaLogger,
    metrics: &CanisterHttpPayloadBuilderMetrics,
) -> Option<NonFlexibleCandidate<'a>> {
    grouped_shares.iter().find_map(|(metadata, shares)| {
        let correct_share = shares
            .iter()
            .find(|share| share.signature.signer == *designated_node_id)?;
        let content = pool_access.get_response_content_by_hash(&metadata.content_hash)?;
        let proof = aggregate_shares(metadata.clone(), &[correct_share]);
        assemble_non_flexible_response(content, proof, context, log, metrics)
    })
}

/// A fully- or non-replicated response ready for delivery, whose content is still
/// borrowed from the pool, so that it is only cloned once it is known to fit into
/// the payload.
pub(crate) struct NonFlexibleCandidate<'a> {
    content: &'a CanisterHttpResponse,
    proof: CanisterHttpResponseProof,
    initial_spent: Cycles,
}

impl NonFlexibleCandidate<'_> {
    /// The [`CountBytes`] of the response returned by [`Self::into_response`].
    pub(crate) fn count_bytes(&self) -> usize {
        let Self {
            content,
            proof,
            initial_spent,
        } = self;
        proof.count_bytes() + content.count_bytes() + size_of_val(initial_spent)
    }

    /// The [`PayloadSize`] of the response returned by [`Self::into_response`], without
    /// cloning its content.
    pub(crate) fn payload_size(&self) -> PayloadSize {
        PayloadSize::response(self.count_bytes(), wire_savings([&self.content.content]))
    }

    /// Clones the borrowed content into an owned [`CanisterHttpResponseWithConsensus`].
    pub(crate) fn into_response(self) -> CanisterHttpResponseWithConsensus {
        let size = self.count_bytes();
        let response = CanisterHttpResponseWithConsensus {
            content: self.content.clone(),
            proof: self.proof,
            initial_spent: self.initial_spent,
        };
        debug_assert_eq!(response.count_bytes(), size);
        response
    }
}

/// Assembles a [`NonFlexibleCandidate`] from `content` and `proof`, computing the
/// collective initial spend of the proof's signers. Returns `None` if that spend
/// exceeds their collective allowance, in which case the response must not be
/// delivered yet.
fn assemble_non_flexible_response<'a>(
    content: &'a CanisterHttpResponse,
    proof: CanisterHttpResponseProof,
    context: &CanisterHttpRequestContext,
    log: &ReplicaLogger,
    metrics: &CanisterHttpPayloadBuilderMetrics,
) -> Option<NonFlexibleCandidate<'a>> {
    let initial_spent = non_flexible_initial_spent(&proof, context.subnet_size);
    check_initial_spent_within_limit(
        initial_spent,
        proof.signatures.len(),
        proof.metadata.id,
        context,
        Some((log, metrics)),
    )
    .ok()?;
    Some(NonFlexibleCandidate {
        content,
        proof,
        initial_spent,
    })
}

/// The estimated size of a part of the payload, in memory and in a block proposal
/// sent to peers, from which response contents are stripped, and how many responses
/// it counts as towards the limit on responses per block.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct PayloadSize {
    memory: usize,
    wire: usize,
    responses: usize,
}

impl PayloadSize {
    /// The size of a response of `memory` bytes, on which stripping saves `savings`.
    pub(crate) fn response(memory: usize, savings: usize) -> Self {
        Self {
            memory,
            wire: memory.saturating_sub(savings),
            responses: 1,
        }
    }

    /// The size of a part that is sent as it is and does not count as a response.
    fn not_a_response(memory: usize) -> Self {
        Self {
            memory,
            wire: memory,
            responses: 0,
        }
    }

    /// The size of the message, both as the payload builder takes it up and as
    /// validators count it towards the block's limits. Timeouts are cheap to validate
    /// and an asynchronous receipt's response already counted, so neither counts as a
    /// response.
    pub(crate) fn of(message: &PayloadMessage) -> Self {
        match message {
            PayloadMessage::Response(response) => Self::response(
                response.count_bytes(),
                wire_savings([&response.content.content]),
            ),
            PayloadMessage::FlexibleResponses(group) => Self::response(
                group.count_bytes(),
                wire_savings(group.responses.iter().map(|entry| &entry.response.content)),
            ),
            PayloadMessage::FlexibleError(
                error @ FlexibleCanisterHttpError::TooManyRejects {
                    reject_responses, ..
                },
            ) => Self::response(
                error.count_bytes(),
                wire_savings(reject_responses.iter().map(|entry| &entry.response.content)),
            ),
            PayloadMessage::FlexibleError(
                error @ (FlexibleCanisterHttpError::ResponsesTooLarge { .. }
                | FlexibleCanisterHttpError::OutOfCycles { .. }),
            ) => Self::response(error.count_bytes(), 0),
            PayloadMessage::FlexibleError(error @ FlexibleCanisterHttpError::Timeout { .. }) => {
                Self::not_a_response(error.count_bytes())
            }
            PayloadMessage::Timeout(callback_id) => Self::not_a_response(callback_id.count_bytes()),
            PayloadMessage::Divergence(divergence) => Self::response(divergence.count_bytes(), 0),
            PayloadMessage::OutOfCycles(error) => Self::response(error.count_bytes(), 0),
            PayloadMessage::AsyncReceipt(share) => Self::not_a_response(share.count_bytes()),
        }
    }

    /// The size in a block proposal sent to peers.
    pub(crate) fn wire(&self) -> usize {
        self.wire
    }

    /// How many responses the part counts as.
    pub(crate) fn responses(&self) -> usize {
        self.responses
    }
}

/// The bytes that stripping saves on responses with the given contents, if block
/// proposals are stripped at all.
fn wire_savings<'a>(contents: impl IntoIterator<Item = &'a CanisterHttpResponseContent>) -> usize {
    if HASHES_IN_BLOCKS_ENABLED {
        contents.into_iter().map(stripping_savings).sum()
    } else {
        0
    }
}

/// The messages of a payload, its limits in memory, on the wire and on its responses,
/// and how much of them its parts take up so far.
pub(crate) struct PayloadBudget {
    messages: Vec<PayloadMessage>,
    taken: PayloadSize,
    limits: PayloadSize,
}

impl PayloadBudget {
    pub(crate) fn new(memory_limit: NumBytes, wire_limit: NumBytes, max_responses: usize) -> Self {
        Self {
            messages: vec![],
            taken: PayloadSize::default(),
            limits: PayloadSize {
                memory: memory_limit.get() as usize,
                wire: wire_limit.get() as usize,
                responses: max_responses,
            },
        }
    }

    /// Whether no further response fits into the payload.
    pub(crate) fn responses_full(&self) -> bool {
        self.taken.responses >= self.limits.responses
    }

    /// Whether a part of the given size still fits into the payload. The limit on
    /// responses is inclusive, unlike the ones on bytes.
    pub(crate) fn fits(&self, size: PayloadSize) -> bool {
        self.taken.memory + size.memory < self.limits.memory
            && self.taken.wire + size.wire < self.limits.wire
            && self.taken.responses + size.responses <= self.limits.responses
    }

    /// Adds the message to the payload if it still fits, and returns whether it did.
    pub(crate) fn try_push(&mut self, message: PayloadMessage) -> bool {
        let size = PayloadSize::of(&message);
        let fits = self.fits(size);
        if fits {
            self.taken.memory += size.memory;
            self.taken.wire += size.wire;
            self.taken.responses += size.responses;
            self.messages.push(message);
        }
        fits
    }

    /// The messages added, in the order they were added.
    pub(crate) fn into_messages(self) -> Vec<PayloadMessage> {
        self.messages
    }
}

/// Result of scanning flexible HTTP outcall shares for a single callback.
pub(crate) enum FlexibleFindResult {
    /// Collected enough OK responses for consensus.
    OkResponses(FlexibleCanisterHttpResponses),
    /// Detected an error condition (too many rejects, responses too large, or out
    /// of cycles).
    Error(FlexibleCanisterHttpError),
    /// Not enough data to decide yet; more shares may arrive.
    Pending,
}

/// A committee member's contribution to a flexible HTTP outcall: the response it
/// produced, its signed receipt, the number of payload bytes that delivering that
/// response takes, and how many of them stripping saves.
struct FlexibleCandidate<'a> {
    response: &'a CanisterHttpResponse,
    share: &'a CanisterHttpResponseShare,
    size: usize,
    savings: usize,
}

/// Scans grouped shares for a flexible HTTP outcall and determines the result.
///
/// Collects one candidate response per committee member and, if enough of them
/// are OK responses, returns a [`FlexibleFindResult::OkResponses`] delivering
/// between `min_responses` and `max_responses` of them (see
/// [`select_flexible_responses`]).
///
/// Otherwise checks for error conditions:
/// - **TooManyRejects**: more nodes returned rejects than the slack
///   allows (`committee.len() - min_responses`).
/// - **ResponsesTooLarge**: even the smallest `min_responses` many OK responses
///   (approximated by `count_bytes()`) exceed [`MAX_FLEXIBLE_CANISTER_HTTP_RESPONSES_SIZE`].
/// - **OutOfCycles**: delivering a response can never be paid for again (see
///   [`check_flexible_out_of_cycles`]).
/// - **Pending**: not enough data to decide yet.
///
/// Both of the results that deliver response bodies — `OkResponses` and
/// `TooManyRejects` — are topped up with [extra
/// shares](FlexibleCanisterHttpResponses::extra_shares) as needed to cover their
/// consensus cost (see [`fund_flexible_selection`]).
///
/// Shares and responses are only cloned for the items of the returned result.
pub(crate) fn find_flexible_result(
    callback_id: CallbackId,
    grouped_shares: &BTreeMap<CanisterHttpResponseMetadata, Vec<&CanisterHttpResponseShare>>,
    committee: &BTreeSet<NodeId>,
    min_responses: u32,
    max_responses: u32,
    budget: &PayloadBudget,
    context: &CanisterHttpRequestContext,
    pool_access: &dyn CanisterHttpPool,
) -> FlexibleFindResult {
    let mut all_shares: Vec<&CanisterHttpResponseShare> = Vec::new();
    let mut ok_candidates: Vec<FlexibleCandidate> = Vec::new();
    let mut reject_candidates: Vec<FlexibleCandidate> = Vec::new();
    // Tracks all signers processed (both OK and reject).
    let mut seen_signers = BTreeSet::new();
    // We don't care about the grouping by metadata, so flatten the shares in two loops.
    for (metadata, shares) in grouped_shares {
        for &share in shares {
            let signer = share.signature.signer;
            if !committee.contains(&signer) || !seen_signers.insert(signer) {
                continue;
            }
            let Some(response) = pool_access.get_response_content_by_hash(&metadata.content_hash)
            else {
                continue;
            };
            all_shares.push(share);
            let candidate = FlexibleCandidate {
                size: FlexibleCanisterHttpResponseWithProof::count_bytes(response, share),
                savings: wire_savings([&response.content]),
                response,
                share,
            };
            if candidate.response.content.is_reject() {
                reject_candidates.push(candidate);
            } else {
                ok_candidates.push(candidate);
            }
        }
    }
    // Order response candidates by size, so that smallest ones are selected first.
    let by_size = |candidate: &FlexibleCandidate| {
        (
            candidate.size,
            candidate.share.content.spent(),
            candidate.share.signature.signer,
        )
    };
    ok_candidates.sort_unstable_by_key(by_size);
    reject_candidates.sort_unstable_by_key(by_size);
    // Order all shares by the cycles they spent, so that the ones with the highest
    // unspent allowance are selected first, as extra shares for funding candidates.
    all_shares.sort_unstable_by_key(|share| (share.content.spent(), share.signature.signer));
    let min_responses = min_responses as usize;

    // 1. Enough OK responses collected?
    // A group that cannot be paid for or does not fit falls through to the checks below.
    if ok_candidates.len() >= min_responses {
        if let Some(selection) = select_flexible_responses(
            &ok_candidates,
            &all_shares,
            callback_id,
            /* min_to_select = */ min_responses,
            /* max_to_select = */ max_responses as usize,
            /* min_responses = */ min_responses as u32,
            budget,
            context,
        ) {
            let group = FlexibleCanisterHttpResponses {
                callback_id,
                responses: into_responses_with_proof(ok_candidates, selection.count),
                extra_shares: selection.extra_shares.into_iter().cloned().collect(),
                initial_spent: selection.initial_spent,
            };
            return FlexibleFindResult::OkResponses(group);
        }
    }
    // 2. Too many nodes returned rejects (so that we can never reach min_responses OK responses)?
    else if reject_candidates.len() > committee.len().saturating_sub(min_responses) {
        // Delivering the smallest `min_rejects` of them already proves the error;
        // the rest is included only if they fit and are covered.
        let min_rejects = committee.len().saturating_sub(min_responses) + 1;
        if let Some(selection) = select_flexible_responses(
            &reject_candidates,
            &all_shares,
            callback_id,
            /* min_to_select = */ min_rejects,
            /* max_to_select = */ reject_candidates.len(),
            /* min_responses = */ min_responses as u32,
            budget,
            context,
        ) {
            let error = FlexibleCanisterHttpError::TooManyRejects {
                callback_id,
                reject_responses: into_responses_with_proof(reject_candidates, selection.count),
                extra_shares: selection.extra_shares.into_iter().cloned().collect(),
                initial_spent: selection.initial_spent,
            };
            return FlexibleFindResult::Error(error);
        }
    }

    // 3. Even the smallest OK responses exceed the limit on a group's responses?
    // Unseen responses could still submit small OK responses, so we account for them.
    let num_unseen = committee.len().saturating_sub(all_shares.len());
    let min_known_ok_needed = min_responses.saturating_sub(num_unseen);
    if ok_candidates.len() >= min_known_ok_needed {
        let smallest_content_sum: usize = ok_candidates
            .iter()
            .take(min_known_ok_needed)
            .map(|candidate| candidate.size)
            .sum();

        if smallest_content_sum > MAX_FLEXIBLE_CANISTER_HTTP_RESPONSES_SIZE {
            let all_seen_shares: Vec<_> = ok_candidates
                .iter()
                .chain(reject_candidates.iter())
                .map(|candidate| candidate.share.clone())
                .collect();
            let error = FlexibleCanisterHttpError::ResponsesTooLarge {
                callback_id,
                all_seen_shares,
                total_requests: committee.len() as u32,
                min_responses: min_responses as u32,
            };
            return FlexibleFindResult::Error(error);
        }
    }

    // 4. Can delivering a response ever be paid for?
    if let Ok(proof) = check_flexible_out_of_cycles(
        all_shares.iter().copied(),
        committee.len(),
        min_responses as u32,
        callback_id,
        context,
    ) {
        let error = FlexibleCanisterHttpError::OutOfCycles {
            callback_id,
            all_seen_shares: all_shares.into_iter().cloned().collect(),
            min_cost: proof.min_cost,
            unspent_allowance: proof.unspent_allowance,
        };
        return FlexibleFindResult::Error(error);
    }

    // 5. Not enough data yet
    FlexibleFindResult::Pending
}

/// Turns the first `selected` of `candidates` into the entries of a flexible
/// result, dropping the rest (whose shares may still be included as [extra
/// shares](FlexibleCanisterHttpResponses::extra_shares)).
fn into_responses_with_proof(
    candidates: Vec<FlexibleCandidate>,
    selected: usize,
) -> Vec<FlexibleCanisterHttpResponseWithProof> {
    candidates
        .into_iter()
        .take(selected)
        .map(|candidate| FlexibleCanisterHttpResponseWithProof {
            response: candidate.response.clone(),
            proof: candidate.share.clone(),
        })
        .collect()
}

struct FlexibleSelection<'a> {
    /// How many of the candidates were selected.
    count: usize,
    /// Any extra shares funding the selected candidates' consensus cost.
    extra_shares: Vec<&'a CanisterHttpResponseShare>,
    /// The collective cost of the selected candidates and any extra shares.
    initial_spent: Cycles,
}

/// Returns how many (up to `max_to_select`) of `candidates` to include in the payload, and
/// which extra shares of `all_shares` to fund them with. Returns `None` if even the smallest
/// `min_to_select` responses exceed [`MAX_FLEXIBLE_CANISTER_HTTP_RESPONSES_SIZE`] or do not fit
/// into what is left of the block, or if the committee's unspent allowance can not cover their
/// cost.
///
/// `candidates` must be ordered smallest-response-first and `all_shares` smallest-spend-first,
/// each holding at most one share per committee member.
fn select_flexible_responses<'a>(
    candidates: &[FlexibleCandidate<'a>],
    all_shares: &[&'a CanisterHttpResponseShare],
    callback_id: CallbackId,
    min_to_select: usize,
    max_to_select: usize,
    min_responses: u32,
    budget: &PayloadBudget,
    context: &CanisterHttpRequestContext,
) -> Option<FlexibleSelection<'a>> {
    let max_to_select = max_to_select.min(candidates.len());

    // Start with as many candidates as possible (up to `max_to_select`). Check whether the
    // current selection is within the limit, is funded (potentially by adding extra shares)
    // and fits into the block. If not, give up the largest response and try again with one
    // fewer.
    for selected in (min_to_select..=max_to_select).rev() {
        let selected = &candidates[..selected];
        let responses_size: usize = selected.iter().map(|candidate| candidate.size).sum();
        if responses_size > MAX_FLEXIBLE_CANISTER_HTTP_RESPONSES_SIZE {
            continue;
        }
        // Compute the cost of the current selection without any extra shares.
        let selected_spend = flexible_initial_spent(
            selected.iter().map(|candidate| candidate.share),
            std::iter::empty(),
            context.subnet_size,
            min_responses,
        );
        let selected_signers: BTreeSet<_> = selected
            .iter()
            .map(|candidate| candidate.share.signature.signer)
            .collect();
        // If the current selection is not covered by unspent allowance, try to fund it
        // by adding extra shares.
        let Some((extra_shares, extra_spent)) = fund_flexible_selection(
            selected_spend,
            selected.len(),
            &selected_signers,
            all_shares,
            callback_id,
            context,
        ) else {
            continue;
        };
        let size = FlexibleCanisterHttpResponses::base_count_bytes()
            + responses_size
            + extra_shares
                .iter()
                .map(|share| share.count_bytes())
                .sum::<usize>();
        let savings = selected.iter().map(|candidate| candidate.savings).sum();
        // Return the selection if it also fits into the block.
        if budget.fits(PayloadSize::response(size, savings)) {
            return Some(FlexibleSelection {
                count: selected.len(),
                extra_shares,
                initial_spent: selected_spend + extra_spent,
            });
        }
    }
    None
}

/// Picks the fewest of `all_shares` required to cover the collective spend of
/// `selected_count` many responses with unspent allowance.
/// Returns the chosen shares together with the spend they add, or `None` if
/// even all of them together cannot cover the `selected_spend`.
fn fund_flexible_selection<'a>(
    selected_spend: Cycles,
    selected_count: usize,
    selected_signers: &BTreeSet<NodeId>,
    all_shares: &[&'a CanisterHttpResponseShare],
    callback_id: CallbackId,
    context: &CanisterHttpRequestContext,
) -> Option<(Vec<&'a CanisterHttpResponseShare>, Cycles)> {
    // Replicas that deliver a response already contribute their allowance.
    let mut fundable = all_shares
        .iter()
        .filter(|share| !selected_signers.contains(&share.signature.signer));
    let mut extra_shares = Vec::new();
    let mut extra_spent = Cycles::zero();

    loop {
        if check_initial_spent_within_limit(
            selected_spend + extra_spent,
            selected_count + extra_shares.len(),
            callback_id,
            context,
            None,
        )
        .is_ok()
        {
            // Return the chosen extra shares and the spend they add, if the
            // candidates are now covered by unspent allowance.
            return Some((extra_shares, extra_spent));
        }
        // Else: Add another share if one exists.
        let share = fundable.next()?;
        extra_spent += share.content.spent();
        extra_shares.push(*share);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_error_types::RejectCode;
    use ic_test_utilities_types::ids::test_replica_version;
    use ic_types::{
        CanisterId, NumberOfNodes,
        canister_http::{
            CANDID_OVERHEAD_RESERVE_BYTES, CanisterHttpMethod, CanisterHttpPaymentReceipt,
            CanisterHttpReject, MAX_CANISTER_HTTP_RESPONSE_BYTES,
            MAX_HTTP_OUTCALL_SPEND_FREE_SUBNET, MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES,
            PricingVersion, RefundStatus, Replication,
        },
        crypto::{CryptoHash, CryptoHashOf},
        messages::{NO_DEADLINE, Request},
        time::UNIX_EPOCH,
    };
    use ic_types_cycles::{CanisterCyclesCostSchedule, Cycles};
    use std::sync::Arc;

    /// A receipt claiming to have spent `spent` cycles, within all other bounds.
    fn receipt(spent: u128) -> CanisterHttpResponseReceipt {
        CanisterHttpResponseReceipt {
            metadata: CanisterHttpResponseMetadata {
                id: CallbackId::from(1),
                content_hash: CryptoHashOf::new(CryptoHash::from([0; Sha256::DIGEST_LEN])),
                content_size: 0,
                is_reject: false,
                replica_version: test_replica_version(),
            },
            payment_receipt: CanisterHttpPaymentReceipt {
                spent: Cycles::new(spent),
            },
        }
    }

    /// Builds a minimal request context pinning the given cost schedule and
    /// per-replica allowance.
    fn context(
        cost_schedule: CanisterCyclesCostSchedule,
        per_replica_allowance: Cycles,
    ) -> CanisterHttpRequestContext {
        CanisterHttpRequestContext {
            kind: ic_types::canister_http::CanisterHttpContextKind::Outcall,
            request: Arc::new(Request {
                receiver: CanisterId::from_u64(1),
                sender: CanisterId::from_u64(1),
                sender_reply_callback: CallbackId::from(1),
                payment: Cycles::zero(),
                method_name: String::new(),
                method_payload: Vec::new(),
                metadata: Default::default(),
                deadline: NO_DEADLINE,
                effective_canister_id: None,
            }),
            url: String::new(),
            max_response_bytes: None,
            headers: Arc::new(vec![]),
            body: None,
            http_method: CanisterHttpMethod::GET,
            transform: None,
            time: UNIX_EPOCH,
            replication: Replication::FullyReplicated,
            pricing_version: PricingVersion::Legacy,
            refund_status: RefundStatus {
                per_replica_allowance,
                ..RefundStatus::default()
            },
            registry_version: RegistryVersion::from(1),
            subnet_size: NumberOfNodes::from(13),
            cost_schedule,
        }
    }

    #[test]
    fn spent_within_allowance_is_accepted_when_charging() {
        assert!(
            check_receipt_bounds(
                &receipt(50),
                &context(CanisterCyclesCostSchedule::Normal, Cycles::new(100)),
            )
            .is_ok()
        );
    }

    #[test]
    fn spent_exceeding_allowance_is_rejected_when_charging() {
        assert!(matches!(
            check_receipt_bounds(
                &receipt(101),
                &context(CanisterCyclesCostSchedule::Normal, Cycles::new(100)),
            ),
            Err(InvalidCanisterHttpPayloadReason::SpentExceedsLimit { .. })
        ));
    }

    #[test]
    fn spent_exceeding_zero_allowance_is_rejected_on_normal_schedule() {
        // A zero allowance on a charging subnet (e.g. the caller paid exactly the
        // base fee) must still reject any nonzero spend.
        assert!(matches!(
            check_receipt_bounds(
                &receipt(1),
                &context(CanisterCyclesCostSchedule::Normal, Cycles::zero()),
            ),
            Err(InvalidCanisterHttpPayloadReason::SpentExceedsLimit { .. })
        ));
    }

    #[test]
    fn spent_exceeding_allowance_is_accepted_on_free_schedule() {
        // Free subnets may report a spend exceeding the (zero) allowance for cost
        // accounting; nothing is charged. It is bounded only by the free-subnet
        // maximum, which the spend here stays well below.
        assert!(
            check_receipt_bounds(
                &receipt(1_000_000),
                &context(CanisterCyclesCostSchedule::Free, Cycles::zero()),
            )
            .is_ok()
        );
    }

    #[test]
    fn spent_at_free_subnet_maximum_is_accepted() {
        // A spend exactly at the free-subnet maximum is still accepted.
        assert!(
            check_receipt_bounds(
                &receipt(MAX_HTTP_OUTCALL_SPEND_FREE_SUBNET.get()),
                &context(CanisterCyclesCostSchedule::Free, Cycles::zero()),
            )
            .is_ok()
        );
    }

    /// Checks `content_size` against the limit, for a response of the given kind.
    fn check_size(
        content_size: u32,
        is_reject: bool,
        context: &CanisterHttpRequestContext,
    ) -> Result<(), InvalidCanisterHttpPayloadReason> {
        let mut receipt = receipt(0);
        receipt.metadata.content_size = content_size;
        receipt.metadata.is_reject = is_reject;
        check_receipt_bounds(&receipt, context)
    }

    #[test]
    fn content_size_of_a_successful_response_is_bounded_by_the_response_maximum() {
        let ctx = context(CanisterCyclesCostSchedule::Normal, Cycles::new(100));
        let limit = (MAX_CANISTER_HTTP_RESPONSE_BYTES + CANDID_OVERHEAD_RESERVE_BYTES) as u32;
        assert!(check_size(limit, /* is_reject = */ false, &ctx).is_ok());
        assert!(matches!(
            check_size(limit + 1, /* is_reject = */ false, &ctx),
            Err(InvalidCanisterHttpPayloadReason::ContentSizeExceedsLimit {
                content_size,
                limit: reported,
                ..
            }) if content_size == limit + 1 && reported == limit as u64
        ));
    }

    #[test]
    fn content_size_of_a_reject_is_bounded_by_the_message_maximum() {
        let ctx = context(CanisterCyclesCostSchedule::Normal, Cycles::new(100));
        let largest_reject = CanisterHttpReject {
            reject_code: RejectCode::SysTransient,
            message: "m".repeat(MAXIMUM_CANISTER_HTTP_ERROR_MESSAGE_BYTES),
        };
        let limit = largest_reject.count_bytes() as u32;
        // Far below what a successful response would be allowed.
        assert!((limit as u64) < MAX_CANISTER_HTTP_RESPONSE_BYTES);
        assert!(check_size(limit, /* is_reject = */ true, &ctx).is_ok());
        assert!(matches!(
            check_size(limit + 1, /* is_reject = */ true, &ctx),
            Err(InvalidCanisterHttpPayloadReason::ContentSizeExceedsLimit { .. })
        ));
    }

    #[test]
    fn content_size_is_bounded_by_the_requested_max_response_bytes() {
        let mut ctx = context(CanisterCyclesCostSchedule::Normal, Cycles::new(100));
        ctx.max_response_bytes = Some(NumBytes::from(1_000));
        let limit = (1_000 + CANDID_OVERHEAD_RESERVE_BYTES) as u32;
        assert!(check_size(limit, /* is_reject = */ false, &ctx).is_ok());
        assert!(matches!(
            check_size(limit + 1, /* is_reject = */ false, &ctx),
            Err(InvalidCanisterHttpPayloadReason::ContentSizeExceedsLimit { limit: reported, .. })
                if reported == limit as u64
        ));
    }

    #[test]
    fn spent_exceeding_free_subnet_maximum_is_rejected() {
        // Free subnets may exceed their (zero) allowance, but not the free-subnet
        // maximum: the spend is bounded rather than unbounded.
        assert!(matches!(
            check_receipt_bounds(
                &receipt(MAX_HTTP_OUTCALL_SPEND_FREE_SUBNET.get() + 1),
                &context(CanisterCyclesCostSchedule::Free, Cycles::zero()),
            ),
            Err(InvalidCanisterHttpPayloadReason::SpentExceedsLimit { .. })
        ));
    }
}
