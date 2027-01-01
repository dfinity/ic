//! This module encapsulates functions required for validating consensus
//! artifacts.
#![allow(clippy::result_large_err)]
use crate::consensus::{
    ConsensusMessageId, MEMBERSHIP_HOLD, catchup_package_maker,
    metrics::ValidatorMetrics,
    status::{self, Status},
};
use ic_consensus_cup_utils::{CatchUpPackageVerificationError, verify_catch_up_package};
use ic_consensus_dkg as dkg;
use ic_consensus_idkg::{self as idkg};
use ic_consensus_utils::{
    MINIMUM_CHAIN_LENGTH, RoundRobin, active_low_threshold_nidkg_id,
    crypto::ConsensusCrypto,
    get_current_transcript_from_summary_block, get_oldest_state_registry_version,
    membership::{Membership, MembershipError},
    membership_hold,
    pool_reader::{PoolReader, UnexpectedChainLength},
    subnet_splitting,
};
use ic_interfaces::{
    batch_payload::ProposalContext,
    consensus::{InvalidPayloadReason, PayloadBuilder, PayloadValidationFailure},
    consensus_pool::*,
    dkg::DkgPool,
    messaging::MessageRouting,
    time_source::TimeSource,
    validation::{ValidationError, ValidationResult},
};
use ic_interfaces_registry::RegistryClient;
use ic_interfaces_state_manager::{StateHashError, StateManager};
use ic_logger::{ReplicaLogger, trace, warn};
use ic_metrics::MetricsRegistry;
use ic_registry_client_helpers::node::NodeRegistry;
use ic_replicated_state::ReplicatedState;
use ic_types::{
    Height, NodeId, RegistryVersion, SubnetId,
    batch::ValidationContext,
    consensus::{
        Block, BlockMetadata, BlockPayload, BlockProposal, CatchUpContent, CatchUpPackage,
        CatchUpShareContent, Committee, ConsensusMessage, ConsensusMessageHashable, DataPayload,
        EquivocationProof, FinalizationContent, HasBlockHash, HasCommittee, HasHash, HasHeight,
        HasRank, HasVersion, HashedBlock, Notarization, NotarizationContent, RandomBeacon,
        RandomBeaconShare, RandomTape, RandomTapeShare, Rank,
        catchup::{CatchUpPackageParam, CatchUpPackageType},
        dkg::{
            DkgPayloadValidationFailure, InvalidDkgPayloadReason, PostSplitArgs,
            SubnetSplittingStatus,
        },
    },
    crypto::{
        CryptoError, CryptoHashOf, Signed,
        threshold_sig::ni_dkg::{NiDkgId, NiDkgTag},
    },
    registry::RegistryClientError,
    replica_config::ReplicaConfig,
    signature::{BasicSigned, MultiSignature, MultiSignatureShare, ThresholdSignatureShare},
    state_manager::StateManagerError,
};
use idkg::{IDkgPayloadValidationFailure, InvalidIDkgPayloadReason};
use rayon::ThreadPool;
use std::{
    collections::{BTreeMap, HashSet},
    sync::{Arc, RwLock},
    time::Duration,
};

use super::block_maker::is_time_to_make_block;

/// The number of seconds spent in unvalidated pool, after which we start
/// logging why we cannot validate an artifact.
const SECONDS_TO_LOG_UNVALIDATED: u64 = 300;

/// How often we log an old unvalidated artifact.
const LOG_EVERY_N_SECONDS: i32 = 60;

/// The time, after which we will load a CUP even if we
/// where holding it back before, to give recomputation a chance during catch up.
const CATCH_UP_HOLD_OFF_TIME: Duration = Duration::from_secs(150);

/// Possible transient validation failures.
#[derive(Debug)]
// The fields are only read by the `Debug` implementation.
// The `dead_code` lint ignores `Debug` impls, see: https://github.com/rust-lang/rust/issues/88900.
#[allow(dead_code)]
enum ValidationFailure {
    CryptoError(CryptoError),
    RegistryClientError(RegistryClientError),
    PayloadValidationFailed(PayloadValidationFailure),
    DkgPayloadValidationFailed(DkgPayloadValidationFailure),
    IDkgPayloadValidationFailed(IDkgPayloadValidationFailure),
    DkgSummaryNotFound(Height),
    RandomBeaconNotFound(Height),
    StateHashError(StateHashError),
    StateManagerError(StateManagerError),
    BlockNotFound(CryptoHashOf<Block>, Height),
    FinalizedBlockNotFound(Height),
    FailedToGetRegistryVersion,
    FailedToGetConsensusStatus,
    ValidationContextNotReached(ValidationContext, ValidationContext),
    CatchUpHeightNegligible,
    MissingPastPayloads,
    SubnetSplittingStatusError(subnet_splitting::StatusError),
    CatchUpPackageTypeError(String),
    SubnetSplittingError(String),
    /// The registry could not be read while determining whether a membership
    /// change may be adopted yet. Transient: the versions involved are agreed, so
    /// a lagging node catches up rather than the block being wrong.
    MembershipHoldError(membership_hold::MembershipHoldError),
}

/// Possible reasons for invalid artifacts.
#[derive(Debug)]
// The fields are only read by the `Debug` implementation.
// The `dead_code` lint ignores `Debug` impls, see: https://github.com/rust-lang/rust/issues/88900.
#[allow(dead_code)]
enum InvalidArtifactReason {
    CryptoError(CryptoError),
    MismatchedRank(Rank, Option<Rank>),
    MembershipError(MembershipError),
    InappropriateDkgId(NiDkgId),
    TranscriptNotFound(Height, NiDkgTag),
    SignerNotInThresholdCommittee(NodeId),
    SignerNotInMultiSigCommittee(NodeId),
    InvalidPayload(InvalidPayloadReason),
    InvalidDkgPayload(InvalidDkgPayloadReason),
    InvalidIDkgPayload(InvalidIDkgPayloadReason),
    InsufficientSignatures,
    CannotVerifyBlockHeightZero,
    UnexpectedPayloadWhileHalting,
    NonStrictlyIncreasingValidationContext,
    CatchUpPackageParamNotStrictlyIncreasing {
        current: CatchUpPackageParam,
        received: CatchUpPackageParam,
    },
    MismatchedBlockInCatchUpPackageShare,
    DataPayloadBlockInCatchUpPackageShare,
    MismatchedOldestRegistryVersionInCatchUpPackageShare,
    MismatchedStateHashInCatchUpPackageShare,
    MismatchedRandomBeaconInCatchUpPackageShare,
    InvalidHeightInSplittingCatchUpPackageShare {
        expected: Height,
        received: Height,
    },
    RepeatedSigner,
    ReplicaVersionMismatch,
    NotABlockmaker,
    RegistryVersionNotFrozenDuringSubnetSplitting {
        context_registry_version: RegistryVersion,
        subnet_split_scheduled_at: RegistryVersion,
    },
    WrongRegistryVersionAtSubnetSplittingSummary {
        context_registry_version: RegistryVersion,
        expected_registry_version: RegistryVersion,
    },
    /// The block adopts a registry version carrying a membership change whose
    /// newly added nodes have not yet had time to sync state.
    RegistryVersionHeldBackForMembershipChange {
        context_registry_version: RegistryVersion,
        max_adoptable_registry_version: RegistryVersion,
    },
}

impl From<CryptoError> for ValidationFailure {
    fn from(err: CryptoError) -> ValidationFailure {
        ValidationFailure::CryptoError(err)
    }
}

impl From<CryptoError> for InvalidArtifactReason {
    fn from(err: CryptoError) -> InvalidArtifactReason {
        InvalidArtifactReason::CryptoError(err)
    }
}

impl<T> From<InvalidArtifactReason> for ValidationError<InvalidArtifactReason, T> {
    fn from(err: InvalidArtifactReason) -> ValidationError<InvalidArtifactReason, T> {
        ValidationError::InvalidArtifact(err)
    }
}

impl<P> From<ValidationFailure> for ValidationError<P, ValidationFailure> {
    fn from(err: ValidationFailure) -> ValidationError<P, ValidationFailure> {
        ValidationError::ValidationFailed(err)
    }
}

type ValidatorError = ValidationError<InvalidArtifactReason, ValidationFailure>;

fn membership_error_to_validation_error(err: MembershipError) -> ValidatorError {
    match err {
        MembershipError::NodeNotFound(_) => InvalidArtifactReason::MembershipError(err).into(),
        MembershipError::UnableToRetrieveDkgSummary(h) => {
            ValidationFailure::DkgSummaryNotFound(h).into()
        }
        MembershipError::RegistryClientError(err) => {
            ValidationFailure::RegistryClientError(err).into()
        }
    }
}

/// `SignatureVerify` provides a uniform interface to the verification of things
/// directly related to the signature on a Consensus artifact.
trait SignatureVerify: HasHeight {
    fn verify_signature(
        &self,
        membership: &Membership,
        crypto: &dyn ConsensusCrypto,
        pool: &PoolReader<'_>,
        cfg: &ReplicaConfig,
    ) -> ValidationResult<ValidatorError>;
}

impl SignatureVerify for BlockProposal {
    fn verify_signature(
        &self,
        membership: &Membership,
        crypto: &dyn ConsensusCrypto,
        pool: &PoolReader<'_>,
        cfg: &ReplicaConfig,
    ) -> ValidationResult<ValidatorError> {
        let height = self.height();
        let previous_beacon = get_previous_beacon(pool, height)?;
        let rank = membership
            .get_block_maker_rank(height, &previous_beacon, self.signature.signer)
            .map_err(membership_error_to_validation_error)?;
        if rank != Some(self.rank()) {
            return Err(ValidationError::from(
                InvalidArtifactReason::MismatchedRank(self.rank(), rank),
            ));
        }
        let registry_version = get_registry_version(pool, height)?;
        let signed_metadata = BlockMetadata::signed_from_proposal(self, cfg.subnet_id);
        crypto.verify(&signed_metadata, registry_version)?;
        Ok(())
    }
}

impl SignatureVerify for RandomTape {
    fn verify_signature(
        &self,
        _membership: &Membership,
        crypto: &dyn ConsensusCrypto,
        pool: &PoolReader<'_>,
        _cfg: &ReplicaConfig,
    ) -> ValidationResult<ValidatorError> {
        let dkg_id = active_low_threshold_nidkg_id(pool.as_cache(), self.height())
            .ok_or_else(|| ValidationFailure::DkgSummaryNotFound(self.height()))?;
        if self.signature.signer == dkg_id {
            crypto.verify_aggregate(self, self.signature.signer.clone())?;
            Ok(())
        } else {
            Err(InvalidArtifactReason::InappropriateDkgId(self.signature.signer.clone()).into())
        }
    }
}

impl SignatureVerify for RandomTapeShare {
    fn verify_signature(
        &self,
        membership: &Membership,
        crypto: &dyn ConsensusCrypto,
        pool: &PoolReader<'_>,
        _cfg: &ReplicaConfig,
    ) -> ValidationResult<ValidatorError> {
        let height = self.height();
        let dkg_id = active_low_threshold_nidkg_id(pool.as_cache(), height)
            .ok_or_else(|| ValidationFailure::DkgSummaryNotFound(self.height()))?;
        verify_threshold_committee(
            membership,
            self.signature.signer,
            height,
            RandomTape::committee(),
        )?;
        crypto.verify(self, dkg_id)?;
        Ok(())
    }
}

impl SignatureVerify for RandomBeacon {
    fn verify_signature(
        &self,
        _membership: &Membership,
        crypto: &dyn ConsensusCrypto,
        pool: &PoolReader<'_>,
        _cfg: &ReplicaConfig,
    ) -> ValidationResult<ValidatorError> {
        let dkg_id = active_low_threshold_nidkg_id(pool.as_cache(), self.height())
            .ok_or_else(|| ValidationFailure::DkgSummaryNotFound(self.height()))?;
        if self.signature.signer == dkg_id {
            crypto.verify_aggregate(self, self.signature.signer.clone())?;
            Ok(())
        } else {
            Err(InvalidArtifactReason::InappropriateDkgId(self.signature.signer.clone()).into())
        }
    }
}

impl SignatureVerify for RandomBeaconShare {
    fn verify_signature(
        &self,
        membership: &Membership,
        crypto: &dyn ConsensusCrypto,
        pool: &PoolReader<'_>,
        _cfg: &ReplicaConfig,
    ) -> ValidationResult<ValidatorError> {
        let height = self.height();
        let dkg_id = active_low_threshold_nidkg_id(pool.as_cache(), height)
            .ok_or_else(|| ValidationFailure::DkgSummaryNotFound(self.height()))?;
        verify_threshold_committee(
            membership,
            self.signature.signer,
            height,
            RandomBeacon::committee(),
        )?;

        crypto.verify(self, dkg_id)?;
        Ok(())
    }
}

impl SignatureVerify for Signed<CatchUpContent, ThresholdSignatureShare<CatchUpContent>> {
    fn verify_signature(
        &self,
        _membership: &Membership,
        crypto: &dyn ConsensusCrypto,
        _pool: &PoolReader<'_>,
        _cfg: &ReplicaConfig,
    ) -> ValidationResult<ValidatorError> {
        let high_threshold_transcript = get_current_transcript_from_summary_block(
            self.content.block.as_ref(),
            &NiDkgTag::HighThreshold,
        )
        .ok_or_else(|| {
            InvalidArtifactReason::TranscriptNotFound(self.height(), NiDkgTag::HighThreshold)
        })?;
        if !high_threshold_transcript
            .committee
            .get()
            .contains(&self.signature.signer)
        {
            return Err(InvalidArtifactReason::SignerNotInThresholdCommittee(
                self.signature.signer,
            )
            .into());
        }

        crypto.verify(self, high_threshold_transcript.dkg_id.clone())?;
        Ok(())
    }
}

impl SignatureVerify for CatchUpPackage {
    fn verify_signature(
        &self,
        membership: &Membership,
        crypto: &dyn ConsensusCrypto,
        pool: &PoolReader<'_>,
        cfg: &ReplicaConfig,
    ) -> ValidationResult<ValidatorError> {
        let subnet_id_to_validate_against =
            get_maybe_different_subnet_id_due_to_split(self, membership, pool, cfg.node_id)?;

        // CUPs coming from a different subnet (like during a split) will be invalidated by this
        // signature check
        verify_catch_up_package(crypto, subnet_id_to_validate_against, self).map_err(
            |err| match err {
                CatchUpPackageVerificationError::HighThresholdTranscriptNotFound => {
                    InvalidArtifactReason::TranscriptNotFound(
                        self.height(),
                        NiDkgTag::HighThreshold,
                    )
                    .into()
                }
                CatchUpPackageVerificationError::InappropriateDkgId { signer_dkg_id, .. } => {
                    InvalidArtifactReason::InappropriateDkgId(signer_dkg_id).into()
                }
                CatchUpPackageVerificationError::SignatureVerificationFailed(err) => {
                    ValidatorError::from(err)
                }
            },
        )
    }
}

/// Returns the subnet ID that the CUP must be validated against.
/// During regular operation of a subnet, this will just be `membership.subnet_id`.
///
/// This function specifically handles subnet splits, whether scheduled (executing in the near
/// future), or just executed. During subnet-splitting, we will start receiving CUPs from both
/// subnets and validating the CUP from the wrong one would be catastrophic, as we would start
/// state-syncing the other subnet and purge the state of our own subnet.
fn get_maybe_different_subnet_id_due_to_split(
    catch_up_package: &CatchUpPackage,
    membership: &Membership,
    pool: &PoolReader<'_>,
    node_id: NodeId,
) -> Result<SubnetId, ValidatorError> {
    let summary_block = pool.get_highest_finalized_summary_block();

    let current_subnet_id = match summary_block
        .payload
        .as_ref()
        .as_summary()
        .dkg
        .subnet_splitting_status()
    {
        // Post-split summaries are the first blocks of the new chain. The `new_subnet_id` can be
        // different from `membership.subnet_id` only if:
        // 1. We were moved to the destination subnet
        // 2. AND the orchestrator has not restarted the replica yet
        SubnetSplittingStatus::PostSplit(PostSplitArgs { new_subnet_id }) => new_subnet_id,
        SubnetSplittingStatus::NotScheduled | SubnetSplittingStatus::Scheduled(_) => {
            membership.subnet_id
        }
    };

    // Keep using whatever current subnet ID for CUP heights part of the finalized blockchain
    if catch_up_package.height() <= summary_block.height() {
        return Ok(current_subnet_id);
    }

    match subnet_splitting::get_status(
        membership.registry_client.as_ref(),
        current_subnet_id,
        &summary_block,
        catch_up_package.content.registry_version(),
    )
    .map_err(ValidationFailure::SubnetSplittingStatusError)?
    {
        // Happy path: no split (or split already executed)
        subnet_splitting::Status::NotScheduled => Ok(current_subnet_id),
        // We are precisely in the middle of split: either our highest summary is `Scheduled`, and
        // we are expecting a post-split CUP, or we are lagging behind but we know that there is a
        // split scheduled in the future
        subnet_splitting::Status::Scheduled {
            destination_subnet_id,
            scheduled_at,
        } => {
            // The registry dictates the membership at the version the split was `scheduled_at`
            let Some(post_split_subnet_id) = membership
                .registry_client
                .get_subnet_id_from_node_id(node_id, scheduled_at)
                .map_err(ValidationFailure::RegistryClientError)?
            else {
                // Unassigned on a registry version of a subnet split. This should not happen. Just
                // in case, validate the CUP from the source subnet and let the orchestrator detect
                // it and kill us.
                return Ok(current_subnet_id);
            };

            if post_split_subnet_id == destination_subnet_id {
                Ok(destination_subnet_id)
            } else {
                // We stay on the source subnet. Being on neither subnet (unexpected) is handled
                // like being unassigned, above.
                Ok(current_subnet_id)
            }
        }
    }
}

impl SignatureVerify for EquivocationProof {
    fn verify_signature(
        &self,
        membership: &Membership,
        crypto: &dyn ConsensusCrypto,
        pool: &PoolReader<'_>,
        _cfg: &ReplicaConfig,
    ) -> ValidationResult<ValidatorError> {
        let height = self.height();
        let previous_beacon = get_previous_beacon(pool, height)?;
        let registry_version = get_registry_version(pool, height)?;
        if membership
            .get_block_maker_rank(height, &previous_beacon, self.signer)
            .map_err(membership_error_to_validation_error)?
            .is_none()
        {
            return Err(ValidationError::from(InvalidArtifactReason::NotABlockmaker));
        }

        let (first, second) = self.into_signed_metadata();
        crypto.verify_basic_sig(
            &first.signature.signature,
            &first.content,
            self.signer,
            registry_version,
        )?;
        crypto.verify_basic_sig(
            &second.signature.signature,
            &second.content,
            self.signer,
            registry_version,
        )?;
        Ok(())
    }
}

/// `NotaryIssued` is a trait that exists to deduplicate the validation code of
/// Notarization, Finalization and the corresponding shares.
trait NotaryIssued: Sized + HasHeight + std::fmt::Debug {
    fn verify_multi_sig_combined(
        crypto: &dyn ConsensusCrypto,
        signed_message: &Signed<Self, MultiSignature<Self>>,
        registry_version: RegistryVersion,
    ) -> ValidationResult<CryptoError>;
    fn verify_multi_sig_individual(
        crypto: &dyn ConsensusCrypto,
        signed_message: &Signed<Self, MultiSignatureShare<Self>>,
        registry_version: RegistryVersion,
    ) -> ValidationResult<CryptoError>;
    fn is_duplicate(&self, pool: &PoolReader) -> bool;
    fn dependencies_validated(&self, pool: &PoolReader) -> Result<(), &str>;
}

impl NotaryIssued for NotarizationContent {
    fn verify_multi_sig_combined(
        crypto: &dyn ConsensusCrypto,
        signed_message: &Signed<Self, MultiSignature<Self>>,
        registry_version: RegistryVersion,
    ) -> ValidationResult<CryptoError> {
        crypto.verify_aggregate(signed_message, registry_version)
    }

    fn verify_multi_sig_individual(
        crypto: &dyn ConsensusCrypto,
        signed_message: &Signed<Self, MultiSignatureShare<Self>>,
        registry_version: RegistryVersion,
    ) -> ValidationResult<CryptoError> {
        crypto.verify(signed_message, registry_version)
    }

    fn is_duplicate(&self, pool: &PoolReader) -> bool {
        pool.pool()
            .validated()
            .notarization()
            .get_by_height(self.height)
            .any(|n| &n.content == self)
    }

    /// Checks that there is a validated block with the given hash and the
    /// previous beacon is available to compute the notarization committee.
    fn dependencies_validated(&self, pool: &PoolReader) -> Result<(), &str> {
        if self.height == Height::from(0) {
            return Err("Cannot validate height 0 notarization: ");
        }
        if pool.get_block(&self.block, self.height).is_none() {
            return Err("Cannot validate notarization without valid proposal: ");
        }
        if get_previous_beacon(pool, self.height).is_err() {
            return Err("Cannot validate notarization without previous beacon: ");
        }
        Ok(())
    }
}

impl NotaryIssued for FinalizationContent {
    fn verify_multi_sig_combined(
        crypto: &dyn ConsensusCrypto,
        signed_message: &Signed<Self, MultiSignature<Self>>,
        registry_version: RegistryVersion,
    ) -> ValidationResult<CryptoError> {
        crypto.verify_aggregate(signed_message, registry_version)
    }

    fn verify_multi_sig_individual(
        crypto: &dyn ConsensusCrypto,
        signed_message: &Signed<Self, MultiSignatureShare<Self>>,
        registry_version: RegistryVersion,
    ) -> ValidationResult<CryptoError> {
        crypto.verify(signed_message, registry_version)
    }

    fn is_duplicate(&self, pool: &PoolReader) -> bool {
        pool.pool()
            .validated()
            .finalization()
            .get_by_height(self.height)
            .any(|f| &f.content == self)
    }

    /// Checks that there is a *notarized* block with the given hash and the
    /// previous beacon is available to compute the notarization committee.
    fn dependencies_validated(&self, pool: &PoolReader) -> Result<(), &str> {
        if self.height == Height::from(0) {
            return Err("Cannot validate height 0 finalization: ");
        }
        if pool.get_notarized_block(&self.block, self.height).is_none() {
            return Err("Cannot validate finalization without valid notarization: ");
        }
        if get_previous_beacon(pool, self.height).is_err() {
            return Err("Cannot validate finalization without previous beacon: ");
        }
        Ok(())
    }
}

/// This `SignatureVerify` implementation is used for both `Notarization` and
/// `Finalization` artifacts. It checks:
/// * the signers are unique,
/// * the number of signers is not less than the required threshold,
/// * the signers are in the notary committee,
/// * the signature is valid.
impl<T: NotaryIssued> SignatureVerify for Signed<T, MultiSignature<T>> {
    fn verify_signature<'a>(
        &self,
        membership: &Membership,
        crypto: &dyn ConsensusCrypto,
        pool: &PoolReader<'_>,
        _cfg: &ReplicaConfig,
    ) -> ValidationResult<ValidatorError> {
        let height = self.height();
        let previous_beacon = get_previous_beacon(pool, height)?;
        verify_notaries(
            membership,
            height,
            &previous_beacon,
            &self.signature.signers,
        )?;
        let registry_version = get_registry_version(pool, height)?;
        T::verify_multi_sig_combined(crypto, self, registry_version)?;
        Ok(())
    }
}

/// This `SignatureVerify` implementation is used for both `NotarizationShare`
/// and `FinalizationShare` artifacts. It checks:
/// * the signer is in the notary committee,
/// * the signature is valid.
impl<T: NotaryIssued> SignatureVerify for Signed<T, MultiSignatureShare<T>> {
    fn verify_signature<'a>(
        &self,
        membership: &Membership,
        crypto: &dyn ConsensusCrypto,
        pool: &PoolReader<'_>,
        _cfg: &ReplicaConfig,
    ) -> ValidationResult<ValidatorError> {
        let height = self.height();
        let previous_beacon = get_previous_beacon(pool, height)?;
        verify_notary(membership, height, &previous_beacon, self.signature.signer)?;
        let registry_version = get_registry_version(pool, height)?;
        T::verify_multi_sig_individual(crypto, self, registry_version)?;
        Ok(())
    }
}

fn get_previous_beacon(
    pool: &PoolReader<'_>,
    height: Height,
) -> Result<RandomBeacon, ValidatorError> {
    let previous_height = height.decrement();
    match pool.get_random_beacon(previous_height) {
        Some(beacon) => Ok(beacon),
        None => Err(ValidationError::from(
            ValidationFailure::RandomBeaconNotFound(previous_height),
        )),
    }
}

fn get_registry_version(
    pool: &PoolReader<'_>,
    height: Height,
) -> Result<RegistryVersion, ValidatorError> {
    match pool.registry_version(height) {
        Some(version) => Ok(version),
        None => Err(ValidationError::from(
            ValidationFailure::FailedToGetRegistryVersion,
        )),
    }
}

fn verify_notaries(
    membership: &Membership,
    height: Height,
    previous_beacon: &RandomBeacon,
    signers: &[NodeId],
) -> ValidationResult<ValidatorError> {
    let threshold = membership
        .get_committee_threshold(height, Notarization::committee())
        .map_err(membership_error_to_validation_error)?;
    let unique_signers: HashSet<_> = signers.iter().collect();
    if unique_signers.len() < signers.len() {
        return Err(InvalidArtifactReason::RepeatedSigner.into());
    }
    if signers.len() < threshold {
        return Err(InvalidArtifactReason::InsufficientSignatures.into());
    }
    for node_id in signers.iter() {
        verify_notary(membership, height, previous_beacon, *node_id)?;
    }
    Ok(())
}

fn verify_notary(
    membership: &Membership,
    height: Height,
    previous_beacon: &RandomBeacon,
    node_id: NodeId,
) -> ValidationResult<ValidatorError> {
    if !membership
        .node_belongs_to_notarization_committee(height, previous_beacon, node_id)
        .map_err(membership_error_to_validation_error)?
    {
        Err(InvalidArtifactReason::SignerNotInMultiSigCommittee(node_id).into())
    } else {
        Ok(())
    }
}

fn verify_threshold_committee(
    membership: &Membership,
    node_id: NodeId,
    height: Height,
    committee: Committee,
) -> ValidationResult<ValidatorError> {
    if !membership
        .node_belongs_to_threshold_committee(node_id, height, committee)
        .map_err(membership_error_to_validation_error)?
    {
        Err(InvalidArtifactReason::SignerNotInThresholdCommittee(node_id).into())
    } else {
        Ok(())
    }
}

fn get_notarized_parent(
    pool: &PoolReader<'_>,
    proposal: &BlockProposal,
) -> Result<HashedBlock, ValidatorError> {
    let parent = &proposal.as_ref().parent;
    let height = proposal.height().decrement();
    pool.get_notarized_block(parent, height)
        .ok_or_else(|| ValidationFailure::BlockNotFound(parent.clone(), height).into())
}

/// Returns rank map of disqualified ranks in the given range. A rank is
/// considered disqualified at height h, if there exists an equivocation
/// proof for it at that height.
fn get_disqualified_ranks(
    pool: &PoolReader<'_>,
    membership: &Membership,
    cfg: ReplicaConfig,
    range: HeightRange,
) -> RankMap {
    let mut rank_map = RankMap::new(cfg.subnet_id);
    for proof in pool
        .pool()
        .validated()
        .equivocation_proof()
        .get_by_height_range(range)
    {
        let Ok(previous_beacon) = get_previous_beacon(pool, proof.height) else {
            continue;
        };
        let Ok(Some(rank)) =
            membership.get_block_maker_rank(proof.height, &previous_beacon, proof.signer)
        else {
            continue;
        };
        let (first_metadata, _) = proof.into_signed_metadata();
        rank_map.add_from_parts(rank, first_metadata);
    }
    rank_map
}

/// A data structure for storing ranks and proposal metadata.
#[derive(Debug)]
struct RankMap {
    map: BTreeMap<Height, BTreeMap<Rank, BasicSigned<BlockMetadata>>>,
    subnet_id: SubnetId,
}

impl RankMap {
    /// Pass our node's subnet id.
    fn new(subnet_id: SubnetId) -> Self {
        Self {
            map: BTreeMap::default(),
            subnet_id,
        }
    }

    /// Add a new rank & metadata to the map, by passing the corresponding
    /// block proposal.
    fn add(&mut self, proposal: &BlockProposal) {
        let signed_metadata = BlockMetadata::signed_from_proposal(proposal, self.subnet_id);
        self.add_from_parts(proposal.rank(), signed_metadata);
    }

    fn add_from_parts(&mut self, rank: Rank, signed_metadata: BasicSigned<BlockMetadata>) {
        self.map
            .entry(signed_metadata.height())
            .or_default()
            .insert(rank, signed_metadata);
    }

    fn remove(&mut self, height: Height, rank: Rank) {
        self.map.get_mut(&height).and_then(|map| map.remove(&rank));
    }

    fn get_block_metadata(
        &self,
        height: Height,
        rank: Rank,
    ) -> Option<&BasicSigned<BlockMetadata>> {
        self.map.get(&height)?.get(&rank)
    }

    fn get_lowest_rank(&self, height: Height) -> Option<Rank> {
        self.map.get(&height)?.keys().next().copied()
    }
}

/// Validator holds references to components required for artifact validation.
/// It implements validation functions for all consensus artifacts which are
/// called by `on_state_change` in round-robin manner.
pub struct Validator {
    replica_config: ReplicaConfig,
    membership: Arc<Membership>,
    crypto: Arc<dyn ConsensusCrypto>,
    registry_client: Arc<dyn RegistryClient>,
    payload_builder: Arc<dyn PayloadBuilder>,
    state_manager: Arc<dyn StateManager<State = ReplicatedState>>,
    message_routing: Arc<dyn MessageRouting>,
    dkg_pool: Arc<RwLock<dyn DkgPool>>,
    thread_pool: Arc<ThreadPool>,
    log: ReplicaLogger,
    metrics: ValidatorMetrics,
    schedule: RoundRobin,
    time_source: Arc<dyn TimeSource>,
}

impl Validator {
    #[allow(clippy::too_many_arguments)]
    /// The constructor creates a new [`Validator`] instance.
    pub fn new(
        replica_config: ReplicaConfig,
        membership: Arc<Membership>,
        registry_client: Arc<dyn RegistryClient>,
        crypto: Arc<dyn ConsensusCrypto>,
        payload_builder: Arc<dyn PayloadBuilder>,
        state_manager: Arc<dyn StateManager<State = ReplicatedState>>,
        message_routing: Arc<dyn MessageRouting>,
        dkg_pool: Arc<RwLock<dyn DkgPool>>,
        thread_pool: Arc<ThreadPool>,
        log: ReplicaLogger,
        metrics_registry: &MetricsRegistry,
        time_source: Arc<dyn TimeSource>,
    ) -> Validator {
        Validator {
            replica_config,
            membership,
            registry_client,
            crypto,
            payload_builder,
            state_manager,
            message_routing,
            dkg_pool,
            thread_pool,
            log,
            metrics: ValidatorMetrics::new(metrics_registry),
            schedule: RoundRobin::default(),
            time_source,
        }
    }

    /// Invoke each artifact validation function in order.
    /// Return the first non-empty [Mutations] as returned by a function.
    /// Otherwise return an empty [Mutations] if all functions return
    /// empty.
    pub fn on_state_change(&self, pool_reader: &PoolReader<'_>) -> Mutations {
        trace!(self.log, "on_state_change");
        let validate_finalization = || self.validate_finalizations(pool_reader);
        let validate_notarization = || self.validate_notarizations(pool_reader);
        let validate_blocks = || self.validate_blocks(pool_reader);
        let validate_beacons = || self.validate_beacons(pool_reader);
        let validate_tapes = || self.validate_tapes(pool_reader);
        let validate_catch_up_packages = || self.validate_catch_up_packages(pool_reader);
        let validate_finalization_shares = || self.validate_finalization_shares(pool_reader);
        let validate_notarization_shares = || self.validate_notarization_shares(pool_reader);
        let validate_beacon_shares = || self.validate_beacon_shares(pool_reader);
        let validate_tape_shares = || self.validate_tape_shares(pool_reader);
        let validate_catch_up_package_shares =
            || self.validate_catch_up_package_shares(pool_reader);
        let validate_equivocation_proofs = || self.validate_equivocation_proofs(pool_reader);
        let calls: [&'_ dyn Fn() -> Mutations; 12] = [
            &|| self.call_with_metrics("Finalization", validate_finalization),
            &|| self.call_with_metrics("Notarization", validate_notarization),
            &|| self.call_with_metrics("BlockProposal", validate_blocks),
            &|| self.call_with_metrics("RandomBeacon", validate_beacons),
            &|| self.call_with_metrics("RandomTape", validate_tapes),
            &|| self.call_with_metrics("CUP", validate_catch_up_packages),
            &|| self.call_with_metrics("FinalizationShare", validate_finalization_shares),
            &|| self.call_with_metrics("NotarizationShare", validate_notarization_shares),
            &|| self.call_with_metrics("RandomBeaconShare", validate_beacon_shares),
            &|| self.call_with_metrics("RandomTapeShare", validate_tape_shares),
            &|| self.call_with_metrics("CUPShare", validate_catch_up_package_shares),
            &|| self.call_with_metrics("EquivocationProof", validate_equivocation_proofs),
        ];
        self.schedule.call_next(&calls)
    }

    fn call_with_metrics<F>(&self, sub_component: &str, validator_fn: F) -> Mutations
    where
        F: FnOnce() -> Mutations,
    {
        let _timer = self
            .metrics
            .validation_duration
            .with_label_values(&[sub_component])
            .start_timer();
        (validator_fn)()
    }

    /// Verify the version and signature of some artifact that is verifiable with the
    /// `SignatureVerify` and `HasVersion` traits.
    fn verify_artifact<S: SignatureVerify + HasVersion>(
        &self,
        pool_reader: &PoolReader<'_>,
        artifact: &S,
    ) -> ValidationResult<ValidatorError> {
        let version = artifact.version();
        let expected_version = self.replica_config.replica_version();
        if version != expected_version {
            return Err(InvalidArtifactReason::ReplicaVersionMismatch.into());
        }
        artifact.verify_signature(
            self.membership.as_ref(),
            self.crypto.as_ref(),
            pool_reader,
            &self.replica_config,
        )
    }

    /// Return a `Mutations` of `Finalization`s. See `validate_notary_issued`
    /// for details about exactly what is checked.
    fn validate_finalizations(&self, pool_reader: &PoolReader<'_>) -> Mutations {
        let max_height = match pool_reader.pool().unvalidated().finalization().max_height() {
            Some(height) => height,
            None => return Mutations::new(),
        };

        let range = HeightRange::new(pool_reader.get_finalized_height().increment(), max_height);
        let finalizations = pool_reader
            .pool()
            .unvalidated()
            .finalization()
            .get_by_height_range(range);

        let change_set: Mutations = finalizations
            .filter_map(|finalization| self.validate_notary_issued(pool_reader, finalization))
            .collect();
        self.dedup_change_actions("finalization", change_set)
    }

    /// Return a `Mutations` of `FinalizationShare`s. See
    /// `validate_notary_issued` for details about exactly what is checked.
    fn validate_finalization_shares(&self, pool_reader: &PoolReader<'_>) -> Mutations {
        let max_height = match pool_reader
            .pool()
            .unvalidated()
            .finalization_share()
            .max_height()
        {
            Some(height) => height,
            None => return Mutations::new(),
        };

        let range = HeightRange::new(pool_reader.get_finalized_height().increment(), max_height);
        let finalization_shares = pool_reader
            .pool()
            .unvalidated()
            .finalization_share()
            .get_by_height_range(range);

        finalization_shares
            .filter_map(|share| self.validate_notary_issued(pool_reader, share))
            .collect()
    }

    /// Return a `Mutations` of `Notarization`s. See
    /// `validate_notary_issued` for details about exactly what is checked.
    fn validate_notarizations(&self, pool_reader: &PoolReader<'_>) -> Mutations {
        let max_height = match pool_reader.pool().unvalidated().notarization().max_height() {
            Some(height) => height,
            None => return Mutations::new(),
        };

        let range = HeightRange::new(pool_reader.get_finalized_height().increment(), max_height);
        let notarizations = pool_reader
            .pool()
            .unvalidated()
            .notarization()
            .get_by_height_range(range);

        let change_set: Mutations = notarizations
            .filter_map(|notarization| self.validate_notary_issued(pool_reader, notarization))
            .collect();
        self.dedup_change_actions("notarization", change_set)
    }

    /// Return a `Mutations` of `NotarizationShare`s. See
    /// `validate_notary_issued` for details about exactly what is checked.
    fn validate_notarization_shares(&self, pool_reader: &PoolReader<'_>) -> Mutations {
        let max_height = match pool_reader
            .pool()
            .unvalidated()
            .notarization_share()
            .max_height()
        {
            Some(height) => height,
            None => return Mutations::new(),
        };

        let range = HeightRange::new(pool_reader.get_finalized_height().increment(), max_height);
        let notarization_shares = pool_reader
            .pool()
            .unvalidated()
            .notarization_share()
            .get_by_height_range(range);

        notarization_shares
            .filter_map(|share| self.validate_notary_issued(pool_reader, share))
            .collect()
    }

    /// Validate a single `Signed`, `NotaryIssued` value. This involves checking
    /// that the associated block and beacon both exist and that the signer(s)
    /// is(are) in the notary group. The details of signature verification
    /// including any calls to crypto happen within the `SignatureVerify`
    /// interface. Note that whether the ancestor block of the given block is
    /// notarized is checked while validating the corresponding BlockProposal in
    /// check_block_validity.
    fn validate_notary_issued<T, S>(
        &self,
        pool_reader: &PoolReader<'_>,
        notary_issued: Signed<T, S>,
    ) -> Option<ChangeAction>
    where
        Signed<T, S>: SignatureVerify + ConsensusMessageHashable + Clone,
        T: NotaryIssued + HasVersion,
    {
        let version = notary_issued.content.version();
        let expected_version = self.replica_config.replica_version();
        if version != expected_version {
            return Some(ChangeAction::RemoveFromUnvalidated(
                notary_issued.into_message(),
            ));
        }
        // This is checked before entering this function.
        debug_assert!(notary_issued.height() > pool_reader.get_finalized_height());
        if notary_issued.content.is_duplicate(pool_reader) {
            return Some(ChangeAction::RemoveFromUnvalidated(
                notary_issued.into_message(),
            ));
        }
        match notary_issued.content.dependencies_validated(pool_reader) {
            Ok(()) => {
                let verification = self.verify_artifact(pool_reader, &notary_issued);
                self.compute_action_from_artifact_verification(
                    pool_reader,
                    verification,
                    notary_issued.into_message(),
                )
            }
            Err(err) => {
                if self.unvalidated_for_too_long(pool_reader, &notary_issued.get_id()) {
                    warn!(every_n_seconds => LOG_EVERY_N_SECONDS,
                          self.log,
                          "{} {:?}", err, notary_issued.content
                    );
                }
                None
            }
        }
    }

    /// Return a `Mutations` containing status updates concerning any currently
    /// unvalidated blocks that can now be marked valid or invalid. See
    /// `check_block_validity`.
    fn validate_blocks(&self, pool_reader: &PoolReader<'_>) -> Mutations {
        let mut change_set = Vec::new();

        let notarization_height = pool_reader.get_notarized_height();
        let finalized_height = pool_reader.get_finalized_height();
        let max_height = notarization_height.increment();
        let range = HeightRange::new(finalized_height.increment(), max_height);

        let mut disqualified_ranks = get_disqualified_ranks(
            pool_reader,
            &self.membership,
            self.replica_config.clone(),
            range,
        );

        // Contains ranks of validated block proposals that don't have an
        // equivocation proof. Disqualified and valid ranks are disjoint.
        let mut valid_ranks = RankMap::new(self.replica_config.subnet_id);
        pool_reader
            .pool()
            .validated()
            .block_proposal()
            .get_by_height_range(range)
            .filter(|proposal| {
                disqualified_ranks
                    .get_block_metadata(proposal.height(), proposal.rank())
                    .is_none()
            })
            .for_each(|proposal| valid_ranks.add(&proposal));

        // It is necessary to traverse all the proposals and not only the ones with min
        // rank per height; because proposals for which there is an unvalidated
        // notarization are considered even if there is a lower rank proposal.
        for proposal in pool_reader
            .pool()
            .unvalidated()
            .block_proposal()
            .get_by_height_range(range)
        {
            // If we already have the block proposal in the validated pool, remove the duplicate.
            if pool_reader
                .get_block(proposal.block_hash(), proposal.height())
                .is_some()
            {
                change_set.push(ChangeAction::RemoveFromUnvalidated(proposal.into_message()));
                self.metrics
                    .duplicate_artifact
                    .with_label_values(&["block_proposal"])
                    .inc();
                continue;
            }

            // Handle integrity check and verification errors early
            let verification_result = self.verify_artifact(pool_reader, &proposal);
            if let Err(error) = verification_result {
                if let Some(action) = self.compute_action_from_validation_error(
                    pool_reader,
                    error,
                    proposal.into_message(),
                ) {
                    change_set.push(action);
                }
                continue;
            }
            if !proposal.check_integrity() {
                change_set.push(ChangeAction::HandleInvalid(
                    proposal.clone().into_message(),
                    format!(
                        "Proposal integrity check failed: {:?} {:?} {:?}",
                        proposal.content.get_hash(),
                        proposal.as_ref().payload.get_hash(),
                        proposal.as_ref().payload.as_ref()
                    ),
                ));
                continue;
            }

            // Attempt to validate the proposal through a notarization
            if let Some(notarization) = pool_reader
                .pool()
                .unvalidated()
                .notarization()
                .get_by_height(proposal.height())
                .find(|notarization| &notarization.content.block == proposal.content.get_hash())
            {
                // Verify notarization signature. If the signature is valid, both
                // artifacts may be validated.
                match self.verify_artifact(pool_reader, &notarization) {
                    Err(ValidationError::InvalidArtifact(e)) => {
                        change_set.push(ChangeAction::HandleInvalid(
                            notarization.into_message(),
                            format!("{e:?}"),
                        ));
                    }
                    Ok(()) => {
                        if get_notarized_parent(pool_reader, &proposal).is_ok() {
                            // A successful verification is enough to validate this block,
                            // because from the notarization we know that the block validity
                            // was already checked.

                            // Only add proposal's rank to the set of valid ranks if
                            // it's not already disqualified.
                            if disqualified_ranks
                                .get_block_metadata(proposal.height(), proposal.rank())
                                .is_none()
                            {
                                valid_ranks.add(&proposal);
                            }
                            change_set
                                .push(ChangeAction::MoveToValidated(notarization.into_message()));
                            change_set.push(ChangeAction::MoveToValidated(proposal.into_message()));
                        }
                        // If the parent is notarized, this block and its notarization are
                        // validated. If not, this block currently cannot be
                        // validated through parent either.
                        continue;
                    }
                    Err(ValidationError::ValidationFailed(_)) => {
                        // Note that transient errors on notarization signature
                        // verification should cause fall through, and the block
                        // proposals proceed to be checked normally.
                    }
                }
            }

            // Skip validation if proposal has a higher rank than a known
            // valid block. Note that we don't consider *any* disqualified
            // rank in this check, including equivocating blocks that were
            // validated through a notarization. We skip the block instead
            // of removing it because a higher-rank proposal might still
            // be notarized in the future.
            if let Some(min_rank) = valid_ranks.get_lowest_rank(proposal.height())
                && proposal.rank() > min_rank
            {
                let id = proposal.get_id();
                if self.unvalidated_for_too_long(pool_reader, &id) {
                    warn!(every_n_seconds => LOG_EVERY_N_SECONDS,
                          self.log,
                          "Due a valid proposal with a lower rank {}, /
                          skipping validating the proposal: {:?} with rank {}",
                          min_rank.0, id, proposal.rank().0
                    );
                }
                continue;
            }

            let Ok(parent) = get_notarized_parent(pool_reader, &proposal) else {
                continue;
            };

            // We only validate blocks from a block maker of a certain rank after a
            // rank-based delay. If this time has not elapsed yet, we ignore the block for
            // now.
            if !is_time_to_make_block(
                &self.log,
                self.registry_client.as_ref(),
                self.replica_config.subnet_id,
                pool_reader,
                parent.into_inner(),
                proposal.height(),
                proposal.rank(),
                self.time_source.as_ref(),
                /*metrics=*/ None,
            ) {
                continue;
            }

            // Skip block proposals with a disqualified rank. We do this after
            // checking for a fast-path validation, to avoid getting stuck.
            if disqualified_ranks
                .get_block_metadata(proposal.height(), proposal.rank())
                .is_some()
            {
                continue;
            }

            // Disqualify rank if equivocation was found. If there already
            // exists a validated block of the same rank as the current
            // proposal, we must generate an equivocation proof.
            if let Some(existing_metadata) =
                valid_ranks.get_block_metadata(proposal.height(), proposal.rank())
            {
                // Ensure the proposal has a different hash from the validated
                // block of same rank. Then we can construct the proof.
                if proposal.content.get_hash().get_ref() != existing_metadata.content.hash() {
                    let proof = EquivocationProof {
                        signer: proposal.signature.signer,
                        version: proposal.content.version().clone(),
                        height: proposal.height(),
                        subnet_id: self.replica_config.subnet_id,
                        hash1: proposal.content.get_hash().clone(),
                        signature1: proposal.signature.signature.clone(),
                        hash2: CryptoHashOf::new(existing_metadata.content.hash().clone()),
                        signature2: existing_metadata.signature.signature.clone(),
                    };
                    warn!(self.log, "Equivocation found. Proof: {:?}", proof,);
                    change_set.push(ChangeAction::AddToValidated(ValidatedArtifact {
                        msg: ConsensusMessage::EquivocationProof(proof),
                        timestamp: self.time_source.get_relative_time(),
                    }));
                    valid_ranks.remove(proposal.height(), proposal.rank());
                    disqualified_ranks.add(&proposal);
                    // Blocks from disqualified ranks can be ignored at this point
                    continue;
                }
            }

            // The artifact was already verified at this point, so we can do
            // all the remaining block validity checks.
            let check = self.check_block_validity(pool_reader, &proposal);
            if let Some(action) = self.compute_action_from_artifact_verification(
                pool_reader,
                check,
                proposal.into_message(),
            ) {
                if let ChangeAction::MoveToValidated(ConsensusMessage::BlockProposal(proposal)) =
                    &action
                {
                    valid_ranks.add(proposal);
                }
                change_set.push(action);
            }
        }

        for action in &change_set {
            if let ChangeAction::MoveToValidated(ConsensusMessage::BlockProposal(proposal)) = action
            {
                self.metrics.observe_data_payload(proposal);
                self.metrics.observe_block(pool_reader, proposal);
            }
        }
        self.metrics.observe_and_reset_dkg_time_per_validator_run();
        self.dedup_move_to_validated_actions("block_proposal", change_set)
    }

    /// Check whether or not the provided `BlockProposal` can be moved into the
    /// validated pool. This function assumes that the block proposal was already
    /// verified (see [`SignatureVerify`]). A `ValidatiorError::ValidationFailure`
    /// value is returned when any of the following conditions are met:
    ///
    /// - the `Block`'s validation context is not available locally.
    /// - The `Block`'s parent is not in the validated pool
    /// - The `Block`'s parent is not notarized
    /// - The payload_builder returns an `Err` result of any kind
    ///
    /// A `ValidatorError::InvalidArtifact` is returned when any of the following
    /// conditions are met:
    ///
    /// - Any messages included in the payload are present in some ancestor of
    ///   the block
    /// - Any of the values in the `ValidationContext` on the `Block` are less
    ///   than the corresponding value on the parent `Block`'s
    ///   `ValidationContext`. Additionally for timestamps, we require a strict
    ///   monotonic increase between blocks.
    fn check_block_validity(
        &self,
        pool_reader: &PoolReader<'_>,
        proposal: &BlockProposal,
    ) -> ValidationResult<ValidatorError> {
        if proposal.height() == Height::from(0) {
            return Err(InvalidArtifactReason::CannotVerifyBlockHeightZero.into());
        }

        let hashed_parent = get_notarized_parent(pool_reader, proposal)?;
        let parent = hashed_parent.get_value();
        let last_summary_block = pool_reader
            .dkg_summary_block(parent)
            .ok_or(ValidationFailure::DkgSummaryNotFound(parent.height))?;
        let Some(status) = status::get_status(
            proposal.height(),
            &last_summary_block,
            self.registry_client.as_ref(),
            self.replica_config.subnet_id,
            pool_reader,
            self.replica_config.replica_version(),
            &self.log,
        ) else {
            return Err(ValidationFailure::FailedToGetConsensusStatus.into());
        };

        let proposer = proposal.signature.signer;

        // Ensure registry_version, certified_height increase monotonically and that
        // time increases *strictly* monotonically.
        let proposal = proposal.as_ref();
        if !proposal.context.greater(&parent.context) {
            return Err(InvalidArtifactReason::NonStrictlyIncreasingValidationContext.into());
        }

        let local_context = ValidationContext {
            certified_height: self.state_manager.latest_certified_height(),
            registry_version: self.registry_client.get_latest_version(),
            time: self.time_source.get_relative_time(),
        };

        // If we don't find an instant for the parent block, we fall back to the origin
        // instant which we recorded at validator initialization.
        // The only scenario in which we may have a notarized parent but no instant for
        // the block are replica restarts due to updates or crashes, or while the replica
        // is catching up via CUP. This is not a big problem in practice, because we will
        // always wait at most `proposal.time - parent.time` before validating the
        // proposal. Any heights after that point will have instants, so there will be no
        // further slowdown for other rounds.
        let parent_block_instant = pool_reader
            .get_block_instant(&hashed_parent)
            .unwrap_or(self.time_source.get_origin_instant());
        let duration_since_received_parent = self
            .time_source
            .get_instant()
            .saturating_duration_since(parent_block_instant);

        // Check that our locally available validation context is sufficient for
        // validating the proposal. We require all fields of our local context - with
        // the exception of time - to be greater or equal to the proposal's context.
        //
        // We allow out-of-sync validation, assuming the block proposal's timestamp is
        // not further than the time since we received the parent block.
        // We do this to shield against clock issues, to prevent nodes with lagging
        // clocks to stall a subnet with f malicious replicas.
        let sufficient_local_ctx = local_context.registry_version
            >= proposal.context.registry_version
            && local_context.certified_height >= proposal.context.certified_height
            && std::cmp::max(
                local_context.time,
                parent.context.time + duration_since_received_parent,
            ) >= proposal.context.time;

        if !sufficient_local_ctx {
            return Err(ValidationFailure::ValidationContextNotReached(
                proposal.context.clone(),
                local_context,
            )
            .into());
        }

        // Ensure a membership change is not adopted before the nodes it adds have
        // had time to sync state. Both inputs are agreed — the registry version and
        // time come from the block, and the time a registry version was created is
        // the registry canister's own stamp — so every validator reaches the same
        // verdict as the block maker did, which is what makes the hold binding
        // rather than advisory.
        let max_adoptable_version = membership_hold::highest_adoptable_version(
            self.registry_client.as_ref(),
            self.replica_config.subnet_id,
            last_summary_block
                .payload
                .as_ref()
                .as_summary()
                .dkg
                .registry_version,
            proposal.context.registry_version,
            proposal.context.time,
            MEMBERSHIP_HOLD,
        )
        .map_err(ValidationFailure::MembershipHoldError)?;

        if proposal.context.registry_version > max_adoptable_version {
            return Err(
                InvalidArtifactReason::RegistryVersionHeldBackForMembershipChange {
                    context_registry_version: proposal.context.registry_version,
                    max_adoptable_registry_version: max_adoptable_version,
                }
                .into(),
            );
        }

        // Ensure the registry version is as expected during subnet splitting
        match subnet_splitting::get_status(
            self.registry_client.as_ref(),
            self.replica_config.subnet_id,
            &last_summary_block,
            proposal.context.registry_version,
        )
        .map_err(ValidationFailure::SubnetSplittingStatusError)?
        {
            subnet_splitting::Status::NotScheduled => {}
            subnet_splitting::Status::Scheduled { scheduled_at, .. } => {
                // If a subnet splitting is scheduled, then this means that
                // `scheduled_at <= proposal.context.registry_version`
                // (see `subnet_splitting::get_status`).
                if !proposal.payload.is_summary() {
                    // Until the summary block starting the split, the registry version of data
                    // blocks is frozen to a version lower than `scheduled_at`, so a data block
                    // must never look up a scheduled split. The only exception are the (empty)
                    // data blocks built on top of a `Scheduled` summary block while the subnet is
                    // halting: they keep the registry version frozen at the last summary's
                    // version, i.e. exactly `scheduled_at`.
                    let is_frozen_continuation = matches!(
                        last_summary_block
                            .payload
                            .as_ref()
                            .as_summary()
                            .dkg
                            .subnet_splitting_status(),
                        SubnetSplittingStatus::Scheduled(_)
                    ) && proposal.context.registry_version
                        == last_summary_block.context.registry_version;

                    if !is_frozen_continuation {
                        return Err(
                            InvalidArtifactReason::RegistryVersionNotFrozenDuringSubnetSplitting {
                                context_registry_version: proposal.context.registry_version,
                                subnet_split_scheduled_at: scheduled_at,
                            }
                            .into(),
                        );
                    }
                } else if proposal.context.registry_version != scheduled_at {
                    // The summary block should contain precisely the registry version at which the
                    // subnet splitting is scheduled.
                    return Err(
                        InvalidArtifactReason::WrongRegistryVersionAtSubnetSplittingSummary {
                            context_registry_version: proposal.context.registry_version,
                            expected_registry_version: scheduled_at,
                        }
                        .into(),
                    );
                }
            }
        }

        // While halting or halted, data blocks must have an empty payload: skip the rest of the
        // validation if they do, and reject them otherwise. Summary blocks always carry a payload,
        // so they are validated normally.
        if (status == Status::Halting || status == Status::Halted)
            && let BlockPayload::Data(data_payload) = proposal.payload.as_ref()
        {
            let last_dkg_summary = &last_summary_block.payload.as_ref().as_summary().dkg;
            if last_dkg_summary.get_next_start_height() == proposal.height {
                return Err(InvalidArtifactReason::InvalidDkgPayload(
                    InvalidDkgPayloadReason::DkgDealingAtStartHeight(proposal.height),
                )
                .into());
            }
            return if *data_payload == DataPayload::new_empty(last_summary_block.height) {
                Ok(())
            } else {
                Err(InvalidArtifactReason::UnexpectedPayloadWhileHalting.into())
            };
        }

        // Below are all the payload validations
        let start_height = proposal.context.certified_height.increment();
        let past_payloads = match pool_reader.get_payloads_from_height(start_height, parent.clone())
        {
            Ok(past_payloads) => past_payloads,
            Err(UnexpectedChainLength { expected, returned }) => {
                // Defer validation if there are some past payloads missing.
                // This means that we already have a CUP and this block should be verified
                // using the notarization fast path.
                warn!(
                    every_n_seconds => 10,
                    self.log,
                    "Missing past payloads when attempting to validate batch payload at height {}. \
                    Certified height: {}, expected past payloads len: {}, real past payloads len: {}",
                    proposal.height(), proposal.context.certified_height, expected, returned
                );
                return Err(ValidationError::ValidationFailed(
                    ValidationFailure::MissingPastPayloads,
                ));
            }
        };

        self.payload_builder
            .validate_payload(
                proposal.height,
                &ProposalContext {
                    proposer,
                    validation_context: &proposal.context,
                },
                &proposal.payload,
                &past_payloads,
            )
            .map_err(|err| {
                err.map(
                    InvalidArtifactReason::InvalidPayload,
                    ValidationFailure::PayloadValidationFailed,
                )
            })?;

        idkg::validate_payload(
            self.replica_config.subnet_id,
            self.registry_client.as_ref(),
            self.crypto.as_ref(),
            self.thread_pool.as_ref(),
            pool_reader,
            self.state_manager.as_ref(),
            &proposal.context,
            parent,
            &last_summary_block,
            proposal.payload.as_ref(),
            self.metrics.idkg_validation_duration.clone(),
        )
        .map_err(|err| {
            err.map(
                InvalidArtifactReason::InvalidIDkgPayload,
                ValidationFailure::IDkgPayloadValidationFailed,
            )
        })?;

        let timer = self
            .metrics
            .validation_duration
            .with_label_values(&["Dkg"])
            .start_timer();
        let dkg_pool = &*self.dkg_pool.read().unwrap();
        let ret = dkg::payload_validator::validate_payload(
            self.replica_config.subnet_id,
            self.registry_client.as_ref(),
            self.crypto.as_ref(),
            pool_reader,
            dkg_pool,
            parent,
            &last_summary_block,
            proposal.payload.as_ref(),
            self.state_manager.as_ref(),
            &proposal.context,
            &self.metrics.dkg_validator,
            &self.log,
        )
        .map_err(|err| {
            err.map(
                InvalidArtifactReason::InvalidDkgPayload,
                ValidationFailure::DkgPayloadValidationFailed,
            )
        });
        let elapsed = timer.stop_and_record();
        self.metrics.add_to_dkg_time_per_validator_run(elapsed);
        ret
    }

    /// Return a `Mutations` of `RandomBeacon` artifacts. Check the validity of RandomBeacons of
    /// the next height against the random beacon tip. This consists of checking whether each beacon:
    /// * points to the random beacon tip as its parent,
    /// * is signed by member(s) of the threshold group,
    /// * has a valid signature.
    fn validate_beacons(&self, pool_reader: &PoolReader<'_>) -> Mutations {
        let last_beacon = pool_reader.get_random_beacon_tip();
        let last_hash: CryptoHashOf<RandomBeacon> = ic_types::crypto::crypto_hash(&last_beacon);
        // Only a single height is validated, per round.
        pool_reader
            .pool()
            .unvalidated()
            .random_beacon()
            .get_by_height(last_beacon.content.height().increment())
            .filter_map(|beacon| {
                let verification = self.verify_artifact(pool_reader, &beacon);
                if verification.is_ok() && last_hash != beacon.content.parent {
                    Some(ChangeAction::HandleInvalid(
                        beacon.into_message(),
                        "The parent hash of the beacon is not correct".to_string(),
                    ))
                } else {
                    self.compute_action_from_artifact_verification(
                        pool_reader,
                        verification,
                        beacon.into_message(),
                    )
                }
            })
            .collect()
    }

    /// Return a `Mutations` of `RandomBeaconShare` artifacts. Check the validity of RandomBeaconShares of
    /// the next height against the random beacon tip. This consists of checking whether each share:
    /// * points to the random beacon tip as its parent,
    /// * not more than threshold shares have already been validated for each height
    /// * is signed by member(s) of the threshold group,
    /// * has a valid signature.
    fn validate_beacon_shares(&self, pool_reader: &PoolReader<'_>) -> Mutations {
        let last_beacon = pool_reader.get_random_beacon_tip();
        let last_hash: CryptoHashOf<RandomBeacon> = ic_types::crypto::crypto_hash(&last_beacon);
        let next_height = last_beacon.content.height().increment();

        // Since the parent beacon is required to be already validated, only a single
        // height is checked.
        let change_set: Mutations = pool_reader
            .pool()
            .unvalidated()
            .random_beacon_share()
            .get_by_height(next_height)
            .filter_map(|beacon| {
                self.metrics.validation_random_beacon_shares_count.add(1);
                let verification = self.verify_artifact(pool_reader, &beacon);
                if verification.is_ok() && last_hash != beacon.content.parent {
                    Some(ChangeAction::HandleInvalid(
                        beacon.into_message(),
                        "The parent hash of the beacon share is not correct".to_string(),
                    ))
                } else {
                    self.compute_action_from_artifact_verification(
                        pool_reader,
                        verification,
                        beacon.into_message(),
                    )
                }
            })
            .collect();

        self.metrics
            .validation_share_batch_size
            .with_label_values(&["beacon"])
            .observe(change_set.len() as f64);
        change_set
    }

    /// Return a `Mutations` of `RandomTape` artifacts. Check the validity of RandomTape
    /// artifacts. This function checks whether each RandomTapeContent
    /// * has non-zero height,
    /// * is signed by member(s) of the threshold group,
    /// * has a valid signature.
    fn validate_tapes(&self, pool_reader: &PoolReader<'_>) -> Mutations {
        let max_height = match pool_reader.pool().unvalidated().random_tape().max_height() {
            Some(height) => height,
            None => return Mutations::new(),
        };
        // Since we only need tape values when a height is also finalized, we don't
        // need to look beyond finalized height.
        let finalized_height = pool_reader.get_finalized_height();
        let expected_height = self.message_routing.expected_batch_height();
        let range = HeightRange::new(
            expected_height,
            max_height.min(finalized_height.increment()),
        );
        pool_reader
            .pool()
            .unvalidated()
            .random_tape()
            .get_by_height_range(range)
            .filter_map(|tape| {
                let height = tape.height();
                if height == Height::from(0) {
                    // tape of height 0 is considered invalid
                    Some(ChangeAction::HandleInvalid(
                        tape.into_message(),
                        "Tape at height 0".to_string(),
                    ))
                } else if pool_reader.get_random_tape(height).is_some() {
                    // Remove if we already have a validated tape at this height
                    Some(ChangeAction::RemoveFromUnvalidated(tape.into_message()))
                } else {
                    let verification = self.verify_artifact(pool_reader, &tape);
                    self.compute_action_from_artifact_verification(
                        pool_reader,
                        verification,
                        tape.into_message(),
                    )
                }
            })
            .collect()
    }

    /// Return a `Mutations` of `RandomTapeShare` artifacts. Check the validity of RandomTapeShare
    /// artifacts. This function checks whether each RandomTapeContent
    /// * has non-zero height,
    /// * not more than threshold shares have already been validated for each height
    /// * is signed by member(s) of the threshold group,
    /// * has a valid signature.
    fn validate_tape_shares(&self, pool_reader: &PoolReader<'_>) -> Mutations {
        let max_height = match pool_reader
            .pool()
            .unvalidated()
            .random_tape_share()
            .max_height()
        {
            Some(height) => height,
            None => return Mutations::new(),
        };
        // Since we only need tape values when a height is also finalized, we don't
        // need to look beyond finalized height.
        let finalized_height = pool_reader.get_finalized_height();
        let expected_height = self.message_routing.expected_batch_height();
        let range = HeightRange::new(
            expected_height,
            max_height.min(finalized_height.increment()),
        );

        let change_set: Mutations = pool_reader
            .pool()
            .unvalidated()
            .random_tape_share()
            .get_by_height_range(range)
            .filter_map(|tape| {
                let height = tape.height();
                if height == Height::from(0) {
                    // tape of height 0 is considered invalid
                    Some(ChangeAction::HandleInvalid(
                        tape.into_message(),
                        "Tape at height 0".to_string(),
                    ))
                } else if pool_reader.get_random_tape(height).is_some() {
                    // Remove if we already have a validated tape at this height
                    Some(ChangeAction::RemoveFromUnvalidated(tape.into_message()))
                } else {
                    self.metrics.validation_random_tape_shares_count.add(1);
                    let verification = self.verify_artifact(pool_reader, &tape);
                    self.compute_action_from_artifact_verification(
                        pool_reader,
                        verification,
                        tape.into_message(),
                    )
                }
            })
            .collect();

        self.metrics
            .validation_share_batch_size
            .with_label_values(&["tape"])
            .observe(change_set.len() as f64);
        change_set
    }

    /// Return a `Mutations` of `CatchUpPackage` artifacts.
    /// The validity of a CatchUpPackage only depends on its signature
    /// and signer, which must match the threshold key of the subnet at the
    /// CUP's registry version.
    fn validate_catch_up_packages(&self, pool_reader: &PoolReader<'_>) -> Mutations {
        let catch_up_height = pool_reader.get_catch_up_height();
        let max_height = match pool_reader
            .pool()
            .unvalidated()
            .catch_up_package()
            .max_height()
        {
            Some(height) => height,
            None => return Mutations::new(),
        };
        let range = HeightRange::new(catch_up_height.increment(), max_height);

        let catch_up_packages = pool_reader
            .pool()
            .unvalidated()
            .catch_up_package()
            .get_by_height_range(range);

        catch_up_packages
            .filter_map(|catch_up_package| {
                // Such heights should not make it into this loop.
                debug_assert!(catch_up_package.height() > catch_up_height);
                if !catch_up_package.check_integrity() {
                    return Some(ChangeAction::HandleInvalid(
                        catch_up_package.into_message(),
                        "CatchUpPackage integrity check failed".to_string(),
                    ));
                }
                let verification = self
                    .validate_catch_up_package(pool_reader, &catch_up_package)
                    .and_then(|_| self.verify_artifact(pool_reader, &catch_up_package))
                    .and_then(|_| self.maybe_hold_back_cup(&catch_up_package, pool_reader));

                self.compute_action_from_artifact_verification(
                    pool_reader,
                    verification,
                    catch_up_package.into_message(),
                )
            })
            .collect()
    }

    /// Validate a `CatchUpPackage`. This validation should be quite light since the CUP is signed
    /// by the subnet and drives catch-up.  The only validation we do is to check that the CUP's
    /// height and registry version are strictly higher than the highest CUP we currently have. We
    /// compare registry versions to avoid validating a CUP that was signed on an old subnet
    /// threshold key.
    fn validate_catch_up_package(
        &self,
        pool_reader: &PoolReader<'_>,
        catch_up_package: &CatchUpPackage,
    ) -> ValidationResult<ValidatorError> {
        let max_height_cup = pool_reader.get_highest_catch_up_package();
        let current_cup_param = CatchUpPackageParam::from(&max_height_cup);
        let cup_param = CatchUpPackageParam::from(catch_up_package);

        // Note that `CatchUpPackageParam` is only a partial order: params with a higher
        // height but a lower registry version are incomparable. Such params must be
        // rejected too, so this must not be relaxed to `cup_param <= current_cup_param`.
        if !cup_param.gt(&current_cup_param) {
            return Err(
                InvalidArtifactReason::CatchUpPackageParamNotStrictlyIncreasing {
                    current: current_cup_param,
                    received: cup_param,
                }
                .into(),
            );
        }

        Ok(())
    }

    /// Return a `Mutations` of `CatchUpPackageShare` artifacts.  This consists
    /// of checking whether each share is signed by member(s) of the threshold
    /// group, and has a valid signature.
    fn validate_catch_up_package_shares(&self, pool_reader: &PoolReader<'_>) -> Mutations {
        let catch_up_height = pool_reader.get_catch_up_height();
        let max_height = match pool_reader
            .pool()
            .unvalidated()
            .catch_up_package_share()
            .max_height()
        {
            Some(height) => height,
            None => return Mutations::new(),
        };
        let range = HeightRange::new(catch_up_height.increment(), max_height);

        let shares = pool_reader
            .pool()
            .unvalidated()
            .catch_up_package_share()
            .get_by_height_range(range);

        shares
            .filter_map(|share| {
                debug_assert!(share.height() > catch_up_height);
                if !share.check_integrity() {
                    return Some(ChangeAction::HandleInvalid(
                        share.into_message(),
                        "CatchUpPackageShare integrity check failed".to_string(),
                    ));
                }

                let verification = self
                    .validate_catch_up_share_content(pool_reader, &share.content)
                    .and_then(|block| {
                        let catch_up_content_share = Signed {
                            content: CatchUpContent::from_share_content(
                                share.content.clone(),
                                block,
                            ),
                            signature: share.signature.clone(),
                        };
                        self.verify_artifact(pool_reader, &catch_up_content_share)
                    });

                self.compute_action_from_artifact_verification(
                    pool_reader,
                    verification,
                    share.into_message(),
                )
            })
            .collect()
    }

    /// Return the finalized block at height if the given `CatchUpContent` is
    /// consistent, InvalidArtifact if it is inconsistent, and ValidationFailure
    /// if there is insufficient data to verify consistency (see CON-330).
    ///
    /// A CatchUpContent is inconsistent if things in it do not match up, e.g.
    /// block height != random beacon height. Or it does not match
    /// known valid artifacts already in the validated pool. Note that this
    /// validation is only performed for the content of catch-up package
    /// shares. The content of full CUPs has to be trusted if it is signed
    /// by the subnet.
    fn validate_catch_up_share_content(
        &self,
        pool_reader: &PoolReader<'_>,
        share_content: &CatchUpShareContent,
    ) -> Result<Block, ValidatorError> {
        let share_height = share_content.height();

        let dkg_summary_block = pool_reader.get_highest_finalized_summary_block();
        let dkg_summary = &dkg_summary_block.payload.as_ref().as_summary().dkg;

        let (block, beacon, state_height) = match catchup_package_maker::get_catch_up_package_type(
            self.registry_client.as_ref(),
            self.replica_config.node_id,
            &dkg_summary_block,
        )
        .map_err(ValidationFailure::CatchUpPackageTypeError)?
        {
            CatchUpPackageType::PostSplit { new_subnet_id }
                if dkg_summary.get_next_start_height() == share_height =>
            {
                let post_split_block = catchup_package_maker::create_post_split_summary_block(
                    &dkg_summary_block,
                    new_subnet_id,
                    self.registry_client.as_ref(),
                )
                .map_err(ValidationFailure::SubnetSplittingError)?;

                let post_split_random_beacon =
                    catchup_package_maker::create_post_split_random_beacon(&post_split_block)
                        .map_err(ValidationFailure::SubnetSplittingError)?;

                let state_height = dkg_summary.height;

                (post_split_block, post_split_random_beacon, state_height)
            }
            // We don't produce CUPs for the height at which a subnet splitting is happening.
            CatchUpPackageType::PostSplit { .. } if dkg_summary.height == share_height => {
                return Err(
                    InvalidArtifactReason::InvalidHeightInSplittingCatchUpPackageShare {
                        expected: dkg_summary.get_next_start_height(),
                        received: share_height,
                    }
                    .into(),
                );
            }
            // It could be that, in our view, the latest summary indicates a subnet-split but
            // we receive an old CUP share or a future CUP share (i.e. that does not correspond to
            // the expected post-split height). In that case, validate it like normally.
            CatchUpPackageType::PostSplit { .. } | CatchUpPackageType::Normal => {
                let block = pool_reader
                    .get_finalized_block(share_height)
                    .ok_or(ValidationFailure::FinalizedBlockNotFound(share_height))?;

                let beacon = pool_reader
                    .get_random_beacon(share_height)
                    .ok_or(ValidationFailure::RandomBeaconNotFound(share_height))?;

                let state_height = share_height;

                (block, beacon, state_height)
            }
        };

        if ic_types::crypto::crypto_hash(&block) != share_content.block {
            return Err(InvalidArtifactReason::MismatchedBlockInCatchUpPackageShare.into());
        }

        if let BlockPayload::Data(_) = block.payload.as_ref() {
            return Err(InvalidArtifactReason::DataPayloadBlockInCatchUpPackageShare.into());
        }

        if &beacon != share_content.random_beacon.get_value() {
            return Err(InvalidArtifactReason::MismatchedRandomBeaconInCatchUpPackageShare.into());
        }

        let state_hash = self
            .state_manager
            .get_state_hash_at(state_height)
            .map_err(ValidationFailure::StateHashError)?;
        if state_hash != share_content.state_hash {
            return Err(InvalidArtifactReason::MismatchedStateHashInCatchUpPackageShare.into());
        }

        // Should succeed as we already got the hash above
        let state = self
            .state_manager
            .get_state_at(state_height)
            .map_err(ValidationFailure::StateManagerError)?;
        let registry_version = get_oldest_state_registry_version(state.get_ref());
        if registry_version != share_content.oldest_registry_version_in_use_by_replicated_state {
            return Err(
                InvalidArtifactReason::MismatchedOldestRegistryVersionInCatchUpPackageShare.into(),
            );
        }

        Ok(block)
    }

    /// Return a `Mutations` of `EquivocationProof` artifacts. This consists
    /// of checking that both signatures are valid signatures of the two
    /// derived block metadata instances, that the subnet is identical to
    /// our current subnet, and that the signer was a blockmaker at that height.
    fn validate_equivocation_proofs(&self, pool_reader: &PoolReader<'_>) -> Mutations {
        let finalized_height = pool_reader.get_finalized_height();
        let range = match pool_reader
            .pool()
            .unvalidated()
            .equivocation_proof()
            .height_range()
        {
            Some(height) => height,
            None => return Mutations::new(),
        };

        let range_to_validate = HeightRange::new(finalized_height.increment(), range.max);
        let mut existing_proofs = HashSet::<(NodeId, Height)>::from_iter(
            pool_reader
                .pool()
                .validated()
                .equivocation_proof()
                .get_by_height_range(range_to_validate)
                .map(|proof| (proof.signer, proof.height)),
        );

        pool_reader
            .pool()
            .unvalidated()
            .equivocation_proof()
            .get_by_height_range(range_to_validate)
            .filter_map(|proof| {
                let signer_height_pair = (proof.signer, proof.height);
                if existing_proofs.contains(&signer_height_pair) {
                    return Some(ChangeAction::RemoveFromUnvalidated(proof.into_message()));
                }

                let result = if proof.hash1 == proof.hash2 {
                    Some(ChangeAction::HandleInvalid(
                        proof.into_message(),
                        "both block hashes in the equivocation proof are identical".to_string(),
                    ))
                } else if proof.subnet_id != self.replica_config.subnet_id {
                    Some(ChangeAction::HandleInvalid(
                        proof.into_message(),
                        "equivocation proof has different subnet id".to_string(),
                    ))
                } else {
                    let verification = self.verify_artifact(pool_reader, &proof);
                    self.compute_action_from_artifact_verification(
                        pool_reader,
                        verification,
                        proof.into_message(),
                    )
                };

                if let Some(ChangeAction::MoveToValidated(_)) = result {
                    existing_proofs.insert(signer_height_pair);
                }
                result
            })
            .collect()
    }

    fn dedup_change_actions(&self, name: &str, actions: Mutations) -> Mutations {
        let mut change_set = Mutations::new();
        for action in actions {
            if let Some(duplicate_action) = change_set.dedup_push(action) {
                self.metrics
                    .duplicate_artifact
                    .with_label_values(&[name])
                    .inc();
                trace!(
                    self.log,
                    "Duplicated {} detected in changeset {:?}", name, duplicate_action
                )
            }
        }
        change_set
    }

    /// Same as [`Self::dedup_change_actions`] but only deduplicates
    /// [`ChangeAction::MoveToValidated`] mutations.
    fn dedup_move_to_validated_actions(&self, name: &str, actions: Mutations) -> Mutations {
        let mut change_set = Mutations::new();

        for action in actions {
            if let ChangeAction::MoveToValidated(_) = action {
                if change_set.dedup_push(action).is_some() {
                    self.metrics
                        .duplicate_artifact
                        .with_label_values(&[name])
                        .inc();
                }
            } else {
                change_set.push(action)
            }
        }

        change_set
    }

    fn compute_action_from_artifact_verification(
        &self,
        pool_reader: &PoolReader<'_>,
        result: ValidationResult<ValidatorError>,
        message: ConsensusMessage,
    ) -> Option<ChangeAction> {
        match result {
            Ok(()) => Some(ChangeAction::MoveToValidated(message)),
            Err(err) => self.compute_action_from_validation_error(pool_reader, err, message),
        }
    }

    fn compute_action_from_validation_error(
        &self,
        pool_reader: &PoolReader<'_>,
        error: ValidatorError,
        message: ConsensusMessage,
    ) -> Option<ChangeAction> {
        match error {
            ValidationError::InvalidArtifact(InvalidArtifactReason::ReplicaVersionMismatch) => {
                Some(ChangeAction::RemoveFromUnvalidated(message))
            }
            ValidationError::InvalidArtifact(s) => {
                Some(ChangeAction::HandleInvalid(message, format!("{s:?}")))
            }
            ValidationError::ValidationFailed(err) => {
                if self.unvalidated_for_too_long(pool_reader, &message.get_id()) {
                    warn!(every_n_seconds => LOG_EVERY_N_SECONDS,
                          self.log,
                          "Could not determine if artifact is valid: {:?}", err
                    );
                }
                None
            }
        }
    }

    fn unvalidated_for_too_long(
        &self,
        pool_reader: &PoolReader<'_>,
        id: &ConsensusMessageId,
    ) -> bool {
        match pool_reader.pool().unvalidated().get_timestamp(id) {
            Some(timestamp) => {
                let now = self.time_source.get_relative_time();
                now >= timestamp + Duration::from_secs(SECONDS_TO_LOG_UNVALIDATED)
            }
            None => false, // should never happen.
        }
    }

    /// Under certain conditions, it makes sense to delay validating (and loading) a CUP
    /// If we are already close to caught up and have all necessary artifacts in the pool
    /// we might want to hold off loading the cup and try to get there by computation first.
    /// After a while, if we did not catch up via computing, we will still load the CUP.
    fn maybe_hold_back_cup(
        &self,
        catch_up_package: &CatchUpPackage,
        pool_reader: &PoolReader<'_>,
    ) -> Result<(), ValidationError<InvalidArtifactReason, ValidationFailure>> {
        let cup_height = catch_up_package.height();

        // Check that this is a CUP that is close to the current state we have
        // in the state manager, i.e. there is a chance to catch up via recomputing
        if cup_height
            .get()
            .saturating_sub(self.state_manager.latest_state_height().get())
            < Self::get_next_interval_length(catch_up_package).get() / 4
            // Check that our local finalized height has at least reached the MINIMUM_CHAIN_LENGTH
            // below the new CUP height. MINIMUM_CHAIN_LENGTH is the number of blocks that all
            // nodes keep below their latest CUP height. If we have not reached this height, then
            // we *should* validate the CUP, as there is no guarantee that we can obtain all the
            // necessary artifacts needed for recomputation from other nodes, as they may have
            // already been purged.
            && pool_reader.get_finalized_height().get() >= cup_height.get().saturating_sub(MINIMUM_CHAIN_LENGTH)
            // If the state height exceeded the cup height, we can validate the cup, as it won't
            // trigger the state sync.
            && self.state_manager.latest_state_height() < cup_height
        {
            // Check that this CUP has not been in the pool for too long
            // If it has, we validate the CUP nonetheless
            // This is a safety measure
            let now = self.time_source.get_relative_time();
            match pool_reader
                .pool()
                .unvalidated()
                .get_timestamp(&catch_up_package.get_id())
            {
                Some(timestamp) if now > timestamp + CATCH_UP_HOLD_OFF_TIME => {
                    warn!(
                        self.log,
                        "Validating CUP at height {} after holding it back for {} seconds",
                        cup_height,
                        CATCH_UP_HOLD_OFF_TIME.as_secs()
                    );
                    Ok(())
                }
                Some(_) => Err(ValidationError::ValidationFailed(
                    ValidationFailure::CatchUpHeightNegligible,
                )),
                None => Ok(()),
            }
        } else {
            Ok(())
        }
    }

    fn get_next_interval_length(cup: &CatchUpPackage) -> Height {
        let a = cup.content.block.as_ref().payload.as_ref();
        match a {
            BlockPayload::Summary(summary) => summary.dkg.next_interval_length,
            _ => unreachable!("CatchUpPackage always contains a SummaryBlock"),
        }
    }
}

#[cfg(test)]
pub mod test {
    use super::*;
    use crate::consensus::{
        block_maker::get_block_maker_delay, catchup_package_maker::CatchUpPackageMaker,
    };
    use assert_matches::assert_matches;
    use ic_config::artifact_pool::ArtifactPoolConfig;
    use ic_consensus_mocks::{Dependencies, DependenciesBuilder, RefMockPayloadBuilder};
    use ic_consensus_utils::{MAX_CONSENSUS_THREADS, build_thread_pool};
    use ic_crypto_test_utils_crypto_returning_ok::CryptoReturningOk;
    use ic_crypto_test_utils_ni_dkg::dummy_transcript_for_tests_with_params;
    use ic_interfaces::{
        messaging::XNetPayloadValidationFailure, p2p::consensus::MutablePool,
        time_source::TimeSource,
    };
    use ic_interfaces_mocks::{crypto::MockCrypto, messaging::RefMockMessageRouting};
    use ic_logger::replica_logger::no_op_logger;
    use ic_metrics::MetricsRegistry;
    use ic_protobuf::registry::subnet::v1::{
        CatchUpPackageContents, InitialNiDkgTranscriptRecord, SubnetRecord,
        SubnetSplittingArgs as SubnetSplittingArgsProto, catch_up_package_contents::CupType,
    };
    use ic_registry_client_fake::FakeRegistryClient;
    use ic_registry_client_helpers::subnet::SubnetRegistry;
    use ic_registry_keys::make_catch_up_package_contents_key;
    use ic_registry_proto_data_provider::ProtoRegistryDataProvider;
    use ic_replicated_state::metadata_state::subnet_call_context_manager::{
        SetupInitialDkgContext, SignWithThresholdContext,
    };
    use ic_test_artifact_pool::consensus_pool::TestConsensusPool;
    use ic_test_utilities::message_routing::FakeMessageRouting;
    use ic_test_utilities::state_manager::RefMockStateManager;
    use ic_test_utilities_consensus::{
        assert_changeset_matches_pattern,
        dkg::fake_setup_initial_dkg_context,
        fake::*,
        fake_state_with_contexts,
        idkg::{
            empty_idkg_payload, fake_ecdsa_idkg_master_public_key_id,
            fake_signature_request_context_with_registry_version,
        },
    };
    use ic_test_utilities_logger::with_test_replica_logger;
    use ic_test_utilities_registry::{
        SubnetRecordBuilder, add_single_subnet_record, add_subnet_list_record, add_subnet_record,
    };
    use ic_test_utilities_time::FastForwardTimeSource;
    use ic_test_utilities_types::{
        ids::{node_test_id, subnet_test_id, test_platform_version},
        messages::SignedIngressBuilder,
    };
    use ic_types::{
        CryptoHashOfState, ReplicaVersion, Time,
        batch::{BatchPayload, IngressPayload},
        consensus::{
            BlockPayload, CatchUpPackageShare, DataPayload, EquivocationProof, Finalization,
            FinalizationShare, HashedBlock, HashedRandomBeacon, NotarizationShare, Payload,
            RandomBeaconContent, RandomTapeContent, SummaryPayload,
            dkg::{DkgDataPayload, SplittingArgs, SubnetSplittingStatus},
            idkg::PreSigId,
        },
        crypto::{
            AlgorithmId, BasicSig, BasicSigOf, CombinedMultiSig, CombinedMultiSigOf,
            CombinedThresholdSig, CombinedThresholdSigOf, CryptoHash, CryptoResult,
        },
        replica_config::ReplicaConfig,
        signature::ThresholdSignature,
        subnet_id_into_protobuf,
    };
    use ic_types_test_utils::ids::{NODE_1, NODE_2, NODE_3, NODE_4, NODE_6, SUBNET_1, SUBNET_2};
    use rstest::rstest;
    use std::str::FromStr;
    use std::sync::{Arc, RwLock};

    pub fn assert_block_valid(results: &[ChangeAction], block: &BlockProposal) {
        match results.first() {
            Some(ChangeAction::MoveToValidated(ConsensusMessage::BlockProposal(b))) => {
                assert_eq!(block, b);
            }
            item => panic!("Unexpected change action set: {item:?}"),
        };
    }

    fn assert_block_invalid(results: &[ChangeAction], block: &BlockProposal) {
        match results.first() {
            Some(ChangeAction::HandleInvalid(ConsensusMessage::BlockProposal(b), _)) => {
                assert_eq!(block, b);
            }
            item => panic!("Unexpected change action set: {item:?}"),
        };
    }

    /// The DKG interval length used by most tests in this module.
    const DKG_INTERVAL_LENGTH: u64 = 9;

    struct ValidatorAndDependencies {
        validator: Validator,
        payload_builder: Arc<RefMockPayloadBuilder>,
        membership: Arc<Membership>,
        state_manager: Arc<RefMockStateManager>,
        message_routing: Arc<RefMockMessageRouting>,
        registry_data_provider: Arc<ProtoRegistryDataProvider>,
        registry: Arc<FakeRegistryClient>,
        pool: TestConsensusPool,
        time_source: Arc<FastForwardTimeSource>,
        replica_config: ReplicaConfig,
    }

    struct ValidatorAndDependenciesBuilder {
        deps_builder: DependenciesBuilder,
        /// The crypto of the [`Validator`] only, not of the [`Dependencies`].
        /// Turning [`Dependencies`]'s crypto generic (to make it possible to mock it) is a painful
        /// battle against Rust's type system that is not worth fighting.
        crypto: Option<Arc<dyn ConsensusCrypto>>,
    }

    impl ValidatorAndDependenciesBuilder {
        fn new(pool_config: ArtifactPoolConfig, nodes: u64) -> Self {
            Self {
                deps_builder: DependenciesBuilder::new(pool_config, nodes)
                    .with_dkg_interval_length(DKG_INTERVAL_LENGTH),
                crypto: None,
            }
        }

        fn single_subnet(
            pool_config: ArtifactPoolConfig,
            subnet_id: SubnetId,
            subnet_records: Vec<(u64, SubnetRecord)>,
        ) -> Self {
            Self {
                deps_builder: DependenciesBuilder::single_subnet(
                    pool_config,
                    subnet_id,
                    subnet_records,
                ),
                crypto: None,
            }
        }

        fn with_crypto(mut self, crypto: Arc<dyn ConsensusCrypto>) -> Self {
            self.crypto = Some(crypto);
            self
        }

        fn with_replica_config(mut self, replica_config: ReplicaConfig) -> Self {
            self.deps_builder = self.deps_builder.with_replica_config(replica_config);
            self
        }

        fn with_dkg_interval_length(mut self, length: u64) -> Self {
            self.deps_builder = self.deps_builder.with_dkg_interval_length(length);
            self
        }

        fn without_state_manager_expectations(mut self) -> Self {
            self.deps_builder = self.deps_builder.without_state_manager_expectations();
            self
        }

        fn build(self) -> ValidatorAndDependencies {
            let Dependencies {
                payload_builder,
                membership,
                state_manager,
                message_routing,
                crypto,
                registry_data_provider,
                registry,
                pool,
                dkg_pool,
                time_source,
                replica_config,
                ..
            } = self.deps_builder.build();
            let crypto = self
                .crypto
                .unwrap_or_else(|| crypto.clone() as Arc<dyn ConsensusCrypto>);

            let validator = Validator::new(
                replica_config.clone(),
                membership.clone(),
                registry.clone(),
                crypto,
                payload_builder.clone(),
                state_manager.clone(),
                message_routing.clone(),
                dkg_pool,
                build_thread_pool(MAX_CONSENSUS_THREADS),
                no_op_logger(),
                &MetricsRegistry::new(),
                time_source.clone(),
            );

            ValidatorAndDependencies {
                validator,
                payload_builder,
                membership,
                state_manager,
                message_routing,
                registry_data_provider,
                registry,
                pool,
                time_source,
                replica_config,
            }
        }
    }

    #[test]
    fn test_validate_catch_up_package_shares() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                state_manager,
                mut pool,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();

            // The state manager is mocked and the `StateHash` is completely arbitrary. It
            // must just be the same as in the `CatchUpPackageShare`.
            let state_hash = CryptoHashOfState::from(CryptoHash::from([1_u8; 32]));
            state_manager
                .get_mut()
                .expect_get_state_hash_at()
                .return_const(Ok(state_hash.clone()));

            // Manually construct a cup share
            let make_next_cup_share = |pool: &TestConsensusPool| -> CatchUpPackageShare {
                let random_beacon = pool.make_next_beacon();
                let random_beacon_hash =
                    HashedRandomBeacon::new(ic_types::crypto::crypto_hash, random_beacon);
                let block = Block::from(pool.make_next_block());
                let block_hash = HashedBlock::new(ic_types::crypto::crypto_hash, block);

                Signed {
                    content: CatchUpShareContent::from(&CatchUpContent::new(
                        block_hash,
                        random_beacon_hash,
                        state_hash.clone(),
                        None,
                    )),
                    signature: ThresholdSignatureShare::fake(node_test_id(0)),
                }
            };

            // Skip to two heights before Summary height
            pool.advance_round_normal_operation_no_cup_n(DKG_INTERVAL_LENGTH - 1);

            let cup_share_data_height = make_next_cup_share(&pool);
            pool.advance_round_normal_operation_no_cup_n(1);
            let cup_share_summary_height = make_next_cup_share(&pool);

            // Advance by two rounds so we have a finalized block at the heights
            // This is necessary for the validate function to succeed
            pool.advance_round_normal_operation_no_cup_n(1);
            pool.insert_unvalidated(cup_share_data_height.clone());
            pool.insert_unvalidated(cup_share_summary_height.clone());
            let mut cup_from_old_replica_version = cup_share_summary_height.clone();
            cup_from_old_replica_version.content.version =
                ReplicaVersion::from_str("old_version").unwrap();
            pool.insert_unvalidated(cup_from_old_replica_version.clone());
            let mut cup_with_registry_version = cup_share_summary_height.clone();
            cup_with_registry_version
                .content
                .oldest_registry_version_in_use_by_replicated_state =
                Some(RegistryVersion::from(1));
            pool.insert_unvalidated(cup_with_registry_version.clone());

            let pool_reader = PoolReader::new(&pool);
            let change_set = validator.validate_catch_up_package_shares(&pool_reader);

            // Check that the change set contains exactly the one `CatchUpPackageShare` we
            // expect it to.
            assert_eq!(change_set.len(), 4);
            assert_matches!(&change_set[0], ChangeAction::HandleInvalid(ConsensusMessage::CatchUpPackageShare(s), m)
                if s == &cup_share_data_height && m.contains("DataPayloadBlockInCatchUpPackageShare")
            );
            assert_matches!(&change_set[1], ChangeAction::MoveToValidated(ConsensusMessage::CatchUpPackageShare(s))
                if s == &cup_share_summary_height
            );
            assert_matches!(&change_set[2], ChangeAction::RemoveFromUnvalidated(ConsensusMessage::CatchUpPackageShare(s))
                if s == &cup_from_old_replica_version
            );
            assert_matches!(&change_set[3], ChangeAction::HandleInvalid(ConsensusMessage::CatchUpPackageShare(s), m)
                if s == &cup_with_registry_version && m.contains("MismatchedOldestRegistryVersion")
            );
        })
    }

    /// Build a vector of signature contexts where the oldest matched
    /// pre-signature is pinned at `RegistryVersion(2)`. The unmatched context
    /// at `RegistryVersion(1)` should be ignored.
    fn signature_contexts_with_oldest_v2() -> Vec<SignWithThresholdContext> {
        let key_id = fake_ecdsa_idkg_master_public_key_id();
        vec![
            fake_signature_request_context_with_registry_version(
                Some(PreSigId(1)),
                key_id.inner(),
                RegistryVersion::from(3),
            ),
            fake_signature_request_context_with_registry_version(
                None,
                key_id.inner(),
                RegistryVersion::from(1),
            ),
            fake_signature_request_context_with_registry_version(
                Some(PreSigId(3)),
                key_id.inner(),
                RegistryVersion::from(2),
            ),
        ]
    }

    /// A single signature context pinning `RegistryVersion(5)`.
    fn signature_contexts_pinning_v5() -> Vec<SignWithThresholdContext> {
        let key_id = fake_ecdsa_idkg_master_public_key_id();
        vec![fake_signature_request_context_with_registry_version(
            Some(PreSigId(1)),
            key_id.inner(),
            RegistryVersion::from(5),
        )]
    }

    #[rstest]
    #[case::sign_requests_only(signature_contexts_with_oldest_v2(), vec![])]
    #[case::setup_initial_dkg_only(
        vec![],
        vec![fake_setup_initial_dkg_context(RegistryVersion::from(2))],
    )]
    #[case::signature_older_than_setup_initial_dkg(
        signature_contexts_with_oldest_v2(),
        vec![fake_setup_initial_dkg_context(RegistryVersion::from(5))],
    )]
    #[case::setup_initial_dkg_older_than_signature(
        signature_contexts_pinning_v5(),
        vec![fake_setup_initial_dkg_context(RegistryVersion::from(2))],
    )]
    fn test_validate_catch_up_package_shares_with_registry_version(
        #[case] signature_contexts: Vec<SignWithThresholdContext>,
        #[case] setup_initial_dkg_contexts: Vec<SetupInitialDkgContext>,
        #[values(true, false)] with_idkg_payload: bool,
    ) {
        let expected_oldest_registry_version = RegistryVersion::from(2);
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                state_manager,
                mut pool,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4)
                .without_state_manager_expectations()
                .build();

            // The state manager is mocked and the `StateHash` is completely arbitrary. It
            // must just be the same as in the `CatchUpPackageShare`.
            let state_hash = CryptoHashOfState::from(CryptoHash::from([1_u8; 32]));
            state_manager
                .get_mut()
                .expect_get_state_hash_at()
                .return_const(Ok(state_hash.clone()));

            let height = Height::from(0);
            state_manager
                .get_mut()
                .expect_get_state_at()
                .return_const(Ok(fake_state_with_contexts(
                    height,
                    signature_contexts,
                    setup_initial_dkg_contexts,
                )
                .get_labeled_state()));

            // Manually construct a cup share
            let make_next_cup_share = |proposal: BlockProposal,
                                       beacon: RandomBeacon,
                                       oldest_registry_version: Option<RegistryVersion>|
             -> CatchUpPackageShare {
                let random_beacon_hash =
                    HashedRandomBeacon::new(ic_types::crypto::crypto_hash, beacon);
                let block = Block::from(proposal);
                let block_hash = HashedBlock::new(ic_types::crypto::crypto_hash, block);

                Signed {
                    content: CatchUpShareContent::from(&CatchUpContent::new(
                        block_hash,
                        random_beacon_hash,
                        state_hash.clone(),
                        oldest_registry_version,
                    )),
                    signature: ThresholdSignatureShare::fake(node_test_id(0)),
                }
            };

            // Skip to Summary height
            pool.advance_round_normal_operation_no_cup_n(DKG_INTERVAL_LENGTH);

            let mut proposal = pool.make_next_block();
            let block = proposal.content.as_mut();
            block.context.certified_height = block.height();

            if with_idkg_payload {
                let idkg = empty_idkg_payload(subnet_test_id(0));
                let dkg = block.payload.as_ref().as_summary().dkg.clone();
                block.payload = Payload::new(
                    ic_types::crypto::crypto_hash,
                    BlockPayload::Summary(SummaryPayload {
                        dkg,
                        idkg: Some(idkg),
                    }),
                );
            }
            proposal.content = HashedBlock::new(ic_types::crypto::crypto_hash, block.clone());

            let beacon = pool.make_next_beacon();
            pool.advance_round_with_block(&proposal);

            let cup_share_no_registry_version =
                make_next_cup_share(proposal.clone(), beacon.clone(), None);
            pool.insert_unvalidated(cup_share_no_registry_version.clone());

            // Pick a `wrong` registry version that is guaranteed to differ from
            // `expected_oldest_registry_version`.
            let wrong_registry_version =
                expected_oldest_registry_version + RegistryVersion::from(1);
            let cup_share_wrong_registry_version = make_next_cup_share(
                proposal.clone(),
                beacon.clone(),
                Some(wrong_registry_version),
            );
            pool.insert_unvalidated(cup_share_wrong_registry_version.clone());

            // The CUP share whose pinned version matches the replicated state's
            // oldest pinned version is the only one that should validate. This
            // must hold regardless of whether the summary block carries an iDKG
            // payload.
            let cup_share_valid =
                make_next_cup_share(proposal, beacon, Some(expected_oldest_registry_version));
            pool.insert_unvalidated(cup_share_valid.clone());

            let pool_reader = PoolReader::new(&pool);
            let change_set = validator.validate_catch_up_package_shares(&pool_reader);

            // The change set contains exactly one action per CUP share, but
            // the order depends on the share hashes and is therefore
            // sensitive to the parameter values, so we look up each share
            // explicitly.
            assert_eq!(change_set.len(), 3);
            let find_action = |share: &CatchUpPackageShare| {
                change_set
                    .iter()
                    .find(|action| match action {
                        ChangeAction::HandleInvalid(
                            ConsensusMessage::CatchUpPackageShare(s),
                            _,
                        )
                        | ChangeAction::MoveToValidated(
                            ConsensusMessage::CatchUpPackageShare(s),
                        ) => s == share,
                        _ => false,
                    })
                    .unwrap_or_else(|| panic!("CUP share not found in change set"))
            };
            assert_matches!(find_action(&cup_share_no_registry_version),
                ChangeAction::HandleInvalid(_, m) if m.contains("MismatchedOldestRegistryVersion")
            );
            assert_matches!(find_action(&cup_share_wrong_registry_version),
                ChangeAction::HandleInvalid(_, m) if m.contains("MismatchedOldestRegistryVersion")
            );
            assert_matches!(
                find_action(&cup_share_valid),
                ChangeAction::MoveToValidated(_)
            );
        })
    }

    /// Test that Finalizations are not moved from `unvalidated` to `validated`
    /// unless a Notarization exists in `validated` for the associated block
    #[test]
    fn test_finalization_requires_notarization() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                mut pool,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();
            let block = pool.make_next_block();
            pool.insert_validated(block.clone());
            // Insert a Finalization for `block` in the unvalidated pool
            let share = FinalizationShare::fake(block.as_ref(), block.signature.signer);
            pool.insert_unvalidated(Finalization::fake(share.content));

            // With no existing Notarization for `block`, the Finalization in the
            // unvalidated pool should not be added to validated
            assert!(
                validator
                    .on_state_change(&PoolReader::new(&pool))
                    .is_empty()
            );

            // Add a Notarization for `block` and assert it causes the Finalization
            // to be added to validated
            pool.notarize(&block);
            assert_eq!(validator.on_state_change(&PoolReader::new(&pool)).len(), 1);
        })
    }

    #[test]
    fn test_validation_context_ordering() {
        assert!(
            !ValidationContext {
                registry_version: RegistryVersion::from(10),
                certified_height: Height::from(5),
                time: ic_types::time::UNIX_EPOCH,
            }
            .greater_or_equal(&ValidationContext {
                registry_version: RegistryVersion::from(11),
                certified_height: Height::from(4),
                time: ic_types::time::UNIX_EPOCH,
            }),
        );
        assert!(
            ValidationContext {
                registry_version: RegistryVersion::from(10),
                certified_height: Height::from(5),
                time: ic_types::time::UNIX_EPOCH,
            }
            .greater_or_equal(&ValidationContext {
                registry_version: RegistryVersion::from(10),
                certified_height: Height::from(5),
                time: ic_types::time::UNIX_EPOCH,
            }),
        );
        assert!(
            ValidationContext {
                registry_version: RegistryVersion::from(11),
                certified_height: Height::from(5),
                time: ic_types::time::UNIX_EPOCH,
            }
            .greater_or_equal(&ValidationContext {
                registry_version: RegistryVersion::from(11),
                certified_height: Height::from(4),
                time: ic_types::time::UNIX_EPOCH,
            }),
        );
        assert!(
            !ValidationContext {
                registry_version: RegistryVersion::from(10),
                certified_height: Height::from(5),
                time: ic_types::time::UNIX_EPOCH,
            }
            .greater_or_equal(&ValidationContext {
                registry_version: RegistryVersion::from(11),
                certified_height: Height::from(6),
                time: ic_types::time::UNIX_EPOCH,
            }),
        );
    }

    #[test]
    fn test_random_beacon_validation() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                mut pool,
                replica_config,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();
            pool.advance_round_normal_operation();

            // Put a random tape share in the unvalidated pool
            let pool_reader = PoolReader::new(&pool);
            let beacon_1 = pool_reader.get_random_beacon(Height::from(1)).unwrap();
            let beacon_2 = RandomBeacon::from_parent(&beacon_1);
            let share_3 = RandomBeaconShare::fake(&beacon_2, replica_config.node_id);
            pool.insert_unvalidated(share_3.clone());
            let mut share_with_old_version = share_3.clone();
            share_with_old_version.content = RandomBeaconContent {
                version: ReplicaVersion::from_str("old_version").unwrap(),
                height: share_3.content.height,
                parent: share_3.content.parent.clone(),
            };
            pool.insert_unvalidated(share_with_old_version.clone());

            // share_3 cannot validate due to missing parent
            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(changeset.len(), 0);

            // beacon_2 validates
            pool.insert_unvalidated(beacon_2.clone());
            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(changeset.len(), 1);
            assert_eq!(
                changeset[0],
                ChangeAction::MoveToValidated(ConsensusMessage::RandomBeacon(beacon_2))
            );
            pool.apply(changeset);

            // share_3 now validates
            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(changeset.len(), 2);
            assert_eq!(
                changeset[0],
                ChangeAction::MoveToValidated(ConsensusMessage::RandomBeaconShare(share_3))
            );
            assert_eq!(
                changeset[1],
                ChangeAction::RemoveFromUnvalidated(ConsensusMessage::RandomBeaconShare(
                    share_with_old_version
                ))
            )
        })
    }

    #[test]
    fn test_random_tape_validation() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                state_manager,
                message_routing,
                mut pool,
                replica_config,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();

            let mut round = pool.prepare_round().dont_finalize().dont_add_random_tape();
            round.advance();
            pool.prepare_round()
                .dont_add_catch_up_package()
                .dont_add_random_tape()
                .advance();
            state_manager
                .get_mut()
                .expect_get_state_hash_at()
                .return_const(Ok(CryptoHashOfState::from(CryptoHash::for_test())));
            let expected_batch_height = Arc::new(RwLock::new(Height::from(1)));
            let expected_batch_height_clone = expected_batch_height.clone();
            message_routing
                .get_mut()
                .expect_expected_batch_height()
                .returning(move || *expected_batch_height_clone.read().unwrap());

            // Put a random tape share in the unvalidated pool
            let share_1 = RandomTapeShare::fake(Height::from(1), replica_config.node_id);
            pool.insert_unvalidated(share_1.clone());

            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(changeset.len(), 1);
            assert_eq!(
                changeset[0],
                ChangeAction::MoveToValidated(ConsensusMessage::RandomTapeShare(share_1.clone()))
            );

            // Put another random tape share in the unvalidated pool
            let share_2 = RandomTapeShare::fake(Height::from(2), replica_config.node_id);
            pool.insert_unvalidated(share_2.clone());
            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(changeset.len(), 2);
            assert!(changeset.iter().all(|action| matches!(
                action,
                ChangeAction::MoveToValidated(ConsensusMessage::RandomTapeShare(_))
            )));

            // Insert a random tape of height 1 in validated pool, check if only share_2 is
            // validated
            let tape_1 = RandomTape::fake(RandomTapeContent::new(
                Height::from(1),
                replica_config.replica_version().clone(),
            ));
            pool.insert_validated(tape_1);

            let mut old_replica_version_share = share_2.clone();
            old_replica_version_share.content.version =
                ReplicaVersion::from_str("old_version").unwrap();
            pool.insert_unvalidated(old_replica_version_share.clone());

            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(changeset.len(), 3);
            assert_eq!(
                changeset[1],
                ChangeAction::MoveToValidated(ConsensusMessage::RandomTapeShare(share_2))
            );
            assert_eq!(
                changeset[0],
                ChangeAction::RemoveFromUnvalidated(ConsensusMessage::RandomTapeShare(share_1))
            );
            assert_eq!(
                changeset[2],
                ChangeAction::RemoveFromUnvalidated(ConsensusMessage::RandomTapeShare(
                    old_replica_version_share
                ))
            );

            // Accept changes
            pool.apply(changeset);

            // Insert random tape at height 4, check if it is ignored
            let content =
                RandomTapeContent::new(Height::from(4), replica_config.replica_version().clone());
            let signature = ThresholdSignature::fake();
            let tape_4 = RandomTape { content, signature };
            pool.insert_unvalidated(tape_4.clone());
            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(changeset.len(), 0);

            // Make finalized block at height 4, check if tape_4 is now accepted
            pool.prepare_round()
                .dont_add_catch_up_package()
                .dont_add_random_tape()
                .advance();
            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(changeset.len(), 1);
            assert_eq!(
                changeset[0],
                ChangeAction::MoveToValidated(ConsensusMessage::RandomTape(tape_4))
            );

            // Accept changes
            pool.apply(changeset);

            // Set expected batch height to height 4, check if tape_3 is ignored
            let content =
                RandomTapeContent::new(Height::from(3), replica_config.replica_version().clone());
            let signature = ThresholdSignature::fake();
            let tape_3 = RandomTape { content, signature };
            pool.insert_unvalidated(tape_3);
            *expected_batch_height.write().unwrap() = Height::from(4);
            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(changeset.len(), 0);
        })
    }

    #[test]
    fn test_block_validation() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let prior_height = Height::from(5);
            let certified_height = Height::from(1);
            let ValidatorAndDependencies {
                validator,
                payload_builder,
                state_manager,
                registry_data_provider,
                registry,
                mut pool,
                time_source,
                replica_config,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();
            payload_builder
                .get_mut()
                .expect_validate_payload()
                .withf(move |_, _, _, payloads| {
                    // Assert that payloads are from blocks between:
                    // `certified_height` and the current height (`prior_height`)
                    payloads.len() as u64 == (prior_height - certified_height).get()
                })
                .returning(|_, _, _, _| Ok(()));
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(certified_height);

            add_subnet_record(
                &registry_data_provider,
                11,
                replica_config.subnet_id,
                SubnetRecordBuilder::from(&[]).build(),
            );
            registry.update_to_latest_version();

            // Create a block chain with some length that will not be finalized
            pool.insert_beacon_chain(&pool.make_next_beacon(), prior_height);
            let block_chain = pool.insert_block_chain(prior_height);

            // Create and insert the block whose validation we will be testing
            let parent: &Block = block_chain.last().unwrap().as_ref();
            let rank = Rank(1);
            let mut test_block: Block = pool.make_next_block_from_parent(parent, rank).into();

            let node_id = pool.get_block_maker_by_rank(test_block.height(), Some(rank));

            test_block.context.registry_version = RegistryVersion::from(11);
            test_block.context.certified_height = Height::from(1);
            let block_proposal = BlockProposal::fake(test_block.clone(), node_id);
            pool.insert_unvalidated(block_proposal.clone());

            // Finalize some blocks to ensure that:
            // certified_height + 1 != finalized_height
            // We can then correctly assert that the payloads we pass to
            // `payload_builder.validate_payload()` are from blocks after
            // certified_height, and not finalized_height
            pool.finalize(&block_chain[0]);
            pool.finalize(&block_chain[1]);
            pool.finalize(&block_chain[2]);

            // Ensure that the validator initially does not validate anything, as it is not
            // time for rank 1 yet
            assert!(
                validator
                    .on_state_change(&PoolReader::new(&pool))
                    .is_empty(),
            );

            // Time between blocks increases by at least initial_notary_delay + 1ns
            let monotonic_block_increment = registry
                .get_notarization_delay_settings(
                    replica_config.subnet_id,
                    test_block.context.registry_version,
                )
                .unwrap()
                .expect("subnet record should be available")
                .initial_notary_delay
                + Duration::from_nanos(1);

            let pool_reader = PoolReader::new(&pool);
            // After sufficiently advancing the time, ensure that the validator validates
            // the block
            let delay = monotonic_block_increment
                + get_block_maker_delay(
                    &no_op_logger(),
                    registry.as_ref(),
                    replica_config.subnet_id,
                    &pool_reader,
                    parent.clone(),
                    pool_reader.registry_version(test_block.height()).unwrap(),
                    rank,
                    /*metrics=*/ None,
                );

            time_source.set_time(parent.context.time + delay).unwrap();
            let valid_results = validator.on_state_change(&PoolReader::new(&pool));
            assert_block_valid(&valid_results, &block_proposal);
        });
    }

    #[test]
    fn test_block_validation_with_old_replica_version() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let prior_height = Height::from(5);
            let certified_height = Height::from(1);
            let ValidatorAndDependencies {
                validator,
                payload_builder,
                state_manager,
                registry_data_provider,
                registry,
                mut pool,
                replica_config,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();
            payload_builder
                .get_mut()
                .expect_validate_payload()
                .withf(move |_, _, _, payloads| {
                    // Assert that payloads are from blocks between:
                    // `certified_height` and the current height (`prior_height`)
                    payloads.len() as u64 == (prior_height - certified_height).get()
                })
                .returning(|_, _, _, _| Ok(()));
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(certified_height);

            add_subnet_record(
                &registry_data_provider,
                11,
                replica_config.subnet_id,
                SubnetRecordBuilder::from(&[]).build(),
            );
            registry.update_to_latest_version();

            // Create a block chain with some length that will not be finalized
            pool.insert_beacon_chain(&pool.make_next_beacon(), prior_height);
            let block_chain = pool.insert_block_chain(prior_height);

            // Create and insert the block whose validation we will be testing
            let parent: &Block = block_chain.last().unwrap().as_ref();
            let rank = Rank(1);
            let mut test_block: Block = pool.make_next_block_from_parent(parent, rank).into();
            let node_id = pool.get_block_maker_by_rank(test_block.height(), Some(rank));

            test_block.context.registry_version = RegistryVersion::from(11);
            test_block.context.certified_height = Height::from(1);
            test_block.version = ReplicaVersion::from_str("old_version").unwrap();

            let block_proposal = BlockProposal::fake(test_block.clone(), node_id);
            pool.insert_unvalidated(block_proposal.clone());

            // Finalize some blocks to ensure that:
            // certified_height + 1 != finalized_height
            // We can then correctly assert that the payloads we pass to
            // `payload_builder.validate_payload()` are from blocks after
            // certified_height, and not finalized_height
            pool.finalize(&block_chain[0]);
            pool.finalize(&block_chain[1]);
            pool.finalize(&block_chain[2]);

            let results = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(results.len(), 1);
            assert_matches!(&results[0], ChangeAction::RemoveFromUnvalidated(ConsensusMessage::BlockProposal(b))
                if b == &block_proposal
            );
        })
    }

    #[test]
    fn test_summary_block_is_validated_while_halted() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                state_manager,
                registry,
                replica_config,
                mut pool,
                time_source,
                ..
            } = set_up_halted_subnet(pool_config);

            // Advance to the block right before the *next* summary height and build the summary
            // block proposal at the DKG boundary.
            pool.advance_round_normal_operation_n(DKG_INTERVAL_LENGTH);
            let summary_proposal = pool.make_next_block();
            assert!(
                summary_proposal.content.as_ref().payload.is_summary(),
                "expected a summary block at the DKG boundary",
            );

            // Sanity check: the subnet is indeed halting/halted at this height.
            assert_matches!(
                status::get_status(
                    summary_proposal.height(),
                    &PoolReader::new(&pool).get_highest_finalized_summary_block(),
                    registry.as_ref(),
                    replica_config.subnet_id,
                    &PoolReader::new(&pool),
                    replica_config.replica_version(),
                    &no_op_logger()
                ),
                Some(Status::Halting | Status::Halted)
            );

            let context = summary_proposal.content.as_ref().context.clone();
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(context.certified_height);
            time_source.set_time(context.time).unwrap();

            // The block must be validated, so the failing payload validation is hit.
            let result = validator.check_block_validity(&PoolReader::new(&pool), &summary_proposal);
            assert_matches!(
                result,
                Err(ValidationError::InvalidArtifact(
                    InvalidArtifactReason::InvalidPayload(
                        InvalidPayloadReason::PayloadTooBig { .. }
                    )
                ))
            );
        })
    }

    /// Sets up a validator of a subnet that halts from genesis on, whose payload builder rejects
    /// every payload, so that we can observe whether payload validation was attempted.
    fn set_up_halted_subnet(pool_config: ArtifactPoolConfig) -> ValidatorAndDependencies {
        let committee: Vec<_> = (0..4).map(node_test_id).collect();
        let deps = ValidatorAndDependenciesBuilder::single_subnet(
            pool_config,
            subnet_test_id(0),
            vec![(
                1,
                SubnetRecordBuilder::from(&committee)
                    .with_dkg_interval_length(DKG_INTERVAL_LENGTH)
                    .with_halt_at_cup_height(true)
                    .build(),
            )],
        )
        .build();
        deps.payload_builder
            .get_mut()
            .expect_validate_payload()
            .returning(|_, _, _, _| {
                Err(ValidationError::InvalidArtifact(
                    InvalidPayloadReason::PayloadTooBig {
                        expected: ic_types::NumBytes::new(0),
                        received: ic_types::NumBytes::new(1),
                    },
                ))
            });
        deps
    }

    /// Replaces the payload of the given proposal with an empty data payload carrying the given
    /// DKG start height.
    fn with_empty_data_payload(
        mut proposal: BlockProposal,
        dkg_start_height: Height,
    ) -> BlockProposal {
        proposal.content.as_mut().payload = Payload::new(
            ic_types::crypto::crypto_hash,
            BlockPayload::Data(DataPayload::new_empty(dkg_start_height)),
        );
        proposal.update_content();
        proposal
    }

    /// While halting, an empty data block must still be in the DKG interval of its parent, as
    /// later blocks rely on its start height to find their summary block.
    #[rstest]
    #[case::interval_start(Height::new(0), true)]
    #[case::next_interval(Height::new(DKG_INTERVAL_LENGTH + 1), false)]
    #[case::earlier_data_block(Height::new(2), false)]
    #[case::own_height(Height::new(4), false)]
    fn test_dkg_start_height_is_validated_while_halted(
        #[case] dkg_start_height: Height,
        #[case] is_valid: bool,
    ) {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                state_manager,
                registry,
                replica_config,
                mut pool,
                time_source,
                ..
            } = set_up_halted_subnet(pool_config);

            // Data blocks at heights 1 to 3 on top of the genesis summary block, followed by an
            // empty data block at height 4.
            pool.advance_round_normal_operation_n(3);
            let block = with_empty_data_payload(pool.make_next_block(), dkg_start_height);

            // Sanity check: the subnet is indeed halting/halted at this height.
            assert_matches!(
                status::get_status(
                    block.height(),
                    &PoolReader::new(&pool).get_highest_finalized_summary_block(),
                    registry.as_ref(),
                    replica_config.subnet_id,
                    &PoolReader::new(&pool),
                    replica_config.replica_version(),
                    &no_op_logger()
                ),
                Some(Status::Halting | Status::Halted)
            );

            let context = block.content.as_ref().context.clone();
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(context.certified_height);
            time_source.set_time(context.time).unwrap();

            let result = validator.check_block_validity(&PoolReader::new(&pool), &block);
            if is_valid {
                assert_matches!(result, Ok(()));
            } else {
                assert_matches!(
                    result,
                    Err(ValidationError::InvalidArtifact(
                        InvalidArtifactReason::UnexpectedPayloadWhileHalting
                    ))
                );
            }
        })
    }

    /// While halting, a data block at the start of a DKG interval, where a summary block is
    /// expected, must be rejected.
    #[test]
    fn test_data_block_at_dkg_start_height_is_rejected_while_halted() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                state_manager,
                mut pool,
                time_source,
                ..
            } = set_up_halted_subnet(pool_config);

            pool.advance_round_normal_operation_n(DKG_INTERVAL_LENGTH);
            let summary_proposal = pool.make_next_block();
            assert!(summary_proposal.content.as_ref().payload.is_summary());
            let block = with_empty_data_payload(summary_proposal, Height::new(0));

            let context = block.content.as_ref().context.clone();
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(context.certified_height);
            time_source.set_time(context.time).unwrap();

            assert_matches!(
                validator.check_block_validity(&PoolReader::new(&pool), &block),
                Err(ValidationError::InvalidArtifact(
                    InvalidArtifactReason::InvalidDkgPayload(
                        InvalidDkgPayloadReason::DkgDealingAtStartHeight(height)
                    )
                )) if height == block.height()
            );
        })
    }

    #[test]
    // Construct a proposal block with a non-notarized parent and make sure we're
    // not validating this block until the parent gets notarized.
    fn test_block_validation_without_notarized_parent() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let certified_height = Height::from(1);
            let ValidatorAndDependencies {
                validator,
                payload_builder,
                state_manager,
                registry_data_provider,
                registry,
                mut pool,
                time_source,
                replica_config,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();
            payload_builder
                .get_mut()
                .expect_validate_payload()
                .returning(|_, _, _, _| Ok(()));
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(certified_height);
            state_manager
                .get_mut()
                .expect_get_state_at()
                .return_const(Ok(ic_interfaces_state_manager::Labeled::new(
                    Height::new(0),
                    Arc::new(ic_test_utilities_state::get_initial_state(0, 0)),
                )));

            add_subnet_record(
                &registry_data_provider,
                11,
                replica_config.subnet_id,
                SubnetRecordBuilder::from(&[]).build(),
            );

            registry.update_to_latest_version();

            pool.insert_beacon_chain(&pool.make_next_beacon(), Height::from(3));

            let mut test_block = pool.make_next_block();
            test_block.signature.signer =
                pool.get_block_maker_by_rank(test_block.height(), Some(Rank(0)));
            test_block.content.as_mut().context.registry_version = RegistryVersion::from(11);
            test_block.content.as_mut().context.certified_height = Height::from(1);
            test_block.content.as_mut().rank = Rank(0);
            test_block.update_content();
            pool.insert_unvalidated(test_block.clone());
            // Forward time correctly
            time_source
                .set_time(test_block.content.as_mut().context.time)
                .unwrap();
            let valid_results = validator.on_state_change(&PoolReader::new(&pool));
            assert_block_valid(&valid_results, &test_block);
            pool.apply(valid_results);

            let rank = Rank(0);
            let mut next_block = pool.make_next_block_from_parent(test_block.as_ref(), rank);
            next_block.signature.signer =
                pool.get_block_maker_by_rank(next_block.height(), Some(rank));
            next_block.content.as_mut().context.registry_version = RegistryVersion::from(11);
            next_block.content.as_mut().context.certified_height = Height::from(1);
            next_block.content.as_mut().rank = rank;
            next_block.update_content();
            pool.insert_unvalidated(next_block.clone());
            // Forward time correctly
            time_source
                .set_time(next_block.content.as_mut().context.time)
                .unwrap();
            let results = validator.on_state_change(&PoolReader::new(&pool));
            assert!(results.is_empty());
            pool.notarize(&test_block);
            let results = validator.on_state_change(&PoolReader::new(&pool));
            assert_block_valid(&results, &next_block);
        });
    }

    #[test]
    // Construct a proposal block with a non-notarized parent and make sure we're
    // not validating this block until the parent gets notarized.
    fn test_block_validation_with_missing_past_payload() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let certified_height = Height::from(1);
            let ValidatorAndDependencies {
                validator,
                payload_builder,
                state_manager,
                mut pool,
                time_source,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();
            payload_builder
                .get_mut()
                .expect_validate_payload()
                .returning(|_, _, _, _| Ok(()));
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(certified_height);
            state_manager
                .get_mut()
                .expect_get_state_at()
                .return_const(Ok(ic_interfaces_state_manager::Labeled::new(
                    Height::new(0),
                    Arc::new(ic_test_utilities_state::get_initial_state(0, 0)),
                )));

            pool.advance_round_normal_operation_n(DKG_INTERVAL_LENGTH - 1);

            // Make block at height `DKG_INTERVAL_LENGTH`
            let next_proposal = pool.make_next_block();
            assert_eq!(next_proposal.height().get(), DKG_INTERVAL_LENGTH);
            // Make and insert beacon at height `DKG_INTERVAL_LENGTH`
            let next_beacon = pool.make_next_beacon();
            pool.insert_validated(next_beacon.clone());
            // Make and insert beacon at height `DKG_INTERVAL_LENGTH + 1`
            let summary_beacon = RandomBeacon::from_parent(&next_beacon);
            pool.insert_validated(summary_beacon.clone());
            // Make summary at height `DKG_INTERVAL_LENGTH + 1`
            let summary =
                pool.make_next_block_from_parent(next_proposal.content.get_value(), Rank(0));
            let cup = CatchUpPackage {
                content: CatchUpContent::new(
                    HashedBlock::new(
                        ic_types::crypto::crypto_hash,
                        summary.content.get_value().clone(),
                    ),
                    HashedRandomBeacon::new(ic_types::crypto::crypto_hash, summary_beacon.clone()),
                    CryptoHashOf::from(CryptoHash::for_test()),
                    None,
                ),
                signature: ThresholdSignature {
                    signer: summary_beacon.signature.signer.clone(),
                    signature: CombinedThresholdSigOf::new(CombinedThresholdSig(vec![])),
                },
            };

            // Insert the Summary before the next proposal
            pool.notarize(&summary);
            pool.insert_validated(summary);

            let test_block = pool.make_next_block();
            assert_eq!(test_block.height().get(), DKG_INTERVAL_LENGTH + 2);
            // Forward time correctly
            time_source
                .set_time(test_block.content.as_ref().context.time)
                .unwrap();

            // Validation should fail, since the payload at height `DKG_INTERVAL_LENGTH` is missing
            let result = validator.check_block_validity(&PoolReader::new(&pool), &test_block);
            assert_matches!(
                result,
                Err(ValidationError::ValidationFailed(
                    ValidationFailure::MissingPastPayloads,
                ))
            );

            // Insert the missing proposal at height `DKG_INTERVAL_LENGTH`, the payload should be validated as expected
            pool.insert_validated(next_proposal);
            let result = validator.check_block_validity(&PoolReader::new(&pool), &test_block);
            assert_matches!(result, Ok(()));

            // Insert the cup at height `DKG_INTERVAL_LENGTH + 1`, the payload validation should fail
            // Since payloads below the CUP are not returned
            pool.insert_validated(cup);
            let result = validator.check_block_validity(&PoolReader::new(&pool), &test_block);
            assert_matches!(
                result,
                Err(ValidationError::ValidationFailed(
                    ValidationFailure::MissingPastPayloads,
                ))
            );
        });
    }

    #[test]
    fn test_block_validation_with_registry_versions() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let certified_height = Height::from(1);
            let ValidatorAndDependencies {
                validator,
                payload_builder,
                state_manager,
                registry_data_provider,
                registry,
                mut pool,
                replica_config,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();
            payload_builder
                .get_mut()
                .expect_validate_payload()
                .returning(|_, _, _, _| Ok(()));
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(certified_height);

            add_subnet_record(
                &registry_data_provider,
                11,
                replica_config.subnet_id,
                SubnetRecordBuilder::from(&[]).build(),
            );

            add_subnet_record(
                &registry_data_provider,
                12,
                replica_config.subnet_id,
                SubnetRecordBuilder::from(&[]).build(),
            );

            registry.update_to_latest_version();

            let mut parent_block = make_next_block(&pool);
            parent_block.content.as_mut().context.registry_version = RegistryVersion::from(12);
            parent_block.content.as_mut().context.certified_height = Height::from(1);
            parent_block.update_content();
            pool.advance_round_with_block(&parent_block);

            // Construct a block with a higher registry version but lower certified height
            // (which will be considered invalid)
            let mut test_block = make_next_block(&pool);
            test_block.content.as_mut().context.registry_version = RegistryVersion::from(12);
            test_block.content.as_mut().context.certified_height = Height::from(0);
            test_block.update_content();

            pool.insert_unvalidated(test_block.clone());
            let results = validator.on_state_change(&PoolReader::new(&pool));
            assert_block_invalid(&results, &test_block);
            pool.apply(results);

            // Construct a block with a registry version that is higher than any we
            // currently recognize. This should yield an empty change set
            let mut test_block = make_next_block(&pool);
            test_block.content.as_mut().context.registry_version = RegistryVersion::from(2000);
            test_block.update_content();
            pool.insert_unvalidated(test_block);
            assert_eq!(validator.on_state_change(&PoolReader::new(&pool)), vec![]);
        })
    }

    fn make_next_block(pool: &TestConsensusPool) -> BlockProposal {
        let mut next_block = pool.make_next_block();
        next_block.signature.signer =
            pool.get_block_maker_by_rank(next_block.height(), Some(Rank(0)));
        next_block.content.as_mut().rank = Rank(0);
        next_block.update_content();
        next_block
    }

    /// The subnet IDs of the source and destination subnets in the subnet split tests below.
    const SOURCE_SUBNET_ID: SubnetId = SUBNET_1;
    const DESTINATION_SUBNET_ID: SubnetId = SUBNET_2;
    /// The registry version at which the subnet split is scheduled in the tests below.
    const SUBNET_SPLIT_REGISTRY_VERSION: RegistryVersion = RegistryVersion::new(3);

    /// Schedules a split of [`SOURCE_SUBNET_ID`] into itself and [`DESTINATION_SUBNET_ID`] at
    /// [`SUBNET_SPLIT_REGISTRY_VERSION`], by writing CUPs for each subnet in the registry.
    fn schedule_subnet_split(
        registry_data_provider: &Arc<ProtoRegistryDataProvider>,
        registry: &FakeRegistryClient,
    ) {
        let latest_version = registry.get_latest_version();
        for subnet_id in [SOURCE_SUBNET_ID, DESTINATION_SUBNET_ID] {
            let Some(nodes) = registry
                .get_node_ids_on_subnet(subnet_id, latest_version)
                .expect("Failed to get the subnet's nodes")
            else {
                continue;
            };
            let initial_dkg_transcript = |tag: NiDkgTag| {
                Some(InitialNiDkgTranscriptRecord::from(
                    dummy_transcript_for_tests_with_params(
                        nodes.clone(),
                        tag.clone(),
                        tag.threshold_for_subnet_of_size(nodes.len()) as u32,
                        SUBNET_SPLIT_REGISTRY_VERSION.get(),
                    ),
                ))
            };
            let cup_contents = CatchUpPackageContents {
                initial_ni_dkg_transcript_low_threshold: initial_dkg_transcript(
                    NiDkgTag::LowThreshold,
                ),
                initial_ni_dkg_transcript_high_threshold: initial_dkg_transcript(
                    NiDkgTag::HighThreshold,
                ),
                cup_type: Some(CupType::SubnetSplitting(SubnetSplittingArgsProto {
                    destination_subnet_id: Some(subnet_id_into_protobuf(DESTINATION_SUBNET_ID)),
                })),
                ..Default::default()
            };

            registry_data_provider
                .add(
                    &make_catch_up_package_contents_key(subnet_id),
                    SUBNET_SPLIT_REGISTRY_VERSION,
                    Some(cup_contents),
                )
                .expect("Failed to add the CUP contents");
        }
        registry.reload();
    }

    /// Until the summary block starting the split is reached, data blocks must keep their registry
    /// version frozen *below* the version at which the split is scheduled. A data block
    /// referencing the scheduled version, or anything above it, is invalid.
    #[rstest]
    #[case::below_the_scheduled_version(SUBNET_SPLIT_REGISTRY_VERSION.decrement())]
    #[case::at_the_scheduled_version(SUBNET_SPLIT_REGISTRY_VERSION)]
    #[case::above_the_scheduled_version(SUBNET_SPLIT_REGISTRY_VERSION.increment())]
    fn test_data_block_during_subnet_splitting(#[case] block_registry_version: RegistryVersion) {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let committee = (0..4).map(node_test_id).collect::<Vec<_>>();
            let ValidatorAndDependencies {
                validator,
                payload_builder,
                state_manager,
                registry_data_provider,
                registry,
                pool,
                time_source,
                ..
            } = ValidatorAndDependenciesBuilder::single_subnet(
                pool_config,
                SOURCE_SUBNET_ID,
                (1..=block_registry_version.get())
                    .map(|version| {
                        (
                            version,
                            SubnetRecordBuilder::from(&committee)
                                .with_dkg_interval_length(DKG_INTERVAL_LENGTH)
                                .build(),
                        )
                    })
                    .collect(),
            )
            .build();
            payload_builder
                .get_mut()
                .expect_validate_payload()
                .returning(|_, _, _, _| Ok(()));
            schedule_subnet_split(&registry_data_provider, &registry);

            let mut test_block = make_next_block(&pool);
            test_block.content.as_mut().context.registry_version = block_registry_version;
            test_block.update_content();
            assert!(
                !test_block.content.as_ref().payload.is_summary(),
                "expected a data block below the DKG boundary",
            );

            let context = test_block.content.as_ref().context.clone();
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(context.certified_height);
            time_source.set_time(context.time).unwrap();

            let result = validator.check_block_validity(&PoolReader::new(&pool), &test_block);
            if block_registry_version < SUBNET_SPLIT_REGISTRY_VERSION {
                assert_matches!(result, Ok(()));
            } else {
                assert_matches!(
                    result,
                    Err(ValidationError::InvalidArtifact(
                        InvalidArtifactReason::RegistryVersionNotFrozenDuringSubnetSplitting {
                            context_registry_version,
                            subnet_split_scheduled_at,
                        }
                    )) if context_registry_version == block_registry_version
                        && subnet_split_scheduled_at == SUBNET_SPLIT_REGISTRY_VERSION
                );
            }
        })
    }

    /// The summary block starting the split must reference *precisely* the registry version at
    /// which the split is scheduled. A summary block referencing a version below the scheduled
    /// version is valid, but one referencing a version above it is invalid.
    #[rstest]
    #[case::below_the_scheduled_version(SUBNET_SPLIT_REGISTRY_VERSION.decrement())]
    #[case::at_the_scheduled_version(SUBNET_SPLIT_REGISTRY_VERSION)]
    #[case::above_the_scheduled_version(SUBNET_SPLIT_REGISTRY_VERSION.increment())]
    fn test_summary_block_during_subnet_splitting(#[case] block_registry_version: RegistryVersion) {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let committee = (0..4).map(node_test_id).collect::<Vec<_>>();
            let ValidatorAndDependencies {
                validator,
                payload_builder,
                state_manager,
                registry_data_provider,
                registry,
                mut pool,
                time_source,
                ..
            } = ValidatorAndDependenciesBuilder::single_subnet(
                pool_config,
                SOURCE_SUBNET_ID,
                (1..=block_registry_version.get())
                    .map(|version| {
                        (
                            version,
                            SubnetRecordBuilder::from(&committee)
                                .with_dkg_interval_length(DKG_INTERVAL_LENGTH)
                                .build(),
                        )
                    })
                    .collect(),
            )
            .build();
            payload_builder
                .get_mut()
                .expect_validate_payload()
                .returning(|_, _, _, _| Ok(()));

            // Advance to the block right before the next summary height *before* scheduling the
            // split, so that all parents keep referencing the initial registry version and the
            // summary block below is the first one that could adopt the scheduled version.
            pool.advance_round_normal_operation_n(DKG_INTERVAL_LENGTH);

            if block_registry_version >= SUBNET_SPLIT_REGISTRY_VERSION {
                schedule_subnet_split(&registry_data_provider, &registry);
            }

            // The proposal picks up the latest registry version, and its payload is built for that
            // very version, so the only thing under test is the version itself.
            let summary_proposal = make_next_block(&pool);
            assert!(
                summary_proposal.content.as_ref().payload.is_summary(),
                "expected a summary block at the DKG boundary",
            );
            let context = summary_proposal.content.as_ref().context.clone();
            assert_eq!(
                context.registry_version, block_registry_version,
                "expected the summary block to reference the registry version under test",
            );
            // Sanity-check that the summary block's payload reflects the subnet splitting status
            // as it should be at the registry version under test.
            assert_eq!(
                summary_proposal
                    .content
                    .as_ref()
                    .payload
                    .as_ref()
                    .as_summary()
                    .dkg
                    .subnet_splitting_status(),
                if block_registry_version < SUBNET_SPLIT_REGISTRY_VERSION {
                    SubnetSplittingStatus::NotScheduled
                } else {
                    SubnetSplittingStatus::Scheduled(SplittingArgs {
                        source_subnet_id: SOURCE_SUBNET_ID,
                        destination_subnet_id: DESTINATION_SUBNET_ID,
                    })
                },
            );
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(context.certified_height);
            time_source.set_time(context.time).unwrap();

            if block_registry_version < SUBNET_SPLIT_REGISTRY_VERSION {
                schedule_subnet_split(&registry_data_provider, &registry);
            }

            let result = validator.check_block_validity(&PoolReader::new(&pool), &summary_proposal);
            if block_registry_version <= SUBNET_SPLIT_REGISTRY_VERSION {
                assert_matches!(result, Ok(()));
            } else {
                assert_matches!(
                    result,
                    Err(ValidationError::InvalidArtifact(
                        InvalidArtifactReason::WrongRegistryVersionAtSubnetSplittingSummary {
                            context_registry_version,
                            expected_registry_version,
                        }
                    )) if context_registry_version == context.registry_version
                        && expected_registry_version == SUBNET_SPLIT_REGISTRY_VERSION
                );
            }
        })
    }

    /// On top of the summary block starting the split (`Scheduled` status), the subnet is halting
    /// and the (empty) data blocks must keep the registry version frozen at *precisely* the
    /// version at which the split is scheduled, i.e. the version adopted by that summary block.
    /// Anything above it is invalid.
    #[rstest]
    #[case::at_the_scheduled_version(SUBNET_SPLIT_REGISTRY_VERSION)]
    #[case::above_the_scheduled_version(SUBNET_SPLIT_REGISTRY_VERSION.increment())]
    fn test_data_block_on_top_of_the_summary_block_starting_the_split(
        #[case] block_registry_version: RegistryVersion,
    ) {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let committee = (0..4).map(node_test_id).collect::<Vec<_>>();
            let ValidatorAndDependencies {
                validator,
                payload_builder,
                state_manager,
                registry_data_provider,
                registry,
                mut pool,
                time_source,
                replica_config,
                ..
            } = ValidatorAndDependenciesBuilder::single_subnet(
                pool_config,
                SOURCE_SUBNET_ID,
                (1..=SUBNET_SPLIT_REGISTRY_VERSION.get())
                    .map(|version| {
                        (
                            version,
                            SubnetRecordBuilder::from(&committee)
                                .with_dkg_interval_length(DKG_INTERVAL_LENGTH)
                                .build(),
                        )
                    })
                    .collect(),
            )
            .build();
            payload_builder
                .get_mut()
                .expect_validate_payload()
                .returning(|_, _, _, _| Ok(()));
            schedule_subnet_split(&registry_data_provider, &registry);

            // Advance past the summary block starting the split. It adopts
            // `SUBNET_SPLIT_REGISTRY_VERSION` (the latest version) and gets `Scheduled` status.
            pool.advance_round_normal_operation_n(DKG_INTERVAL_LENGTH + 1);
            let scheduled_summary_block =
                PoolReader::new(&pool).get_highest_finalized_summary_block();
            assert_eq!(
                scheduled_summary_block
                    .payload
                    .as_ref()
                    .as_summary()
                    .dkg
                    .subnet_splitting_status(),
                SubnetSplittingStatus::Scheduled(SplittingArgs {
                    source_subnet_id: SOURCE_SUBNET_ID,
                    destination_subnet_id: DESTINATION_SUBNET_ID,
                }),
            );
            assert_eq!(
                scheduled_summary_block.context.registry_version,
                SUBNET_SPLIT_REGISTRY_VERSION,
            );

            // Make a version above the scheduled one available locally, so that the invalid case
            // below is rejected because the registry version is not frozen, and not simply because
            // the version is not available locally.
            add_subnet_record(
                &registry_data_provider,
                SUBNET_SPLIT_REGISTRY_VERSION.increment().get(),
                replica_config.subnet_id,
                SubnetRecordBuilder::from(&committee)
                    .with_dkg_interval_length(DKG_INTERVAL_LENGTH)
                    .build(),
            );
            registry.reload();

            let mut test_block = make_next_block(&pool);
            test_block.content.as_mut().context.registry_version = block_registry_version;
            test_block.update_content();
            assert_eq!(
                test_block.content.as_ref().payload.as_ref(),
                &BlockPayload::Data(DataPayload::new_empty(scheduled_summary_block.height)),
                "expected an empty data block on top of the summary block starting the split",
            );

            // Sanity check: the subnet is indeed halting/halted at this height.
            assert_matches!(
                status::get_status(
                    test_block.height(),
                    &scheduled_summary_block,
                    registry.as_ref(),
                    replica_config.subnet_id,
                    &PoolReader::new(&pool),
                    replica_config.replica_version(),
                    &no_op_logger(),
                ),
                Some(Status::Halting | Status::Halted)
            );

            let context = test_block.content.as_ref().context.clone();
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(context.certified_height);
            time_source.set_time(context.time).unwrap();

            let result = validator.check_block_validity(&PoolReader::new(&pool), &test_block);
            if block_registry_version == SUBNET_SPLIT_REGISTRY_VERSION {
                assert_matches!(result, Ok(()));
            } else {
                assert_matches!(
                    result,
                    Err(ValidationError::InvalidArtifact(
                        InvalidArtifactReason::RegistryVersionNotFrozenDuringSubnetSplitting {
                            context_registry_version,
                            subnet_split_scheduled_at,
                        }
                    )) if context_registry_version == block_registry_version
                        && subnet_split_scheduled_at == SUBNET_SPLIT_REGISTRY_VERSION
                );
            }
        })
    }

    /// When the subnet splitting status cannot be determined, block validation must fail with a
    /// [`ValidationFailure::SubnetSplittingStatusError`].
    #[test]
    fn test_block_validation_when_subnet_splitting_status_is_unavailable() {
        /// The registry version at which the subnet splitting status cannot be determined.
        const UNREADABLE_REGISTRY_VERSION: RegistryVersion = RegistryVersion::new(2);

        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                payload_builder,
                state_manager,
                registry_data_provider,
                registry,
                pool,
                time_source,
                replica_config,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();
            payload_builder
                .get_mut()
                .expect_validate_payload()
                .returning(|_, _, _, _| Ok(()));

            // Delete the subnet's CUP contents record at `UNREADABLE_REGISTRY_VERSION`, so that the
            // subnet splitting status can no longer be determined at that version.
            registry_data_provider
                .add::<CatchUpPackageContents>(
                    &make_catch_up_package_contents_key(replica_config.subnet_id),
                    UNREADABLE_REGISTRY_VERSION,
                    None,
                )
                .expect("Failed to delete the CUP contents");
            registry.update_to_latest_version();

            let test_block = make_next_block(&pool);
            let context = test_block.content.as_ref().context.clone();
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(context.certified_height);
            time_source.set_time(context.time).unwrap();

            let result = validator.check_block_validity(&PoolReader::new(&pool), &test_block);
            assert_matches!(
                result,
                Err(ValidationError::ValidationFailed(
                    ValidationFailure::SubnetSplittingStatusError(
                        subnet_splitting::StatusError::CatchUpContentsMissingInRegistry(version)
                    )
                )) if version == UNREADABLE_REGISTRY_VERSION
            );
        })
    }

    #[test]
    #[allow(clippy::cognitive_complexity)]
    fn test_certified_height_change() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                payload_builder,
                state_manager,
                mut pool,
                time_source,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();

            payload_builder
                .get_mut()
                .expect_validate_payload()
                .returning(|_, _, _, _| Ok(()));
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .times(1)
                .return_const(Height::from(0)); // return 0 when called first time
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .times(1)
                .return_const(Height::from(1)); // return 1 when called second time

            // Construct a finalized chain of blocks
            let prior_height = Height::from(5);
            pool.insert_beacon_chain(&pool.make_next_beacon(), prior_height);
            let block_chain = pool.insert_block_chain(prior_height);
            pool.finalize(&block_chain[3]);
            pool.notarize(&block_chain[4]);

            // Construct a block with certified height 1 (which can't yet be verified
            // because state_manager will return certified height 0 the first time,
            // indicating that the replicated state at height 1 is not certified
            // yet).
            let mut test_block = make_next_block(&pool);
            test_block.content.as_mut().context.certified_height = Height::from(1);
            test_block.update_content();
            pool.insert_unvalidated(test_block.clone());
            let results = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(results, Mutations::new());

            // Try validate again, it should succeed, because certified_height has caught up
            // Make sure to set the correct time for validation
            time_source
                .set_time(test_block.content.as_mut().context.time)
                .unwrap();
            let results = validator.on_state_change(&PoolReader::new(&pool));
            match results.first() {
                Some(ChangeAction::MoveToValidated(ConsensusMessage::BlockProposal(proposal))) => {
                    assert_eq!(proposal, &test_block);
                }
                other => panic!("unexpected action: {other:?}"),
            }
        })
    }

    #[test]
    fn test_block_context_time() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                payload_builder,
                state_manager,
                mut pool,
                time_source,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();

            payload_builder
                .get_mut()
                .expect_validate_payload()
                .returning(|_, _, _, _| Ok(()));
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(Height::from(0));

            // Construct a finalized chain of blocks
            let prior_height = Height::from(5);
            pool.insert_beacon_chain(&pool.make_next_beacon(), prior_height);
            let block_chain = pool.insert_block_chain(prior_height);
            pool.finalize(&block_chain[3]);
            pool.notarize(&block_chain[4]);

            // We construct a block with a time greater than the current consensus time.
            // It should not be validated yet.
            let mut test_block = make_next_block(&pool);
            let block_time = test_block.content.as_mut().context.time;
            test_block.update_content();
            pool.insert_unvalidated(test_block.clone());
            let results = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(results, Mutations::new());

            // when we advance the time, it should be validated
            time_source.set_time(block_time).unwrap();
            let results = validator.on_state_change(&PoolReader::new(&pool));
            match results.first() {
                Some(ChangeAction::MoveToValidated(ConsensusMessage::BlockProposal(proposal))) => {
                    assert_eq!(proposal, &test_block);
                }
                _ => panic!(),
            }

            // after we finalize a block with time `block_time`, the validator should reject
            // a child block with a smaller time
            pool.apply(results);
            pool.notarize(&test_block);
            pool.finalize(&test_block);
            pool.insert_validated(pool.make_next_beacon());

            let mut test_block = make_next_block(&pool);
            test_block.content.as_mut().context.time =
                block_time.checked_sub(Duration::from_nanos(1)).unwrap();
            test_block.update_content();
            pool.insert_unvalidated(test_block.clone());
            let results = validator.on_state_change(&PoolReader::new(&pool));
            match results.first() {
                Some(ChangeAction::HandleInvalid(ConsensusMessage::BlockProposal(proposal), _)) => {
                    assert_eq!(proposal, &test_block);
                }
                _ => panic!(),
            }
        })
    }

    #[test]
    fn test_notarization_requires_at_least_threshold_signatures() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                mut pool,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();
            let block = pool.make_next_block();
            pool.insert_validated(block.clone());

            let share = NotarizationShare::fake(block.as_ref(), block.signature.signer);
            let mut notarization = Notarization::fake(share.content);
            notarization.signature.signers = vec![];

            pool.insert_unvalidated(notarization.clone());

            // The notarization should be marked invalid
            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_changeset_matches_pattern!(
                changeset,
                ChangeAction::HandleInvalid(ConsensusMessage::Notarization(_), _)
            );
            pool.remove_unvalidated(notarization.clone());

            // create a fake notarization that has one signer repeated, which should be
            // marked as invalid
            notarization.signature.signers =
                vec![node_test_id(1), node_test_id(1), node_test_id(1)];
            pool.insert_unvalidated(notarization.clone());
            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_changeset_matches_pattern!(
                changeset,
                ChangeAction::HandleInvalid(ConsensusMessage::Notarization(_), _)
            );

            pool.remove_unvalidated(notarization.clone());

            notarization.signature.signers =
                vec![node_test_id(1), node_test_id(2), node_test_id(3)];
            pool.insert_unvalidated(notarization);

            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_changeset_matches_pattern!(
                changeset,
                ChangeAction::MoveToValidated(ConsensusMessage::Notarization(_))
            );
        })
    }

    #[test]
    fn test_notarization_deduped_by_content() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            // Setup validator dependencies.
            let ValidatorAndDependencies {
                validator,
                mut pool,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();

            let block = pool.make_next_block();
            pool.insert_validated(block.clone());

            // Insert two Notarizations for `block` in the unvalidated pool.
            let share = NotarizationShare::fake(block.as_ref(), block.signature.signer);
            let mut notarization_0 = Notarization::fake(share.content);
            notarization_0.signature.signers =
                vec![node_test_id(1), node_test_id(2), node_test_id(3)];
            let notarization_1 = Signed {
                content: notarization_0.content.clone(),
                signature: MultiSignature {
                    signers: vec![node_test_id(1), node_test_id(2), node_test_id(0)],
                    signature: CombinedMultiSigOf::new(CombinedMultiSig(vec![])),
                },
            };
            assert!(notarization_0 != notarization_1);
            pool.insert_unvalidated(notarization_0);
            pool.insert_unvalidated(notarization_1);

            // Only one notarization is emitted in the Mutations.
            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(changeset.len(), 1);
            assert_matches!(
                changeset[0],
                ChangeAction::MoveToValidated(ConsensusMessage::Notarization(_))
            );
            pool.apply(changeset);

            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(changeset.len(), 1);
            assert_matches!(
                changeset[0],
                ChangeAction::RemoveFromUnvalidated(ConsensusMessage::Notarization(_))
            );
            pool.apply(changeset);

            // Finally, changeset should be empty.
            assert!(
                validator
                    .on_state_change(&PoolReader::new(&pool))
                    .is_empty()
            );
        })
    }

    #[test]
    fn test_finalization_deduped_by_content() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            // Setup validator dependencies.
            let ValidatorAndDependencies {
                validator,
                mut pool,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();

            let block = pool.make_next_block();
            pool.insert_validated(block.clone());
            pool.notarize(&block);

            // Insert two Finalization for `block` in the unvalidated pool.
            let share = FinalizationShare::fake(block.as_ref(), block.signature.signer);
            let mut finalization_0 = Finalization::fake(share.content);
            finalization_0.signature.signers =
                vec![node_test_id(1), node_test_id(2), node_test_id(3)];
            let finalization_1 = Signed {
                content: finalization_0.content.clone(),
                signature: MultiSignature {
                    signers: vec![node_test_id(1), node_test_id(2), node_test_id(0)],
                    signature: CombinedMultiSigOf::new(CombinedMultiSig(vec![])),
                },
            };
            assert!(finalization_0 != finalization_1);
            pool.insert_unvalidated(finalization_0);
            pool.insert_unvalidated(finalization_1);

            // Only one finalization is emitted in the Mutations.
            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_matches!(
                changeset[0],
                ChangeAction::MoveToValidated(ConsensusMessage::Finalization(_))
            );
            assert_eq!(changeset.len(), 1);
            pool.apply(changeset);

            // Next run does not consider the extra Finalization.
            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(changeset.len(), 0);
        })
    }

    #[test]
    fn test_maybe_hold_back_cup() {
        const DKG_INTERVAL_LENGTH: u64 = 59;
        const CUP_HEIGHT: u64 = DKG_INTERVAL_LENGTH + 1;

        #[derive(Debug)]
        enum Decision {
            Validate,
            HoldBack,
        }

        struct TestCase {
            state_height: u64,
            finalized_height: u64,
            expected_decision: Decision,
        }

        let test_cases = [
            // State height reached the CUP height (always validate)
            TestCase {
                state_height: CUP_HEIGHT,
                finalized_height: CUP_HEIGHT,
                expected_decision: Decision::Validate,
            },
            TestCase {
                state_height: CUP_HEIGHT,
                finalized_height: CUP_HEIGHT - 1,
                expected_decision: Decision::Validate,
            },
            TestCase {
                state_height: CUP_HEIGHT,
                finalized_height: CUP_HEIGHT - MINIMUM_CHAIN_LENGTH,
                expected_decision: Decision::Validate,
            },
            TestCase {
                state_height: CUP_HEIGHT,
                finalized_height: CUP_HEIGHT - MINIMUM_CHAIN_LENGTH - 1,
                expected_decision: Decision::Validate,
            },
            // State height is one block behind the CUP height and finalized height
            // reached the minimum chain length (hold back)
            TestCase {
                state_height: CUP_HEIGHT - 1,
                finalized_height: CUP_HEIGHT,
                expected_decision: Decision::HoldBack,
            },
            TestCase {
                state_height: CUP_HEIGHT - 1,
                finalized_height: CUP_HEIGHT - 1,
                expected_decision: Decision::HoldBack,
            },
            TestCase {
                state_height: CUP_HEIGHT - 1,
                finalized_height: CUP_HEIGHT - MINIMUM_CHAIN_LENGTH,
                expected_decision: Decision::HoldBack,
            },
            // Finalized height did not reach the minimum chain length (validate)
            TestCase {
                state_height: CUP_HEIGHT - 1,
                finalized_height: CUP_HEIGHT - MINIMUM_CHAIN_LENGTH - 1,
                expected_decision: Decision::Validate,
            },
            // State height is within the last quarter of the DKG interval and finalized height
            // reached the minimum chain length (hold back)
            TestCase {
                state_height: CUP_HEIGHT - DKG_INTERVAL_LENGTH / 4 + 1,
                finalized_height: CUP_HEIGHT,
                expected_decision: Decision::HoldBack,
            },
            TestCase {
                state_height: CUP_HEIGHT - DKG_INTERVAL_LENGTH / 4 + 1,
                finalized_height: CUP_HEIGHT - 1,
                expected_decision: Decision::HoldBack,
            },
            TestCase {
                state_height: CUP_HEIGHT - DKG_INTERVAL_LENGTH / 4 + 1,
                finalized_height: CUP_HEIGHT - MINIMUM_CHAIN_LENGTH,
                expected_decision: Decision::HoldBack,
            },
            // Finalized height did not reach the minimum chain length (validate)
            TestCase {
                state_height: CUP_HEIGHT - DKG_INTERVAL_LENGTH / 4 + 1,
                finalized_height: CUP_HEIGHT - MINIMUM_CHAIN_LENGTH - 1,
                expected_decision: Decision::Validate,
            },
            // State height is outside the last quarter of the DKG interval (always validate)
            TestCase {
                state_height: CUP_HEIGHT - DKG_INTERVAL_LENGTH / 4,
                finalized_height: CUP_HEIGHT,
                expected_decision: Decision::Validate,
            },
            TestCase {
                state_height: CUP_HEIGHT - DKG_INTERVAL_LENGTH / 4,
                finalized_height: CUP_HEIGHT - 1,
                expected_decision: Decision::Validate,
            },
            TestCase {
                state_height: CUP_HEIGHT - DKG_INTERVAL_LENGTH / 4,
                finalized_height: CUP_HEIGHT - MINIMUM_CHAIN_LENGTH,
                expected_decision: Decision::Validate,
            },
            TestCase {
                state_height: CUP_HEIGHT - DKG_INTERVAL_LENGTH / 4,
                finalized_height: CUP_HEIGHT - MINIMUM_CHAIN_LENGTH - 1,
                expected_decision: Decision::Validate,
            },
        ];

        for test_case in test_cases {
            println!(
                "state_height: {}, finalized_height: {}, decision: {:?}",
                test_case.state_height, test_case.finalized_height, test_case.expected_decision
            );
            test_validate_catch_up_package_with_height_60(
                /*state_height=*/ Height::new(test_case.state_height),
                /*finalized_height=*/ Height::new(test_case.finalized_height),
                /*held_back_duration*/ Duration::from_secs(0),
                matches!(test_case.expected_decision, Decision::Validate),
            );

            // The CUP should always be validated if it was held back for too long
            test_validate_catch_up_package_with_height_60(
                /*state_height=*/ Height::new(test_case.state_height),
                /*finalized_height=*/ Height::new(test_case.finalized_height),
                /*held_back_duration*/ CATCH_UP_HOLD_OFF_TIME + Duration::from_secs(1),
                /*expected_to_validate=*/ true,
            );
        }
    }

    /// Tests whether we can validate a CUP at height `60`.
    fn test_validate_catch_up_package_with_height_60(
        state_height: Height,
        finalized_height: Height,
        // How long has the CUP been in the pool
        held_back_duration: Duration,
        expected_to_validate: bool,
    ) {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let cup_height = Height::from(60);
            // Setup validator dependencies.
            let ValidatorAndDependencies {
                validator,
                state_manager,
                mut pool,
                time_source,
                replica_config,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4)
                .with_dkg_interval_length(cup_height.get() - 1)
                .build();

            pool.advance_round_normal_operation_no_cup_n(finalized_height.get());

            let fake_block = Block::new(
                CryptoHashOf::from(CryptoHash::for_test()),
                Payload::new(
                    ic_types::crypto::crypto_hash,
                    BlockPayload::Summary(SummaryPayload::fake()),
                ),
                cup_height,
                Rank(0),
                ValidationContext {
                    registry_version: RegistryVersion::from(99),
                    certified_height: Height::from(42),
                    time: ic_types::time::UNIX_EPOCH,
                },
                replica_config.replica_version().clone(),
            );
            let fake_beacon = RandomBeacon::fake(RandomBeaconContent {
                version: replica_config.replica_version().clone(),
                height: cup_height,
                parent: CryptoHashOf::from(CryptoHash::for_test()),
            });
            let pool_reader = PoolReader::new(&pool);

            let block = pool_reader
                .get_finalized_block(cup_height)
                .unwrap_or(fake_block);
            let beacon = pool_reader
                .get_random_beacon(cup_height)
                .unwrap_or(fake_beacon);
            let catch_up_package = fake_catch_up_package(CatchUpContent::new(
                HashedBlock::new(ic_types::crypto::crypto_hash, block),
                HashedRandomBeacon::new(ic_types::crypto::crypto_hash, beacon),
                CryptoHashOf::from(CryptoHash::for_test()),
                None,
            ));
            pool.insert_unvalidated(catch_up_package.clone());

            state_manager
                .get_mut()
                .expect_get_state_hash_at()
                .return_const(Ok(CryptoHashOfState::from(CryptoHash::for_test())));
            state_manager
                .get_mut()
                .expect_latest_state_height()
                .return_const(state_height);

            time_source.advance_time(held_back_duration);

            let mut changeset = validator.on_state_change(&PoolReader::new(&pool));
            if expected_to_validate {
                assert_eq!(changeset.len(), 1);
                assert_eq!(
                    changeset.pop(),
                    Some(ChangeAction::MoveToValidated(
                        ConsensusMessage::CatchUpPackage(catch_up_package)
                    ))
                );
            } else {
                assert_eq!(changeset.len(), 0);
            }
        })
    }

    #[test]
    fn test_should_not_validate_catch_up_package_when_wrong_version() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            // Setup validator dependencies.
            let ValidatorAndDependencies {
                validator,
                state_manager,
                mut pool,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();

            pool.advance_round_normal_operation_n(DKG_INTERVAL_LENGTH);
            // Create, notarize, and finalize a block at the CUP height, but don't create a CUP.
            pool.prepare_round().dont_add_catch_up_package().advance();

            let finalization = pool.validated().finalization().get_highest().unwrap();
            let mut catch_up_package = pool.make_catch_up_package(finalization.height());
            catch_up_package.content.version = ReplicaVersion::from_str("old_version").unwrap();
            pool.insert_unvalidated(catch_up_package.clone());

            state_manager
                .get_mut()
                .expect_get_state_hash_at()
                .return_const(Ok(CryptoHashOfState::from(CryptoHash::for_test())));
            state_manager
                .get_mut()
                .expect_latest_state_height()
                .return_const(Height::new(1));

            let mut changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(changeset.len(), 1);

            assert_eq!(
                changeset.pop(),
                Some(ChangeAction::RemoveFromUnvalidated(
                    ConsensusMessage::CatchUpPackage(catch_up_package)
                ))
            );
        })
    }

    /// A CUP whose signer is not the high-threshold DKG id of its DKG summary must be handled as
    /// invalid, even if the signature itself verifies (the fake crypto accepts every signature).
    #[test]
    fn test_should_not_validate_catch_up_package_with_inappropriate_signer() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                state_manager,
                mut pool,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();

            pool.advance_round_normal_operation_n(DKG_INTERVAL_LENGTH);
            // Create, notarize, and finalize a block at the CUP height, but don't create a CUP.
            pool.prepare_round().dont_add_catch_up_package().advance();

            let finalization = pool.validated().finalization().get_highest().unwrap();
            let mut catch_up_package = pool.make_catch_up_package(finalization.height());
            catch_up_package.signature.signer.dealer_subnet = subnet_test_id(1337);
            assert!(catch_up_package.check_integrity());
            pool.insert_unvalidated(catch_up_package);

            state_manager
                .get_mut()
                .expect_latest_state_height()
                .return_const(Height::new(1));

            let changeset = validator.validate_catch_up_packages(&PoolReader::new(&pool));
            assert_eq!(changeset.len(), 1);
            assert_matches!(
                &changeset[0],
                ChangeAction::HandleInvalid(ConsensusMessage::CatchUpPackage(_), reason)
                    if reason.contains("InappropriateDkgId")
            );
        })
    }

    /// Tests the check that a CUP is only validated if its params (height, registry
    /// version) are strictly higher than the params of the highest CUP we already have.
    ///
    /// The subnet starts at registry version 1, so the params of the highest CUP we have
    /// (the genesis CUP) are (height 0, registry version 1). The unvalidated CUP is
    /// inserted at a higher height, so the outcome depends on the registry version
    /// recorded in its DKG summary: a lower registry version makes the params
    /// incomparable, i.e. not "higher" in the sense of `CatchUpPackageParam`, and the
    /// CUP must be handled as invalid; an equal or higher registry version makes the
    /// params strictly higher and the CUP validates.
    #[rstest]
    #[case::lower_registry_version(RegistryVersion::from(0), false)]
    #[case::equal_registry_version(RegistryVersion::from(1), true)]
    #[case::higher_registry_version(RegistryVersion::from(2), true)]
    fn test_catch_up_package_param_must_be_strictly_increasing(
        #[case] registry_version: RegistryVersion,
        #[case] expect_valid: bool,
    ) {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                state_manager,
                mut pool,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();

            pool.advance_round_normal_operation_n(DKG_INTERVAL_LENGTH);
            // Create, notarize, and finalize a block at the CUP height, but don't create a CUP.
            pool.prepare_round().dont_add_catch_up_package().advance();

            let finalization = pool.validated().finalization().get_highest().unwrap();
            let mut catch_up_package = pool.make_catch_up_package(finalization.height());
            let mut block = catch_up_package.content.block.as_ref().clone();
            let mut payload = block.payload.as_ref().clone();
            match payload {
                BlockPayload::Summary(ref mut summary) => {
                    summary.dkg.registry_version = registry_version
                }
                BlockPayload::Data(_) => panic!("A CatchUpPackage should contain a summary block"),
            }
            block.payload = Payload::new(ic_types::crypto::crypto_hash, payload);
            catch_up_package.content.block = HashedBlock::new(ic_types::crypto::crypto_hash, block);
            assert!(catch_up_package.check_integrity());
            pool.insert_unvalidated(catch_up_package);

            state_manager
                .get_mut()
                .expect_latest_state_height()
                .return_const(Height::new(1));

            let changeset = validator.validate_catch_up_packages(&PoolReader::new(&pool));
            assert_eq!(changeset.len(), 1);
            if expect_valid {
                assert_matches!(
                    &changeset[0],
                    ChangeAction::MoveToValidated(ConsensusMessage::CatchUpPackage(_))
                );
            } else {
                assert_matches!(
                    &changeset[0],
                    ChangeAction::HandleInvalid(ConsensusMessage::CatchUpPackage(_), reason)
                        if reason.contains("CatchUpPackageParamNotStrictlyIncreasing")
                );
            }
        })
    }

    #[test]
    fn test_out_of_sync_validation() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                payload_builder,
                state_manager,
                registry,
                mut pool,
                time_source,
                replica_config,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();

            payload_builder
                .get_mut()
                .expect_validate_payload()
                .returning(|_, _, _, _| Ok(()));
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(Height::from(0));

            // Insert a chain of blocks, and for each round set the time_source during
            // insertion equal to the block proposal's timestamp.
            let mut current = pool.make_next_block();
            let mut current_beacon = pool.make_next_beacon();
            for _ in 0..5 {
                // Set local time to the block proposal timestamp
                time_source
                    .set_time(current.content.get_value().context.time)
                    .unwrap();
                pool.insert_validated(current.clone());
                pool.insert_validated(current_beacon.clone());
                pool.notarize(&current);
                pool.finalize(&current);
                current = pool.make_next_block_from_parent(current.as_ref(), Rank(0));
                current_beacon = RandomBeacon::from_parent(&current_beacon);
            }

            // The current time is the time at which we inserted, notarized and finalized
            // the current tip of the chain (i.e. the parent of test_block).
            let parent_time = time_source.get_relative_time();
            let parent = pool.latest_notarized_blocks().next().unwrap();
            let mut test_block = make_next_block(&pool);
            let rank = Rank(1);
            let pool_reader = PoolReader::new(&pool);
            let delay = get_block_maker_delay(
                &no_op_logger(),
                registry.as_ref(),
                replica_config.subnet_id,
                &pool_reader,
                parent.clone(),
                pool_reader.registry_version(test_block.height()).unwrap(),
                rank,
                /*metrics=*/ None,
            );
            test_block.content.as_mut().rank = rank;
            test_block.content.as_mut().context.time += delay;
            test_block.signature.signer =
                pool.get_block_maker_by_rank(test_block.height(), Some(rank));
            test_block.update_content();
            let proposal_time = test_block.content.get_value().context.time;
            pool.insert_unvalidated(test_block.clone());

            // Sanity check: monotonic increment
            assert!(proposal_time > parent_time);

            // Our local time has not changed. We can't validate.
            let results = validator.on_state_change(&PoolReader::new(&pool));
            assert!(results.is_empty());

            // Now, assume our node goes out of sync. The clock stalls. We can only
            // advance the monotonic time.
            // According to the rules of out-of-sync validation, we need to advance
            // the time by x, so that `parent + x >= proposal`. Then the proposal is
            // allowed to be validated.
            let diff = proposal_time.saturating_duration_since(parent_time);
            time_source.advance_only_monotonic(diff);

            // Sanity check: our local time is still unchanged.
            assert_eq!(parent_time, time_source.get_relative_time());

            let results = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(
                results.first(),
                Some(&ChangeAction::MoveToValidated(
                    ConsensusMessage::BlockProposal(test_block.clone())
                )),
            );

            pool.apply(results);
            pool.notarize(&test_block);
            pool.finalize(&test_block);
            pool.insert_validated(pool.make_next_beacon());

            // Continue stalling the clock, and validate a rank > 0 block.
            let mut test_block = make_next_block(&pool);
            let rank = Rank(1);
            let pool_reader = PoolReader::new(&pool);
            let delay = get_block_maker_delay(
                &no_op_logger(),
                registry.as_ref(),
                replica_config.subnet_id,
                &pool_reader,
                parent.clone(),
                pool_reader.registry_version(test_block.height()).unwrap(),
                rank,
                /*metrics=*/ None,
            );
            test_block.content.as_mut().rank = rank;
            test_block.content.as_mut().context.time += delay;
            test_block.signature.signer =
                pool.get_block_maker_by_rank(test_block.height(), Some(rank));
            test_block.update_content();
            let proposal_time = test_block.content.get_value().context.time;
            pool.insert_unvalidated(test_block.clone());

            let diff = proposal_time.saturating_duration_since(parent_time);
            time_source.advance_only_monotonic(diff);

            // Sanity check: our local time is still unchanged.
            assert_eq!(parent_time, time_source.get_relative_time());

            let results = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(
                results.first(),
                Some(&ChangeAction::MoveToValidated(
                    ConsensusMessage::BlockProposal(test_block)
                )),
            );
        })
    }

    #[test]
    fn test_block_validated_through_notarization() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                payload_builder,
                state_manager,
                mut pool,
                replica_config,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();
            pool.advance_round_normal_operation();

            payload_builder
                .get_mut()
                .expect_validate_payload()
                .returning(|_, _, _, _| {
                    Err(ValidationError::ValidationFailed(
                        PayloadValidationFailure::XNetPayloadValidationFailed(
                            XNetPayloadValidationFailure::StateNotCommittedYet(Height::from(0)),
                        ),
                    ))
                });
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(Height::from(0));

            // First ensure that we require the parent block
            pool.insert_validated(pool.make_next_beacon());
            let parent_block = pool.make_next_block();
            let rank = Rank(0);
            let mut block = pool.make_next_block_from_parent(parent_block.as_ref(), rank);
            block.signature.signer = pool.get_block_maker_by_rank(block.height(), Some(rank));

            block.update_content();
            let content = NotarizationContent::new(
                block.height(),
                ic_types::crypto::crypto_hash(block.as_ref()),
                replica_config.replica_version().clone(),
            );
            let mut notarization = Notarization::fake(content);
            notarization.signature.signers =
                vec![node_test_id(1), node_test_id(2), node_test_id(3)];
            pool.insert_unvalidated(notarization.clone());
            pool.insert_unvalidated(block.clone());

            // This should be empty because the parent block is not yet validated
            assert_eq!(validator.on_state_change(&PoolReader::new(&pool)), vec![]);
            pool.insert_validated(parent_block.clone());

            // This should still be empty because the parent is not notarized
            assert_eq!(validator.on_state_change(&PoolReader::new(&pool)), vec![]);
            pool.notarize(&parent_block);

            let changeset = validator.on_state_change(&PoolReader::new(&pool));

            assert_eq!(
                changeset,
                vec![
                    ChangeAction::MoveToValidated(notarization.into_message()),
                    ChangeAction::MoveToValidated(block.into_message())
                ]
            );
            pool.apply(changeset);
        })
    }

    /// Returns a consensus pool, validator, and a valid equivocation proof.
    fn setup_equivocation_proof_test(
        pool_config: ArtifactPoolConfig,
    ) -> (TestConsensusPool, Validator, EquivocationProof) {
        let ValidatorAndDependencies {
            validator,
            mut pool,
            replica_config,
            ..
        } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();

        pool.advance_round_normal_operation();
        pool.insert_validated(pool.make_next_beacon());

        let original = pool.make_next_block();
        let mut block = original.clone();
        let correct_signer = pool.get_block_maker_by_rank(block.height(), Some(Rank(0)));

        // Create two different blocks from the same block maker
        let ingress = IngressPayload::from(vec![
            SignedIngressBuilder::new()
                .method_payload(vec![0; 64])
                .nonce(0)
                .expiry_time(Time::from_nanos_since_unix_epoch(0))
                .build(),
        ]);
        block.content.as_mut().payload = Payload::new(
            ic_types::crypto::crypto_hash,
            BlockPayload::Data(DataPayload {
                batch: BatchPayload {
                    ingress,
                    ..BatchPayload::default()
                },
                dkg: DkgDataPayload::new_empty(Height::new(0)),
                idkg: None,
            }),
        );
        block.signature.signer = correct_signer;
        block.update_content();
        let first = block.clone();
        block = with_empty_data_payload(block, Height::new(0));
        let second = block.clone();

        (
            pool,
            validator,
            EquivocationProof {
                signer: correct_signer,
                version: block.content.as_ref().version.clone(),
                height: Height::new(2),
                subnet_id: replica_config.subnet_id,
                hash1: first.content.get_hash().clone(),
                signature1: BasicSigOf::new(BasicSig(vec![])),
                hash2: second.content.get_hash().clone(),
                signature2: BasicSigOf::new(BasicSig(vec![])),
            },
        )
    }

    #[test]
    fn test_equivocation_invalid_for_identical_hashes() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let (mut pool, validator, mut proof) = setup_equivocation_proof_test(pool_config);
            // Invalidate proof with identical hashes
            proof.hash2 = proof.hash1.clone();
            pool.insert_unvalidated(proof.clone());
            assert_matches!(
                &validator.on_state_change(&PoolReader::new(&pool))[..],
                [ChangeAction::HandleInvalid(
                    ConsensusMessage::EquivocationProof(_),
                    reason
                )] if reason.contains("both block hashes in the equivocation proof are identical")
            );
        });
    }

    #[test]
    fn test_equivocation_invalid_for_wrong_subnet_id() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let (mut pool, validator, mut proof) = setup_equivocation_proof_test(pool_config);
            // Invalidate proof with incorrect subnet ID
            proof.subnet_id = subnet_test_id(1337);
            pool.insert_unvalidated(proof.clone());
            assert_matches!(
                &validator.on_state_change(&PoolReader::new(&pool))[..],
                [ChangeAction::HandleInvalid(
                    ConsensusMessage::EquivocationProof(_),
                    reason
                )] if reason.contains("equivocation proof has different subnet id")
            );
        });
    }

    #[test]
    fn test_equivocation_invalid_for_signer_not_in_subnet() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let (mut pool, validator, mut proof) = setup_equivocation_proof_test(pool_config);
            // Don't validate if signer is not part of subnet
            proof.signer = node_test_id(10);
            pool.insert_unvalidated(proof.clone());
            assert_matches!(
                &validator.on_state_change(&PoolReader::new(&pool))[..],
                [ChangeAction::HandleInvalid(
                    ConsensusMessage::EquivocationProof(_),
                    reason
                )] if reason.contains("NodeNotFound")
            );
        });
    }

    #[test]
    fn test_equivocation_invalid_for_signer_not_blockmaker() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let (mut pool, validator, mut proof) = setup_equivocation_proof_test(pool_config);
            // Use a node that's not a blockmaker at this height
            let non_blockmaker_node = pool.get_block_maker_by_rank(proof.height, None);
            assert!(non_blockmaker_node != proof.signer);

            proof.signer = non_blockmaker_node;
            pool.insert_unvalidated(proof.clone());
            assert_matches!(
                &validator.on_state_change(&PoolReader::new(&pool))[..],
                [ChangeAction::HandleInvalid(
                    ConsensusMessage::EquivocationProof(_),
                    reason
                )] if reason.contains("NotABlockmaker")
            );
        });
    }

    #[test]
    fn test_equivocation_validates() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let (mut pool, validator, proof) = setup_equivocation_proof_test(pool_config);
            // Validate a well-formed equivocation proof, with the correct subnet ID
            pool.insert_unvalidated(proof.clone());
            assert_matches!(
                validator.on_state_change(&PoolReader::new(&pool))[..],
                [ChangeAction::MoveToValidated(
                    ConsensusMessage::EquivocationProof(_)
                )]
            );
        });
    }

    #[test]
    fn test_equivocation_ignored_if_below_finalized_height() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let (mut pool, validator, _) = setup_equivocation_proof_test(pool_config);
            let block = pool.make_next_block();
            pool.insert_validated(block.clone());
            pool.notarize(&block);
            pool.finalize(&block);
            assert!(validator.on_state_change(&PoolReader::new(&pool))[..].is_empty());
        });
    }

    #[test]
    fn test_equivocation_validate_only_one_per_height_and_signer() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let (mut pool, validator, mut proof) = setup_equivocation_proof_test(pool_config);
            // Insert two different proofs for the same height and signer
            pool.insert_unvalidated(proof.clone());
            let mut hash = proof.hash1.clone().get();
            hash.0[0] = !hash.0[0];
            proof.hash2 = CryptoHashOf::new(hash);
            pool.insert_unvalidated(proof.clone());

            // We should validate only a single equivocation proof, the other
            // one is expected to be removed from the unvalidated pool.
            let change_set = validator.on_state_change(&PoolReader::new(&pool));
            assert_matches!(
                change_set[..],
                [
                    ChangeAction::MoveToValidated(ConsensusMessage::EquivocationProof(_)),
                    ChangeAction::RemoveFromUnvalidated(ConsensusMessage::EquivocationProof(_))
                ]
            );
        });
    }

    /// The validation logic may have a fast path for validating blocks for
    /// which there exists a valid notarization.
    #[test]
    fn test_validator_rejects_incorrect_signature_in_notarization_fast_path() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                mut pool,
                replica_config,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();

            pool.advance_round_normal_operation_n(DKG_INTERVAL_LENGTH);

            let mut block = pool.make_next_block();

            // Use a node that is NOT a block maker at this height.
            let incorrect_signer = pool.get_block_maker_by_rank(block.height(), None);

            // Insert notarization into unvalidated pool, not the block
            let mut notarization = Notarization::fake(NotarizationContent::new(
                block.height(),
                block.content.get_hash().clone(),
                replica_config.replica_version().clone(),
            ));
            notarization.signature.signers =
                vec![node_test_id(1), node_test_id(2), node_test_id(3)];
            pool.insert_unvalidated(notarization);

            // Insert tampered block into unvalidated pool
            assert_ne!(block.signature.signer, incorrect_signer);
            block.signature.signer = incorrect_signer;
            pool.insert_unvalidated(block);

            // Incorrect block proposals should not get validated
            assert_matches!(
                validator.on_state_change(&PoolReader::new(&pool))[..],
                [ChangeAction::HandleInvalid(
                    ConsensusMessage::BlockProposal(_),
                    _
                )]
            );
        });
    }

    #[test]
    fn test_create_equivocation_proof() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                state_manager,
                time_source,
                payload_builder,
                mut pool,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();

            payload_builder
                .get_mut()
                .expect_validate_payload()
                .returning(|_, _, _, _| Ok(()));
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(Height::from(0));

            // Ensure that we don't create an equivocation proof if we have
            // two identical blocks (one validated, one unvalidated)
            let block = pool.make_next_block();
            pool.insert_validated(block.clone());
            pool.insert_unvalidated(block.clone());
            time_source
                .set_time(block.content.as_ref().context.time)
                .ok();

            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_matches!(
                changeset[..],
                [ChangeAction::RemoveFromUnvalidated(
                    ConsensusMessage::BlockProposal(_),
                )]
            );
            pool.apply(changeset);

            let mut second_block = block.clone();
            second_block.content.as_mut().context.time += Duration::from_nanos(1);
            second_block.update_content();
            assert_ne!(block.content.get_hash(), second_block.content.get_hash());
            pool.insert_unvalidated(second_block.clone());

            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_matches!(
                changeset[..],
                [ChangeAction::AddToValidated(ValidatedArtifact {
                    msg: ConsensusMessage::EquivocationProof(ref e),
                    timestamp: _,
                })] if &e.hash1 == second_block.content.get_hash() && &e.hash2 == block.content.get_hash()
            );
            pool.apply(changeset);

            // Make sure we create exactly one equivocation proof for a
            // combination of height and rank.
            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_eq!(&changeset, &[]);
        });
    }

    /// A proposal with a rank that doesn't match the signer must fail
    /// verification, and not be able to create an equivocation proof.
    #[test]
    fn test_cannot_disqualify_with_incorrect_rank() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                mut pool,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 4).build();

            let block = pool.make_next_block();
            let mut block_with_malicious_signer = block.clone();
            block_with_malicious_signer.content.as_mut().context.time += Duration::from_nanos(1);
            block_with_malicious_signer.update_content();
            block_with_malicious_signer.signature.signer =
                pool.get_block_maker_by_rank(block.height(), Some(Rank(1)));

            pool.insert_validated(block.clone());
            pool.insert_unvalidated(block_with_malicious_signer.clone());

            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_matches!(
                changeset[..],
                [ChangeAction::HandleInvalid(
                    ConsensusMessage::BlockProposal(_),
                    _
                )]
            );
        });
    }

    /// A node might see two different, legitimate proposals of another node,
    /// that were created from a different replica version during an upgrade.
    /// In this case, we should not create an equivocation proof.
    #[test]
    fn test_cannot_disqualify_with_proposal_from_different_version() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let subnet_members = (0..4).map(node_test_id).collect::<Vec<_>>();
            let ValidatorAndDependencies {
                validator,
                mut pool,
                replica_config,
                ..
            } = ValidatorAndDependenciesBuilder::single_subnet(
                pool_config,
                subnet_test_id(0),
                vec![
                    (
                        1,
                        SubnetRecordBuilder::from(&subnet_members)
                            .with_dkg_interval_length(DKG_INTERVAL_LENGTH)
                            .build(),
                    ),
                    (
                        10,
                        SubnetRecordBuilder::from(&subnet_members)
                            .with_dkg_interval_length(DKG_INTERVAL_LENGTH)
                            .with_replica_version("new_version")
                            .build(),
                    ),
                ],
            )
            .build();

            // Move to the end of the DKG interval where we switch versions
            pool.advance_round_normal_operation_n(DKG_INTERVAL_LENGTH + 1);
            assert!(pool.get_cache().finalized_block().payload.is_summary());

            // An empty block created before the update
            let block = pool.make_next_block();
            assert!(block.signature.signer != replica_config.node_id);
            pool.insert_validated(block.clone());

            // A post-upgrade block
            let mut block_with_new_version = block;
            block_with_new_version.content.as_mut().version =
                ReplicaVersion::from_str("new_version").unwrap();
            block_with_new_version.update_content();

            // Block proposals with replica version mismatches are simply removed
            // No equivocation proof is generated.
            pool.insert_unvalidated(block_with_new_version);
            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_matches!(
                changeset[..],
                [ChangeAction::RemoveFromUnvalidated(
                    ConsensusMessage::BlockProposal(_)
                )]
            );
        });
    }

    #[test]
    fn test_ignore_disqualified_ranks() {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let ValidatorAndDependencies {
                validator,
                mut pool,
                time_source,
                payload_builder,
                state_manager,
                ..
            } = ValidatorAndDependenciesBuilder::new(pool_config, 7).build();

            payload_builder
                .get_mut()
                .expect_validate_payload()
                .returning(|_, _, _, _| Ok(()));
            state_manager
                .get_mut()
                .expect_latest_certified_height()
                .return_const(Height::from(0));

            let block = pool.make_next_block_with_rank(Rank(1));
            let mut second_block = block.clone();
            second_block.content.as_mut().context.time += Duration::from_nanos(1);
            second_block.update_content();
            let mut third_block = block.clone();
            third_block.content.as_mut().context.time += Duration::from_nanos(2);
            third_block.update_content();
            time_source
                .set_time(third_block.content.as_ref().context.time)
                .unwrap();

            pool.insert_validated(block.clone());
            pool.insert_unvalidated(second_block.clone());
            pool.insert_unvalidated(third_block.clone());

            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_matches!(
                changeset[..],
                [ChangeAction::AddToValidated(ValidatedArtifact {
                    msg: ConsensusMessage::EquivocationProof(_),
                    timestamp: _,
                })]
            );
            pool.apply(changeset);

            // Now that rank 1 is disqualified, we should be able to validate
            // a rank 2 block.
            let block = pool.make_next_block_with_rank(Rank(2));
            pool.insert_unvalidated(block.clone());
            time_source
                .set_time(block.content.as_ref().context.time)
                .unwrap();

            let changeset = validator.on_state_change(&PoolReader::new(&pool));
            assert_matches!(
                changeset[..],
                [ChangeAction::MoveToValidated(
                    ConsensusMessage::BlockProposal(ref proposal)
                )] if proposal.rank() == block.rank()
            );
        });
    }

    #[derive(Debug)]
    struct TestBlockBuilder {
        signature: Option<Vec<u8>>,
        increment_timestamp: bool,
        validated: bool,
        notarized: bool,
    }

    impl TestBlockBuilder {
        fn validated() -> Self {
            Self::new(true)
        }

        fn unvalidated() -> Self {
            Self::new(false)
        }

        fn new(validated: bool) -> Self {
            Self {
                validated,
                signature: None,
                increment_timestamp: false,
                notarized: false,
            }
        }

        fn with_notarization(mut self) -> Self {
            self.notarized = true;

            self
        }

        fn with_altered_content(mut self) -> Self {
            self.increment_timestamp = true;

            self
        }

        fn with_altered_signature(mut self, signature: Vec<u8>) -> Self {
            self.signature = Some(signature);

            self
        }

        fn build(&self, pool: &TestConsensusPool) -> BlockProposal {
            let mut block = pool.make_next_block();

            if let Some(signature) = &self.signature {
                block.signature.signature = BasicSigOf::new(BasicSig(signature.clone()));
            }

            if self.increment_timestamp {
                block.content.as_mut().context.time += Duration::from_nanos(1);
                block.update_content();
            }

            block
        }
    }

    #[derive(Debug)]
    struct EquivocationProofTestCase {
        artifacts: Vec<TestBlockBuilder>,
        expected_equivocations_count: usize,
        expected_validated_blocks_count: usize,
        expected_removed_blocks_count: usize,
    }

    #[rstest]
    #[case::issue_equivocation_proof_when_we_have_multiple_unvalidated_blocks(EquivocationProofTestCase {
        artifacts: vec![
            TestBlockBuilder::unvalidated(),
            TestBlockBuilder::unvalidated().with_altered_content(),
        ],
        expected_equivocations_count: 1,
        expected_validated_blocks_count: 1,
        expected_removed_blocks_count: 0,
    })]
    #[case::issue_equivocation_proof_when_we_have_multiple_unvalidated_blocks_deduplicated(EquivocationProofTestCase {
        artifacts: vec![
            TestBlockBuilder::unvalidated(),
            TestBlockBuilder::unvalidated().with_altered_signature(vec![0, 0, 1]),
            TestBlockBuilder::unvalidated().with_altered_content().with_altered_signature(vec![0, 0, 2]),
            TestBlockBuilder::unvalidated().with_altered_content().with_altered_signature(vec![0, 0, 3]),
        ],
        expected_equivocations_count: 1,
        expected_validated_blocks_count: 1,
        expected_removed_blocks_count: 0,
    })]
    #[case::issue_equivocation_proof_when_we_already_have_a_valid_block(EquivocationProofTestCase {
        artifacts: vec![
            TestBlockBuilder::validated(),
            TestBlockBuilder::unvalidated().with_altered_content(),
        ],
        expected_equivocations_count: 1,
        expected_validated_blocks_count: 0,
        expected_removed_blocks_count: 0,
    })]
    #[case::issue_equivocation_proof_when_we_already_have_a_valid_block_deduplicated(EquivocationProofTestCase {
        artifacts: vec![
            TestBlockBuilder::validated(),
            TestBlockBuilder::unvalidated().with_altered_content(),
            TestBlockBuilder::unvalidated().with_altered_content().with_altered_signature(vec![0, 0, 2]),
        ],
        expected_equivocations_count: 1,
        expected_validated_blocks_count: 0,
        expected_removed_blocks_count: 0,
    })]
    #[case::dont_issue_equivocation_proof_when_valid_notarization(EquivocationProofTestCase {
        artifacts: vec![
            TestBlockBuilder::validated(),
            TestBlockBuilder::unvalidated().with_altered_content().with_notarization(),
        ],
        expected_equivocations_count: 0,
        expected_validated_blocks_count: 1,
        expected_removed_blocks_count: 0,
    })]
    #[case::dont_issue_equivocation_proof_when_valid_notarization_deduplicated(EquivocationProofTestCase {
        artifacts: vec![
            TestBlockBuilder::validated(),
            TestBlockBuilder::unvalidated().with_altered_content().with_altered_signature(vec![0, 0, 0]).with_notarization(),
            TestBlockBuilder::unvalidated().with_altered_content().with_altered_signature(vec![0, 0, 1]).with_notarization(),
        ],
        expected_equivocations_count: 0,
        expected_validated_blocks_count: 1,
        expected_removed_blocks_count: 0,
    })]
    #[case(EquivocationProofTestCase {
        artifacts: vec![
            TestBlockBuilder::validated().with_altered_signature(vec![0, 0, 1]),
            TestBlockBuilder::unvalidated().with_altered_signature(vec![0, 0, 2]),
        ],
        expected_equivocations_count: 0,
        expected_validated_blocks_count: 0,
        expected_removed_blocks_count: 1,
    })]
    #[case(EquivocationProofTestCase {
        artifacts: vec![
            TestBlockBuilder::unvalidated(),
            TestBlockBuilder::unvalidated().with_altered_content().with_notarization(),
        ],
        expected_equivocations_count: 0,
        expected_validated_blocks_count: 2,
        expected_removed_blocks_count: 0,
    })]
    #[case(EquivocationProofTestCase {
        artifacts: vec![
            TestBlockBuilder::validated().with_altered_signature(vec![0, 0, 1]),
            TestBlockBuilder::unvalidated().with_altered_signature(vec![0, 0, 2]).with_notarization(),
            TestBlockBuilder::unvalidated().with_altered_signature(vec![0, 0, 3]).with_notarization(),
        ],
        expected_equivocations_count: 0,
        expected_validated_blocks_count: 0,
        expected_removed_blocks_count: 2,
    })]
    #[case(EquivocationProofTestCase {
        artifacts: vec![
            TestBlockBuilder::validated(),
            TestBlockBuilder::unvalidated(),
        ],
        expected_equivocations_count: 0,
        expected_validated_blocks_count: 0,
        expected_removed_blocks_count: 1,
    })]
    #[case::dont_issue_equivocation_when_two_blocks_with_different_signatures(EquivocationProofTestCase {
        artifacts: vec![
            TestBlockBuilder::unvalidated().with_altered_signature(vec![0, 0, 1]),
            TestBlockBuilder::unvalidated().with_altered_signature(vec![0, 0, 2]),
        ],
        expected_equivocations_count: 0,
        expected_validated_blocks_count: 1,
        expected_removed_blocks_count: 0,
    })]
    #[trace]
    fn equivocation_proofs_test(#[case] test_case: EquivocationProofTestCase) {
        ic_test_utilities_logger::with_test_replica_logger(|logger| {
            ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
                let ValidatorAndDependencies {
                    mut validator,
                    state_manager,
                    time_source,
                    payload_builder,
                    mut pool,
                    replica_config,
                    membership,
                    ..
                } = ValidatorAndDependenciesBuilder::single_subnet(
                    pool_config,
                    subnet_test_id(0),
                    vec![(
                        1,
                        SubnetRecordBuilder::from(&[NODE_1, NODE_2])
                            .with_dkg_interval_length(DKG_INTERVAL_LENGTH)
                            .build(),
                    )],
                )
                .build();
                validator.log = logger;

                payload_builder
                    .get_mut()
                    .expect_validate_payload()
                    .returning(|_, _, _, _| Ok(()));
                state_manager
                    .get_mut()
                    .expect_latest_certified_height()
                    .return_const(Height::from(0));

                for artifact in test_case.artifacts {
                    let block = artifact.build(&pool);

                    let maybe_notarization = if artifact.notarized {
                        let content = NotarizationContent::new(
                            block.height(),
                            block.content.get_hash().clone(),
                            replica_config.replica_version().clone(),
                        );
                        let mut notarization = Notarization::fake(content);
                        let random_beacon = PoolReader::new(&pool).get_random_beacon_tip();
                        // Predict which node will be in the notarization committee and pick that
                        // node to sign the notarization. Otherwise, the notarization would be
                        // ignored.
                        let signer = if membership
                            .node_belongs_to_notarization_committee(
                                random_beacon.height().increment(),
                                &random_beacon,
                                NODE_1,
                            )
                            .unwrap()
                        {
                            NODE_1
                        } else {
                            NODE_2
                        };
                        notarization.signature.signers = vec![signer];
                        Some(notarization)
                    } else {
                        None
                    };

                    if artifact.validated {
                        pool.insert_validated(block);
                        if let Some(notarization) = maybe_notarization {
                            pool.insert_validated(notarization);
                        }
                    } else {
                        pool.insert_unvalidated(block);
                        if let Some(notarization) = maybe_notarization {
                            pool.insert_unvalidated(notarization);
                        }
                    }
                }

                time_source
                    .set_time(Time::from_nanos_since_unix_epoch(u64::MAX))
                    .unwrap();

                let changeset = validator.validate_blocks(&PoolReader::new(&pool));

                let equivocations_count = changeset
                    .iter()
                    .filter(|change| {
                        matches!(
                            change,
                            ChangeAction::AddToValidated(ValidatedArtifact {
                                msg: ConsensusMessage::EquivocationProof(_),
                                timestamp: _,
                            })
                        )
                    })
                    .count();

                let validated_blocks_count = changeset
                    .iter()
                    .filter(|change| {
                        matches!(
                            change,
                            ChangeAction::MoveToValidated(ConsensusMessage::BlockProposal(_))
                        )
                    })
                    .count();

                let removed_blocks_count = changeset
                    .iter()
                    .filter(|change| {
                        matches!(
                            change,
                            ChangeAction::RemoveFromUnvalidated(ConsensusMessage::BlockProposal(_),)
                        )
                    })
                    .count();

                assert_eq!(
                    equivocations_count, test_case.expected_equivocations_count,
                    "Wrong number of equivocations"
                );
                assert_eq!(
                    validated_blocks_count, test_case.expected_validated_blocks_count,
                    "Wrong number of validated blocks"
                );
                assert_eq!(
                    removed_blocks_count, test_case.expected_removed_blocks_count,
                    "Wrong number of removed blocks"
                );
            })
        });
    }

    const INITIAL_REGISTRY_VERSION: RegistryVersion = RegistryVersion::new(1);
    /// In the tests below, LEAVING_AFTER_SPLIT leaves the destination subnet after the split
    const LEAVE_REGISTRY_VERSION: RegistryVersion =
        RegistryVersion::new(SUBNET_SPLIT_REGISTRY_VERSION.get() + 1);

    /// The members of the source and destination subnets after the split in the tests below.
    /// Before the split, the source subnet consists of all of them and of [`UNASSIGNED_MEMBER`].
    const SOURCE_SUBNET_MEMBERS: [NodeId; 2] = [NODE_1, NODE_2];
    const DESTINATION_SUBNET_MEMBERS: [NodeId; 2] = [NODE_3, NODE_4];
    /// The member of the source subnet which the split in the tests below assigns to neither
    /// subnet.
    const UNASSIGNED_AT_SPLIT: NodeId = NODE_6;
    /// The member of the destination subnet which leaves the destination subnet after the split in
    /// the tests below
    const LEAVING_AFTER_SPLIT: NodeId = NODE_3;

    /// The subnet splitting statuses of the summary blocks of the split in the tests below.
    const NOT_SCHEDULED: SubnetSplittingStatus = SubnetSplittingStatus::NotScheduled;
    const SPLIT_SCHEDULED: SubnetSplittingStatus =
        SubnetSplittingStatus::Scheduled(SplittingArgs {
            source_subnet_id: SOURCE_SUBNET_ID,
            destination_subnet_id: DESTINATION_SUBNET_ID,
        });
    const SOURCE_POST_SPLIT: SubnetSplittingStatus =
        SubnetSplittingStatus::PostSplit(PostSplitArgs {
            new_subnet_id: SOURCE_SUBNET_ID,
        });
    const DESTINATION_POST_SPLIT: SubnetSplittingStatus =
        SubnetSplittingStatus::PostSplit(PostSplitArgs {
            new_subnet_id: DESTINATION_SUBNET_ID,
        });

    /// The subnet to which a member of the source subnet belongs after the split.
    fn post_split_subnet_id(node_id: NodeId) -> SubnetId {
        if SOURCE_SUBNET_MEMBERS.contains(&node_id) {
            SOURCE_SUBNET_ID
        } else {
            DESTINATION_SUBNET_ID
        }
    }

    /// Returns `catch_up_package` with a fake signature by `subnet_id`, which
    /// [`verify_fake_catch_up_package_signature`] accepts against the key of `subnet_id`.
    fn sign_catch_up_package_as(
        subnet_id: SubnetId,
        mut catch_up_package: CatchUpPackage,
    ) -> CatchUpPackage {
        catch_up_package.signature.signature =
            CombinedThresholdSigOf::new(CombinedThresholdSig(subnet_id.get().into_vec()));
        catch_up_package
    }

    /// Verifies a fake signature of [`sign_catch_up_package_as`] against the key of `subnet_id`.
    fn verify_fake_catch_up_package_signature(
        signature: &CombinedThresholdSigOf<CatchUpContent>,
        subnet_id: SubnetId,
    ) -> CryptoResult<()> {
        let public_key_bytes = subnet_id.get().into_vec();
        let sig_bytes = signature.get_ref().0.clone();
        if sig_bytes == public_key_bytes {
            return Ok(());
        }

        Err(CryptoError::SignatureVerification {
            algorithm: AlgorithmId::ThresBls12_381,
            public_key_bytes,
            sig_bytes,
            internal_error: "The CUP is signed by another subnet".to_string(),
        })
    }

    /// Builds a validator for `node_id`, running as the source subnet, and finalizes two summary
    /// blocks without creating a CUP for them: a regular one, then one with the given subnet
    /// splitting status. Returns the dependencies and that second summary block.
    ///
    /// The registry schedules the split at [`SUBNET_SPLIT_REGISTRY_VERSION`], and NODE_3 leaves the
    /// destination subnet afterwards, at [`MEMBERSHIP_CHANGE_REGISTRY_VERSION`].
    fn set_up_subnet_split(
        pool_config: ArtifactPoolConfig,
        node_id: NodeId,
        summary_subnet_splitting_status: SubnetSplittingStatus,
    ) -> (ValidatorAndDependencies, Block) {
        let subnet_record = |members: &[NodeId]| {
            SubnetRecordBuilder::from(members)
                .with_dkg_interval_length(DKG_INTERVAL_LENGTH)
                .build()
        };

        let mut crypto = MockCrypto::new();
        // Does not verify CUP shares signature
        crypto
            .expect_verify_threshold_sig_share_cup()
            .return_const(Ok(()));
        // Verifies the CUP was signed by the correct subnet
        crypto.expect_verify_threshold_by_pk_cup().returning(
            |signature, _catch_up_content, subnet_id, _registry_version| {
                verify_fake_catch_up_package_signature(signature, subnet_id)
            },
        );
        let mut dependencies = ValidatorAndDependenciesBuilder::single_subnet(
            pool_config,
            SOURCE_SUBNET_ID,
            vec![(
                INITIAL_REGISTRY_VERSION.get(),
                subnet_record(
                    &[
                        &SOURCE_SUBNET_MEMBERS[..],
                        &DESTINATION_SUBNET_MEMBERS[..],
                        &[UNASSIGNED_AT_SPLIT],
                    ]
                    .concat(),
                ),
            )],
        )
        .with_replica_config(ReplicaConfig {
            node_id,
            subnet_id: SOURCE_SUBNET_ID,
            platform_version: test_platform_version(),
        })
        .with_crypto(Arc::new(crypto))
        .build();

        let pool = &mut dependencies.pool;
        pool.advance_round_normal_operation_no_cup_n(2 * (DKG_INTERVAL_LENGTH + 1) - 1);
        // Insert the random beacon of the summary height, which a CUP for it refers to.
        let beacon = pool.make_next_beacon();
        pool.insert_beacon_chain(&beacon, beacon.content.height);

        let mut proposal = pool.make_next_block();
        let mut splitting_block = proposal.content.as_ref().clone();
        splitting_block.context.registry_version = match summary_subnet_splitting_status {
            SubnetSplittingStatus::NotScheduled => INITIAL_REGISTRY_VERSION,
            SubnetSplittingStatus::Scheduled(_) | SubnetSplittingStatus::PostSplit(_) => {
                SUBNET_SPLIT_REGISTRY_VERSION
            }
        };
        // The CUP maker only creates a share for the summary block once its state is certified.
        splitting_block.context.certified_height = splitting_block.height;
        let mut payload = splitting_block.payload.as_ref().as_summary().clone();
        payload.dkg.subnet_splitting_status = summary_subnet_splitting_status;
        splitting_block.payload = Payload::new(
            ic_types::crypto::crypto_hash,
            BlockPayload::Summary(payload),
        );
        proposal.content = HashedBlock::new(ic_types::crypto::crypto_hash, splitting_block.clone());
        pool.insert_validated(proposal.clone());
        pool.notarize(&proposal);
        pool.finalize(&proposal);

        dependencies
            .state_manager
            .get_mut()
            .expect_latest_state_height()
            .return_const(splitting_block.height);

        for (subnet_id, members) in [
            (SOURCE_SUBNET_ID, SOURCE_SUBNET_MEMBERS),
            (DESTINATION_SUBNET_ID, DESTINATION_SUBNET_MEMBERS),
        ] {
            add_single_subnet_record(
                &dependencies.registry_data_provider,
                SUBNET_SPLIT_REGISTRY_VERSION.get(),
                subnet_id,
                subnet_record(&members),
            );
        }
        add_subnet_list_record(
            &dependencies.registry_data_provider,
            SUBNET_SPLIT_REGISTRY_VERSION.get(),
            vec![SOURCE_SUBNET_ID, DESTINATION_SUBNET_ID],
        );
        dependencies.registry.reload();
        schedule_subnet_split(&dependencies.registry_data_provider, &dependencies.registry);

        // LEAVING_AFTER_SPLIT leaves the destination subnet after the split.
        add_single_subnet_record(
            &dependencies.registry_data_provider,
            LEAVE_REGISTRY_VERSION.get(),
            DESTINATION_SUBNET_ID,
            subnet_record(
                &DESTINATION_SUBNET_MEMBERS
                    .iter()
                    .copied()
                    .filter(|&node_id| node_id != LEAVING_AFTER_SPLIT)
                    .collect::<Vec<_>>(),
            ),
        );
        dependencies.registry.reload();

        (dependencies, splitting_block)
    }

    enum MalformShare {
        StateHash,
        RandomBeacon,
        RegistryVersion,
        Height,
        Signer,
    }

    #[rstest]
    #[case::well_formed(None)]
    #[case::wrong_state_hash(Some(MalformShare::StateHash))]
    #[case::wrong_random_beacon(Some(MalformShare::RandomBeacon))]
    #[case::wrong_registry_version(Some(MalformShare::RegistryVersion))]
    #[case::wrong_height(Some(MalformShare::Height))]
    #[case::wrong_signer(Some(MalformShare::Signer))]
    fn validate_post_split_cup_share_test(
        #[case] malform_share: Option<MalformShare>,
        // One validator which stays on the source subnet after the split, and one which moves to
        // the destination subnet. NODE_2 and NODE_4 behave identically to NODE_1 and NODE_3
        // respectively, so they are left out to keep the test matrix small.
        #[values(NODE_1, NODE_3)] validator_node_id: NodeId,
        #[values(NODE_1, NODE_2, NODE_3, NODE_4)] cup_share_node_id: NodeId,
    ) {
        with_test_replica_logger(|log| {
            ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
                let (
                    ValidatorAndDependencies {
                        mut pool,
                        membership,
                        registry,
                        validator,
                        state_manager,
                        ..
                    },
                    summary_block,
                ) = set_up_subnet_split(pool_config, validator_node_id, SPLIT_SCHEDULED);

                let fake_state_hash = CryptoHashOfState::from(CryptoHash::for_test());
                state_manager
                    .get_mut()
                    .expect_get_state_hash_at()
                    .return_const(Ok(fake_state_hash.clone()));

                let message_routing = FakeMessageRouting::new();
                *message_routing.next_batch_height.write().unwrap() = Height::from(2);
                let message_routing = Arc::new(message_routing);

                let cup_maker = CatchUpPackageMaker::new(
                    ReplicaConfig {
                        node_id: cup_share_node_id,
                        subnet_id: SOURCE_SUBNET_ID,
                        platform_version: test_platform_version(),
                    },
                    membership,
                    Arc::new(CryptoReturningOk::default()),
                    state_manager,
                    message_routing,
                    registry,
                    log,
                );

                let mut share = cup_maker
                    .consider_block(&PoolReader::new(&pool), summary_block.clone())
                    .expect("Should succeed with valid inputs");

                // A node which is not in the validator's post-split high-threshold committee.
                let invalid_signer = if post_split_subnet_id(validator_node_id) == SOURCE_SUBNET_ID
                {
                    NODE_3
                } else {
                    NODE_1
                };

                match &malform_share {
                    Some(MalformShare::StateHash) => {
                        share.content.state_hash =
                            CryptoHashOfState::from(CryptoHash::from([3; 32]));
                    }
                    Some(MalformShare::RandomBeacon) => {
                        let mut invalid_beacon = share.content.random_beacon.into_inner();
                        invalid_beacon.content.version =
                            ReplicaVersion::from_str("invalid_replica_version").unwrap();

                        share.content.random_beacon =
                            HashedRandomBeacon::new(ic_types::crypto::crypto_hash, invalid_beacon);
                    }
                    Some(MalformShare::RegistryVersion) => {
                        share
                            .content
                            .oldest_registry_version_in_use_by_replicated_state =
                            Some(INITIAL_REGISTRY_VERSION);
                    }
                    Some(MalformShare::Height) => {
                        let mut beacon = share.content.random_beacon.into_inner();
                        beacon.content.height = summary_block.height;

                        share.content.random_beacon =
                            HashedRandomBeacon::new(ic_types::crypto::crypto_hash, beacon);
                    }
                    Some(MalformShare::Signer) => {
                        share.signature.signer = invalid_signer;
                    }
                    None => {}
                }

                pool.insert_unvalidated(share.clone());

                let pool_reader = PoolReader::new(&pool);
                let change_set = validator.validate_catch_up_package_shares(&pool_reader);

                let is_same_post_split_subnet = post_split_subnet_id(validator_node_id)
                    == post_split_subnet_id(cup_share_node_id);
                let expected_validation_result = match (&malform_share, is_same_post_split_subnet) {
                    // The share's height is checked before its content is compared against the
                    // validator's reconstructed post-split summary block, so a wrong height is
                    // reported no matter which subnet the share was created for.
                    (Some(MalformShare::Height), _) => Err(
                        InvalidArtifactReason::InvalidHeightInSplittingCatchUpPackageShare {
                            expected: summary_block.height + Height::new(DKG_INTERVAL_LENGTH + 1),
                            received: summary_block.height,
                        },
                    ),
                    // A share created by a node which moves to the other subnet after the split
                    // references that subnet's post-split summary block, which doesn't match the
                    // one the validator reconstructs for its own subnet.
                    (_, false) => Err(InvalidArtifactReason::MismatchedBlockInCatchUpPackageShare),
                    (None, true) => Ok(()),
                    (Some(MalformShare::StateHash), true) => {
                        Err(InvalidArtifactReason::MismatchedStateHashInCatchUpPackageShare)
                    }
                    (Some(MalformShare::RandomBeacon), true) => {
                        Err(InvalidArtifactReason::MismatchedRandomBeaconInCatchUpPackageShare)
                    }
                    (Some(MalformShare::RegistryVersion), true) => Err(
                        InvalidArtifactReason::MismatchedOldestRegistryVersionInCatchUpPackageShare,
                    ),
                    // The signer must be a member of the high-threshold committee of the
                    // transcript in the *post-split* summary block, not of the committee at the
                    // share's height on the pre-split chain. `invalid_signer` is in the latter
                    // but not in the former, so a share with otherwise valid (post-split) content
                    // signed by it must be rejected.
                    (Some(MalformShare::Signer), true) => Err(
                        InvalidArtifactReason::SignerNotInThresholdCommittee(invalid_signer),
                    ),
                };

                let expected_change_action = match expected_validation_result {
                    Ok(()) => {
                        ChangeAction::MoveToValidated(ConsensusMessage::CatchUpPackageShare(share))
                    }
                    Err(err) => ChangeAction::HandleInvalid(
                        ConsensusMessage::CatchUpPackageShare(share),
                        format!("{err:?}"),
                    ),
                };

                assert_eq!(change_set, vec![expected_change_action]);
            })
        })
    }

    /// Returns a CUP at the summary height following `summary_block`, with the given registry
    /// version. This is used to simulate a node receiving a CUP of higher height, either because of
    /// the skipped interval during a split or just because it is lagging behind
    fn make_catch_up_package_above(
        summary_block: &Block,
        registry_version: RegistryVersion,
    ) -> CatchUpPackage {
        let height = summary_block.height + Height::new(DKG_INTERVAL_LENGTH + 1);
        let mut block = summary_block.clone();
        block.height = height;
        let mut payload = block.payload.as_ref().as_summary().clone();
        payload.dkg.subnet_splitting_status = SubnetSplittingStatus::NotScheduled;
        payload.dkg.registry_version = registry_version;
        block.payload = Payload::new(
            ic_types::crypto::crypto_hash,
            BlockPayload::Summary(payload),
        );

        let random_beacon = RandomBeacon::fake(RandomBeaconContent {
            version: block.version.clone(),
            height,
            parent: CryptoHashOf::from(CryptoHash::for_test()),
        });

        fake_catch_up_package(CatchUpContent::new(
            HashedBlock::new(ic_types::crypto::crypto_hash, block),
            HashedRandomBeacon::new(ic_types::crypto::crypto_hash, random_beacon),
            CryptoHashOf::from(CryptoHash::for_test()),
            None,
        ))
    }

    /// Returns the post-split CUP of `subnet_id`, following the `Scheduled` `splitting_block`.
    fn make_post_split_catch_up_package(
        splitting_block: &Block,
        subnet_id: SubnetId,
        registry: &dyn RegistryClient,
    ) -> CatchUpPackage {
        let block = catchup_package_maker::create_post_split_summary_block(
            splitting_block,
            subnet_id,
            registry,
        )
        .expect("Failed to create the post-split summary block");
        let random_beacon = catchup_package_maker::create_post_split_random_beacon(&block)
            .expect("Failed to create the post-split random beacon");

        fake_catch_up_package(CatchUpContent::new(
            HashedBlock::new(ic_types::crypto::crypto_hash, block),
            HashedRandomBeacon::new(ic_types::crypto::crypto_hash, random_beacon),
            CryptoHashOf::from(CryptoHash::for_test()),
            None,
        ))
    }

    /// Where, in the test below, the CUP lies relative to the validating node's highest finalized
    /// summary block.
    #[derive(Copy, Clone, Debug)]
    enum CatchUpPackagePosition {
        /// At the previous summary height.
        BelowSummary,
        /// At the next summary height, with the given registry version.
        AboveSummary(RegistryVersion),
        /// At the next summary height: the post-split CUP of the subnet signing it.
        PostSplit,
    }

    /// Tests which subnet a node validates a CUP against, given its highest finalized summary
    /// block, and that it only validates the CUP when it is signed by that subnet. The node runs as
    /// the source subnet throughout.
    #[rstest]
    // A node which didn't reach the `Scheduled` summary block of the split recognizes the split from
    // the registry.
    #[case::lagging_source_node(
        NODE_1,
        NOT_SCHEDULED,
        CatchUpPackagePosition::AboveSummary(SUBNET_SPLIT_REGISTRY_VERSION),
        SOURCE_SUBNET_ID
    )]
    #[case::lagging_destination_node(
        NODE_3,
        NOT_SCHEDULED,
        CatchUpPackagePosition::AboveSummary(SUBNET_SPLIT_REGISTRY_VERSION),
        DESTINATION_SUBNET_ID
    )]
    // A node on neither subnet after the split sticks to the source subnet.
    #[case::lagging_unassigned_node(
        UNASSIGNED_AT_SPLIT,
        NOT_SCHEDULED,
        CatchUpPackagePosition::AboveSummary(SUBNET_SPLIT_REGISTRY_VERSION),
        SOURCE_SUBNET_ID
    )]
    // The membership at the split's registry version decides, even for a CUP at a later registry
    // version, at which the node is no longer on the destination subnet.
    #[case::lagging_destination_node_and_later_leaves(
        NODE_3,
        NOT_SCHEDULED,
        CatchUpPackagePosition::AboveSummary(LEAVE_REGISTRY_VERSION),
        DESTINATION_SUBNET_ID
    )]
    // A node which reached the `Scheduled` summary block expects the post-split CUP of the subnet
    // the split assigns it to.
    #[case::source_node_at_split(
        NODE_1,
        SPLIT_SCHEDULED,
        CatchUpPackagePosition::PostSplit,
        SOURCE_SUBNET_ID
    )]
    #[case::destination_node_at_split(
        NODE_3,
        SPLIT_SCHEDULED,
        CatchUpPackagePosition::PostSplit,
        DESTINATION_SUBNET_ID
    )]
    // A node which reached the `Scheduled` summary block, but is on neither subnet after the split,
    // sticks to the source subnet.
    #[case::unassigned_node_at_split(
        UNASSIGNED_AT_SPLIT,
        SPLIT_SCHEDULED,
        CatchUpPackagePosition::PostSplit,
        SOURCE_SUBNET_ID
    )]
    // CUPs below the split's registry version, or below the `Scheduled` summary block, were signed
    // before the split.
    #[case::lagging_destination_node_and_pre_split_cup(
        NODE_3,
        NOT_SCHEDULED,
        CatchUpPackagePosition::AboveSummary(SUBNET_SPLIT_REGISTRY_VERSION.decrement()),
        SOURCE_SUBNET_ID
    )]
    #[case::destination_node_at_split_and_pre_split_cup(
        NODE_3,
        SPLIT_SCHEDULED,
        CatchUpPackagePosition::BelowSummary,
        SOURCE_SUBNET_ID
    )]
    // A node holding the post-split CUP of its new subnet follows that subnet, even while it still
    // runs as the source subnet.
    #[case::source_node_after_split(
        NODE_1,
        SOURCE_POST_SPLIT,
        CatchUpPackagePosition::AboveSummary(SUBNET_SPLIT_REGISTRY_VERSION),
        SOURCE_SUBNET_ID
    )]
    #[case::destination_node_after_split(
        NODE_3,
        DESTINATION_POST_SPLIT,
        CatchUpPackagePosition::AboveSummary(SUBNET_SPLIT_REGISTRY_VERSION),
        DESTINATION_SUBNET_ID
    )]
    #[trace]
    fn validate_catch_up_package_during_subnet_splitting_test(
        #[case] node_id: NodeId,
        #[case] summary_subnet_splitting_status: SubnetSplittingStatus,
        #[case] catch_up_package_position: CatchUpPackagePosition,
        #[case] expected_subnet_id: SubnetId,
    ) {
        ic_test_utilities::artifact_pool_config::with_test_pool_config(|pool_config| {
            let (
                ValidatorAndDependencies {
                    membership,
                    validator,
                    registry,
                    mut pool,
                    ..
                },
                splitting_block,
            ) = set_up_subnet_split(pool_config, node_id, summary_subnet_splitting_status);

            for signing_subnet_id in [SOURCE_SUBNET_ID, DESTINATION_SUBNET_ID] {
                let catch_up_package = match catch_up_package_position {
                    CatchUpPackagePosition::BelowSummary => pool.make_catch_up_package(
                        splitting_block.height - Height::new(DKG_INTERVAL_LENGTH + 1),
                    ),
                    CatchUpPackagePosition::AboveSummary(registry_version) => {
                        make_catch_up_package_above(&splitting_block, registry_version)
                    }
                    CatchUpPackagePosition::PostSplit => make_post_split_catch_up_package(
                        &splitting_block,
                        signing_subnet_id,
                        registry.as_ref(),
                    ),
                };
                let catch_up_package =
                    sign_catch_up_package_as(signing_subnet_id, catch_up_package);

                let subnet_id = get_maybe_different_subnet_id_due_to_split(
                    &catch_up_package,
                    &membership,
                    &PoolReader::new(&pool),
                    node_id,
                )
                .expect("Failed to get the subnet ID");
                assert_eq!(
                    subnet_id, expected_subnet_id,
                    "CUP signed by {signing_subnet_id}"
                );

                pool.insert_unvalidated(catch_up_package.clone());

                let change_set = validator.validate_catch_up_packages(&PoolReader::new(&pool));

                let message = ConsensusMessage::CatchUpPackage(catch_up_package.clone());
                let expected_change_action = if signing_subnet_id == expected_subnet_id {
                    ChangeAction::MoveToValidated(message)
                } else {
                    let err = verify_fake_catch_up_package_signature(
                        &catch_up_package.signature.signature,
                        expected_subnet_id,
                    )
                    .expect_err("The signature of another subnet should not verify");
                    ChangeAction::HandleInvalid(
                        message,
                        format!("{:?}", InvalidArtifactReason::CryptoError(err)),
                    )
                };
                assert_eq!(
                    change_set,
                    vec![expected_change_action],
                    "CUP signed by {signing_subnet_id}"
                );

                pool.remove_unvalidated(catch_up_package);
            }
        })
    }
}
