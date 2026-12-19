//! The upgrade permit protocol for the Phase-2 rolling GuestOS reboots.
//!
//! Reboot permits are requested in blocks, authorized by threshold share
//! collections gossiped between replicas, and returned after the reboot.
//!
//! This crate root holds the kernel shared by the payload section
//! (builder/validator) and the share signer (the pool manager): membership
//! views and share validation. Membership distinguishes the committee
//! (registry at the CUP/summary version for the block height, changing only
//! at DKG interval boundaries) from the current members staying even at the
//! new CUP (still present at the block's registry version).

use ic_consensus_utils::crypto::ConsensusCrypto;
use ic_consensus_utils::membership::Membership;
use ic_interfaces::consensus_pool::ConsensusBlockChain;
use ic_interfaces::upgrade::InvalidUpgradePayloadReason;
use ic_interfaces_state_manager::{Labeled, StateReader};
use ic_logger::{ReplicaLogger, replica_logger::no_op_logger, warn};
use ic_replicated_state::metadata_state::UpgradeState;
use ic_replicated_state::{NoOpUpgradePermitMetrics, ReplicatedState};
use ic_types::consensus::upgrade::UpgradePermitAction;
use ic_types::consensus::{
    BatchSignedAuthorizationShares, Block, BlockPayload, UpgradeAuthorizationContent,
    UpgradeAuthorizationShare,
};
use ic_types::crypto::BasicSigOf;
use ic_types::{Height, NodeId, RegistryVersion, batch::UpgradePayload};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

pub mod payload_builder;

pub struct SubnetMembership {
    /// The actual current members: registry membership at the CUP/summary
    /// version for the block height (changes only at DKG interval boundaries).
    current_members: BTreeSet<NodeId>,
    /// Current members staying even at the new CUP: still present at the
    /// block's registry version.
    staying_members: BTreeSet<NodeId>,
}

pub struct PermitLimits {
    /// The maximum number of rebooting nodes (staying minus the threshold).
    permits: usize,
    /// The number of distinct staying signers required to authorize a
    /// reboot: the nodes that must be there (quorum + margin).
    authorization_threshold: usize,
}

impl SubnetMembership {
    /// Subnet membership at the block height and registry version.
    pub fn new(
        membership: &Membership,
        block_height: Height,
        block_registry_version: RegistryVersion,
        logger: &ReplicaLogger,
    ) -> SubnetMembership {
        let registry_at_height: BTreeSet<NodeId> = membership
            .get_nodes_at_version(block_registry_version)
            .map(|nodes| nodes.into_iter().collect())
            .unwrap_or_default();
        let current_members: BTreeSet<NodeId> = match membership.get_nodes(block_height) {
            Ok(nodes) => nodes.into_iter().collect(),
            Err(e) => {
                warn!(
                    logger,
                    "upgrade_payload: couldn't determine the committee at height {:?}: {:?}",
                    block_height,
                    e
                );
                registry_at_height.clone()
            }
        };
        let staying_members = current_members
            .intersection(&registry_at_height)
            .cloned()
            .collect();

        SubnetMembership {
            current_members,
            staying_members,
        }
    }

    /// Is the node a current member staying even at the new CUP?
    pub fn is_staying(&self, node: &NodeId) -> bool {
        self.staying_members.contains(node)
    }

    /// The permit limits for a membership:
    ///
    /// * `authorization_threshold` — distinct staying signers confirming a
    ///   reboot: the nodes that must be there — quorum (N − f) plus the
    ///   margin m = ⌈log₂ N⌉ − 2. Leaving members cannot sign, so their
    ///   absence is already accounted for;
    /// * `permits` — the maximum number of rebooting nodes: the staying
    ///   members minus the threshold. A leaver reserves a permit without
    ///   rebooting; with all leavers down and every permit rebooting, the
    ///   staying members still hold quorum plus the margin.
    pub fn permit_limits(&self) -> PermitLimits {
        let committee = self.current_members.len();
        let faults = ic_types::consensus::get_faults_tolerated(committee);
        let margin = (committee.next_power_of_two().ilog2() as usize).saturating_sub(2);
        let authorization_threshold = committee - faults + margin;

        PermitLimits {
            permits: self
                .staying_members
                .len()
                .saturating_sub(authorization_threshold),
            authorization_threshold,
        }
    }
}

/// The upgrade actions of a finalized block, empty if it carries none.
pub fn block_upgrade_actions(block: &Block) -> Vec<UpgradePermitAction> {
    match block.payload.as_ref() {
        BlockPayload::Data(data) => {
            UpgradePayload::deserialize(&data.batch.upgrade)
                .unwrap_or_default()
                .actions
        }
        BlockPayload::Summary(_) => vec![],
    }
}

/// The certified upgrade state after applying `actions_by_height`
/// (each tagged with its block height), evaluated at `at_height`.
pub fn fold_upgrade_state(
    state: Option<&Labeled<Arc<ReplicatedState>>>,
    actions_by_height: impl IntoIterator<Item = (Height, Vec<UpgradePermitAction>)>,
) -> UpgradeState {
    let logger = no_op_logger();
    let metrics = NoOpUpgradePermitMetrics;

    let mut state = state
        .map(|s| s.get_ref().system_metadata().upgrade_state.clone())
        .unwrap_or_default();
    for (height, actions) in actions_by_height {
        state.apply(&actions, height, &logger, &metrics);
    }

    state
}

/// The upgrade state at the finalized tip: the certified state folded with
/// the finalized blocks above the certified height.
pub fn upgrade_state_at_tip(
    state_reader: &dyn StateReader<State = ReplicatedState>,
    chain: &dyn ConsensusBlockChain,
) -> UpgradeState {
    let state = state_reader.get_latest_certified_state();

    let anchor_height = state.as_ref().map_or(Height::from(0), |s| s.height());
    fold_upgrade_state(
        state.as_ref(),
        chain
            .iter_above(anchor_height)
            .map(|b| (b.height, block_upgrade_actions(b))),
    )
}

/// Check a share's content, staying signer, signer without an outstanding
/// request, and signature. Returns the signer.
pub fn validate_share(
    share: &UpgradeAuthorizationShare,
    membership: &SubnetMembership,
    upgrade_state: &UpgradeState,
    registry_version: RegistryVersion,
    crypto: &dyn ConsensusCrypto,
) -> Result<(), InvalidUpgradePayloadReason> {
    let signer = share.signature.signer;
    if !membership.is_staying(&signer) {
        return Err(InvalidUpgradePayloadReason::AuthorizeInvalidShare { signer });
    }
    if upgrade_state
        .unauthorized_upgrade_requests
        .contains_key(&signer)
        || upgrade_state.rebooting_nodes.contains(&signer)
    {
        return Err(InvalidUpgradePayloadReason::AuthorizeInvalidShare { signer });
    }
    crypto
        .verify_basic_sig(
            &share.signature.signature,
            &share.content,
            signer,
            registry_version,
        )
        .map_err(|_| InvalidUpgradePayloadReason::AuthorizeInvalidShare { signer })?;

    Ok(())
}

/// Check a share's content, staying signers, signers without outstanding
/// requests, and signatures. Returns the signers.
pub fn validate_shares(
    shares: &BatchSignedAuthorizationShares,
    membership: &SubnetMembership,
    upgrade_state: &UpgradeState,
    registry_version: RegistryVersion,
    crypto: &dyn ConsensusCrypto,
) -> Result<BTreeMap<NodeId, BasicSigOf<UpgradeAuthorizationContent>>, InvalidUpgradePayloadReason>
{
    for signer in shares.signature.signatures_map.keys() {
        if !membership.is_staying(signer) {
            return Err(InvalidUpgradePayloadReason::AuthorizeInvalidShare { signer: *signer });
        }
        if upgrade_state
            .unauthorized_upgrade_requests
            .contains_key(signer)
            || upgrade_state.rebooting_nodes.contains(signer)
        {
            return Err(InvalidUpgradePayloadReason::AuthorizeInvalidShare { signer: *signer });
        }
    }
    crypto
        .verify_basic_sig_batch(&shares.signature, &shares.content, registry_version)
        .map_err(|_| InvalidUpgradePayloadReason::AuthorizeInvalidSignature)?;

    Ok(shares.signature.signatures_map.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_types::PrincipalId;

    fn limits(committee: usize, staying: usize) -> PermitLimits {
        let members = |n: usize| {
            (0..n as u64)
                .map(|i| NodeId::from(PrincipalId::new_node_test_id(i)))
                .collect()
        };

        SubnetMembership {
            current_members: members(committee),
            staying_members: members(staying),
        }
        .permit_limits()
    }

    /// The (permits, threshold) pairs of the design document's table.
    #[test]
    fn test_permits_match_the_documented_table() {
        for (n, permits, threshold) in [
            (4, 1, 3),
            (7, 1, 6),
            (10, 1, 9),
            (13, 2, 11),
            (28, 6, 22),
            (40, 9, 31),
        ] {
            assert_eq!(limits(n, n).permits, permits, "permits for N={n}");
            assert_eq!(
                limits(n, n).authorization_threshold,
                threshold,
                "threshold for N={n}"
            );
        }
    }

    /// Each leaver takes one permit, down to zero; the threshold is
    /// unchanged — leavers cannot sign, so their absence is already
    /// accounted for.
    #[test]
    fn test_leavers_reduce_permits() {
        for (leaving, permits, threshold) in [(0, 2, 11), (1, 1, 11), (2, 0, 11), (3, 0, 11)] {
            assert_eq!(
                limits(13, 13 - leaving).permits,
                permits,
                "permits with {leaving} leavers"
            );
            assert_eq!(
                limits(13, 13 - leaving).authorization_threshold,
                threshold,
                "threshold with {leaving} leavers"
            );
        }
        assert_eq!(limits(40, 37).permits, 6);
    }
}
