//! The upgrade permit protocol for the Phase-2 rolling GuestOS reboots.
//!
//! Reboot permits are requested in blocks, authorized by threshold share
//! collections gossiped between replicas, and returned after the reboot.
//!
//! This crate root holds the kernel shared by the payload section
//! (builder/validator) and the share signer (the pool manager): membership
//! views and share validation. Membership spans the registry versions from
//! the oldest one still in use by the block's summary to the block's: the
//! current members are the union of those memberships, the staying members
//! their intersection.

use ic_consensus_utils::crypto::ConsensusCrypto;
use ic_consensus_utils::membership::{Membership, MembershipError};
use ic_interfaces::consensus_pool::ConsensusBlockChain;
use ic_interfaces::upgrade::InvalidUpgradePayloadReason;
use ic_interfaces_state_manager::StateReader;
use ic_logger::replica_logger::no_op_logger;
use ic_replicated_state::metadata_state::UpgradeState;
use ic_replicated_state::{NoOpUpgradePermitMetrics, ReplicatedState};
use ic_types::NumberOfNodes;
use ic_types::consensus::upgrade::UpgradePermitAction;
use ic_types::consensus::{
    BatchSignedAuthorizationShares, Block, BlockPayload, UpgradeAuthorizationContent,
    UpgradeAuthorizationShare,
};
use ic_types::crypto::BasicSigOf;
use ic_types::{Height, NodeId, RegistryVersion, batch::UpgradePayload};
use std::collections::{BTreeMap, BTreeSet};

pub mod payload_builder;

use membership::SubnetMembership;
pub mod membership {
    use super::*;

    pub struct SubnetMembership {
        /// The union of the subnet's memberships at every registry version
        /// from the oldest one still in use by the block's summary to the
        /// block's: every node that may still sit in one of the subnet's
        /// committees.
        current_members: BTreeSet<NodeId>,
        /// The intersection of those memberships: the current members staying
        /// even at the new CUP.
        staying_members: BTreeSet<NodeId>,
    }

    impl SubnetMembership {
        /// Subnet membership from the oldest registry version still in use by
        /// the block's summary to the block's registry version. Fails if any
        /// of them is unavailable locally: callers must defer, since any
        /// substitute could change which payloads are valid.
        pub fn new(
            membership: &Membership,
            block_height: Height,
            block_registry_version: RegistryVersion,
        ) -> Result<SubnetMembership, MembershipError> {
            let oldest_registry_version = membership
                .get_oldest_registry_version_in_use(block_height)?
                .min(block_registry_version);
            let memberships: Vec<BTreeSet<NodeId>> = (oldest_registry_version.get()
                ..=block_registry_version.get())
                .map(|version| {
                    membership
                        .get_nodes_at_version(RegistryVersion::from(version))
                        .map(|nodes| nodes.into_iter().collect())
                })
                .collect::<Result<_, _>>()?;

            Ok(SubnetMembership {
                current_members: memberships.iter().flatten().copied().collect(),
                staying_members: memberships
                    .into_iter()
                    .reduce(|mut staying, members| {
                        staying.retain(|node| members.contains(node));
                        staying
                    })
                    .unwrap_or_default(),
            })
        }

        /// Is the node a current member?
        pub fn is_member(&self, node: &NodeId) -> bool {
            self.current_members.contains(node)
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
                permits: NumberOfNodes::new(
                    self.staying_members
                        .len()
                        .saturating_sub(authorization_threshold) as u32,
                ),
                authorization_threshold: NumberOfNodes::new(authorization_threshold as u32),
            }
        }
    }

    // Tests must live here to be able to construct a SubnetMembership directly
    #[cfg(test)]
    mod tests {
        use super::*;
        use ic_types::PrincipalId;
        use ic_types::consensus::get_faults_tolerated;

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
                assert_eq!(limits(n, n).permits.get(), permits, "permits for N={n}");
                assert_eq!(
                    limits(n, n).authorization_threshold.get(),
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
                    limits(13, 13 - leaving).permits.get(),
                    permits,
                    "permits with {leaving} leavers"
                );
                assert_eq!(
                    limits(13, 13 - leaving).authorization_threshold.get(),
                    threshold,
                    "threshold with {leaving} leavers"
                );
            }
            assert_eq!(limits(40, 37).permits.get(), 6);
        }

        /// Without fault tolerance (N ≤ 3) nobody may reboot: the threshold
        /// is the whole committee.
        #[test]
        fn test_small_committees_get_no_permits() {
            for n in 1..=3 {
                assert_eq!(limits(n, n).permits.get(), 0, "permits for N={n}");
                assert_eq!(
                    limits(n, n).authorization_threshold.get() as usize,
                    n,
                    "threshold for N={n}"
                );
            }
        }

        /// The safety argument for every committee size and number of
        /// leavers: the threshold lies between the quorum and the committee
        /// and ignores leavers, there are never more reboots than tolerated
        /// faults, and with every permit rebooting the staying members still
        /// meet the threshold.
        #[test]
        fn test_permit_limits_keep_quorum_plus_margin() {
            for committee in 1..=100 {
                let faults = get_faults_tolerated(committee);
                let threshold = limits(committee, committee).authorization_threshold.get() as usize;
                assert!(
                    (committee - faults..=committee).contains(&threshold),
                    "N={committee}: threshold {threshold} is not between quorum and committee"
                );

                let mut previous_permits = 0;
                for staying in 0..=committee {
                    let PermitLimits {
                        permits,
                        authorization_threshold,
                    } = limits(committee, staying);
                    let permits = permits.get() as usize;
                    let case = format!("N={committee}, staying={staying}");
                    assert_eq!(authorization_threshold.get() as usize, threshold, "{case}");
                    assert!(permits <= faults, "{case}: {permits} permits");
                    assert!(
                        permits == 0 || staying - permits >= threshold,
                        "{case}: {permits} permits"
                    );
                    assert!(
                        permits == previous_permits || permits == previous_permits + 1,
                        "{case}: one more staying member changed the permits by more than one"
                    );
                    previous_permits = permits;
                }
            }
        }
    }
}

pub struct PermitLimits {
    /// The maximum number of rebooting nodes (staying minus the threshold).
    permits: NumberOfNodes,
    /// The number of distinct staying signers required to authorize a
    /// reboot: the nodes that must be there (quorum + margin).
    authorization_threshold: NumberOfNodes,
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
    state: &ReplicatedState,
    actions_by_height: impl IntoIterator<Item = (Height, Vec<UpgradePermitAction>)>,
) -> UpgradeState {
    let logger = no_op_logger();
    let metrics = NoOpUpgradePermitMetrics;

    let mut upgrade_state = state.system_metadata().upgrade_state.clone();
    for (height, actions) in actions_by_height {
        upgrade_state.apply(&actions, height, &logger, &metrics);
    }

    upgrade_state
}

/// The upgrade state at the finalized tip: the certified state folded with
/// the finalized blocks above the certified height. `None` (defer) until
/// there is a certified state and `chain` covers every block above it.
pub fn upgrade_state_at_tip(
    state_reader: &dyn StateReader<State = ReplicatedState>,
    chain: &dyn ConsensusBlockChain,
) -> Option<UpgradeState> {
    let state = state_reader.get_latest_certified_state()?;
    // The finalized chain starts at the latest summary block, which can be
    // above the certified height: the fold would skip the blocks in between.
    if chain.get_block_by_height(state.height()).is_err() {
        return None;
    }

    Some(fold_upgrade_state(
        state.get_ref(),
        chain
            .iter_above(state.height())
            .map(|b| (b.height, block_upgrade_actions(b))),
    ))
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
        return Err(InvalidUpgradePayloadReason::AuthorizeFromLeavingNode { signer });
    }
    if upgrade_state.has_request(&signer) {
        return Err(InvalidUpgradePayloadReason::AuthorizeFromUpgradingNode { signer });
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
            return Err(InvalidUpgradePayloadReason::AuthorizeFromLeavingNode { signer: *signer });
        }
        if upgrade_state.has_request(signer) {
            return Err(InvalidUpgradePayloadReason::AuthorizeFromUpgradingNode {
                signer: *signer,
            });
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
    use ic_consensus_mocks::DependenciesBuilder;
    use ic_interfaces::consensus_pool::ConsensusBlockChainErr;
    use ic_interfaces_mocks::crypto::MockCrypto;
    use ic_interfaces_state_manager::Labeled;
    use ic_registry_subnet_type::SubnetType;
    use ic_test_utilities::artifact_pool_config::with_test_pool_config;
    use ic_test_utilities::state_manager::RefMockStateManager;
    use ic_test_utilities_registry::SubnetRecordBuilder;
    use ic_test_utilities_types::ids::{node_test_id, subnet_test_id, test_replica_version};
    use ic_types::NumBytes;
    use ic_types::batch::{BatchPayload, ValidationContext};
    use ic_types::consensus::dkg::DkgSummary;
    use ic_types::consensus::{DataPayload, Payload, Rank, SummaryPayload, UpgradePermitRequest};
    use ic_types::crypto::{BasicSig, CryptoError, CryptoHash, CryptoHashOf, crypto_hash};
    use ic_types::signature::{BasicSignature, BasicSignatureBatch};
    use ic_types::time::UNIX_EPOCH;
    use std::sync::Arc;

    fn nodes(ids: impl IntoIterator<Item = u64>) -> BTreeSet<NodeId> {
        ids.into_iter().map(node_test_id).collect()
    }

    fn upgrade_state(requests: &[(u64, u64)], rebooting: &[u64]) -> UpgradeState {
        UpgradeState {
            unauthorized_upgrade_requests: requests
                .iter()
                .map(|&(node, height)| (node_test_id(node), Height::from(height)))
                .collect(),
            rebooting_nodes: nodes(rebooting.iter().copied()),
        }
    }

    fn request(requestor: u64) -> UpgradePermitAction {
        UpgradePermitAction::RequestPermit(UpgradePermitRequest {
            requestor: node_test_id(requestor),
        })
    }

    fn authorize(requestor: u64, request_height: u64, signers: &[u64]) -> UpgradePermitAction {
        UpgradePermitAction::AuthorizePermit(shares(requestor, request_height, signers))
    }

    fn return_permit(node: u64) -> UpgradePermitAction {
        UpgradePermitAction::ReturnPermit {
            node: node_test_id(node),
        }
    }

    fn expire_permit(node: u64) -> UpgradePermitAction {
        UpgradePermitAction::ExpirePermit {
            node: node_test_id(node),
        }
    }

    fn content(requestor: u64, request_height: u64) -> UpgradeAuthorizationContent {
        UpgradeAuthorizationContent {
            requestor: node_test_id(requestor),
            request_height: Height::from(request_height),
        }
    }

    /// A distinct fake signature per signer, so that mix-ups show.
    fn signature(signer: u64) -> BasicSigOf<UpgradeAuthorizationContent> {
        BasicSigOf::new(BasicSig(signer.to_be_bytes().to_vec()))
    }

    fn share(signer: u64, requestor: u64, request_height: u64) -> UpgradeAuthorizationShare {
        UpgradeAuthorizationShare {
            content: content(requestor, request_height),
            signature: BasicSignature {
                signature: signature(signer),
                signer: node_test_id(signer),
            },
        }
    }

    fn shares(
        requestor: u64,
        request_height: u64,
        signers: &[u64],
    ) -> BatchSignedAuthorizationShares {
        BatchSignedAuthorizationShares {
            content: content(requestor, request_height),
            signature: BasicSignatureBatch {
                signatures_map: signers
                    .iter()
                    .map(|&signer| (node_test_id(signer), signature(signer)))
                    .collect(),
            },
        }
    }

    fn crypto_error() -> CryptoError {
        CryptoError::InvalidArgument {
            message: "invalid signature".to_string(),
        }
    }

    fn block(height: u64, payload: BlockPayload) -> Block {
        Block::new(
            CryptoHashOf::from(CryptoHash::for_test()),
            Payload::new(crypto_hash, payload),
            Height::from(height),
            Rank(0),
            ValidationContext {
                registry_version: RegistryVersion::from(1),
                certified_height: Height::from(0),
                time: UNIX_EPOCH,
            },
            test_replica_version(),
        )
    }

    fn data_block_with_bytes(height: u64, upgrade: Vec<u8>) -> Block {
        block(
            height,
            BlockPayload::Data(DataPayload {
                batch: BatchPayload {
                    upgrade,
                    ..BatchPayload::default()
                },
                ..DataPayload::new_empty(Height::from(0))
            }),
        )
    }

    fn data_block(height: u64, actions: Vec<UpgradePermitAction>) -> Block {
        let bytes = UpgradePayload { actions }.serialize_with_limit(NumBytes::new(u64::MAX));
        data_block_with_bytes(height, bytes)
    }

    fn summary_block(height: u64) -> Block {
        block(
            height,
            BlockPayload::Summary(SummaryPayload {
                dkg: DkgSummary::default(),
                idkg: None,
            }),
        )
    }

    /// A finalized chain that, like the real one, iterates strictly above
    /// the given height.
    struct TestChain(BTreeMap<Height, Block>);

    impl ConsensusBlockChain for TestChain {
        fn tip(&self) -> &Block {
            self.0.values().next_back().expect("empty chain")
        }

        fn get_block_by_height(&self, height: Height) -> Result<&Block, ConsensusBlockChainErr> {
            self.0
                .get(&height)
                .ok_or(ConsensusBlockChainErr::BlockNotFound(height))
        }

        fn len(&self) -> usize {
            self.0.len()
        }

        fn iter_above(&self, height: Height) -> Box<dyn Iterator<Item = &Block> + '_> {
            Box::new(self.0.range(height.increment()..).map(|(_, block)| block))
        }
    }

    /// Requests at heights 1, 2 and 3 (summary at 4), node 3 is authorized
    /// at 5 and node 4 requests at 6.
    fn test_chain() -> TestChain {
        TestChain(
            [
                data_block(1, vec![request(1)]),
                data_block(2, vec![request(2)]),
                data_block(3, vec![request(3)]),
                summary_block(4),
                data_block(5, vec![authorize(3, 3, &[0])]),
                data_block(6, vec![request(4)]),
            ]
            .into_iter()
            .map(|block| (block.height, block))
            .collect(),
        )
    }

    fn replicated_state(upgrade_state: UpgradeState) -> ReplicatedState {
        let mut state = ReplicatedState::new(subnet_test_id(0), SubnetType::Application);
        state.metadata.upgrade_state = upgrade_state;
        state
    }

    fn certified_state(height: u64, upgrade_state: UpgradeState) -> Labeled<Arc<ReplicatedState>> {
        Labeled::new(
            Height::from(height),
            Arc::new(replicated_state(upgrade_state)),
        )
    }

    fn mock_state_reader(certified: Option<Labeled<Arc<ReplicatedState>>>) -> RefMockStateManager {
        let state_reader = RefMockStateManager::default();
        state_reader
            .get_mut()
            .expect_get_latest_certified_state()
            .return_const(certified);
        state_reader
    }

    // The test subnet has nodes 0 to 5 at registry version 1 (the genesis
    // summary's); at version 2, node 5 has left and node 6 has joined. For
    // share validation, node 3 requested a reboot at height 10 and node 4 is
    // rebooting, so only nodes 0 to 2 can vouch for node 3. Shares are
    // verified at registry version 7.
    const REQUESTOR: u64 = 3;
    const REQUEST_HEIGHT: u64 = 10;
    const REBOOTING: u64 = 4;
    const LEAVING: u64 = 5;
    const JOINING: u64 = 6;
    const REGISTRY_VERSION: u64 = 7;

    /// Runs `test` on the test subnet's membership. With a DKG interval of 9,
    /// the genesis summary knows the committee for heights 0 to 19.
    fn with_membership(test: impl FnOnce(&Membership)) {
        with_test_pool_config(|pool_config| {
            let record = |ids: BTreeSet<NodeId>| {
                SubnetRecordBuilder::from(&ids.into_iter().collect::<Vec<_>>()).build()
            };
            let dependencies = DependenciesBuilder::single_subnet(
                pool_config,
                subnet_test_id(0),
                vec![
                    (1, record(nodes(0..=5))),
                    (2, record(nodes([0, 1, 2, 3, 4, 6]))),
                ],
            )
            .with_dkg_interval_length(9)
            .build();

            test(&dependencies.membership);
        })
    }

    /// The current and the staying members among the test subnet's nodes.
    fn members(membership: &SubnetMembership) -> (BTreeSet<NodeId>, BTreeSet<NodeId>) {
        let all = nodes(0..=6);
        (
            all.iter()
                .filter(|node| membership.is_member(node))
                .copied()
                .collect(),
            all.into_iter()
                .filter(|node| membership.is_staying(node))
                .collect(),
        )
    }

    /// Runs `test` on the membership at height 1 and registry version 2:
    /// nodes 0 to 6, all but nodes 5 (leaving) and 6 (joining) staying.
    fn with_share_membership(test: impl FnOnce(&SubnetMembership)) {
        with_membership(|membership| {
            test(
                &SubnetMembership::new(membership, Height::from(1), RegistryVersion::from(2))
                    .unwrap(),
            )
        })
    }

    fn share_upgrade_state() -> UpgradeState {
        upgrade_state(&[(REQUESTOR, REQUEST_HEIGHT)], &[REBOOTING])
    }

    /// Signers that cannot vouch for a reboot, and why: they are rejected
    /// before any signature is verified.
    fn ineligible_signers() -> [(u64, InvalidUpgradePayloadReason, &'static str); 4] {
        let from_leaving = |signer| InvalidUpgradePayloadReason::AuthorizeFromLeavingNode {
            signer: node_test_id(signer),
        };
        let from_upgrading = |signer| InvalidUpgradePayloadReason::AuthorizeFromUpgradingNode {
            signer: node_test_id(signer),
        };
        [
            (LEAVING, from_leaving(LEAVING), "a leaving member"),
            (JOINING, from_leaving(JOINING), "a joining member"),
            (
                REQUESTOR,
                from_upgrading(REQUESTOR),
                "the requestor, with an outstanding request",
            ),
            (REBOOTING, from_upgrading(REBOOTING), "a rebooting node"),
        ]
    }

    /// Current members are in the registry at any version from the summary's
    /// oldest one in use to the block's, staying members at all of them:
    /// leavers and joiners are members, but neither stays.
    #[test]
    fn test_subnet_membership_staying_members() {
        with_membership(|membership| {
            let m = SubnetMembership::new(membership, Height::from(1), RegistryVersion::from(2))
                .unwrap();
            assert_eq!(members(&m), (nodes(0..=6), nodes(0..=4)));

            // Without a registry change, the whole committee stays.
            let m = SubnetMembership::new(membership, Height::from(1), RegistryVersion::from(1))
                .unwrap();
            assert_eq!(members(&m), (nodes(0..=5), nodes(0..=5)));
        });
    }

    /// Without a summary covering the height, the membership is unknown:
    /// nothing may stand in for the committee.
    #[test]
    fn test_subnet_membership_fails_without_a_summary() {
        with_membership(|membership| {
            let height = Height::from(100);
            assert_eq!(
                SubnetMembership::new(membership, height, RegistryVersion::from(2)).err(),
                Some(MembershipError::UnableToRetrieveDkgSummary(height))
            );
        });
    }

    /// Without the block's registry version, the membership is unknown too.
    #[test]
    fn test_subnet_membership_fails_without_the_registry_version() {
        with_membership(|membership| {
            assert!(matches!(
                SubnetMembership::new(membership, Height::from(1), RegistryVersion::from(3)).err(),
                Some(MembershipError::RegistryClientError(_))
            ));
        });
    }

    #[test]
    fn test_block_upgrade_actions_decodes_data_blocks() {
        let actions = vec![
            request(1),
            authorize(2, 1, &[0, 3]),
            return_permit(4),
            expire_permit(5),
        ];

        assert_eq!(
            block_upgrade_actions(&data_block(7, actions.clone())),
            actions
        );
    }

    #[test]
    fn test_block_upgrade_actions_are_empty_without_an_upgrade_section() {
        assert_eq!(block_upgrade_actions(&data_block(1, vec![])), vec![]);
        assert_eq!(block_upgrade_actions(&summary_block(1)), vec![]);
    }

    /// Undecodable bytes yield no actions rather than a panic.
    #[test]
    fn test_block_upgrade_actions_ignore_undecodable_bytes() {
        assert_eq!(
            block_upgrade_actions(&data_block_with_bytes(1, vec![0xFF, 0xFF])),
            vec![]
        );
    }

    /// Requests are recorded at their block's height, authorizations turn
    /// them into reboots, and returns and expiries free the slots again.
    #[test]
    fn test_fold_upgrade_state_follows_the_permit_lifecycle() {
        let blocks = [
            (Height::from(1), vec![request(1)]),
            (Height::from(2), vec![request(2)]),
            (Height::from(3), vec![authorize(1, 1, &[0])]),
            (Height::from(4), vec![]),
            (Height::from(5), vec![request(3), return_permit(1)]),
            (
                Height::from(6),
                vec![expire_permit(2), authorize(3, 5, &[0])],
            ),
            (Height::from(7), vec![expire_permit(3)]),
        ];
        let empty = replicated_state(UpgradeState::default());
        let fold = |n: usize| fold_upgrade_state(&empty, blocks[..n].iter().cloned());

        assert_eq!(fold(2), upgrade_state(&[(1, 1), (2, 2)], &[]));
        assert_eq!(fold(4), upgrade_state(&[(2, 2)], &[1]));
        assert_eq!(fold(5), upgrade_state(&[(2, 2), (3, 5)], &[]));
        assert_eq!(fold(6), upgrade_state(&[], &[3]));
        assert_eq!(fold(7), UpgradeState::default());
    }

    /// Entries of the certified state carry over: node 4's request as is,
    /// node 1's request and node 2's reboot advanced by the blocks.
    #[test]
    fn test_fold_upgrade_state_continues_from_the_certified_state() {
        let certified = replicated_state(upgrade_state(&[(1, 2), (4, 3)], &[2]));

        let state = fold_upgrade_state(
            &certified,
            [
                (Height::from(5), vec![authorize(1, 2, &[0])]),
                (Height::from(6), vec![return_permit(2), request(3)]),
            ],
        );

        assert_eq!(state, upgrade_state(&[(3, 6), (4, 3)], &[1]));
    }

    /// The certified state is authoritative up to its height: only blocks
    /// above it are applied. (Here it lacks the requests of blocks 1 and 2,
    /// so applying them again would show.)
    #[test]
    fn test_upgrade_state_at_tip_applies_the_blocks_above_the_certified_height() {
        let state_reader = mock_state_reader(Some(certified_state(2, UpgradeState::default())));

        assert_eq!(
            upgrade_state_at_tip(&state_reader, &test_chain()),
            Some(upgrade_state(&[(4, 6)], &[3]))
        );
    }

    /// Without a certified state, the upgrade state is unknown.
    #[test]
    fn test_upgrade_state_at_tip_defers_without_certified_state() {
        let state_reader = mock_state_reader(None);

        assert_eq!(upgrade_state_at_tip(&state_reader, &test_chain()), None);
    }

    /// A chain starting above the certified height (as after a new summary)
    /// would skip the blocks in between, so the upgrade state is unknown.
    #[test]
    fn test_upgrade_state_at_tip_defers_when_the_chain_misses_blocks() {
        let state_reader = mock_state_reader(Some(certified_state(2, UpgradeState::default())));
        let chain = TestChain(test_chain().0.split_off(&Height::from(4)));

        assert_eq!(upgrade_state_at_tip(&state_reader, &chain), None);
    }

    #[test]
    fn test_upgrade_state_at_tip_without_newer_blocks_is_the_certified_state() {
        let certified = upgrade_state(&[(1, 1)], &[2]);
        let state_reader = mock_state_reader(Some(certified_state(6, certified.clone())));

        assert_eq!(
            upgrade_state_at_tip(&state_reader, &test_chain()),
            Some(certified)
        );
    }

    /// An eligible signer's share is checked against its own signature, the
    /// signed content and the given registry version.
    #[test]
    fn test_validate_share_verifies_an_eligible_signer() {
        with_share_membership(|membership| {
            for signer in 0..=2 {
                let share = share(signer, REQUESTOR, REQUEST_HEIGHT);
                let expected = share.clone();
                let mut crypto = MockCrypto::new();
                crypto
                    .expect_verify_basic_sig_upgrade_permit_request()
                    .withf(move |signature, content, node, registry_version| {
                        *signature == expected.signature.signature
                            && *content == expected.content
                            && *node == expected.signature.signer
                            && *registry_version == RegistryVersion::from(REGISTRY_VERSION)
                    })
                    .times(1)
                    .returning(|_, _, _, _| Ok(()));

                assert_eq!(
                    validate_share(
                        &share,
                        membership,
                        &share_upgrade_state(),
                        RegistryVersion::from(REGISTRY_VERSION),
                        &crypto,
                    ),
                    Ok(()),
                    "signer {signer}"
                );
            }
        });
    }

    #[test]
    fn test_validate_share_rejects_ineligible_signers() {
        with_share_membership(|membership| {
            for (signer, reason, case) in ineligible_signers() {
                // No expectations: verifying a signature would panic.
                let crypto = MockCrypto::new();

                assert_eq!(
                    validate_share(
                        &share(signer, REQUESTOR, REQUEST_HEIGHT),
                        membership,
                        &share_upgrade_state(),
                        RegistryVersion::from(REGISTRY_VERSION),
                        &crypto,
                    ),
                    Err(reason),
                    "{case}"
                );
            }
        });
    }

    #[test]
    fn test_validate_share_rejects_an_invalid_signature() {
        with_share_membership(|membership| {
            let mut crypto = MockCrypto::new();
            crypto
                .expect_verify_basic_sig_upgrade_permit_request()
                .times(1)
                .returning(|_, _, _, _| Err(crypto_error()));

            assert_eq!(
                validate_share(
                    &share(1, REQUESTOR, REQUEST_HEIGHT),
                    membership,
                    &share_upgrade_state(),
                    RegistryVersion::from(REGISTRY_VERSION),
                    &crypto,
                ),
                Err(InvalidUpgradePayloadReason::AuthorizeInvalidShare {
                    signer: node_test_id(1)
                })
            );
        });
    }

    /// The batch is verified as a whole against the signed content and the
    /// given registry version, and its signatures are returned.
    #[test]
    fn test_validate_shares_returns_the_verified_signatures() {
        with_share_membership(|membership| {
            let batch = shares(REQUESTOR, REQUEST_HEIGHT, &[0, 1, 2]);
            let expected = batch.clone();
            let mut crypto = MockCrypto::new();
            crypto
                .expect_verify_basic_sig_batch_upgrade_permit_request()
                .withf(move |signatures, content, registry_version| {
                    signatures.signatures_map == expected.signature.signatures_map
                        && *content == expected.content
                        && *registry_version == RegistryVersion::from(REGISTRY_VERSION)
                })
                .times(1)
                .returning(|_, _, _| Ok(()));

            assert_eq!(
                validate_shares(
                    &batch,
                    membership,
                    &share_upgrade_state(),
                    RegistryVersion::from(REGISTRY_VERSION),
                    &crypto,
                ),
                Ok(batch.signature.signatures_map.clone())
            );
        });
    }

    /// One ineligible signer fails the whole batch.
    #[test]
    fn test_validate_shares_rejects_ineligible_signers() {
        with_share_membership(|membership| {
            for (signer, reason, case) in ineligible_signers() {
                // No expectations: verifying a signature would panic.
                let crypto = MockCrypto::new();

                assert_eq!(
                    validate_shares(
                        &shares(REQUESTOR, REQUEST_HEIGHT, &[0, 1, 2, signer]),
                        membership,
                        &share_upgrade_state(),
                        RegistryVersion::from(REGISTRY_VERSION),
                        &crypto,
                    ),
                    Err(reason),
                    "{case}"
                );
            }
        });
    }

    #[test]
    fn test_validate_shares_rejects_an_invalid_batch_signature() {
        with_share_membership(|membership| {
            let mut crypto = MockCrypto::new();
            crypto
                .expect_verify_basic_sig_batch_upgrade_permit_request()
                .times(1)
                .returning(|_, _, _| Err(crypto_error()));

            assert_eq!(
                validate_shares(
                    &shares(REQUESTOR, REQUEST_HEIGHT, &[0, 1, 2]),
                    membership,
                    &share_upgrade_state(),
                    RegistryVersion::from(REGISTRY_VERSION),
                    &crypto,
                ),
                Err(InvalidUpgradePayloadReason::AuthorizeInvalidSignature)
            );
        });
    }
}
