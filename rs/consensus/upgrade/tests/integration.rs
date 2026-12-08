//! Integration tests for the upgrade permit protocol: the pool manager
//! (signer), the share pools with simulated gossip, the payload builder, and
//! the validator, driven through a test consensus pool via the [`TestFixture`].

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, RwLock};

use ic_artifact_pool::upgrade_permit_auth_pool::UpgradePermitAuthPoolImpl;
use ic_config::artifact_pool::ArtifactPoolConfig;
use ic_consensus_mocks::DependenciesBuilder;
use ic_consensus_upgrade::payload_builder::UpgradePayloadBuilder;
use ic_consensus_upgrade::pool_manager::UpgradePermitAuthPoolManager;
use ic_consensus_upgrade::{permit_limits, subnet_membership};
use ic_consensus_utils::crypto::ConsensusCrypto;
use ic_consensus_utils::membership::Membership;
use ic_interfaces::batch_payload::{BatchPayloadBuilder, PastPayload, ProposalContext};
use ic_interfaces::consensus::{InvalidPayloadReason, PayloadValidationError};
use ic_interfaces::p2p::consensus::{MutablePool, PoolMutationsProducer, UnvalidatedArtifact};
use ic_interfaces::upgrade::InvalidUpgradePayloadReason;
use ic_interfaces::upgrade_permit_auth::UpgradePermitAuthPool;
use ic_interfaces::validation::ValidationError;
use ic_interfaces_registry::RegistryClient;
use ic_interfaces_state_manager::Labeled;
use ic_logger::replica_logger::no_op_logger;
use ic_metrics::MetricsRegistry;
use ic_registry_client_fake::FakeRegistryClient;
use ic_registry_proto_data_provider::ProtoRegistryDataProvider;
use ic_registry_subnet_type::SubnetType;
use ic_replicated_state::ReplicatedState;
use ic_replicated_state::metadata_state::UpgradeState;
use ic_replicated_state::testing::FakeUpgradePermitMetrics;
use ic_test_artifact_pool::consensus_pool::TestConsensusPool;
use ic_test_utilities::artifact_pool_config::with_test_pool_config;
use ic_test_utilities::state_manager::RefMockStateManager;
use ic_test_utilities_consensus::fake::FakeContentSigner;
use ic_test_utilities_registry::{SubnetRecordBuilder, add_subnet_record};
use ic_test_utilities_types::ids::{node_test_id, subnet_test_id};
use ic_types::batch::{BatchPayload, UpgradePayload, ValidationContext};
use ic_types::consensus::upgrade::{UpgradePermitAction, UpgradePermitRequest};
use ic_types::consensus::{
    BatchSignedAuthorizationShares, BlockPayload, BlockProposal, DataPayload, Payload,
    UpgradeAuthorizationContent, UpgradeAuthorizationShare,
};
use ic_types::crypto::{BasicSig, BasicSigOf, CryptoHash, CryptoHashOf};
use ic_types::signature::{BasicSignature, BasicSignatureBatch};
use ic_types::time::UNIX_EPOCH;
use ic_types::{Height, NodeId, NumBytes, RegistryVersion};

const MAX_SIZE: NumBytes = NumBytes::new(1024 * 1024);

/// A simulated subnet: per node a share pool and a signing pool manager,
/// plus one payload builder per `(node, needs_reboot)` and a test consensus
/// pool whose finalized blocks drive everything. The committed
/// [`UpgradeState`] is folded as the blocks finalize.
struct TestFixture {
    nodes: Vec<NodeId>,
    pool: TestConsensusPool,
    membership: Arc<Membership>,
    state_manager: Arc<RefMockStateManager>,
    crypto: Arc<dyn ConsensusCrypto>,
    registry_data_provider: Arc<ProtoRegistryDataProvider>,
    registry: Arc<FakeRegistryClient>,
    needs_reboot: bool,
    rebooted: bool,
    pools: Vec<Arc<RwLock<UpgradePermitAuthPoolImpl>>>,
    managers: Vec<UpgradePermitAuthPoolManager>,
    committed: UpgradeState,
    /// Finalized blocks: `(height, upgrade payload bytes)`.
    blocks: Vec<(Height, Vec<u8>)>,
}

impl TestFixture {
    fn new(num_nodes: u64, pool_config: ArtifactPoolConfig) -> Self {
        let nodes: Vec<NodeId> = (0..num_nodes).map(node_test_id).collect();
        let deps = DependenciesBuilder::single_subnet(
            pool_config,
            subnet_test_id(0),
            vec![(1, SubnetRecordBuilder::from(&nodes).build())],
        )
        .without_state_manager_expectations()
        .build();
        let ic_consensus_mocks::Dependencies {
            crypto,
            membership,
            state_manager,
            registry_data_provider,
            registry,
            pool,
            ..
        } = deps;
        let state = Arc::new(ReplicatedState::new(
            subnet_test_id(0),
            SubnetType::Application,
        ));
        // `get_state_at` is called by the DKG payload builder when the pool
        // fabricates blocks; `get_latest_certified_state` by the upgrade
        // payload builder. Tests that only resolve membership or validate
        // synthetic payloads may call neither.
        state_manager
            .get_mut()
            .expect_get_state_at()
            .times(0..)
            .return_const(Ok(Labeled::new(Height::new(0), state.clone())));
        state_manager
            .get_mut()
            .expect_get_latest_certified_state()
            .times(0..)
            .return_const(Some(Labeled::new(Height::new(0), state)));

        let block_cache = pool.get_block_cache();
        let pools: Vec<_> = (0..num_nodes)
            .map(|_| {
                Arc::new(RwLock::new(UpgradePermitAuthPoolImpl::new(
                    MetricsRegistry::new(),
                    no_op_logger(),
                )))
            })
            .collect();
        let managers: Vec<_> = nodes
            .iter()
            .map(|node| {
                UpgradePermitAuthPoolManager::new(
                    *node,
                    crypto.clone(),
                    block_cache.clone(),
                    membership.clone(),
                    state_manager.clone(),
                    no_op_logger(),
                )
            })
            .collect();
        Self {
            needs_reboot: true,
            rebooted: false,
            nodes,
            pool,
            membership,
            state_manager,
            crypto,
            registry_data_provider,
            registry,
            pools,
            managers,
            committed: UpgradeState::default(),
            blocks: vec![],
        }
    }

    fn node(&self, i: usize) -> NodeId {
        self.nodes[i]
    }

    fn committed(&self) -> &UpgradeState {
        &self.committed
    }

    /// Assert the committed state respects the permits: holders (staying
    /// or leaving) never exceed the maximum number of rebooting nodes.
    fn assert_permits(&self) {
        let membership = subnet_membership(
            &self.membership,
            self.next_height(),
            self.registry.get_latest_version(),
            &no_op_logger(),
        );
        let limits = permit_limits(&membership);
        let holders = self.committed.slots_in_use();
        assert!(
            holders <= limits.permits,
            "permits violated: {} permit holders, {} allowed",
            holders,
            limits.permits
        );
    }

    fn validated_shares(&self, node: usize) -> usize {
        self.pools[node]
            .read()
            .unwrap()
            .get_validated_shares()
            .count()
    }

    fn unvalidated_shares(&self, node: usize) -> usize {
        self.pools[node]
            .read()
            .unwrap()
            .get_unvalidated_shares()
            .count()
    }

    fn next_height(&self) -> Height {
        self.pool
            .get_block_cache()
            .finalized_chain()
            .tip()
            .height
            .increment()
    }

    fn builder(&self, node: usize, needs_reboot: bool) -> UpgradePayloadBuilder {
        UpgradePayloadBuilder::new(
            self.nodes[node],
            self.membership.clone(),
            self.state_manager.clone(),
            self.pools[node].clone() as Arc<RwLock<dyn UpgradePermitAuthPool>>,
            self.crypto.clone(),
            needs_reboot,
            no_op_logger(),
        )
    }

    /// The node's actions for its next block, given the finalized blocks so
    /// far.
    fn build(&self, node: usize, needs_reboot: bool) -> Vec<UpgradePermitAction> {
        self.build_at(node, needs_reboot, RegistryVersion::new(1))
    }

    /// Like [`TestFixture::build`], with the block's context pinning the
    /// given registry version.
    fn build_at(
        &self,
        node: usize,
        needs_reboot: bool,
        registry_version: RegistryVersion,
    ) -> Vec<UpgradePermitAction> {
        let past: Vec<_> = self
            .blocks
            .iter()
            .map(|(height, payload)| past_payload(*height, payload))
            .collect();
        let context = ValidationContext {
            certified_height: Height::new(0),
            registry_version,
            time: UNIX_EPOCH,
        };
        let payload = self.builder(node, needs_reboot).build_payload(
            self.next_height(),
            MAX_SIZE,
            &past,
            &context,
        );
        UpgradePayload::deserialize(&payload)
            .expect("built upgrade payload must decode")
            .actions
    }

    /// Finalize a block carrying the given actions and fold them into the
    /// committed state.
    fn finalize(&mut self, actions: Vec<UpgradePermitAction>) {
        let payload = UpgradePayload { actions }.serialize_with_limit(MAX_SIZE);
        let (height, block) = finalize_upgrade_block(&mut self.pool, payload);
        self.committed.apply(
            &UpgradePayload::deserialize(&block)
                .expect("finalized upgrade payload must decode")
                .actions,
            height,
            &no_op_logger(),
            &FakeUpgradePermitMetrics::default(),
        );
        self.blocks.push((height, block));
    }

    /// Validate the actions as the block of `proposer` at the given
    /// registry version, from the perspective of every node.
    fn validation_results(
        &self,
        proposer: usize,
        actions: &[UpgradePermitAction],
        registry_version: RegistryVersion,
    ) -> Vec<(NodeId, Result<NumBytes, PayloadValidationError>)> {
        let payload = UpgradePayload {
            actions: actions.to_vec(),
        }
        .serialize_with_limit(MAX_SIZE);
        let past: Vec<_> = self
            .blocks
            .iter()
            .map(|(height, payload)| past_payload(*height, payload))
            .collect();
        let context = ValidationContext {
            certified_height: Height::new(0),
            registry_version,
            time: UNIX_EPOCH,
        };
        (0..self.nodes.len())
            .map(|validator| {
                let result = self.builder(validator, self.rebooted).validate_payload(
                    self.next_height(),
                    &ProposalContext {
                        proposer: self.nodes[proposer],
                        validation_context: &context,
                    },
                    &payload,
                    &past,
                );
                (self.nodes[validator], result)
            })
            .collect()
    }

    /// Validate the actions as the block of `proposer` at the given
    /// registry version. All validators must return the same verdict, which
    /// is returned.
    fn validates_all(
        &self,
        proposer: usize,
        actions: &[UpgradePermitAction],
        registry_version: RegistryVersion,
    ) -> Result<NumBytes, PayloadValidationError> {
        let mut results = self.validation_results(proposer, actions, registry_version);
        let (_, first) = results.pop().unwrap();
        for (node, result) in &results {
            match (result, &first) {
                (Ok(_), Ok(_)) => {}
                (
                    Err(PayloadValidationError::InvalidArtifact(
                        InvalidPayloadReason::InvalidUpgradePayload(reason1),
                    )),
                    Err(PayloadValidationError::InvalidArtifact(
                        InvalidPayloadReason::InvalidUpgradePayload(reason2),
                    )),
                ) => {
                    assert_eq!(
                        reason1, reason2,
                        "node {:?} disagrees with the other validators",
                        node
                    );
                }
                (a, b) => panic!("Unexpected validation outcome: {a:?} {b:?}"),
            }
        }
        first
    }

    /// Apply a registry delta after pool creation, so the committee (frozen
    /// in the genesis CUP) stays behind the registry.
    fn apply_membership_delta(&self, version: u64, nodes: Vec<NodeId>) {
        add_subnet_record(
            &self.registry_data_provider,
            version,
            subnet_test_id(0),
            SubnetRecordBuilder::from(&nodes).build(),
        );
        self.registry.update_to_latest_version();
    }

    /// Finalize empty blocks until `node` has left the committee: the next
    /// height is a data block in an interval whose DKG summary pins a
    /// registry version without `node`.
    fn advance_until_left_committee(&mut self, node: usize) {
        let node = self.nodes[node];
        let start = self.next_height();
        loop {
            let height = self.next_height();
            let summary = self.pool.get_cache().summary_block();
            let next_is_summary = summary
                .payload
                .as_ref()
                .as_summary()
                .dkg
                .get_next_start_height()
                == height;
            let in_committee = self.membership.get_nodes(height).unwrap().contains(&node);
            if !in_committee && !next_is_summary {
                return;
            }
            assert!(
                height.get() < start.get() + 1000,
                "node {node} never left the committee"
            );
            self.pool.advance_round_normal_operation_no_cup();
        }
    }

    /// Deliver all validated shares to the other nodes' pools, and let the
    /// receiving managers verify them. (Signing happens in
    /// [`TestFixture::run_managers`]; between the two, share collection
    /// spans a block time as it does on a real subnet.)
    fn gossip_shares(&self) {
        for i in 0..self.nodes.len() {
            let shares: Vec<_> = self.pools[i]
                .read()
                .unwrap()
                .get_validated_shares()
                .cloned()
                .collect();
            for (j, pool) in self.pools.iter().enumerate() {
                if i != j {
                    for share in &shares {
                        pool.write().unwrap().insert(UnvalidatedArtifact {
                            message: share.clone(),
                            peer_id: self.nodes[i],
                            timestamp: UNIX_EPOCH,
                        });
                    }
                }
            }
        }
        self.run_managers();
    }

    /// Let every manager process the finalized blocks: sign shares for new
    /// requests and validate gossiped ones.
    fn run_managers(&self) {
        for node in 0..self.nodes.len() {
            self.run_manager(node);
        }
    }

    /// Let a single node's manager process the finalized blocks and its
    /// pool's unvalidated shares.
    fn run_manager(&self, node: usize) {
        let change_set = self.managers[node].on_state_change(&*self.pools[node].read().unwrap());
        self.pools[node].write().unwrap().apply(change_set);
    }
}

/// Finalize the pool's next block carrying the given upgrade bytes;
/// returns `(height, upgrade payload bytes)`.
fn finalize_upgrade_block(pool: &mut TestConsensusPool, upgrade: Vec<u8>) -> (Height, Vec<u8>) {
    let proposal = pool.make_next_block();
    let signer = proposal.signature.signer;
    let mut block = proposal.content.get_value().clone();
    let data = block.payload.as_ref().as_data().clone();
    block.payload = Payload::new(
        ic_types::crypto::crypto_hash,
        BlockPayload::Data(DataPayload {
            batch: BatchPayload {
                upgrade,
                ..data.batch
            },
            dkg: data.dkg,
            idkg: data.idkg,
        }),
    );
    let height = block.height;
    let proposal = BlockProposal::fake(block, signer);
    pool.advance_round_with_block(&proposal);
    let upgrade = proposal
        .content
        .get_value()
        .payload
        .as_ref()
        .as_data()
        .batch
        .upgrade
        .clone();
    (height, upgrade)
}

fn past_payload<'a>(height: Height, payload: &'a [u8]) -> PastPayload<'a> {
    PastPayload {
        height,
        time: UNIX_EPOCH,
        block_hash: CryptoHashOf::from(CryptoHash::for_test()),
        payload,
    }
}

fn assert_request(actions: &[UpgradePermitAction], node: NodeId) {
    assert!(
        matches!(
            actions,
            [UpgradePermitAction::RequestPermit (UpgradePermitRequest{ requestor: n, .. })] if *n == node
        ),
        "expected a Request from {:?}, got {:?}",
        node,
        actions
    );
}

fn assert_authorize(actions: &[UpgradePermitAction], node: NodeId, min_shares: usize) {
    match actions {
        [UpgradePermitAction::AuthorizePermit(shares)] if shares.content.requestor == node => {
            assert!(shares.signature.signatures_map.len() >= min_shares);
        }
        other => panic!("expected an Authorize for {:?}, got {:?}", node, other),
    }
}

fn assert_return(actions: &[UpgradePermitAction], node: NodeId) {
    assert!(
        matches!(
            actions,
            [UpgradePermitAction::ReturnPermit { node: n }] if *n == node
        ),
        "expected a Return from {:?}, got {:?}",
        node,
        actions
    );
}

fn assert_expire(actions: &[UpgradePermitAction], node: NodeId) {
    assert!(
        matches!(
            actions,
            [UpgradePermitAction::ExpirePermit { node: n }] if *n == node
        ),
        "expected an Expire from {:?}, got {:?}",
        node,
        actions
    );
}

/// A share `signer` has signed for `node`'s request at `request_height`.
/// Signatures are not verified by the test crypto.
fn share(signer: u64, node: u64, request_height: Height) -> UpgradeAuthorizationShare {
    UpgradeAuthorizationShare {
        content: UpgradeAuthorizationContent {
            requestor: node_test_id(node),
            request_height,
        },
        signature: BasicSignature {
            signature: BasicSigOf::new(BasicSig(vec![])),
            signer: node_test_id(signer),
        },
    }
}

/// Assert that the common validation verdict is a rejection carrying the
/// given [`InvalidUpgradePayloadReason`] pattern.
macro_rules! assert_invalid_upgrade {
    ($result:expr, $variant:pat) => {
        assert!(
            matches!(
                $result,
                Err(ValidationError::InvalidArtifact(
                    InvalidPayloadReason::InvalidUpgradePayload($variant)
                ))
            ),
            "unexpected verdict: {:?}",
            $result
        );
    };
}

/// End-to-end permit lifecycle with realistic block-maker rotation: the
/// requester never authorizes itself — the next block maker is still
/// collecting shares, and the one after carries the authorization.
#[test]
fn test_permit_lifecycle() {
    with_test_pool_config(|pool_config| {
        let mut fx = TestFixture::new(7, pool_config);

        // Block 1 (maker: node 0): node 0's binary is ahead of its GuestOS,
        // so it requests a reboot permit.
        let actions = fx.build(0, fx.needs_reboot);
        assert_request(&actions, fx.node(0));
        fx.finalize(actions);

        // The managers observe the finalized request and sign; the shares
        // are still spreading while the next blocks are made.
        fx.run_managers();
        // Block 2 (maker: node 1): too early to authorize (shares in
        // flight), and with the only slot taken node 1 cannot request
        // either.
        let actions = fx.build(1, fx.needs_reboot);
        assert!(actions.is_empty());
        fx.finalize(actions);

        // The shares reach the other nodes; the next block maker now holds
        // the six shares from the non-requesters (threshold is 6).
        fx.gossip_shares();
        assert_eq!(fx.validated_shares(2), 6);
        // Block 3 (maker: node 2): authorizes node 0's request; node 1
        // (cross-node) validates the block.
        let actions = fx.build(2, fx.rebooted);
        assert_authorize(&actions, fx.node(0), 6);
        fx.validates_all(2, &actions, RegistryVersion::new(1))
            .expect("all nodes must validate the authorize block");
        fx.finalize(actions);
        assert!(fx.committed().rebooting_nodes.contains(&fx.node(0)));

        // Node 0 reboots into the new GuestOS (versions match again) and,
        // once it is the block maker again, returns its permit.
        let actions = fx.build(0, fx.rebooted);
        assert_return(&actions, fx.node(0));
        fx.validates_all(0, &actions, RegistryVersion::new(1))
            .expect("all nodes must validate the return block");
        fx.finalize(actions);
        assert!(fx.committed().rebooting_nodes.is_empty());

        // With the slot freed, node 1's request goes through.
        let actions = fx.build(1, fx.needs_reboot);
        assert_request(&actions, fx.node(1));
    });
}

/// A request that never collects enough shares expires once the node has left
/// the committee, not while it is only leaving (gone from the registry).
#[test]
fn test_request_expires() {
    with_test_pool_config(|pool_config| {
        let mut fx = TestFixture::new(7, pool_config);

        let actions = fx.build(0, fx.needs_reboot);
        assert_request(&actions, fx.node(0));
        fx.finalize(actions);
        assert!(
            fx.committed()
                .unauthorized_upgrade_requests
                .contains_key(&fx.node(0))
        );

        // While the request still holds the only slot, every validator
        // rejects another node's request (a node re-requesting for itself
        // would merely refresh its outstanding entry).
        let second = vec![UpgradePermitAction::RequestPermit(UpgradePermitRequest {
            requestor: fx.node(1),
        })];
        assert_invalid_upgrade!(
            fx.validates_all(1, &second, RegistryVersion::new(1)),
            InvalidUpgradePayloadReason::SlotsExhausted { .. }
        );

        // Node 0 is swapped out of the registry before it is authorized (node
        // 7 takes its place, so the subnet keeps its one permit). It is still
        // in the committee, so its request stays open: the next block maker
        // doesn't expire it, and every validator rejects an expire.
        fx.apply_membership_delta(2, (1..8).map(node_test_id).collect());
        assert_eq!(fx.build_at(2, fx.rebooted, RegistryVersion::new(2)), vec![]);
        let expire = vec![UpgradePermitAction::ExpirePermit { node: fx.node(0) }];
        assert_invalid_upgrade!(
            fx.validates_all(2, &expire, RegistryVersion::new(2)),
            InvalidUpgradePayloadReason::InvalidExpire { .. }
        );

        // Once a DKG summary takes node 0 out of the committee, the next
        // block maker expires its open request, and every validator agrees.
        fx.advance_until_left_committee(0);
        let actions = fx.build_at(2, fx.rebooted, RegistryVersion::new(2));
        assert_expire(&actions, fx.node(0));
        fx.validates_all(2, &actions, RegistryVersion::new(2))
            .expect("all nodes must validate the expire block");
        fx.finalize(actions);
        assert!(fx.committed().unauthorized_upgrade_requests.is_empty());

        // The slot is free again, so node 1 can request.
        let actions = fx.build_at(1, fx.needs_reboot, RegistryVersion::new(2));
        assert_request(&actions, fx.node(1));
    });
}

/// A request that collects enough shares but doesn't reboot expires once the
/// node has left the committee, not while it is only leaving (gone from the
/// registry).
#[test]
fn test_authorized_request_expires() {
    with_test_pool_config(|pool_config| {
        let mut fx = TestFixture::new(7, pool_config);

        let actions = fx.build(0, fx.needs_reboot);
        assert_request(&actions, fx.node(0));
        fx.finalize(actions);
        assert!(
            fx.committed()
                .unauthorized_upgrade_requests
                .contains_key(&fx.node(0))
        );

        // The managers sign and the shares reach the other nodes; the next
        // block maker holds the six shares from the non-requesters
        // (threshold is 6) and authorizes node 0.
        fx.run_managers();
        fx.gossip_shares();
        assert_eq!(fx.validated_shares(2), 6);
        let actions = fx.build(2, fx.rebooted);
        assert_authorize(&actions, fx.node(0), 6);
        fx.validates_all(2, &actions, RegistryVersion::new(1))
            .expect("all nodes must validate the authorize block");
        fx.finalize(actions);
        assert!(fx.committed().unauthorized_upgrade_requests.is_empty());
        assert!(fx.committed().rebooting_nodes.contains(&fx.node(0)));

        // While node 0 holds the only permit, every validator rejects
        // another node's request.
        let second = vec![UpgradePermitAction::RequestPermit(UpgradePermitRequest {
            requestor: fx.node(1),
        })];
        assert_invalid_upgrade!(
            fx.validates_all(1, &second, RegistryVersion::new(1)),
            InvalidUpgradePayloadReason::SlotsExhausted { .. }
        );

        // Node 0 is swapped out of the registry before it returns its permit
        // (node 7 takes its place, so the subnet keeps its one permit). It is
        // still in the committee, so it keeps the permit: the next block
        // maker doesn't expire it, and every validator rejects an expire.
        fx.apply_membership_delta(2, (1..8).map(node_test_id).collect());
        assert_eq!(fx.build_at(3, fx.rebooted, RegistryVersion::new(2)), vec![]);
        let expire = vec![UpgradePermitAction::ExpirePermit { node: fx.node(0) }];
        assert_invalid_upgrade!(
            fx.validates_all(3, &expire, RegistryVersion::new(2)),
            InvalidUpgradePayloadReason::InvalidExpire { .. }
        );

        // Once a DKG summary takes node 0 out of the committee, the next
        // block maker expires the permit, and every validator agrees.
        fx.advance_until_left_committee(0);
        let actions = fx.build_at(3, fx.rebooted, RegistryVersion::new(2));
        assert_expire(&actions, fx.node(0));
        fx.validates_all(3, &actions, RegistryVersion::new(2))
            .expect("all nodes must validate the expire block");
        fx.finalize(actions);
        assert!(fx.committed().rebooting_nodes.is_empty());

        // The slot is free again, so node 1 can request.
        let actions = fx.build_at(1, fx.needs_reboot, RegistryVersion::new(2));
        assert_request(&actions, fx.node(1));
    });
}

/// The block's registry version pins the membership: validators with a
/// newer registry (a node removal landed) still accept a block whose context
/// pins the older version, and reject it at the newer one.
#[test]
fn test_block_registry_version_pins_membership() {
    with_test_pool_config(|pool_config| {
        let mut fx = TestFixture::new(7, pool_config);
        // Committee frozen at V1 with 7 nodes; the removal lands at V2.
        fx.apply_membership_delta(2, (0..6).map(node_test_id).collect());

        // A request from the block itself cannot be authorized in the same
        // block: shares only exist for requests in earlier blocks. (Checked
        // first, while no slot is in use — otherwise the request would fail
        // the slot check instead.)
        let h1 = fx.next_height();
        let shares = vec![share(1, 0, h1), share(2, 0, h1), share(3, 0, h1)];
        let signatures_map: BTreeMap<_, _> = shares
            .into_iter()
            .map(|v| (v.signature.signer, v.signature.signature))
            .collect();
        let same_block = vec![
            UpgradePermitAction::RequestPermit(UpgradePermitRequest {
                requestor: fx.node(0),
            }),
            UpgradePermitAction::AuthorizePermit(BatchSignedAuthorizationShares {
                content: UpgradeAuthorizationContent {
                    requestor: fx.node(0),
                    request_height: h1,
                },
                signature: BasicSignatureBatch { signatures_map },
            }),
        ];
        assert_invalid_upgrade!(
            fx.validates_all(0, &same_block, RegistryVersion::new(1)),
            InvalidUpgradePayloadReason::AuthorizeNoOutstandingRequest { .. }
        );

        // A request from node 0 finalized at V1.
        let h2 = fx.next_height();
        let request = vec![UpgradePermitAction::RequestPermit(UpgradePermitRequest {
            requestor: fx.node(0),
        })];
        fx.validates_all(0, &request, RegistryVersion::new(1))
            .expect("all nodes must validate the request at V1");
        fx.finalize(request);

        let shares: Vec<_> = (1..=6).map(|s| share(s, 0, h2)).collect();
        let signatures_map: BTreeMap<_, _> = shares
            .into_iter()
            .map(|v| (v.signature.signer, v.signature.signature))
            .collect();
        let authorize = vec![UpgradePermitAction::AuthorizePermit(
            BatchSignedAuthorizationShares {
                content: UpgradeAuthorizationContent {
                    requestor: fx.node(0),
                    request_height: h2,
                },
                signature: BasicSignatureBatch { signatures_map },
            },
        )];

        // At the block's version V1 all six signers are staying: accept.
        fx.validates_all(0, &authorize, RegistryVersion::new(1))
            .expect("all nodes must validate the authorize at V1");
        // At V2 node 6 is not staying even though the committee still
        // contains it: its share doesn't count, the rest fall short.
        assert_invalid_upgrade!(
            fx.validates_all(0, &authorize, RegistryVersion::new(2)),
            InvalidUpgradePayloadReason::AuthorizeInsufficientShares { .. }
        );
    });
}

/// The committee only changes at DKG interval boundaries (CUP/summary
/// version); a removal is reflected in the staying set once the block's
/// registry version includes it.
#[test]
fn test_membership_at_pinned_version() {
    with_test_pool_config(|pool_config| {
        let fx = TestFixture::new(4, pool_config);

        let v1 = subnet_membership(
            &fx.membership,
            Height::new(10),
            RegistryVersion::new(1),
            &no_op_logger(),
        );
        assert_eq!(v1.current_members.len(), 4);
        assert_eq!(v1.staying_members.len(), 4);

        fx.apply_membership_delta(2, (0..3).map(node_test_id).collect());
        let v2 = subnet_membership(
            &fx.membership,
            Height::new(10),
            RegistryVersion::new(2),
            &no_op_logger(),
        );
        assert_eq!(v2.current_members.len(), 4);
        assert_eq!(v2.staying_members.len(), 3);
        assert!(!v2.staying_members.contains(&fx.node(3)));
    });
}

#[test]
fn test_validator_rejections() {
    with_test_pool_config(|pool_config| {
        let mut fx = TestFixture::new(7, pool_config);

        // A request for another node must come from that node.
        let actions = vec![UpgradePermitAction::RequestPermit(UpgradePermitRequest {
            requestor: fx.node(1),
        })];
        assert_invalid_upgrade!(
            fx.validates_all(0, &actions, RegistryVersion::new(1)),
            InvalidUpgradePayloadReason::RequestNodeMismatch { .. }
        );

        // Likewise for returns.
        let actions = vec![UpgradePermitAction::ReturnPermit { node: fx.node(1) }];
        assert_invalid_upgrade!(
            fx.validates_all(0, &actions, RegistryVersion::new(1)),
            InvalidUpgradePayloadReason::ReturnNodeMismatch { .. }
        );

        // An authorization needs an outstanding request.
        let shares = vec![
            share(0, 1, Height::new(1)),
            share(2, 1, Height::new(1)),
            share(3, 1, Height::new(1)),
        ];
        let signatures_map: BTreeMap<_, _> = shares
            .into_iter()
            .map(|v| (v.signature.signer, v.signature.signature))
            .collect();
        let actions = vec![UpgradePermitAction::AuthorizePermit(
            BatchSignedAuthorizationShares {
                content: UpgradeAuthorizationContent {
                    requestor: fx.node(1),
                    request_height: Height::new(1),
                },
                signature: BasicSignatureBatch { signatures_map },
            },
        )];
        assert_invalid_upgrade!(
            fx.validates_all(0, &actions, RegistryVersion::new(1)),
            InvalidUpgradePayloadReason::AuthorizeNoOutstandingRequest { .. }
        );

        // ... and enough distinct signers (threshold is 6).
        let h1 = fx.next_height();
        let request = vec![UpgradePermitAction::RequestPermit(UpgradePermitRequest {
            requestor: fx.node(0),
        })];
        fx.validates_all(0, &request, RegistryVersion::new(1))
            .expect("all nodes must validate the request");
        fx.finalize(request);
        let shares = vec![share(1, 0, h1), share(2, 0, h1)];
        let signatures_map: BTreeMap<_, _> = shares
            .into_iter()
            .map(|v| (v.signature.signer, v.signature.signature))
            .collect();
        let actions = vec![UpgradePermitAction::AuthorizePermit(
            BatchSignedAuthorizationShares {
                content: UpgradeAuthorizationContent {
                    requestor: fx.node(0),
                    request_height: h1,
                },
                signature: BasicSignatureBatch { signatures_map },
            },
        )];
        assert_invalid_upgrade!(
            fx.validates_all(0, &actions, RegistryVersion::new(1)),
            InvalidUpgradePayloadReason::AuthorizeInsufficientShares { .. }
        );
    });
}

/// A Return from a node that holds no permit is a benign no-op: removing a
/// non-existent entry changes no state, and rejecting it would couple Return
/// validity to folded-state details without buying any safety.
#[test]
fn test_return_without_permit_is_noop() {
    with_test_pool_config(|pool_config| {
        let mut fx = TestFixture::new(4, pool_config);

        let actions = vec![UpgradePermitAction::ReturnPermit { node: fx.node(0) }];
        fx.validates_all(0, &actions, RegistryVersion::new(1))
            .expect("return without a permit must be accepted");
        fx.finalize(actions);
        assert!(fx.committed().rebooting_nodes.is_empty());
        assert!(fx.committed().unauthorized_upgrade_requests.is_empty());
    });
}

/// A gossiped share whose request height has no finalized block is dropped
/// as invalid.
#[test]
fn test_gossiped_share_without_request_block_is_dropped() {
    with_test_pool_config(|pool_config| {
        let fx = TestFixture::new(4, pool_config);

        // A share arrives at node 1 referencing a height with no finalized
        // block.
        fx.pools[1].write().unwrap().insert(UnvalidatedArtifact {
            message: share(2, 0, Height::new(10_000)),
            peer_id: fx.node(2),
            timestamp: UNIX_EPOCH,
        });
        assert_eq!(fx.unvalidated_shares(1), 1);

        fx.run_manager(1);
        assert_eq!(fx.unvalidated_shares(1), 0);
        assert_eq!(fx.validated_shares(1), 0);
    });
}

/// A gossiped share from a node that is not a staying member fails
/// validation and is dropped.
#[test]
fn test_gossiped_share_from_non_staying_signer_is_dropped() {
    with_test_pool_config(|pool_config| {
        let mut fx = TestFixture::new(4, pool_config);

        // A request from node 0 finalizes, so a block exists at its height.
        let h1 = fx.next_height();
        let request = vec![UpgradePermitAction::RequestPermit(UpgradePermitRequest {
            requestor: fx.node(0),
        })];
        fx.finalize(request);

        // Node 9 is not a member of the subnet: its share for node 0's
        // request fails validation even though the request block exists.
        fx.pools[1].write().unwrap().insert(UnvalidatedArtifact {
            message: share(9, 0, h1),
            peer_id: node_test_id(9),
            timestamp: UNIX_EPOCH,
        });
        assert_eq!(fx.unvalidated_shares(1), 1);

        fx.run_manager(1);
        assert_eq!(fx.unvalidated_shares(1), 0);
        // The bogus share is gone; only node 1's own signature for the
        // request remains (the manager signs while validating gossip).
        let signers: Vec<_> = fx.pools[1]
            .read()
            .unwrap()
            .get_validated_shares()
            .map(|share| share.signature.signer)
            .collect();
        assert_eq!(signers, vec![fx.node(1)]);
    });
}

/// A leaving node (still in the committee, removed from the registry) may
/// request a permit and be authorized like anyone else — but its permit
/// consumes the budget, and it cannot vote: a share it signed invalidates
/// the whole `Authorize` action.
#[test]
fn test_leaving_node_may_be_authorized_but_cannot_vote() {
    with_test_pool_config(|pool_config| {
        let mut fx = TestFixture::new(13, pool_config);
        // The committee still has 13 nodes; the registry removes node 12:
        // the threshold stays quorum + margin = 11, and the leaver's
        // absence from the staying members leaves one permit.
        fx.apply_membership_delta(2, (0..12).map(node_test_id).collect());

        // The leaving node may propose itself: every validator accepts its
        // request even at the version where node 12 is no longer staying.
        let actions = fx.build(12, fx.needs_reboot);
        assert_request(&actions, fx.node(12));
        let h12 = fx.next_height();
        fx.validates_all(12, &actions, RegistryVersion::new(2))
            .expect("a leaving node may request a permit");
        fx.finalize(actions);

        // The staying members sign for it; the leaving node itself signs
        // nothing (its vote doesn't count).
        fx.run_managers();
        for node in 0..12 {
            assert_eq!(fx.validated_shares(node), 1, "node {}", node);
        }
        assert_eq!(fx.validated_shares(12), 0, "the leaving node signs nothing");

        // A share signed by the leaving node doesn't count toward the
        // threshold: with two valid signers the authorization falls short.
        fx.gossip_shares();
        let shares = vec![share(0, 12, h12), share(1, 12, h12), share(12, 12, h12)];
        let signatures_map: BTreeMap<_, _> = shares
            .into_iter()
            .map(|v| (v.signature.signer, v.signature.signature))
            .collect();
        let authorize = vec![UpgradePermitAction::AuthorizePermit(
            BatchSignedAuthorizationShares {
                content: UpgradeAuthorizationContent {
                    requestor: fx.node(12),
                    request_height: h12,
                },
                signature: BasicSignatureBatch { signatures_map },
            },
        )];
        assert_invalid_upgrade!(
            fx.validates_all(1, &authorize, RegistryVersion::new(2)),
            InvalidUpgradePayloadReason::AuthorizeInsufficientShares { .. }
        );
        // Eleven valid signers carry the threshold even with the leaver's
        // share mixed in.
        let mut shares: Vec<_> = (0..11).map(|s| share(s, 12, h12)).collect();
        shares.push(share(12, 12, h12));
        let signatures_map: BTreeMap<_, _> = shares
            .into_iter()
            .map(|v| (v.signature.signer, v.signature.signature))
            .collect();
        let authorize = vec![UpgradePermitAction::AuthorizePermit(
            BatchSignedAuthorizationShares {
                content: UpgradeAuthorizationContent {
                    requestor: fx.node(12),
                    request_height: h12,
                },
                signature: BasicSignatureBatch { signatures_map },
            },
        )];
        fx.validates_all(1, &authorize, RegistryVersion::new(2))
            .expect("the leaver's share is excluded, not the whole action");

        // Without the leaving node's share, the leaving node is authorized —
        // and its permit consumes the only slot.
        let actions = fx.build(1, fx.rebooted);
        assert_authorize(&actions, fx.node(12), 12);
        fx.validates_all(1, &actions, RegistryVersion::new(2))
            .expect("the leaving node may be authorized");
        fx.finalize(actions);
        assert!(fx.committed().rebooting_nodes.contains(&fx.node(12)));

        // With the only slot taken, a staying node cannot request.
        let request = vec![UpgradePermitAction::RequestPermit(UpgradePermitRequest {
            requestor: fx.node(0),
        })];
        assert_invalid_upgrade!(
            fx.validates_all(0, &request, RegistryVersion::new(2)),
            InvalidUpgradePayloadReason::SlotsExhausted { .. }
        );

        // The leaving node reboots and returns its permit, freeing the slot
        // for the staying node.
        let actions = fx.build(12, fx.rebooted);
        assert_return(&actions, fx.node(12));
        fx.validates_all(12, &actions, RegistryVersion::new(2))
            .expect("the leaving node returns its permit");
        fx.finalize(actions);
        assert!(fx.committed().rebooting_nodes.is_empty());

        let actions = fx.build(0, fx.needs_reboot);
        assert_request(&actions, fx.node(0));
        fx.finalize(actions);
        fx.run_managers();
        fx.gossip_shares();
        let actions = fx.build(1, fx.rebooted);
        assert_authorize(&actions, fx.node(0), 11);
        fx.validates_all(1, &actions, RegistryVersion::new(2))
            .expect("the staying node may be authorized after the return");
        fx.finalize(actions);
        assert!(fx.committed().rebooting_nodes.contains(&fx.node(0)));
    });
}

/// A node with an outstanding request must not authorize others: the
/// builder excludes its share, and an Authorize carrying one is rejected.
#[test]
fn test_requester_cannot_authorize() {
    with_test_pool_config(|pool_config| {
        let mut fx = TestFixture::new(13, pool_config);

        let actions = fx.build(0, fx.needs_reboot);
        assert_request(&actions, fx.node(0));
        fx.finalize(actions);
        let h0 = Height::new(1);

        let actions = fx.build(1, fx.needs_reboot);
        assert_request(&actions, fx.node(1));
        fx.finalize(actions);

        // Node 1's manager signs nothing while its own request is
        // outstanding (nor does node 0's for its own request); node 2's
        // signs for both.
        fx.run_managers();
        assert_eq!(fx.validated_shares(0), 0);
        assert_eq!(fx.validated_shares(1), 0);
        assert_eq!(fx.validated_shares(2), 2);
        fx.gossip_shares();

        // An Authorize carrying node 1's share falls short: the share of a
        // requester doesn't count.
        let shares = vec![share(1, 0, h0), share(2, 0, h0)];
        let signatures_map: BTreeMap<_, _> = shares
            .into_iter()
            .map(|v| (v.signature.signer, v.signature.signature))
            .collect();
        let authorize = vec![UpgradePermitAction::AuthorizePermit(
            BatchSignedAuthorizationShares {
                content: UpgradeAuthorizationContent {
                    requestor: fx.node(0),
                    request_height: h0,
                },
                signature: BasicSignatureBatch { signatures_map },
            },
        )];
        assert_invalid_upgrade!(
            fx.validates_all(2, &authorize, RegistryVersion::new(1)),
            InvalidUpgradePayloadReason::AuthorizeInsufficientShares { .. }
        );

        // The builder's authorize for node 0 carries no share from node 1.
        let actions = fx.build(2, fx.rebooted);
        for action in &actions {
            if let UpgradePermitAction::AuthorizePermit(shares) = action
                && shares.content.requestor == fx.node(0)
            {
                assert!(
                    !shares
                        .signature
                        .signatures_map
                        .keys()
                        .any(|s| *s == fx.node(1))
                );
            }
        }
    });
}

/// With a raw budget of two (N=13, P = f − m = 2), two nodes upgrade in
/// parallel — unless a node is being decommissioned: each leaver reduces
/// the permits (it can go down at any minute, rebooting or not), so only
/// one upgrade runs at a time.
#[test]
fn test_leaving_node_reduces_permits() {
    // Baseline: without a leaving node, two upgrades fit.
    with_test_pool_config(|pool_config| {
        let mut fx = TestFixture::new(13, pool_config);

        for node in 0..2 {
            let actions = fx.build(node, fx.needs_reboot);
            assert_request(&actions, fx.node(node));
            fx.validates_all(node, &actions, RegistryVersion::new(1))
                .expect("the raw budget is two");
            fx.finalize(actions);
        }
        fx.assert_permits();
    });

    // Node 12 is being removed from the subnet: one permit remains.
    with_test_pool_config(|pool_config| {
        let mut fx = TestFixture::new(13, pool_config);
        fx.apply_membership_delta(2, (0..12).map(node_test_id).collect());

        // The first upgrade takes the only remaining permit.
        let actions = fx.build(0, fx.needs_reboot);
        assert_request(&actions, fx.node(0));
        fx.validates_all(0, &actions, RegistryVersion::new(2))
            .expect("one permit remains for the leaver");
        fx.finalize(actions);

        // The second upgrade doesn't fit — the leaver consumes the other
        // permit even though it is not rebooting.
        let actions = fx.build_at(1, fx.needs_reboot, RegistryVersion::new(2));
        assert!(actions.is_empty());
        let request = vec![UpgradePermitAction::RequestPermit(UpgradePermitRequest {
            requestor: fx.node(1),
        })];
        assert_invalid_upgrade!(
            fx.validates_all(1, &request, RegistryVersion::new(2)),
            InvalidUpgradePayloadReason::SlotsExhausted { .. }
        );

        // The one upgrade completes (11 staying signers — the requestor and
        // the leaving node sign nothing; threshold 11).
        fx.run_managers();
        fx.gossip_shares();
        let actions = fx.build(2, fx.rebooted);
        assert_authorize(&actions, fx.node(0), 11);
        fx.validates_all(2, &actions, RegistryVersion::new(2))
            .expect("the single upgrade completes");
        fx.finalize(actions);
        assert!(fx.committed().rebooting_nodes.contains(&fx.node(0)));

        // After node 0 returns its permit, node 1's upgrade may proceed.
        let actions = fx.build(0, fx.rebooted);
        assert_return(&actions, fx.node(0));
        fx.finalize(actions);
        let actions = fx.build(1, fx.needs_reboot);
        assert_request(&actions, fx.node(1));
        fx.validates_all(1, &actions, RegistryVersion::new(2))
            .expect("the freed permit goes to the next node");
        fx.finalize(actions);

        // End state: node 1 holds the only permit.
        fx.assert_permits();
        assert!(fx.committed().rebooting_nodes.is_empty());
        assert!(
            fx.committed()
                .unauthorized_upgrade_requests
                .contains_key(&fx.node(1))
        );
    });
}

/// A share signed before its signer knew it was going to leave sits in the
/// validated pools; the builder must exclude it, or the Authorize it builds
/// would fail validation at the version where the signer is no longer
/// staying.
#[test]
fn test_stale_share_from_leaving_signer_is_excluded() {
    with_test_pool_config(|pool_config| {
        let mut fx = TestFixture::new(13, pool_config);

        // Node 0 requests while everyone is still staying, and the twelve
        // shares from the non-requesters — including node 12's — are
        // collected.
        let actions = fx.build(0, fx.needs_reboot);
        assert_request(&actions, fx.node(0));
        fx.finalize(actions);
        fx.run_managers();
        fx.gossip_shares();
        for node in 0..13 {
            assert_eq!(fx.validated_shares(node), 12, "node {}", node);
        }

        // Now node 12 is removed from the registry.
        fx.apply_membership_delta(2, (0..12).map(node_test_id).collect());

        // The builder excludes node 12's stale share: the authorize carries
        // the eleven staying signers — exactly the threshold — and
        // validates unanimously.
        let actions = fx.build_at(1, fx.rebooted, RegistryVersion::new(2));
        match &actions[..] {
            [UpgradePermitAction::AuthorizePermit(shares)] => {
                assert_eq!(shares.content.requestor, fx.node(0));
                let signers: BTreeSet<_> = shares.signature.signatures_map.keys().collect();
                assert_eq!(signers.len(), 11);
                assert!(!signers.contains(&fx.node(12)), "stale share included");
            }
            other => panic!("expected a single Authorize, got {:?}", other),
        }
        fx.validates_all(1, &actions, RegistryVersion::new(2))
            .expect("the authorize without the stale share must validate");
        fx.finalize(actions);
        assert!(fx.committed().rebooting_nodes.contains(&fx.node(0)));
    });
}

/// Two leavers on a 13-node subnet consume the whole permit budget
/// (P = f − m − L = 4 − 2 − 2 = 0): Phase 2 pauses until the wave settles
/// at the next DKG boundary.
#[test]
fn test_leavers_exhaust_the_reboot_budget() {
    with_test_pool_config(|pool_config| {
        let fx = TestFixture::new(13, pool_config);
        fx.apply_membership_delta(2, (0..11).map(node_test_id).collect());

        let actions = fx.build_at(0, fx.needs_reboot, RegistryVersion::new(2));
        assert!(actions.is_empty());
        let request = vec![UpgradePermitAction::RequestPermit(UpgradePermitRequest {
            requestor: fx.node(0),
        })];
        assert_invalid_upgrade!(
            fx.validates_all(0, &request, RegistryVersion::new(2)),
            InvalidUpgradePayloadReason::SlotsExhausted { .. }
        );
        fx.assert_permits();
    });
}
