//! Builds and validates the `upgrade` bytes of each data block's
//! `BatchPayload` for the Phase-2 rolling reboot. The kernel shared with
//! the share signer (membership views, share validation) is in the crate
//! root.

use crate::{SubnetMembership, fold_upgrade_state, validate_shares};
use ic_consensus_utils::crypto::ConsensusCrypto;
use ic_consensus_utils::membership::Membership;
use ic_interfaces::batch_payload::{BatchPayloadBuilder, PastPayload, ProposalContext};
use ic_interfaces::consensus::{
    InvalidPayloadReason, PayloadValidationError, PayloadValidationFailure,
};
use ic_interfaces::upgrade::{InvalidUpgradePayloadReason, UpgradePayloadValidationFailure};
use ic_interfaces::upgrade_permit_auth::UpgradePermitAuthPool;
use ic_interfaces::validation::ValidationError;
use ic_interfaces_state_manager::StateReader;
use ic_replicated_state::NoOpUpgradePermitMetrics;
use ic_replicated_state::ReplicatedState;
use ic_replicated_state::metadata_state::UpgradeState;
use ic_types::batch::UpgradePayload;
use ic_types::batch::ValidationContext;
use ic_types::consensus::upgrade::{UpgradePermitAction, UpgradePermitRequest};
use ic_types::consensus::{BatchSignedAuthorizationShares, UpgradeAuthorizationContent};
use ic_types::crypto::BasicSigOf;
use ic_types::signature::BasicSignatureBatch;
use ic_types::{Height, NodeId, NumBytes};
use std::collections::BTreeMap;
use std::sync::{Arc, RwLock};

/// Builds the upgrade section of a data block's `BatchPayload`.
pub struct UpgradePayloadBuilderImpl {
    node_id: NodeId,
    membership: Arc<Membership>,
    state_reader: Arc<dyn StateReader<State = ReplicatedState>>,
    pool: Arc<RwLock<dyn UpgradePermitAuthPool>>,
    crypto: Arc<dyn ConsensusCrypto>,
    needs_upgrade: bool,
}

impl UpgradePayloadBuilderImpl {
    /// Create a new builder.
    pub fn new(
        node_id: NodeId,
        membership: Arc<Membership>,
        state_reader: Arc<dyn StateReader<State = ReplicatedState>>,
        pool: Arc<RwLock<dyn UpgradePermitAuthPool>>,
        crypto: Arc<dyn ConsensusCrypto>,
        needs_upgrade: bool,
    ) -> Self {
        Self {
            node_id,
            membership,
            state_reader,
            pool,
            crypto,
            needs_upgrade,
        }
    }

    /// The certified anchor folded with the certification-gap payloads.
    fn upgrade_state(
        &self,
        state: &ReplicatedState,
        past_payloads: &[PastPayload],
    ) -> UpgradeState {
        fold_upgrade_state(
            state,
            past_payloads.iter().rev().map(|pp| {
                let bytes = pp.payload;
                (
                    pp.height,
                    UpgradePayload::deserialize(bytes)
                        .unwrap_or_default()
                        .actions,
                )
            }),
        )
    }
}

impl BatchPayloadBuilder for UpgradePayloadBuilderImpl {
    fn build_payload(
        &self,
        height: Height,
        max_size: NumBytes,
        past_payloads: &[PastPayload],
        context: &ValidationContext,
    ) -> Vec<u8> {
        let Ok(membership) =
            SubnetMembership::new(&self.membership, height, context.registry_version)
        else {
            return vec![];
        };
        let limits = membership.permit_limits();
        let needs_upgrade = self.needs_upgrade;
        let Ok(state) = self.state_reader.get_state_at(context.certified_height) else {
            return vec![];
        };
        let upgrade_state = self.upgrade_state(state.get_ref(), past_payloads);

        let mut actions = vec![];

        if upgrade_state.rebooting_nodes.contains(&self.node_id) && !needs_upgrade {
            actions.push(UpgradePermitAction::ReturnPermit { node: self.node_id });
        }

        let request_fits = upgrade_state.slots_in_use_after(
            &[UpgradePermitAction::RequestPermit(UpgradePermitRequest {
                requestor: self.node_id,
            })],
            height,
        ) <= limits.permits;
        if needs_upgrade
            && membership.is_staying(&self.node_id)
            && !upgrade_state.rebooting_nodes.contains(&self.node_id)
            && request_fits
        {
            actions.push(UpgradePermitAction::RequestPermit(UpgradePermitRequest {
                requestor: self.node_id,
            }));
        }

        // Authorize every request with enough valid shares, expire any
        // requests that are no longer part of the subnet.
        let mut collected: BTreeMap<
            (NodeId, Height),
            BTreeMap<NodeId, BasicSigOf<UpgradeAuthorizationContent>>,
        > = BTreeMap::new();
        {
            let pool = self.pool.read().unwrap();
            for share in pool.get_validated_shares() {
                // Skip any shares from nodes that are leaving, looking to
                // reboot, or are authorized to reboot.
                let signer = share.signature.signer;
                if !membership.is_staying(&signer) || upgrade_state.has_request(&signer) {
                    continue;
                }

                collected
                    .entry((share.content.requestor, share.content.request_height))
                    .or_default()
                    .insert(share.signature.signer, share.signature.signature.clone());
            }
        }
        for (&req_node, &req_height) in &upgrade_state.unauthorized_upgrade_requests {
            if !membership.is_member(&req_node) {
                actions.push(UpgradePermitAction::ExpirePermit { node: req_node });
                continue;
            }
            if upgrade_state.rebooting_nodes.contains(&req_node) {
                continue;
            }
            let Some(shares) = collected.remove(&(req_node, req_height)) else {
                continue;
            };

            // Verify the eligibility of each share, in case any have become stale.
            let signatures_map: BTreeMap<_, _> = shares
                .into_iter()
                .filter(|(signer, _)| {
                    !(!membership.is_staying(signer) || upgrade_state.has_request(signer))
                })
                .collect();

            if signatures_map.len() < limits.authorization_threshold.get() as usize {
                continue;
            }

            let batch = BatchSignedAuthorizationShares {
                content: UpgradeAuthorizationContent {
                    requestor: req_node,
                    request_height: req_height,
                },
                signature: BasicSignatureBatch { signatures_map },
            };

            actions.push(UpgradePermitAction::AuthorizePermit(batch));
        }

        // Also expire any rebooting nodes that have left, since they may not
        // ever return their permits.
        for &req_node in &upgrade_state.rebooting_nodes {
            if !membership.is_member(&req_node) {
                actions.push(UpgradePermitAction::ExpirePermit { node: req_node });
                continue;
            }
        }

        UpgradePayload { actions }.serialize_with_limit(max_size)
    }

    fn validate_payload(
        &self,
        height: Height,
        proposal_context: &ProposalContext,
        payload: &[u8],
        past_payloads: &[PastPayload],
    ) -> Result<NumBytes, PayloadValidationError> {
        if payload.is_empty() {
            return Ok(NumBytes::new(0));
        }
        let size = NumBytes::new(payload.len() as u64);
        let actions = UpgradePayload::deserialize(payload)
            .map_err(|e| invalid_upgrade(InvalidUpgradePayloadReason::DecodeFailed(e.to_string())))?
            .actions;
        let registry_version = proposal_context.validation_context.registry_version;
        let membership = SubnetMembership::new(&self.membership, height, registry_version)
            .map_err(|err| {
                validation_failed(UpgradePayloadValidationFailure::MembershipUnavailable(
                    format!("{err:?}"),
                ))
            })?;
        let limits = membership.permit_limits();
        let state = match self
            .state_reader
            .get_state_at(proposal_context.validation_context.certified_height)
        {
            Ok(state) => state,
            Err(err) => {
                return Err(validation_failed(
                    UpgradePayloadValidationFailure::StateUnavailable(err),
                ));
            }
        };
        let upgrade_state = self.upgrade_state(state.get_ref(), past_payloads);
        // The state after the actions so far. Requests and returns are checked
        // against it, so `apply` only ever sees valid transitions.
        let mut next = upgrade_state.clone();
        let mut requested = false;
        let logger = ic_logger::no_op_logger();

        for action in &actions {
            match action {
                UpgradePermitAction::RequestPermit(UpgradePermitRequest { requestor }) => {
                    if *requestor != proposal_context.proposer {
                        return Err(invalid_upgrade(
                            InvalidUpgradePayloadReason::RequestNodeMismatch {
                                node: *requestor,
                                proposer: proposal_context.proposer,
                            },
                        ));
                    }
                    if !membership.is_staying(requestor) {
                        return Err(invalid_upgrade(
                            InvalidUpgradePayloadReason::AuthorizeLeavingNode { node: *requestor },
                        ));
                    }
                    if next.rebooting_nodes.contains(requestor) {
                        return Err(invalid_upgrade(
                            InvalidUpgradePayloadReason::RequestWhileRebooting { node: *requestor },
                        ));
                    }
                    requested = true;
                }
                UpgradePermitAction::ReturnPermit { node } => {
                    if *node != proposal_context.proposer {
                        return Err(invalid_upgrade(
                            InvalidUpgradePayloadReason::ReturnNodeMismatch {
                                node: *node,
                                proposer: proposal_context.proposer,
                            },
                        ));
                    }
                    if !next.rebooting_nodes.contains(node) {
                        return Err(invalid_upgrade(
                            InvalidUpgradePayloadReason::ReturnWithoutPermit { node: *node },
                        ));
                    }
                }
                UpgradePermitAction::AuthorizePermit(shares) => {
                    let Some(&request_height) = upgrade_state
                        .unauthorized_upgrade_requests
                        .get(&shares.content.requestor)
                    else {
                        return Err(invalid_upgrade(
                            InvalidUpgradePayloadReason::AuthorizeNoOutstandingRequest {
                                node: shares.content.requestor,
                            },
                        ));
                    };
                    if shares.content.request_height != request_height {
                        return Err(invalid_upgrade(
                            InvalidUpgradePayloadReason::AuthorizeInvalidShare {
                                signer: shares.content.requestor,
                            },
                        ));
                    }

                    let signatures_map = validate_shares(
                        shares,
                        &membership,
                        &upgrade_state,
                        registry_version,
                        self.crypto.as_ref(),
                    )
                    .unwrap_or_default();

                    if signatures_map.len() < limits.authorization_threshold.get() as usize {
                        return Err(invalid_upgrade(
                            InvalidUpgradePayloadReason::AuthorizeInsufficientShares {
                                collected: signatures_map.len(),
                                threshold: limits.authorization_threshold,
                            },
                        ));
                    }
                }
                UpgradePermitAction::ExpirePermit { node } => {
                    if membership.is_member(node) || !upgrade_state.has_request(node) {
                        return Err(invalid_upgrade(
                            InvalidUpgradePayloadReason::InvalidExpire { node: *node },
                        ));
                    }
                }
            }
            next.apply(
                std::slice::from_ref(action),
                height,
                &logger,
                &NoOpUpgradePermitMetrics,
            );
        }

        // The permit limit binds at request time; authorizations are
        // slot-neutral.
        let slots_in_use = next.slots_in_use();
        if requested && slots_in_use > limits.permits {
            return Err(invalid_upgrade(
                InvalidUpgradePayloadReason::SlotsExhausted {
                    slots_in_use,
                    permits: limits.permits,
                },
            ));
        }

        Ok(size)
    }
}

fn invalid_upgrade(reason: InvalidUpgradePayloadReason) -> PayloadValidationError {
    ValidationError::InvalidArtifact(InvalidPayloadReason::InvalidUpgradePayload(reason))
}

fn validation_failed(err: UpgradePayloadValidationFailure) -> PayloadValidationError {
    ValidationError::ValidationFailed(PayloadValidationFailure::UpgradePayloadValidationFailed(
        err,
    ))
}

/// A stub builder for tests/state-machine-tests that produces empty upgrade sections.
pub struct FakeUpgradePayloadBuilder;

impl FakeUpgradePayloadBuilder {
    /// Create a new stub builder.
    pub fn new() -> Self {
        Self
    }
}

impl Default for FakeUpgradePayloadBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl BatchPayloadBuilder for FakeUpgradePayloadBuilder {
    fn build_payload(
        &self,
        _height: Height,
        _max_size: NumBytes,
        _past_payloads: &[PastPayload],
        _context: &ValidationContext,
    ) -> Vec<u8> {
        vec![]
    }

    fn validate_payload(
        &self,
        _height: Height,
        _proposal_context: &ProposalContext,
        payload: &[u8],
        _past_payloads: &[PastPayload],
    ) -> Result<NumBytes, PayloadValidationError> {
        if payload.is_empty() {
            Ok(NumBytes::new(0))
        } else {
            Err(ValidationError::InvalidArtifact(
                InvalidPayloadReason::InvalidUpgradePayload(
                    InvalidUpgradePayloadReason::Unimplemented,
                ),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_consensus_mocks::{Dependencies, DependenciesBuilder};
    use ic_interfaces_state_manager::Labeled;
    use ic_registry_subnet_type::SubnetType;
    use ic_test_utilities::artifact_pool_config::with_test_pool_config;
    use ic_test_utilities_registry::SubnetRecordBuilder;
    use ic_test_utilities_types::ids::{node_test_id, subnet_test_id};
    use ic_types::NumberOfNodes;
    use ic_types::RegistryVersion;
    use ic_types::consensus::UpgradeAuthorizationShare;
    use ic_types::crypto::{BasicSig, CryptoHash, CryptoHashOf};
    use ic_types::signature::BasicSignature;
    use ic_types::state_manager::StateManagerError;
    use ic_types::time::UNIX_EPOCH;

    /// Registry version of the genesis summary, defining the committee.
    const SUMMARY_REGISTRY_VERSION: u64 = 1;
    /// Registry version of the block, defining who is staying.
    const BLOCK_REGISTRY_VERSION: u64 = 2;
    const CERTIFIED_HEIGHT: Height = Height::new(1);
    const BLOCK_HEIGHT: Height = Height::new(5);
    /// Height of the requests in the certified state.
    const REQUEST_HEIGHT: Height = Height::new(1);

    fn validation_context() -> ValidationContext {
        ValidationContext {
            registry_version: RegistryVersion::from(BLOCK_REGISTRY_VERSION),
            certified_height: CERTIFIED_HEIGHT,
            time: UNIX_EPOCH,
        }
    }

    #[test]
    fn test_build_payload_is_empty() {
        let context = validation_context();
        assert!(
            FakeUpgradePayloadBuilder
                .build_payload(Height::from(1), NumBytes::new(u64::MAX), &[], &context)
                .is_empty()
        );
    }

    #[test]
    fn test_validate_payload_rejects_any_payload() {
        let context = validation_context();
        let proposal_context = ProposalContext {
            proposer: node_test_id(1),
            validation_context: &context,
        };
        assert!(matches!(
            FakeUpgradePayloadBuilder.validate_payload(
                Height::from(1),
                &proposal_context,
                &[0xFF, 0xFF],
                &[]
            ),
            Err(ValidationError::InvalidArtifact(
                InvalidPayloadReason::InvalidUpgradePayload(
                    InvalidUpgradePayloadReason::Unimplemented
                )
            ))
        ));
    }

    #[test]
    fn test_validate_payload_accepts_empty_payload() {
        let context = validation_context();
        let proposal_context = ProposalContext {
            proposer: node_test_id(1),
            validation_context: &context,
        };
        assert!(
            FakeUpgradePayloadBuilder
                .validate_payload(Height::from(1), &proposal_context, &[], &[])
                .is_ok()
        );
    }

    fn nodes(range: std::ops::Range<u64>) -> Vec<NodeId> {
        range.map(node_test_id).collect()
    }

    /// A pool holding the given validated shares.
    struct TestAuthPool(Vec<UpgradeAuthorizationShare>);

    impl UpgradePermitAuthPool for TestAuthPool {
        fn get_validated_shares(
            &self,
        ) -> Box<dyn Iterator<Item = &UpgradeAuthorizationShare> + '_> {
            Box::new(self.0.iter())
        }

        fn get_unvalidated_shares(
            &self,
        ) -> Box<dyn Iterator<Item = &UpgradeAuthorizationShare> + '_> {
            Box::new(std::iter::empty())
        }
    }

    /// A subnet whose committee is the nodes `0..committee`, of which the
    /// `leaving` ones are gone from the registry at the block's version.
    struct TestSubnet {
        committee: u64,
        leaving: Vec<NodeId>,
        /// The certified upgrade state, `None` if the state is unavailable.
        certified: Option<UpgradeState>,
        shares: Vec<UpgradeAuthorizationShare>,
    }

    impl TestSubnet {
        fn new(committee: u64) -> Self {
            Self {
                committee,
                leaving: vec![],
                certified: Some(UpgradeState::default()),
                shares: vec![],
            }
        }

        fn leaving(mut self, node: NodeId) -> Self {
            self.leaving.push(node);
            self
        }

        fn certified(mut self, upgrade_state: UpgradeState) -> Self {
            self.certified = Some(upgrade_state);
            self
        }

        fn without_state(mut self) -> Self {
            self.certified = None;
            self
        }

        fn shares(mut self, shares: Vec<UpgradeAuthorizationShare>) -> Self {
            self.shares = shares;
            self
        }

        /// Runs `test` against the builder of `node`.
        fn run(
            self,
            node: NodeId,
            needs_upgrade: bool,
            test: impl FnOnce(&UpgradePayloadBuilderImpl),
        ) {
            with_test_pool_config(|pool_config| {
                let committee = nodes(0..self.committee);
                let staying: Vec<_> = committee
                    .iter()
                    .filter(|node| !self.leaving.contains(node))
                    .copied()
                    .collect();
                let Dependencies {
                    membership,
                    state_manager,
                    crypto,
                    ..
                } = DependenciesBuilder::single_subnet(
                    pool_config,
                    subnet_test_id(0),
                    vec![
                        (
                            SUMMARY_REGISTRY_VERSION,
                            SubnetRecordBuilder::from(&committee).build(),
                        ),
                        (
                            BLOCK_REGISTRY_VERSION,
                            SubnetRecordBuilder::from(&staying).build(),
                        ),
                    ],
                )
                .without_state_manager_expectations()
                .build();
                // The committee is the membership at the summary's registry
                // version, the staying nodes are those at the block's.
                assert_eq!(membership.get_nodes(BLOCK_HEIGHT).unwrap(), committee);
                assert_eq!(
                    membership
                        .get_nodes_at_version(RegistryVersion::from(BLOCK_REGISTRY_VERSION))
                        .unwrap(),
                    staying
                );

                let certified = self
                    .certified
                    .map(|upgrade_state| {
                        let mut state =
                            ReplicatedState::new(subnet_test_id(0), SubnetType::Application);
                        state.metadata.upgrade_state = upgrade_state;
                        Labeled::new(CERTIFIED_HEIGHT, Arc::new(state))
                    })
                    .ok_or(StateManagerError::StateRemoved(CERTIFIED_HEIGHT));
                state_manager
                    .get_mut()
                    .expect_get_state_at()
                    .returning(move |height| {
                        assert_eq!(height, CERTIFIED_HEIGHT, "state read at the wrong height");
                        certified.clone()
                    });

                let builder = UpgradePayloadBuilderImpl::new(
                    node,
                    membership,
                    state_manager,
                    Arc::new(RwLock::new(TestAuthPool(self.shares))),
                    crypto,
                    needs_upgrade,
                );
                test(&builder);
            })
        }
    }

    fn upgrade_state(requests: &[(NodeId, Height)], rebooting: &[NodeId]) -> UpgradeState {
        UpgradeState {
            unauthorized_upgrade_requests: requests.iter().copied().collect(),
            rebooting_nodes: rebooting.iter().copied().collect(),
        }
    }

    fn request(node: NodeId) -> UpgradePermitAction {
        UpgradePermitAction::RequestPermit(UpgradePermitRequest { requestor: node })
    }

    fn authorize(
        requestor: NodeId,
        request_height: Height,
        signers: &[NodeId],
    ) -> UpgradePermitAction {
        UpgradePermitAction::AuthorizePermit(BatchSignedAuthorizationShares {
            content: UpgradeAuthorizationContent {
                requestor,
                request_height,
            },
            signature: BasicSignatureBatch {
                signatures_map: signers
                    .iter()
                    .map(|signer| (*signer, BasicSigOf::from(BasicSig(vec![]))))
                    .collect(),
            },
        })
    }

    fn give_back(node: NodeId) -> UpgradePermitAction {
        UpgradePermitAction::ReturnPermit { node }
    }

    fn expire(node: NodeId) -> UpgradePermitAction {
        UpgradePermitAction::ExpirePermit { node }
    }

    fn shares(
        signers: &[NodeId],
        requestor: NodeId,
        request_height: Height,
    ) -> Vec<UpgradeAuthorizationShare> {
        signers
            .iter()
            .map(|signer| UpgradeAuthorizationShare {
                content: UpgradeAuthorizationContent {
                    requestor,
                    request_height,
                },
                signature: BasicSignature {
                    signature: BasicSigOf::from(BasicSig(vec![])),
                    signer: *signer,
                },
            })
            .collect()
    }

    fn serialize(actions: Vec<UpgradePermitAction>) -> Vec<u8> {
        UpgradePayload { actions }.serialize_with_limit(NumBytes::new(u64::MAX))
    }

    fn past_payload(height: u64, payload: &[u8]) -> PastPayload<'_> {
        PastPayload {
            height: Height::new(height),
            time: UNIX_EPOCH,
            block_hash: CryptoHashOf::from(CryptoHash::for_test()),
            payload,
        }
    }

    /// Builds the node's payload and checks that it validates with the node
    /// as the proposer.
    fn build(
        builder: &UpgradePayloadBuilderImpl,
        past_payloads: &[PastPayload],
    ) -> Vec<UpgradePermitAction> {
        let context = validation_context();
        let payload = builder.build_payload(
            BLOCK_HEIGHT,
            NumBytes::new(u64::MAX),
            past_payloads,
            &context,
        );
        let proposal_context = ProposalContext {
            proposer: builder.node_id,
            validation_context: &context,
        };
        let size = builder
            .validate_payload(BLOCK_HEIGHT, &proposal_context, &payload, past_payloads)
            .expect("A built payload must be valid");
        assert_eq!(size, NumBytes::new(payload.len() as u64));

        UpgradePayload::deserialize(&payload).unwrap().actions
    }

    fn validate_bytes(
        builder: &UpgradePayloadBuilderImpl,
        proposer: NodeId,
        payload: &[u8],
        past_payloads: &[PastPayload],
    ) -> Result<NumBytes, PayloadValidationError> {
        let context = validation_context();
        let proposal_context = ProposalContext {
            proposer,
            validation_context: &context,
        };
        builder.validate_payload(BLOCK_HEIGHT, &proposal_context, payload, past_payloads)
    }

    fn validate(
        builder: &UpgradePayloadBuilderImpl,
        proposer: NodeId,
        actions: Vec<UpgradePermitAction>,
    ) -> Result<NumBytes, PayloadValidationError> {
        validate_bytes(builder, proposer, &serialize(actions), &[])
    }

    fn invalid_reason(
        result: Result<NumBytes, PayloadValidationError>,
    ) -> InvalidUpgradePayloadReason {
        match result {
            Err(ValidationError::InvalidArtifact(InvalidPayloadReason::InvalidUpgradePayload(
                reason,
            ))) => reason,
            other => panic!("Expected an invalid upgrade payload, got {other:?}"),
        }
    }

    #[test]
    fn test_build_payload_requests_permit() {
        TestSubnet::new(4).run(node_test_id(0), true, |builder| {
            assert_eq!(build(builder, &[]), vec![request(node_test_id(0))]);
        });
    }

    #[test]
    fn test_build_payload_is_empty_without_actions() {
        TestSubnet::new(4).run(node_test_id(0), false, |builder| {
            let payload = builder.build_payload(
                BLOCK_HEIGHT,
                NumBytes::new(u64::MAX),
                &[],
                &validation_context(),
            );
            assert!(payload.is_empty());
        });
    }

    #[test]
    fn test_build_payload_is_empty_without_state() {
        TestSubnet::new(4)
            .without_state()
            .run(node_test_id(0), true, |builder| {
                let payload = builder.build_payload(
                    BLOCK_HEIGHT,
                    NumBytes::new(u64::MAX),
                    &[],
                    &validation_context(),
                );
                assert!(payload.is_empty());
            });
    }

    #[test]
    fn test_build_payload_respects_max_size() {
        let expected = serialize(vec![request(node_test_id(0))]);
        TestSubnet::new(4).run(node_test_id(0), true, |builder| {
            let build_with_limit = |limit: usize| {
                builder.build_payload(
                    BLOCK_HEIGHT,
                    NumBytes::new(limit as u64),
                    &[],
                    &validation_context(),
                )
            };
            assert_eq!(build_with_limit(expected.len()), expected);
            assert!(build_with_limit(expected.len() - 1).is_empty());
        });
    }

    /// 4 nodes have a single permit: held by node 1, requested or authorized.
    #[test]
    fn test_build_payload_does_not_request_without_free_slot() {
        for state in [
            upgrade_state(&[(node_test_id(1), REQUEST_HEIGHT)], &[]),
            upgrade_state(&[], &[node_test_id(1)]),
        ] {
            TestSubnet::new(4)
                .certified(state)
                .run(node_test_id(0), true, |builder| {
                    assert_eq!(build(builder, &[]), vec![]);
                });
        }
    }

    /// 13 nodes have two permits, of which a leaver reserves one: a free slot
    /// remains, but only for staying nodes.
    #[test]
    fn test_build_payload_does_not_request_for_leaving_node() {
        let leaver = node_test_id(12);
        TestSubnet::new(13)
            .leaving(leaver)
            .run(leaver, true, |builder| {
                assert_eq!(build(builder, &[]), vec![]);
            });
        TestSubnet::new(13)
            .leaving(leaver)
            .run(node_test_id(0), true, |builder| {
                assert_eq!(build(builder, &[]), vec![request(node_test_id(0))]);
            });
    }

    #[test]
    fn test_build_payload_returns_permit_once_upgraded() {
        let node = node_test_id(0);
        let state = upgrade_state(&[], &[node]);
        TestSubnet::new(4)
            .certified(state.clone())
            .run(node, false, |builder| {
                assert_eq!(build(builder, &[]), vec![give_back(node)]);
            });
        // Still upgrading: neither return the permit nor request another one,
        // even with a free slot (13 nodes have two permits).
        TestSubnet::new(13)
            .certified(state)
            .run(node, true, |builder| {
                assert_eq!(build(builder, &[]), vec![]);
            });
    }

    /// 4 nodes need 3 signers to authorize a reboot.
    #[test]
    fn test_build_payload_authorizes_request_with_threshold_shares() {
        let requestor = node_test_id(3);
        let signers = nodes(0..3);
        let state = upgrade_state(&[(requestor, REQUEST_HEIGHT)], &[]);
        TestSubnet::new(4)
            .certified(state.clone())
            .shares(shares(&signers, requestor, REQUEST_HEIGHT))
            .run(node_test_id(0), false, |builder| {
                assert_eq!(
                    build(builder, &[]),
                    vec![authorize(requestor, REQUEST_HEIGHT, &signers)]
                );
            });
        TestSubnet::new(4)
            .certified(state)
            .shares(shares(&signers[..2], requestor, REQUEST_HEIGHT))
            .run(node_test_id(0), false, |builder| {
                assert_eq!(build(builder, &[]), vec![]);
            });
    }

    /// A node holding a permit is not authorized again, even with an open
    /// request and enough shares.
    #[test]
    fn test_build_payload_does_not_authorize_rebooting_node() {
        let requestor = node_test_id(3);
        TestSubnet::new(4)
            .certified(upgrade_state(&[(requestor, REQUEST_HEIGHT)], &[requestor]))
            .shares(shares(&nodes(0..3), requestor, REQUEST_HEIGHT))
            .run(node_test_id(0), false, |builder| {
                assert_eq!(build(builder, &[]), vec![]);
            });
    }

    /// Shares for another request height or another node don't count.
    #[test]
    fn test_build_payload_ignores_shares_for_other_requests() {
        let requestor = node_test_id(3);
        let mut pool = shares(&nodes(0..2), requestor, REQUEST_HEIGHT);
        pool.extend(shares(&[node_test_id(2)], requestor, Height::new(0)));
        pool.extend(shares(&[node_test_id(2)], node_test_id(1), REQUEST_HEIGHT));
        TestSubnet::new(4)
            .certified(upgrade_state(&[(requestor, REQUEST_HEIGHT)], &[]))
            .shares(pool)
            .run(node_test_id(0), false, |builder| {
                assert_eq!(build(builder, &[]), vec![]);
            });
    }

    /// 13 nodes need 11 signers. All sign, but neither the requesting nor the
    /// rebooting node counts, which leaves exactly 11 — and 10 once a signer
    /// is leaving.
    #[test]
    fn test_build_payload_counts_only_eligible_signers() {
        let requestor = node_test_id(1);
        let rebooting = node_test_id(2);
        let state = upgrade_state(&[(requestor, REQUEST_HEIGHT)], &[rebooting]);
        let all_shares = shares(&nodes(0..13), requestor, REQUEST_HEIGHT);
        let eligible: Vec<_> = nodes(0..13)
            .into_iter()
            .filter(|node| *node != requestor && *node != rebooting)
            .collect();
        TestSubnet::new(13)
            .certified(state.clone())
            .shares(all_shares.clone())
            .run(node_test_id(0), false, |builder| {
                assert_eq!(
                    build(builder, &[]),
                    vec![authorize(requestor, REQUEST_HEIGHT, &eligible)]
                );
            });
        TestSubnet::new(13)
            .leaving(node_test_id(12))
            .certified(state)
            .shares(all_shares)
            .run(node_test_id(0), false, |builder| {
                assert_eq!(build(builder, &[]), vec![]);
            });
    }

    /// Requests and permits of nodes that left the committee are expired, even
    /// with enough shares to authorize them.
    #[test]
    fn test_build_payload_expires_departed_nodes() {
        let departed_requestor = node_test_id(9);
        let departed_rebooting = node_test_id(8);
        TestSubnet::new(4)
            .certified(upgrade_state(
                &[(departed_requestor, REQUEST_HEIGHT)],
                &[departed_rebooting],
            ))
            .shares(shares(&nodes(0..3), departed_requestor, REQUEST_HEIGHT))
            .run(node_test_id(0), false, |builder| {
                assert_eq!(
                    build(builder, &[]),
                    vec![expire(departed_requestor), expire(departed_rebooting)]
                );
            });
    }

    /// Leavers stay in the committee until the next DKG interval, so their
    /// requests and permits are not expired yet.
    #[test]
    fn test_build_payload_does_not_expire_leaving_members() {
        let requesting_leaver = node_test_id(12);
        let rebooting_leaver = node_test_id(11);
        TestSubnet::new(13)
            .leaving(requesting_leaver)
            .leaving(rebooting_leaver)
            .certified(upgrade_state(
                &[(requesting_leaver, REQUEST_HEIGHT)],
                &[rebooting_leaver],
            ))
            .run(node_test_id(0), false, |builder| {
                assert_eq!(build(builder, &[]), vec![]);
            });
    }

    /// Node 1's request is in a past block, not yet certified, and takes the
    /// only permit.
    #[test]
    fn test_build_payload_applies_past_payloads() {
        let request_block = serialize(vec![request(node_test_id(1))]);
        TestSubnet::new(4).run(node_test_id(0), true, |builder| {
            assert_eq!(build(builder, &[past_payload(2, &request_block)]), vec![]);
        });
    }

    /// Past payloads come newest first, but apply oldest first: node 1
    /// requested, got authorized and returned its permit, freeing the slot.
    #[test]
    fn test_build_payload_applies_past_payloads_oldest_first() {
        let node = node_test_id(1);
        let blocks = [
            (4, serialize(vec![give_back(node)])),
            (3, serialize(vec![authorize(node, Height::new(2), &[])])),
            (2, serialize(vec![request(node)])),
        ];
        let past_payloads: Vec<_> = blocks
            .iter()
            .map(|(height, payload)| past_payload(*height, payload))
            .collect();
        TestSubnet::new(4).run(node_test_id(0), true, |builder| {
            assert_eq!(
                build(builder, &past_payloads),
                vec![request(node_test_id(0))]
            );
        });
    }

    #[test]
    fn test_validate_payload_accepts_empty_payload_without_state() {
        TestSubnet::new(4)
            .without_state()
            .run(node_test_id(0), false, |builder| {
                let size = validate_bytes(builder, node_test_id(0), &[], &[]).unwrap();
                assert_eq!(size, NumBytes::new(0));
            });
    }

    #[test]
    fn test_validate_payload_rejects_undecodable_payload() {
        TestSubnet::new(4).run(node_test_id(0), false, |builder| {
            assert!(matches!(
                invalid_reason(validate_bytes(builder, node_test_id(0), &[0xFF, 0xFF], &[])),
                InvalidUpgradePayloadReason::DecodeFailed(_)
            ));
        });
    }

    #[test]
    fn test_validate_payload_fails_without_state() {
        let proposer = node_test_id(0);
        TestSubnet::new(4)
            .without_state()
            .run(proposer, false, |builder| {
                assert!(matches!(
                    validate(builder, proposer, vec![request(proposer)]),
                    Err(ValidationError::ValidationFailed(
                        PayloadValidationFailure::UpgradePayloadValidationFailed(
                            UpgradePayloadValidationFailure::StateUnavailable(
                                StateManagerError::StateRemoved(_)
                            )
                        )
                    ))
                ));
            });
    }

    /// Without the block's registry version, the membership is unknown: the
    /// builder skips its section and the validator retries later.
    #[test]
    fn test_payload_waits_for_the_membership() {
        let proposer = node_test_id(0);
        let context = ValidationContext {
            registry_version: RegistryVersion::from(BLOCK_REGISTRY_VERSION + 1),
            ..validation_context()
        };
        let proposal_context = ProposalContext {
            proposer,
            validation_context: &context,
        };
        let payload = serialize(vec![request(proposer)]);
        TestSubnet::new(4).run(proposer, true, |builder| {
            assert!(
                builder
                    .build_payload(BLOCK_HEIGHT, NumBytes::new(u64::MAX), &[], &context)
                    .is_empty()
            );
            assert!(matches!(
                builder.validate_payload(BLOCK_HEIGHT, &proposal_context, &payload, &[]),
                Err(ValidationError::ValidationFailed(
                    PayloadValidationFailure::UpgradePayloadValidationFailed(
                        UpgradePayloadValidationFailure::MembershipUnavailable(_)
                    )
                ))
            ));
        });
    }

    #[test]
    fn test_validate_payload_rejects_request_for_other_node() {
        let proposer = node_test_id(0);
        TestSubnet::new(4).run(proposer, false, |builder| {
            assert_eq!(
                invalid_reason(validate(builder, proposer, vec![request(node_test_id(1))])),
                InvalidUpgradePayloadReason::RequestNodeMismatch {
                    node: node_test_id(1),
                    proposer,
                }
            );
        });
    }

    #[test]
    fn test_validate_payload_rejects_request_from_leaving_node() {
        let leaver = node_test_id(12);
        TestSubnet::new(13)
            .leaving(leaver)
            .run(leaver, false, |builder| {
                assert_eq!(
                    invalid_reason(validate(builder, leaver, vec![request(leaver)])),
                    InvalidUpgradePayloadReason::AuthorizeLeavingNode { node: leaver }
                );
            });
    }

    /// 4 nodes have a single permit, requested by node 1. Authorizing node 1
    /// in the same block doesn't free its slot, expiring a departed one does.
    #[test]
    fn test_validate_payload_enforces_permit_limit() {
        let proposer = node_test_id(0);
        let requestor = node_test_id(1);
        TestSubnet::new(4)
            .certified(upgrade_state(&[(requestor, REQUEST_HEIGHT)], &[]))
            .run(proposer, false, |builder| {
                let exhausted = InvalidUpgradePayloadReason::SlotsExhausted {
                    slots_in_use: NumberOfNodes::new(2),
                    permits: NumberOfNodes::new(1),
                };
                assert_eq!(
                    invalid_reason(validate(builder, proposer, vec![request(proposer)])),
                    exhausted
                );
                let signers = [node_test_id(0), node_test_id(2), node_test_id(3)];
                assert_eq!(
                    invalid_reason(validate(
                        builder,
                        proposer,
                        vec![
                            authorize(requestor, REQUEST_HEIGHT, &signers),
                            request(proposer),
                        ]
                    )),
                    exhausted
                );
            });

        let departed = node_test_id(9);
        TestSubnet::new(4)
            .certified(upgrade_state(&[(departed, REQUEST_HEIGHT)], &[]))
            .run(proposer, false, |builder| {
                assert!(
                    validate(builder, proposer, vec![expire(departed), request(proposer)]).is_ok()
                );
            });
    }

    #[test]
    fn test_validate_payload_rejects_return_for_other_node() {
        let proposer = node_test_id(0);
        TestSubnet::new(4)
            .certified(upgrade_state(&[], &[node_test_id(1)]))
            .run(proposer, false, |builder| {
                assert_eq!(
                    invalid_reason(validate(
                        builder,
                        proposer,
                        vec![give_back(node_test_id(1))]
                    )),
                    InvalidUpgradePayloadReason::ReturnNodeMismatch {
                        node: node_test_id(1),
                        proposer,
                    }
                );
            });
    }

    /// 4 nodes need 3 signers; node 3 requested at `REQUEST_HEIGHT`.
    #[test]
    fn test_validate_payload_checks_authorizations() {
        let proposer = node_test_id(0);
        let requestor = node_test_id(3);
        TestSubnet::new(4)
            .certified(upgrade_state(&[(requestor, REQUEST_HEIGHT)], &[]))
            .run(proposer, false, |builder| {
                let validate_authorization = |requestor, request_height, signers: &[NodeId]| {
                    validate(
                        builder,
                        proposer,
                        vec![authorize(requestor, request_height, signers)],
                    )
                };
                assert!(validate_authorization(requestor, REQUEST_HEIGHT, &nodes(0..3)).is_ok());
                assert_eq!(
                    invalid_reason(validate_authorization(
                        requestor,
                        REQUEST_HEIGHT,
                        &nodes(0..2)
                    )),
                    InvalidUpgradePayloadReason::AuthorizeInsufficientShares {
                        collected: 2,
                        threshold: NumberOfNodes::new(3),
                    }
                );
                assert_eq!(
                    invalid_reason(validate_authorization(
                        requestor,
                        Height::new(0),
                        &nodes(0..3)
                    )),
                    InvalidUpgradePayloadReason::AuthorizeInvalidShare { signer: requestor }
                );
                assert_eq!(
                    invalid_reason(validate_authorization(
                        node_test_id(1),
                        REQUEST_HEIGHT,
                        &[node_test_id(0), node_test_id(2), node_test_id(3)]
                    )),
                    InvalidUpgradePayloadReason::AuthorizeNoOutstandingRequest {
                        node: node_test_id(1)
                    }
                );
                // A single ineligible signer (the requestor, or a non-member)
                // invalidates all shares.
                for ineligible in [requestor, node_test_id(9)] {
                    let mut signers = nodes(0..3);
                    signers.push(ineligible);
                    assert_eq!(
                        invalid_reason(validate_authorization(requestor, REQUEST_HEIGHT, &signers)),
                        InvalidUpgradePayloadReason::AuthorizeInsufficientShares {
                            collected: 0,
                            threshold: NumberOfNodes::new(3),
                        }
                    );
                }
            });
    }

    #[test]
    fn test_validate_payload_rejects_shares_of_rebooting_nodes() {
        let proposer = node_test_id(0);
        let requestor = node_test_id(3);
        TestSubnet::new(4)
            .certified(upgrade_state(
                &[(requestor, REQUEST_HEIGHT)],
                &[node_test_id(2)],
            ))
            .run(proposer, false, |builder| {
                assert_eq!(
                    invalid_reason(validate(
                        builder,
                        proposer,
                        vec![authorize(requestor, REQUEST_HEIGHT, &nodes(0..3))]
                    )),
                    InvalidUpgradePayloadReason::AuthorizeInsufficientShares {
                        collected: 0,
                        threshold: NumberOfNodes::new(3),
                    }
                );
            });
    }

    /// Only nodes outside the committee holding a request or permit can be
    /// expired; leavers are still in the committee.
    #[test]
    fn test_validate_payload_checks_expirations() {
        let proposer = node_test_id(0);
        let member = node_test_id(1);
        let leaver = node_test_id(12);
        let departed_requestor = node_test_id(20);
        let departed_rebooting = node_test_id(21);
        TestSubnet::new(13)
            .leaving(leaver)
            .certified(upgrade_state(
                &[
                    (member, REQUEST_HEIGHT),
                    (leaver, REQUEST_HEIGHT),
                    (departed_requestor, REQUEST_HEIGHT),
                ],
                &[departed_rebooting],
            ))
            .run(proposer, false, |builder| {
                assert!(validate(builder, proposer, vec![expire(departed_requestor)]).is_ok());
                assert!(validate(builder, proposer, vec![expire(departed_rebooting)]).is_ok());
                for node in [member, leaver, node_test_id(22)] {
                    assert_eq!(
                        invalid_reason(validate(builder, proposer, vec![expire(node)])),
                        InvalidUpgradePayloadReason::InvalidExpire { node }
                    );
                }
            });
    }

    /// Node 3's request is in a past block, not yet certified.
    #[test]
    fn test_validate_payload_applies_past_payloads() {
        let proposer = node_test_id(0);
        let requestor = node_test_id(3);
        let request_block = serialize(vec![request(requestor)]);
        let authorization = serialize(vec![authorize(requestor, Height::new(2), &nodes(0..3))]);
        TestSubnet::new(4).run(proposer, false, |builder| {
            let past_payloads = [past_payload(2, &request_block)];
            assert!(validate_bytes(builder, proposer, &authorization, &past_payloads).is_ok());
            assert_eq!(
                invalid_reason(validate_bytes(builder, proposer, &authorization, &[])),
                InvalidUpgradePayloadReason::AuthorizeNoOutstandingRequest { node: requestor }
            );
        });
    }

    /// Requests and returns are checked against the actions before them: a
    /// node can return only a permit it holds, and request only without one.
    #[test]
    fn test_validate_payload_checks_permit_transitions() {
        let proposer = node_test_id(0);
        TestSubnet::new(4).run(proposer, false, |builder| {
            assert_eq!(
                invalid_reason(validate(
                    builder,
                    proposer,
                    vec![request(proposer), give_back(proposer)]
                )),
                InvalidUpgradePayloadReason::ReturnWithoutPermit { node: proposer }
            );
        });
        // 13 nodes have two permits, so the slot limit doesn't catch these.
        TestSubnet::new(13)
            .certified(upgrade_state(&[(proposer, REQUEST_HEIGHT)], &[]))
            .run(proposer, false, |builder| {
                let authorization = || authorize(proposer, REQUEST_HEIGHT, &nodes(1..12));
                assert_eq!(
                    invalid_reason(validate(builder, proposer, vec![give_back(proposer)])),
                    InvalidUpgradePayloadReason::ReturnWithoutPermit { node: proposer }
                );
                assert_eq!(
                    invalid_reason(validate(
                        builder,
                        proposer,
                        vec![authorization(), request(proposer)]
                    )),
                    InvalidUpgradePayloadReason::RequestWhileRebooting { node: proposer }
                );
                assert!(
                    validate(builder, proposer, vec![request(proposer), authorization()]).is_ok()
                );
            });
    }
}
