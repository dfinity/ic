//! Builds and validates the `upgrade` bytes of each data block's
//! `BatchPayload` for the Phase-2 rolling reboot. The kernel shared with
//! the share signer (membership views, share validation) is in the crate
//! root.

use crate::{SubnetMembership, fold_upgrade_state, validate_share};
use ic_consensus_utils::crypto::ConsensusCrypto;
use ic_consensus_utils::membership::Membership;
use ic_interfaces::batch_payload::{BatchPayloadBuilder, PastPayload, ProposalContext};
use ic_interfaces::consensus::{InvalidPayloadReason, PayloadValidationError};
use ic_interfaces::upgrade::InvalidUpgradePayloadReason;
use ic_interfaces::upgrade_permit_auth::UpgradePermitAuthPool;
use ic_interfaces::validation::ValidationError;
use ic_interfaces_state_manager::{Labeled, StateReader};
use ic_logger::ReplicaLogger;
use ic_replicated_state::ReplicatedState;
use ic_replicated_state::metadata_state::UpgradeState;
use ic_types::batch::UpgradePayload;
use ic_types::consensus::upgrade::{UpgradePermitAction, UpgradePermitRequest};
use ic_types::consensus::{
    BatchSignedAuthorizationShares, UpgradeAuthorizationContent, UpgradeAuthorizationShare,
};
use ic_types::signature::{BasicSignature, BasicSignatureBatch};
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
    logger: ReplicaLogger,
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
        logger: ReplicaLogger,
    ) -> Self {
        Self {
            node_id,
            membership,
            state_reader,
            pool,
            crypto,
            needs_upgrade,
            logger,
        }
    }

    /// The certified anchor folded with the certification-gap payloads.
    fn upgrade_state(
        &self,
        state: &Labeled<Arc<ReplicatedState>>,
        past_payloads: &[PastPayload],
    ) -> UpgradeState {
        fold_upgrade_state(
            Some(state),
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
        context: &ic_types::batch::ValidationContext,
    ) -> Vec<u8> {
        let membership = SubnetMembership::new(
            &self.membership,
            height,
            context.registry_version,
            &self.logger,
        );
        let limits = membership.permit_limits();
        let needs_upgrade = self.needs_upgrade;
        let Ok(state) = self.state_reader.get_state_at(context.certified_height) else {
            return vec![];
        };
        let upgrade_state = self.upgrade_state(&state, past_payloads);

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
        let mut collected: BTreeMap<(NodeId, Height), Vec<UpgradeAuthorizationShare>> =
            BTreeMap::new();
        {
            let pool = self.pool.read().unwrap();
            for share in pool.get_validated_shares() {
                // Skip any shares from nodes that are leaving, or are authorized to reboot, themselves.
                let signer = share.signature.signer;
                if !membership.is_staying(&signer)
                    || upgrade_state.rebooting_nodes.contains(&signer)
                {
                    continue;
                }

                collected
                    .entry((share.content.requestor, share.content.request_height))
                    .or_default()
                    .push(share.clone());
            }
        }
        for (&req_node, &req_height) in &upgrade_state.unauthorized_upgrade_requests {
            if !membership.current_members.contains(&req_node) {
                actions.push(UpgradePermitAction::ExpirePermit { node: req_node });
                continue;
            }
            if upgrade_state.rebooting_nodes.contains(&req_node) {
                continue;
            }
            let Some(shares) = collected.remove(&(req_node, req_height)) else {
                continue;
            };

            // Validate signatures individually so invalid signatures don't
            // tank the whole request.
            let signatures_map: BTreeMap<_, _> = shares
                .into_iter()
                .filter_map(|share| {
                    validate_share(
                        &share,
                        req_node,
                        req_height,
                        &membership,
                        &upgrade_state,
                        context.registry_version,
                        self.crypto.as_ref(),
                    )
                    .ok()
                })
                .collect();

            if signatures_map.len() < limits.authorization_threshold {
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
            if !membership.current_members.contains(&req_node) {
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
        let membership =
            SubnetMembership::new(&self.membership, height, registry_version, &self.logger);
        let limits = membership.permit_limits();
        let state = match self
            .state_reader
            .get_state_at(proposal_context.validation_context.certified_height)
        {
            Ok(state) => state,
            Err(err) => {
                return Err(invalid_upgrade(
                    InvalidUpgradePayloadReason::StateUnavailable(err),
                ));
            }
        };
        let upgrade_state = self.upgrade_state(&state, past_payloads);
        let slots_in_use = upgrade_state.slots_in_use_after(&actions, height);

        for action in &actions {
            match action {
                UpgradePermitAction::RequestPermit(UpgradePermitRequest {
                    requestor: node,
                    ..
                }) => {
                    if *node != proposal_context.proposer {
                        return Err(invalid_upgrade(
                            InvalidUpgradePayloadReason::RequestNodeMismatch {
                                node: *node,
                                proposer: proposal_context.proposer,
                            },
                        ));
                    }
                    if !membership.is_staying(node) {
                        return Err(invalid_upgrade(
                            InvalidUpgradePayloadReason::AuthorizeLeavingNode { node: *node },
                        ));
                    }

                    // The permit limit binds at request time;
                    // authorizations are slot-neutral.
                    if slots_in_use > limits.permits {
                        return Err(invalid_upgrade(
                            InvalidUpgradePayloadReason::SlotsExhausted {
                                slots_in_use,
                                permits: limits.permits,
                            },
                        ));
                    }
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

                    // Validate signatures individually so invalid signatures don't
                    // tank the whole request.
                    let signatures_map: BTreeMap<_, _> = shares
                        .signature
                        .signatures_map
                        .iter()
                        .filter_map(|(signer, signature)| {
                            let share = UpgradeAuthorizationShare {
                                content: shares.content.clone(),
                                signature: BasicSignature {
                                    signature: signature.clone(),
                                    signer: *signer,
                                },
                            };

                            validate_share(
                                &share,
                                shares.content.requestor,
                                request_height,
                                &membership,
                                &upgrade_state,
                                registry_version,
                                self.crypto.as_ref(),
                            )
                            .ok()
                        })
                        .collect();

                    if signatures_map.len() < limits.authorization_threshold {
                        return Err(invalid_upgrade(
                            InvalidUpgradePayloadReason::AuthorizeInsufficientShares {
                                collected: signatures_map.len(),
                                threshold: limits.authorization_threshold,
                            },
                        ));
                    }
                }
                UpgradePermitAction::ExpirePermit { node } => {
                    let has_request = upgrade_state
                        .unauthorized_upgrade_requests
                        .contains_key(node)
                        || upgrade_state.rebooting_nodes.contains(node);

                    if membership.current_members.contains(node) || !has_request {
                        return Err(invalid_upgrade(
                            InvalidUpgradePayloadReason::InvalidExpire { node: *node },
                        ));
                    }
                }
            }
        }

        Ok(size)
    }
}

fn invalid_upgrade(reason: InvalidUpgradePayloadReason) -> PayloadValidationError {
    ValidationError::InvalidArtifact(InvalidPayloadReason::InvalidUpgradePayload(reason))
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
        _context: &ic_types::batch::ValidationContext,
    ) -> Vec<u8> {
        vec![]
    }

    fn validate_payload(
        &self,
        _height: Height,
        _proposal_context: &ProposalContext,
        _payload: &[u8],
        _past_payloads: &[PastPayload],
    ) -> Result<NumBytes, PayloadValidationError> {
        Err(invalid_upgrade(InvalidUpgradePayloadReason::Unimplemented))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_test_utilities_types::ids::node_test_id;
    use ic_types::RegistryVersion;
    use ic_types::batch::ValidationContext;
    use ic_types::time::UNIX_EPOCH;

    fn validation_context() -> ValidationContext {
        ValidationContext {
            registry_version: RegistryVersion::from(1),
            certified_height: Height::from(0),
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
    fn test_validate_payload_rejects_empty_payload() {
        let context = validation_context();
        let proposal_context = ProposalContext {
            proposer: node_test_id(1),
            validation_context: &context,
        };
        assert!(matches!(
            FakeUpgradePayloadBuilder.validate_payload(
                Height::from(1),
                &proposal_context,
                &[],
                &[]
            ),
            Err(ValidationError::InvalidArtifact(
                InvalidPayloadReason::InvalidUpgradePayload(
                    InvalidUpgradePayloadReason::Unimplemented
                )
            ))
        ));
    }
}
