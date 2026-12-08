//! This module contains the gossip implementation of the canister http feature.

pub use crate::pool_manager::CanisterHttpPoolManagerImpl;
use ic_interfaces::{
    canister_http::CanisterHttpPool,
    p2p::consensus::{Bouncer, BouncerFactory, BouncerValue},
};
use ic_interfaces_state_manager::StateReader;
use ic_replicated_state::ReplicatedState;
use ic_types::{artifact::CanisterHttpResponseId, messages::CallbackId};
use std::{
    collections::BTreeSet,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

/// The fewest new callback ids ahead of the next one whose shares are fetched:
/// about 100 outcalls and 15 other management canister calls per second, for
/// the 3 seconds between refreshes of the priority function.
const MIN_REQUESTS_AHEAD: u64 = 3 * (100 + 15);

/// The canonical implementation of [`BouncerFactory`]
pub struct CanisterHttpGossipImpl {
    state_reader: Arc<dyn StateReader<State = ReplicatedState>>,
    /// The next callback id at the previous refresh of the priority function,
    /// or `u64::MAX` before the first one.
    previous_next_callback_id: AtomicU64,
}

impl CanisterHttpGossipImpl {
    /// Construcet a new CanisterHttpGossipImpl instance
    pub fn new(state_reader: Arc<dyn StateReader<State = ReplicatedState>>) -> Self {
        CanisterHttpGossipImpl {
            state_reader,
            previous_next_callback_id: AtomicU64::new(u64::MAX),
        }
    }

    /// How many callback ids past `next_callback_id` the priority function
    /// accepts until its next refresh: twice as many as were handed out since
    /// the previous refresh, so that the window keeps up with any mix of
    /// outcalls and slots of HTTP streams, and at least [`MIN_REQUESTS_AHEAD`].
    fn requests_ahead(&self, next_callback_id: CallbackId) -> u64 {
        let previous = self
            .previous_next_callback_id
            .swap(next_callback_id.get(), Ordering::Relaxed);
        let handed_out = if previous == u64::MAX {
            0
        } else {
            next_callback_id.get().saturating_sub(previous)
        };
        MIN_REQUESTS_AHEAD.max(handed_out.saturating_mul(2))
    }
}

impl<Pool: CanisterHttpPool> BouncerFactory<CanisterHttpResponseId, Pool>
    for CanisterHttpGossipImpl
{
    fn new_bouncer(&self, _canister_http_pool: &Pool) -> Bouncer<CanisterHttpResponseId> {
        let (known_request_ids, next_callback_id) = {
            let latest_state = self.state_reader.get_latest_state();
            let subnet_call_context_manger =
                &latest_state.get_ref().metadata.subnet_call_context_manager;
            let known_request_ids: BTreeSet<_> = subnet_call_context_manger
                .canister_http_request_contexts
                .keys()
                .chain(
                    subnet_call_context_manger
                        .delivered_canister_http_request_contexts
                        .keys(),
                )
                .copied()
                .collect();
            let next_callback_id = subnet_call_context_manger.next_callback_id();
            (known_request_ids, next_callback_id)
        };
        // We derive the highest accepted request id from the next expected request id, plus the
        // number of new requests we expect until the next refresh.
        let highest_accepted_request_id = CallbackId::from(
            next_callback_id
                .get()
                .saturating_add(self.requests_ahead(next_callback_id)),
        );
        Box::new(move |id: &'_ CanisterHttpResponseId| {
            // The https outcalls share should be fetched in two cases:
            //  - The Id of the share is part of the state which means it is active.
            //  - The callback Id is higher than the next callback Id (the next callback Id is the Id used next in execution round), but
            //    not higher than `highest_accepted_request_id`.
            //    Receiving an callback Id higher is possible because the priority fn is updated periodically (every 3s) with the latest state
            //    and can therefore store stale `known_request_ids` and stale `next_callback_id`.
            if known_request_ids.contains(&id.content.id())
                || (id.content.id() >= next_callback_id
                    && id.content.id() <= highest_accepted_request_id)
            {
                BouncerValue::Wants
            } else if id.content.id() > highest_accepted_request_id {
                BouncerValue::MaybeWantsLater
            } else {
                BouncerValue::Unwanted
            }
        })
    }

    fn refresh_period(&self) -> std::time::Duration {
        std::time::Duration::from_secs(3)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_artifact_pool::canister_http_pool::CanisterHttpPoolImpl;
    use ic_interfaces_state_manager::Labeled;
    use ic_logger::replica_logger::no_op_logger;
    use ic_metrics::MetricsRegistry;
    use ic_registry_subnet_type::SubnetType;
    use ic_replicated_state::metadata_state::subnet_call_context_manager::SubnetCallContext;
    use ic_test_utilities::state_manager::RefMockStateManager;
    use ic_test_utilities_types::{
        ids::{node_test_id, subnet_test_id, test_replica_version},
        messages::RequestBuilder,
    };
    use ic_types::{
        Height, NumberOfNodes, RegistryVersion,
        canister_http::{
            CanisterHttpMethod, CanisterHttpPaymentReceipt, CanisterHttpRequestContext,
            CanisterHttpResponseMetadata, CanisterHttpResponseReceipt, PricingVersion,
            RefundStatus, Replication,
        },
        crypto::{BasicSig, BasicSigOf, CryptoHash, CryptoHashOf, Signed},
        signature::BasicSignature,
        time::UNIX_EPOCH,
    };
    use ic_types_cycles::CanisterCyclesCostSchedule;
    use std::sync::Arc;

    fn request_context() -> CanisterHttpRequestContext {
        CanisterHttpRequestContext {
            kind: ic_types::canister_http::CanisterHttpContextKind::Outcall,
            request: RequestBuilder::new().build_arc(),
            url: String::new(),
            max_response_bytes: None,
            headers: Arc::new(vec![]),
            body: None,
            http_method: CanisterHttpMethod::GET,
            transform: None,
            time: UNIX_EPOCH,
            replication: Replication::FullyReplicated,
            pricing_version: PricingVersion::PayAsYouGo,
            refund_status: RefundStatus::default(),
            registry_version: RegistryVersion::from(1),
            subnet_size: NumberOfNodes::from(13),
            cost_schedule: CanisterCyclesCostSchedule::Normal,
        }
    }

    fn share_id(callback_id: CallbackId) -> CanisterHttpResponseId {
        Signed {
            content: CanisterHttpResponseReceipt {
                metadata: CanisterHttpResponseMetadata {
                    id: callback_id,
                    content_hash: CryptoHashOf::new(CryptoHash::for_test()),
                    content_size: 0,
                    is_reject: false,
                    replica_version: test_replica_version(),
                },
                payment_receipt: CanisterHttpPaymentReceipt::default(),
            },
            signature: BasicSignature {
                signature: BasicSigOf::new(BasicSig(vec![])),
                signer: node_test_id(0),
            },
        }
    }

    /// The `next_callback_id` of the state [`test_bouncer`] builds.
    const NEXT_CALLBACK_ID: u64 = 3;

    /// A state that has handed out callback ids up to `next_callback_id`, of
    /// which 0 is still awaiting a response and 1 has been responded to.
    fn state_with_next_callback_id(next_callback_id: u64) -> ReplicatedState {
        let mut state = ReplicatedState::new(subnet_test_id(0), SubnetType::Application);
        let contexts = &mut state.metadata.subnet_call_context_manager;
        for _ in 0..next_callback_id {
            contexts.push_context(SubnetCallContext::CanisterHttpRequest(request_context()));
        }
        contexts.canister_http_request_contexts.clear();
        contexts
            .canister_http_request_contexts
            .insert(CallbackId::new(0), request_context());
        contexts
            .delivered_canister_http_request_contexts
            .insert(CallbackId::new(1), request_context());
        state
    }

    /// The gossip of a node whose latest state is the next of `states` each
    /// time the priority function is refreshed.
    fn gossip_over(states: Vec<ReplicatedState>) -> CanisterHttpGossipImpl {
        let state_manager = Arc::new(RefMockStateManager::default());
        let mut states = states.into_iter();
        state_manager
            .get_mut()
            .expect_get_latest_state()
            .returning(move || Labeled::new(Height::new(1), Arc::new(states.next().unwrap())));
        CanisterHttpGossipImpl::new(state_manager)
    }

    /// A bouncer over a state that has handed out callback ids 0, 1 and 2 — so
    /// `next_callback_id` is [`NEXT_CALLBACK_ID`] — of which 0 is still awaiting a
    /// response, 1 has been responded to, and 2 is gone for good.
    fn test_bouncer() -> Bouncer<CanisterHttpResponseId> {
        let mut state = ReplicatedState::new(subnet_test_id(0), SubnetType::Application);
        let contexts = &mut state.metadata.subnet_call_context_manager;
        // Advance `next_callback_id` to NEXT_CALLBACK_ID
        for _ in 0..NEXT_CALLBACK_ID {
            contexts.push_context(SubnetCallContext::CanisterHttpRequest(request_context()));
        }
        contexts.canister_http_request_contexts.clear();
        contexts
            .canister_http_request_contexts
            .insert(CallbackId::new(0), request_context());
        contexts
            .delivered_canister_http_request_contexts
            .insert(CallbackId::new(1), request_context());

        let state_manager = Arc::new(RefMockStateManager::default());
        state_manager
            .get_mut()
            .expect_get_latest_state()
            .return_const(Labeled::new(Height::new(1), Arc::new(state)));

        let gossip = CanisterHttpGossipImpl::new(state_manager);
        let pool = CanisterHttpPoolImpl::new(MetricsRegistry::new(), no_op_logger());
        gossip.new_bouncer(&pool)
    }

    #[test]
    fn shares_of_delivered_contexts_are_wanted() {
        let bouncer = test_bouncer();

        assert_eq!(bouncer(&share_id(CallbackId::new(0))), BouncerValue::Wants);
        assert_eq!(bouncer(&share_id(CallbackId::new(1))), BouncerValue::Wants);
        // A request that is neither pending nor delivered is settled for good.
        assert_eq!(
            bouncer(&share_id(CallbackId::new(2))),
            BouncerValue::Unwanted
        );
    }

    #[test]
    fn shares_of_upcoming_requests_are_wanted() {
        let bouncer = test_bouncer();

        // The very next id execution will hand out, ...
        assert_eq!(
            bouncer(&share_id(CallbackId::new(NEXT_CALLBACK_ID))),
            BouncerValue::Wants
        );
        // ... and everything up to the far edge of the look-ahead window.
        assert_eq!(
            bouncer(&share_id(CallbackId::new(
                NEXT_CALLBACK_ID + MIN_REQUESTS_AHEAD
            ))),
            BouncerValue::Wants
        );
    }

    #[test]
    fn shares_beyond_the_look_ahead_window_are_stashed() {
        let bouncer = test_bouncer();

        assert_eq!(
            bouncer(&share_id(CallbackId::new(
                NEXT_CALLBACK_ID + MIN_REQUESTS_AHEAD + 1
            ))),
            BouncerValue::MaybeWantsLater
        );
    }

    /// The window grows with the callback ids handed out between refreshes,
    /// e.g. by many streams, each with a slot per round, and shrinks back.
    #[test]
    fn look_ahead_window_follows_the_ids_handed_out_between_refreshes() {
        let pool = CanisterHttpPoolImpl::new(MetricsRegistry::new(), no_op_logger());
        let gossip = gossip_over(vec![
            state_with_next_callback_id(10),
            state_with_next_callback_id(10_010),
            state_with_next_callback_id(10_020),
        ]);
        // The first refresh has nothing to measure.
        let bouncer = gossip.new_bouncer(&pool);
        let window_end = 10 + MIN_REQUESTS_AHEAD;
        assert_eq!(
            bouncer(&share_id(CallbackId::new(window_end))),
            BouncerValue::Wants
        );
        assert_eq!(
            bouncer(&share_id(CallbackId::new(window_end + 1))),
            BouncerValue::MaybeWantsLater
        );
        // 10,000 ids since the previous refresh: twice that many ahead.
        let bouncer = gossip.new_bouncer(&pool);
        assert_eq!(
            bouncer(&share_id(CallbackId::new(10_010 + 20_000))),
            BouncerValue::Wants
        );
        assert_eq!(
            bouncer(&share_id(CallbackId::new(10_010 + 20_001))),
            BouncerValue::MaybeWantsLater
        );
        // Few ids since: back to the minimum.
        let bouncer = gossip.new_bouncer(&pool);
        assert_eq!(
            bouncer(&share_id(CallbackId::new(10_020 + MIN_REQUESTS_AHEAD + 1))),
            BouncerValue::MaybeWantsLater
        );
    }
}
