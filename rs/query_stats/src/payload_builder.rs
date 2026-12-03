use crate::{
    metrics::QueryStatsPayloadBuilderMetrics, state_machine::get_stats_for_node_id_and_epoch,
};
use crossbeam_channel::{Receiver, TryRecvError};
use ic_interfaces::{
    batch_payload::{BatchPayloadBuilder, PastPayload, ProposalContext},
    consensus::{self, PayloadValidationError},
    query_stats::{InvalidQueryStatsPayloadReason, QueryStatsPayloadValidationFailure},
    validation::ValidationError,
};
use ic_interfaces_state_manager::StateReader;
use ic_logger::{ReplicaLogger, error, warn};
use ic_metrics::MetricsRegistry;
use ic_replicated_state::ReplicatedState;
use ic_types::{
    CanisterId, Height, NodeId, NumBytes, QueryStatsEpoch,
    batch::{LocalQueryStats, QueryStats, QueryStatsPayload, ValidationContext},
    epoch_from_height,
};
use std::{
    collections::BTreeSet,
    sync::{Arc, RwLock},
};

/// The parameters for the payload builder that are handed over by the execution
/// environment during initialization.
///
/// We initialize the [`QueryStatsPayloadBuilder`] in two steps, because otherwise
/// we would have to pass consensus related arguments (like the [`NodeId`]) to the
/// execution environment.
pub struct QueryStatsPayloadBuilderParams {
    pub(crate) rx: Receiver<LocalQueryStats>,
    pub(crate) metrics_registry: MetricsRegistry,
    pub(crate) epoch_length: u64,
    pub(crate) enabled: bool,
}

impl QueryStatsPayloadBuilderParams {
    pub fn into_payload_builder(
        self,
        state_reader: Arc<dyn StateReader<State = ReplicatedState>>,
        node_id: NodeId,
        log: ReplicaLogger,
    ) -> Box<dyn BatchPayloadBuilder> {
        Box::new(QueryStatsPayloadBuilderImpl {
            current_stats: RwLock::new(None),
            state_reader,
            receiver: self.rx,
            node_id,
            log,
            metrics: QueryStatsPayloadBuilderMetrics::new(&self.metrics_registry),
            epoch_length: self.epoch_length,
            enabled: self.enabled,
        })
    }
}

pub struct QueryStatsPayloadBuilderImpl {
    current_stats: RwLock<Option<LocalQueryStats>>,
    state_reader: Arc<dyn StateReader<State = ReplicatedState>>,
    receiver: Receiver<LocalQueryStats>,
    node_id: NodeId,
    log: ReplicaLogger,
    metrics: QueryStatsPayloadBuilderMetrics,
    epoch_length: u64,
    enabled: bool,
}

impl BatchPayloadBuilder for QueryStatsPayloadBuilderImpl {
    fn build_payload(
        &self,
        height: Height,
        max_size: NumBytes,
        past_payloads: &[PastPayload],
        context: &ValidationContext,
    ) -> Vec<u8> {
        let _time = self
            .metrics
            .query_stats_payload_builder_duration
            .with_label_values(&["build"])
            .start_timer();

        match self.receiver.try_recv() {
            Ok(new_stats) => {
                let Ok(mut current_stats) = self.current_stats.write() else {
                    return vec![];
                };
                *current_stats = Some(new_stats);

                // Update the metrics about the received metrics
                if let Some(current_stats) = current_stats.as_ref() {
                    let mut report = QueryStats::default();
                    current_stats
                        .stats
                        .iter()
                        .for_each(|next_stats| report.saturating_accumulate(&next_stats.stats));

                    self.metrics
                        .query_stats_payload_builder_current
                        .add(&report);
                };
            }
            Err(TryRecvError::Empty) => (),
            Err(TryRecvError::Disconnected) => {
                warn!(
                    every_n_seconds => 5,
                    self.log,
                    "QueryStatsCollector has been dropped. This is a bug"
                );
            }
        }

        if !self.enabled {
            return vec![];
        }
        self.build_payload_impl(height, max_size, past_payloads, context)
    }

    fn validate_payload(
        &self,
        height: Height,
        proposal_context: &ProposalContext,
        payload: &[u8],
        past_payloads: &[PastPayload],
    ) -> Result<NumBytes, PayloadValidationError> {
        let _time = self
            .metrics
            .query_stats_payload_builder_duration
            .with_label_values(&["validate"])
            .start_timer();

        // Empty payloads are always valid
        if payload.is_empty() {
            return Ok(NumBytes::new(0));
        }

        // Check whether feature is enabled and reject if it isn't.
        // NOTE: All payloads that are processed at this point are non-empty
        if !self.enabled {
            return Err(validation_failed(
                QueryStatsPayloadValidationFailure::Disabled,
            ));
        }

        self.validate_payload_impl(height, proposal_context, payload, past_payloads)?;
        Ok(NumBytes::new(payload.len() as u64))
    }
}

impl QueryStatsPayloadBuilderImpl {
    fn build_payload_impl(
        &self,
        _height: Height,
        max_size: NumBytes,
        past_payloads: &[PastPayload],
        context: &ValidationContext,
    ) -> Vec<u8> {
        let Ok(current_stats) = self.current_stats.read() else {
            return vec![];
        };
        let current_stats = match current_stats.as_ref() {
            Some(stats) => stats,
            None => {
                return {
                    warn!(
                        every_n_seconds => 30,
                        self.log,
                        "Current stats are uninitialized. This warning should go away after some minutes if the replica is processing query calls."
                    );
                    vec![]
                };
            }
        };

        let max_valid_epoch = epoch_from_height(context.certified_height, self.epoch_length);
        if current_stats.epoch > max_valid_epoch {
            warn!(
                self.log,
                "Current epoch {:?} is higher than epoch matching certified height {:?}",
                current_stats.epoch,
                max_valid_epoch
            );
            return vec![];
        }

        let Ok(state) = self.get_certified_state(context) else {
            return vec![];
        };

        let Ok((previous_ids, has_submitted)) =
            self.get_previous_ids(self.node_id, current_stats.epoch, past_payloads, &state)
        else {
            return vec![];
        };

        // Pick all stats of canisters in the certified state that have not been sent before
        let messages: Vec<_> = current_stats
            .stats
            .iter()
            .filter(|stats| state.canister_state(&stats.canister_id).is_some())
            .filter(|stats| !previous_ids.contains(&stats.canister_id))
            .cloned()
            .collect::<Vec<_>>();

        // Skip if there is nothing new to report and we've already submitted for this epoch.
        // If we have not yet submitted for this epoch, fall through to send an empty payload
        // so the aggregator can see that this node has moved past this epoch.
        if messages.is_empty() && has_submitted {
            return vec![];
        }

        self.metrics
            .query_stats_payload_builder_current_epoch
            .set(current_stats.epoch.get() as i64);
        self.metrics
            .query_stats_payload_builder_num_canister_ids
            .set(messages.len() as i64);

        let payload = QueryStatsPayload {
            epoch: current_stats.epoch,
            proposer: self.node_id,
            stats: messages,
        };

        // Serialize the payload, drop messages at the end if necessary
        payload.serialize_with_limit(max_size)
    }

    fn validate_payload_impl(
        &self,
        _height: Height,
        proposal_context: &ProposalContext,
        payload: &[u8],
        past_payloads: &[PastPayload],
    ) -> Result<(), PayloadValidationError> {
        // Check that the payload actually deserializes
        let payload = match QueryStatsPayload::deserialize(payload) {
            Ok(Some(payload)) => payload,
            Ok(None) => return Ok(()),
            Err(err) => {
                return Err(invalid_artifact(
                    InvalidQueryStatsPayloadReason::DeserializationFailed(err),
                ));
            }
        };

        // Check that nodeid is actually in subnet
        if proposal_context.proposer != payload.proposer {
            return Err(invalid_artifact(
                InvalidQueryStatsPayloadReason::InvalidNodeId {
                    expected: proposal_context.proposer,
                    reported: payload.proposer,
                },
            ));
        }

        // Check that epoch is not too high
        let max_valid_epoch = epoch_from_height(
            proposal_context.validation_context.certified_height,
            self.epoch_length,
        );
        if payload.epoch > max_valid_epoch {
            return Err(invalid_artifact(
                InvalidQueryStatsPayloadReason::EpochTooHigh {
                    max_valid_epoch,
                    payload_epoch: payload.epoch,
                },
            ));
        }

        let state = self.get_certified_state(proposal_context.validation_context)?;

        // Check that all canisters are in the certified state
        if let Some(canister_id) = payload
            .stats
            .iter()
            .map(|stat| stat.canister_id)
            .find(|canister_id| state.canister_state(canister_id).is_none())
        {
            return Err(invalid_artifact(
                InvalidQueryStatsPayloadReason::CanisterNotFound(canister_id),
            ));
        }

        // Check that there are no duplicates within an individual payload
        let mut seen_ids = BTreeSet::new();
        for id in payload.stats.iter().map(|stat| stat.canister_id) {
            if seen_ids.contains(&id) {
                return Err(invalid_artifact(
                    InvalidQueryStatsPayloadReason::DuplicateCanisterId(id),
                ));
            } else {
                seen_ids.insert(id);
            }
        }

        // Get the previous ids, that have been already reported by this node in the epoch
        // NOTE: This also checks that the epoch that is being reported has not been aggregated yet
        let (previous_ids, _) =
            self.get_previous_ids(payload.proposer, payload.epoch, past_payloads, &state)?;

        // Check that payload does not contain previous ids
        if let Some(canister_id) = payload
            .stats
            .iter()
            .map(|stat| stat.canister_id)
            .find(|canister_id| previous_ids.contains(canister_id))
        {
            warn!(
                self.log,
                "Found duplicate CanisterId {:?} in payload", canister_id
            );
            return Err(invalid_artifact(
                InvalidQueryStatsPayloadReason::DuplicateCanisterId(canister_id),
            ));
        }

        Ok(())
    }

    /// Returns the state at the certified height of the given [`ValidationContext`].
    fn get_certified_state(
        &self,
        context: &ValidationContext,
    ) -> Result<Arc<ReplicatedState>, PayloadValidationError> {
        let certified_height = context.certified_height;
        match self.state_reader.get_state_at(certified_height) {
            Ok(state) => Ok(state.take()),
            Err(err) => {
                warn!(
                    every_n_seconds => 5,
                    self.log,
                    "StateManager doesn't have state for height {}: {:?}", certified_height, err
                );

                Err(validation_failed(
                    QueryStatsPayloadValidationFailure::StateUnavailable(err),
                ))
            }
        }
    }

    /// Returns all previous [`CanisterId`]s, that the node of the specified [`NodeId`] has already
    /// reported in the given [`QueryStatsEpoch`].
    ///
    /// This function also returns an error, if we are requesting data on an epoch,
    /// that has been already aggregated.
    ///
    /// Returns `(previous_canister_ids, has_submitted)` where `has_submitted` is true if this
    /// node has already submitted any report (even empty) for the given epoch.
    fn get_previous_ids(
        &self,
        node_id: NodeId,
        epoch: QueryStatsEpoch,
        past_payloads: &[PastPayload],
        state: &ReplicatedState,
    ) -> Result<(BTreeSet<CanisterId>, bool), PayloadValidationError> {
        // Get unaggregated stats from certified state
        let state_stats = &state.epoch_query_stats;

        // The query stats can be sent over multiple payloads
        // To not resend the same stats twice, we need to filter out the canister ids
        // we have already sent. It is imporant to only filter against canister ids if
        // the stats are not of a previous epoch
        let mut previous_ids = BTreeSet::<CanisterId>::new();

        // Check that the epoch we are requesting has not been aggregated yet
        // If there is no `highest_aggregated_epoch` in the state, we have not aggregated
        // any epochs, therefore we unwrap to `false`
        if state_stats
            .highest_aggregated_epoch
            .map(|highest_aggregated_epoch| epoch <= highest_aggregated_epoch)
            .unwrap_or(false)
        {
            warn!(
                every_n_seconds => 5,
                self.log,
                "QueryStats: requesting previous_ids for epoch {:?} that is below aggregated epoch {:?}",
                epoch,
                state_stats.highest_aggregated_epoch
            );

            return Err(invalid_artifact(
                InvalidQueryStatsPayloadReason::EpochAlreadyAggregated {
                    highest_aggregated_epoch: state_stats
                        .highest_aggregated_epoch
                        .unwrap_or(0.into()),
                    payload_epoch: epoch,
                },
            ));
        }

        // Check the certified state for stats that we have already sent
        let mut has_submitted_in_state = false;
        if let Some(state_stats) = get_stats_for_node_id_and_epoch(state_stats, &node_id, &epoch)
            .inspect(|_| has_submitted_in_state = true)
            .map(|record| record.keys())
        {
            previous_ids.extend(state_stats);
        }

        // Check past payloads for stats already sent
        let mut has_submitted_in_past = false;
        previous_ids.extend(
            past_payloads
                .iter()
                // Deserialize the payload
                .filter_map(|past_payload| {
                    QueryStatsPayload::deserialize(past_payload.payload)
                        .inspect_err(|_| {
                            error!(
                                self.log,
                                "Failed to deserialize past payload, this is a bug"
                            );
                        })
                        .ok()
                        .flatten()
                })
                // Filter out payloads that have a different epoch or are sent from different node
                .filter(|stats| stats.epoch == epoch && stats.proposer == node_id)
                // Track whether this node has submitted anything for this epoch
                .inspect(|_| {
                    has_submitted_in_past = true;
                })
                // Map payload to CanisterIds
                .flat_map(|stats| {
                    stats
                        .stats
                        .iter()
                        .map(|stat| stat.canister_id)
                        .collect::<Vec<CanisterId>>()
                }),
        );

        Ok((
            previous_ids,
            has_submitted_in_state || has_submitted_in_past,
        ))
    }
}

fn validation_failed(err: QueryStatsPayloadValidationFailure) -> PayloadValidationError {
    ValidationError::ValidationFailed(
        consensus::PayloadValidationFailure::QueryStatsPayloadValidationFailed(err),
    )
}

fn invalid_artifact(reason: InvalidQueryStatsPayloadReason) -> PayloadValidationError {
    ValidationError::InvalidArtifact(consensus::InvalidPayloadReason::InvalidQueryStatsPayload(
        reason,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_interfaces::consensus::InvalidPayloadReason;
    use ic_interfaces_state_manager_mocks::MockStateManager;
    use ic_logger::replica_logger::no_op_logger;
    use ic_test_utilities_state::{CanisterStateBuilder, ReplicatedStateBuilder};
    use ic_types::{
        RegistryVersion,
        batch::{CanisterQueryStats, QueryStats, RawQueryStats},
        crypto::{CryptoHash, CryptoHashOf},
        time::UNIX_EPOCH,
    };
    use ic_types_test_utils::ids::{canister_test_id, node_test_id};
    use std::{ops::Range, time::Duration};

    const MAX_PAYLOAD_SIZE: NumBytes = NumBytes::new(1024 * 1024);
    const NUM_TEST_CANISTERS: u64 = 1000;

    /// Test simple inclusion of a stat
    ///
    /// - Put statistics of one canister into `current_stats`
    /// - Build a payload
    /// - Check that the statistic is in the build payload
    #[test]
    fn query_stats_inclusion_test() {
        let test_stats = test_epoch_stats(0, 1);
        let state = test_state(RawQueryStats::default());
        let payload_builder = setup_payload_builder_impl(state, test_stats);
        let validation_context = test_validation_context();
        let proposal_context = test_proposal_context(&validation_context);

        let (payload, serialized_payload) = build_and_validate(
            &payload_builder,
            &proposal_context,
            Height::new(1),
            MAX_PAYLOAD_SIZE,
            &[],
        );

        assert!(!serialized_payload.is_empty());
        assert_eq!(payload.proposer, node_test_id(1));
        assert_eq!(payload.epoch, QueryStatsEpoch::new(0));
        assert_eq!(payload.stats.len(), 1);
    }

    /// Test that the payload builder respects the size limit and does not
    /// include more stats if it does not fit
    ///
    /// - Put 1000 statistics into `current_stats`
    /// - Build a payload that can only be 2000 bytes large
    /// - Check that payload is in fact smaller than 2000 bytes
    /// - Check that less than 1000 statistics have been included
    #[test]
    fn size_limit_test() {
        let test_stats = test_epoch_stats(0, 1000);
        let state = test_state(RawQueryStats::default());
        let payload_builder = setup_payload_builder_impl(state, test_stats);
        let validation_context = test_validation_context();
        let proposal_context = test_proposal_context(&validation_context);

        let (payload, serialized_payload) = build_and_validate(
            &payload_builder,
            &proposal_context,
            Height::new(1),
            NumBytes::new(2000),
            &[],
        );

        assert!(!serialized_payload.is_empty());
        assert!(serialized_payload.len() < 2000);
        assert_eq!(payload.proposer, node_test_id(1));
        assert_eq!(payload.epoch, QueryStatsEpoch::new(0));
        assert!(payload.stats.len() < 1000);
    }

    /// Test that ids already in state or in past payload will not be included
    ///
    /// - Build [`LocalQueryStats`] with 500 entries
    /// - Put first 200 entries into the state
    /// - Put the next 100 into `past_payloads`
    /// - Put the next 100 into another `past_payloads`
    /// - Build a payload
    /// - Check that it only includes the last 100 entries
    #[test]
    fn past_payload_test() {
        let test_stats = test_epoch_stats(0, 500);
        let state = test_state(epoch_stats_for_state(
            &test_stats,
            0..200,
            node_test_id(1),
            None,
        ));
        let payload_builder = setup_payload_builder_impl(state, test_stats.clone());
        let validation_context = test_validation_context();
        let proposal_context = test_proposal_context(&validation_context);

        let past_payload1 = payload_from_range(&test_stats, 200..300, node_test_id(1));
        let past_payload1 = as_past_payload(&past_payload1, 1);

        let past_payload2 = payload_from_range(&test_stats, 300..400, node_test_id(1));
        let past_payload2 = as_past_payload(&past_payload2, 2);

        let (payload, serialized_payload) = build_and_validate(
            &payload_builder,
            &proposal_context,
            Height::new(3),
            MAX_PAYLOAD_SIZE,
            &[past_payload2, past_payload1],
        );

        assert!(!serialized_payload.is_empty());
        assert_eq!(payload.proposer, node_test_id(1));
        assert_eq!(payload.epoch, QueryStatsEpoch::new(0));
        assert!(payload.stats.len() == 100);
        for stat_idx in 0..100 {
            assert_eq!(payload.stats[stat_idx], test_stats.stats[stat_idx + 400]);
        }
    }

    /// Test that the payload builder checks that past_payloads and staticstics in
    /// the state which are only excluded when they are from the same node id.
    ///
    /// - Build [`LocalQueryStats`] with 500 entries
    /// - Put first 100 entries into the state as own node id
    /// - Put next 100 entries into the state as foreign node id
    /// - Put the next 100 into `past_payloads` as own node id
    /// - Put the next 100 into another `past_payloads` as foreign id
    /// - Build a payload
    /// - Check that it includes the entries 100 to 200, 300 to 500
    #[test]
    fn node_id_check_test() {
        let test_stats = test_epoch_stats(0, 500);

        let stats1 = epoch_stats_for_state(&test_stats, 0..100, node_test_id(1), None);
        let stats2 = epoch_stats_for_state(&test_stats, 100..200, node_test_id(2), None);
        let stats = merge_raw_query_stats(stats1, stats2);
        let state = test_state(stats);

        let payload_builder = setup_payload_builder_impl(state, test_stats.clone());
        let validation_context = test_validation_context();
        let proposal_context = test_proposal_context(&validation_context);

        let past_payload1 = payload_from_range(&test_stats, 200..300, node_test_id(1));
        let past_payload1 = as_past_payload(&past_payload1, 1);

        let past_payload2 = payload_from_range(&test_stats, 300..400, node_test_id(2));
        let past_payload2 = as_past_payload(&past_payload2, 2);

        let (payload, serialized_payload) = build_and_validate(
            &payload_builder,
            &proposal_context,
            Height::new(3),
            MAX_PAYLOAD_SIZE,
            &[past_payload2, past_payload1],
        );

        assert!(!serialized_payload.is_empty());
        assert_eq!(payload.proposer, node_test_id(1));
        assert_eq!(payload.epoch, QueryStatsEpoch::new(0));

        assert!(payload.stats.len() == 300);

        for stat_idx in 0..100 {
            assert_eq!(payload.stats[stat_idx], test_stats.stats[stat_idx + 100]);
        }
        for stat_idx in 100..300 {
            assert_eq!(payload.stats[stat_idx], test_stats.stats[stat_idx + 200]);
        }
    }

    /// Test wrong node_id does not validate
    #[test]
    fn invalid_node_id_test() {
        let test_stats = test_epoch_stats(0, 0);
        let state = test_state(RawQueryStats::default());
        let payload_builder = setup_payload_builder_impl(state, test_stats);
        let validation_context = test_validation_context();
        let proposal_context = test_proposal_context(&validation_context);

        let payload = QueryStatsPayload {
            epoch: QueryStatsEpoch::new(0),
            proposer: node_test_id(2),
            stats: vec![CanisterQueryStats {
                canister_id: canister_test_id(0),
                stats: QueryStats::default(),
            }],
        }
        .serialize_with_limit(MAX_PAYLOAD_SIZE);

        let validation_result =
            payload_builder.validate_payload_impl(Height::new(1), &proposal_context, &payload, &[]);

        match validation_result {
            Err(ValidationError::InvalidArtifact(
                InvalidPayloadReason::InvalidQueryStatsPayload(
                    InvalidQueryStatsPayloadReason::InvalidNodeId { expected, reported },
                ),
            )) if expected == node_test_id(1) && reported == node_test_id(2) => (),
            Err(err) => {
                panic!("QueryStatsPayload had wrong node id, yet instead got error {err:?}")
            }
            Ok(_) => panic!("QueryStatsPayload had wrong node id, yet got validated"),
        }
    }

    /// Test that epoch too low won't validate
    #[test]
    fn epoch_too_low_test() {
        let test_stats = test_epoch_stats(1234, 100);
        let state = test_state(epoch_stats_for_state(
            &test_stats,
            0..100,
            node_test_id(1),
            Some(1234),
        ));
        let payload_builder = setup_payload_builder_impl(state, test_stats);
        let validation_context = test_validation_context();
        let proposal_context = test_proposal_context(&validation_context);

        let payload = QueryStatsPayload {
            epoch: QueryStatsEpoch::new(0),
            proposer: node_test_id(1),
            stats: vec![CanisterQueryStats {
                canister_id: canister_test_id(0),
                stats: QueryStats::default(),
            }],
        }
        .serialize_with_limit(MAX_PAYLOAD_SIZE);

        let validation_result =
            payload_builder.validate_payload_impl(Height::new(1), &proposal_context, &payload, &[]);

        match validation_result {
            Err(ValidationError::InvalidArtifact(
                InvalidPayloadReason::InvalidQueryStatsPayload(
                    InvalidQueryStatsPayloadReason::EpochAlreadyAggregated {
                        highest_aggregated_epoch,
                        payload_epoch,
                    },
                ),
            )) if highest_aggregated_epoch == QueryStatsEpoch::new(1234)
                && payload_epoch == QueryStatsEpoch::new(0) => {}
            Err(err) => {
                panic!("QueryStatsPayload had epoch too low, yet instead got error {err:?}")
            }
            Ok(_) => panic!("QueryStatsPayload had epoch too low, yet got validated"),
        }
    }

    /// Test that epoch too high won't validate
    #[test]
    fn epoch_too_high_test() {
        let test_stats = test_epoch_stats(0, 0);
        let state = test_state(RawQueryStats::default());
        let payload_builder = setup_payload_builder_impl(state, test_stats);
        let validation_context = test_validation_context();
        let proposal_context = test_proposal_context(&validation_context);

        let payload = QueryStatsPayload {
            epoch: QueryStatsEpoch::new(1234),
            proposer: node_test_id(1),
            stats: vec![CanisterQueryStats {
                canister_id: canister_test_id(0),
                stats: QueryStats::default(),
            }],
        }
        .serialize_with_limit(MAX_PAYLOAD_SIZE);

        let validation_result =
            payload_builder.validate_payload_impl(Height::new(1), &proposal_context, &payload, &[]);

        match validation_result {
            Err(ValidationError::InvalidArtifact(
                InvalidPayloadReason::InvalidQueryStatsPayload(
                    InvalidQueryStatsPayloadReason::EpochTooHigh {
                        max_valid_epoch: expected,
                        payload_epoch: reported,
                    },
                ),
            )) if expected == QueryStatsEpoch::new(0) && reported == QueryStatsEpoch::new(1234) => {
            }
            Err(err) => {
                panic!("QueryStatsPayload had epoch too high, yet instead got error {err:?}")
            }
            Ok(_) => panic!("QueryStatsPayload had epoch too high, yet got validated"),
        }
    }

    /// Test that payload with duplicate node_id won't validate
    /// - Put stats for canister 1 in state
    /// - Put stats for canister 2 in past payload
    /// - Put stats for canister 3 in current payload
    /// - Either put stats for canister 1, 2, 3 and 4 in the current payload
    /// - In either of the first 3 cases, the payload does not validate, in the last case it does
    #[test]
    fn duplicate_id_test() {
        let test_stats = test_epoch_stats(0, 4);
        let state = test_state(epoch_stats_for_state(
            &test_stats,
            0..1,
            node_test_id(1),
            None,
        ));
        let payload_builder = setup_payload_builder_impl(state, test_stats.clone());
        let validation_context = test_validation_context();
        let proposal_context = test_proposal_context(&validation_context);

        let past_payload = payload_from_range(&test_stats, 1..2, node_test_id(1));
        let past_payload = as_past_payload(&past_payload, 1);
        //let template_payload = payload_from_range(&test_stats, 3..4, node_test_id(1));
        let template_payload = QueryStatsPayload {
            epoch: test_stats.epoch,
            proposer: node_test_id(1),
            stats: test_stats.stats[2..3].to_vec(),
        };

        for (id, canister_stats) in test_stats.stats.iter().enumerate().take(3) {
            let mut payload = template_payload.clone();
            payload.stats.push(canister_stats.clone());
            let payload = payload.serialize_with_limit(MAX_PAYLOAD_SIZE);

            let validation_result = payload_builder.validate_payload_impl(
                Height::new(1),
                &proposal_context,
                &payload,
                std::slice::from_ref(&past_payload),
            );

            match validation_result {
                Ok(_) if id >= 3 => (),
                Err(ValidationError::InvalidArtifact(
                    InvalidPayloadReason::InvalidQueryStatsPayload(
                        InvalidQueryStatsPayloadReason::DuplicateCanisterId(canister_id),
                    ),
                )) if canister_id == canister_test_id(id as u64) => (),
                Err(err) => panic!(
                    "QueryStatsPayload test {id} had duplicates, yet instead got error {err:?}"
                ),
                Ok(_) => panic!("QueryStatsPayload test {id} had duplicates, yet got validated"),
            }
        }
    }

    /// Test that stats for a canister that is not in the certified state don't validate
    #[test]
    fn canister_not_found_test() {
        let test_stats = test_epoch_stats(0, 0);
        let state = test_state(RawQueryStats::default());
        let payload_builder = setup_payload_builder_impl(state, test_stats);
        let validation_context = test_validation_context();
        let proposal_context = test_proposal_context(&validation_context);
        let unknown = NUM_TEST_CANISTERS;

        for (ids, valid) in [
            (vec![0, 1, NUM_TEST_CANISTERS - 1], true),
            (vec![unknown, 0, 1], false),
            (vec![0, unknown, 1], false),
            (vec![0, 1, unknown], false),
        ] {
            let payload = QueryStatsPayload {
                epoch: QueryStatsEpoch::new(0),
                proposer: node_test_id(1),
                stats: ids
                    .iter()
                    .map(|id| CanisterQueryStats {
                        canister_id: canister_test_id(*id),
                        stats: QueryStats::default(),
                    })
                    .collect(),
            }
            .serialize_with_limit(MAX_PAYLOAD_SIZE);

            let validation_result = payload_builder.validate_payload_impl(
                Height::new(1),
                &proposal_context,
                &payload,
                &[],
            );

            match validation_result {
                Ok(_) if valid => (),
                Err(ValidationError::InvalidArtifact(
                    InvalidPayloadReason::InvalidQueryStatsPayload(
                        InvalidQueryStatsPayloadReason::CanisterNotFound(canister_id),
                    ),
                )) if !valid && canister_id == canister_test_id(unknown) => (),
                result => panic!("Unexpected validation result for canisters {ids:?}: {result:?}"),
            }
        }
    }

    /// Test that the payload builder leaves out stats of canisters that are not in the certified
    /// state
    #[test]
    fn canister_not_in_state_is_not_included_test() {
        let test_stats = test_epoch_stats(0, NUM_TEST_CANISTERS + 10);
        let state = test_state(RawQueryStats::default());
        let payload_builder = setup_payload_builder_impl(state, test_stats.clone());
        let validation_context = test_validation_context();
        let proposal_context = test_proposal_context(&validation_context);

        let (payload, _) = build_and_validate(
            &payload_builder,
            &proposal_context,
            Height::new(1),
            MAX_PAYLOAD_SIZE,
            &[],
        );

        assert_eq!(
            payload.stats,
            test_stats.stats[..NUM_TEST_CANISTERS as usize].to_vec()
        );
    }

    /// Test that the stats of a canister that is not yet in the certified state of one block
    /// are included in a later block whose certified state has the canister
    #[test]
    fn canister_created_after_certified_height_test() {
        let test_stats = test_epoch_stats(0, NUM_TEST_CANISTERS + 1);
        // The canister `canister_test_id(NUM_TEST_CANISTERS)` is created at height 1
        let mut state_manager = MockStateManager::new();
        state_manager.expect_get_state_at().returning(|height| {
            let num_canisters = NUM_TEST_CANISTERS + height.get().min(1);
            Ok(ic_interfaces_state_manager::Labeled::new(
                height,
                Arc::new(test_replicated_state(
                    num_canisters,
                    RawQueryStats::default(),
                )),
            ))
        });
        let payload_builder = setup_payload_builder_impl(state_manager, test_stats.clone());

        // A block with certified height 0 leaves the canister out
        let validation_context = test_validation_context();
        let (payload, serialized_payload) = build_and_validate(
            &payload_builder,
            &test_proposal_context(&validation_context),
            Height::new(1),
            MAX_PAYLOAD_SIZE,
            &[],
        );
        assert_eq!(
            payload.stats,
            test_stats.stats[..NUM_TEST_CANISTERS as usize].to_vec()
        );

        // The next block with certified height 1 includes it
        let validation_context = ValidationContext {
            certified_height: Height::new(1),
            ..test_validation_context()
        };
        let (payload, _) = build_and_validate(
            &payload_builder,
            &test_proposal_context(&validation_context),
            Height::new(2),
            MAX_PAYLOAD_SIZE,
            &[as_past_payload(&serialized_payload, 1)],
        );
        assert_eq!(
            payload.stats,
            test_stats.stats[NUM_TEST_CANISTERS as usize..].to_vec()
        );
    }

    /// When current stats are empty and the node has not yet submitted for the epoch,
    /// the builder must emit a non-empty metadata-only payload so the aggregator can
    /// see that this node has moved past the epoch.
    #[test]
    fn idle_epoch_first_build_returns_metadata_only_payload() {
        let test_stats = test_epoch_stats(0, 0);
        let state = test_state(RawQueryStats::default());
        let payload_builder = setup_payload_builder_impl(state, test_stats);
        let validation_context = test_validation_context();

        let payload = payload_builder.build_payload_impl(
            Height::new(1),
            MAX_PAYLOAD_SIZE,
            &[],
            &validation_context,
        );

        assert!(!payload.is_empty());
        let deserialized = QueryStatsPayload::deserialize(&payload).unwrap().unwrap();
        assert_eq!(deserialized.epoch, QueryStatsEpoch::new(0));
        assert_eq!(deserialized.proposer, node_test_id(1));
        assert!(deserialized.stats.is_empty());
    }

    /// Once an empty-stats payload from a prior block is in past_payloads, subsequent
    /// builds must return vec![] to avoid sending duplicate epoch-advancement signals.
    #[test]
    fn idle_epoch_subsequent_build_returns_empty_after_past_payload() {
        let test_stats = test_epoch_stats(0, 0);
        let state = test_state(RawQueryStats::default());
        let payload_builder = setup_payload_builder_impl(state, test_stats.clone());
        let validation_context = test_validation_context();

        let prior_empty_payload = payload_from_range(&test_stats, 0..0, node_test_id(1));
        let prior_past_payload = as_past_payload(&prior_empty_payload, 1);

        let payload = payload_builder.build_payload_impl(
            Height::new(2),
            MAX_PAYLOAD_SIZE,
            &[prior_past_payload],
            &validation_context,
        );

        assert!(payload.is_empty());
    }

    /// Once an empty-epoch sentinel is recorded in replicated state, subsequent builds
    /// must also return vec![] (the has_submitted_in_state path).
    #[test]
    fn idle_epoch_subsequent_build_returns_empty_after_state_submission() {
        let test_stats = test_epoch_stats(0, 0);
        // epoch_stats_for_state with an empty range inserts node -> epoch -> {} into
        // state, which is the sentinel for a prior empty submission.
        let state = test_state(epoch_stats_for_state(
            &test_stats,
            0..0,
            node_test_id(1),
            None,
        ));
        let payload_builder = setup_payload_builder_impl(state, test_stats);
        let validation_context = test_validation_context();

        let payload = payload_builder.build_payload_impl(
            Height::new(1),
            MAX_PAYLOAD_SIZE,
            &[],
            &validation_context,
        );

        assert!(payload.is_empty());
    }

    fn test_validation_context() -> ValidationContext {
        ValidationContext {
            registry_version: RegistryVersion::new(0),
            certified_height: Height::new(0),
            time: UNIX_EPOCH,
        }
    }

    fn test_proposal_context(validation_context: &ValidationContext) -> ProposalContext<'_> {
        ProposalContext {
            proposer: node_test_id(1),
            validation_context,
        }
    }

    fn build_and_validate(
        payload_builder: &QueryStatsPayloadBuilderImpl,
        proposal_context: &ProposalContext,
        height: Height,
        max_size: NumBytes,
        past_payloads: &[PastPayload],
    ) -> (QueryStatsPayload, Vec<u8>) {
        let payload = payload_builder.build_payload_impl(
            height,
            max_size,
            past_payloads,
            proposal_context.validation_context,
        );

        assert!(
            payload_builder
                .validate_payload_impl(height, proposal_context, &payload, past_payloads)
                .is_ok()
        );

        (
            QueryStatsPayload::deserialize(&payload).unwrap().unwrap(),
            payload,
        )
    }

    /// Set up a payload builder for testing with the supplied internal state
    fn setup_payload_builder_impl(
        state: MockStateManager,
        stats: LocalQueryStats,
    ) -> QueryStatsPayloadBuilderImpl {
        let (_, rx) = crossbeam_channel::bounded(1);
        QueryStatsPayloadBuilderImpl {
            current_stats: Some(stats).into(),
            state_reader: Arc::new(state),
            receiver: rx,
            node_id: node_test_id(1),
            log: no_op_logger(),
            metrics: QueryStatsPayloadBuilderMetrics::new(&MetricsRegistry::default()),
            epoch_length: ic_config::execution_environment::QUERY_STATS_EPOCH_LENGTH,
            enabled: true,
        }
    }

    /// Generate some statistics for testing
    fn test_epoch_stats(epoch: u64, num_stats: u64) -> LocalQueryStats {
        LocalQueryStats {
            epoch: QueryStatsEpoch::new(epoch),
            stats: (0..num_stats)
                .map(|id| CanisterQueryStats {
                    canister_id: canister_test_id(id),
                    stats: QueryStats {
                        num_calls: 1,
                        num_instructions: 1000,
                        ingress_payload_size: 1000,
                        egress_payload_size: 1000,
                    },
                })
                .collect(),
        }
    }

    fn epoch_stats_for_state(
        query_stats: &LocalQueryStats,
        range: Range<usize>,
        node: NodeId,
        highest_aggregated_epoch: Option<u64>,
    ) -> RawQueryStats {
        let stats = vec![(
            node,
            vec![(
                query_stats.epoch,
                query_stats.stats[range]
                    .iter()
                    .map(|stat| (stat.canister_id, stat.stats.clone()))
                    .collect(),
            )]
            .into_iter()
            .collect(),
        )]
        .into_iter()
        .collect();

        RawQueryStats {
            highest_aggregated_epoch: highest_aggregated_epoch.map(QueryStatsEpoch::new),
            stats,
        }
    }

    fn merge_raw_query_stats(mut stats1: RawQueryStats, stats2: RawQueryStats) -> RawQueryStats {
        assert_eq!(
            stats1.highest_aggregated_epoch,
            stats2.highest_aggregated_epoch
        );

        for (canister_id, stat2) in stats2.stats {
            stats1
                .stats
                .entry(canister_id)
                // NOTE: This assumes that there are no nodeids identical in stats1 and stats2
                .and_modify(|entry| entry.extend(stat2.clone()))
                .or_insert(stat2);
        }

        stats1
    }

    fn payload_from_range(
        query_stats: &LocalQueryStats,
        range: Range<usize>,
        node: NodeId,
    ) -> Vec<u8> {
        let past_payload = QueryStatsPayload {
            epoch: query_stats.epoch,
            proposer: node,
            stats: query_stats.stats[range].to_vec(),
        };
        past_payload.serialize_with_limit(MAX_PAYLOAD_SIZE)
    }

    fn as_past_payload(payload: &[u8], height: u64) -> PastPayload<'_> {
        PastPayload {
            height: Height::from(height),
            time: UNIX_EPOCH + Duration::from_nanos(10 * height),
            block_hash: CryptoHashOf::from(CryptoHash::for_test()),
            payload,
        }
    }

    /// Generate a state with canisters `canister_test_id(0..num_canisters)` and the given
    /// statistics
    fn test_replicated_state(num_canisters: u64, query_stats: RawQueryStats) -> ReplicatedState {
        let mut state_builder = ReplicatedStateBuilder::new().with_query_stats(query_stats);
        for id in 0..num_canisters {
            state_builder = state_builder.with_canister(
                CanisterStateBuilder::new()
                    .with_canister_id(canister_test_id(id))
                    .build(),
            );
        }
        state_builder.build()
    }

    /// Generate some test state which has some predetermined statisticss
    /// and canisters `canister_test_id(0..NUM_TEST_CANISTERS)`
    fn test_state(query_stats: RawQueryStats) -> MockStateManager {
        let mut state_manager = MockStateManager::new();
        state_manager.expect_get_state_at().return_const(Ok(
            ic_interfaces_state_manager::Labeled::new(
                Height::new(0),
                Arc::new(test_replicated_state(NUM_TEST_CANISTERS, query_stats)),
            ),
        ));
        state_manager
    }
}
