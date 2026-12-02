use crate::message_routing::MessageRoutingMetrics;

use super::*;
use ic_base_types::NumSeconds;
use ic_config::message_routing::{MAX_STREAM_MESSAGES, TARGET_STREAM_SIZE_BYTES};
use ic_error_types::RejectCode;
use ic_limits::SYSTEM_SUBNET_STREAM_MSG_LIMIT;
use ic_management_canister_types_private::{CanisterIdRecord, Method, Payload as _};
use ic_registry_routing_table::{CanisterIdRange, CanisterMigrations, RoutingTable};
use ic_registry_subnet_type::SubnetType;
use ic_replicated_state::{
    CanisterState, CanisterStates, InputQueueType, ReplicatedState, Stream, SubnetTopology,
    metadata_state::testing::{NetworkTopologyTesting, SystemMetadataTesting},
    testing::{
        CanisterQueuesTesting, OutputRequestBuilder, ReplicatedStateTesting, StreamTesting,
        SystemStateTesting,
    },
};
use ic_test_utilities_logger::with_test_replica_logger;
use ic_test_utilities_metrics::{
    MetricVec, fetch_histogram_stats, fetch_int_counter, fetch_int_counter_vec,
    fetch_int_gauge_vec, metric_vec, nonzero_values,
};
use ic_test_utilities_state::new_canister_state;
use ic_test_utilities_types::ids::{
    SUBNET_3, SUBNET_4, SUBNET_5, SUBNET_27, SUBNET_42, canister_test_id, user_test_id,
};
use ic_test_utilities_types::messages::RequestBuilder;
use ic_types::messages::{
    CallbackId, MAX_BEST_EFFORT_SUBNET_RESPONSE_PAYLOAD_IN_BYTES,
    MAX_INTER_CANISTER_PAYLOAD_IN_BYTES_U64, NO_DEADLINE, Payload, Refund, RejectContext, Request,
    RequestOrResponse, Response, StreamMessage,
};
use ic_types::time::{CoarseTime, UNIX_EPOCH};
use ic_types::xnet::{RejectReason, RejectSignal, StreamIndex, StreamIndexedQueue};
use ic_types::{CanisterId, SubnetId, Time};
use ic_types_cycles::Cycles;
use lazy_static::lazy_static;
use maplit::btreemap;
use pretty_assertions::assert_eq;
use proptest::prelude::*;
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaChaRng;
use std::collections::{BTreeMap, VecDeque};
use std::convert::TryFrom;
use std::mem::size_of;
use std::sync::Arc;

const LOCAL_SUBNET: SubnetId = SUBNET_27;
const REMOTE_SUBNET: SubnetId = SUBNET_42;

const CANISTER_FREEZE_BALANCE_RESERVE: Cycles = Cycles::new(5_000_000_000_000);
const SOME_DEADLINE: CoarseTime = CoarseTime::from_secs_since_unix_epoch(1);

lazy_static! {
    static ref INITIAL_CYCLES: Cycles =
        CANISTER_FREEZE_BALANCE_RESERVE + Cycles::new(5_000_000_000_000);
}

#[test]
fn test_signals_metrics_exported() {
    with_test_replica_logger(|log| {
        let (stream_builder, mut state, metrics_registry) = new_fixture(&log);

        // `signals_end` at 42 and 2 reject signals.
        let stream = Stream::with_signals(
            StreamIndexedQueue::with_begin(StreamIndex::new(0)),
            StreamIndex::new(42),
            VecDeque::from(vec![
                RejectSignal::new(RejectReason::CanisterMigrating, StreamIndex::new(39)),
                RejectSignal::new(RejectReason::CanisterNotFound, StreamIndex::new(41)),
            ]),
        );

        state.with_streams(btreemap![LOCAL_SUBNET => stream]);

        stream_builder.build_streams(state);

        assert_eq!(
            metric_vec(&[(&[(LABEL_REMOTE, &LOCAL_SUBNET.to_string())], 2)]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_SIGNALS)
        );
        assert_eq!(
            metric_vec(&[(
                &[(LABEL_REMOTE, &LOCAL_SUBNET.to_string())],
                StreamIndex::new(42).get()
            )]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_SIGNALS_END)
        );
    });
}

#[test]
fn reject_local_request() {
    with_test_replica_logger(|log| {
        let sender = canister_test_id(3);
        let receiver = canister_test_id(4);

        let (stream_builder, mut state, _) = new_fixture(&log);

        // A CanisterState to test on.
        let canister_id = canister_test_id(3);
        let mut canister_state = new_canister_state(
            canister_id,
            user_test_id(1).get(),
            *INITIAL_CYCLES,
            NumSeconds::from(100_000),
        );

        // With a reservation on an input queue.
        let payment = Cycles::new(100);
        let msg = OutputRequestBuilder::default()
            .sender(sender)
            .receiver(receiver)
            .method_name("method".to_string())
            .payment(payment)
            .deadline(NO_DEADLINE)
            .build();

        let callback_id = canister_state
            .push_output_request(msg.clone(), UNIX_EPOCH)
            .unwrap();
        let msg = msg.into_request(callback_id);

        canister_state
            .system_state
            .queues_mut()
            .pop_canister_output(&msg.receiver)
            .unwrap();
        state.put_canister_state(canister_state);
        let mut expected_state = state.clone();

        // Reject the message.
        let reject_message = (0..MR_SYNTHETIC_REJECT_MESSAGE_MAX_LEN + 1)
            .map(|_| "a")
            .collect::<String>();
        stream_builder.reject_local_request(
            &mut state,
            &msg,
            RejectCode::SysFatal,
            reject_message.clone(),
        );

        // Which should result in a reject Response being enqueued onto the input queue.
        let expected_reject_context = RejectContext::new_with_message_length_limit(
            RejectCode::SysFatal,
            reject_message,
            MR_SYNTHETIC_REJECT_MESSAGE_MAX_LEN,
        );
        assert_eq!(
            MR_SYNTHETIC_REJECT_MESSAGE_MAX_LEN,
            expected_reject_context.message().len()
        );
        expected_state
            .push_input(
                Response {
                    originator: msg.sender,
                    respondent: msg.receiver,
                    originator_reply_callback: msg.sender_reply_callback,
                    refund: msg.payment,
                    response_payload: Payload::Reject(expected_reject_context),
                    deadline: msg.deadline,
                }
                .into(),
                &mut (i64::MAX / 2),
            )
            .unwrap();

        assert_eq!(
            expected_state.canister_state(&canister_id).unwrap(),
            state.canister_state(&canister_id).unwrap()
        );
    });
}

// Tests that the OutputQueues are fully drained.
#[test]
fn build_streams_success() {
    with_test_replica_logger(|log| {
        let (stream_builder, mut provided_state, metrics_registry) = new_fixture(&log);
        provided_state.metadata.modify_network_topology(|network_topology| {
            network_topology.set_routing_table(RoutingTable::try_from(
                btreemap! {
                    CanisterIdRange{ start: CanisterId::from(0), end: CanisterId::from(0xfff) } => REMOTE_SUBNET,
                },
            ).unwrap());
        });

        let msgs = generate_messages_for_test(/* senders = */ 2, /* receivers = */ 2);

        //Set up the expected Stream from the messages.
        let expected_stream = Stream::new(
            requests_into_queue_round_robin(
                StreamIndex::from(0),
                msgs.clone(),
                None,
                provided_state.time(),
            ),
            Default::default(),
        );
        let expected_stream_bytes = expected_stream.count_bytes() as u64;
        let expected_stream_begin = expected_stream.messages_begin().get();
        let expected_signals_end = expected_stream.signals_end().get();

        // Set up the provided_canister_states.
        let provided_canister_states = canister_states_with_outputs(msgs);
        provided_state.put_canister_states(provided_canister_states);

        // Expect all canister outputs to have been consumed.
        let mut expected_state = consume_output_queues(&provided_state);

        // Establish the expected ReplicatedState that holds the expected_stream_state.
        expected_state.modify_streams(|streams| {
            streams.insert(REMOTE_SUBNET, expected_stream);
        });

        assert_eq!(
            btreemap! {},
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_BEGIN)
        );

        let result_state = stream_builder.build_streams(provided_state);

        assert_eq!(
            result_state.canister_states(),
            expected_state.canister_states()
        );
        assert_eq!(result_state.metadata, expected_state.metadata);
        assert_eq!(result_state, expected_state);

        assert_routed_messages_eq(
            metric_vec(&[(
                &[
                    (LABEL_TYPE, LABEL_VALUE_TYPE_REQUEST),
                    (LABEL_STATUS, LABEL_VALUE_STATUS_SUCCESS),
                ],
                14,
            )]),
            &metrics_registry,
        );
        assert_eq!(14, fetch_routed_payload_count(&metrics_registry));
        assert_eq!(
            metric_vec(&[(&[(LABEL_REMOTE, &REMOTE_SUBNET.to_string())], 14)]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_MESSAGES)
        );
        assert_eq!(
            metric_vec(&[(
                &[(LABEL_REMOTE, &REMOTE_SUBNET.to_string())],
                expected_stream_bytes
            )]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_BYTES)
        );
        assert_eq!(
            metric_vec(&[(
                &[(LABEL_REMOTE, &REMOTE_SUBNET.to_string())],
                expected_stream_begin
            )]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_BEGIN)
        );
        assert_eq!(
            metric_vec(&[(&[(LABEL_REMOTE, &REMOTE_SUBNET.to_string())], 0)]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_SIGNALS)
        );
        assert_eq!(
            metric_vec(&[(
                &[(LABEL_REMOTE, &REMOTE_SUBNET.to_string())],
                expected_signals_end
            )]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_SIGNALS_END)
        );
    });
}

// Tests that the effective canister ID of a request to the management canister
// is cached when it is routed into the loopback stream.
#[test]
fn build_streams_caches_effective_canister_id_of_loopback_subnet_request() {
    with_test_replica_logger(|log| {
        let (stream_builder, mut state, _) = new_fixture(&log);
        state.metadata.modify_network_topology(|network_topology| {
            network_topology
                .subnets_mut()
                .insert(LOCAL_SUBNET, Default::default());
        });

        let sender = canister_test_id(3);
        let target = canister_test_id(13);
        let mut canister_state = new_canister_state(
            sender,
            sender.get(),
            *INITIAL_CYCLES,
            NumSeconds::from(100_000),
        );
        // A request to the management canister, plus one without an effective canister ID.
        for (method, payload) in [
            (
                Method::StartCanister,
                CanisterIdRecord::from(target).encode(),
            ),
            (Method::StartCanister, vec![1, 2, 3]),
        ] {
            canister_state
                .push_output_request(
                    OutputRequestBuilder::default()
                        .sender(sender)
                        .receiver(CanisterId::unchecked_from_principal(LOCAL_SUBNET.get()))
                        .method_name(method)
                        .method_payload(payload)
                        .build(),
                    UNIX_EPOCH,
                )
                .unwrap();
        }
        state.put_canister_state(canister_state);

        // Keep only the address: cloning the Arc would itself force a copy when caching.
        let request_ptr = match state.output_into_iter().peek().unwrap() {
            RequestOrResponse::Request(request) => Arc::as_ptr(request),
            msg => panic!("Expected a request, got {msg:?}"),
        };

        let state = stream_builder.build_streams(state);

        let messages: Vec<_> = state
            .get_stream(&LOCAL_SUBNET)
            .unwrap()
            .messages()
            .iter()
            .map(|(_, msg)| match msg {
                StreamMessage::Request(request) => request.clone(),
                msg => panic!("Expected a request, got {msg:?}"),
            })
            .collect();
        assert_eq!(messages.len(), 2);
        assert_eq!(Arc::as_ptr(&messages[0]), request_ptr);
        assert_eq!(messages[0].effective_canister_id, Some(Box::new(target)));
        assert_eq!(messages[1].effective_canister_id, None);
    });
}

// Tests that messages between local canisters get routed.
#[test]
fn build_streams_local_canisters() {
    with_test_replica_logger(|log| {
        let (stream_builder, mut provided_state, metrics_registry) = new_fixture(&log);

        let msgs = generate_messages_for_test(/* senders = */ 2, /* receivers = */ 2);

        // The provided_canister_states contains the source canisters with outgoing
        // messages, but also the destination canisters of all messages.
        let mut provided_canister_states = canister_states_with_outputs(msgs.clone());
        for msg in &msgs {
            if provided_canister_states.get(&msg.receiver).is_none() {
                provided_canister_states.insert(
                    new_canister_state(
                        msg.receiver,
                        msg.sender.get(),
                        *INITIAL_CYCLES,
                        NumSeconds::from(100_000),
                    )
                    .into(),
                );
            }
        }

        // Establish that the provided_state has the provided_canister_states.
        provided_state.put_canister_states(provided_canister_states);

        // Ensure the routing table knows about the `LOCAL_SUBNET`.
        let routing_table = RoutingTable::try_from(btreemap! {
            CanisterIdRange{ start: CanisterId::from(0), end: CanisterId::from(0xfff) } => LOCAL_SUBNET,
        }).unwrap();
        provided_state
            .metadata
            .modify_network_topology(|network_topology| {
                network_topology.set_routing_table(routing_table.clone());
            });

        // Set up the expected Stream from the messages.
        let expected_stream = Stream::new(
            requests_into_queue_round_robin(
                StreamIndex::from(0),
                msgs,
                None,
                provided_state.time(),
            ),
            Default::default(),
        );
        let expected_stream_bytes = expected_stream.count_bytes() as u64;

        // The expected_canister_states contains both the source canisters with consumed
        // messages, but also the destination canisters of all messages.
        let mut expected_state = consume_output_queues(&provided_state);

        // Establish the expected ReplicatedState that holds the expected_stream_state
        // and expected_canister_states
        expected_state.modify_streams(|streams| {
            streams.insert(LOCAL_SUBNET, expected_stream);
        });

        expected_state
            .metadata
            .modify_network_topology(|network_topology| {
                network_topology.set_routing_table(routing_table.clone());
            });

        let result_state = stream_builder.build_streams(provided_state);

        assert_eq!(
            result_state.canister_states(),
            expected_state.canister_states()
        );
        assert_eq!(result_state.metadata, expected_state.metadata);
        assert_eq!(result_state, expected_state);

        assert_routed_messages_eq(
            metric_vec(&[(
                &[
                    (LABEL_TYPE, LABEL_VALUE_TYPE_REQUEST),
                    (LABEL_STATUS, LABEL_VALUE_STATUS_SUCCESS),
                ],
                14,
            )]),
            &metrics_registry,
        );
        assert_eq!(14, fetch_routed_payload_count(&metrics_registry));
        assert_eq!(
            metric_vec(&[(&[(LABEL_REMOTE, &LOCAL_SUBNET.to_string())], 14)]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_MESSAGES)
        );
        assert_eq!(
            metric_vec(&[(
                &[(LABEL_REMOTE, &LOCAL_SUBNET.to_string())],
                expected_stream_bytes
            )]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_BYTES)
        );
    });
}

#[test]
fn build_streams_at_message_limit_leaves_state_untouched() {
    build_streams_at_limit_leaves_state_untouched_impl(0, usize::MAX);
}

#[test]
fn build_streams_at_memory_limit_leaves_state_untouched() {
    build_streams_at_limit_leaves_state_untouched_impl(usize::MAX, 0);
}

fn build_streams_at_limit_leaves_state_untouched_impl(
    max_stream_messages: usize,
    target_stream_size_bytes: usize,
) {
    with_test_replica_logger(|log| {
        let (stream_builder, mut provided_state, metrics_registry) = new_fixture_with_limits(
            &log,
            max_stream_messages,
            target_stream_size_bytes,
            SYSTEM_SUBNET_STREAM_MSG_LIMIT,
        );
        provided_state.metadata.modify_network_topology(|network_topology| {
            network_topology.set_routing_table(RoutingTable::try_from(
                btreemap! {
                    CanisterIdRange{ start: CanisterId::from(0), end: CanisterId::from(0xfff) } => REMOTE_SUBNET,
                },
            ).unwrap());
        });

        // We put an empty stream for the destination subnet into the state because
        // the implementation of stream builder will always allow one message if
        // the stream does not exist yet.
        let mut streams = provided_state.take_streams();
        streams.entry(REMOTE_SUBNET).or_default();
        provided_state.put_streams(streams);

        // Set up the provided_canister_states.
        let msgs = generate_messages_for_test(/* senders = */ 2, /* receivers = */ 2);
        let provided_canister_states = canister_states_with_outputs(msgs);
        provided_state.put_canister_states(provided_canister_states);

        let expected_state = provided_state.clone();

        // Act.
        let result_state = stream_builder.build_streams(provided_state.clone());
        assert_eq!(result_state, expected_state);

        assert_eq!(
            btreemap! {},
            nonzero_values(fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_BEGIN)),
        );
        assert_eq!(
            btreemap! {},
            nonzero_values(fetch_int_counter_vec(
                &metrics_registry,
                METRIC_ROUTED_MESSAGES
            ))
        );
        assert_eq!(0, fetch_routed_payload_count(&metrics_registry));
        assert_eq!(
            btreemap! {},
            nonzero_values(fetch_int_gauge_vec(
                &metrics_registry,
                METRIC_STREAM_MESSAGES
            ))
        );
        assert_eq!(
            metric_vec(&[(
                &[(LABEL_REMOTE, &REMOTE_SUBNET.to_string())],
                Stream::new(StreamIndexedQueue::default(), Default::default()).count_bytes() as u64
            )]),
            nonzero_values(fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_BYTES))
        );
        assert_eq!(
            btreemap! {},
            nonzero_values(fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_BEGIN))
        );
    });
}

/// Helper for testing `build_streams()` with various message or byte size
/// limits.
///
/// `max_stream_messages` is passed to `build_streams()` as the parameter
/// of the same name. `max_stream_messages_by_byte_size` is multiplied by the
/// generated message size and passed as the `target_stream_size_bytes`
/// parameter. `expected_messages` is the number of messages expected to have
/// been routed.
fn build_streams_respects_limits(
    max_stream_messages: usize,
    max_stream_messages_by_byte_size: usize,
    expected_messages: u64,
) {
    with_test_replica_logger(|log| {
        let msgs = generate_messages_for_test(/* senders = */ 2, /* receivers = */ 2);
        let msg_count = msgs.len();
        // All messages returned by `generate_messages_for_test` are of the same size
        let msg_size = msgs.first().unwrap().count_bytes() as u64;

        // Target stream size: stream struct plus `max_stream_messages_by_byte_size - 1`
        // messages plus 1 byte. Since this is a target / soft limit, it should ensure
        // that exactly `max_stream_messages_by_byte_size` messages (or
        // `max_stream_messages_by_byte_size * msg_size` bytes) are routed.
        let target_stream_size_bytes =
            size_of::<Stream>() + (max_stream_messages_by_byte_size - 1) * msg_size as usize + 1;

        let (stream_builder, mut provided_state, metrics_registry) = new_fixture_with_limits(
            &log,
            max_stream_messages,
            target_stream_size_bytes,
            SYSTEM_SUBNET_STREAM_MSG_LIMIT,
        );
        provided_state.metadata.modify_network_topology(|network_topology| {
            network_topology.set_routing_table(RoutingTable::try_from(
                btreemap! {
                    CanisterIdRange{ start: CanisterId::from(0), end: CanisterId::from(0xfff) } => REMOTE_SUBNET,
                },
            ).unwrap());
        });

        assert!(
            msg_count > expected_messages as usize,
            "Invalid test setup: msg_count ({msg_count}) must be greater than routed_messages ({expected_messages})"
        );

        // Set up the provided_canister_states.
        let provided_canister_states = canister_states_with_outputs(msgs.clone());
        provided_state.put_canister_states(provided_canister_states);

        // Expected state starts off from the provided state.
        let mut expected_state = provided_state.clone();

        // With `routed_messages` consumed from output queues.
        expected_state
            .output_into_iter()
            .take(expected_messages as usize)
            .count();

        // And the same `routed_messages` in the stream to `REMOTE_SUBNET`.
        let expected_stream = Stream::new(
            requests_into_queue_round_robin(
                StreamIndex::from(0),
                msgs,
                Some(expected_messages * msg_size),
                provided_state.time(),
            ),
            Default::default(),
        );
        expected_state.modify_streams(|streams| {
            streams.insert(REMOTE_SUBNET, expected_stream);
        });

        // Act.
        let result_state = stream_builder.build_streams(provided_state);

        assert_eq!(
            expected_state.canister_states(),
            result_state.canister_states()
        );
        assert_eq!(expected_state.metadata, result_state.metadata);
        assert_eq!(expected_state, result_state);

        assert_routed_messages_eq(
            metric_vec(&[(
                &[
                    (LABEL_TYPE, LABEL_VALUE_TYPE_REQUEST),
                    (LABEL_STATUS, LABEL_VALUE_STATUS_SUCCESS),
                ],
                expected_messages,
            )]),
            &metrics_registry,
        );
        assert_eq!(
            expected_messages,
            fetch_routed_payload_count(&metrics_registry)
        );
        assert_eq!(
            metric_vec(&[(
                &[(LABEL_REMOTE, &REMOTE_SUBNET.to_string())],
                expected_messages
            )]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_MESSAGES)
        );
        assert_eq!(
            metric_vec(&[(
                &[(LABEL_REMOTE, &REMOTE_SUBNET.to_string())],
                Stream::new(StreamIndexedQueue::default(), Default::default()).count_bytes() as u64
                    + expected_messages * msg_size
            )]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_BYTES)
        );
        assert_eq!(
            metric_vec(&[(&[(LABEL_REMOTE, &REMOTE_SUBNET.to_string())], 0)]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_BEGIN)
        );
    });
}

#[test]
fn build_streams_respects_byte_size_limit() {
    build_streams_respects_limits(1_000_000, 4, 4);
}

#[test]
fn build_streams_respects_message_limit() {
    build_streams_respects_limits(4, 1_000_000, 4);
}

// Tests that messages addressed to canisters not mapped to a known subnet
// result in reject Responses.
#[test]
fn build_streams_reject_response_on_unknown_destination_subnet() {
    with_test_replica_logger(|log| {
        let msgs = generate_messages_for_test(/* senders = */ 2, /* receivers = */ 2);

        let (stream_builder, mut provided_state, metrics_registry) = new_fixture(&log);

        // Set up the provided_canister_states.
        let provided_canister_states = canister_states_with_outputs(msgs.clone());
        provided_state.put_canister_states(provided_canister_states);

        // Expect all messages in canister output queues to have been consumed.
        let mut expected_state = consume_output_queues(&provided_state);

        // Build up the expected stream: one reject Response for each request.
        for msg in msgs {
            let receiver = msg.receiver;
            stream_builder.reject_local_request(
                &mut expected_state,
                &msg,
                RejectCode::DestinationInvalid,
                format!("No route to canister {receiver}"),
            );
        }

        let result_state = stream_builder.build_streams(provided_state);

        assert_eq!(
            result_state.canister_states(),
            expected_state.canister_states()
        );
        assert_eq!(result_state.metadata, expected_state.metadata);
        assert_eq!(result_state, expected_state);

        assert_routed_messages_eq(
            metric_vec(&[(
                &[
                    (LABEL_TYPE, LABEL_VALUE_TYPE_REQUEST),
                    (LABEL_STATUS, LABEL_VALUE_STATUS_CANISTER_NOT_FOUND),
                ],
                14,
            )]),
            &metrics_registry,
        );
        assert_eq!(0, fetch_routed_payload_count(&metrics_registry));
        assert_eq!(
            btreemap! {},
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_MESSAGES)
        );
        assert_eq!(
            btreemap! {},
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_BYTES)
        );
    });
}

#[test]
fn build_streams_with_messages_targeted_to_other_subnets() {
    with_test_replica_logger(|log| {
        let msgs = vec![generate_message_for_test(
            canister_test_id(0),
            CanisterId::from(REMOTE_SUBNET),
            CallbackId::from(1),
            Method::CanisterStatus.to_string(),
            Cycles::new(0),
            NO_DEADLINE,
        )];

        let (stream_builder, mut provided_state, metrics_registry) = new_fixture(&log);

        // Ensure the routing table knows about the `REMOTE_SUBNET`.
        provided_state.metadata.modify_network_topology(|network_topology| {
            network_topology.set_routing_table(RoutingTable::try_from(
                btreemap! {
                    CanisterIdRange{ start: CanisterId::from(0), end: CanisterId::from(0xfff) } => REMOTE_SUBNET,
                },
            ).unwrap());
            network_topology.subnets_mut().insert(REMOTE_SUBNET, Default::default());
        });

        // Set up the provided_canister_states.
        let provided_canister_states = canister_states_with_outputs(msgs.clone());
        provided_state.put_canister_states(provided_canister_states);

        // Set up the expected Stream from the messages.
        let expected_stream = Stream::new(
            requests_into_queue_round_robin(
                StreamIndex::from(0),
                msgs,
                None,
                provided_state.time(),
            ),
            Default::default(),
        );
        let expected_stream_bytes = expected_stream.count_bytes() as u64;

        // Expected ReplicatedState has the message routed from the canister output
        // queue into the remote stream.
        let mut expected_state = consume_output_queues(&provided_state);
        expected_state.modify_streams(|streams| {
            streams.insert(REMOTE_SUBNET, expected_stream);
        });

        let result_state = stream_builder.build_streams(provided_state);

        assert_eq!(
            result_state.canister_states(),
            expected_state.canister_states()
        );
        assert_eq!(result_state.metadata, expected_state.metadata);
        assert_eq!(result_state, expected_state);

        assert_routed_messages_eq(
            metric_vec(&[(
                &[
                    (LABEL_TYPE, LABEL_VALUE_TYPE_REQUEST),
                    (LABEL_STATUS, LABEL_VALUE_STATUS_SUCCESS),
                ],
                1,
            )]),
            &metrics_registry,
        );
        assert_eq!(1, fetch_routed_payload_count(&metrics_registry));
        assert_eq!(
            metric_vec(&[(&[(LABEL_REMOTE, &REMOTE_SUBNET.to_string())], 1)]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_MESSAGES)
        );
        assert_eq!(
            metric_vec(&[(
                &[(LABEL_REMOTE, &REMOTE_SUBNET.to_string())],
                expected_stream_bytes
            )]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_BYTES)
        );
    });
}

fn build_streams_with_best_effort_messages_impl(
    local_subnet_type: SubnetType,
    remote_subnet_type: SubnetType,
) {
    let local_canister_id = canister_test_id(0);
    let remote_canister_id = canister_test_id(1);
    with_test_replica_logger(|log| {
        // Two best-effort requests: one local and one remote.
        let msgs = vec![
            RequestBuilder::new()
                .sender(local_canister_id)
                .receiver(local_canister_id)
                .sender_reply_callback(CallbackId::from(1))
                .deadline(SOME_DEADLINE)
                .build(),
            RequestBuilder::new()
                .sender(local_canister_id)
                .receiver(remote_canister_id)
                .sender_reply_callback(CallbackId::from(2))
                .deadline(SOME_DEADLINE)
                .build(),
        ];

        let (stream_builder, mut provided_state, _) = new_fixture(&log);

        provided_state.metadata.modify_network_topology(|network_topology| {
            // Set the subnet types of the local and remote subnets.
            network_topology.set_subnets(btreemap! {
                LOCAL_SUBNET => SubnetTopology {subnet_type: local_subnet_type, ..Default::default()},
                REMOTE_SUBNET => SubnetTopology {subnet_type: remote_subnet_type, ..Default::default()},
            });
            // Ensure that the routing table knows about `LOCAL_SUBNET` and `REMOTE_SUBNET`.
            network_topology.set_routing_table(RoutingTable::try_from(
                btreemap! {
                    CanisterIdRange{ start: local_canister_id, end: local_canister_id } => LOCAL_SUBNET,
                    CanisterIdRange{ start: remote_canister_id, end: remote_canister_id } => REMOTE_SUBNET,
                },
            ).unwrap());
        });

        // Set up a canister with `msgs` in its output queues.
        let provided_canister_states = canister_states_with_outputs(msgs.clone());
        provided_state.put_canister_states(provided_canister_states);

        let result_state = stream_builder.build_streams(provided_state);

        // Local best-effort request was routed.
        assert!(
            !result_state
                .streams()
                .get(&LOCAL_SUBNET)
                .unwrap()
                .messages()
                .is_empty(),
            "Local subnet type: {local_subnet_type:?}, Remote subnet type: {remote_subnet_type:?}",
        );

        // Remote best-effort request was routed.
        assert!(
            !result_state
                .streams()
                .get(&REMOTE_SUBNET)
                .unwrap()
                .messages()
                .is_empty(),
            "Local subnet type: {local_subnet_type:?}, Remote subnet type: {remote_subnet_type:?}",
        );

        // No reject response was enqueued.
        let maybe_reject_response = result_state
            .canister_state(&local_canister_id)
            .unwrap()
            .clone()
            .pop_input();
        assert!(
            maybe_reject_response.is_none(),
            "Local subnet type: {local_subnet_type:?}, Remote subnet type: {remote_subnet_type:?}",
        );
    });
}

#[test]
fn build_streams_with_best_effort_messages() {
    for local_subnet_type in &[
        SubnetType::Application,
        SubnetType::System,
        SubnetType::VerifiedApplication,
    ] {
        for remote_subnet_type in &[
            SubnetType::Application,
            SubnetType::System,
            SubnetType::VerifiedApplication,
        ] {
            build_streams_with_best_effort_messages_impl(*local_subnet_type, *remote_subnet_type);
        }
    }
}

/// Tests that a guaranteed-response request from a CloudEngine subnet (own subnet) to a
/// non-engine subnet is rejected with a synthetic reject response.
#[test]
fn build_streams_engine_src_rejects_guaranteed_response_request() {
    let local_canister_id = canister_test_id(0);
    let remote_canister_id = canister_test_id(1);
    with_test_replica_logger(|log| {
        let msg = RequestBuilder::new()
            .sender(local_canister_id)
            .receiver(remote_canister_id)
            .sender_reply_callback(CallbackId::from(1))
            .deadline(NO_DEADLINE)
            .payment(Cycles::zero())
            .build();

        let (stream_builder, mut provided_state, metrics_registry) = new_fixture(&log);

        provided_state.metadata.own_subnet_type = SubnetType::CloudEngine;
        provided_state.metadata.modify_network_topology(|network_topology| {
            network_topology.set_subnets(btreemap! {
                LOCAL_SUBNET => SubnetTopology { subnet_type: SubnetType::CloudEngine, ..Default::default() },
                REMOTE_SUBNET => SubnetTopology { subnet_type: SubnetType::Application, ..Default::default() },
            });
            network_topology.set_routing_table(
                RoutingTable::try_from(btreemap! {
                    CanisterIdRange { start: local_canister_id, end: local_canister_id } => LOCAL_SUBNET,
                    CanisterIdRange { start: remote_canister_id, end: remote_canister_id } => REMOTE_SUBNET,
                })
                .unwrap(),
            );
        });

        let provided_canister_states = canister_states_with_outputs(vec![msg]);
        provided_state.put_canister_states(provided_canister_states);

        let result_state = stream_builder.build_streams(provided_state);

        // No message in REMOTE_SUBNET stream.
        assert!(
            result_state
                .streams()
                .get(&REMOTE_SUBNET)
                .is_none_or(|s| s.messages().is_empty())
        );

        // A synthetic reject response was delivered back to the sender.
        assert!(
            result_state
                .canister_state(&local_canister_id)
                .unwrap()
                .clone()
                .pop_input()
                .is_some()
        );

        assert_routed_messages_eq(
            metric_vec(&[(
                &[
                    (LABEL_TYPE, LABEL_VALUE_TYPE_REQUEST),
                    (LABEL_STATUS, LABEL_VALUE_STATUS_ENGINE_NOT_ALLOWED),
                ],
                1,
            )]),
            &metrics_registry,
        );
        assert_eq_critical_errors(0, 0, 0, &metrics_registry);
    });
}

/// Tests that a best-effort request with cycles from a CloudEngine subnet (own subnet) to a
/// non-engine subnet is rejected with a synthetic reject response.
#[test]
fn build_streams_engine_src_rejects_cycles_request() {
    let local_canister_id = canister_test_id(0);
    let remote_canister_id = canister_test_id(1);
    with_test_replica_logger(|log| {
        let msg = RequestBuilder::new()
            .sender(local_canister_id)
            .receiver(remote_canister_id)
            .sender_reply_callback(CallbackId::from(1))
            .deadline(SOME_DEADLINE)
            .payment(Cycles::new(100))
            .build();

        let (stream_builder, mut provided_state, metrics_registry) = new_fixture(&log);

        provided_state.metadata.own_subnet_type = SubnetType::CloudEngine;
        provided_state.metadata.modify_network_topology(|network_topology| {
            network_topology.set_subnets(btreemap! {
                LOCAL_SUBNET => SubnetTopology { subnet_type: SubnetType::CloudEngine, ..Default::default() },
                REMOTE_SUBNET => SubnetTopology { subnet_type: SubnetType::Application, ..Default::default() },
            });
            network_topology.set_routing_table(
                RoutingTable::try_from(btreemap! {
                    CanisterIdRange { start: local_canister_id, end: local_canister_id } => LOCAL_SUBNET,
                    CanisterIdRange { start: remote_canister_id, end: remote_canister_id } => REMOTE_SUBNET,
                })
                .unwrap(),
            );
        });

        let provided_canister_states = canister_states_with_outputs(vec![msg]);
        provided_state.put_canister_states(provided_canister_states);

        let result_state = stream_builder.build_streams(provided_state);

        // No message in REMOTE_SUBNET stream.
        assert!(
            result_state
                .streams()
                .get(&REMOTE_SUBNET)
                .is_none_or(|s| s.messages().is_empty())
        );

        // A synthetic reject response was delivered back to the sender.
        assert!(
            result_state
                .canister_state(&local_canister_id)
                .unwrap()
                .clone()
                .pop_input()
                .is_some()
        );

        assert_routed_messages_eq(
            metric_vec(&[(
                &[
                    (LABEL_TYPE, LABEL_VALUE_TYPE_REQUEST),
                    (LABEL_STATUS, LABEL_VALUE_STATUS_ENGINE_NOT_ALLOWED),
                ],
                1,
            )]),
            &metrics_registry,
        );
        assert_eq_critical_errors(0, 0, 0, &metrics_registry);
    });
}

/// Tests that a best-effort response with a cycles refund from a CloudEngine subnet (own
/// subnet) to a non-engine subnet is dropped (no synthetic reject, no stream entry). The
/// response is best-effort so that it's clear it's dropped because of the refund, not
/// because it's a guaranteed response.
#[test]
fn build_streams_engine_src_drops_cycles_response() {
    let local_canister_id = canister_test_id(0);
    let remote_canister_id = canister_test_id(1);
    with_test_replica_logger(|log| {
        let response = Arc::new(Response {
            originator: remote_canister_id,
            respondent: local_canister_id,
            originator_reply_callback: CallbackId::from(1),
            refund: Cycles::new(100),
            response_payload: Payload::Data(vec![]),
            deadline: SOME_DEADLINE,
        });

        let (stream_builder, mut provided_state, metrics_registry) = new_fixture(&log);

        provided_state.metadata.own_subnet_type = SubnetType::CloudEngine;
        provided_state.metadata.modify_network_topology(|network_topology| {
            network_topology.set_subnets(btreemap! {
                LOCAL_SUBNET => SubnetTopology { subnet_type: SubnetType::CloudEngine, ..Default::default() },
                REMOTE_SUBNET => SubnetTopology { subnet_type: SubnetType::Application, ..Default::default() },
            });
            network_topology.set_routing_table(
                RoutingTable::try_from(btreemap! {
                    CanisterIdRange { start: local_canister_id, end: local_canister_id } => LOCAL_SUBNET,
                    CanisterIdRange { start: remote_canister_id, end: remote_canister_id } => REMOTE_SUBNET,
                })
                .unwrap(),
            );
        });

        let provided_canister_states =
            canister_states_with_outputs(vec![RequestOrResponse::Response(response)]);
        provided_state.put_canister_states(provided_canister_states);

        let result_state = stream_builder.build_streams(provided_state);

        // No message in REMOTE_SUBNET stream (response was dropped).
        assert!(
            result_state
                .streams()
                .get(&REMOTE_SUBNET)
                .is_none_or(|s| s.messages().is_empty())
        );

        // No synthetic reject: responses are dropped silently.
        let maybe_reject = result_state
            .canister_state(&local_canister_id)
            .unwrap()
            .clone()
            .pop_input();
        assert!(maybe_reject.is_none());

        assert_routed_messages_eq(
            metric_vec(&[(
                &[
                    (LABEL_TYPE, LABEL_VALUE_TYPE_RESPONSE),
                    (LABEL_STATUS, LABEL_VALUE_STATUS_ENGINE_NOT_ALLOWED),
                ],
                1,
            )]),
            &metrics_registry,
        );
        // A response that should never have reached the boundary raises a critical error.
        assert_eq_critical_errors(0, 0, 1, &metrics_registry);
    });
}

/// Tests that a guaranteed-response response with a cycles refund from a CloudEngine
/// subnet (own subnet) to a non-engine subnet has its cycles stripped but is still
/// routed, so a waiting caller is not stranded forever by our bug; the
/// `illegal_engine_message` critical error is raised.
#[test]
fn build_streams_engine_src_strips_and_routes_guaranteed_response() {
    let local_canister_id = canister_test_id(0);
    let remote_canister_id = canister_test_id(1);
    with_test_replica_logger(|log| {
        let response = Arc::new(Response {
            originator: remote_canister_id,
            respondent: local_canister_id,
            originator_reply_callback: CallbackId::from(1),
            refund: Cycles::new(100),
            response_payload: Payload::Data(vec![]),
            deadline: NO_DEADLINE,
        });

        let (stream_builder, mut provided_state, metrics_registry) = new_fixture(&log);

        provided_state.metadata.own_subnet_type = SubnetType::CloudEngine;
        provided_state.metadata.modify_network_topology(|network_topology| {
            network_topology.set_subnets(btreemap! {
                LOCAL_SUBNET => SubnetTopology { subnet_type: SubnetType::CloudEngine, ..Default::default() },
                REMOTE_SUBNET => SubnetTopology { subnet_type: SubnetType::Application, ..Default::default() },
            });
            network_topology.set_routing_table(
                RoutingTable::try_from(btreemap! {
                    CanisterIdRange { start: local_canister_id, end: local_canister_id } => LOCAL_SUBNET,
                    CanisterIdRange { start: remote_canister_id, end: remote_canister_id } => REMOTE_SUBNET,
                })
                .unwrap(),
            );
        });

        let provided_canister_states =
            canister_states_with_outputs(vec![RequestOrResponse::Response(response)]);
        provided_state.put_canister_states(provided_canister_states);

        let result_state = stream_builder.build_streams(provided_state);

        // The guaranteed response was routed into the REMOTE_SUBNET stream, with its cycles
        // stripped so none crossed the boundary.
        let stream = result_state
            .streams()
            .get(&REMOTE_SUBNET)
            .expect("guaranteed response should have been routed");
        assert_eq!(1, stream.messages().len());
        match stream.messages().iter().next().unwrap().1 {
            StreamMessage::Response(rep) => {
                assert_eq!(NO_DEADLINE, rep.deadline);
                assert_eq!(Cycles::zero(), rep.refund);
            }
            _ => panic!("expected a routed response"),
        }

        assert_routed_messages_eq(
            metric_vec(&[(
                &[
                    (LABEL_TYPE, LABEL_VALUE_TYPE_RESPONSE),
                    (LABEL_STATUS, LABEL_VALUE_STATUS_ENGINE_NOT_ALLOWED),
                ],
                1,
            )]),
            &metrics_registry,
        );
        // A response that should never have reached the boundary raises a critical error.
        assert_eq_critical_errors(0, 0, 1, &metrics_registry);
    });
}

/// Tests that refunds destined to cross an engine boundary are dropped, in both
/// directions:
///   * engine → non-engine (own subnet is engine, recipient on a non-engine subnet)
///   * non-engine → engine (own subnet is non-engine, recipient on an engine subnet)
///
/// In both cases, the refund must not appear in the destination stream.
#[test]
fn build_streams_drops_refunds_at_engine_boundary() {
    let local_canister_id = canister_test_id(0);
    let remote_canister_id = canister_test_id(1);

    for (own_subnet_type, remote_subnet_type) in [
        (SubnetType::CloudEngine, SubnetType::Application),
        (SubnetType::Application, SubnetType::CloudEngine),
    ] {
        with_test_replica_logger(|log| {
            let (stream_builder, mut provided_state, _) = new_fixture(&log);

            provided_state.metadata.own_subnet_type = own_subnet_type;
            provided_state.metadata.modify_network_topology(|network_topology| {
                network_topology.set_subnets(btreemap! {
                    LOCAL_SUBNET => SubnetTopology { subnet_type: own_subnet_type, ..Default::default() },
                    REMOTE_SUBNET => SubnetTopology { subnet_type: remote_subnet_type, ..Default::default() },
                });
                network_topology.set_routing_table(
                    RoutingTable::try_from(btreemap! {
                        CanisterIdRange { start: local_canister_id, end: local_canister_id } => LOCAL_SUBNET,
                        CanisterIdRange { start: remote_canister_id, end: remote_canister_id } => REMOTE_SUBNET,
                    })
                    .unwrap(),
                );
            });

            // Add a refund destined for the canister on the other side of the engine boundary.
            provided_state.add_refund(remote_canister_id, Cycles::new(100));

            let result_state = stream_builder.build_streams(provided_state);

            // The refund must NOT have been routed into the REMOTE_SUBNET stream.
            let routed_refunds = result_state
                .streams()
                .get(&REMOTE_SUBNET)
                .map_or(0, |s| s.refund_count());
            assert_eq!(
                0, routed_refunds,
                "Refund leaked across engine boundary (own_subnet_type={own_subnet_type:?}, \
                 remote_subnet_type={remote_subnet_type:?})",
            );

            // The refund must also have been dropped from the refund pool, rather
            // than held back for a future round.
            assert!(
                result_state.refunds().is_empty(),
                "Refund retained in pool instead of being dropped (own_subnet_type={own_subnet_type:?}, \
                 remote_subnet_type={remote_subnet_type:?})",
            );
        });
    }
}

/// Enqueues `response` into `LOCAL_SUBNET`'s own output queues, first pushing
/// then popping the request it is a response to (which is what reserves the
/// output queue slot).
fn push_subnet_output_response(state: &mut ReplicatedState, response: Arc<Response>) {
    state
        .push_input(
            RequestBuilder::new()
                .sender(response.originator)
                .receiver(response.respondent)
                .sender_reply_callback(response.originator_reply_callback)
                .payment(response.refund)
                .deadline(response.deadline)
                .build()
                .into(),
            &mut (i64::MAX / 2),
        )
        .unwrap();
    state.pop_subnet_input().unwrap();

    state.subnet_queues_mut().push_output_response(response);
}

/// Returns the canister messages routed into the stream to `subnet_id`.
fn routed_messages(state: &ReplicatedState, subnet_id: SubnetId) -> Vec<StreamMessage> {
    state
        .streams()
        .get(&subnet_id)
        .map_or(Vec::new(), |stream| {
            stream
                .messages()
                .iter()
                .map(|(_, msg)| msg.clone())
                .collect()
        })
}

/// Tests around subnets that are cooling down.
mod cooling_down {
    use super::*;
    // Explicit import, to disambiguate from the `std` macro of the same name
    // (both are in scope via the glob import above).
    use pretty_assertions::assert_eq;

    /// The remote subnet that is cooling down in the tests below.
    const COOLING_DOWN_SUBNET: SubnetId = REMOTE_SUBNET;
    /// A third subnet, never cooling down, used to check that only the messages to
    /// cooling down subnets are held back.
    const OTHER_SUBNET: SubnetId = SUBNET_3;

    /// The sender of all canister messages in the tests below, hosted by
    /// `LOCAL_SUBNET`.
    const SENDER_CANISTER: CanisterId = CanisterId::from_u64(0);
    /// The destination canister, hosted by the cooling down subnet (which is
    /// `LOCAL_SUBNET` itself in `new_local_cooling_down_fixture()`).
    const COOLING_DOWN_CANISTER: CanisterId = CanisterId::from_u64(1);
    /// A canister hosted by `OTHER_SUBNET`.
    const OTHER_CANISTER: CanisterId = CanisterId::from_u64(2);

    /// The non-zero amount of cycles attached by `cooling_down_message_matrix()`.
    const ONE_TRILLION_CYCLES: Cycles = Cycles::new(1_000_000_000_000);

    /// Sets up a fixture with `SENDER_CANISTER` hosted by `LOCAL_SUBNET`,
    /// `COOLING_DOWN_CANISTER` by `COOLING_DOWN_SUBNET` (which is cooling down) and
    /// `OTHER_CANISTER` by `OTHER_SUBNET` (which is not).
    fn new_cooling_down_fixture(
        log: &ReplicaLogger,
    ) -> (StreamBuilderImpl, ReplicatedState, MetricsRegistry) {
        let (stream_builder, mut state, metrics_registry) = new_fixture(log);

        state.metadata.modify_network_topology(|network_topology| {
            network_topology.set_subnets(btreemap! {
                LOCAL_SUBNET => SubnetTopology::default(),
                COOLING_DOWN_SUBNET => SubnetTopology { cooling_down: true, ..Default::default() },
                OTHER_SUBNET => SubnetTopology::default(),
            });
            network_topology.set_routing_table(
                RoutingTable::try_from(btreemap! {
                    CanisterIdRange { start: SENDER_CANISTER, end: SENDER_CANISTER } => LOCAL_SUBNET,
                    CanisterIdRange { start: COOLING_DOWN_CANISTER, end: COOLING_DOWN_CANISTER } => COOLING_DOWN_SUBNET,
                    CanisterIdRange { start: OTHER_CANISTER, end: OTHER_CANISTER } => OTHER_SUBNET,
                })
                .unwrap(),
            );
        });

        (stream_builder, state, metrics_registry)
    }

    /// Same as `new_cooling_down_fixture()`, except that `COOLING_DOWN_CANISTER` is
    /// hosted by `LOCAL_SUBNET` and it is `LOCAL_SUBNET` that is cooling down. I.e.
    /// `LOCAL_SUBNET` is both the source subnet of all messages below and the
    /// destination subnet of the messages to `COOLING_DOWN_CANISTER` (which would go
    /// into the loopback stream); while `OTHER_SUBNET` is not cooling down.
    fn new_local_cooling_down_fixture(
        log: &ReplicaLogger,
    ) -> (StreamBuilderImpl, ReplicatedState, MetricsRegistry) {
        let (stream_builder, mut state, metrics_registry) = new_fixture(log);

        state.metadata.modify_network_topology(|network_topology| {
            network_topology.set_subnets(btreemap! {
                LOCAL_SUBNET => SubnetTopology { cooling_down: true, ..Default::default() },
                OTHER_SUBNET => SubnetTopology::default(),
            });
            network_topology.set_routing_table(
                RoutingTable::try_from(btreemap! {
                    CanisterIdRange { start: SENDER_CANISTER, end: COOLING_DOWN_CANISTER } => LOCAL_SUBNET,
                    CanisterIdRange { start: OTHER_CANISTER, end: OTHER_CANISTER } => OTHER_SUBNET,
                })
                .unwrap(),
            );
        });

        (stream_builder, state, metrics_registry)
    }

    /// Marks `subnet_id` as no longer cooling down.
    fn clear_cooling_down(state: &mut ReplicatedState, subnet_id: SubnetId) {
        state.metadata.modify_network_topology(|network_topology| {
            network_topology
                .subnets_mut()
                .get_mut(&subnet_id)
                .unwrap()
                .cooling_down = false;
        });
    }

    /// Marks `subnet_id` as cooling down.
    fn mark_cooling_down(state: &mut ReplicatedState, subnet_id: SubnetId) {
        state.metadata.modify_network_topology(|network_topology| {
            network_topology
                .subnets_mut()
                .get_mut(&subnet_id)
                .unwrap()
                .cooling_down = true;
        });
    }

    /// A request from `SENDER_CANISTER` to `receiver`, with the given callback ID.
    ///
    /// `canister_states_with_outputs()` requires the callback IDs of a canister's
    /// requests to match the ones that its `CallContextManager` generates, i.e. to
    /// start at 1 and be consecutive in push order.
    fn request_from_sender_with_callback(
        receiver: CanisterId,
        deadline: CoarseTime,
        payment: Cycles,
        callback_id: u64,
    ) -> RequestOrResponse {
        RequestBuilder::new()
            .sender(SENDER_CANISTER)
            .receiver(receiver)
            .sender_reply_callback(CallbackId::from(callback_id))
            .deadline(deadline)
            .payment(payment)
            .build()
            .into()
    }

    /// A request from `SENDER_CANISTER` to `receiver`, as the sender's first call.
    fn request_from_sender(
        receiver: CanisterId,
        deadline: CoarseTime,
        payment: Cycles,
    ) -> RequestOrResponse {
        request_from_sender_with_callback(receiver, deadline, payment, 1)
    }

    /// A response from `SENDER_CANISTER` to `originator`.
    fn response_from_sender(
        originator: CanisterId,
        deadline: CoarseTime,
        refund: Cycles,
    ) -> RequestOrResponse {
        RequestOrResponse::Response(Arc::new(Response {
            originator,
            respondent: SENDER_CANISTER,
            originator_reply_callback: CallbackId::from(1),
            refund,
            response_payload: Payload::Data(vec![]),
            deadline,
        }))
    }

    /// The matrix of canister messages from `SENDER_CANISTER` to `receiver` covered by
    /// the cooling down tests: a request or a response; unbounded-wait or bounded-wait;
    /// with no cycles or 1T cycles attached.
    ///
    /// None of these dimensions makes any difference to a message headed for a cooling
    /// down subnet; contrast with `is_illegal_engine_msg` in `build_streams_impl()`.
    fn cooling_down_message_matrix(
        receiver: CanisterId,
    ) -> impl Iterator<Item = RequestOrResponse> {
        [NO_DEADLINE, SOME_DEADLINE]
            .into_iter()
            .flat_map(|deadline| {
                [Cycles::zero(), ONE_TRILLION_CYCLES]
                    .into_iter()
                    .map(move |cycles| (deadline, cycles))
            })
            .flat_map(move |(deadline, cycles)| {
                [
                    request_from_sender(receiver, deadline, cycles),
                    response_from_sender(receiver, deadline, cycles),
                ]
            })
    }

    /// The matrix of messages from `LOCAL_SUBNET`'s own output queues to
    /// `originator` covered by the cooling down tests: unbounded-wait or
    /// bounded-wait; with no cycles or 1T cycles attached.
    ///
    /// Responses only: the management canister makes no calls of its own, so a
    /// request can never be found in the subnet's own output queues.
    fn cooling_down_subnet_message_matrix(
        originator: CanisterId,
    ) -> impl Iterator<Item = Arc<Response>> {
        [
            (NO_DEADLINE, Cycles::zero()),
            (NO_DEADLINE, ONE_TRILLION_CYCLES),
            (SOME_DEADLINE, Cycles::zero()),
            (SOME_DEADLINE, ONE_TRILLION_CYCLES),
        ]
        .into_iter()
        .map(move |(deadline, refund)| {
            Arc::new(Response {
                originator,
                respondent: CanisterId::from(LOCAL_SUBNET),
                originator_reply_callback: CallbackId::from(1),
                refund,
                response_payload: Payload::Data(vec![]),
                deadline,
            })
        })
    }

    /// Asserts that no canister message was routed into the stream to `subnet_id`.
    fn assert_no_messages_routed(state: &ReplicatedState, subnet_id: SubnetId) {
        assert_eq!(
            Vec::<StreamMessage>::new(),
            routed_messages(state, subnet_id)
        );
    }

    /// Returns the raw contents of `sender`'s output queue to `receiver`.
    fn output_queue_contents(
        state: &ReplicatedState,
        sender: CanisterId,
        receiver: CanisterId,
    ) -> Vec<RequestOrResponse> {
        state
            .canister_state(&sender)
            .unwrap()
            .system_state
            .queues()
            .output_queue_iter_for_testing(&receiver)
            .into_iter()
            .flatten()
            .cloned()
            .collect()
    }

    /// Returns the raw contents of the subnet's own output queue to `receiver`.
    fn subnet_output_queue_contents(
        state: &ReplicatedState,
        receiver: CanisterId,
    ) -> Vec<RequestOrResponse> {
        state
            .subnet_queues()
            .output_queue_iter_for_testing(&receiver)
            .into_iter()
            .flatten()
            .cloned()
            .collect()
    }

    /// Retrieves the `METRIC_COOLING_DOWN_SKIPPED_QUEUES` counter's value.
    fn fetch_cooling_down_skipped_queues(metrics_registry: &MetricsRegistry) -> u64 {
        fetch_int_counter(metrics_registry, METRIC_COOLING_DOWN_SKIPPED_QUEUES)
            .unwrap_or_else(|| panic!("Counter not found: {METRIC_COOLING_DOWN_SKIPPED_QUEUES}"))
    }

    /// Retrieves the `METRIC_COOLING_DOWN_SKIPPED_REFUNDS` counter's value.
    fn fetch_cooling_down_skipped_refunds(metrics_registry: &MetricsRegistry) -> u64 {
        fetch_int_counter(metrics_registry, METRIC_COOLING_DOWN_SKIPPED_REFUNDS)
            .unwrap_or_else(|| panic!("Counter not found: {METRIC_COOLING_DOWN_SKIPPED_REFUNDS}"))
    }

    /// Tests that a canister message to a cooling down subnet is retained in the
    /// sending canister's output queue -- rather than routed, rejected or dropped --
    /// and that it is routed as soon as the destination subnet stops cooling down.
    ///
    /// Covers the full matrix of: request vs. response; addressed to a canister hosted
    /// by the cooling down subnet vs. to the subnet itself (i.e. its management
    /// canister); unbounded-wait vs. bounded-wait; and with no cycles vs. 1T cycles
    /// attached. Every combination is exercised twice: with a remote subnet cooling
    /// down; and with `LOCAL_SUBNET` itself cooling down, i.e. the loopback stream is
    /// not exempt either.
    ///
    /// See `build_streams_retains_messages_from_cooling_down_subnet()` for the
    /// mirror image, i.e. a cooling down source subnet.
    #[test]
    fn build_streams_retains_messages_to_cooling_down_subnet() {
        for cooling_down_subnet in [COOLING_DOWN_SUBNET, LOCAL_SUBNET] {
            // A canister hosted by the cooling down subnet; and the subnet itself, i.e.
            // its management canister.
            for receiver in [COOLING_DOWN_CANISTER, CanisterId::from(cooling_down_subnet)] {
                for msg in cooling_down_message_matrix(receiver) {
                    with_test_replica_logger(|log| {
                        let (stream_builder, mut provided_state, metrics_registry) =
                            if cooling_down_subnet == LOCAL_SUBNET {
                                new_local_cooling_down_fixture(&log)
                            } else {
                                new_cooling_down_fixture(&log)
                            };
                        provided_state
                            .put_canister_states(canister_states_with_outputs(vec![msg.clone()]));

                        let mut result_state = stream_builder.build_streams(provided_state);

                        // Nothing was routed into the stream to the cooling down subnet; the
                        // message is still in the sender's output queue; and no reject
                        // response was generated for it.
                        assert_no_messages_routed(&result_state, cooling_down_subnet);
                        assert_eq!(
                            vec![msg.clone()],
                            output_queue_contents(&result_state, SENDER_CANISTER, receiver)
                        );
                        assert!(
                            !result_state
                                .canister_state(&SENDER_CANISTER)
                                .unwrap()
                                .has_input()
                        );

                        assert_routed_messages_eq(MetricVec::new(), &metrics_registry);
                        assert_eq!(1, fetch_cooling_down_skipped_queues(&metrics_registry));
                        assert_eq_critical_errors(0, 0, 0, &metrics_registry);

                        // And it is routed as soon as the subnet stops cooling down.
                        clear_cooling_down(&mut result_state, cooling_down_subnet);
                        let result_state = stream_builder.build_streams(result_state);
                        assert_eq!(
                            vec![StreamMessage::from(msg)],
                            routed_messages(&result_state, cooling_down_subnet)
                        );
                    });
                }
            }
        }
    }

    /// Tests that only the messages to the cooling down subnet are held back: a
    /// message from the same canister to a canister on a subnet that is not cooling
    /// down is routed in the very same round.
    #[test]
    fn build_streams_routes_messages_to_other_subnets_while_one_is_cooling_down() {
        with_test_replica_logger(|log| {
            let retained = request_from_sender(COOLING_DOWN_CANISTER, NO_DEADLINE, Cycles::zero());
            // The sender's second call, so it must carry callback ID 2.
            let routed =
                request_from_sender_with_callback(OTHER_CANISTER, NO_DEADLINE, Cycles::zero(), 2);

            let (stream_builder, mut provided_state, metrics_registry) =
                new_cooling_down_fixture(&log);
            provided_state.put_canister_states(canister_states_with_outputs(vec![
                retained.clone(),
                routed.clone(),
            ]));

            let result_state = stream_builder.build_streams(provided_state);

            assert_no_messages_routed(&result_state, COOLING_DOWN_SUBNET);
            assert_eq!(
                vec![retained],
                output_queue_contents(&result_state, SENDER_CANISTER, COOLING_DOWN_CANISTER)
            );
            assert_eq!(
                vec![StreamMessage::from(routed)],
                routed_messages(&result_state, OTHER_SUBNET)
            );
            assert_routed_messages_eq(
                metric_vec(&[(
                    &[
                        (LABEL_TYPE, LABEL_VALUE_TYPE_REQUEST),
                        (LABEL_STATUS, LABEL_VALUE_STATUS_SUCCESS),
                    ],
                    1,
                )]),
                &metrics_registry,
            );
            assert_eq!(1, fetch_cooling_down_skipped_queues(&metrics_registry));
            assert_eq_critical_errors(0, 0, 0, &metrics_registry);
        });
    }

    /// Tests that a canister message from a canister on a cooling down subnet is
    /// retained in the sending canister's output queue -- rather than routed,
    /// rejected or dropped -- even though the destination subnet is not cooling
    /// down; and that it is routed as soon as the source subnet stops cooling down.
    ///
    /// Covers the full matrix of: request vs. response; unbounded-wait vs.
    /// bounded-wait; and with no cycles vs. 1T cycles attached; addressed to a
    /// canister on a subnet that is not cooling down and to that subnet itself (i.e.
    /// its management canister); as well as to a local canister and to `LOCAL_SUBNET`
    /// itself, i.e. the loopback stream is not exempt either (which is also covered
    /// by `build_streams_retains_messages_to_cooling_down_subnet()`, the source and
    /// the destination subnet being one and the same for a loopback message).
    #[test]
    fn build_streams_retains_messages_from_cooling_down_subnet() {
        for (receiver, dst_subnet) in [
            (OTHER_CANISTER, OTHER_SUBNET),
            (CanisterId::from(OTHER_SUBNET), OTHER_SUBNET),
            (COOLING_DOWN_CANISTER, LOCAL_SUBNET),
            (CanisterId::from(LOCAL_SUBNET), LOCAL_SUBNET),
        ] {
            for msg in cooling_down_message_matrix(receiver) {
                with_test_replica_logger(|log| {
                    let (stream_builder, mut provided_state, metrics_registry) =
                        new_local_cooling_down_fixture(&log);
                    provided_state
                        .put_canister_states(canister_states_with_outputs(vec![msg.clone()]));

                    let mut result_state = stream_builder.build_streams(provided_state);

                    // Nothing was routed into the stream to the destination subnet; the
                    // message is still in the sender's output queue; and no reject response
                    // was generated for it.
                    assert_no_messages_routed(&result_state, dst_subnet);
                    assert_eq!(
                        vec![msg.clone()],
                        output_queue_contents(&result_state, SENDER_CANISTER, receiver)
                    );
                    assert!(
                        !result_state
                            .canister_state(&SENDER_CANISTER)
                            .unwrap()
                            .has_input()
                    );

                    assert_routed_messages_eq(MetricVec::new(), &metrics_registry);
                    assert_eq!(1, fetch_cooling_down_skipped_queues(&metrics_registry));
                    assert_eq_critical_errors(0, 0, 0, &metrics_registry);

                    // And it is routed as soon as the source subnet stops cooling down.
                    clear_cooling_down(&mut result_state, LOCAL_SUBNET);
                    let result_state = stream_builder.build_streams(result_state);
                    assert_eq!(
                        vec![StreamMessage::from(msg)],
                        routed_messages(&result_state, dst_subnet)
                    );
                });
            }
        }
    }

    /// Tests that a response in the subnet's own output queues addressed to a
    /// canister on a cooling down subnet is retained there -- rather than routed,
    /// rejected or dropped -- while `LOCAL_SUBNET` is not cooling down; and that it
    /// is routed as soon as the destination subnet stops cooling down.
    ///
    /// Covers the full matrix of: unbounded-wait vs. bounded-wait; and with no
    /// cycles vs. 1T cycles attached.
    ///
    /// Contrast with `build_streams_routes_subnet_messages_while_cooling_down()`,
    /// where `LOCAL_SUBNET` is cooling down and the response is routed regardless.
    #[test]
    fn build_streams_retains_subnet_messages_to_cooling_down_subnet() {
        for response in cooling_down_subnet_message_matrix(COOLING_DOWN_CANISTER) {
            with_test_replica_logger(|log| {
                let (stream_builder, mut provided_state, metrics_registry) =
                    new_cooling_down_fixture(&log);
                push_subnet_output_response(&mut provided_state, response.clone());

                let mut result_state = stream_builder.build_streams(provided_state);

                // Nothing was routed into the stream to the cooling down subnet and the
                // response is still in the subnet's own output queue.
                assert_no_messages_routed(&result_state, COOLING_DOWN_SUBNET);
                assert_eq!(
                    vec![RequestOrResponse::Response(response.clone())],
                    subnet_output_queue_contents(&result_state, COOLING_DOWN_CANISTER)
                );

                assert_routed_messages_eq(MetricVec::new(), &metrics_registry);
                assert_eq!(1, fetch_cooling_down_skipped_queues(&metrics_registry));
                assert_eq_critical_errors(0, 0, 0, &metrics_registry);

                // And it is routed as soon as the destination subnet stops cooling down.
                clear_cooling_down(&mut result_state, COOLING_DOWN_SUBNET);
                let result_state = stream_builder.build_streams(result_state);
                assert_eq!(
                    vec![StreamMessage::from(RequestOrResponse::Response(response))],
                    routed_messages(&result_state, COOLING_DOWN_SUBNET)
                );
            });
        }
    }

    /// Tests that a response in `LOCAL_SUBNET`'s own output queues is routed while
    /// `LOCAL_SUBNET` itself is cooling down -- so that a cooling down subnet can
    /// still respond to the calls it has already accepted -- whether or not the
    /// destination subnet is cooling down, the loopback stream included.
    #[test]
    fn build_streams_routes_subnet_messages_while_cooling_down() {
        for (originator, dst_subnet) in [
            // A canister hosted by `OTHER_SUBNET`, which is not cooling down.
            (OTHER_CANISTER, OTHER_SUBNET),
            // A canister hosted by the remote `COOLING_DOWN_SUBNET`.
            (COOLING_DOWN_CANISTER, COOLING_DOWN_SUBNET),
            // A canister hosted by `LOCAL_SUBNET` itself, i.e. the loopback stream;
            // and `LOCAL_SUBNET` is cooling down.
            (SENDER_CANISTER, LOCAL_SUBNET),
        ] {
            for response in cooling_down_subnet_message_matrix(originator) {
                with_test_replica_logger(|log| {
                    let (stream_builder, mut provided_state, metrics_registry) =
                        new_cooling_down_fixture(&log);
                    mark_cooling_down(&mut provided_state, LOCAL_SUBNET);
                    push_subnet_output_response(&mut provided_state, response.clone());

                    let result_state = stream_builder.build_streams(provided_state);

                    assert_eq!(
                        vec![StreamMessage::from(RequestOrResponse::Response(response))],
                        routed_messages(&result_state, dst_subnet)
                    );
                    assert!(subnet_output_queue_contents(&result_state, originator).is_empty());

                    assert_routed_messages_eq(
                        metric_vec(&[(
                            &[
                                (LABEL_TYPE, LABEL_VALUE_TYPE_RESPONSE),
                                (LABEL_STATUS, LABEL_VALUE_STATUS_SUCCESS),
                            ],
                            1,
                        )]),
                        &metrics_registry,
                    );
                    assert_eq!(0, fetch_cooling_down_skipped_queues(&metrics_registry));
                    assert_eq_critical_errors(0, 0, 0, &metrics_registry);
                });
            }
        }
    }

    /// An anonymous refund of `ONE_TRILLION_CYCLES` to `recipient`.
    fn one_trillion_refund(recipient: CanisterId) -> Refund {
        Refund::anonymous(recipient, ONE_TRILLION_CYCLES)
    }

    /// Returns the refunds pooled in `state`, in priority order.
    fn pooled_refunds(state: &ReplicatedState) -> Vec<Refund> {
        state.refunds().iter().cloned().collect()
    }

    /// Tests that a refund to a canister hosted by a cooling down subnet is retained
    /// in the refund pool -- rather than routed or dropped -- while `LOCAL_SUBNET` is
    /// not cooling down; and that it is routed as soon as the destination subnet stops
    /// cooling down.
    ///
    /// Contrast with `build_streams_routes_refunds_while_cooling_down()`, where
    /// `LOCAL_SUBNET` is cooling down and the refund is routed regardless.
    #[test]
    fn build_streams_retains_refunds_to_cooling_down_subnet() {
        with_test_replica_logger(|log| {
            let (stream_builder, mut provided_state, metrics_registry) =
                new_cooling_down_fixture(&log);
            provided_state.add_refund(COOLING_DOWN_CANISTER, ONE_TRILLION_CYCLES);

            let mut result_state = stream_builder.build_streams(provided_state);

            // Nothing was routed into the stream to the cooling down subnet and the
            // refund is still in the refund pool.
            assert_no_messages_routed(&result_state, COOLING_DOWN_SUBNET);
            assert_eq!(
                vec![one_trillion_refund(COOLING_DOWN_CANISTER)],
                pooled_refunds(&result_state)
            );

            assert_routed_messages_eq(MetricVec::new(), &metrics_registry);
            assert_eq!(1, fetch_cooling_down_skipped_refunds(&metrics_registry));
            assert_eq_critical_errors(0, 0, 0, &metrics_registry);

            // And it is routed as soon as the destination subnet stops cooling down.
            clear_cooling_down(&mut result_state, COOLING_DOWN_SUBNET);
            let result_state = stream_builder.build_streams(result_state);
            assert_eq!(
                vec![StreamMessage::from(one_trillion_refund(
                    COOLING_DOWN_CANISTER
                ))],
                routed_messages(&result_state, COOLING_DOWN_SUBNET)
            );
            assert!(result_state.refunds().is_empty());
            // The refund was not skipped again in this round.
            assert_eq!(1, fetch_cooling_down_skipped_refunds(&metrics_registry));
        });
    }

    /// Tests that a refund is routed while `LOCAL_SUBNET` (the source subnet) is
    /// cooling down -- so that a cooling down subnet can still hand back the cycles it
    /// holds before it is deleted -- whether or not the destination subnet is cooling
    /// down, the loopback stream included.
    ///
    /// I.e. refunds are routed under the same conditions as the responses in the
    /// subnet's own output queues; see
    /// `build_streams_routes_subnet_messages_while_cooling_down()`.
    #[test]
    fn build_streams_routes_refunds_while_cooling_down() {
        for (recipient, dst_subnet) in [
            // A canister hosted by `OTHER_SUBNET`, which is not cooling down.
            (OTHER_CANISTER, OTHER_SUBNET),
            // A canister hosted by the remote `COOLING_DOWN_SUBNET`.
            (COOLING_DOWN_CANISTER, COOLING_DOWN_SUBNET),
            // A canister hosted by `LOCAL_SUBNET` itself, i.e. the loopback stream;
            // and `LOCAL_SUBNET` is cooling down.
            (SENDER_CANISTER, LOCAL_SUBNET),
        ] {
            with_test_replica_logger(|log| {
                let (stream_builder, mut provided_state, metrics_registry) =
                    new_cooling_down_fixture(&log);
                mark_cooling_down(&mut provided_state, LOCAL_SUBNET);
                provided_state.add_refund(recipient, ONE_TRILLION_CYCLES);

                let result_state = stream_builder.build_streams(provided_state);

                assert_eq!(
                    vec![StreamMessage::from(one_trillion_refund(recipient))],
                    routed_messages(&result_state, dst_subnet)
                );
                assert!(result_state.refunds().is_empty());

                assert_routed_messages_eq(
                    metric_vec(&[(
                        &[
                            (LABEL_TYPE, LABEL_VALUE_TYPE_REFUND),
                            (LABEL_STATUS, LABEL_VALUE_STATUS_SUCCESS),
                        ],
                        1,
                    )]),
                    &metrics_registry,
                );
                assert_eq!(0, fetch_cooling_down_skipped_refunds(&metrics_registry));
                assert_eq_critical_errors(0, 0, 0, &metrics_registry);
            });
        }
    }

    /// Tests that only the refunds to the cooling down subnet are held back: refunds
    /// to canisters hosted by subnets that are not cooling down (`OTHER_SUBNET` and
    /// `LOCAL_SUBNET`, the latter via the loopback stream) are routed in the very same
    /// round.
    #[test]
    fn build_streams_routes_refunds_to_other_subnets_while_one_is_cooling_down() {
        with_test_replica_logger(|log| {
            let (stream_builder, mut provided_state, metrics_registry) =
                new_cooling_down_fixture(&log);
            provided_state.add_refund(COOLING_DOWN_CANISTER, ONE_TRILLION_CYCLES);
            provided_state.add_refund(OTHER_CANISTER, ONE_TRILLION_CYCLES);
            provided_state.add_refund(SENDER_CANISTER, ONE_TRILLION_CYCLES);

            let result_state = stream_builder.build_streams(provided_state);

            // Only the refund to the cooling down subnet was held back.
            assert_no_messages_routed(&result_state, COOLING_DOWN_SUBNET);
            assert_eq!(
                vec![one_trillion_refund(COOLING_DOWN_CANISTER)],
                pooled_refunds(&result_state)
            );
            assert_eq!(
                vec![StreamMessage::from(one_trillion_refund(OTHER_CANISTER))],
                routed_messages(&result_state, OTHER_SUBNET)
            );
            assert_eq!(
                vec![StreamMessage::from(one_trillion_refund(SENDER_CANISTER))],
                routed_messages(&result_state, LOCAL_SUBNET)
            );

            assert_routed_messages_eq(
                metric_vec(&[(
                    &[
                        (LABEL_TYPE, LABEL_VALUE_TYPE_REFUND),
                        (LABEL_STATUS, LABEL_VALUE_STATUS_SUCCESS),
                    ],
                    2,
                )]),
                &metrics_registry,
            );
            assert_eq_critical_errors(0, 0, 0, &metrics_registry);
            assert_eq!(1, fetch_cooling_down_skipped_refunds(&metrics_registry));
        });
    }
}

/// Given a stream with some (potentially zero) initial refunds and canister
/// messages, tests that `build_streams()` respects the various limits when
/// routing additional refunds and canister messages:
///
///  * Maximum stream size (set to 10 in this test).
///  * Maximum refunds per stream (half the maximum stream size).
///  * For system subnets, at most `2 * system_subnet_stream_msg_limit` canister
///    messages per stream.
///  * None of the above limits apply to the loopback stream.
///
/// The negative lower bounds in the strategies (that are then clamped to zero)
/// aim to make it less likely that we start off with an already full stream; or
/// that the stream fills up before any canister messages can be routed.
#[test_strategy::proptest]
fn build_streams_with_refunds(
    // Stream may have up to 5 initial refunds.
    #[strategy(-5..=5_isize)] initial_refunds: isize,
    // And up to 10 total initial messages (canister plus refund).
    #[strategy(-5..=10-#initial_refunds.max(0))] initial_messages: isize,

    // Up to 10 refunds to be routed.
    #[strategy(-5..=10_isize)] refunds_to_route: isize,
    // Plus up to 10 canister messages to be routed.
    #[strategy(-5..=10_isize)] messages_to_route: isize,

    #[strategy(proptest::sample::select(&[
        SubnetType::Application,
        SubnetType::VerifiedApplication,
        SubnetType::System,
    ]))]
    subnet_type: SubnetType,
    // Set the system subnet stream message limit so that it's sometimes relevant
    // (for system subnets) and sometimes not.
    #[strategy(1..=6_usize)] system_subnet_stream_msg_limit: usize,
) {
    // Maximum stream messages. Also the number of canisters per subnet, as the pool
    // may only hold one refund per canister.
    const N: usize = 10;

    let initial_refunds = initial_refunds.max(0) as usize;
    let mut initial_messages = initial_messages.max(0) as usize;
    let mut refunds_to_route = refunds_to_route.max(0) as usize;
    let messages_to_route = messages_to_route.max(0) as usize;

    // Have at least something to route.
    if refunds_to_route == 0 && messages_to_route == 0 {
        refunds_to_route = 1;
    }
    // Ensure that the `2 * system_subnet_stream_msg_limit` is initially respected
    // on system subnets.
    if subnet_type == SubnetType::System && initial_messages > 2 * system_subnet_stream_msg_limit {
        initial_messages = 2 * system_subnet_stream_msg_limit;
    }

    let local_canister = |i| canister_test_id(i);
    let remote_canister = |i| canister_test_id(N as u64 + i);
    let first_local_canister = local_canister(0);
    let last_local_canister = local_canister(N as u64 - 1);
    let first_remote_canister = remote_canister(0);
    let last_remote_canister = remote_canister(N as u64 - 1);

    with_test_replica_logger(|log| {
        let (stream_builder, mut provided_state, metrics_registry) = new_fixture_with_limits(
            &log,
            N,
            TARGET_STREAM_SIZE_BYTES,
            system_subnet_stream_msg_limit,
        );

        provided_state.metadata.modify_network_topology(|network_topology| {
            // Set the type of both subnets.
            network_topology.set_subnets(btreemap! {
                LOCAL_SUBNET => SubnetTopology {subnet_type, ..Default::default()},
                REMOTE_SUBNET => SubnetTopology {subnet_type, ..Default::default()},
            });
            // Map local canisters to `LOCAL_SUBNET`, remote canisters to `REMOTE_SUBNET`.
            network_topology.set_routing_table(RoutingTable::try_from(
                btreemap! {
                    CanisterIdRange{ start: first_local_canister, end: last_local_canister } => LOCAL_SUBNET,
                    CanisterIdRange{ start: first_remote_canister, end: last_remote_canister } => REMOTE_SUBNET,
                },
            ).unwrap());
        });

        // Loopback and remote streams pre-populated with `initial_refunds` and
        // `initial_messages` each.
        let mut local_stream = Stream::new(
            StreamIndexedQueue::with_begin(13.into()),
            Default::default(),
        );
        let mut remote_stream = Stream::new(
            StreamIndexedQueue::with_begin(169.into()),
            Default::default(),
        );
        for i in 0..initial_refunds as u64 {
            local_stream.push(Refund::anonymous(local_canister(i), (i + 1).into()).into());
            remote_stream.push(Refund::anonymous(remote_canister(i), (i + 1).into()).into());
        }
        for i in 0..initial_messages as u64 {
            local_stream.push(
                RequestBuilder::new()
                    .sender(first_local_canister)
                    .receiver(local_canister(i))
                    .build()
                    .into(),
            );
            remote_stream.push(
                RequestBuilder::new()
                    .sender(first_local_canister)
                    .receiver(remote_canister(i))
                    .build()
                    .into(),
            );
        }
        provided_state
            .with_streams(btreemap![LOCAL_SUBNET => local_stream, REMOTE_SUBNET => remote_stream]);

        // Pool `refunds_to_route` refunds for local canisters; plus `refunds_to_route`
        // refunds for remote canisters.
        for i in 0..refunds_to_route as u64 {
            provided_state.add_refund(local_canister(i), (1_000_000 - i).into());
            provided_state.add_refund(remote_canister(i), (1_000_000 - i).into());
        }
        // Plus a refund to a canister not mapped in the routing table.
        provided_state.add_refund(canister_test_id(2 * N as u64), 1_000_000_u64.into());

        // Set up local canister with `messages_to_route` local and `messages_to_route`
        // remote requests in its output queues.
        let mut msgs = Vec::new();
        for i in 0..messages_to_route as u64 {
            msgs.push(
                RequestBuilder::new()
                    .sender(first_local_canister)
                    .receiver(local_canister(i))
                    .sender_reply_callback(CallbackId::from(2 * i + 1))
                    .build(),
            );
            msgs.push(
                RequestBuilder::new()
                    .sender(first_local_canister)
                    .receiver(remote_canister(i))
                    .sender_reply_callback(CallbackId::from(2 * i + 2))
                    .build(),
            );
        }
        let provided_canister_states = canister_states_with_outputs(msgs);
        provided_state.put_canister_states(provided_canister_states);

        // Act.
        let result_state = stream_builder.build_streams(provided_state);

        // All local refunds and local messages were routed into the loopback stream.
        let loopback_stream = result_state.streams().get(&LOCAL_SUBNET).unwrap();
        let local_routed_refunds = refunds_to_route;
        prop_assert_eq!(
            initial_refunds + local_routed_refunds,
            loopback_stream.refund_count()
        );
        let local_routed_messages = messages_to_route;
        prop_assert_eq!(
            initial_refunds + local_routed_refunds + initial_messages + local_routed_messages,
            loopback_stream.messages().len()
        );

        let remote_stream = result_state.streams().get(&REMOTE_SUBNET).unwrap();
        // From a maximum of `initial_refunds + refunds_to_route`, up to `N / 2` refunds
        //  are in the remote stream; while respecting the maximum stream size.
        let remote_stream_refunds = (initial_refunds + refunds_to_route)
            .min(N / 2)
            .min(N - initial_messages);
        let remote_routed_refunds = remote_stream_refunds - initial_refunds;
        prop_assert_eq!(remote_stream_refunds, remote_stream.refund_count());
        let remote_stream_messages = match subnet_type {
            // On application subnets, there can be at most `N - refunds` canister messages.
            SubnetType::Application | SubnetType::VerifiedApplication | SubnetType::CloudEngine => {
                (initial_messages + messages_to_route).min(N - remote_stream_refunds)
            }
            // On system subnets, also apply the `2 * system_subnet_stream_msg_limit` limit.
            SubnetType::System => (initial_messages + messages_to_route)
                .min(N - remote_stream_refunds)
                .min(2 * system_subnet_stream_msg_limit),
        };
        let remote_routed_messages = remote_stream_messages - initial_messages;
        prop_assert_eq!(
            remote_stream_refunds + remote_stream_messages,
            remote_stream.messages().len()
        );

        // All local refunds have been routed. Any remote refunds that were not routed
        // should have been left in the pool.
        prop_assert_eq!(
            refunds_to_route - remote_routed_refunds,
            result_state.refunds().len()
        );

        prop_assert_eq!(
            metric_vec(&[
                (
                    &[(LABEL_REMOTE, &LOCAL_SUBNET.to_string())],
                    (initial_refunds
                        + local_routed_refunds
                        + initial_messages
                        + local_routed_messages) as u64
                ),
                (
                    &[(LABEL_REMOTE, &REMOTE_SUBNET.to_string())],
                    (remote_stream_refunds + remote_stream_messages) as u64
                ),
            ]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_MESSAGES)
        );
        assert_routed_messages_eq(
            metric_vec(&[
                (
                    &[
                        (LABEL_TYPE, LABEL_VALUE_TYPE_REFUND),
                        (LABEL_STATUS, LABEL_VALUE_STATUS_SUCCESS),
                    ],
                    (local_routed_refunds + remote_routed_refunds) as u64,
                ),
                (
                    &[
                        (LABEL_TYPE, LABEL_VALUE_TYPE_REQUEST),
                        (LABEL_STATUS, LABEL_VALUE_STATUS_SUCCESS),
                    ],
                    (local_routed_messages + remote_routed_messages) as u64,
                ),
                // The refund that could not be routed is accounted for.
                (
                    &[
                        (LABEL_TYPE, LABEL_VALUE_TYPE_REFUND),
                        (LABEL_STATUS, LABEL_VALUE_STATUS_CANISTER_NOT_FOUND),
                    ],
                    1,
                ),
            ]),
            &metrics_registry,
        );

        // Critical error recorded for the refund that could not be routed.
        assert_eq_critical_errors(0, 1, 0, &metrics_registry);
        Ok(())
    })?;
}

// Tests that remote requests and all responses with oversized payloads are rejected.
#[test]
fn build_streams_with_oversized_payloads() {
    with_test_replica_logger(|log| {
        let local_canister = canister_test_id(0);
        let remote_canister = canister_test_id(1);
        let method_name: String = ['a'; 13].iter().collect();

        // Payloads/error message that result in `get_payload_size()` returning exactly
        // `MAX_INTER_CANISTER_PAYLOAD_IN_BYTES_U64 + 1`.
        let oversized_request_payload: Vec<u8> = std::iter::repeat_n(
            0_u8,
            MAX_INTER_CANISTER_PAYLOAD_IN_BYTES_U64 as usize - method_name.len() + 1,
        )
        .collect();
        let oversized_response_payload: Vec<u8> =
            std::iter::repeat_n(0_u8, MAX_INTER_CANISTER_PAYLOAD_IN_BYTES_U64 as usize + 1)
                .collect();
        let oversized_error_message: String =
            "x".repeat(MAX_INTER_CANISTER_PAYLOAD_IN_BYTES_U64 as usize);

        // Oversized local request: will be routed normally, we allow oversized local
        // requests for installing canisters with large Wasm binaries.
        let local_request = Request {
            sender: local_canister,
            receiver: local_canister,
            sender_reply_callback: CallbackId::from(1),
            payment: Cycles::new(1),
            method_name: method_name.clone(),
            method_payload: oversized_request_payload.clone(),
            metadata: Default::default(),
            deadline: NO_DEADLINE,
            effective_canister_id: None,
        };
        assert!(local_request.payload_size_bytes() > MAX_INTER_CANISTER_PAYLOAD_IN_BYTES);

        // Oversized remote request: will be rejected locally.
        let remote_request = Request {
            sender: local_canister,
            receiver: remote_canister,
            sender_reply_callback: CallbackId::from(2),
            payment: Cycles::new(2),
            method_name,
            method_payload: oversized_request_payload,
            metadata: Default::default(),
            deadline: NO_DEADLINE,
            effective_canister_id: None,
        };
        assert!(remote_request.payload_size_bytes() > MAX_INTER_CANISTER_PAYLOAD_IN_BYTES);
        let remote_request_reject = Response {
            originator: local_canister,
            respondent: remote_canister,
            originator_reply_callback: CallbackId::from(2),
            refund: Cycles::new(2),
            response_payload: Payload::Reject(RejectContext::new(
                RejectCode::CanisterError,
                format!(
                    "Canister {} violated contract: attempted to send a message of size {} exceeding the limit {}",
                    local_canister,
                    remote_request.payload_size_bytes(),
                    MAX_INTER_CANISTER_PAYLOAD_IN_BYTES
                ),
            )),
            deadline: NO_DEADLINE,
        };

        // Oversized response: will be replaced with a reject response.
        let data_response = Response {
            originator: local_canister,
            respondent: local_canister,
            originator_reply_callback: CallbackId::from(3),
            refund: Cycles::new(3),
            response_payload: Payload::Data(oversized_response_payload),
            deadline: NO_DEADLINE,
        };
        assert!(data_response.payload_size_bytes() > MAX_INTER_CANISTER_PAYLOAD_IN_BYTES);
        let data_response_reject = Response {
            originator: local_canister,
            respondent: local_canister,
            originator_reply_callback: CallbackId::from(3),
            refund: Cycles::new(3),
            response_payload: Payload::Reject(RejectContext::new(
                RejectCode::CanisterError,
                format!(
                    "Canister {} violated contract: attempted to send a message of size {} exceeding the limit {}",
                    local_canister,
                    data_response.payload_size_bytes(),
                    MAX_INTER_CANISTER_PAYLOAD_IN_BYTES
                ),
            )),
            deadline: NO_DEADLINE,
        };

        // Oversized reject response: will be replaced with a reject response.
        let reject_response = Response {
            originator: local_canister,
            respondent: local_canister,
            originator_reply_callback: CallbackId::from(4),
            refund: Cycles::new(4),
            // Abuse `RejectContext::from_canonical()`, as it doesn't truncate the message.
            response_payload: Payload::Reject(RejectContext::from_canonical(
                RejectCode::SysTransient,
                oversized_error_message,
            )),
            deadline: NO_DEADLINE,
        };
        assert!(reject_response.payload_size_bytes() > MAX_INTER_CANISTER_PAYLOAD_IN_BYTES);
        let reject_response_reject = Response {
            originator: local_canister,
            respondent: local_canister,
            originator_reply_callback: CallbackId::from(4),
            refund: Cycles::new(4),
            response_payload: Payload::Reject(RejectContext::new(
                RejectCode::SysTransient,
                // Long enough message to be properly truncated by the constructor.
                "x".repeat(10 * 1024),
            )),
            deadline: NO_DEADLINE,
        };

        let (stream_builder, mut provided_state, metrics_registry) = new_fixture(&log);

        // Map local canister to `LOCAL_SUBNET` and remote canister to `REMOTE_SUBNET`.
        provided_state.metadata.modify_network_topology(|network_topology| {
            network_topology.set_routing_table(
                RoutingTable::try_from(btreemap! {
                    CanisterIdRange{ start: local_canister, end: local_canister } => LOCAL_SUBNET,
                    CanisterIdRange{ start: remote_canister, end: remote_canister } => REMOTE_SUBNET,
                })
                .unwrap(),
            );
        });

        // Provided_canister_states with oversized payload messages as outputs.
        let provided_canister_states = canister_states_with_outputs::<RequestOrResponse>(vec![
            local_request.clone().into(),
            remote_request.into(),
            data_response.into(),
            reject_response.into(),
        ]);
        provided_state.put_canister_states(provided_canister_states);

        // Expecting all canister outputs to have been consumed.
        let mut expected_state = consume_output_queues(&provided_state);

        // Expecting a reject response for the remote request.
        let local_canister = expected_state
            .canister_state_make_mut(&local_canister)
            .unwrap();
        push_input(local_canister, remote_request_reject.into());

        // Expecting a loopback stream consisting of:
        //  * successfully routed local request;
        //  * no remote request routed;
        //  * responses replaced with reject responses.
        let mut expected_stream_messages = StreamIndexedQueue::with_begin(0.into());
        expected_stream_messages.push(local_request.into());
        expected_stream_messages.push(data_response_reject.into());
        expected_stream_messages.push(reject_response_reject.into());
        let expected_stream = Stream::new(expected_stream_messages, Default::default());
        let expected_stream_bytes = expected_stream.count_bytes() as u64;
        expected_state.modify_streams(|streams| {
            streams.insert(LOCAL_SUBNET, expected_stream);
        });

        // Act
        let result_state = stream_builder.build_streams(provided_state);

        assert_eq!(
            expected_state.canister_states(),
            result_state.canister_states()
        );
        assert_eq!(expected_state.metadata, result_state.metadata);
        assert_eq!(expected_state, result_state);

        assert_routed_messages_eq(
            metric_vec(&[
                (
                    &[
                        (LABEL_TYPE, LABEL_VALUE_TYPE_REQUEST),
                        (LABEL_STATUS, LABEL_VALUE_STATUS_SUCCESS),
                    ],
                    1,
                ),
                (
                    &[
                        (LABEL_TYPE, LABEL_VALUE_TYPE_REQUEST),
                        (LABEL_STATUS, LABEL_VALUE_STATUS_PAYLOAD_TOO_LARGE),
                    ],
                    1,
                ),
                (
                    &[
                        (LABEL_TYPE, LABEL_VALUE_TYPE_RESPONSE),
                        (LABEL_STATUS, LABEL_VALUE_STATUS_PAYLOAD_TOO_LARGE),
                    ],
                    2,
                ),
            ]),
            &metrics_registry,
        );
        assert_eq!(1, fetch_routed_payload_count(&metrics_registry));
        assert_eq!(
            metric_vec(&[(&[(LABEL_REMOTE, &LOCAL_SUBNET.to_string())], 3)]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_MESSAGES)
        );
        assert_eq!(
            metric_vec(&[(
                &[(LABEL_REMOTE, &LOCAL_SUBNET.to_string())],
                expected_stream_bytes
            )]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_BYTES)
        );
        assert_eq_critical_errors(2, 0, 0, &metrics_registry);
    });
}

/// Tests that a best-effort response from the management canister may only exceed
/// `MAX_INTER_CANISTER_PAYLOAD_IN_BYTES` in the loopback stream, and only up to
/// `MAX_BEST_EFFORT_SUBNET_RESPONSE_PAYLOAD_IN_BYTES`.
#[test]
fn build_streams_with_large_best_effort_responses() {
    with_test_replica_logger(|log| {
        let local_canister = canister_test_id(0);
        let remote_canister = canister_test_id(1);
        let subnet = CanisterId::from(LOCAL_SUBNET);

        let (stream_builder, mut provided_state, metrics_registry) = new_fixture(&log);
        provided_state.metadata.modify_network_topology(|network_topology| {
            network_topology.set_routing_table(
                RoutingTable::try_from(btreemap! {
                    CanisterIdRange{ start: local_canister, end: local_canister } => LOCAL_SUBNET,
                    CanisterIdRange{ start: remote_canister, end: remote_canister } => REMOTE_SUBNET,
                })
                .unwrap(),
            );
        });

        let response =
            |originator: CanisterId, respondent: CanisterId, callback: u64, size: usize| Response {
                originator,
                respondent,
                originator_reply_callback: CallbackId::from(callback),
                refund: Cycles::new(callback as u128),
                response_payload: Payload::Data(vec![0; size]),
                deadline: SOME_DEADLINE,
            };
        let max_size = MAX_BEST_EFFORT_SUBNET_RESPONSE_PAYLOAD_IN_BYTES.get() as usize;
        // At the limit: routed as is.
        let local = response(local_canister, subnet, 1, max_size);
        // Above the limit: replaced with a reject response.
        let local_oversized = response(local_canister, subnet, 2, max_size + 1);
        // To another subnet: replaced with a reject response.
        let remote = response(remote_canister, subnet, 3, max_size);
        for rep in [&local, &local_oversized, &remote] {
            push_subnet_output_response(&mut provided_state, Arc::new(rep.clone()));
        }
        // A canister's response gets no larger limit: replaced with a reject response.
        let canister_response = response(
            local_canister,
            local_canister,
            4,
            MAX_INTER_CANISTER_PAYLOAD_IN_BYTES_U64 as usize + 1,
        );
        provided_state.put_canister_states(canister_states_with_outputs(vec![
            canister_response.clone(),
        ]));

        let result_state = stream_builder.build_streams(provided_state);

        let routed = |subnet_id: SubnetId, callback: u64| {
            routed_messages(&result_state, subnet_id)
                .into_iter()
                .find_map(|msg| match msg {
                    StreamMessage::Response(rep)
                        if rep.originator_reply_callback == CallbackId::from(callback) =>
                    {
                        Some(Response::clone(&rep))
                    }
                    _ => None,
                })
                .unwrap()
        };
        let reject = |rep: &Response, code: RejectCode, message: String| Response {
            response_payload: Payload::Reject(RejectContext::new(code, message)),
            ..rep.clone()
        };
        assert_eq!(local, routed(LOCAL_SUBNET, 1));
        assert_eq!(
            reject(
                &local_oversized,
                RejectCode::CanisterError,
                format!(
                    "Canister {} violated contract: attempted to send a message of size {} exceeding the limit {}",
                    subnet,
                    local_oversized.payload_size_bytes(),
                    MAX_BEST_EFFORT_SUBNET_RESPONSE_PAYLOAD_IN_BYTES
                ),
            ),
            routed(LOCAL_SUBNET, 2)
        );
        assert_eq!(
            reject(
                &remote,
                RejectCode::SysTransient,
                format!(
                    "Response of {} bytes exceeds the limit of {} bytes for a caller on another subnet",
                    remote.payload_size_bytes(),
                    MAX_INTER_CANISTER_PAYLOAD_IN_BYTES
                ),
            ),
            routed(REMOTE_SUBNET, 3)
        );
        assert_eq!(
            reject(
                &canister_response,
                RejectCode::CanisterError,
                format!(
                    "Canister {} violated contract: attempted to send a message of size {} exceeding the limit {}",
                    local_canister,
                    canister_response.payload_size_bytes(),
                    MAX_INTER_CANISTER_PAYLOAD_IN_BYTES
                ),
            ),
            routed(LOCAL_SUBNET, 4)
        );
        // Only the responses above their own limit are critical errors.
        assert_eq_critical_errors(2, 0, 0, &metrics_registry);
    });
}

/// Local subnet is splitting: a canister is migrating from local subnet to
/// subnet B.
#[test]
fn test_observe_misrouted_messages_on_splitting_subnet() {
    with_test_replica_logger(|log| {
        let (stream_builder, mut state, metrics_registry) = new_fixture(&log);

        // Subnets and canisters.
        const REMOTE_SUBNET_B: SubnetId = SUBNET_4; // Destination of migration.
        const REMOTE_SUBNET_Z: SubnetId = SUBNET_5; // Other subnet, no migration.

        let local_canister = canister_test_id(100);
        // Migrating but not yet migrated canister.
        let migrating_canister = canister_test_id(200);
        // Already migrated canister.
        let migrated_canister = canister_test_id(300);
        let canister_on_b = canister_test_id(400);
        let canister_on_z = canister_test_id(500);

        state.metadata.modify_network_topology(|network_topology| {
            // Routing table: `migrating_canister` is still hosted by the local subnet;
            // `migrated_canister` has already migrated from the local subnet to B.
            network_topology.set_routing_table(
                RoutingTable::try_from(btreemap! {
                    CanisterIdRange{ start: local_canister, end: local_canister } => LOCAL_SUBNET,
                    CanisterIdRange{ start: migrating_canister, end: migrating_canister } => LOCAL_SUBNET,
                    CanisterIdRange{ start: migrated_canister, end: migrated_canister } => REMOTE_SUBNET_B,
                    CanisterIdRange{ start: canister_on_b, end: canister_on_b } => REMOTE_SUBNET_B,
                    CanisterIdRange{ start: canister_on_z, end: canister_on_z } => REMOTE_SUBNET_Z,
                })
                .unwrap(),
            );
            // Canister migrations: both `migrating_canister` and `migrated_canister` are
            // migrating from the local subnet to B.
            network_topology.canister_migrations = Arc::new(
                CanisterMigrations::try_from(btreemap! {
                    CanisterIdRange{ start: migrating_canister, end: migrating_canister } => vec![LOCAL_SUBNET, REMOTE_SUBNET_B],
                    CanisterIdRange{ start: migrated_canister, end: migrated_canister } => vec![LOCAL_SUBNET, REMOTE_SUBNET_B],
                })
                .unwrap(),
            );
        });

        let message_to = |receiver: CanisterId| {
            RequestBuilder::default()
                .sender(local_canister)
                .receiver(receiver)
                .build()
                .into()
        };
        let message = |sender: CanisterId, receiver: CanisterId| {
            RequestBuilder::default()
                .sender(sender)
                .receiver(receiver)
                .build()
                .into()
        };

        // Loopback stream, with messages to and from all canisters hosted by subnet A
        // at any given time. The 3 messages to/from `migrated_canister` are misrouted.
        let mut loopback_stream = Stream::default();
        loopback_stream.push(message_to(local_canister));
        loopback_stream.push(message_to(migrated_canister));
        loopback_stream.push(message_to(migrating_canister));
        loopback_stream.push(message(migrated_canister, local_canister));
        loopback_stream.push(message(migrated_canister, migrated_canister));
        loopback_stream.push(message(migrating_canister, local_canister));
        loopback_stream.push(message(migrating_canister, migrating_canister));

        // Stream to subnet B, with messages to all canisters potentially hosted by
        // subnet B at any given time.
        //
        // The 2 messages from the migrated canister and the 2 messages to the migrating
        // canister are misrouted.
        let mut stream_to_subnet_b = Stream::default();
        stream_to_subnet_b.push(message_to(canister_on_b));
        stream_to_subnet_b.push(message_to(migrated_canister));
        stream_to_subnet_b.push(message_to(migrating_canister));
        stream_to_subnet_b.push(message(migrated_canister, canister_on_b));
        stream_to_subnet_b.push(message(migrated_canister, migrated_canister));
        stream_to_subnet_b.push(message(migrating_canister, canister_on_b));
        stream_to_subnet_b.push(message(migrating_canister, migrating_canister));

        // Stream to subnet Z: one message from each currently or previously hosted
        // canister. The message from `migrated_canister` is misrouted.
        let mut stream_to_subnet_z = Stream::default();
        stream_to_subnet_z.push(message_to(canister_on_z));
        stream_to_subnet_z.push(message(migrated_canister, canister_on_z));
        stream_to_subnet_z.push(message(migrating_canister, canister_on_z));

        state.modify_streams(|streams| {
            *streams = btreemap! {
                LOCAL_SUBNET => loopback_stream,
                REMOTE_SUBNET_B => stream_to_subnet_b,
                REMOTE_SUBNET_Z => stream_to_subnet_z,
            }
        });

        // Act.
        stream_builder.observe_misrouted_messages(&state);

        // Assert.
        assert_eq!(
            metric_vec(&[
                (&[(LABEL_REMOTE, &LOCAL_SUBNET.to_string())], 3),
                (&[(LABEL_REMOTE, &REMOTE_SUBNET_B.to_string())], 4),
                (&[(LABEL_REMOTE, &REMOTE_SUBNET_Z.to_string())], 1)
            ]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_MISROUTED_MESSAGES)
        );
    });
}

/// A canister is migrating between remote subnets A and B.
#[test]
fn test_observe_misrouted_messages_on_third_party_subnet() {
    with_test_replica_logger(|log| {
        let (stream_builder, mut state, metrics_registry) = new_fixture(&log);

        // Subnets and canisters.
        const REMOTE_SUBNET_A: SubnetId = SUBNET_3; // Source of migration.
        const REMOTE_SUBNET_B: SubnetId = SUBNET_4; // Destination of migration.
        const REMOTE_SUBNET_Z: SubnetId = SUBNET_5; // Other subnet, no migration.

        let local_canister = canister_test_id(100);
        let canister_on_a = canister_test_id(200);
        let migrated_canister = canister_test_id(300);
        let migrating_canister = canister_test_id(400);
        let canister_on_b = canister_test_id(500);
        let canister_on_z = canister_test_id(600);

        state.metadata.modify_network_topology(|network_topology| {
            // Routing table: `migrating_canister` is still hosted by subnet A;
            // `migrated_canister` has already migrated from A to B.
            network_topology.set_routing_table(
                RoutingTable::try_from(btreemap! {
                    CanisterIdRange{ start: local_canister, end: local_canister } => LOCAL_SUBNET,
                    CanisterIdRange{ start: canister_on_a, end: canister_on_a } => REMOTE_SUBNET_A,
                    CanisterIdRange{ start: migrating_canister, end: migrating_canister } => REMOTE_SUBNET_A,
                    CanisterIdRange{ start: migrated_canister, end: migrated_canister } => REMOTE_SUBNET_B,
                    CanisterIdRange{ start: canister_on_b, end: canister_on_b } => REMOTE_SUBNET_B,
                    CanisterIdRange{ start: canister_on_z, end: canister_on_z } => REMOTE_SUBNET_Z,
                })
                .unwrap(),
            );
            // Canister migrations: both `migrating_canister` and `migrated_canister` are
            // migrating from A to B.
            network_topology.canister_migrations = Arc::new(
                CanisterMigrations::try_from(btreemap! {
                    CanisterIdRange{ start: migrated_canister, end: migrated_canister } => vec![REMOTE_SUBNET_A, REMOTE_SUBNET_B],
                    CanisterIdRange{ start: migrating_canister, end: migrating_canister } => vec![REMOTE_SUBNET_A, REMOTE_SUBNET_B],
                })
                .unwrap(),
            );
        });

        let message_to = |receiver: CanisterId| {
            RequestBuilder::default()
                .sender(local_canister)
                .receiver(receiver)
                .build()
                .into()
        };

        // Stream to subnet A with messages to all the canisters it hosted at one time
        // or another. Only the message to `migrated_canister` is misrouted.
        let mut stream_to_subnet_a = Stream::default();
        stream_to_subnet_a.push(message_to(canister_on_a));
        stream_to_subnet_a.push(message_to(migrated_canister));
        stream_to_subnet_a.push(message_to(migrating_canister));

        // Stream to subnet B with messages to all the canisters it could potentially
        // have hosted. Only the message to `migrating_canister` is misrouted.
        let mut stream_to_subnet_b = Stream::default();
        stream_to_subnet_b.push(message_to(canister_on_b));
        stream_to_subnet_b.push(message_to(migrated_canister));
        stream_to_subnet_b.push(message_to(migrating_canister));

        // Contents of both the loopback stream and the stream to subnet Z. It enqueues
        // one misrouted message (e.g. due to a manual canister migration). Not counted
        // because neither the local subnet nor Z are on any migration trace.
        let mut other_stream = Stream::default();
        other_stream.push(message_to(canister_on_a));

        state.modify_streams(|streams| {
            *streams = btreemap! {
                REMOTE_SUBNET_A => stream_to_subnet_a,
                REMOTE_SUBNET_B => stream_to_subnet_b,
                REMOTE_SUBNET_Z => other_stream.clone(),
                LOCAL_SUBNET => other_stream,
            }
        });

        // Act.
        stream_builder.observe_misrouted_messages(&state);

        // Assert.
        assert_eq!(
            metric_vec(&[
                (&[(LABEL_REMOTE, &REMOTE_SUBNET_A.to_string())], 1),
                (&[(LABEL_REMOTE, &REMOTE_SUBNET_B.to_string())], 1)
            ]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_MISROUTED_MESSAGES)
        );
    });
}

/// Tests that `build_streams()` exports the misrouted messages metric for the
/// streams it returns.
#[test]
fn test_misrouted_messages_metric_exported() {
    with_test_replica_logger(|log| {
        let (stream_builder, mut state, metrics_registry) = new_fixture(&log);

        let local_canister = canister_test_id(100);
        // Already migrated from the local subnet to `REMOTE_SUBNET`.
        let migrated_canister = canister_test_id(200);

        state.metadata.modify_network_topology(|network_topology| {
            network_topology.set_routing_table(
                RoutingTable::try_from(btreemap! {
                    CanisterIdRange{ start: local_canister, end: local_canister } => LOCAL_SUBNET,
                    CanisterIdRange{ start: migrated_canister, end: migrated_canister } => REMOTE_SUBNET,
                })
                .unwrap(),
            );
            network_topology.canister_migrations = Arc::new(
                CanisterMigrations::try_from(btreemap! {
                    CanisterIdRange{ start: migrated_canister, end: migrated_canister } => vec![LOCAL_SUBNET, REMOTE_SUBNET],
                })
                .unwrap(),
            );
        });

        let message_to = |receiver: CanisterId| {
            RequestBuilder::default()
                .sender(local_canister)
                .receiver(receiver)
                .build()
                .into()
        };

        // The message to `migrated_canister` in the loopback stream is misrouted; the
        // one in the stream to `REMOTE_SUBNET` is not.
        let mut loopback_stream = Stream::default();
        loopback_stream.push(message_to(local_canister));
        loopback_stream.push(message_to(migrated_canister));
        let mut stream_to_remote_subnet = Stream::default();
        stream_to_remote_subnet.push(message_to(migrated_canister));

        state.with_streams(btreemap! {
            LOCAL_SUBNET => loopback_stream,
            REMOTE_SUBNET => stream_to_remote_subnet,
        });

        stream_builder.build_streams(state);

        assert_eq!(
            metric_vec(&[
                (&[(LABEL_REMOTE, &LOCAL_SUBNET.to_string())], 1),
                (&[(LABEL_REMOTE, &REMOTE_SUBNET.to_string())], 0)
            ]),
            fetch_int_gauge_vec(&metrics_registry, METRIC_STREAM_MISROUTED_MESSAGES)
        );
    });
}

/// Sets up the `StreamHandlerImpl`, `ReplicatedState` and `MetricsRegistry` to
/// be used by a test using specific stream limits.
fn new_fixture_with_limits(
    log: &ReplicaLogger,
    max_stream_messages: usize,
    target_stream_size_bytes: usize,
    system_subnet_stream_msg_limit: usize,
) -> (StreamBuilderImpl, ReplicatedState, MetricsRegistry) {
    let mut state = ReplicatedState::new(LOCAL_SUBNET, SubnetType::Application);
    state.metadata.batch_time = Time::from_nanos_since_unix_epoch(5);
    let metrics_registry = MetricsRegistry::new();
    let stream_builder = StreamBuilderImpl::new(
        LOCAL_SUBNET,
        max_stream_messages,
        target_stream_size_bytes,
        system_subnet_stream_msg_limit,
        &metrics_registry,
        &MessageRoutingMetrics::new(&metrics_registry),
        Arc::new(Mutex::new(LatencyMetrics::new_time_in_stream(
            &metrics_registry,
        ))),
        log.clone(),
    );

    (stream_builder, state, metrics_registry)
}

/// Sets up the `StreamHandlerImpl`, `ReplicatedState` and `MetricsRegistry` to
/// be used by a test using default stream limits.
fn new_fixture(log: &ReplicaLogger) -> (StreamBuilderImpl, ReplicatedState, MetricsRegistry) {
    new_fixture_with_limits(
        log,
        MAX_STREAM_MESSAGES,
        TARGET_STREAM_SIZE_BYTES,
        SYSTEM_SUBNET_STREAM_MSG_LIMIT,
    )
}

/// Simulates routing the given requests into a `StreamIndexedQueue` with the
/// given `start` index, until `byte_limit` is reached or exceeded.
///
/// It takes into account the pseudorandom rotation of the canisters thats done
/// based on the batch time, but assumes that there are no messages in subnet
/// queues.
fn requests_into_queue_round_robin(
    start: StreamIndex,
    requests: Vec<Request>,
    byte_limit: Option<u64>,
    time: Time,
) -> StreamIndexedQueue<StreamMessage> {
    let mut queue = StreamIndexedQueue::with_begin(start);

    let mut request_map: BTreeMap<CanisterId, BTreeMap<CanisterId, VecDeque<Request>>> =
        BTreeMap::new();
    for request in requests {
        request_map
            .entry(request.sender)
            .or_default()
            .entry(request.receiver)
            .or_default()
            .push_back(request);
    }

    type CanistersWithQueues = VecDeque<(CanisterId, VecDeque<Request>)>;
    let mut request_ring: VecDeque<(CanisterId, CanistersWithQueues)> = request_map
        .into_iter()
        .map(|(canister, requests)| (canister, requests.into_iter().collect()))
        .collect();

    let mut rng = ChaChaRng::seed_from_u64(time.as_nanos_since_unix_epoch());
    let rotation = rng.random_range(0..request_ring.len().max(1));
    request_ring.rotate_left(rotation);

    let mut bytes_routed = 0;
    while let Some((src, mut requests)) = request_ring.pop_front() {
        if let Some((dst, mut req_queue)) = requests.pop_front() {
            if let Some(request) = req_queue.pop_front() {
                if let Some(limit) = byte_limit
                    && bytes_routed >= limit
                {
                    break;
                }
                let req: StreamMessage = request.into();
                bytes_routed += req.count_bytes() as u64;
                queue.push(req);
                requests.push_back((dst, req_queue));
            }
            request_ring.push_back((src, requests));
        }
    }

    queue
}

/// Generates a collection of messages for test purposes based on the number of
/// canisters that should send/receive messages.
fn generate_messages_for_test(senders: u64, receivers: u64) -> Vec<Request> {
    let mut messages = Vec::new();
    for snd in 3..(3 + senders) {
        let sender = canister_test_id(snd);
        let mut next_callback_id = 0;
        let payment = Cycles::new(100);
        // Round robin across receivers, to emulate the ordering of `output_into_iter()`.
        for i in snd..2 * snd {
            for rcv in 700..(700 + receivers) {
                let receiver = canister_test_id(rcv);
                next_callback_id += 1;
                messages.push(generate_message_for_test(
                    sender,
                    receiver,
                    CallbackId::from(next_callback_id),
                    format!("req_{snd}_{rcv}_{i}"),
                    payment,
                    NO_DEADLINE,
                ));
            }
        }
    }
    messages
}

fn generate_message_for_test(
    sender: CanisterId,
    receiver: CanisterId,
    callback_id: CallbackId,
    method_name: String,
    payment: Cycles,
    deadline: CoarseTime,
) -> Request {
    RequestBuilder::default()
        .sender(sender)
        .receiver(receiver)
        .sender_reply_callback(callback_id)
        .method_name(method_name)
        .payment(payment)
        .deadline(deadline)
        .build()
}

// Generates `CanisterStates` with the given messages in output queues.
fn canister_states_with_outputs<M: Into<RequestOrResponse>>(msgs: Vec<M>) -> CanisterStates {
    let mut canister_states = BTreeMap::<CanisterId, Arc<CanisterState>>::new();

    for msg in msgs {
        let msg = msg.into();
        let canister_state = canister_states.entry(msg.sender()).or_insert_with(|| {
            Arc::new(new_canister_state(
                msg.sender(),
                msg.sender().get(),
                *INITIAL_CYCLES,
                NumSeconds::from(100_000),
            ))
        });
        let canister_state = Arc::make_mut(canister_state);

        match msg {
            RequestOrResponse::Request(req) => {
                let output_request = OutputRequestBuilder::default()
                    .sender(req.sender)
                    .receiver(req.receiver)
                    .method_name(req.method_name.clone())
                    .method_payload(req.method_payload.clone())
                    .payment(req.payment)
                    .deadline(req.deadline)
                    .build();
                let callback_id = canister_state
                    .push_output_request(output_request, UNIX_EPOCH)
                    .unwrap();

                // Check the implicit assumption that the test messages were generated with a
                // `sender_reply_callback` that is consistent with the callback IDs that the
                // `CallContextManager` generates and registers.
                assert_eq!(req.sender_reply_callback, callback_id);
            }

            RequestOrResponse::Response(rep) => {
                // First push then pop a matching input request, to create a reservation.
                let req = generate_message_for_test(
                    rep.originator,
                    rep.respondent,
                    rep.originator_reply_callback,
                    "".to_string(),
                    Cycles::new(0),
                    rep.deadline,
                );
                push_input(canister_state, req.into());
                canister_state.system_state.pop_input().unwrap();

                canister_state.push_output_response(rep);
            }
        }
    }

    CanisterStates::new(canister_states)
}

/// Returns a clone of the provided state with all output messages consumed.
fn consume_output_queues(state: &ReplicatedState) -> ReplicatedState {
    let mut state = state.clone();
    state.output_into_iter().count();
    state
}

/// Pushes the message into the given canister's corresponding input queue.
fn push_input(canister_state: &mut CanisterState, msg: RequestOrResponse) {
    let mut subnet_available_memory = 1 << 30;
    assert!(
        canister_state
            .push_input(
                msg,
                &mut subnet_available_memory,
                SubnetType::Application,
                InputQueueType::RemoteSubnet,
            )
            .unwrap()
    );
}

/// Asserts that the values of the `METRIC_ROUTED_MESSAGES` metric
/// match for the given statuses and are zero for all other statuses.
fn assert_routed_messages_eq(expected: MetricVec<u64>, metrics_registry: &MetricsRegistry) {
    assert_eq!(
        nonzero_values(expected),
        nonzero_values(fetch_int_counter_vec(
            metrics_registry,
            METRIC_ROUTED_MESSAGES
        ))
    );
}

/// Retrieves the `METRIC_ROUTED_PAYLOAD_SIZES` histogram's count.
fn fetch_routed_payload_count(metrics_registry: &MetricsRegistry) -> u64 {
    fetch_histogram_stats(metrics_registry, METRIC_ROUTED_PAYLOAD_SIZES)
        .unwrap_or_else(|| panic!("Histogram not found: {METRIC_ROUTED_PAYLOAD_SIZES}"))
        .count
}

fn assert_eq_critical_errors(
    payload_too_large: u64,
    response_destination_not_found: u64,
    engine_message: u64,
    metrics_registry: &MetricsRegistry,
) {
    assert_eq!(
        nonzero_values(metric_vec(&[
            (
                &[("error", &CRITICAL_ERROR_PAYLOAD_TOO_LARGE)],
                payload_too_large
            ),
            (
                &[("error", &CRITICAL_ERROR_RESPONSE_DESTINATION_NOT_FOUND)],
                response_destination_not_found
            ),
            (
                &[("error", &CRITICAL_ERROR_ILLEGAL_ENGINE_MESSAGE)],
                engine_message
            )
        ])),
        nonzero_values(fetch_int_counter_vec(metrics_registry, "critical_errors"))
    );
}
