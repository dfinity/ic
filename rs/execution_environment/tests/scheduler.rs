use assert_matches::assert_matches;
use candid::Encode;
use ic_base_types::{CanisterId, NumSeconds, PrincipalId};
use ic_config::{
    execution_environment::Config as HypervisorConfig,
    subnet_config::{SchedulerConfig, SubnetConfig},
};
use ic_management_canister_types_private::{
    BoundedHttpHeaders, CanisterHttpRequestArgs, CanisterIdRecord, CanisterSettingsArgsBuilder,
    EmptyBlob, FlexibleCanisterHttpRequestArgs, HttpMethod, IC_00, Method, Payload,
    ReplicationCounts, UpdateSettingsArgs,
};
use ic_registry_subnet_type::SubnetType;
use ic_replicated_state::canister_state::system_state::ConnectionMetrics;
use ic_state_machine_tests::{StateMachine, StateMachineBuilder, StateMachineConfig, WasmResult};
use ic_test_utilities_metrics::fetch_int_counter_vec;
use ic_types::NumInstructions;
use ic_types::canister_http::Replication;
use ic_types::ingress::{IngressState, IngressStatus};
use ic_types_cycles::Cycles;
use ic_universal_canister::{
    UNIVERSAL_CANISTER_NO_HEARTBEAT_WASM, UNIVERSAL_CANISTER_WASM, call_args, wasm,
};
use maplit::btreemap;
use std::collections::BTreeMap;

const INITIAL_CYCLES_BALANCE: Cycles = Cycles::new(100_000_000_000_000);

#[test]
fn scheduler_observes_inducted_messages_to_self() {
    let sm = StateMachine::new();

    let a_id = sm
        .install_canister_with_cycles(
            UNIVERSAL_CANISTER_WASM.to_vec(),
            vec![],
            None,
            INITIAL_CYCLES_BALANCE,
        )
        .unwrap();

    // Canister A calls self
    let a_calls_self_wasm = wasm().inter_update(a_id, call_args()).build();
    let ingress_id = sm.send_ingress(
        PrincipalId::new_anonymous(),
        a_id,
        "update",
        a_calls_self_wasm,
    );

    assert!(matches!(
        sm.ingress_status(&ingress_id),
        IngressStatus::Known { .. }
    ));

    let inducted_messages =
        fetch_int_counter_vec(sm.metrics_registry(), "scheduler_inducted_messages_total");
    let destination_self = btreemap! {
        "destination".into() => "self".into(),
    };
    // Call and reply
    assert_eq!(2, inducted_messages[&destination_self]);
}

#[test]
fn scheduler_observes_inducted_messages_to_others() {
    let sm = StateMachine::new();

    let a_id = sm
        .install_canister_with_cycles(
            UNIVERSAL_CANISTER_WASM.to_vec(),
            vec![],
            None,
            INITIAL_CYCLES_BALANCE,
        )
        .unwrap();
    let b_id = sm
        .install_canister_with_cycles(
            UNIVERSAL_CANISTER_WASM.to_vec(),
            vec![],
            None,
            INITIAL_CYCLES_BALANCE,
        )
        .unwrap();

    // Canister A calls canister B
    let a_calls_b_wasm = wasm().inter_update(b_id, call_args()).build();
    let ingress_id = sm.send_ingress(PrincipalId::new_anonymous(), a_id, "update", a_calls_b_wasm);

    assert!(matches!(
        sm.ingress_status(&ingress_id),
        IngressStatus::Known { .. }
    ));

    let inducted_messages =
        fetch_int_counter_vec(sm.metrics_registry(), "scheduler_inducted_messages_total");
    let destination_others = btreemap! {
        "destination".into() => "others".into(),
    };
    // Call and reply
    assert_eq!(2, inducted_messages[&destination_others]);
}

/// Checks that every request from a canister on the same subnet is recorded in the
/// receiver's connection metrics (keyed by sender) in the round in which it is
/// executed, including requests that survive the round in which they were sent and
/// are only executed in a later round. Requests to the management canister are not
/// recorded.
#[test]
fn connection_metrics_record_every_subnet_local_request_when_executed() {
    const NUM_REQUESTS: usize = 10;
    const INSTRUCTIONS_PER_REQUEST: u64 = 10_000_000;

    // Only leave room for executing a few of the requests per round, so that the
    // others survive into later rounds. The scheduler stops starting new executions
    // once all but one slice worth of the round's instructions are used up.
    let subnet_config = SubnetConfig::new(SubnetType::Application);
    let max_instructions_per_slice = std::cmp::max(
        subnet_config.scheduler_config.max_instructions_per_slice,
        subnet_config
            .scheduler_config
            .max_instructions_per_install_code_slice,
    );
    let subnet_config = SubnetConfig {
        scheduler_config: SchedulerConfig {
            max_instructions_per_round: max_instructions_per_slice
                + NumInstructions::from(3 * INSTRUCTIONS_PER_REQUEST),
            instruction_overhead_per_execution: NumInstructions::from(0),
            instruction_overhead_per_canister: NumInstructions::from(0),
            instruction_overhead_per_canister_for_finalization: NumInstructions::from(0),
            ..subnet_config.scheduler_config
        },
        ..subnet_config
    };
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            subnet_config,
            HypervisorConfig::default(),
        )))
        .with_subnet_type(SubnetType::Application)
        .build();

    let install_canister = || {
        env.install_canister_with_cycles(
            UNIVERSAL_CANISTER_NO_HEARTBEAT_WASM.to_vec(),
            vec![],
            None,
            INITIAL_CYCLES_BALANCE,
        )
        .unwrap()
    };
    let a_id = install_canister();
    let b_id = install_canister();

    // Canister A sends `NUM_REQUESTS` requests to canister B, then deposits cycles to B
    // through the management canister, replying to the ingress message once that's done.
    let b_work = wasm()
        .instruction_counter_is_at_least(INSTRUCTIONS_PER_REQUEST)
        .reply()
        .build();
    let mut a_payload = wasm();
    for _ in 0..NUM_REQUESTS {
        a_payload = a_payload.inter_update(
            b_id,
            call_args()
                .other_side(b_work.clone())
                .on_reply(wasm().noop())
                .on_reject(wasm().noop()),
        );
    }
    let a_payload = a_payload
        .call_with_cycles(
            IC_00,
            Method::DepositCycles,
            call_args()
                .other_side(Encode!(&CanisterIdRecord::from(b_id)).unwrap())
                .on_reply(wasm().reply_data(b"deposited"))
                .on_reject(wasm().reject_message().reject()),
            1_000_u128,
        )
        .build();

    // Returns the connection metrics of the given canister.
    let connection_metrics = |canister_id: CanisterId| {
        env.get_latest_state()
            .canister_state(&canister_id)
            .unwrap()
            .system_state
            .canister_metrics()
            .connection_metrics()
            .get()
            .clone()
    };
    // Returns the number of A's requests that B executed so far. B has no other inputs,
    // and A's requests are all inducted into B's input queue in the round in which
    // they are sent.
    let executed_requests = || {
        let pending_requests = env
            .get_latest_state()
            .canister_state(&b_id)
            .unwrap()
            .system_state
            .queues()
            .input_queues_message_count();
        NUM_REQUESTS - pending_requests
    };
    let expected_connection_metrics = |executed_requests: usize| {
        btreemap! {
            a_id => ConnectionMetrics {
                last_access_timestamp: env.get_time(),
                count: executed_requests as u64,
            },
        }
    };

    // Executes a round, in which A sends its requests and B executes some of them.
    let ingress_id = env.send_ingress(PrincipalId::new_anonymous(), a_id, "update", a_payload);
    let mut executed = executed_requests();
    assert!(
        0 < executed && executed < NUM_REQUESTS,
        "B should execute some, but not all requests in the first round, executed {executed}"
    );
    assert_eq!(
        connection_metrics(b_id),
        expected_connection_metrics(executed)
    );

    // The requests that survived the previous round are recorded in the round in which
    // they are executed.
    while executed < NUM_REQUESTS {
        env.tick();
        let executed_before = executed;
        executed = executed_requests();
        assert!(
            executed > executed_before,
            "B should execute some of the remaining requests in every round"
        );
        assert_eq!(
            connection_metrics(b_id),
            expected_connection_metrics(executed)
        );
    }
    let b_connection_metrics = connection_metrics(b_id);

    // The management canister deposited cycles to B.
    let result = env.await_ingress(ingress_id, 10);
    assert_eq!(result, Ok(WasmResult::Reply(b"deposited".to_vec())));

    // Neither A's request to the management canister, nor the management canister
    // depositing cycles to B were recorded.
    assert_eq!(connection_metrics(b_id), b_connection_metrics);
    assert_eq!(connection_metrics(a_id), BTreeMap::new());
}

/// A canister's call to the management canister of its own subnet is executed in
/// the round in which the call is made.
#[test]
fn management_call_is_executed_in_the_round_in_which_it_is_made() {
    let env = StateMachine::new();
    let caller = env
        .install_canister_with_cycles(
            UNIVERSAL_CANISTER_NO_HEARTBEAT_WASM.to_vec(),
            vec![],
            None,
            INITIAL_CYCLES_BALANCE,
        )
        .unwrap();
    let callee = env
        .install_canister_with_cycles(
            UNIVERSAL_CANISTER_NO_HEARTBEAT_WASM.to_vec(),
            vec![],
            Some(
                CanisterSettingsArgsBuilder::new()
                    .with_controllers(vec![caller.get()])
                    .build(),
            ),
            INITIAL_CYCLES_BALANCE,
        )
        .unwrap();
    let freeze_threshold = |canister_id: CanisterId| {
        env.get_latest_state()
            .canister_state(&canister_id)
            .unwrap()
            .system_state
            .freeze_threshold
    };
    assert_ne!(freeze_threshold(callee), NumSeconds::from(1_234_567));

    let update_settings = wasm()
        .call_simple(
            IC_00,
            Method::UpdateSettings,
            call_args()
                .other_side(
                    UpdateSettingsArgs::new(
                        callee,
                        CanisterSettingsArgsBuilder::new()
                            .with_freezing_threshold(1_234_567)
                            .build(),
                    )
                    .encode(),
                )
                .on_reply(wasm().reply_data(b"updated"))
                .on_reject(wasm().reject_message().reject()),
        )
        .build();
    let ingress_id = env.send_ingress(
        PrincipalId::new_anonymous(),
        caller,
        "update",
        update_settings,
    );

    // The round that executed the ingress message also updated the callee's settings.
    assert_eq!(freeze_threshold(callee), NumSeconds::from(1_234_567));
    assert!(matches!(
        env.ingress_status(&ingress_id),
        IngressStatus::Known {
            state: IngressState::Processing,
            ..
        }
    ));

    // The response is delivered in the next round.
    env.tick();
    assert!(matches!(
        env.ingress_status(&ingress_id),
        IngressStatus::Known {
            state: IngressState::Completed(WasmResult::Reply(reply)),
            ..
        } if reply == b"updated"
    ));
}

/// A canister's `raw_rand` call is answered at the start of the round after the
/// one in which the call is made.
#[test]
fn raw_rand_is_answered_at_the_start_of_the_next_round() {
    let env = StateMachine::new();
    let canister_id = env
        .install_canister_with_cycles(
            UNIVERSAL_CANISTER_NO_HEARTBEAT_WASM.to_vec(),
            vec![],
            None,
            INITIAL_CYCLES_BALANCE,
        )
        .unwrap();

    let raw_rand = wasm()
        .call_simple(
            IC_00,
            Method::RawRand,
            call_args()
                .other_side(EmptyBlob.encode())
                .on_reply(wasm().reply_data(b"answered"))
                .on_reject(wasm().reject_message().reject()),
        )
        .build();
    let ingress_id = env.send_ingress(
        PrincipalId::new_anonymous(),
        canister_id,
        "update",
        raw_rand,
    );

    // The round that executed the ingress message postponed the call.
    let state = env.get_latest_state();
    assert_eq!(
        state
            .metadata
            .subnet_call_context_manager
            .postponed_requests
            .len(),
        1
    );
    assert_eq!(state.subnet_queues().input_queues_message_count(), 0);

    // The next round answers it.
    env.tick();
    assert!(
        env.get_latest_state()
            .metadata
            .subnet_call_context_manager
            .postponed_requests
            .is_empty()
    );

    // The response is delivered in the round after.
    env.tick();
    assert!(matches!(
        env.ingress_status(&ingress_id),
        IngressStatus::Known {
            state: IngressState::Completed(WasmResult::Reply(reply)),
            ..
        } if reply == b"answered"
    ));
}

fn http_request_args(is_replicated: Option<bool>) -> CanisterHttpRequestArgs {
    CanisterHttpRequestArgs {
        url: "https://example.com".to_string(),
        max_response_bytes: Some(1_000),
        headers: BoundedHttpHeaders::new(vec![]),
        body: None,
        method: HttpMethod::GET,
        transform: None,
        is_replicated,
        pricing_version: None,
    }
}

/// The cycles attached to each outcall, more than any of them costs.
const OUTCALL_CYCLES: u128 = 100_000_000_000;

/// Non-replicated and flexible HTTP outcalls draw their nodes from the random
/// generator, so they are postponed to the start of the next round, like
/// `raw_rand`. A fully replicated outcall draws nothing and is handled in the
/// round in which it is made.
#[test]
fn outcalls_that_draw_nodes_are_handled_at_the_start_of_the_next_round() {
    let env = StateMachineBuilder::new()
        .with_subnet_type(SubnetType::Application)
        .build();
    let canister_id = env
        .install_canister_with_cycles(
            UNIVERSAL_CANISTER_NO_HEARTBEAT_WASM.to_vec(),
            vec![],
            None,
            INITIAL_CYCLES_BALANCE,
        )
        .unwrap();

    let flexible_args = FlexibleCanisterHttpRequestArgs {
        url: "https://example.com".to_string(),
        max_response_bytes: Some(1_000),
        headers: BoundedHttpHeaders::new(vec![]),
        body: None,
        method: HttpMethod::GET,
        transform: None,
        replication: Some(ReplicationCounts {
            total_requests: 1,
            min_responses: 1,
            max_responses: 1,
        }),
    };
    let outcalls = wasm()
        .call_with_cycles(
            IC_00,
            Method::HttpRequest,
            call_args().other_side(http_request_args(None).encode()),
            OUTCALL_CYCLES,
        )
        .call_with_cycles(
            IC_00,
            Method::HttpRequest,
            call_args().other_side(http_request_args(Some(false)).encode()),
            OUTCALL_CYCLES,
        )
        .call_with_cycles(
            IC_00,
            Method::FlexibleHttpRequest,
            call_args().other_side(flexible_args.encode()),
            OUTCALL_CYCLES,
        )
        .reply()
        .build();
    let replications = |env: &StateMachine| -> Vec<Replication> {
        env.get_latest_state()
            .metadata
            .subnet_call_context_manager
            .canister_http_request_contexts
            .values()
            .map(|context| context.replication.clone())
            .collect()
    };

    // The round that made the calls handled the fully replicated outcall and
    // postponed the other two.
    env.execute_ingress(canister_id, "update", outcalls)
        .unwrap();
    assert_eq!(replications(&env), vec![Replication::FullyReplicated]);
    assert_eq!(
        env.get_latest_state()
            .metadata
            .subnet_call_context_manager
            .postponed_http_request_count(),
        2
    );

    // The next round draws their nodes.
    env.tick();
    assert_matches!(
        replications(&env)[..],
        [
            Replication::FullyReplicated,
            Replication::NonReplicated(_),
            Replication::Flexible { ref committee, .. },
        ] if committee.len() == 1
    );
    assert!(
        env.get_latest_state()
            .metadata
            .subnet_call_context_manager
            .postponed_requests
            .is_empty()
    );
}

/// Postponed outcalls count toward the limit on outcalls in flight, so outcalls
/// are admitted in the order in which they are made.
#[test]
fn postponed_outcalls_count_toward_the_outcalls_in_flight() {
    let subnet_config = SubnetConfig::new(SubnetType::Application);
    let hypervisor_config = HypervisorConfig {
        max_canister_http_requests_in_flight: 2,
        ..HypervisorConfig::default()
    };
    let env = StateMachineBuilder::new()
        .with_config(Some(StateMachineConfig::new(
            subnet_config,
            hypervisor_config,
        )))
        .with_subnet_type(SubnetType::Application)
        .build();
    let canister_id = env
        .install_canister_with_cycles(
            UNIVERSAL_CANISTER_NO_HEARTBEAT_WASM.to_vec(),
            vec![],
            None,
            INITIAL_CYCLES_BALANCE,
        )
        .unwrap();

    // Two non-replicated outcalls, then a fully replicated one. The callbacks
    // record any reject message.
    let outcall = |is_replicated| {
        call_args()
            .other_side(http_request_args(is_replicated).encode())
            .on_reject(wasm().reject_message().append_to_global_data())
    };
    let outcalls = wasm()
        .call_with_cycles(
            IC_00,
            Method::HttpRequest,
            outcall(Some(false)),
            OUTCALL_CYCLES,
        )
        .call_with_cycles(
            IC_00,
            Method::HttpRequest,
            outcall(Some(false)),
            OUTCALL_CYCLES,
        )
        .call_with_cycles(IC_00, Method::HttpRequest, outcall(None), OUTCALL_CYCLES)
        .reply()
        .build();
    env.execute_ingress(canister_id, "update", outcalls)
        .unwrap();

    // The two postponed outcalls took both slots, so the fully replicated one was
    // rejected although no outcall context exists yet.
    let state = env.get_latest_state();
    let contexts = &state.metadata.subnet_call_context_manager;
    assert!(contexts.canister_http_request_contexts.is_empty());
    assert_eq!(contexts.postponed_http_request_count(), 2);

    env.tick();
    env.tick();
    assert_eq!(
        env.get_latest_state()
            .metadata
            .subnet_call_context_manager
            .canister_http_request_contexts
            .len(),
        2
    );
    let reject_messages = env
        .query(
            canister_id,
            "query",
            wasm().get_global_data().append_and_reply().build(),
        )
        .unwrap();
    assert_eq!(
        reject_messages,
        WasmResult::Reply(b"max number (2) of http requests in-flight reached.".to_vec())
    );
}
