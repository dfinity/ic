/* tag::catalog[]

Title:: Subnet Splitting Test

Goal::
Ensure that Subnet Splitting V2 works

Runbook::
. Deploy an IC with NNS and one Application subnet, with 8 nodes.
. Install some canisters on the Application subnet.
. Execute an NNS proposal to split the subnet.
. Wait until no stream on any subnet holds messages that were routed according to the routing
  table from before the split.
. Execute an NNS proposal to complete the canister migration, i.e. to remove the
  `canister_migrations` entries added by the split.

Success::
. Both subnets are functional after the split and the canisters are migrated.
. New canisters can be created on both subnets after the split, both before and after the canister
  migration is completed.
. The canisters remain available and keep exchanging messages without errors while the canister
  migration is completed.

end::catalog[] */

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use candid::CandidType;
use canister_test::{Canister, Runtime, Wasm};
use dfn_candid::candid;
use ic_agent::AgentError;
use ic_canister_client::Sender;
use ic_consensus_system_test_utils::{
    get_cup_from_node, rw_message::install_nns_with_customizations_and_check_progress,
};
use ic_nervous_system_common_test_keys::{TEST_NEURON_1_ID, TEST_NEURON_1_OWNER_KEYPAIR};
use ic_nns_common::types::NeuronId;
use ic_nns_constants::GOVERNANCE_CANISTER_ID;
use ic_nns_governance_api::{NnsFunction, ProposalStatus};
use ic_nns_test_utils::governance::submit_external_update_proposal;
use ic_registry_client_helpers::routing_table::RoutingTableRegistry;
use ic_registry_routing_table::{
    CANISTER_IDS_PER_SUBNET, CanisterIdRange, CanisterMigrations, canister_id_into_u64, difference,
};
use ic_registry_subnet_type::SubnetType;
use ic_system_test_driver::{
    canister_agent::HasCanisterAgentCapability,
    driver::{
        group::SystemTestGroup,
        ic::{InternetComputer, Subnet},
        test_env::TestEnv,
        test_env_api::{
            HasPublicApiUrl, HasRegistryVersion, HasTopologySnapshot, IcNodeContainer,
            IcNodeSnapshot, NnsCustomizations, SubnetSnapshot, get_dependency_path,
        },
    },
    nns::vote_and_execute_proposal,
    retry_with_msg_async, retry_with_msg_async_quiet, systest,
    util::{MetricsFetcher, create_agent, runtime_from_url},
};
use ic_types::{CanisterId, Height, NodeId, PrincipalId, RegistryVersion, SubnetId};
use rand::seq::IteratorRandom;
use registry_canister::{
    init::RegistryCanisterInitPayload,
    mutations::{
        complete_canister_migration::CompleteCanisterMigrationPayload,
        do_split_subnet::SplitSubnetPayload,
    },
};
use slog::info;
use xnet_test::{Metrics, StartArgs};

const DKG_INTERVAL: u64 = 99;
const INITIAL_SOURCE_SUBNET_NODES: usize = 8;

const ACCEPTABLE_SOURCE_DOWNTIME: Duration = Duration::from_secs(20);
const ACCEPTABLE_DEST_DOWNTIME: Duration = Duration::from_secs(35);

/// Number of counter canisters to install on the source subnet, before splitting it.
const COUNTER_CANISTERS_COUNT: usize = 13;
const FIRST_COUNTER_CANISTER_ID_TO_MIGRATE_OFFSET: usize = 3;
const LAST_COUNTER_CANISTER_ID_TO_MIGRATE_OFFSET: usize = 7;

/// Number of "chatting" canisters to install on the source subnet and on a third subnet, before
/// splitting the source subnet. All "chatting" canisters will send messages to each other.
const CHATTING_CANISTERS_ON_SOURCE_SUBNET_COUNT: usize = 10;
const CHATTING_CANISTERS_ON_THIRD_SUBNET_COUNT: usize = 3;
const FIRST_CHATTING_CANISTER_ID_TO_MIGRATE_OFFSET: usize = 3;
const LAST_CHATTING_CANISTER_ID_TO_MIGRATE_OFFSET: usize = 8;

/// The registry version that a replica's message routing currently uses.
const REGISTRY_VERSION_METRIC: &str = "mr_registry_version";
/// The number of messages in a replica's streams, by remote subnet, that are misrouted according
/// to the current routing table, i.e. that were routed according to an earlier routing table.
const MISROUTED_MESSAGES_METRIC: &str = "mr_stream_misrouted_messages";

/// How long no stream may hold misrouted messages before the canister migration is completed.
const NO_MISROUTED_MESSAGES_PERIOD: Duration = Duration::from_secs(30);
/// How long to wait until no stream holds misrouted messages for `NO_MISROUTED_MESSAGES_PERIOD`.
const CANISTER_MIGRATION_COMPLETABLE_TIMEOUT: Duration = Duration::from_secs(300);
/// How long to wait until all replicas use a new registry version.
const REGISTRY_VERSION_ADOPTION_TIMEOUT: Duration = Duration::from_secs(120);

fn main() -> Result<()> {
    SystemTestGroup::new()
        .with_setup(setup)
        .with_timeout_per_test(Duration::from_secs(30 * 60))
        .with_overall_timeout(Duration::from_secs(35 * 60))
        .add_test(systest!(subnet_splitting_test))
        // When the subnet splits, it is expected that some messages are invalidated because the
        // two new subnets are still connected through the same underlying p2p network.
        .remove_metrics_to_check("consensus_invalidated_artifacts")
        .remove_metrics_to_check("dkg_invalidated_artifacts")
        // The destination replicas are restarted after the split
        .update_orchestrator_metrics_to_check("orchestrator_processes_start_attempts_total", 2)
        .execute_from_args()
}

/// Setup an IC with
/// 1. one NNS subnet,
/// 2. one System subnet which will handle the initial DKG,
/// 3. one Application subnet with 8 nodes, which will be later split,
/// 4. one Verified Application subnet which will send xnet messages to canisters on the Application
///    subnet.
fn setup(env: TestEnv) {
    InternetComputer::new()
        .add_subnet(
            Subnet::fast_single_node(SubnetType::System)
                .with_dkg_interval_length(Height::from(DKG_INTERVAL)),
        )
        // the subnet which will handle the initial DKG
        .add_subnet(
            Subnet::fast_single_node(SubnetType::System)
                .with_dkg_interval_length(Height::from(DKG_INTERVAL)),
        )
        // the subnet which will be split
        .add_subnet(
            Subnet::new(SubnetType::Application)
                .with_dkg_interval_length(Height::from(DKG_INTERVAL))
                .add_nodes(INITIAL_SOURCE_SUBNET_NODES),
        )
        .add_subnet(
            Subnet::fast_single_node(SubnetType::VerifiedApplication)
                .with_dkg_interval_length(Height::from(DKG_INTERVAL)),
        )
        .setup_and_start(&env)
        .expect("failed to setup IC under test");

    // Subnet Splitting is still behind a feature flag in the Registry canister,
    // so it has to be turned on explicitly.
    install_nns_with_customizations_and_check_progress(
        env.topology_snapshot(),
        NnsCustomizations {
            registry_canister_init_payload: RegistryCanisterInitPayload {
                is_subnet_splitting_enabled: Some(true),
                ..Default::default()
            },
            ..Default::default()
        },
    );
}

fn subnet_splitting_test(env: TestEnv) {
    ic_system_test_driver::util::block_on(async {
        let test_params = prepare_canisters(&env).await;
        info!(
            env.logger(),
            "Sleeping for 10 seconds before splitting the subnet \
            so the canisters have some time to chit chat"
        );
        tokio::time::sleep(Duration::from_secs(10)).await;

        run_subnet_splitting_test(env.clone(), &test_params).await
    })
}

async fn prepare_canisters(env: &TestEnv) -> TestParams {
    let source_subnet_counting_canister_ids = install_counting_canisters(env).await;
    let (source_subnet_chatting_canister_ids, third_subnet_chatting_canister_ids) =
        install_chatting_canisters(env).await;

    TestParams::new(
        source_subnet_counting_canister_ids,
        source_subnet_chatting_canister_ids,
        third_subnet_chatting_canister_ids,
    )
}

async fn run_subnet_splitting_test(env: TestEnv, test_params: &TestParams) {
    info!(
        env.logger(),
        "Running subnet splittings test with parameters {test_params:?}"
    );

    let nns_subnet = get_nns_subnet(&env);
    let initial_dkg_subnet = get_initial_dkg_subnet(&env);
    let source_subnet = get_source_subnet(&env);
    let original_source_subnet_canister_ranges = source_subnet.subnet_canister_ranges();
    let nns_canister_ranges = nns_subnet.subnet_canister_ranges();
    let initial_dkg_canister_ranges = initial_dkg_subnet.subnet_canister_ranges();

    let mut source_subnet_nodes: Vec<_> = source_subnet.nodes().map(|node| node.node_id).collect();
    let destination_subnet_nodes: Vec<_> =
        source_subnet_nodes.split_off(INITIAL_SOURCE_SUBNET_NODES / 2);
    let nns_subnet_nodes: Vec<_> = nns_subnet.nodes().map(|node| node.node_id).collect();
    let initial_dkg_subnet_nodes: Vec<_> = initial_dkg_subnet
        .nodes()
        .map(|node| node.node_id)
        .collect();

    // Flag used to stop the concurrent calls probe (see below).
    let stop_calls_probe = AtomicBool::new(false);

    let split_and_complete_canister_migration = async {
        info!(env.logger(), "Proposing to split the source subnet.");
        let split_registry_version = submit_and_execute_proposal(
            &env,
            NnsFunction::SplitSubnet,
            SplitSubnetPayload {
                destination_canister_ranges: test_params.canister_migration_list.clone(),
                destination_node_ids: destination_subnet_nodes.clone(),
                source_subnet_id: source_subnet.subnet_id,
                initial_dkg_subnet_id: Some(initial_dkg_subnet.subnet_id),
            },
            "Split Subnet",
        )
        .await;

        info!(
            env.logger(),
            "Running checks to make sure the subnet was split correctly."
        );
        check_routing_table(
            &env,
            source_subnet.subnet_id,
            &original_source_subnet_canister_ranges,
            &nns_canister_ranges,
            &initial_dkg_canister_ranges,
            &test_params.canister_migration_list,
        );
        check_subnet_membership(
            &env,
            source_subnet.subnet_id,
            &source_subnet_nodes,
            &destination_subnet_nodes,
            &nns_subnet_nodes,
            &initial_dkg_subnet_nodes,
        )
        .await;
        check_counter_canisters(&env, source_subnet.subnet_id, test_params).await;
        check_canister_creation(&env, &test_params.canister_migration_list).await;

        // The split records the migrated canister ranges as migrating from the source to the
        // destination subnet.
        let migration_trace = vec![
            source_subnet.subnet_id,
            get_destination_subnet(&env).subnet_id,
        ];
        let canister_migrations_during_split = CanisterMigrations::try_from(
            test_params
                .canister_migration_list
                .iter()
                .map(|range| (*range, migration_trace.clone()))
                .collect::<BTreeMap<CanisterIdRange, Vec<SubnetId>>>(),
        )
        .expect("The migrated canister ranges should be well formed");
        check_canister_migrations(
            &env,
            split_registry_version,
            &canister_migrations_during_split,
        );

        wait_until_canister_migration_is_completable(&env, split_registry_version).await;

        // No reject responses are expected from here on.
        let reject_response_counts_before_completion =
            get_chatting_canister_reject_response_counts(&env, test_params).await;

        info!(
            env.logger(),
            "Proposing to complete the canister migration."
        );
        let completion_registry_version = submit_and_execute_proposal(
            &env,
            NnsFunction::CompleteCanisterMigration,
            CompleteCanisterMigrationPayload {
                canister_id_ranges: test_params.canister_migration_list.clone(),
                migration_trace,
            },
            "Complete Canister Migration",
        )
        .await;

        info!(
            env.logger(),
            "Running checks to make sure the canister migration was completed correctly."
        );
        check_canister_migrations(
            &env,
            completion_registry_version,
            &CanisterMigrations::default(),
        );
        // Make sure the remaining checks (and the calls probe) run against replicas that no
        // longer know about the canister migration.
        wait_until_all_replicas_use_registry_version(&env, completion_registry_version).await;
        check_routing_table(
            &env,
            source_subnet.subnet_id,
            &original_source_subnet_canister_ranges,
            &nns_canister_ranges,
            &initial_dkg_canister_ranges,
            &test_params.canister_migration_list,
        );
        check_counter_canisters(&env, source_subnet.subnet_id, test_params).await;
        check_canister_creation(&env, &test_params.canister_migration_list).await;

        // The split and the canister migration are done and all checks passed; stop the calls
        // probe just before the chatting canisters' metrics are measured and the canisters are
        // stopped.
        stop_calls_probe.store(true, Ordering::Relaxed);

        reject_response_counts_before_completion
    };

    // Continuously make calls to all the counter canisters for the entire duration of the split
    // and of the canister migration (starting before the split is proposed, stopping just before
    // measuring the chatting canisters' metrics), asserting that every single one of them
    // succeeds.
    let (reject_response_counts_before_completion, ()) = tokio::join!(
        split_and_complete_canister_migration,
        call_counter_canisters_until_stopped(
            &env,
            &test_params.source_subnet_counting_canister_ids,
            &test_params.destination_subnet_counting_canister_ids,
            &stop_calls_probe
        ),
    );

    check_chatting_canisters(&env, test_params, &reject_response_counts_before_completion).await;
}

/// Continuously makes calls to every counter canister — routing each call to whichever subnet
/// currently hosts the canister — until `stop` is set, asserting that every single call succeeds.
/// Transient failures (e.g. while the destination subnet is still catching up right after the
/// split, or while a node refreshes its cached NNS delegation) are retried.
///
/// Run concurrently with the split, this verifies that the counter canisters remain available
/// for the entire duration of the subnet split.
async fn call_counter_canisters_until_stopped(
    env: &TestEnv,
    source_counter_canister_ids: &[CanisterId],
    dest_counter_canister_ids: &[CanisterId],
    stop: &AtomicBool,
) {
    let counter_canister_ids: Vec<_> = source_counter_canister_ids
        .iter()
        .chain(dest_counter_canister_ids)
        .copied()
        .collect();
    let timeout = |canister_id| {
        if source_counter_canister_ids.contains(canister_id) {
            ACCEPTABLE_SOURCE_DOWNTIME
        } else if dest_counter_canister_ids.contains(canister_id) {
            ACCEPTABLE_DEST_DOWNTIME
        } else {
            unreachable!()
        }
    };
    futures::future::join_all(counter_canister_ids.iter().map(|canister_id| async move {
        while !stop.load(Ordering::Relaxed) {
            // The retry only checks its timeout after a failed attempt, so a slow but
            // eventually successful call (e.g. `call_and_wait` polling for a long time)
            // would go unnoticed. Enforce a hard bound on the whole downtime instead.
            tokio::time::timeout(
                timeout(canister_id),
                retry_with_msg_async_quiet!(
                    format!("Calling counter canister {canister_id} during the subnet split"),
                    &env.logger(),
                    timeout(canister_id),
                    Duration::from_secs(1),
                    || async {
                        // Re-resolve the host on every attempt: the migrated canisters move from
                        // the source to the destination subnet partway through the split.
                        let node = env
                            .topology_snapshot()
                            .subnets()
                            .find(|subnet| {
                                subnet
                                    .subnet_canister_ranges()
                                    .iter()
                                    .any(|range| range.contains(canister_id))
                            })
                            .expect("The counter canister is not hosted by any subnet")
                            .nodes()
                            .choose(&mut rand::rng())
                            .expect("The subnet has no nodes");

                        let agent = create_agent(node.get_public_url().as_str()).await?;
                        match futures::future::try_join(
                            agent.query(&canister_id.get().0, "read".to_string()).call(),
                            agent
                                .update(&canister_id.get().0, "read".to_string())
                                .call_and_wait(),
                        )
                        .await
                        {
                            Ok(_) => Ok(()),
                            Err(err @ AgentError::CertificateNotAuthorized())
                            | Err(err @ AgentError::CertificateVerificationFailed()) => {
                                // These errors could happen with an invalid/stale delegation.
                                // Replicas should be able to detect this and return a 503 instead
                                // of using the stale delegation. Panic to fail the test if this
                                // happens.
                                panic!("Canister {canister_id} returned a delegation error during \
                                        the subnet split: {err:?}"
                                )
                            }
                            Err(err @ AgentError::CertificateOutdated(_)) => {
                                // This error would be observed if the replica served a stale
                                // certificate. A subnet split should not influence this, but it is
                                // still unexpected, so panic to fail the test if it does happen.
                                panic!("Canister {canister_id} returned an outdated certificate during \
                                        the subnet split: {err:?}"
                                )
                            }
                            Err(err) => {
                                // Transient errors are expected during the subnet split, so we retry.
                                Err(err.into())
                            }
                        }
                    }
                ),
            )
            .await
            .unwrap_or_else(|_| {
                panic!(
                    "Counter canister {canister_id} was unavailable for more than {:?} during the subnet split",
                    timeout(canister_id)
                )
            })
            .expect("A call to a counter canister failed during the subnet split");

            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }))
    .await;
}

fn runtime_from_subnet(subnet: &SubnetSnapshot) -> Runtime {
    let node = subnet
        .nodes()
        .next()
        .expect("Every subnet has at least one node");

    runtime_from_url(node.get_public_url(), node.effective_canister_id())
}

#[derive(Default, Debug)]
struct TestParams {
    source_subnet_counting_canister_ids: Vec<CanisterId>,
    source_subnet_chatting_canister_ids: Vec<CanisterId>,
    destination_subnet_counting_canister_ids: Vec<CanisterId>,
    destination_subnet_chatting_canister_ids: Vec<CanisterId>,
    third_subnet_chatting_canister_ids: Vec<CanisterId>,
    canister_migration_list: Vec<CanisterIdRange>,
}

impl TestParams {
    fn new(
        mut original_source_subnet_counter_canister_ids: Vec<CanisterId>,
        mut original_source_subnet_chatting_canister_ids: Vec<CanisterId>,
        mut third_subnet_chatting_canister_ids: Vec<CanisterId>,
    ) -> Self {
        original_source_subnet_chatting_canister_ids.sort();
        original_source_subnet_counter_canister_ids.sort();
        third_subnet_chatting_canister_ids.sort();

        let counter_canister_range_to_migrate = CanisterIdRange {
            start: original_source_subnet_counter_canister_ids
                [FIRST_COUNTER_CANISTER_ID_TO_MIGRATE_OFFSET],
            end: original_source_subnet_counter_canister_ids
                [LAST_COUNTER_CANISTER_ID_TO_MIGRATE_OFFSET],
        };
        let chatting_canister_range_to_migrate = CanisterIdRange {
            start: original_source_subnet_chatting_canister_ids
                [FIRST_CHATTING_CANISTER_ID_TO_MIGRATE_OFFSET],
            end: original_source_subnet_chatting_canister_ids
                [LAST_CHATTING_CANISTER_ID_TO_MIGRATE_OFFSET],
        };

        let mut test_params = TestParams {
            third_subnet_chatting_canister_ids,
            canister_migration_list: vec![
                counter_canister_range_to_migrate,
                chatting_canister_range_to_migrate,
            ],
            ..Default::default()
        };

        test_params.canister_migration_list.sort();

        for canister_id in original_source_subnet_counter_canister_ids {
            if counter_canister_range_to_migrate.contains(&canister_id) {
                test_params
                    .destination_subnet_counting_canister_ids
                    .push(canister_id)
            } else {
                test_params
                    .source_subnet_counting_canister_ids
                    .push(canister_id)
            }
        }

        for canister_id in original_source_subnet_chatting_canister_ids {
            if chatting_canister_range_to_migrate.contains(&canister_id) {
                test_params
                    .destination_subnet_chatting_canister_ids
                    .push(canister_id)
            } else {
                test_params
                    .source_subnet_chatting_canister_ids
                    .push(canister_id)
            }
        }

        test_params
    }
}

async fn stop_chatting_canisters(
    env: &TestEnv,
    subnet: &SubnetSnapshot,
    canister_ids: &[CanisterId],
    subnet_type: &str,
) {
    info!(
        env.logger(),
        "Stopping all the chatting canisters on the {subnet_type} subnet",
    );
    futures::future::join_all(canister_ids.iter().map(|canister_id| async move {
        let runtime = runtime_from_subnet(subnet);
        info!(env.logger(), "Stopping canister {canister_id}");
        let canister = Canister::new(&runtime, *canister_id);
        // If the canister fails to stop, it's an indicator that something could have gone wrong.
        canister.stop().await.expect("The canister failed to stop");
    }))
    .await;
}

/// Returns the number of reject responses that each chatting canister has received so far.
async fn get_chatting_canister_reject_response_counts(
    env: &TestEnv,
    test_params: &TestParams,
) -> BTreeMap<CanisterId, usize> {
    let source_subnet = get_source_subnet(env);
    let destination_subnet = get_destination_subnet(env);
    let third_subnet = get_third_subnet(env);
    let canister_ids_by_subnet = [
        (
            &source_subnet,
            &test_params.source_subnet_chatting_canister_ids,
        ),
        (
            &destination_subnet,
            &test_params.destination_subnet_chatting_canister_ids,
        ),
        (
            &third_subnet,
            &test_params.third_subnet_chatting_canister_ids,
        ),
    ];

    futures::future::join_all(
        canister_ids_by_subnet
            .iter()
            .flat_map(|(subnet, canister_ids)| {
                canister_ids.iter().map(move |canister_id| async move {
                    let runtime = runtime_from_subnet(subnet);
                    let metrics: Metrics = Canister::new(&runtime, *canister_id)
                        .query_("metrics", candid, ())
                        .await
                        .expect("Failed to make a query call");
                    (*canister_id, metrics.reject_responses)
                })
            }),
    )
    .await
    .into_iter()
    .collect::<BTreeMap<CanisterId, usize>>()
}

async fn check_chatting_canisters_metrics(
    env: &TestEnv,
    subnet: &SubnetSnapshot,
    canister_ids: &[CanisterId],
    subnet_type: &str,
    reject_response_counts_before_completion: &BTreeMap<CanisterId, usize>,
) {
    info!(
        env.logger(),
        "Checking if any of the chatting canister metrics on the {subnet_type} subnet \
        returned an error"
    );
    let mut aggregated_metrics = Metrics::default();

    futures::future::join_all(canister_ids.iter().map(|canister_id| async move {
        let runtime = runtime_from_subnet(subnet);
        info!(
            env.logger(),
            "Instructing canister {canister_id} to stop chatting and collecting metrics"
        );
        let canister = Canister::new(&runtime, *canister_id);

        let metrics_before: Metrics = canister
            .query_("metrics", candid, ())
            .await
            .expect("Failed to make a query call");
        // Let it run for a bit longer, to make sure that calls are still being made.
        tokio::time::sleep(Duration::from_secs(10)).await;
        let _: String = canister
            .update_("stop", candid, ())
            .await
            .expect("Failed to make an update call");
        let metrics_after: Metrics = canister
            .query_("metrics", candid, ())
            .await
            .expect("Failed to make a query call");

        assert!(
            metrics_after.requests_sent() > metrics_before.requests_sent(),
            "The canister should be still sending requests to other canisters"
        );
        // Rejects are expected during the split (see below), but they can only happen between the
        // moment the other subnets adopt the splitting registry version and the splitting subnet
        // reaching the splitting block. The canister migration is only completed once no stream
        // holds messages routed according to the old routing table, so none are expected from
        // just before its completion on.
        assert_eq!(
            metrics_after.reject_responses, reject_response_counts_before_completion[canister_id],
            "Canister {canister_id} received some reject responses during or after the completion \
            of the canister migration: {}",
            metrics_after.log,
        );

        metrics_after
    }))
    .await
    .into_iter()
    .for_each(|metrics_after| aggregated_metrics.merge(&metrics_after));

    assert_eq!(
        aggregated_metrics.call_errors, 0,
        "Received some call_errors: {}",
        aggregated_metrics.log,
    );
    assert_eq!(
        aggregated_metrics.seq_errors, 0,
        "Received some seq_errors: {}",
        aggregated_metrics.log,
    );
    let reject_percentage = aggregated_metrics.reject_responses as f64
        / aggregated_metrics.calls_attempted as f64
        * 100.0;
    assert!(
        reject_percentage < 15.0,
        "The percentage of reject responses ({reject_percentage}%) is too high. \
        {} calls were attempted, {} failed with reject responses",
        aggregated_metrics.calls_attempted,
        aggregated_metrics.reject_responses
    );
}

async fn install_chatting_canisters(env: &TestEnv) -> (Vec<CanisterId>, Vec<CanisterId>) {
    info!(
        env.logger(),
        "Installing chatting canisters on the source subnet"
    );

    let source_subnet_runtime = runtime_from_subnet(&get_source_subnet(env));
    let third_subnet_runtime = runtime_from_subnet(&get_third_subnet(env));

    let install_canisters = |count: usize, runtime| async move {
        let wasm = Wasm::from_file(get_dependency_path(
            std::env::var("XNET_TEST_CANISTER_WASM_PATH")
                .expect("XNET_TEST_CANISTER_WASM_PATH not set"),
        ));

        futures::future::try_join_all(
            (0..count).map(|_| wasm.clone().install_(runtime, /*payload=*/ vec![])),
        )
        .await
        .expect("Failed to install the chatting canister")
    };

    let (source_subnet_canisters, third_subnet_canisters) = tokio::join!(
        install_canisters(
            CHATTING_CANISTERS_ON_SOURCE_SUBNET_COUNT,
            &source_subnet_runtime
        ),
        install_canisters(
            CHATTING_CANISTERS_ON_THIRD_SUBNET_COUNT,
            &third_subnet_runtime
        )
    );

    // Each canister will belong to a singleton, meaning that every canister will talk to every
    // other canister.
    let canister_groups: Vec<Vec<_>> = source_subnet_canisters
        .iter()
        .chain(&third_subnet_canisters)
        .map(|canister| vec![canister.canister_id().get().0])
        .collect();

    let canister_start_arguments = StartArgs {
        network_topology: canister_groups.clone(),
        canister_to_subnet_rate: 1,
        request_payload_size_bytes: 1,
        call_timeouts_seconds: vec![None],
        response_payload_size_bytes: 1,
    };

    futures::future::join_all(
        source_subnet_canisters
            .iter()
            .chain(&third_subnet_canisters)
            .map(|canister| async {
                let _: String = canister
                    .update_("start", candid, (canister_start_arguments.clone(),))
                    .await
                    .expect("Failed to start the chatting canister");
            }),
    )
    .await;

    info!(
        env.logger(),
        "Successfully installed {CHATTING_CANISTERS_ON_SOURCE_SUBNET_COUNT} chatting canisters on \
        the source and the third subnet, each"
    );

    (
        source_subnet_canisters
            .iter()
            .map(Canister::canister_id)
            .collect(),
        third_subnet_canisters
            .iter()
            .map(Canister::canister_id)
            .collect(),
    )
}

async fn install_counting_canisters(env: &TestEnv) -> Vec<CanisterId> {
    info!(
        env.logger(),
        "Installing counter canisters on the source subnet"
    );
    let source_node = get_source_subnet(env)
        .nodes()
        .next()
        .expect("There should be at least one node on the source subnet");

    let canister_ids = futures::future::try_join_all((0..COUNTER_CANISTERS_COUNT).map(|_| async {
        source_node
            .canister_installer_from_env("COUNTER_CANISTER_WAT_PATH")
            .install()
            .await
            .map(|canister_id| CanisterId::unchecked_from_principal(PrincipalId(canister_id)))
    }))
    .await
    .expect("Failed to install counter canisters");

    let agent = source_node.build_canister_agent().await;
    for canister_id in &canister_ids {
        retry_with_msg_async!(
            format!("Making an update call to the counter canister with id {canister_id}"),
            &env.logger(),
            Duration::from_secs(120),
            Duration::from_secs(5),
            || async {
                agent
                    .get()
                    .update(&canister_id.get().0, "write".to_string())
                    .call_and_wait()
                    .await
                    .context("Failed to make the update call")
            }
        )
        .await
        .expect("Failed to make the update call after multiple retries");
    }

    info!(
        env.logger(),
        "Successfully installed {COUNTER_CANISTERS_COUNT} counter canisters on the source subnet"
    );
    canister_ids
}

/// First collects metrics from all the canister and checks that there are no reported errors in
/// them, and then stops the canisters. Stopping a canister would fail if there is still an open
/// call context.
async fn check_chatting_canisters(
    env: &TestEnv,
    test_params: &TestParams,
    reject_response_counts_before_completion: &BTreeMap<CanisterId, usize>,
) {
    let source_subnet = get_source_subnet(env);
    let destination_subnet = get_destination_subnet(env);
    let third_subnet = get_third_subnet(env);

    tokio::join!(
        check_chatting_canisters_metrics(
            env,
            &third_subnet,
            &test_params.third_subnet_chatting_canister_ids,
            "third",
            reject_response_counts_before_completion,
        ),
        check_chatting_canisters_metrics(
            env,
            &source_subnet,
            &test_params.source_subnet_chatting_canister_ids,
            "source",
            reject_response_counts_before_completion,
        ),
        check_chatting_canisters_metrics(
            env,
            &destination_subnet,
            &test_params.destination_subnet_chatting_canister_ids,
            "destination",
            reject_response_counts_before_completion,
        )
    );

    tokio::join!(
        stop_chatting_canisters(
            env,
            &third_subnet,
            &test_params.third_subnet_chatting_canister_ids,
            "third",
        ),
        stop_chatting_canisters(
            env,
            &source_subnet,
            &test_params.source_subnet_chatting_canister_ids,
            "source",
        ),
        stop_chatting_canisters(
            env,
            &destination_subnet,
            &test_params.destination_subnet_chatting_canister_ids,
            "destination",
        )
    );
}

async fn check_counter_canisters(
    env: &TestEnv,
    source_subnet_id: SubnetId,
    test_params: &TestParams,
) {
    info!(
        env.logger(),
        "Checking that we can make calls to the canisters if and only if \
        they are on the correct subnets"
    );

    for canister_id in test_params
        .source_subnet_counting_canister_ids
        .iter()
        .chain(&test_params.destination_subnet_counting_canister_ids)
    {
        for subnet in env.topology_snapshot().subnets() {
            let should_the_subnet_host_the_canister = match subnet.subnet_type() {
                SubnetType::System | SubnetType::VerifiedApplication => false,
                // Source subnet
                SubnetType::Application if subnet.subnet_id == source_subnet_id => test_params
                    .source_subnet_counting_canister_ids
                    .contains(canister_id),
                // Destination subnet
                SubnetType::Application => test_params
                    .destination_subnet_counting_canister_ids
                    .contains(canister_id),
                SubnetType::CloudEngine => {
                    unreachable!()
                }
            };

            for node in subnet.nodes() {
                let response = node
                    .build_canister_agent()
                    .await
                    .get()
                    .query(&canister_id.get().0, "read".to_string())
                    .call()
                    .await
                    .map(|response| u32::from_le_bytes(response.as_slice().try_into().unwrap()));

                match (should_the_subnet_host_the_canister, response) {
                    (true, Ok(counter)) => assert_eq!(
                        counter, 1,
                        "The counter value should not have changed during subnet splitting"
                    ),
                    (true, Err(err)) => panic!(
                        "The subnet should host the canister with id {canister_id} and so \
                        the request should succeed: {err}"
                    ),
                    (false, Err(_)) => {
                        // Good, it should have failed!
                    }
                    (false, Ok(_)) => {
                        panic!(
                            "The subnet should no longer host the canister with \
                            id {canister_id}, so the request should fail",
                        )
                    }
                };
            }

            if should_the_subnet_host_the_canister {
                info!(
                    env.logger(),
                    "Verified that the canister {canister_id} is on subnet {} of type {:?}",
                    subnet.subnet_id,
                    subnet.subnet_type()
                )
            } else {
                info!(
                    env.logger(),
                    "Verified that the canister {canister_id} is NOT on subnet {} of type {:?}",
                    subnet.subnet_id,
                    subnet.subnet_type()
                )
            }
        }
    }
}

/// Checks that a new canister can be created on each of the source and destination subnets, and
/// that it is then hosted by the subnet that created it.
async fn check_canister_creation(env: &TestEnv, migrated_canister_ranges: &[CanisterIdRange]) {
    let source_subnet = get_source_subnet(env);
    let destination_subnet = get_destination_subnet(env);

    tokio::join!(
        create_canister_and_check_it_is_hosted(
            env,
            &source_subnet,
            "source",
            migrated_canister_ranges
        ),
        create_canister_and_check_it_is_hosted(
            env,
            &destination_subnet,
            "destination",
            migrated_canister_ranges
        ),
    );
}

/// Creates a counter canister on `subnet` and checks that
/// 1. its canister id is assigned to `subnet` by the routing table,
/// 2. its canister id is not one of the migrated ones,
/// 3. it executes update calls and answers queries on `subnet`.
async fn create_canister_and_check_it_is_hosted(
    env: &TestEnv,
    subnet: &SubnetSnapshot,
    subnet_type: &str,
    migrated_canister_ranges: &[CanisterIdRange],
) {
    let node = subnet
        .nodes()
        .next()
        .expect("Every subnet has at least one node");

    // A failed attempt may leave behind a canister without code, which is harmless.
    let canister_id = retry_with_msg_async!(
        format!("Creating a counter canister on the {subnet_type} subnet"),
        &env.logger(),
        Duration::from_secs(60),
        Duration::from_secs(5),
        || async {
            node.canister_installer_from_env("COUNTER_CANISTER_WAT_PATH")
                .install()
                .await
                .map(|canister_id| CanisterId::unchecked_from_principal(PrincipalId(canister_id)))
        }
    )
    .await
    .unwrap_or_else(|err| {
        panic!("Failed to create a canister on the {subnet_type} subnet: {err:#}")
    });
    info!(
        env.logger(),
        "Created canister {canister_id} on the {subnet_type} subnet {}", subnet.subnet_id
    );

    assert!(
        subnet
            .subnet_canister_ranges()
            .iter()
            .any(|range| range.contains(&canister_id)),
        "Canister {canister_id}, created on the {subnet_type} subnet {}, is not assigned to it \
        by the routing table",
        subnet.subnet_id
    );
    assert!(
        !migrated_canister_ranges
            .iter()
            .any(|range| range.contains(&canister_id)),
        "Canister {canister_id}, created on the {subnet_type} subnet {}, has a migrated canister \
        id: {migrated_canister_ranges:?}",
        subnet.subnet_id
    );

    let agent = node.build_canister_agent().await;
    agent
        .get()
        .update(&canister_id.get().0, "write".to_string())
        .call_and_wait()
        .await
        .unwrap_or_else(|err| {
            panic!(
                "Failed to make an update call to canister {canister_id} on the {subnet_type} \
                subnet: {err}"
            )
        });
    let counter = agent
        .get()
        .query(&canister_id.get().0, "read".to_string())
        .call()
        .await
        .map(|response| u32::from_le_bytes(response.as_slice().try_into().unwrap()))
        .unwrap_or_else(|err| {
            panic!(
                "Failed to make a query call to canister {canister_id} on the {subnet_type} \
                subnet: {err}"
            )
        });
    assert_eq!(
        counter, 1,
        "The counter of the canister {canister_id} on the {subnet_type} subnet should have been \
        incremented exactly once"
    );

    info!(
        env.logger(),
        "Verified that the new canister {canister_id} is hosted by the {subnet_type} subnet {}",
        subnet.subnet_id
    );
}

/// Checks that the nodes are assigned to the correct subnets both according to the registry and to
/// the replicas themselves.
async fn check_subnet_membership(
    env: &TestEnv,
    source_subnet_id: SubnetId,
    source_subnet_nodes: &[NodeId],
    destination_subnet_nodes: &[NodeId],
    nns_subnet_nodes: &[NodeId],
    initial_dkg_subnet_nodes: &[NodeId],
) {
    let topology = env.topology_snapshot();

    info!(
        env.logger(),
        "Checking if all nodes are on their respective subnets according to the registry..."
    );
    for subnet in topology.subnets() {
        let nodes: Vec<_> = subnet.nodes().map(|node| node.node_id).collect();

        match subnet.subnet_type() {
            SubnetType::System if subnet.subnet_id == topology.root_subnet_id() => {
                assert_eq!(
                    nodes, nns_subnet_nodes,
                    "The NNS subnet membership shouldn't change"
                );
            }
            SubnetType::System => {
                assert_eq!(
                    nodes, initial_dkg_subnet_nodes,
                    "The initial DKG subnet membership shouldn't change"
                );
            }
            SubnetType::Application if subnet.subnet_id == source_subnet_id => {
                assert_eq!(
                    nodes, source_subnet_nodes,
                    "Only some of the source subnet's nodes should stay on the subnet"
                );
            }
            SubnetType::Application => {
                assert_eq!(
                    nodes, destination_subnet_nodes,
                    "Some of the source subnet's nodes should move to the destination subnet"
                );
            }
            SubnetType::VerifiedApplication => {
                assert_eq!(
                    nodes.len(),
                    1,
                    "There should be exactly one node on the third subnet"
                );
            }
            SubnetType::CloudEngine => {
                unreachable!()
            }
        }
    }
    info!(
        env.logger(),
        "All nodes are on their respective subnets according to the registry!"
    );

    info!(
        env.logger(),
        "Checking if replicas believe they are on the correct subnets..."
    );
    for subnet in topology.subnets() {
        match subnet.subnet_type() {
            SubnetType::System if subnet.subnet_id == topology.root_subnet_id() => {
                info!(env.logger(), "Checking the NNS subnet");
            }
            SubnetType::System => {
                info!(env.logger(), "Checking the initial DKG subnet");
            }
            SubnetType::Application if subnet.subnet_id == source_subnet_id => {
                info!(env.logger(), "Checking the source subnet");
            }
            SubnetType::Application => {
                info!(env.logger(), "Checking the destination subnet");
            }
            SubnetType::VerifiedApplication => {
                info!(env.logger(), "Checking the other app subnet");
            }
            SubnetType::CloudEngine => {
                unreachable!()
            }
        }

        for node in subnet.nodes() {
            info!(
                env.logger(),
                "Waiting until node {} is on {}", node.node_id, subnet.subnet_id
            );
            wait_for_cup_with_subnet_id(
                env,
                &node,
                subnet.subnet_id,
                topology.get_registry_version(),
            )
            .await;
            info!(
                env.logger(),
                "Node {} is on {}", node.node_id, subnet.subnet_id
            );
        }
    }
    info!(
        env.logger(),
        "Replicas believe they are on the correct subnets!"
    );
}

/// Reads the routing table from the registry and checks that:
/// 1. The NNS and Third subnets' routing tables remain unchanged,
/// 2. The source subnet no longer has the migrated canister ids assigned to it, and has a fresh
///    canister id range assigned to it.
/// 3. The destination subnet has the migrated canister ids and a fresh canister id range assigned
///    to it.
fn check_routing_table(
    env: &TestEnv,
    source_subnet_id: SubnetId,
    original_source_canister_ranges: &[CanisterIdRange],
    original_nns_canister_ranges: &[CanisterIdRange],
    original_initial_dkg_canister_ranges: &[CanisterIdRange],
    migrated_canister_ranges: &[CanisterIdRange],
) {
    info!(
        env.logger(),
        "Making sure the routing table has been updated correctly..."
    );
    let _source_subnet_first_canister_id =
        canister_id_into_u64(original_source_canister_ranges[0].start);
    let source_subnet_last_canister_id =
        canister_id_into_u64(original_source_canister_ranges[0].end);

    for subnet in env.topology_snapshot().subnets() {
        match subnet.subnet_type() {
            // NNS subnet
            SubnetType::System if subnet.subnet_id == env.topology_snapshot().root_subnet_id() => {
                assert_eq!(
                    subnet.subnet_canister_ranges(),
                    original_nns_canister_ranges,
                    "The NNS subnet canister id assignment shouldn't change"
                );
            }
            // Initial DKG subnet
            SubnetType::System => {
                assert_eq!(
                    subnet.subnet_canister_ranges(),
                    original_initial_dkg_canister_ranges,
                    "The initial DKG subnet canister id assignment shouldn't change"
                );
            }
            // Source subnet
            SubnetType::Application if subnet.subnet_id == source_subnet_id => {
                let new_canister_ranges = subnet.subnet_canister_ranges();
                info!(
                    env.logger(),
                    "New source subnet canister ranges: {:?}", new_canister_ranges
                );

                let mut expected_canister_ranges: Vec<CanisterIdRange> = difference(
                    original_source_canister_ranges.iter(),
                    migrated_canister_ranges.iter(),
                )
                .unwrap()
                .iter()
                .copied()
                .collect();

                // NOTE: this assumes that the source subnet was created before the third
                // (i.e. the verified application) subnet. The source subnet's fresh range is
                // assigned right after the destination subnet's one.
                expected_canister_ranges.push(CanisterIdRange {
                    start: CanisterId::from(
                        source_subnet_last_canister_id + 2 * CANISTER_IDS_PER_SUBNET + 1,
                    ),
                    end: CanisterId::from(
                        source_subnet_last_canister_id + 3 * CANISTER_IDS_PER_SUBNET,
                    ),
                });
                assert_eq!(
                    new_canister_ranges, expected_canister_ranges,
                    "The source subnet should have some of the canister ranges removed and a \
                    fresh canister range added"
                );
            }
            // Destination subnet
            SubnetType::Application => {
                let mut new_canister_ranges = subnet.subnet_canister_ranges();
                let mut expected_canister_ranges = migrated_canister_ranges.to_vec();

                new_canister_ranges.sort();
                expected_canister_ranges.sort();

                info!(
                    env.logger(),
                    "New destination subnet canister ranges: {:?}", new_canister_ranges
                );

                // NOTE: this assumes that the source subnet was created before the third
                // (i.e. the verified application) subnet.
                expected_canister_ranges.push(CanisterIdRange {
                    start: CanisterId::from(
                        source_subnet_last_canister_id + CANISTER_IDS_PER_SUBNET + 1,
                    ),
                    end: CanisterId::from(
                        source_subnet_last_canister_id + 2 * CANISTER_IDS_PER_SUBNET,
                    ),
                });
                assert_eq!(
                    new_canister_ranges, expected_canister_ranges,
                    "The destination subnet should have some of the source subnet's canister ids \
                    assigned to it"
                );
            }
            SubnetType::VerifiedApplication => {
                assert_eq!(
                    subnet.subnet_canister_ranges(),
                    vec![CanisterIdRange {
                        start: CanisterId::from(source_subnet_last_canister_id + 1,),
                        end: CanisterId::from(
                            source_subnet_last_canister_id + CANISTER_IDS_PER_SUBNET,
                        ),
                    }],
                    "The third subnet canister id assignment shouldn't change"
                );
            }
            SubnetType::CloudEngine => {
                unreachable!()
            }
        }
    }

    info!(env.logger(), "Routing table has been updated correctly!");
}

async fn wait_for_cup_with_subnet_id(
    env: &TestEnv,
    node: &IcNodeSnapshot,
    subnet_id: SubnetId,
    minimum_registry_version: RegistryVersion,
) {
    retry_with_msg_async!(
        format!(
            "Waiting until node {} recognizes it's on {subnet_id}",
            node.node_id
        ),
        &env.logger(),
        Duration::from_secs(300),
        Duration::from_secs(5),
        || async {
            match get_cup_from_node(node, &env.logger()).await {
                Ok(cup) if cup.content.registry_version() < minimum_registry_version => {
                    bail!(
                        "The downloaded CUP still has an old registry version: {}. \
                        The minimum expected registry version: {minimum_registry_version}",
                        cup.content.registry_version()
                    )
                }
                Ok(cup)
                    if cup.signature.signer.target_subnet.is_local()
                        && cup.signature.signer.dealer_subnet == subnet_id =>
                {
                    Ok(())
                }
                Ok(cup) => {
                    bail!(
                        "The downloaded CUP doesn't have the expected subnet id. \
                        {} vs expected {}",
                        cup.signature.signer.dealer_subnet,
                        subnet_id,
                    )
                }
                Err(err) => {
                    bail!("Failed to fetch the CUP: {err:#}")
                }
            }
        }
    )
    .await
    .expect("Timed out while waiting for the node to be on the correct subnet")
}

fn get_source_subnet(env: &TestEnv) -> SubnetSnapshot {
    env.topology_snapshot()
        .subnets()
        .find(|subnet| subnet.subnet_type() == SubnetType::Application)
        .expect("There should be at least one subnet for every subnet type")
}

/// Should be called only after the subnet was split, otherwise it will panic.
fn get_destination_subnet(env: &TestEnv) -> SubnetSnapshot {
    let mut subnet_it = env
        .topology_snapshot()
        .subnets()
        .filter(|subnet| subnet.subnet_type() == SubnetType::Application);

    subnet_it.next(); // source subnet
    subnet_it
        .next()
        .expect("After the split there should be two application subnets")
}

fn get_third_subnet(env: &TestEnv) -> SubnetSnapshot {
    env.topology_snapshot()
        .subnets()
        .find(|subnet| subnet.subnet_type() == SubnetType::VerifiedApplication)
        .expect("There should be at least one subnet for every subnet type")
}

fn get_nns_subnet(env: &TestEnv) -> SubnetSnapshot {
    env.topology_snapshot().root_subnet()
}

fn get_initial_dkg_subnet(env: &TestEnv) -> SubnetSnapshot {
    let topology = env.topology_snapshot();
    topology
        .subnets()
        .find(|subnet| {
            subnet.subnet_type() == SubnetType::System
                && subnet.subnet_id != topology.root_subnet_id()
        })
        .expect("There should be at least one subnet for every subnet type")
}

/// Submits an NNS proposal to execute `nns_function` with `payload`, makes sure that it is adopted
/// and executed, and waits until the test's view of the registry includes the resulting registry
/// changes. Returns a registry version at which all those changes are applied.
async fn submit_and_execute_proposal(
    env: &TestEnv,
    nns_function: NnsFunction,
    payload: impl CandidType,
    title: &str,
) -> RegistryVersion {
    let topology = env.topology_snapshot();
    let nns_runtime = runtime_from_subnet(&get_nns_subnet(env));
    let governance = Canister::new(&nns_runtime, GOVERNANCE_CANISTER_ID);

    let proposal_id = submit_external_update_proposal(
        &governance,
        Sender::from_keypair(&TEST_NEURON_1_OWNER_KEYPAIR),
        NeuronId(TEST_NEURON_1_ID),
        nns_function,
        payload,
        format!("[SYSTEM TEST] {title} Title"),
        format!("[SYSTEM TEST] {title} Summary"),
    )
    .await;

    let proposal_result = vote_and_execute_proposal(&governance, proposal_id).await;
    assert_eq!(
        proposal_result.status,
        ProposalStatus::Executed as i32,
        "The proposal to {title} was not executed: {proposal_result:?}"
    );

    topology
        .block_for_newer_registry_version()
        .await
        .expect("The registry version did not increase after the proposal was executed")
        .get_registry_version()
}

/// Checks that the canister migrations in the registry at `registry_version` equal
/// `expected_canister_migrations`. A missing record counts as one without any entries.
fn check_canister_migrations(
    env: &TestEnv,
    registry_version: RegistryVersion,
    expected_canister_migrations: &CanisterMigrations,
) {
    info!(
        env.logger(),
        "Checking that the canister migrations at registry version {registry_version} are \
        {expected_canister_migrations:?}"
    );
    let canister_migrations = env
        .get_registry()
        .expect("Failed to open the local registry")
        .get_canister_migrations(registry_version)
        .expect("Failed to read the canister migrations from the local registry")
        .unwrap_or_default();

    assert_eq!(
        &canister_migrations, expected_canister_migrations,
        "The canister migrations in the registry are not as expected"
    );
}

/// Waits until it is safe to complete the canister migration started by the split, i.e. until
/// 1. every replica uses (at least) `split_registry_version`, and
/// 2. no stream on any replica holds misrouted messages,
///
/// and both have held for `NO_MISROUTED_MESSAGES_PERIOD` without interruption.
async fn wait_until_canister_migration_is_completable(
    env: &TestEnv,
    split_registry_version: RegistryVersion,
) {
    let (metrics_fetcher, replica_count) = new_metrics_fetcher_for_all_replicas(
        env,
        vec![
            REGISTRY_VERSION_METRIC.to_string(),
            MISROUTED_MESSAGES_METRIC.to_string(),
        ],
    );

    retry_with_msg_async!(
        format!(
            "Waiting until all replicas use registry version {split_registry_version} and no \
            stream holds misrouted messages for {NO_MISROUTED_MESSAGES_PERIOD:?}"
        ),
        &env.logger(),
        CANISTER_MIGRATION_COMPLETABLE_TIMEOUT,
        Duration::from_secs(5),
        || async {
            let period_start = Instant::now();
            let mut is_misrouted_messages_metric_reported = false;
            while period_start.elapsed() < NO_MISROUTED_MESSAGES_PERIOD {
                let metrics = metrics_fetcher
                    .fetch::<u64>()
                    .await
                    .context("Failed to fetch the replicas' metrics")?;
                check_all_replicas_use_registry_version(
                    &metrics,
                    replica_count,
                    split_registry_version,
                )?;

                let misrouted_message_counts: BTreeMap<&String, &Vec<u64>> = metrics
                    .iter()
                    .filter(|(name, _)| name.starts_with(MISROUTED_MESSAGES_METRIC))
                    .collect();
                is_misrouted_messages_metric_reported |= !misrouted_message_counts.is_empty();
                let streams_with_misrouted_messages: BTreeMap<&String, &Vec<u64>> =
                    misrouted_message_counts
                        .into_iter()
                        .filter(|(_, counts)| counts.iter().any(|count| *count > 0))
                        .collect();
                if !streams_with_misrouted_messages.is_empty() {
                    bail!(
                        "Some streams still hold misrouted messages: \
                        {streams_with_misrouted_messages:?}"
                    );
                }

                tokio::time::sleep(Duration::from_secs(2)).await;
            }

            // Otherwise the absence of misrouted messages would be vacuous.
            if !is_misrouted_messages_metric_reported {
                bail!("No replica reported {MISROUTED_MESSAGES_METRIC}");
            }
            Ok(())
        }
    )
    .await
    .expect("Timed out while waiting until the canister migration can be completed");
}

/// Waits until every replica uses (at least) `registry_version`.
async fn wait_until_all_replicas_use_registry_version(
    env: &TestEnv,
    registry_version: RegistryVersion,
) {
    let (metrics_fetcher, replica_count) =
        new_metrics_fetcher_for_all_replicas(env, vec![REGISTRY_VERSION_METRIC.to_string()]);

    retry_with_msg_async!(
        format!("Waiting until all replicas use registry version {registry_version}"),
        &env.logger(),
        REGISTRY_VERSION_ADOPTION_TIMEOUT,
        Duration::from_secs(2),
        || async {
            let metrics = metrics_fetcher
                .fetch::<u64>()
                .await
                .context("Failed to fetch the replicas' metrics")?;
            check_all_replicas_use_registry_version(&metrics, replica_count, registry_version)
        }
    )
    .await
    .expect("Timed out while waiting until all replicas use the registry version");
}

/// Returns a [`MetricsFetcher`] for `metric_names` on every replica of every subnet, along with
/// the number of those replicas.
fn new_metrics_fetcher_for_all_replicas(
    env: &TestEnv,
    metric_names: Vec<String>,
) -> (MetricsFetcher, usize) {
    let replicas: Vec<IcNodeSnapshot> = env
        .topology_snapshot()
        .subnets()
        .flat_map(|subnet| subnet.nodes())
        .collect();
    let replica_count = replicas.len();

    (
        MetricsFetcher::new(replicas.into_iter(), metric_names),
        replica_count,
    )
}

/// Fails unless all `replica_count` replicas report (via `REGISTRY_VERSION_METRIC` in `metrics`)
/// that they use (at least) `registry_version`.
fn check_all_replicas_use_registry_version(
    metrics: &BTreeMap<String, Vec<u64>>,
    replica_count: usize,
    registry_version: RegistryVersion,
) -> Result<()> {
    let registry_versions: &[u64] = metrics
        .get(REGISTRY_VERSION_METRIC)
        .map(Vec::as_slice)
        .unwrap_or_default();

    if registry_versions.len() != replica_count {
        bail!(
            "{} out of {replica_count} replicas reported the registry version they use",
            registry_versions.len()
        );
    }
    if registry_versions
        .iter()
        .any(|version| *version < registry_version.get())
    {
        bail!(
            "Not all replicas use registry version {registry_version} yet: {registry_versions:?}"
        );
    }

    Ok(())
}
