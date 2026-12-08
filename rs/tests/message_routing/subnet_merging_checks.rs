use anyhow::ensure;
use canister_test::Canister;
use dfn_candid::candid_one;
use ic_canister_client_sender::Sender;
use ic_nervous_system_common_test_keys::{
    TEST_NEURON_1_ID, TEST_NEURON_2_OWNER_KEYPAIR, TEST_NEURON_2_OWNER_PRINCIPAL,
};
use ic_nns_common::types::ProposalId;
use ic_nns_governance_api::{
    ManageNeuronCommandRequest, ManageNeuronRequest, ManageNeuronResponse, Neuron, ProposalStatus,
    Vote,
    manage_neuron::{NeuronIdOrSubaccount, RegisterVote},
    neuron::DissolveState,
};
use ic_nns_test_utils::governance::{get_pending_proposals, wait_for_final_state};
use ic_recovery::{IC_CHECKPOINTS_PATH, IC_DATA_PATH};
use ic_subnet_merging::metrics_helper::{fetch_available_metrics, replica_values};
use ic_subnet_merging::subnet_merging::StepType;
use ic_system_test_driver::driver::test_env_api::{
    HasRegistryVersion, IcNodeSnapshot, RETRY_BACKOFF, SshSession, TopologySnapshot,
};
use ic_system_test_driver::retry_with_msg_async;
use ic_types::SubnetId;
use slog::{Logger, info};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const REPLICA_RESTART_TIMEOUT: Duration = Duration::from_secs(300);
const METRIC_MAX_RESIDENT_HEIGHT: &str = "state_manager_max_resident_height";

/// The id of the neuron returned by [voter_neuron].
const VOTER_NEURON_ID: u64 = 0x0005_abe7_0001;

/// The stake of the neuron returned by [voter_neuron]: far more than the
/// stakes of the test neurons together, so that it holds most of the voting
/// power.
const VOTER_NEURON_STAKE_E8S: u64 = 1_000 * 100_000_000;

/// The dissolve delay of the neuron returned by [voter_neuron], long enough
/// for the neuron to vote.
const VOTER_NEURON_DISSOLVE_DELAY: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// A neuron, controlled by the owner of `TEST_NEURON_2`, that holds most of
/// the voting power. Install it with the NNS.
///
/// The tool submits its proposals with `TEST_NEURON_1` in test mode, which
/// adopts them right away unless another neuron holds most of the voting
/// power. With this neuron installed, they stay open until it votes for them
/// (see [vote_for_oldest_open_proposal]), so that the tests adopt each at the
/// `VoteFor...` step of the tool for it, as an operator would vote for it then.
pub(crate) fn voter_neuron() -> Neuron {
    let now_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is before the Unix epoch")
        .as_secs();
    Neuron {
        id: Some(ic_nns_common::pb::v1::NeuronId {
            id: VOTER_NEURON_ID,
        }),
        controller: Some(*TEST_NEURON_2_OWNER_PRINCIPAL),
        // A subaccount of its own: governance refuses two neurons with the same
        // subaccount, and the test neurons, installed with the NNS too, hold
        // theirs already.
        account: [0x5a; 32].to_vec(),
        dissolve_state: Some(DissolveState::DissolveDelaySeconds(
            VOTER_NEURON_DISSOLVE_DELAY.as_secs(),
        )),
        cached_neuron_stake_e8s: VOTER_NEURON_STAKE_E8S,
        created_timestamp_seconds: now_seconds,
        aging_since_timestamp_seconds: now_seconds,
        voting_power_refreshed_timestamp_seconds: Some(now_seconds),
        ..Default::default()
    }
}

/// The steps of the tool that remind to vote for one of its proposals, at each
/// of which the tests call [vote_for_oldest_open_proposal].
pub(crate) const VOTE_STEPS: [StepType; 7] = [
    StepType::VoteForCoolDownSourceSubnet,
    StepType::VoteForHaltSourceSubnetAtCupHeight,
    StepType::VoteForHaltDestinationSubnetAtCupHeight,
    StepType::VoteForMergeSubnets,
    StepType::VoteForCupForDestinationSubnet,
    StepType::VoteForUnhaltDestinationSubnet,
    StepType::VoteForDeleteSourceSubnet,
];

/// Votes with [voter_neuron] for the oldest open proposal of `TEST_NEURON_1`,
/// i.e. of the tool, and waits until it is executed. Call it at each
/// `VoteFor...` step of the tool: the tool has these steps in the order in which
/// it submits the proposals, so the oldest open one is the one to vote for.
pub(crate) async fn vote_for_oldest_open_proposal(logger: &Logger, governance: &Canister<'_>) {
    let proposal_id = get_pending_proposals(governance)
        .await
        .into_iter()
        .filter(|proposal| {
            proposal.proposer.map(|neuron_id| neuron_id.id) == Some(TEST_NEURON_1_ID)
        })
        .map(|proposal| proposal.id.expect("a proposal without id").id)
        .min()
        .expect("no open proposal of the tool to vote for");
    let request = ManageNeuronRequest {
        neuron_id_or_subaccount: Some(NeuronIdOrSubaccount::NeuronId(
            ic_nns_common::pb::v1::NeuronId {
                id: VOTER_NEURON_ID,
            },
        )),
        id: None,
        command: Some(ManageNeuronCommandRequest::RegisterVote(RegisterVote {
            vote: Vote::Yes as i32,
            proposal: Some(ic_nns_common::pb::v1::ProposalId { id: proposal_id }),
        })),
    };
    let _response: ManageNeuronResponse = governance
        .update_from_sender(
            "manage_neuron",
            candid_one,
            request,
            &Sender::from_keypair(&TEST_NEURON_2_OWNER_KEYPAIR),
        )
        .await
        .unwrap_or_else(|e| panic!("failed to vote for proposal {proposal_id}: {e}"));
    let proposal_info = wait_for_final_state(governance, ProposalId(proposal_id)).await;
    assert_eq!(
        proposal_info.status,
        ProposalStatus::Executed as i32,
        "proposal {proposal_id} was not executed: {proposal_info:?}"
    );
    info!(logger, "Proposal {proposal_id} is adopted and executed");
}

/// Checks that the destination node holds no checkpoint below the merged
/// checkpoint, i.e. the checkpoint its subnet halted at was replaced, and that
/// its replica runs at or above the height of the merged checkpoint.
///
/// Both still hold once the destination subnet is unhalted, when the replica
/// creates newer checkpoints and may delete the merged one.
pub(crate) async fn check_merged_state_running(
    logger: &Logger,
    node: &IcNodeSnapshot,
    merged_checkpoint: &str,
) {
    let node_ip = node.get_ip_addr();
    let checkpoints_dir = format!("{IC_DATA_PATH}/{IC_CHECKPOINTS_PATH}");
    let height = |checkpoint: &str| {
        u64::from_str_radix(checkpoint, 16)
            .unwrap_or_else(|e| panic!("checkpoint {checkpoint} is not named by its height: {e}"))
    };
    let merged_height = height(merged_checkpoint);
    let checkpoints = node
        .block_on_bash_script_async(&format!("sudo ls {checkpoints_dir}"))
        .await
        .unwrap_or_else(|e| panic!("failed to list {checkpoints_dir} on node {node_ip}: {e}"));
    let checkpoints: Vec<_> = checkpoints.split_whitespace().collect();
    assert!(
        !checkpoints.is_empty()
            && checkpoints
                .iter()
                .all(|checkpoint| height(checkpoint) >= merged_height),
        "{checkpoints_dir} on node {node_ip} holds checkpoints {checkpoints:?}, expected none \
         below the merged checkpoint {merged_checkpoint}",
    );

    // The state manager sets this metric to the height of the checkpoint it
    // starts from, and raises it as the subnet makes progress.
    retry_with_msg_async!(
        format!("node {node_ip} reporting {METRIC_MAX_RESIDENT_HEIGHT} {merged_height}"),
        logger,
        REPLICA_RESTART_TIMEOUT,
        RETRY_BACKOFF,
        || async {
            let (metrics, error) =
                fetch_available_metrics(&[node_ip], &[METRIC_MAX_RESIDENT_HEIGHT]).await;
            if let Some(error) = error {
                return Err(error.into());
            }
            let heights: Vec<_> = metrics
                .get(&node_ip)
                .into_iter()
                .flat_map(|metrics| replica_values(metrics, METRIC_MAX_RESIDENT_HEIGHT, |_| true))
                .collect();
            ensure!(
                matches!(heights[..], [height] if height >= merged_height as f64),
                "node {node_ip} reports {METRIC_MAX_RESIDENT_HEIGHT} {heights:?}"
            );
            Ok(())
        }
    )
    .await
    .unwrap_or_else(|e| {
        panic!("the replica on node {node_ip} did not start from the merged state: {e}")
    });
}

/// Waits for the driver's registry to observe the deletion. Its queries can
/// reach an NNS replica that still serves a version from before the deletion.
pub(crate) async fn check_source_subnet_deleted(
    logger: &Logger,
    topology: &TopologySnapshot,
    source_subnet_id: SubnetId,
    timeout: Duration,
) {
    let mut snapshot = topology.clone();
    tokio::time::timeout(timeout, async {
        while snapshot.subnets().any(|subnet| subnet.subnet_id == source_subnet_id) {
            snapshot = snapshot
                .block_for_min_registry_version_within_duration(
                    snapshot.get_registry_version().increment(),
                    timeout,
                    RETRY_BACKOFF,
                )
                .await
                .expect("failed to sync the registry with the NNS");
        }
    })
    .await
    .unwrap_or_else(|_| panic!(
        "subnet {source_subnet_id} is still in the driver's registry at version {} after {timeout:?}",
        snapshot.get_registry_version()
    ));
    info!(
        logger,
        "Subnet {source_subnet_id} is gone as of registry version {}",
        snapshot.get_registry_version()
    );
}
