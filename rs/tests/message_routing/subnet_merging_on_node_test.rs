/* tag::catalog[]
Title:: Merging a subnet with the subnet merging tool running on a node of the
subnet it is merged into.

Goal:: Verify that the subnet merging tool (`rs/recovery/subnet_merging`), as
shipped in the GuestOS image and run on a node of the destination subnet the
way operators run `ic-recovery` on a node, i.e. with its directory in
`/var/lib/ic/data`, carries a subnet merge through: it halts both subnets,
downloads their states (the one of its own node locally), merges them on the
node, reroutes the canister ID ranges, proposes the recovery CUP of the
destination subnet at the merged state, replaces the state of its own node
with the merged state, from which the replica on the node then starts, waits
until its own node reports the recovery CUP, unhalts the destination subnet,
and deletes the subnet that is merged away. Also verify that the canisters are
reachable at all stages of the merge. Also verify that the subnet merging
canister (`rs/subnet_merging_canister`), installed on a System subnet other
than the NNS subnet, records the merge, i.e. accepts it and returns it from
`get_merge` from then on, once the tool, run by the test driver, downloads the
artifacts it left on the node, uploads them to the canister and submits the
merge.

The subnet that is merged away is called `S`, and the Application subnet it is
merged into is called `D`.

Runbook::
0. Set up an IC with two System subnets (the NNS subnet and another one), two
   Application subnets `S` and `D` and an API boundary node, and install the
   NNS canisters. The agents of this test talk to the API boundary node.
1. Install a universal canister on each of `S` and `D`, and check that both are
   reachable.
2. Run the subnet merging tool on a node of `D`, over SSH, without prompts and
   with all its steps but `Cleanup`, which would empty the recovery directory
   the checks below inspect: it downloads the state of `S` from a node of `S`
   over SSH and the state of `D` locally, merges them on the node, replaces the
   state of its own node with the merged state, waits until its own node
   reports the recovery CUP, unhalts `D`, and waits until every subnet other
   than `S` routes the canisters of `S` to `D`. Check that both canisters are
   reachable. Resume the tool: it deletes `S`, waits until the registry no
   longer holds `S`, and starts the services on the source download node.
   Check that both canisters are reachable, that the driver's registry
   observes deletion and that the node has wiped its state and local CUP.
3. Check that the merged state on the node of `D` is a single checkpoint
   holding the canisters of both `S` and `D`, and that the registry holds the
   recovery CUP of `D` at the height of that checkpoint.
4. Check that the node of `D` holds no checkpoint below the merged checkpoint,
   that all files of the state of the node are owned by the replica, and that
   the replica runs at or above the height of the merged checkpoint. `D` is
   unhalted by then, so the replica may have created newer checkpoints.
5. Install the subnet merging canister on the System subnet other than the NNS
   subnet. Run the `download-artifacts` command of the tool in the test driver
   to download the artifacts of the merge (the CUPs `S` and `D` halted at and
   the manifests of their states) and the registry versions at which `D` was
   recovered and `S` was deleted, as left by the tool on the node of `D`, over
   SSH, and then its `upload-artifact-and-submit-merge` command to upload the
   artifacts and submit the merge with these registry versions. Check that the
   downloaded files are the ones on the node of `D`, and that `get_merge`
   returns parts of the halting CUPs the tool recorded, of a merged CUP at the
   height of the merged checkpoint, and the registry versions at which the
   registry recovered `D` and deleted `S`.

Success:: The tool completes all its steps but `Cleanup` on the node of `D`,
deleting `S`, the canisters are reachable at all stages, the recovery CUP of `D` is at the merged state it assembled
there, the replica on that node runs on the merged state, and the subnet
merging canister records the merge.

end::catalog[] */

mod subnet_merging_checks;

use anyhow::Result;
use candid::{Decode, Encode, Principal};
use ic_consensus_system_test_utils::node::assert_node_is_unassigned;
use ic_protobuf::registry::subnet::v1::catch_up_package_contents::CupType;
use ic_recovery::registry_helper::{RegistryHelper, RegistryPollingStrategy};
use ic_registry_client_helpers::subnet::SubnetRegistry;
use ic_registry_subnet_type::SubnetType;
use ic_subnet_merging_canister::{CupInfo, InitArgs, Merge};
use ic_subnet_tools::utils::get_cup;
use ic_system_test_driver::driver::constants::SSH_USERNAME;
use ic_system_test_driver::driver::driver_setup::SSH_AUTHORIZED_PRIV_KEYS_DIR;
use ic_system_test_driver::driver::group::SystemTestGroup;
use ic_system_test_driver::driver::ic::{InternetComputer, Subnet};
use ic_system_test_driver::driver::test_env::{HasIcPrepDir, TestEnv};
use ic_system_test_driver::driver::test_env_api::{
    HasPublicApiUrl, HasTopologySnapshot, IcNodeContainer, IcNodeSnapshot, NnsInstallationBuilder,
    RETRY_BACKOFF, SshSession, get_dependency_path_from_env, get_guestos_img_version, scp_send_to,
};
use ic_system_test_driver::util::{UniversalCanister, create_canister, install_canister};
use ic_system_test_driver::{retry_with_msg_async, systest};
use ic_test_identity::TEST_IDENTITY_KEYPAIR;
use ic_types::{Height, RegistryVersion, SubnetId, consensus::HasHeight};
use slog::info;
use std::{
    collections::BTreeSet,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};
use tokio::runtime::Runtime;

/// The number of nodes of each Application subnet.
const SUBNET_SIZE: usize = 4;

/// The DKG interval length of all subnets. Short, so that the subnets reach the
/// CUPs they halt at soon.
const DKG_INTERVAL_LENGTH: u64 = 49;

/// The directory the tool works in on the node, which is also where
/// `ic-recovery` works by default when run on a node.
const NODE_DATA_DIR: &str = "/var/lib/ic/data";

/// The state directory of the replica on a node.
const NODE_STATE_DIR: &str = "/var/lib/ic/data/ic_state";

/// The checkpoints directory of the merged state the tool assembles on the node.
const MERGED_CHECKPOINTS_DIR: &str =
    "/var/lib/ic/data/recovery/merged_working_dir/data/ic_state/checkpoints";

/// The tool, as installed in the GuestOS image.
const TOOL_PATH: &str = "/opt/ic/bin/subnet-merging-tool";

/// Where `ic-admin`, which the tool submits its proposals with, is copied to on
/// the node.
const IC_ADMIN_REMOTE_PATH: &str = "/var/lib/admin/ic-admin";

/// Where the admin key, which the tool accesses the node of `S` with, is copied
/// to on the node.
const ADMIN_KEY_REMOTE_PATH: &str = "/var/lib/admin/admin_key";

/// Timeout for `S` to become "merge ready". The ingress history of `S` only
/// becomes free of terminal statuses once the entries of the ingress messages
/// installing its canister are pruned, at their (up to `MAX_INGRESS_TTL` = 5
/// minutes away) expiry times.
const MERGE_READY_TIMEOUT: Duration = Duration::from_secs(600);
/// Timeout for a subnet to reach the CUP it halts at, up to two DKG intervals
/// away, and for the node a state is downloaded from to finish the checkpoint
/// at its height.
const HALT_TIMEOUT: Duration = Duration::from_secs(300);
/// Timeout for the registry to reflect a proposal. Also bounds the wait for the
/// recovery CUP contents of `D`, which the registry only holds once the NNS
/// subnet has completed a fresh DKG for `D`.
const REGISTRY_TIMEOUT: Duration = Duration::from_secs(300);
/// How long the tool waits between two evaluations of a condition it waits for.
const POLL_INTERVAL: Duration = Duration::from_secs(10);
/// How long the tool may run on the node. The tool retries a failing step
/// forever when prompts are skipped, so this is what ends a run that fails.
/// Above the sum of the timeouts of its steps, including the wait of
/// `WaitForCupOnDestinationSubnet` for the recovery CUP (35 polls 15s apart,
/// about 525s) and the waits of `CheckRegistryVersionOnAllSubnets` and
/// `CheckRegistryForSourceSubnetDeletion` (`REGISTRY_TIMEOUT` each).
const TOOL_TIMEOUT: Duration = Duration::from_secs(3000);

/// The steps of the tool that delete `S`. The first run of the tool skips them,
/// so that the canisters are checked for reachability while `S` still exists.
const DELETION_STEPS: [&str; 3] = [
    "delete-source-subnet",
    "check-registry-for-source-subnet-deletion",
    "start-source-node",
];

/// Timeout for the canisters to be reachable, and for each attempt to reach them.
const REACHABLE_TIMEOUT: Duration = Duration::from_secs(120);
const REACHABLE_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Timeouts for running the merge and checking its results after the
/// tool. Allow the source node time to observe deletion and wipe its state.
/// The destination node already reported the recovery CUP during the merge.
/// The overall timeout additionally covers the setup and has to stay below the
/// 3600s of the `eternal` timeout of the Bazel target.
const PER_TEST_TIMEOUT: Duration = Duration::from_secs(3450);
const OVERALL_TIMEOUT: Duration = Duration::from_secs(3550);

fn main() -> Result<()> {
    SystemTestGroup::new()
        .with_setup(setup)
        .add_test(systest!(test))
        .with_timeout_per_test(PER_TEST_TIMEOUT)
        .with_overall_timeout(OVERALL_TIMEOUT)
        // The nodes of `D` restart their replicas once they see the recovery
        // CUP of `D` in the registry.
        .update_orchestrator_metrics_to_check("orchestrator_processes_start_attempts_total", 2)
        // Deleting `S` deletes its subnet record, and the replicas of `S` that
        // are still running panic if they notice before their orchestrator stops
        // them (as in `delete_subnet_test`).
        .add_unallowed_log_pattern_except(
            "panicked",
            "rs/consensus/src/consensus/allowed_panics.rs",
        )
        // `StartSourceNode` starts the orchestrator of the source download
        // node, which was stopped before `S` was deleted. Its first check can
        // still find `S` in its stale copy of the registry and start the
        // replica, which panics if the registry it reads already holds the
        // deletion: during its setup, or later in consensus (allowed above).
        // The orchestrator then unassigns the node on its next check.
        .add_unallowed_log_pattern_except("panicked", "rs/replica/src/setup.rs")
        .execute_from_args()?;
    Ok(())
}

pub fn setup(env: TestEnv) {
    let logger = env.logger();
    info!(
        logger,
        "Step 0: Setting up the IC and installing the NNS canisters"
    );
    let subnet = |subnet_type, size| {
        Subnet::fast(subnet_type, size).with_dkg_interval_length(Height::from(DKG_INTERVAL_LENGTH))
    };
    InternetComputer::new()
        // The NNS subnet.
        .add_subnet(subnet(SubnetType::System, 1))
        // The subnet of the subnet merging canister.
        .add_subnet(subnet(SubnetType::System, 1))
        .add_subnet(subnet(SubnetType::Application, SUBNET_SIZE))
        .add_subnet(subnet(SubnetType::Application, SUBNET_SIZE))
        .with_api_boundary_nodes(1)
        .setup_and_start(&env)
        .expect("failed to setup IC under test");
    env.topology_snapshot().subnets().for_each(|subnet| {
        subnet
            .nodes()
            .for_each(|node| node.await_status_is_healthy().unwrap())
    });
    env.topology_snapshot()
        .api_boundary_nodes()
        .for_each(|node| node.await_status_is_healthy().unwrap());
    let nns_node = env
        .topology_snapshot()
        .root_subnet()
        .nodes()
        .next()
        .unwrap();
    NnsInstallationBuilder::new()
        .install(&nns_node, &env)
        .expect("failed to install NNS canisters");
    info!(
        logger,
        "Step 0 done: the IC is up and the NNS canisters are installed"
    );
}

pub fn test(env: TestEnv) {
    let logger = env.logger();
    let runtime = Runtime::new().expect("failed to create a tokio runtime");
    let topology = env.topology_snapshot();

    let app_subnets: Vec<_> = topology
        .subnets()
        .filter(|subnet| subnet.subnet_type() == SubnetType::Application)
        .collect();
    let [s_subnet, d_subnet] = app_subnets.as_slice() else {
        panic!(
            "expected exactly 2 Application subnets, got {}",
            app_subnets.len()
        );
    };
    let s_node = s_subnet.nodes().next().unwrap();
    let d_node = d_subnet.nodes().next().unwrap();

    info!(
        logger,
        "Step 1: Installing a universal canister on each of S and D"
    );
    let api_bn = subnet_merging_checks::api_boundary_node(&topology);
    let canisters: Vec<Principal> = runtime.block_on(async {
        let agent = api_bn.build_default_agent_async().await;
        let mut canisters = vec![];
        for node in [&s_node, &d_node] {
            let canister =
                UniversalCanister::new_with_retries(&agent, node.effective_canister_id(), &logger)
                    .await;
            canisters.push(canister.canister_id());
        }
        canisters
    });
    check_canisters_reachable(&env, &runtime, &canisters, "before the merge");
    info!(
        logger,
        "Step 1 done: installed the canisters {}",
        canisters
            .iter()
            .map(Principal::to_text)
            .collect::<Vec<_>>()
            .join(", ")
    );

    copy_to_node(&env, &d_node);
    let skip_deletion = DELETION_STEPS
        .map(|step| format!("--skip {step}"))
        .join(" ");
    run_tool_on_node(
        &env,
        &s_node,
        &d_node,
        s_subnet.subnet_id,
        d_subnet.subnet_id,
        &format!("{skip_deletion} --skip cleanup"),
    );
    check_canisters_reachable(&env, &runtime, &canisters, "before S is deleted");
    run_tool_on_node(
        &env,
        &s_node,
        &d_node,
        s_subnet.subnet_id,
        d_subnet.subnet_id,
        &format!("--resume {} --skip cleanup", DELETION_STEPS[0]),
    );
    runtime.block_on(subnet_merging_checks::check_source_subnet_deleted(
        &logger,
        &topology,
        s_subnet.subnet_id,
        REGISTRY_TIMEOUT,
    ));
    assert_node_is_unassigned(&s_node, 1, &logger);
    check_canisters_reachable(&env, &runtime, &canisters, "after S is deleted");
    info!(
        logger,
        "Step 2 done: the subnet merging tool ran through all its steps but Cleanup on node \
         {}, and S is gone from the registry",
        d_node.get_ip_addr()
    );

    // The names of the directories the checkpoints keep the states of the
    // canisters in, i.e. the hex encodings of their IDs.
    let canister_dirs: BTreeSet<String> = canisters
        .iter()
        .map(|canister_id| hex::encode(canister_id.as_slice()))
        .collect();
    let merged_checkpoint =
        check_merged_state_proposed(&env, &d_node, d_subnet.subnet_id, &canister_dirs);

    check_state_ownership(&d_node);
    runtime.block_on(subnet_merging_checks::check_merged_state_running(
        &logger,
        &d_node,
        &merged_checkpoint,
    ));
    info!(
        logger,
        "Step 4 done: the replica on {} owns its state and runs on the merged state of checkpoint {merged_checkpoint}",
        d_node.get_ip_addr()
    );

    check_subnet_merging_canister(
        &env,
        &runtime,
        &d_node,
        s_subnet.subnet_id,
        d_subnet.subnet_id,
        &merged_checkpoint,
    );
}

/// Step 2: copy `ic-admin` and the admin key, which the subnet merging tool
/// needs, to `d_node`.
fn copy_to_node(env: &TestEnv, d_node: &IcNodeSnapshot) {
    let logger = env.logger();
    let session = d_node.block_on_ssh_session().unwrap();
    scp_send_to(
        logger.clone(),
        &session,
        &get_dependency_path_from_env("IC_ADMIN_PATH"),
        Path::new(IC_ADMIN_REMOTE_PATH),
        0o755,
    );
    scp_send_to(
        logger.clone(),
        &session,
        &env.get_path(SSH_AUTHORIZED_PRIV_KEYS_DIR)
            .join(SSH_USERNAME),
        Path::new(ADMIN_KEY_REMOTE_PATH),
        0o400,
    );
}

/// Step 2: run the subnet merging tool on `d_node`, with `s_node` as the node
/// of `S`, without prompts and with the steps given by `step_args`. `Cleanup`
/// is always skipped because it would empty the recovery directory of the
/// tool, which the later steps inspect.
fn run_tool_on_node(
    env: &TestEnv,
    s_node: &IcNodeSnapshot,
    d_node: &IcNodeSnapshot,
    s_subnet_id: SubnetId,
    d_subnet_id: SubnetId,
    step_args: &str,
) {
    let logger = env.logger();
    let d_node_ip = d_node.get_ip_addr();
    info!(
        logger,
        "Step 2: Running the subnet merging tool on node {d_node_ip} of subnet D with {step_args}"
    );

    let session = d_node.block_on_ssh_session().unwrap();
    let nns_url = env
        .topology_snapshot()
        .root_subnet()
        .nodes()
        .next()
        .unwrap()
        .get_public_url();
    // The tool logs to stderr. It is redirected to stdout because the output is
    // read stdout first, stderr only after stdout's end: a full stderr would
    // block the tool, which would then never close stdout.
    let command = format!(
        "IC_ADMIN_PATH={IC_ADMIN_REMOTE_PATH} timeout {tool_timeout} {TOOL_PATH} merge \
         --nns-url {nns_url} \
         --replica-version {replica_version} \
         --dir {NODE_DATA_DIR} \
         --admin-key-file {ADMIN_KEY_REMOTE_PATH} \
         --test \
         --skip-prompts \
         --source-subnet-id {s_subnet_id} \
         --destination-subnet-id {d_subnet_id} \
         --source-node {s_node_ip} \
         --destination-node local \
         --merge-ready-timeout-secs {merge_ready_timeout} \
         --halt-timeout-secs {halt_timeout} \
         --registry-timeout-secs {registry_timeout} \
         --poll-interval-secs {poll_interval} \
         {step_args} \
         2>&1",
        tool_timeout = TOOL_TIMEOUT.as_secs(),
        replica_version = get_guestos_img_version(),
        s_node_ip = s_node.get_ip_addr(),
        merge_ready_timeout = MERGE_READY_TIMEOUT.as_secs(),
        halt_timeout = HALT_TIMEOUT.as_secs(),
        registry_timeout = REGISTRY_TIMEOUT.as_secs(),
        poll_interval = POLL_INTERVAL.as_secs(),
    );
    info!(logger, "Executing on node {d_node_ip}: {command}");
    match d_node.block_on_bash_script_from_session(&session, &command) {
        Ok(output) => info!(logger, "The subnet merging tool finished:\n{output}"),
        Err(err) => panic!("The subnet merging tool failed on node {d_node_ip}:\n{err}"),
    }
}

/// Checks that the canisters are reachable: each executes an update call storing
/// a message for `stage` and returns it from a query.
fn check_canisters_reachable(
    env: &TestEnv,
    runtime: &Runtime,
    canisters: &[Principal],
    stage: &str,
) {
    let logger = env.logger();
    let api_bn = subnet_merging_checks::api_boundary_node(&env.topology_snapshot());
    runtime.block_on(async {
        let agent = api_bn.build_default_agent_async().await;
        for &canister_id in canisters {
            let canister = UniversalCanister::from_canister_id(&agent, canister_id);
            let msg = format!("{stage}: {canister_id}").into_bytes();
            retry_with_msg_async!(
                format!("storing a message in canister {canister_id} {stage}"),
                &logger,
                REACHABLE_TIMEOUT,
                RETRY_BACKOFF,
                || async {
                    tokio::time::timeout(
                        REACHABLE_ATTEMPT_TIMEOUT,
                        canister.try_store_to_stable(0, &msg),
                    )
                    .await??;
                    Ok(())
                }
            )
            .await
            .unwrap_or_else(|e| {
                panic!("canister {canister_id} did not execute an update call {stage}: {e}")
            });
            // A query can reach a replica that has not yet certified the update.
            retry_with_msg_async!(
                format!("reading the message back from canister {canister_id} {stage}"),
                &logger,
                REACHABLE_TIMEOUT,
                RETRY_BACKOFF,
                || async {
                    let read = tokio::time::timeout(
                        REACHABLE_ATTEMPT_TIMEOUT,
                        canister.read_stable(0, msg.len() as u32),
                    )
                    .await??;
                    anyhow::ensure!(read == msg, "read {:?}", String::from_utf8_lossy(&read));
                    Ok(())
                }
            )
            .await
            .unwrap_or_else(|e| {
                panic!("canister {canister_id} did not return the stored message {stage}: {e}")
            });
            info!(logger, "Canister {canister_id} is reachable {stage}");
        }
    });
}

/// Step 3: check that the tool assembled the merged state in its directory on
/// `d_node`, as a single checkpoint holding exactly `canisters`, the only
/// canisters on `S` and `D`, and that the registry holds recovery CUP contents
/// of `D` at the height of that checkpoint. Returns the name of that
/// checkpoint.
fn check_merged_state_proposed(
    env: &TestEnv,
    d_node: &IcNodeSnapshot,
    d_subnet_id: SubnetId,
    canisters: &BTreeSet<String>,
) -> String {
    let logger = env.logger();
    let node_ip = d_node.get_ip_addr();
    info!(
        logger,
        "Step 3: Checking the merged state on node {node_ip} and the recovery CUP of subnet D"
    );
    let run = |script: &str| {
        d_node
            .block_on_bash_script(script)
            .unwrap_or_else(|e| panic!("failed to run `{script}` on node {node_ip}: {e}"))
    };

    let checkpoints = run(&format!("ls {MERGED_CHECKPOINTS_DIR}"));
    let checkpoints: Vec<&str> = checkpoints.split_whitespace().collect();
    let [checkpoint] = checkpoints.as_slice() else {
        panic!(
            "expected a single checkpoint in {MERGED_CHECKPOINTS_DIR} on node {node_ip}, got \
             {checkpoints:?}"
        );
    };
    let merged_height = u64::from_str_radix(checkpoint, 16)
        .unwrap_or_else(|e| panic!("checkpoint {checkpoint} is not named by its height: {e}"));

    let in_checkpoint = run(&format!(
        "ls {MERGED_CHECKPOINTS_DIR}/{checkpoint}/canister_states"
    ));
    let in_checkpoint: BTreeSet<String> =
        in_checkpoint.split_whitespace().map(String::from).collect();
    assert_eq!(
        in_checkpoint, *canisters,
        "merged checkpoint {checkpoint} on node {node_ip} does not hold exactly the canisters \
         of S and D",
    );

    // The registry only holds the recovery CUP contents once the DKG for `D`
    // has completed, so they are polled for.
    let registry_helper = nns_registry_helper(env);
    let registry_client = registry_helper.registry_client();
    let deadline = Instant::now() + REGISTRY_TIMEOUT;
    let recovery_height = loop {
        let version = registry_helper
            .latest_registry_version()
            .expect("failed to fetch the latest registry version");
        let cup_type = registry_client
            .get_cup_contents(d_subnet_id, version)
            .unwrap_or_else(|e| {
                panic!("failed to read the CUP contents of subnet D at version {version}: {e}")
            })
            .value
            .unwrap_or_else(|| panic!("no CUP contents of subnet D at version {version}"))
            .cup_type;
        if let Some(CupType::Recovery(recovery_args)) = cup_type {
            break recovery_args.height;
        }
        assert!(
            Instant::now() < deadline,
            "the CUP contents of subnet D are not for a recovery at version {version}: \
             {cup_type:?}",
        );
        std::thread::sleep(POLL_INTERVAL);
    };
    assert_eq!(
        recovery_height, merged_height,
        "the recovery CUP of subnet D is not at the height of the merged checkpoint",
    );

    info!(
        logger,
        "Step 3 done: node {node_ip} holds the merged checkpoint {checkpoint} with the canisters \
         of S and D, and the registry holds the recovery CUP of subnet D at its height"
    );

    checkpoint.to_string()
}

/// Check ownership after the local upload, before waiting for the replica to start.
fn check_state_ownership(d_node: &IcNodeSnapshot) {
    let node_ip = d_node.get_ip_addr();
    let not_owned = d_node
        .block_on_bash_script(&format!(
            "sudo find {NODE_STATE_DIR} ! -user ic-replica | head -n 10"
        ))
        .unwrap_or_else(|e| {
            panic!("failed to check ownership of {NODE_STATE_DIR} on node {node_ip}: {e}")
        });
    assert!(
        not_owned.trim().is_empty(),
        "files of the state on node {node_ip} are not owned by ic-replica:\n{not_owned}",
    );
}

/// A helper reading the registry of the NNS, polling it on every read.
fn nns_registry_helper(env: &TestEnv) -> RegistryHelper {
    RegistryHelper::new(
        env.logger(),
        env.topology_snapshot()
            .root_subnet()
            .nodes()
            .next()
            .unwrap()
            .get_public_url(),
        env.get_path("test_registry_local_store"),
        &env.get_path("nns.pem"),
        RegistryPollingStrategy::WithEveryRead,
    )
}

/// Step 5: install the subnet merging canister on the System subnet other than
/// the NNS subnet, download the artifacts of the merge from `d_node`, upload
/// them to the canister and submit the merge with the subnet merging tool run
/// by the test driver, and check the downloaded files against the ones on
/// `d_node`, and what `get_merge` returns against the halting CUPs the tool
/// recorded on `d_node` and the registry.
fn check_subnet_merging_canister(
    env: &TestEnv,
    runtime: &Runtime,
    d_node: &IcNodeSnapshot,
    s_subnet_id: SubnetId,
    d_subnet_id: SubnetId,
    merged_checkpoint: &str,
) {
    let logger = env.logger();
    info!(
        logger,
        "Step 5: Downloading the artifacts of the merge from the node of D, uploading them to \
         the subnet merging canister and submitting the merge with the subnet merging tool"
    );
    let registry_helper = nns_registry_helper(env);
    let registry_client = registry_helper.registry_client();
    let latest_version = registry_helper
        .latest_registry_version()
        .expect("failed to fetch the latest registry version");
    let (s, d) = (s_subnet_id, d_subnet_id);
    let cup_contents = |subnet_id: SubnetId, version: u64| {
        registry_client
            .get_cup_contents(subnet_id, RegistryVersion::from(version))
            .unwrap_or_else(|e| {
                panic!("failed to read the CUP contents of {subnet_id} at version {version}: {e}")
            })
    };
    // The last changes of the CUP contents of `D` and `S` in the registry are
    // the recovery of `D` from the merged state and the deletion of `S`, at
    // the registry versions that the tool has to have recorded on the node and
    // submitted the merge with.
    let merged_registry_version = cup_contents(d, latest_version.get()).version.get();
    let source_deletion_registry_version = cup_contents(s, latest_version.get()).version.get();

    let wasm = std::fs::read(get_dependency_path_from_env(
        "SUBNET_MERGING_CANISTER_WASM_PATH",
    ))
    .expect("failed to read the subnet merging canister");
    let topology = env.topology_snapshot();
    let root_subnet_id = topology.root_subnet_id();
    let node = topology
        .subnets()
        .find(|subnet| {
            subnet.subnet_type() == SubnetType::System && subnet.subnet_id != root_subnet_id
        })
        .expect("no System subnet other than the NNS subnet")
        .nodes()
        .next()
        .unwrap();
    let api_bn = subnet_merging_checks::api_boundary_node(&topology);
    // The agent signs with `TEST_IDENTITY_KEYPAIR`, which is also the key the
    // tool signs with, so it is the only whitelisted principal.
    let (agent, canister_id) = runtime.block_on(async {
        let agent = api_bn.build_default_agent_async().await;
        let canister_id = create_canister(&agent, node.effective_canister_id()).await;
        let init_args = InitArgs {
            whitelist: vec![agent.get_principal().unwrap()],
        };
        install_canister(&agent, canister_id, &wasm, Encode!(&init_args).unwrap()).await;
        (agent, canister_id)
    });
    info!(
        logger,
        "Installed the subnet merging canister {canister_id}"
    );

    let work_dir = env.get_path("subnet_merging_canister");
    std::fs::create_dir_all(&work_dir)
        .unwrap_or_else(|e| panic!("failed to create {}: {e}", work_dir.display()));
    let artifacts_dir = work_dir.join("artifacts");
    let key = work_dir.join("uploader_key.pem");
    std::fs::write(&key, TEST_IDENTITY_KEYPAIR.to_pem())
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", key.display()));

    let tool = get_dependency_path_from_env("SUBNET_MERGING_TOOL_PATH");
    let run_tool = |command: &mut Command| {
        info!(logger, "Executing: {command:?}");
        let output = command
            .output()
            .unwrap_or_else(|e| panic!("failed to run {}: {e}", tool.display()));
        // The tool logs to stderr.
        let log = String::from_utf8_lossy(&output.stderr);
        assert!(
            output.status.success(),
            "The subnet merging tool failed with {}:\n{log}",
            output.status
        );
        info!(logger, "The subnet merging tool finished:\n{log}");
    };
    let subnet_args = [
        "--source-subnet-id".to_string(),
        s.to_string(),
        "--destination-subnet-id".to_string(),
        d.to_string(),
    ];

    run_tool(
        Command::new(&tool)
            .arg("download-artifacts")
            .args(&subnet_args)
            .arg("--node-ip")
            .arg(d_node.get_ip_addr().to_string())
            .arg("--dir")
            .arg(NODE_DATA_DIR)
            .arg("--admin-key-file")
            .arg(
                env.get_path(SSH_AUTHORIZED_PRIV_KEYS_DIR)
                    .join(SSH_USERNAME),
            )
            .arg("--target-dir")
            .arg(&artifacts_dir),
    );
    run_tool(
        Command::new(&tool)
            .arg("upload-artifact-and-submit-merge")
            .args(&subnet_args)
            .arg("--artifacts-dir")
            .arg(&artifacts_dir)
            // The agent of the tool uses the default HTTP client of `ic-agent`,
            // which verifies TLS certificates. The one of the API boundary node is
            // self-signed, so the agent talks to a replica over HTTP instead.
            .arg("--url")
            .arg(node.get_public_url().as_str())
            .arg("--canister-id")
            .arg(canister_id.to_string())
            .arg("--nns-public-key-pem-file")
            .arg(env.prep_dir("").unwrap().root_public_key_path())
            .arg("--secret-key-pem")
            .arg(&key),
    );

    let merge = runtime.block_on(async {
        let reply = agent
            .query(&canister_id, "get_merge")
            .with_arg(Encode!(&s.get().0).unwrap())
            .call()
            .await
            .expect("failed to call get_merge");
        Decode!(&reply, Option<Merge>)
            .unwrap()
            .expect("the subnet merging canister holds no merge of subnet S")
    });
    info!(
        logger,
        "The subnet merging canister recorded the merge: {merge:?}"
    );

    // `download-artifacts` downloaded the artifacts and the registry versions
    // as the tool left them on the node.
    for file in [
        format!("halting_cup_{s}.pb"),
        format!("{s}.manifest"),
        format!("halting_cup_{d}.pb"),
        format!("{d}.manifest"),
        "submit_merge_registry_versions.json".to_string(),
    ] {
        // Prints the bytes of the file as hex digits.
        let script = format!("sudo od -An -v -tx1 {NODE_DATA_DIR}/recovery/{file} | tr -d ' \\n'");
        let on_node = d_node
            .block_on_bash_script(&script)
            .unwrap_or_else(|e| panic!("failed to run `{script}` on the node of D: {e}"));
        let on_node = hex::decode(on_node.trim())
            .unwrap_or_else(|e| panic!("`{script}` did not print hex digits: {e}"));
        let path = artifacts_dir.join(&file);
        let downloaded = std::fs::read(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        assert!(
            downloaded == on_node,
            "the downloaded {} differs from {file} on the node of D",
            path.display()
        );
    }

    // The parts of the halting CUPs are those of the CUPs the tool recorded on
    // the node, which the downloaded CUPs are equal to.
    let halting_cup = |subnet_id: SubnetId| {
        let path = artifacts_dir.join(format!("halting_cup_{subnet_id}.pb"));
        let cup = get_cup(&path)
            .unwrap_or_else(|e| panic!("failed to read the CUP {}: {e}", path.display()));
        CupInfo {
            subnet_id: subnet_id.get().0,
            height: cup.height().get(),
            time_nanos: cup
                .content
                .block
                .as_ref()
                .context
                .time
                .as_nanos_since_unix_epoch(),
            registry_version: cup.content.registry_version().get(),
            state_hash: cup.content.state_hash.get_ref().as_ref().to_vec(),
        }
    };
    assert_eq!(merge.source_cup, halting_cup(s));
    assert_eq!(merge.destination_cup, halting_cup(d));
    let merged_height = u64::from_str_radix(merged_checkpoint, 16).unwrap();
    assert_eq!(
        merge.merged_cup.height, merged_height,
        "the merged CUP is not at the height of the merged checkpoint"
    );
    assert_eq!(merge.merged_cup.registry_version, merged_registry_version);
    assert_eq!(
        merge.source_deletion_registry_version,
        source_deletion_registry_version
    );

    info!(
        logger,
        "Step 5 done: the subnet merging canister recorded the merge"
    );
}
