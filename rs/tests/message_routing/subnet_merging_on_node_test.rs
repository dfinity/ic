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
and deletes the subnet that is merged away. Also verify that the subnet merging
canister (`rs/subnet_merging_canister`) accepts the artifacts of the merge the
tool leaves on the node, checking them against the registry, and that what it
returns for the merge passes the same checks against the registry made by the
test.

The subnet that is merged away is called `S`, and the Application subnet it is
merged into is called `D`.

Runbook::
0. Set up an IC with a System subnet and two Application subnets `S` and `D`,
   and install the NNS canisters.
1. Install a universal canister on each of `S` and `D`.
2. Run the subnet merging tool on a node of `D`, over SSH, without prompts and
   with all its steps but `Cleanup`, which would empty the recovery directory
   the checks below inspect: it downloads the state of `S` from a node of `S`
   over SSH and the state of `D` locally, merges them on the node, replaces the
   state of its own node with the merged state, waits until its own node
   reports the recovery CUP, unhalts `D`, waits until every subnet other than
   `S` routes the canisters of `S` to `D`, deletes `S`, and waits until the
   registry no longer holds `S`. It starts the services on the source download
   node. Check that the driver's registry observes deletion and that the node
   has wiped its state and local CUP.
3. Check that the merged state on the node of `D` is a single checkpoint
   holding the canisters of both `S` and `D`, and that the registry holds the
   recovery CUP of `D` at the height of that checkpoint.
4. Check that the node of `D` holds no checkpoint below the merged checkpoint,
   that all files of the state of the node are owned by the replica, and that
   the replica runs at or above the height of the merged checkpoint. `D` is
   unhalted by then, so the replica may have created newer checkpoints.
5. Install the subnet merging canister on the System subnet, upload the
   artifacts of the merge to it (the CUPs `S` and `D` halted at and the
   manifests of their states, as left by the tool on the node of `D`, and the
   manifest of the merged state) and submit them, with the registry versions
   at which `D` was recovered and `S` was deleted, so that it checks them
   against the registry: the halting CUPs against the public keys the registry
   held for `S` and `D`, although `S` is deleted by then, that both subnets
   halted at their CUPs, that `D` was recovered from the merged state and from
   no other CUP since it halted, and that `S` was not recovered until it was
   deleted. Check that its query `get_merge` returns the halting CUPs and the
   recovery CUP, and make the same checks against the registry.

Success:: The tool completes all its steps but `Cleanup` on the node of `D`,
deleting `S`, the recovery CUP of `D` is at the merged state it assembled
there, the replica on that node runs on the merged state, and the subnet
merging canister records the merge, which passes the checks against the
registry.

end::catalog[] */

mod subnet_merging_checks;

use anyhow::Result;
use candid::{Decode, Encode};
use ic_consensus_system_test_utils::node::assert_node_is_unassigned;
use ic_protobuf::registry::subnet::v1::catch_up_package_contents::CupType;
use ic_recovery::registry_helper::{RegistryHelper, RegistryPollingStrategy};
use ic_registry_client_helpers::subnet::SubnetRegistry;
use ic_registry_subnet_type::SubnetType;
use ic_state_manifest::{Manifest, encode_manifest};
use ic_state_tool::commands::verify_manifest::parse_manifest;
use ic_subnet_merging_canister::{
    AppendChunkArgs, Artifact, CupInfo, InitArgs, Merge, SubmitMergeArgs,
};
use ic_subnet_tools::utils::get_cup;
use ic_system_test_driver::driver::constants::SSH_USERNAME;
use ic_system_test_driver::driver::driver_setup::SSH_AUTHORIZED_PRIV_KEYS_DIR;
use ic_system_test_driver::driver::group::SystemTestGroup;
use ic_system_test_driver::driver::ic::{InternetComputer, Subnet};
use ic_system_test_driver::driver::test_env::TestEnv;
use ic_system_test_driver::driver::test_env_api::{
    HasPublicApiUrl, HasTopologySnapshot, IcNodeContainer, IcNodeSnapshot, NnsInstallationBuilder,
    SshSession, get_dependency_path_from_env, get_guestos_img_version, scp_recv_from, scp_send_to,
};
use ic_system_test_driver::systest;
use ic_system_test_driver::util::{
    UniversalCanister, assert_create_agent, create_canister, install_canister,
};
use ic_types::{Height, PrincipalId, RegistryVersion, SubnetId, consensus::HasHeight};
use slog::info;
use std::{
    collections::BTreeSet,
    fs::File,
    path::{Path, PathBuf},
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

/// The directory of the tool on the node, which holds the artifacts of the
/// merge.
const RECOVERY_DIR: &str = "/var/lib/ic/data/recovery";

/// The size of the chunks the artifacts are uploaded to the subnet merging
/// canister in, below the size limit of ingress messages.
const CHUNK_SIZE: usize = 1 << 20;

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
        .add_subnet(subnet(SubnetType::System, 1))
        .add_subnet(subnet(SubnetType::Application, SUBNET_SIZE))
        .add_subnet(subnet(SubnetType::Application, SUBNET_SIZE))
        .setup_and_start(&env)
        .expect("failed to setup IC under test");
    env.topology_snapshot().subnets().for_each(|subnet| {
        subnet
            .nodes()
            .for_each(|node| node.await_status_is_healthy().unwrap())
    });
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
    // The names of the directories the checkpoints keep the states of the
    // canisters in, i.e. the hex encodings of their IDs.
    let canisters: BTreeSet<String> = [&s_node, &d_node]
        .into_iter()
        .map(|node| {
            runtime.block_on(async {
                let agent = assert_create_agent(node.get_public_url().as_str()).await;
                let canister = UniversalCanister::new_with_retries(
                    &agent,
                    node.effective_canister_id(),
                    &logger,
                )
                .await;
                hex::encode(canister.canister_id().as_slice())
            })
        })
        .collect();
    info!(logger, "Step 1 done: installed the canisters {canisters:?}");

    run_tool_on_node(
        &env,
        &s_node,
        &d_node,
        s_subnet.subnet_id,
        d_subnet.subnet_id,
    );
    runtime.block_on(subnet_merging_checks::check_source_subnet_deleted(
        &logger,
        &topology,
        s_subnet.subnet_id,
        REGISTRY_TIMEOUT,
    ));
    assert_node_is_unassigned(&s_node, 1, &logger);
    info!(
        logger,
        "Step 2 done: the subnet merging tool ran through all its steps but Cleanup on node \
         {}, and S is gone from the registry",
        d_node.get_ip_addr()
    );

    let merged_checkpoint =
        check_merged_state_proposed(&env, &d_node, d_subnet.subnet_id, &canisters);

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

/// Step 2: run the subnet merging tool on `d_node`, with `s_node` as the node
/// of `S`, through all its steps but `Cleanup` and without prompts. `Cleanup`
/// is skipped because it would empty the recovery directory of the tool, which
/// the later steps inspect.
fn run_tool_on_node(
    env: &TestEnv,
    s_node: &IcNodeSnapshot,
    d_node: &IcNodeSnapshot,
    s_subnet_id: SubnetId,
    d_subnet_id: SubnetId,
) {
    let logger = env.logger();
    let d_node_ip = d_node.get_ip_addr();
    info!(
        logger,
        "Step 2: Running the subnet merging tool on node {d_node_ip} of subnet D"
    );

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
         --skip cleanup \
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

/// Step 5: upload the artifacts of the merge to the subnet merging canister,
/// installed on the System subnet, and check what its query `get_merge`
/// returns against the halting CUPs the tool recorded on `d_node` and against
/// the registry, making the checks of the canister against the registry
/// independently (see `rs/subnet_merging_canister/README.md`).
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
        "Step 5: Uploading the artifacts of the merge to the subnet merging canister"
    );
    let registry_helper = nns_registry_helper(env);
    let registry_client = registry_helper.registry_client();
    let latest_version = registry_helper
        .latest_registry_version()
        .expect("failed to fetch the latest registry version");

    let local_dir = env.get_path("subnet_merging_artifacts");
    std::fs::create_dir_all(&local_dir)
        .unwrap_or_else(|e| panic!("failed to create {}: {e}", local_dir.display()));
    let session = d_node.block_on_ssh_session().unwrap();
    // Copies the file `name` from the directory of the tool on `d_node`.
    let fetch = |name: String| -> PathBuf {
        let local = local_dir.join(&name);
        scp_recv_from(
            logger.clone(),
            &session,
            &Path::new(RECOVERY_DIR).join(&name),
            &local,
        );
        local
    };
    let read = |path: PathBuf| {
        std::fs::read(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()))
    };
    // The tool writes manifests in the text format of `state-tool manifest`,
    // whereas the canister takes them protobuf encoded.
    let manifest = |path: PathBuf| {
        let file =
            File::open(&path).unwrap_or_else(|e| panic!("failed to open {}: {e}", path.display()));
        let (version, file_table, chunk_table, _) = parse_manifest(file)
            .unwrap_or_else(|e| panic!("failed to parse the manifest {}: {e}", path.display()));
        encode_manifest(&Manifest::new(version, file_table, chunk_table))
    };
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
    // the registry versions that the canister takes with the artifacts.
    let merged_registry_version = cup_contents(d, latest_version.get()).version.get();
    let s_cup_contents = cup_contents(s, latest_version.get());
    assert!(
        s_cup_contents.value.is_none(),
        "the registry still holds the CUP contents of subnet S"
    );
    let source_deletion_registry_version = s_cup_contents.version.get();
    let artifacts = [
        (
            Artifact::SourceCup,
            read(fetch(format!("halting_cup_{s}.pb"))),
        ),
        (
            Artifact::SourceManifest,
            manifest(fetch(format!("{s}.manifest"))),
        ),
        (
            Artifact::DestinationCup,
            read(fetch(format!("halting_cup_{d}.pb"))),
        ),
        (
            Artifact::DestinationManifest,
            manifest(fetch(format!("{d}.manifest"))),
        ),
        (
            Artifact::MergedManifest,
            manifest(fetch("merged.manifest".to_string())),
        ),
    ];

    let wasm = std::fs::read(get_dependency_path_from_env(
        "SUBNET_MERGING_CANISTER_WASM_PATH",
    ))
    .expect("failed to read the subnet merging canister");
    let nns_node = env
        .topology_snapshot()
        .root_subnet()
        .nodes()
        .next()
        .unwrap();
    let merge = runtime.block_on(async {
        let agent = assert_create_agent(nns_node.get_public_url().as_str()).await;
        let canister_id = create_canister(&agent, nns_node.effective_canister_id()).await;
        let init_args = InitArgs {
            whitelist: vec![agent.get_principal().unwrap()],
        };
        install_canister(&agent, canister_id, &wasm, Encode!(&init_args).unwrap()).await;
        info!(
            logger,
            "Installed the subnet merging canister {canister_id}"
        );

        for (artifact, bytes) in &artifacts {
            for (index, chunk) in bytes.chunks(CHUNK_SIZE).enumerate() {
                let args = AppendChunkArgs {
                    artifact: *artifact,
                    offset: (index * CHUNK_SIZE) as u64,
                    chunk: chunk.to_vec(),
                };
                agent
                    .update(&canister_id, "append_chunk")
                    .with_arg(Encode!(&args).unwrap())
                    .call_and_wait()
                    .await
                    .unwrap_or_else(|e| panic!("failed to upload a chunk of {artifact:?}: {e}"));
            }
            info!(logger, "Uploaded {artifact:?} ({} bytes)", bytes.len());
        }
        let args = SubmitMergeArgs {
            source_subnet_id: s.get().0,
            destination_subnet_id: d.get().0,
            merged_registry_version,
            source_deletion_registry_version,
        };
        agent
            .update(&canister_id, "submit_merge")
            .with_arg(Encode!(&args).unwrap())
            .call_and_wait()
            .await
            .unwrap_or_else(|e| panic!("the subnet merging canister rejected the merge: {e}"));

        // In replicated mode, as users have to call it to rely on its
        // response.
        let reply = agent
            .update(&canister_id, "get_merge")
            .with_arg(Encode!(&s.get().0).unwrap())
            .call_and_wait()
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

    // The halting CUPs are the ones the tool recorded.
    let halting_cup = |subnet_id: SubnetId| {
        let path = local_dir.join(format!("halting_cup_{subnet_id}.pb"));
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

    assert_eq!(
        merge.source_deletion_registry_version,
        source_deletion_registry_version
    );

    // The canister checked the merge against the registry. The checks below
    // make the same checks independently, with the registry client of the
    // test driver (see `rs/subnet_merging_canister/README.md`). 1: both subnets
    // halted at their CUPs.
    for cup in [&merge.source_cup, &merge.destination_cup] {
        let subnet_id = SubnetId::from(PrincipalId(cup.subnet_id));
        let version = RegistryVersion::from(cup.registry_version);
        assert_eq!(
            registry_client
                .get_halt_at_cup_height(subnet_id, version)
                .unwrap_or_else(|e| panic!(
                    "failed to read the subnet record of {subnet_id} at version {version}: {e}"
                )),
            Some(true),
            "subnet {subnet_id} is not halted at its CUP, i.e. at registry version {version}",
        );
    }
    // 2: `D` was recovered from the merged CUP, at the registry version of that
    // CUP, and from no other CUP after halting.
    let recovery = cup_contents(d, merge.merged_cup.registry_version);
    assert_eq!(
        recovery.version.get(),
        merge.merged_cup.registry_version,
        "the CUP contents of subnet D did not change at the registry version of the merged CUP",
    );
    let Some(CupType::Recovery(recovery_args)) = recovery.value.and_then(|c| c.cup_type) else {
        panic!(
            "the CUP contents of subnet D at the registry version of the merged CUP are not for a recovery"
        );
    };
    assert_eq!(
        merge.merged_cup,
        CupInfo {
            subnet_id: d.get().0,
            height: recovery_args.height,
            time_nanos: recovery_args.time,
            registry_version: recovery.version.get(),
            state_hash: recovery_args.state_hash,
        },
        "the merged CUP is not the recovery CUP of subnet D",
    );
    let previous = cup_contents(d, merge.merged_cup.registry_version - 1);
    assert!(
        previous.version.get() <= merge.destination_cup.registry_version,
        "the CUP contents of subnet D changed at version {} after it halted",
        previous.version,
    );
    // 3: `S` was not recovered after halting, up to its deletion.
    for version in merge.source_cup.registry_version + 1..=latest_version.get() {
        let record = cup_contents(s, version);
        assert!(
            record.value.is_none() || record.version.get() <= merge.source_cup.registry_version,
            "the CUP contents of subnet S changed at version {} after it halted",
            record.version,
        );
    }

    info!(
        logger,
        "Step 5 done: the subnet merging canister recorded the merge, which passes the checks \
         against the registry"
    );
}
