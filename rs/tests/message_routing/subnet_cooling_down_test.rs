/* tag::catalog[]
Title:: Draining and halting a subnet that is "cooling down", downloading,
validating and merging the states of the subnets to merge, rerouting the
canister ID ranges of the subnet, recovering the subnet it is merged into at
the merged state, and deleting the subnet, with the subnet merging tool.

Goal:: Verify that a subnet holding what a subnet merge has to drain violates
the individual terms of the "merge readiness" condition, i.e. that the
condition the subnet merging tool waits for before merging such a subnet away
is one that the subnet does not satisfy to begin with; and that once the tool
(`rs/recovery/subnet_merging`) has labeled the subnet "cooling down", the
subnet rejects ingress messages and query calls, the tool eventually finds the
condition to hold, and it then halts the subnet and the subnet it is told to
merge it into at their next CUP, downloads and validates the state each halted
at, assembles the merged state from them, has the canister ID ranges of the
subnet rerouted to the subnet it is merged into, proposes the recovery CUP of
that subnet at the merged state, uploads the merged state to a node of that
subnet, waits until that node reports the recovery CUP, and unhalts that
subnet, after which the canisters of the cooling down subnet are served by the
subnet it is merged into, and, once every other subnet routes them there,
deletes the cooling down subnet. The cooling down subnet also holds calls
waiting for responses that never arrive: they are not drained, but make it
possible to assert that a subnet merge populates the ingress history properly.
Finally, the cooling down subnet is in the middle of executing ingress
messages when it starts cooling down: it holds these executions as paused or
aborted ones (the checkpoint it halts at aborts the former), and the subnet it
is merged into has to finish them.

The subnet that is cooled down, i.e. the one that is merged away, is
called `S`, and the Application subnet the tool is told to merge `S` into is
called `D`. `S` exchanges the same calls with `D` as with a third Application
subnet `O`, which is not part of the merge: once the merge goes ahead, the
messages and calls between `D` and the canisters of `S` become messages and
calls within the destination subnet, whereas those between `O` and the
canisters of `S` have to be rerouted to `D` by a subnet that is not itself
part of the merge.

The tool submits its proposals through `ic-admin`, with the test neuron.

"Executing" an update call below always means submitting it as an ingress
message without waiting for it to complete: most of the calls of this test are
never meant to complete.

Runbook::
0. Set up an IC with an NNS subnet (with the NNS canisters installed) and three
   Application subnets `S`, `D` and `O`, of `SUBNET_SIZE` nodes each, and an API
   boundary node. The test talks to the canisters through the API boundary node,
   which routes each request to a replica of the subnet hosting the canister.
1. Install two universal canisters on `S` and one on each of `D` and `O`:
   `USD` and `USO` on `S`, `UDS` on `D` and `UOS` on `O`.
2. Make an ingress call to each of them with a payload that calls its peer on
   another subnet in a loop: `USD` and `UDS` call each other, and so do `USO`
   and `UOS`.
3. Wait until all loops have completed a few iterations, i.e. messages are
   actually flowing between `S` and each of `D` and `O` in both directions.
4. Install the universal canisters of the steps below (`U1`, `U3`, `U5`, `U6`,
   `U9`, `U10` and the `BURN_MESSAGES` canisters `U12_i` on `S`, `U4` and `U7`
   on `D`, `U8` and `U11` on `O`) and create two empty canisters `U2a` and
   `U2b` on `S`, controlled by `U1`.
5. Start the endless loops, each of which calls the management canister's
   `canister_status` method for the looping canister over and over until the
   global data of that canister is set to `LOOP_BREAK_TRIGGER`, which this test
   never does:
   a. execute an update call on `U3` (on `S`) with the loop as its payload;
   b. execute an update call on `U4` (on `D`) that calls `U5` (on `S`) with the
      loop as its payload, so that `S` holds a canister looping in a call from
      another subnet that it can never respond to;
   c. execute an update call on `U6` (on `S`) that calls `U7` (on `D`) with the
      loop as its payload, so that `S` holds a canister waiting for a response
      from another subnet that never arrives;
   d. execute an update call on `U8` (on `O`) that calls `U9` (on `S`), like b;
   e. execute an update call on `U10` (on `S`) that calls `U11` (on `O`), like
      c.
   Wait until all of these loops are running.
6. Execute an update call on `U1` that makes two calls to the management
   canister's `install_code` method, one per `U2x`, in mode `install`, with the
   universal canister module and an `arg` that makes `canister_init` burn
   `INIT_INSTRUCTIONS` instructions. Wait until both requests have left
   `U1`'s output queue, i.e. until one of them is executing and the other is
   enqueued in `S`'s subnet input queues. This comes right before step 7
   because the other one stays enqueued only for as long as the first one
   executes, i.e. for a fixed number of rounds.
7. Evaluate the terms of the "merge readiness" condition for `S` and check that
   none of the `VIOLATED_CONDITIONS` holds: `D` and `O` hold messages in their
   streams to `S` and `S` holds messages in its own streams (the loops of step
   2), the ingress history holds terminal entries (the calls of the steps above
   that did complete), `S`'s subnet input queues hold messages (`U1`'s
   `install_code` requests) and its subnet call context manager holds call
   contexts (the `install_code` calls that are executing). The remaining three
   terms are expected to hold and are only logged; `VIOLATED_CONDITIONS` says
   why.
8. Execute an update call on every `U12_i` that burns `burn_instructions()`
   instructions, i.e. that executes over many rounds, and wait until each of
   these calls has been `processing`, i.e. has started executing (a call `S`
   already finished, with an error for exceeding the instruction limit, has
   been). Each goes to a canister of its own, so that none waits behind another
   one in an ingress queue (and times out there). `S` can only finish a few of
   them before it starts cooling down; a cooling down subnet executes no
   canister messages, so the checkpoint `S` halts at holds the others as
   aborted executions. From their submission until step 11, every reject of
   one of these calls is recorded: the one a submission returns, if the call
   finishes before the submission does, and any `S` reports when polled for
   their statuses.
   Then hand over to the subnet merging tool, which runs all of its steps one
   at a time, in the order in which `StepType` declares them; the checks below
   are made in between its steps, right after the step each of them names. The
   following steps of the tool are executed:
   `CoolDownSourceSubnet`, which labels `S` as "cooling down", and
   `CheckRegistryForCoolingDownFlag`, which records the registry version `V`
   at which it reads the label back.
9. After `CheckRegistryForCoolingDownFlag`: wait until `S` rejects ingress
   messages, and then until it rejects query calls too.
10. The following step of the tool is executed: `CheckMergeReadiness`, which
   waits until `S` is "merge ready" for `V`, i.e. until every term of the
   condition of step 7 holds.
11. After `CheckMergeReadiness`: check that the loops of `UDS` and `UOS` of step
   2 are stalled, i.e. that their iteration counters do not advance, as read
   via queries to `D` and `O`. The counters of `USD` and `USO` cannot be read,
   as `S` rejects query calls. Then stop recording the rejects of the update
   calls of step 8, and check that `S` reports the ingress message of each of
   them as either `processing`, i.e. its execution is paused or aborted (the
   checkpoint `S` halts at aborts the paused ones), or unknown, but only if a
   reject of it for exceeding the instruction limit was recorded, i.e. `S`
   finished it and the status was pruned (merge readiness allows no other
   status); and that at least one of them is `processing`. These statuses no longer change, as a
   cooling down subnet executes no canister messages.
12. The following steps of the tool are executed: `HaltSourceSubnetAtCupHeight`
   and `HaltDestinationSubnetAtCupHeight`, which set the `halt_at_cup_height`
   flag of `S` and `D`, and `WaitForHaltingCupOnSourceSubnet` and
   `WaitForHaltingCupOnDestinationSubnet`, which wait until the node of each
   subnet that its state would be downloaded from serves the halting CUP.
13. After `WaitForHaltingCupOnDestinationSubnet`: check that both subnets are
   halted, i.e. that every one of their nodes certifies the height its subnet
   halts at and none goes past it, even after `HALT_OBSERVATION_PERIOD`.
14. The following steps of the tool are executed, over SSH with the admin key
   (or locally, if the tool runs on the node):
   `Stop{Source,Destination}Replica`, which wait until the node of each subnet
   holds a finished checkpoint at the height of the CUP its subnet halts at
   and then stop its replica;
   `DownloadStateFrom{Source,Destination}Subnet`, which download the
   checkpoint at the height of the CUP each subnet halted at; and
   `Validate{Source,Destination}SubnetCup`, which validate each downloaded state
   against the CUP its subnet halted at and the subnet's public key in the NNS
   signed state tree.
15. The following steps of the tool are executed:
   `ComputeExpectedMergedManifest`, which derives the manifest the merged state
   is expected to have from the manifests of the two validated states; and
   `MergeStates`, which assembles the merged state locally, as a checkpoint
   holding the state of `D` with the canisters and canister snapshots of `S`
   added to it, and checks that its manifest has the expected root hash.
   Neither subnet nor the registry is touched.
16. After `MergeStates`: check that the merged state is a single checkpoint that
   holds exactly the canisters of the two downloaded checkpoints of `S` and `D`.
17. The following steps of the tool are executed:
   `CheckMergedStateInvariants`, which loads the merged state and checks that
   the invariants of the replicated state hold for it, that it does not exceed
   any capacity of `D`, and that the adjustments of the first round after the
   merge raise no critical error and leave an ingress history with exactly
   the entries of those of the downloaded states of `S` and `D`;
   `MergeSubnets`, which
   submits a proposal rerouting the canister ID ranges of `S` to `D`, and
   `CheckRegistryForRoutingTableEntry`, which waits until the registry routes
   no canister ID range to `S` anymore and records the registry version at
   which it read this.
18. After `CheckRegistryForRoutingTableEntry`: check that the registry version
   the tool recorded is recorded for `S`, is newer than the one at which `S`
   was labeled "cooling down", and is one at which the registry routes no
   canister ID range to `S` and every canister ID range `S` started out with
   to `D`.
19. The following step of the tool is executed:
   `ProposeCupForDestinationSubnet`, which submits a proposal for a recovery CUP
   of `D` at the merged state. The CUP is stamped with the time it is proposed
   at, which the tool checks to be past the times of the CUPs both subnets
   halted at. Executing the proposal runs a fresh DKG for the nodes of `D`.
20. After `ProposeCupForDestinationSubnet`: wait until the registry holds the
   recovery CUP contents of `D`, which it only does once the fresh DKG for `D`
   has completed. Check their height, state hash and time:
   * The height is the one of the merged checkpoint, which is above the heights
     both subnets halted at.
   * The state hash is the one of the merged checkpoint, computed from the
     checkpoint itself rather than read from the manifest the tool wrote.
   * The time is past the times of the CUPs both subnets halted at.

   Recovering a subnet that was instructed to halt at its next CUP replaces
   that instruction with a plain halt, so also check that `D` is halted: it
   stays halted until `UnhaltDestinationSubnet`.
21. Execute `UploadStateToDestinationSubnet`, which uploads the merged state to `D`'s
   node, replacing the state directory holding the checkpoint it halted at.
22. Execute `RestartDestinationReplica` to set permissions on the installed
   state and start the vault and replica on that node.
23. After `RestartDestinationReplica`: check that the checkpoints directory
   of `D`'s node holds no checkpoint below the merged checkpoint, i.e. the one
   `D` halted at was replaced, and that the replica on that node is running
   again at or above the height of the merged checkpoint.
24. The following steps of the tool are executed:
   `WaitForCupOnDestinationSubnet`, which waits until `D`'s node reports the
   recovery CUP, i.e. it came up on the merged state, and
   `UnhaltDestinationSubnet`, which submits a proposal unhalting `D`.
25. After `UnhaltDestinationSubnet`: check that the call loops of `UDS` and
   `UOS` of step 2, stalled since step 11, advance again. Their peers `USD` and
   `USO` were hosted by `S` and are served by `D` now: `UDS`'s loop only
   advances once `D` executes again, and `UOS`'s loop once the calls from `O`
   to a canister of `S` are responded to again. Then wait until `D` finishes
   one of the executions of step 8 that `S` aborted, i.e. until `D` reports a
   terminal status for one of their ingress messages: each runs out of
   instructions, so this is an error. Meanwhile, check that `D` reports the
   ingress message of every execution `S` aborted as `processing` until it
   finishes it, and those `S` finished as unknown. The merged state holds the
   ingress history of `D` alone, so it is the first round on the merged state
   that records the former as `processing`: a replica of `D` that has not
   certified that round yet still reports them as unknown, so the statuses are
   read again if any of them is.
26. The following steps of the tool are executed:
   `CheckRegistryVersionOnAllSubnets`, which waits until every subnet other
   than `S` has reached the registry version recorded by
   `CheckRegistryForRoutingTableEntry` on a quorum of its replicas, i.e. routes
   the canisters of `S` to `D`, `DeleteSourceSubnet`, which submits a proposal
   deleting `S`, and `CheckRegistryForSourceSubnetDeletion`, which waits until
   the registry no longer holds `S`.
27. After `CheckRegistryForSourceSubnetDeletion`: check that the registry the
   test driver observes no longer holds `S` either. After `StartSourceNode`,
   check that the source download node has wiped its state and local CUP.
28. After the tool's last step, `Cleanup`: check that the recovery directory of
   the tool is still there, but empty.

Success::
Every term of the "merge readiness" condition that this scenario exercises is
violated before `S` starts cooling down; `S` then rejects ingress messages and
query calls and becomes "merge ready", and the loops of `UDS` and `UOS` of step
2 are stalled; the tool then halts `S` and `D` at their next CUP, the states it
downloads from them pass validation, the merged state it assembles from them
holds exactly the canisters of both, and the registry version the tool records
routes the canister ID ranges of `S` to `D`; and the registry holds the
recovery CUP contents of `D` at the merged state, with `D` halted; the replica
on `D`'s node runs on the merged state the tool uploaded to it; and once `D` is
unhalted, the call loops of `UDS` and `UOS` advance again, and `D` finishes an
execution that `S` aborted, reporting the ingress messages of the others as
`processing`; finally, `S` is deleted and the recovery directory of the tool
is empty.

end::catalog[] */

mod subnet_merging_checks;

use anyhow::{Result, anyhow, bail};
use candid::Principal;
use ic_agent::agent::{RejectCode, RejectResponse, RequestStatusResponse};
use ic_agent::{Agent, AgentError, RequestId};
use ic_config::subnet_config::SchedulerConfig;
use ic_consensus_system_test_utils::node::assert_node_is_unassigned;
use ic_error_types::ErrorCode;
use ic_protobuf::registry::subnet::v1::catch_up_package_contents::CupType;
use ic_recovery::{
    CHECKPOINTS, IC_STATE, RECOVERY_DIRECTORY_NAME, RecoveryArgs, get_node_metrics,
    registry_helper::{RegistryHelper, RegistryPollingStrategy},
    util::DataLocation,
};
use ic_registry_client_helpers::{routing_table::RoutingTableRegistry, subnet::SubnetRegistry};
use ic_registry_subnet_type::SubnetType;
use ic_subnet_merging::metrics_helper::{
    Labels, MetricsByReplica, ScrapeError, fetch_available_metrics, replica_values,
};
use ic_subnet_merging::readiness::{
    Condition, METRIC_SUBNET_CALL_CONTEXTS, METRIC_SUBNET_INPUT_QUEUE_MESSAGES, SubnetNodeIps,
    Term, evaluate_merge_readiness,
};
use ic_subnet_merging::subnet_merging::{StepType, SubnetMerging, SubnetMergingArgs};
use ic_subnet_tools::utils::{get_cup, get_state_hash};
use ic_system_test_driver::driver::constants::SSH_USERNAME;
use ic_system_test_driver::driver::driver_setup::SSH_AUTHORIZED_PRIV_KEYS_DIR;
use ic_system_test_driver::driver::group::SystemTestGroup;
use ic_system_test_driver::driver::ic::{InternetComputer, Subnet};
use ic_system_test_driver::driver::test_env::TestEnv;
use ic_system_test_driver::driver::test_env_api::{
    HasPublicApiUrl, HasRegistryVersion, HasTopologySnapshot, IcNodeContainer, IcNodeSnapshot,
    NnsInstallationBuilder, READY_WAIT_TIMEOUT, RETRY_BACKOFF, SubnetSnapshot, TopologySnapshot,
    get_guestos_img_version,
};
use ic_system_test_driver::retry_with_msg_async;
use ic_system_test_driver::systest;
use ic_system_test_driver::util::{UniversalCanister, create_canister, set_controller};
use ic_types::{Height, NumInstructions, PrincipalId, RegistryVersion, consensus::HasHeight};
use ic_universal_canister::management::InstallMode;
use ic_universal_canister::{
    CallInterface, PayloadBuilder, call_args, get_universal_canister_wasm, management, wasm,
};
use slog::{Logger, info};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use strum::IntoEnumIterator;
use tokio::{runtime::Runtime, task::JoinSet};

/// The value of the `type` label selecting the `install_code` call contexts of
/// `METRIC_SUBNET_CALL_CONTEXTS`.
const LABEL_INSTALL_CODE: &str = "install_code";

/// Number of loop iterations each universal canister must have completed before
/// the conditions are evaluated, so that the loops are known to be making
/// cross-subnet calls by then.
const MIN_LOOP_ITERATIONS: u64 = 3;

/// One billion, the unit `INIT_INSTRUCTIONS` is expressed in.
const B: u64 = 1_000_000_000;

/// The names of the canisters `U1` installs code on.
/// Two of them, so that while one executes (holding a call context), the other
/// waits in the subnet input queues.
const INSTALL_CODE_TARGETS: [&str; 2] = ["U2a", "U2b"];

/// Instructions the `canister_init` of every canister installed by `U1` burns,
/// i.e. how long each of `U1`'s `install_code` calls runs. The point is to make
/// them as long-running as possible, so that the subnet holds `install_code`
/// calls that span hundreds of rounds, i.e. calls that a merge would have to
/// drain before it can go ahead.
///
/// An `install_code` message may consume at most
/// `MAX_INSTRUCTIONS_PER_INSTALL_CODE` = 300B instructions on an Application
/// subnet (`rs/config/src/subnet_config.rs`) and that budget also has to cover
/// compiling the module; hence the budget for `canister_init` has to leave room
/// for it.
const INIT_INSTRUCTIONS: u64 = 295 * B;

/// The number of canisters `U12_i`, i.e. of update calls of step 8. As these
/// share the few execution cores of `S`, executing all of them takes well past
/// the time `S` starts cooling down, which follows right after step 8.
const BURN_MESSAGES: usize = 100;

/// The global data value that would end the endless loops of `U3`, `U5`, `U7`,
/// `U9` and `U11`. The test never sets it, so those loops never end.
const LOOP_BREAK_TRIGGER: &[u8] = b"break";

/// The number of nodes of every subnet. More than one so that the terms of the
/// merge readiness condition, which must hold together on the same quorum of
/// the replicas of a subnet, range over more than one replica.
const SUBNET_SIZE: usize = 4;

/// The DKG interval length of all subnets, i.e. one less than the
/// distance between two consecutive checkpoints (and CUPs). The default is long
/// enough for an `install_code` burning `INIT_INSTRUCTIONS` to complete within
/// one interval, which matters because a paused `install_code` is aborted at
/// every checkpoint and has to start over afterwards.
const DKG_INTERVAL_LENGTH: u64 = 499;

/// How long the terms of the merge readiness condition are evaluated for before
/// the test gives up on seeing all of `VIOLATED_CONDITIONS` violated at once,
/// and how long it waits in between two evaluations. Longer than a driver retry
/// because every evaluation scrapes the metrics of all subnets.
const CONDITIONS_TIMEOUT: Duration = Duration::from_secs(120);
const CONDITIONS_BACKOFF: Duration = Duration::from_secs(5);

/// How long the test waits for `U1`'s `install_code` requests to be inducted,
/// and how long it waits in between two checks. Induction takes a few rounds,
/// so this is much shorter than a driver retry.
const INDUCTION_TIMEOUT: Duration = Duration::from_secs(60);
const INDUCTION_BACKOFF: Duration = Duration::from_secs(1);

/// The directory the merging tool works in, relative to the base directory of
/// the test environment.
const MERGING_DIR: &str = "subnet_merging";

/// The duration of a round that the timeouts counted in rounds assume. Every
/// subnet is `Subnet::fast`, i.e. aims at rounds of a fraction of this; the
/// rest is slack for slow testnets.
const ROUND_MILLIS: u64 = 800;

/// The number of rounds in two DKG intervals, the most it takes a subnet to
/// reach the CUP it is instructed to halt at.
const TWO_DKG_INTERVALS: u64 = 2 * (DKG_INTERVAL_LENGTH + 1);

/// Timeout for the subnet to become "merge ready". The binding terms are the
/// `install_code` calls of step 6, which take a couple of hundred rounds each
/// (and are executed one at a time, as at most one long-running `install_code`
/// makes progress per round), and the ingress history, which only becomes free
/// of terminal statuses once the entries of the ingress messages submitted
/// before the subnet started cooling down are pruned, i.e. at their (up to
/// `MAX_INGRESS_TTL` = 5 minutes away) expiry times. Hence `MAX_INGRESS_TTL`
/// plus 400 rounds. The 400 rounds cover the `install_code` calls: each burns
/// `INIT_INSTRUCTIONS` at 2B instructions per round, i.e. takes about 150
/// rounds. The two are added up, as the TTL only starts ticking once the
/// `install_code` calls finish.
const MERGE_READY_TIMEOUT: Duration = Duration::from_millis(5 * 60 * 1000 + 400 * ROUND_MILLIS);
/// Timeout for the registry to reflect a proposal that `ic-admin` reported as
/// executed. Also bounds the wait for the recovery CUP contents of `D`, which
/// the registry only holds once the NNS subnet has completed a fresh DKG for
/// `D`: the NNS subnet runs that DKG in its data blocks, i.e. within a few
/// rounds of the proposal's execution.
const REGISTRY_TIMEOUT: Duration = Duration::from_secs(120);
/// How long the merging tool waits between two evaluations of a condition it
/// waits for. Longer than a driver retry because every evaluation scrapes the
/// metrics of all subnets.
const POLL_INTERVAL: Duration = Duration::from_secs(10);
/// Timeout for a subnet to reach the CUP it halts at. As a DKG summary takes
/// its registry version from the previous summary, that CUP is up to two DKG
/// intervals away. Shorter than the default of the tool so that the test fits
/// into the timeout of its Bazel target.
const HALT_TIMEOUT: Duration = Duration::from_millis(TWO_DKG_INTERVALS * ROUND_MILLIS);

/// Timeout for the call loops of `UDS` and `UOS` to advance again once `D` is
/// unhalted (step 25): the nodes of `D` have to pick up the registry version
/// unhalting `D`, and `O` has to deliver the calls of `UOS` to `D`.
const LOOPS_RESUMED_TIMEOUT: Duration = Duration::from_secs(180);

/// Timeout for `D` to finish one of the executions of step 8 that `S` aborted
/// (step 25). By the time it is waited for, `D` executes again (the call loops
/// of `UDS` and `UOS` advance). An aborted execution starts over from the
/// beginning, and the scheduler runs the long executions with the most executed
/// rounds first (up to `scheduler_cores` of them at once), so it keeps the one
/// furthest along going until it finishes, i.e. for about 20 rounds
/// (`burn_instructions()`, 40B, at 2B instructions per round); the rest is
/// slack.
const ABORTED_EXECUTION_FINISHED_TIMEOUT: Duration = Duration::from_millis(120 * ROUND_MILLIS);

/// How long the loops of `UDS` and `UOS` are observed to be stalled (step 11).
const STALL_OBSERVATION_PERIOD: Duration = Duration::from_secs(15);

/// How long the certified heights of the nodes of `S` and `D` are observed to
/// stay at the height their subnet halts at (step 13).
const HALT_OBSERVATION_PERIOD: Duration = Duration::from_secs(30);

/// Timeouts of the test itself, above the sum of the timeouts of its steps,
/// so that a stuck step fails with its own error. The sum is dominated by
/// `MERGE_READY_TIMEOUT`, `HALT_TIMEOUT`, the replica restart timeout (300s),
/// the wait of `WaitForCupOnDestinationSubnet` for the recovery CUP (35 polls
/// 15s apart, about 525s), `LOOPS_RESUMED_TIMEOUT`,
/// `ABORTED_EXECUTION_FINISHED_TIMEOUT` and three registry waits after
/// unhalting (including the driver's). The source download node has up to 420s
/// to wipe its state and trim its filesystem after its services start.
/// `HALT_TIMEOUT` is counted once although it applies to each of the two
/// subnets: both are scheduled to halt before either is waited for, so the two
/// waits overlap. The overall timeout additionally covers the setup (booting
/// the IC and installing the NNS) and has to stay below the 3600s of the
/// `eternal` timeout of the Bazel target, which also covers what runs outside
/// of the test driver's own timeouts.
const PER_TEST_TIMEOUT: Duration = Duration::from_secs(3350);
const OVERALL_TIMEOUT: Duration = Duration::from_secs(3500);

/// The conditions this scenario violates, i.e. the ones step 7 checks. This
/// includes `CommonQuorum`, since the replicas do not satisfy the individual
/// conditions together. The three that are missing are expected to hold:
///
/// * `RegistryVersion`, because step 7 evaluates the condition at the version
///   of the test's topology snapshot, which every subnet has long observed,
///   rather than at the version labeling `S` as "cooling down", which only
///   exists from step 8 on.
/// * `SubnetOutputQueues`, because the stream builder routes the responses of
///   the management canister out of the subnet output queues in the same round
///   they are produced in, i.e. before the metrics are observed on the state
///   committed at the end of that round. It only holds on to a response whose
///   stream is full or whose destination subnet is cooling down while this one
///   is not, and the responses of this scenario all go into the loopback
///   stream, which is never considered full.
/// * `RefundPool`, because nothing in this scenario produces an anonymous
///   refund, and the pool only holds on to refunds whose destination subnet
///   is cooling down while this one is not, or whose stream is full (which
///   would require a more complex test setup).
const VIOLATED_CONDITIONS: [Condition; 6] = [
    Condition::IncomingStreams,
    Condition::OutgoingStreams,
    Condition::IngressHistory,
    Condition::SubnetInputQueues,
    Condition::SubnetCallContexts,
    Condition::CommonQuorum,
];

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
    let subnet = |subnet_type| {
        Subnet::fast(subnet_type, SUBNET_SIZE)
            .with_dkg_interval_length(Height::from(DKG_INTERVAL_LENGTH))
    };
    InternetComputer::new()
        .add_subnet(subnet(SubnetType::System))
        .add_subnet(subnet(SubnetType::Application))
        .add_subnet(subnet(SubnetType::Application))
        .add_subnet(subnet(SubnetType::Application))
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
    // The agent is reused by all asynchronous checks, so these run on a
    // single runtime. The steps of the merging tool create runtimes of their
    // own, so they run outside of it.
    let runtime = Runtime::new().expect("failed to create a tokio runtime");

    // The three Application subnets: `S` is the one that is set up to be
    // cooled down and merged away, and `D` is the one it is merged into. `S`
    // exchanges the same calls with `D` as with `O`, which is not part of the
    // merge.
    let app_subnets: Vec<_> = env
        .topology_snapshot()
        .subnets()
        .filter(|subnet| subnet.subnet_type() == SubnetType::Application)
        .collect();
    assert_eq!(
        app_subnets.len(),
        3,
        "expected exactly 3 Application subnets"
    );
    let s_subnet = app_subnets[0].clone();
    let d_subnet = app_subnets[1].clone();
    let o_subnet = app_subnets[2].clone();
    let api_bn = subnet_merging_checks::api_boundary_node(&env.topology_snapshot());
    let agent = runtime.block_on(api_bn.build_default_agent_async());

    let context = runtime.block_on(prepare(&env, s_subnet, d_subnet, o_subnet, &agent));
    cool_down(&env, &context, &runtime);
}

/// Everything the checks made in between the steps of the merging tool need
/// from the phase that set the scenario up.
struct Context<'a> {
    logger: Logger,
    s_subnet: SubnetSnapshot,
    /// The subnet `S` is merged into.
    d_subnet: SubnetSnapshot,
    /// The agent talking to the API boundary node. Consecutive requests to the
    /// same canister can be answered by different replicas of its subnet, one
    /// of which can lag behind the other.
    agent: &'a Agent,
    /// A canister on `S` calling another subnet in a loop, `USO`.
    uso: UniversalCanister<'a>,
    /// The canisters on `D` and `O` calling `S` in a loop, `UDS` and `UOS`.
    uds: UniversalCanister<'a>,
    uos: UniversalCanister<'a>,
    /// The canisters on `S` executing the update calls of step 8, the `U12_i`.
    burn_canisters: Vec<Principal>,
}

/// An ingress message, and the canister it is addressed to.
#[derive(Clone)]
struct IngressMessage {
    /// The name of the canister the message is addressed to.
    name: String,
    receiver: Principal,
    message_id: RequestId,
}

/// The rejects of the update calls of step 8 that have been seen, by the IDs of
/// their ingress messages.
type SeenRejects = Arc<Mutex<BTreeMap<RequestId, RejectResponse>>>;

/// Steps 1 to 7: set the scenario up and check that `S` violates the
/// individual conditions for merging it away.
async fn prepare<'a>(
    env: &TestEnv,
    s_subnet: SubnetSnapshot,
    d_subnet: SubnetSnapshot,
    o_subnet: SubnetSnapshot,
    agent: &'a Agent,
) -> Context<'a> {
    let logger = env.logger();
    let topology = env.topology_snapshot();
    let s_node = s_subnet.nodes().next().unwrap();
    let d_node = d_subnet.nodes().next().unwrap();
    let o_node = o_subnet.nodes().next().unwrap();
    info!(
        logger,
        "Subnets under test:\n  S={}\n  D={}\n  O={}\n  NNS={}",
        s_subnet.subnet_id,
        d_subnet.subnet_id,
        o_subnet.subnet_id,
        topology.root_subnet_id(),
    );

    let s_id = s_node.effective_canister_id();
    let d_id = d_node.effective_canister_id();
    let o_id = o_node.effective_canister_id();

    // Step 1: Install two universal canisters on `S` and one on each of `D`
    // and `O`.
    info!(
        logger,
        "Step 1: Installing universal canisters USD, USO, UDS and UOS"
    );
    let usd = UniversalCanister::new_with_retries(agent, s_id, &logger).await;
    let uso = UniversalCanister::new_with_retries(agent, s_id, &logger).await;
    let uds = UniversalCanister::new_with_retries(agent, d_id, &logger).await;
    let uos = UniversalCanister::new_with_retries(agent, o_id, &logger).await;
    info!(
        logger,
        "Step 1 done: USD={}, USO={} on S; UDS={} on D; UOS={} on O",
        usd.canister_id(),
        uso.canister_id(),
        uds.canister_id(),
        uos.canister_id(),
    );

    // Step 2: Start a loop of calls to the peer on the other subnet on every
    // universal canister of step 1.
    info!(
        logger,
        "Step 2: Starting the USD <-> UDS and USO <-> UOS call loops"
    );
    start_call_loop(&usd, uds.canister_id()).await;
    start_call_loop(&uds, usd.canister_id()).await;
    start_call_loop(&uso, uos.canister_id()).await;
    start_call_loop(&uos, uso.canister_id()).await;
    info!(logger, "Step 2 done: all call loops started");

    // Step 3: Wait until all loops have completed a few iterations.
    info!(
        logger,
        "Step 3: Waiting for {MIN_LOOP_ITERATIONS} iterations of all call loops"
    );
    for (canister, name) in [(&usd, "USD"), (&uds, "UDS"), (&uso, "USO"), (&uos, "UOS")] {
        retry_with_msg_async!(
            format!("waiting for {MIN_LOOP_ITERATIONS} iterations of {name}'s call loop"),
            &logger,
            READY_WAIT_TIMEOUT,
            RETRY_BACKOFF,
            || async {
                let iterations = global_counter(canister).await?;
                if iterations < MIN_LOOP_ITERATIONS {
                    bail!("{name}'s call loop is at iteration {iterations}");
                }
                Ok(())
            }
        )
        .await
        .unwrap_or_else(|e| panic!("{name}'s call loop did not make progress: {e}"));
    }
    info!(logger, "Step 3 done: all call loops are making progress");

    // Step 4: Install all the canisters of the steps below. Every installation
    // has to happen before step 6 starts `U1`'s `install_code` calls: at most
    // one long-running `install_code` makes progress per round, and while one
    // is in progress no other `install_code` on the same subnet is executed at
    // all, so any installation attempted here later would be stuck behind
    // `U1`'s calls for as long as they run.
    info!(
        logger,
        "Step 4: Installing U1, U3, U5, U6, U9, U10, the {BURN_MESSAGES} U12_i on S, U4, U7 on \
         D and U8, U11 on O, and creating {} canisters for U1 to install code on",
        INSTALL_CODE_TARGETS.len(),
    );
    let u1 = UniversalCanister::new_with_retries(agent, s_id, &logger).await;
    let u3 = UniversalCanister::new_with_retries(agent, s_id, &logger).await;
    let u4 = UniversalCanister::new_with_retries(agent, d_id, &logger).await;
    let u5 = UniversalCanister::new_with_retries(agent, s_id, &logger).await;
    let u6 = UniversalCanister::new_with_retries(agent, s_id, &logger).await;
    let u7 = UniversalCanister::new_with_retries(agent, d_id, &logger).await;
    let u8 = UniversalCanister::new_with_retries(agent, o_id, &logger).await;
    let u9 = UniversalCanister::new_with_retries(agent, s_id, &logger).await;
    let u10 = UniversalCanister::new_with_retries(agent, s_id, &logger).await;
    let u11 = UniversalCanister::new_with_retries(agent, o_id, &logger).await;
    let burn_canisters = install_burn_canisters(agent, s_id, &logger).await;
    info!(
        logger,
        "Step 4: U1={}, U3={}, U5={}, U6={}, U9={}, U10={}, U12_i={:?} on S; U4={}, U7={} on \
         D; U8={}, U11={} on O",
        u1.canister_id(),
        u3.canister_id(),
        u5.canister_id(),
        u6.canister_id(),
        u9.canister_id(),
        u10.canister_id(),
        burn_canisters,
        u4.canister_id(),
        u7.canister_id(),
        u8.canister_id(),
        u11.canister_id(),
    );
    let mut targets = Vec::new();
    for name in INSTALL_CODE_TARGETS {
        let target = create_canister(agent, s_id).await;
        set_controller(&target, &u1.canister_id(), agent).await;
        info!(logger, "Step 4: {name}={target} on S, controlled by U1");
        targets.push(target);
    }
    info!(logger, "Step 4 done: all canisters installed");

    // Step 5: Start the endless loops.
    info!(logger, "Step 5: Starting the endless loops");
    for (canister, name, callee) in [
        (&u3, "U3", None),
        (&u4, "U4", Some(&u5)),
        (&u6, "U6", Some(&u7)),
        (&u8, "U8", Some(&u9)),
        (&u10, "U10", Some(&u11)),
    ] {
        let payload = match callee {
            None => endless_loop(),
            Some(callee) => endless_loop_call(callee.canister_id()),
        };
        canister
            .submit_update(payload)
            .await
            .unwrap_or_else(|e| panic!("submitting {name}'s update call should succeed: {e}"))
            .unwrap_or_else(|| panic!("{name}'s update call should not have completed already"));
    }
    for (canister, name) in [
        (&u3, "U3"),
        (&u5, "U5"),
        (&u7, "U7"),
        (&u9, "U9"),
        (&u11, "U11"),
    ] {
        await_loop_started(canister, name, &logger).await;
    }
    info!(
        logger,
        "Step 5 done: U3 is looping, and U5, U7, U9 and U11 are looping in calls from U4, U6, \
         U8 and U10, respectively"
    );

    // Step 6: Have `U1` install code on the canisters it controls. Step 7 has
    // to follow right away: the second `install_code` request only stays in
    // the subnet input queues while the first one executes.
    info!(
        logger,
        "Step 6: Executing the update call on U1 making the {} `install_code` calls",
        targets.len(),
    );
    u1.submit_update(install_code_payload(&targets))
        .await
        .expect("submitting U1's `install_code` calls should succeed");
    await_install_code_requests_inducted(&s_subnet, &logger).await;
    info!(
        logger,
        "Step 6 done: all of U1's `install_code` requests left its output queue"
    );

    // Step 7: Check that the scenario violates the individual conditions.
    check_conditions_violated(&topology, &s_subnet, &logger).await;

    Context {
        logger,
        agent,
        uso,
        uds,
        uos,
        burn_canisters,
        s_subnet,
        d_subnet,
    }
}

/// Steps 8 to 28: hand the scenario over to the subnet merging tool, and make
/// the checks of the steps in between its steps.
///
/// Plain synchronous code, like `rs/tests/consensus/subnet_splitting_test.rs`:
/// the tool's steps block on runtimes of their own, and the asynchronous checks
/// of this test are driven through `runtime`, which this thread is not inside.
fn cool_down(env: &TestEnv, context: &Context<'_>, runtime: &Runtime) {
    let logger = &context.logger;
    let topology = env.topology_snapshot();

    let recovery_args = RecoveryArgs {
        dir: env.get_path(MERGING_DIR),
        nns_url: topology
            .root_subnet()
            .nodes()
            .next()
            .unwrap()
            .get_public_url(),
        replica_version: Some(get_guestos_img_version()),
        admin_key_file: Some(
            env.get_path(SSH_AUTHORIZED_PRIV_KEYS_DIR)
                .join(SSH_USERNAME),
        ),
        test_mode: true,
        skip_prompts: true,
    };
    let merging_args = SubnetMergingArgs {
        source_subnet_id: context.s_subnet.subnet_id,
        destination_subnet_id: context.d_subnet.subnet_id,
        source_node: Some(DataLocation::Remote(merge_node(&context.s_subnet))),
        destination_node: Some(DataLocation::Remote(merge_node(&context.d_subnet))),
        merge_ready_timeout_secs: MERGE_READY_TIMEOUT.as_secs(),
        halt_timeout_secs: HALT_TIMEOUT.as_secs(),
        registry_timeout_secs: REGISTRY_TIMEOUT.as_secs(),
        poll_interval_secs: POLL_INTERVAL.as_secs(),
        next_step: None,
        skip: None,
    };

    let seen_rejects = SeenRejects::default();
    let burn_messages = runtime.block_on(start_burn_messages(context, &seen_rejects));
    let mut rejects_recorder = runtime.spawn(record_rejects(
        context.agent.clone(),
        burn_messages.clone(),
        Arc::clone(&seen_rejects),
    ));
    info!(
        logger,
        "Step 8: Handing subnet S ({}) over to the subnet merging tool", context.s_subnet.subnet_id,
    );
    let merging = SubnetMerging::new(
        logger.clone(),
        recovery_args,
        /*neuron_args=*/ None,
        merging_args,
    );
    let mut executed_steps = vec![];
    let mut stalled_iterations = vec![];
    let mut aborted_messages = BTreeSet::new();
    for (step_type, step) in merging {
        info!(logger, "Next step: {step_type:?}");
        info!(logger, "{}", step.descr());
        step.exec()
            .unwrap_or_else(|e| panic!("Execution of step {step_type:?} failed: {e}"));
        executed_steps.push(step_type);

        match step_type {
            StepType::CoolDownSourceSubnet => {}
            StepType::CheckRegistryForCoolingDownFlag => {
                info!(logger, "Step 8 done: subnet S is labeled \"cooling down\"");
                runtime.block_on(check_ingress_and_queries_rejected(context));
            }
            StepType::CheckMergeReadiness => {
                info!(logger, "Step 10 done: subnet S is \"merge ready\"");
                stalled_iterations = runtime.block_on(check_loops_stalled(context));
                rejects_recorder.abort();
                // The task is cancelled, so this only waits for it to stop.
                let _ = runtime.block_on(&mut rejects_recorder);
                let seen_rejects = seen_rejects.lock().unwrap().clone();
                aborted_messages = runtime.block_on(check_executions_in_progress(
                    context,
                    &burn_messages,
                    &seen_rejects,
                ));
            }
            StepType::HaltSourceSubnetAtCupHeight => {}
            StepType::HaltDestinationSubnetAtCupHeight => {}
            StepType::WaitForHaltingCupOnSourceSubnet => {}
            StepType::WaitForHaltingCupOnDestinationSubnet => {
                info!(
                    logger,
                    "Step 12 done: the nodes of S and D the states would be downloaded from \
                     serve the CUPs their subnets halt at"
                );
                runtime.block_on(check_subnets_halted(context));
            }
            StepType::StopSourceReplica => {}
            StepType::StopDestinationReplica => {}
            StepType::DownloadStateFromSourceSubnet => {}
            StepType::DownloadStateFromDestinationSubnet => {}
            StepType::ValidateSourceSubnetCup => {}
            StepType::ValidateDestinationSubnetCup => {
                info!(
                    logger,
                    "Step 14 done: the states S and D halted at are downloaded and valid"
                );
            }
            StepType::ComputeExpectedMergedManifest => {}
            StepType::MergeStates => {
                info!(
                    logger,
                    "Step 15 done: the merged state is assembled and has the expected state hash"
                );
                check_merged_state(env, context);
            }
            StepType::CheckMergedStateInvariants => {}
            StepType::MergeSubnets => {}
            StepType::CheckRegistryForRoutingTableEntry => {
                info!(
                    logger,
                    "Step 17 done: the registry routes no canister ID range to subnet S anymore"
                );
                check_merge_registry_version(env, context);
            }
            StepType::ProposeCupForDestinationSubnet => {
                info!(
                    logger,
                    "Step 19 done: the recovery CUP of subnet D at the merged state is proposed"
                );
                check_recovery_cup_contents(env, context);
            }
            StepType::UploadStateToDestinationSubnet => {
                info!(
                    logger,
                    "Step 21 done: the merged state is uploaded to the node of subnet D"
                );
            }
            StepType::RestartDestinationReplica => {
                let node = merge_node_snapshot(&context.d_subnet);
                let (merged_path, _) = merged_checkpoint(env);
                let checkpoint = merged_path.file_name().unwrap().to_string_lossy();
                runtime.block_on(subnet_merging_checks::check_merged_state_running(
                    logger,
                    &node,
                    &checkpoint,
                ));
                info!(
                    logger,
                    "Step 23 done: the replica on {} runs on the merged checkpoint {checkpoint}",
                    node.get_ip_addr()
                );
            }
            StepType::WaitForCupOnDestinationSubnet => {}
            StepType::UnhaltDestinationSubnet => {
                info!(
                    logger,
                    "Step 24 done: subnet D came up on the merged state and is unhalted"
                );
                runtime.block_on(check_loops_resumed(context, &stalled_iterations));
                runtime.block_on(check_aborted_executions_finished(
                    context,
                    &burn_messages,
                    &aborted_messages,
                ));
            }
            StepType::CheckRegistryVersionOnAllSubnets => {
                info!(
                    logger,
                    "Step 26: every subnet other than S has reached the registry version that \
                     routes the canisters of S to D"
                );
            }
            StepType::DeleteSourceSubnet => {}
            StepType::CheckRegistryForSourceSubnetDeletion => {
                runtime.block_on(subnet_merging_checks::check_source_subnet_deleted(
                    logger,
                    &topology,
                    context.s_subnet.subnet_id,
                    REGISTRY_TIMEOUT,
                ));
            }
            StepType::StartSourceNode => {
                assert_node_is_unassigned(&merge_node_snapshot(&context.s_subnet), 1, logger);
                info!(
                    logger,
                    "Step 27 done: subnet S is deleted and its download node is unassigned"
                );
            }
            StepType::Cleanup => {
                check_recovery_dir_empty(env);
                info!(
                    logger,
                    "Step 28 done: the recovery directory of the tool is empty"
                );
            }
        }
    }
    assert_eq!(
        executed_steps,
        StepType::iter().collect::<Vec<_>>(),
        "the subnet merging tool did not execute all of its steps in order"
    );

    info!(
        logger,
        "Subnet S has been drained and halted, the states of S and D downloaded, validated and \
         merged, the canister ID ranges of S rerouted to D, D recovered at the merged state and \
         unhalted, and S deleted, by the subnet merging tool"
    );
}

/// Step 28: check that `Cleanup` deleted everything in the recovery directory
/// of the tool, but not the directory itself.
fn check_recovery_dir_empty(env: &TestEnv) {
    let recovery_dir = env.get_path(MERGING_DIR).join(RECOVERY_DIRECTORY_NAME);
    let left_over: Vec<_> = std::fs::read_dir(&recovery_dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", recovery_dir.display()))
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert!(
        left_over.is_empty(),
        "{} still holds {left_over:?} after Cleanup",
        recovery_dir.display(),
    );
}

/// Step 18: check the registry version the tool recorded in
/// `merge_registry_version.json`: it is recorded for `S`, it is newer than the
/// version recorded in `cooling_down_registry_version.json`, and at it the
/// registry routes no canister ID range to `S` and every canister ID range `S`
/// started out with to `D`. At the cooling down version, `S` still holds its
/// ranges, so the version records the rerouting rather than a version that
/// happens to precede it.
///
/// The routing tables are read through a registry helper of the test's own,
/// with a local store separate from the one of the tool.
fn check_merge_registry_version(env: &TestEnv, context: &Context<'_>) {
    let logger = &context.logger;
    let recovery_dir = env.get_path(MERGING_DIR).join(RECOVERY_DIRECTORY_NAME);
    let s_subnet_id = context.s_subnet.subnet_id;
    let d_subnet_id = context.d_subnet.subnet_id;

    let read_recorded_version = |file_name: &str| {
        let path = recovery_dir.join(file_name);
        let contents = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        let recorded: serde_json::Value = serde_json::from_str(&contents)
            .unwrap_or_else(|e| panic!("failed to parse {}: {e}", path.display()));
        assert_eq!(
            recorded["source_subnet_id"],
            serde_json::to_value(s_subnet_id).unwrap(),
            "{} is not recorded for subnet S: {contents}",
            path.display(),
        );
        let version = recorded["registry_version"]
            .as_u64()
            .unwrap_or_else(|| panic!("{} holds no registry version: {contents}", path.display()));
        RegistryVersion::from(version)
    };
    let merge_version = read_recorded_version("merge_registry_version.json");
    let cooling_down_version = read_recorded_version("cooling_down_registry_version.json");
    info!(
        logger,
        "Step 18: Checking the recorded merge registry version {merge_version} against the \
         cooling down registry version {cooling_down_version}"
    );
    assert!(
        merge_version > cooling_down_version,
        "the merge registry version {merge_version} is not newer than the cooling down registry \
         version {cooling_down_version}",
    );

    let registry_helper = test_registry_helper(env, logger);
    let latest_version = registry_helper
        .latest_registry_version()
        .expect("failed to fetch the latest registry version");
    assert!(
        latest_version >= merge_version,
        "the registry is at version {latest_version}, before the recorded merge registry version \
         {merge_version}",
    );
    let registry_client = registry_helper.registry_client();
    let routing_table = |version: RegistryVersion| {
        registry_client
            .get_routing_table(version)
            .unwrap_or_else(|e| {
                panic!("failed to read the routing table at version {version}: {e}")
            })
            .unwrap_or_else(|| panic!("no routing table at version {version}"))
    };

    // The ranges of `S` as of the topology snapshot taken before the merge.
    let original_ranges = context.s_subnet.subnet_canister_ranges();
    assert!(
        !original_ranges.is_empty(),
        "subnet S held no canister ID range before the merge"
    );
    let at_cooling_down = routing_table(cooling_down_version);
    let at_merge = routing_table(merge_version);
    assert_eq!(
        at_cooling_down
            .ranges(s_subnet_id)
            .iter()
            .collect::<Vec<_>>(),
        original_ranges.iter().collect::<Vec<_>>(),
        "subnet S did not hold its original canister ID ranges at the cooling down registry \
         version {cooling_down_version}",
    );
    assert!(
        at_merge.ranges(s_subnet_id).is_empty(),
        "subnet S still holds canister ID ranges at the merge registry version {merge_version}: \
         {:?}",
        at_merge.ranges(s_subnet_id),
    );
    for range in &original_ranges {
        for canister_id in [range.start, range.end] {
            let routed_to = at_merge
                .lookup_entry(canister_id)
                .map(|(_, subnet_id)| subnet_id);
            assert_eq!(
                routed_to,
                Some(d_subnet_id),
                "canister {canister_id} of the original range {range:?} of subnet S is routed to \
                 {routed_to:?} rather than subnet D at the merge registry version {merge_version}",
            );
        }
    }
    info!(
        logger,
        "Step 18 done: at the merge registry version {merge_version}, the canister ID ranges \
         {original_ranges:?} of S are routed to D"
    );
}

/// The test's own registry helper, which fetches the latest registry version
/// on every read. It uses a local store separate from the one of the tool.
fn test_registry_helper(env: &TestEnv, logger: &Logger) -> RegistryHelper {
    let recovery_dir = env.get_path(MERGING_DIR).join(RECOVERY_DIRECTORY_NAME);
    RegistryHelper::new(
        logger.clone(),
        env.topology_snapshot()
            .root_subnet()
            .nodes()
            .next()
            .unwrap()
            .get_public_url(),
        env.get_path("test_registry_local_store"),
        &recovery_dir.join("nns.pem"),
        RegistryPollingStrategy::WithEveryRead,
    )
}

/// Step 20: wait until the registry holds the recovery CUP contents of `D`,
/// and check them, at the registry version they were first read at: their
/// height is the one of the merged checkpoint, above the heights both subnets
/// halted at; their state hash is the one of that checkpoint, computed from
/// the checkpoint itself rather than read from the manifest the tool wrote;
/// and their time is past the times of the CUPs both subnets halted at. Also
/// check that `D` is halted, as the recovery turned its instruction to halt at
/// its next CUP into a plain halt.
fn check_recovery_cup_contents(env: &TestEnv, context: &Context<'_>) {
    let logger = &context.logger;
    let recovery_dir = env.get_path(MERGING_DIR).join(RECOVERY_DIRECTORY_NAME);
    let d_subnet_id = context.d_subnet.subnet_id;
    info!(
        logger,
        "Step 20: Checking the recovery CUP contents of subnet D in the registry"
    );

    // `ic-admin` returns once the proposal is submitted, but the registry only
    // holds the recovery CUP contents (and halts `D`) once the DKG for `D` has
    // completed (see `REGISTRY_TIMEOUT`), so poll for them.
    let registry_helper = test_registry_helper(env, logger);
    let registry_client = registry_helper.registry_client();
    let deadline = Instant::now() + REGISTRY_TIMEOUT;
    let (registry_version, recovery_args) = loop {
        let latest_version = registry_helper
            .latest_registry_version()
            .expect("failed to fetch the latest registry version");
        let cup_type = registry_client
            .get_cup_contents(d_subnet_id, latest_version)
            .unwrap_or_else(|e| {
                panic!(
                    "failed to read the CUP contents of subnet D at version {latest_version}: {e}"
                )
            })
            .value
            .unwrap_or_else(|| panic!("no CUP contents of subnet D at version {latest_version}"))
            .cup_type;
        if let Some(CupType::Recovery(recovery_args)) = cup_type {
            break (latest_version, recovery_args);
        }
        assert!(
            Instant::now() < deadline,
            "the CUP contents of subnet D are not for a recovery at version {latest_version}, \
             {REGISTRY_TIMEOUT:?} after the recovery CUP was proposed: {cup_type:?}",
        );
        info!(
            logger,
            "The CUP contents of subnet D are not for a recovery yet at version {latest_version}"
        );
        std::thread::sleep(POLL_INTERVAL);
    };

    let (merged_checkpoint, merged_height) = merged_checkpoint(env);
    assert_eq!(
        recovery_args.height, merged_height,
        "the recovery CUP of subnet D is not at the height of the merged checkpoint",
    );

    // Hash the checkpoint itself rather than trust the manifest the tool wrote.
    let merged_state_hash = get_state_hash(&merged_checkpoint).unwrap_or_else(|e| {
        panic!(
            "failed to compute the state hash of {}: {e}",
            merged_checkpoint.display()
        )
    });
    assert_eq!(
        hex::encode(&recovery_args.state_hash),
        merged_state_hash,
        "the state hash of the recovery CUP of subnet D is not the one of {}",
        merged_checkpoint.display(),
    );

    for (name, subnet_id) in [
        ("S", context.s_subnet.subnet_id),
        ("D", context.d_subnet.subnet_id),
    ] {
        let halting_cup_file = recovery_dir.join(format!("halting_cup_{subnet_id}.pb"));
        let halting_cup = get_cup(&halting_cup_file).unwrap_or_else(|e| {
            panic!(
                "failed to read the CUP subnet {name} halted at from {}: {e}",
                halting_cup_file.display()
            )
        });
        let halting_height = halting_cup.height().get();
        let halting_time = halting_cup.content.block.as_ref().context.time;
        assert!(
            recovery_args.height > halting_height,
            "the recovery CUP of subnet D is at height {}, not above the height {halting_height} \
             subnet {name} halted at",
            recovery_args.height,
        );
        assert!(
            recovery_args.time > halting_time.as_nanos_since_unix_epoch(),
            "the recovery CUP of subnet D has the time {} ns, not past the time {halting_time} of \
             the CUP subnet {name} halted at",
            recovery_args.time,
        );
    }

    let d_subnet_record = registry_client
        .get_subnet_record(d_subnet_id, registry_version)
        .unwrap_or_else(|e| {
            panic!("failed to read the subnet record of D at version {registry_version}: {e}")
        })
        .unwrap_or_else(|| panic!("no subnet record of D at version {registry_version}"));
    assert!(
        d_subnet_record.is_halted && !d_subnet_record.halt_at_cup_height,
        "subnet D is not plainly halted after its recovery was proposed: is_halted = {}, \
         halt_at_cup_height = {}",
        d_subnet_record.is_halted,
        d_subnet_record.halt_at_cup_height,
    );

    info!(
        logger,
        "Step 20 done: the recovery CUP contents of subnet D are at height {merged_height}, with \
         the state hash {merged_state_hash}, and D is halted"
    );
}

/// The merged checkpoint the tool assembled, and its height.
fn merged_checkpoint(env: &TestEnv) -> (PathBuf, u64) {
    let merged_checkpoints_dir = env
        .get_path(MERGING_DIR)
        .join(RECOVERY_DIRECTORY_NAME)
        .join("merged_working_dir")
        .join("data")
        .join(IC_STATE)
        .join(CHECKPOINTS);
    let merged_checkpoints = std::fs::read_dir(&merged_checkpoints_dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", merged_checkpoints_dir.display()))
        .map(|entry| entry.expect("failed to read a directory entry").path())
        .collect::<Vec<_>>();
    let [merged_checkpoint] = merged_checkpoints.as_slice() else {
        panic!("expected a single merged checkpoint, got {merged_checkpoints:?}");
    };
    let name = merged_checkpoint.file_name().unwrap().to_string_lossy();
    let merged_height = u64::from_str_radix(&name, 16)
        .unwrap_or_else(|e| panic!("checkpoint {name} is not named by its height: {e}"));
    (merged_checkpoint.clone(), merged_height)
}

/// Step 16: check that the merged state the tool assembled is a single
/// checkpoint holding exactly the canisters of the checkpoints downloaded from
/// `S` and `D`.
fn check_merged_state(env: &TestEnv, context: &Context<'_>) {
    let recovery_dir = env.get_path(MERGING_DIR).join(RECOVERY_DIRECTORY_NAME);
    let single_checkpoint = |working_dir: &str| {
        let checkpoints_dir = recovery_dir
            .join(working_dir)
            .join("data")
            .join(IC_STATE)
            .join(CHECKPOINTS);
        let checkpoints: Vec<_> = std::fs::read_dir(&checkpoints_dir)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", checkpoints_dir.display()))
            .map(|entry| entry.expect("failed to read a directory entry").path())
            .collect();
        let [checkpoint] = checkpoints.as_slice() else {
            panic!("expected a single checkpoint in {working_dir}, got {checkpoints:?}");
        };
        checkpoint.clone()
    };

    let merged_checkpoint = single_checkpoint("merged_working_dir");
    let actual = canisters_in_checkpoint(&merged_checkpoint);
    let downloaded: BTreeSet<String> = ["source_working_dir", "destination_working_dir"]
        .into_iter()
        .flat_map(|working_dir| canisters_in_checkpoint(&single_checkpoint(working_dir)))
        .collect();
    assert_eq!(
        actual,
        downloaded,
        "the canisters in the merged checkpoint {} are not those of the checkpoints downloaded \
         from S and D",
        merged_checkpoint.display(),
    );

    info!(
        context.logger,
        "Step 16 done: the merged checkpoint {} holds exactly the {} canisters of S and D",
        merged_checkpoint.display(),
        actual.len(),
    );
}

/// The names of the directories `checkpoint` keeps the states of its canisters
/// in, i.e. the hex encodings of their IDs.
fn canisters_in_checkpoint(checkpoint: &std::path::Path) -> BTreeSet<String> {
    let canister_states_dir = checkpoint.join("canister_states");
    std::fs::read_dir(&canister_states_dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", canister_states_dir.display()))
        .map(|entry| {
            entry
                .expect("failed to read a directory entry")
                .file_name()
                .into_string()
                .expect("a canister directory name is not valid UTF-8")
        })
        .collect()
}

/// The node of `subnet` the tool works with: the one it waits for the halting
/// CUP on and downloads the state of `subnet` from and, for the destination
/// subnet, the one it uploads the merged state to.
fn merge_node(subnet: &SubnetSnapshot) -> IpAddr {
    merge_node_snapshot(subnet).get_ip_addr()
}

/// The node of `subnet` that `merge_node` returns the IP address of.
fn merge_node_snapshot(subnet: &SubnetSnapshot) -> IcNodeSnapshot {
    subnet.nodes().next().unwrap()
}

/// Step 13: check that `S` and `D` are halted, i.e. that every one of their
/// nodes certifies the height its subnet halts at, and that it still does so
/// after `HALT_OBSERVATION_PERIOD`.
///
/// The tool only waits for the node of each subnet the state would be
/// downloaded from, so the other nodes are waited for to catch up with the
/// halting height.
async fn check_subnets_halted(context: &Context<'_>) {
    let logger = &context.logger;
    let subnets = [&context.s_subnet, &context.d_subnet];
    let mut halting_heights = Vec::new();

    for subnet in subnets {
        let subnet_id = subnet.subnet_id;
        // The tool has checked that this node serves the CUP the subnet halts
        // at, and no CUP follows that one.
        let node_ip = merge_node(subnet);
        let halting_height = get_node_metrics(logger, &node_ip)
            .await
            .unwrap_or_else(|| panic!("failed to get the metrics of node {node_ip}"))
            .catch_up_package_height;
        info!(
            logger,
            "Step 13: Waiting until every node of subnet {subnet_id} has certified the height \
             {halting_height} it halts at"
        );
        retry_with_msg_async!(
            format!(
                "waiting until every node of subnet {subnet_id} has certified height \
                 {halting_height}"
            ),
            logger,
            READY_WAIT_TIMEOUT,
            RETRY_BACKOFF,
            || async {
                for node in subnet.nodes() {
                    let ip = node.get_ip_addr();
                    let Some(metrics) = get_node_metrics(logger, &ip).await else {
                        bail!("failed to get the metrics of node {ip}");
                    };
                    let height = metrics.certification_height;
                    assert!(
                        height <= halting_height,
                        "node {ip} of subnet {subnet_id} certified height {height}, past the \
                         height {halting_height} the subnet halts at"
                    );
                    if height < halting_height {
                        bail!(
                            "node {ip} of subnet {subnet_id} has certified up to height {height}"
                        );
                    }
                }
                Ok(())
            }
        )
        .await
        .expect("not every node certified the height its subnet halts at");
        info!(
            logger,
            "Step 13: every node of subnet {subnet_id} has certified the height {halting_height} \
             it halts at"
        );
        halting_heights.push(halting_height);
    }

    info!(
        logger,
        "Step 13: Checking that the certified heights stay put over {HALT_OBSERVATION_PERIOD:?}"
    );
    tokio::time::sleep(HALT_OBSERVATION_PERIOD).await;
    for (subnet, halting_height) in subnets.into_iter().zip(halting_heights) {
        let subnet_id = subnet.subnet_id;
        for node in subnet.nodes() {
            let ip = node.get_ip_addr();
            let height = get_node_metrics(logger, &ip)
                .await
                .unwrap_or_else(|| panic!("failed to get the metrics of node {ip}"))
                .certification_height;
            assert_eq!(
                height, halting_height,
                "node {ip} of subnet {subnet_id} certified height {height} rather than the \
                 height {halting_height} the subnet halts at, {HALT_OBSERVATION_PERIOD:?} after \
                 reaching it"
            );
        }
    }

    info!(logger, "Step 13 done: subnets S and D are halted");
}

/// Step 9: wait until the replicas of `S` observed the "cooling down" label,
/// i.e. until `S` rejects ingress messages, and then until it rejects query
/// calls too.
///
/// Both are waited for rather than checked once: the replica a call is sent to
/// rejects ingress messages based on its latest state, but query calls based on
/// its latest certified state, which may still be one before the label took
/// effect.
async fn check_ingress_and_queries_rejected(context: &Context<'_>) {
    let logger = &context.logger;
    let uso = &context.uso;

    info!(
        logger,
        "Step 9: Waiting until subnet S rejects ingress messages"
    );
    retry_with_msg_async!(
        "waiting until subnet S rejects ingress messages",
        logger,
        READY_WAIT_TIMEOUT,
        RETRY_BACKOFF,
        || async {
            // Submitted rather than called: an ingress message that is still
            // accepted is never executed by a cooling down subnet, so waiting for
            // its completion would only wait for it to expire.
            match uso.submit_update(wasm().reply_data(&[])).await {
                Ok(_) => bail!("ingress message to USO was still accepted"),
                Err(err) => {
                    let err = err.to_string();
                    if !err.contains("cooling down") {
                        bail!("ingress message to USO failed unexpectedly: {err}");
                    }
                    Ok(())
                }
            }
        }
    )
    .await
    .expect("subnet S did not start rejecting ingress messages");
    info!(
        logger,
        "Step 9: subnet S rejects ingress messages, so it is cooling down"
    );

    retry_with_msg_async!(
        "waiting until subnet S rejects query calls",
        logger,
        READY_WAIT_TIMEOUT,
        RETRY_BACKOFF,
        || async {
            match uso.query(wasm().reply_data(&[])).await {
                Ok(_) => bail!("query call to USO was still answered"),
                Err(err) => {
                    let err = err.to_string();
                    if !err.contains("cooling down") {
                        bail!("query call to USO failed unexpectedly: {err}");
                    }
                    Ok(())
                }
            }
        }
    )
    .await
    .expect("subnet S did not start rejecting query calls");
    info!(
        logger,
        "Step 9 done: subnet S rejects ingress messages and query calls"
    );
}

/// Step 11: check that the call loops of `UDS` and `UOS` of step 2 are stalled,
/// i.e. that their iteration counters, read via queries to `D` and `O`, do not
/// advance. The counters of `USD` and `USO` cannot be read, as `S` rejects
/// query calls.
///
/// Iterations whose call to `S` was rejected with `SYS_TRANSIENT` do not count
/// (see `start_call_loop`).
///
/// Returns the iterations the loops are stalled at.
async fn check_loops_stalled(context: &Context<'_>) -> Vec<u64> {
    let logger = &context.logger;
    info!(
        logger,
        "Step 11: Checking that the call loops of UDS and UOS are stalled over \
         {STALL_OBSERVATION_PERIOD:?}"
    );
    let canisters = [(&context.uds, "UDS"), (&context.uos, "UOS")];
    let mut before = Vec::new();
    for (canister, _) in canisters {
        before.push(global_counter(canister).await.unwrap());
    }
    tokio::time::sleep(STALL_OBSERVATION_PERIOD).await;
    for ((canister, name), &before) in canisters.into_iter().zip(&before) {
        let after = global_counter(canister).await.unwrap();
        assert_eq!(
            before, after,
            "{name}'s call loop advanced from iteration {before} to {after} while subnet S was \
             cooling down",
        );
        info!(
            logger,
            "Step 11: {name}'s call loop is stalled at iteration {after}"
        );
    }
    info!(logger, "Step 11: the call loops of UDS and UOS are stalled");
    before
}

/// Step 25: check that the call loops of `UDS` and `UOS` advance past the
/// iterations `stalled_iterations` they were stalled at in step 11, i.e. that
/// their calls to `USD` and `USO`, which `D` serves after the merge, are
/// replied again.
async fn check_loops_resumed(context: &Context<'_>, stalled_iterations: &[u64]) {
    let logger = &context.logger;
    info!(
        logger,
        "Step 25: Checking that the call loops of UDS and UOS advance again"
    );
    let canisters = [(&context.uds, "UDS"), (&context.uos, "UOS")];
    for ((canister, name), &stalled) in canisters.into_iter().zip(stalled_iterations) {
        retry_with_msg_async!(
            format!("waiting until {name}'s call loop advances past iteration {stalled}"),
            logger,
            LOOPS_RESUMED_TIMEOUT,
            RETRY_BACKOFF,
            || async {
                let iteration = global_counter(canister).await?;
                if iteration <= stalled {
                    bail!("{name}'s call loop is still at iteration {iteration}");
                }
                Ok(())
            }
        )
        .await
        .unwrap_or_else(|e| panic!("{name}'s call loop did not advance after the merge: {e}"));
        info!(
            logger,
            "Step 25: {name}'s call loop advanced past iteration {stalled}"
        );
    }
    info!(
        logger,
        "Step 25: the call loops of UDS and UOS advance again"
    );
}

/// Step 11, after `check_loops_stalled`: check that `S` reports the ingress
/// message of each update call of step 8, `burn_messages`, as either
/// `processing`, or as unknown if `seen_rejects` holds a reject of it for
/// exceeding the instruction limit; and that at least one of them is
/// `processing`.
///
/// The executions of the `processing` ones are paused or aborted: at the end
/// of every round, the scheduler aborts the paused executions beyond
/// `max_paused_executions`, and the checkpoint `S` halts at aborts the paused
/// ones, as `S` executes no canister messages while cooling down. Unknown
/// ones were finished by `S`, their statuses pruned, as merge readiness
/// requires. The status of a finished call is only pruned `MAX_INGRESS_TTL`
/// after it finishes, so its reject has been seen by then.
///
/// Returns the IDs of the `processing` ones, i.e. of the ingress messages of
/// the executions that `S` aborts.
async fn check_executions_in_progress(
    context: &Context<'_>,
    burn_messages: &[IngressMessage],
    seen_rejects: &BTreeMap<RequestId, RejectResponse>,
) -> BTreeSet<RequestId> {
    let logger = &context.logger;
    let mut in_progress = BTreeSet::new();
    for message in burn_messages {
        let status = request_status(context.agent, message.receiver, &message.message_id)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        match status {
            RequestStatusResponse::Processing => {
                in_progress.insert(message.message_id);
            }
            RequestStatusResponse::Unknown => match seen_rejects.get(&message.message_id) {
                Some(reject) if is_instruction_limit_reject(reject) => {}
                Some(reject) => panic!(
                    "S rejected {}'s ingress message {} with {reject:?} rather than for \
                     exceeding the instruction limit",
                    message.name, message.message_id
                ),
                None => panic!(
                    "S reports {}'s ingress message {} as unknown, but no reject of it was seen",
                    message.name, message.message_id
                ),
            },
            status => panic!(
                "S reports {}'s ingress message {} with status {status:?}, which a \"merge \
                 ready\" subnet does not hold",
                message.name, message.message_id
            ),
        }
    }
    assert!(
        !in_progress.is_empty(),
        "S finished all executions of the U12_i before cooling down, so it aborts none of them"
    );
    info!(
        logger,
        "Step 11 done: the call loops of UDS and UOS are stalled, and S reports {} of the \
         {BURN_MESSAGES} ingress messages of the U12_i as processing and the others as unknown",
        in_progress.len()
    );
    in_progress
}

/// Step 25, after `check_loops_resumed`: wait until `D` finishes one of the
/// executions of the update calls of step 8, `burn_messages`, that `S` aborted,
/// `aborted_messages`, i.e. until `D` reports a terminal status for one of
/// their ingress messages. Meanwhile, check that `D` reports the others of
/// `aborted_messages` as `processing`, and those of `burn_messages` that `S`
/// finished as unknown.
///
/// The merged state holds the ingress history of `D` alone: the entries of the
/// ingress messages of the executions `S` aborted are recorded by the first
/// round on the merged state, and those of the ones `S` finished were pruned
/// before `S` became "merge ready". A replica of `D` that has not certified that
/// round yet reports the former as unknown too, and the API boundary node can
/// route a request to it, so all statuses are read again if one of the former is
/// unknown.
async fn check_aborted_executions_finished(
    context: &Context<'_>,
    burn_messages: &[IngressMessage],
    aborted_messages: &BTreeSet<RequestId>,
) {
    let logger = &context.logger;
    info!(
        logger,
        "Step 25: Waiting until D finishes one of the executions of the U12_i that S aborted"
    );
    let (name, status) = retry_with_msg_async!(
        "waiting until D finishes one of the executions of the U12_i that S aborted",
        logger,
        ABORTED_EXECUTION_FINISHED_TIMEOUT,
        RETRY_BACKOFF,
        || async {
            let mut finished = None;
            let mut unknown = vec![];
            for message in burn_messages {
                let status =
                    request_status(context.agent, message.receiver, &message.message_id).await?;
                if !aborted_messages.contains(&message.message_id) {
                    assert!(
                        matches!(status, RequestStatusResponse::Unknown),
                        "D reports {}'s ingress message {}, which S finished, with status \
                         {status:?} rather than as unknown",
                        message.name,
                        message.message_id
                    );
                    continue;
                }
                match status {
                    RequestStatusResponse::Processing => {}
                    // Expected from a replica whose latest certified state is
                    // still the merged one.
                    RequestStatusResponse::Unknown => unknown.push(message.name.as_str()),
                    RequestStatusResponse::Rejected(ref reject)
                        if is_instruction_limit_reject(reject) =>
                    {
                        finished.get_or_insert((message.name.as_str(), status));
                    }
                    status => panic!(
                        "D reports {}'s ingress message {}, whose execution S aborted, with \
                         status {status:?} rather than as processing or rejected for exceeding \
                         the instruction limit",
                        message.name, message.message_id
                    ),
                }
            }
            if !unknown.is_empty() {
                bail!(
                    "D reports the ingress messages of {unknown:?}, whose executions S aborted, \
                     as unknown"
                );
            }
            finished.ok_or_else(|| anyhow!("D has finished none of the executions of the U12_i"))
        }
    )
    .await
    .unwrap_or_else(|e| panic!("D did not finish any of the executions of the U12_i: {e}"));
    info!(
        logger,
        "Step 25 done: the call loops of UDS and UOS advance again, and D finished the execution \
         of {name}'s ingress message that S aborted, with status {status:?}, reporting those of \
         the other U12_i whose executions S aborted as processing"
    );
}

/// Step 4: install the `BURN_MESSAGES` canisters `U12_i` on the subnet of
/// `effective_canister_id`, all at once, as there are many of them.
///
/// Returns their IDs.
async fn install_burn_canisters(
    agent: &Agent,
    effective_canister_id: PrincipalId,
    logger: &Logger,
) -> Vec<Principal> {
    let mut installations = JoinSet::new();
    for _ in 0..BURN_MESSAGES {
        let agent = agent.clone();
        let logger = logger.clone();
        installations.spawn(async move {
            UniversalCanister::new_with_retries(&agent, effective_canister_id, &logger)
                .await
                .canister_id()
        });
    }
    installations.join_all().await
}

/// Step 8, up to handing over to the subnet merging tool: execute an update
/// call on every `U12_i` and wait until each of these calls has been
/// `processing`.
///
/// Returns the ingress messages of these calls, with the IDs of their signed
/// requests. Records the rejects of these calls that it sees in
/// `seen_rejects`.
async fn start_burn_messages(
    context: &Context<'_>,
    seen_rejects: &SeenRejects,
) -> Vec<IngressMessage> {
    let logger = &context.logger;
    info!(
        logger,
        "Step 8: Executing an update call burning {} instructions on each of the \
         {BURN_MESSAGES} U12_i",
        burn_instructions()
    );
    // Submitted concurrently, as a submission only returns once the call
    // finishes or the replica stops waiting for it to, after several seconds.
    // A call can finish within that time, and a submission then returns its
    // reject: the message ID is therefore taken from the signed request rather
    // than from the submission.
    let mut submissions = JoinSet::new();
    for (index, &receiver) in context.burn_canisters.iter().enumerate() {
        let agent = context.agent.clone();
        submissions.spawn(async move {
            let name = format!("U12_{index}");
            let signed = agent
                .update(&receiver, "update")
                .with_arg(burn_payload())
                .sign()
                .unwrap_or_else(|e| panic!("signing {name}'s update call should succeed: {e}"));
            let message_id = signed.request_id;
            let reject = match agent.update_signed(receiver, signed.signed_update).await {
                Ok(_) => None,
                // The call has finished, with the expected error for exceeding
                // the instruction limit; the status check below rejects any
                // other outcome.
                Err(AgentError::CertifiedReject { reject, .. }) => Some(reject),
                Err(e) => panic!("submitting {name}'s update call should succeed: {e}"),
            };
            let message = IngressMessage {
                name,
                receiver,
                message_id,
            };
            (message, reject)
        });
    }
    let mut burn_messages = Vec::new();
    for (message, reject) in submissions.join_all().await {
        if let Some(reject) = reject {
            seen_rejects
                .lock()
                .unwrap()
                .insert(message.message_id, reject);
        }
        burn_messages.push(message);
    }

    // Each call is waited for to have been `processing` rather than for all of
    // them to be `processing` at the same time: the scheduler runs the long
    // executions with the most executed rounds first, so it may finish some of
    // them before the last call starts executing. A call that has finished
    // has been `processing`, as it pauses before reaching the instruction
    // limit, but it may finish between two status reads, so its final status
    // is accepted too.
    let seen_processing = RefCell::new(BTreeSet::new());
    retry_with_msg_async!(
        "waiting until the update calls on the U12_i have all been processing",
        logger,
        READY_WAIT_TIMEOUT,
        RETRY_BACKOFF,
        || async {
            for message in &burn_messages {
                if seen_processing.borrow().contains(&message.message_id) {
                    continue;
                }
                let status =
                    request_status(context.agent, message.receiver, &message.message_id).await?;
                match status {
                    RequestStatusResponse::Processing => {}
                    RequestStatusResponse::Rejected(reject)
                        if is_instruction_limit_reject(&reject) =>
                    {
                        seen_rejects
                            .lock()
                            .unwrap()
                            .insert(message.message_id, reject);
                    }
                    RequestStatusResponse::Received | RequestStatusResponse::Unknown => continue,
                    status => panic!(
                        "{}'s update call should fail for exceeding the instruction limit, but \
                         has status {status:?}",
                        message.name
                    ),
                }
                seen_processing.borrow_mut().insert(message.message_id);
            }
            let not_processing: Vec<_> = burn_messages
                .iter()
                .filter(|message| !seen_processing.borrow().contains(&message.message_id))
                .map(|message| message.name.as_str())
                .collect();
            if !not_processing.is_empty() {
                bail!("the update calls on {not_processing:?} have not been processing yet");
            }
            Ok(())
        }
    )
    .await
    .unwrap_or_else(|e| panic!("the update calls on the U12_i did not all start executing: {e}"));
    info!(
        logger,
        "Step 8: the update calls on the {BURN_MESSAGES} U12_i have all been processing"
    );
    burn_messages
}

/// Steps 8 to 11: poll `S`, via `agent`, for the statuses of the ingress
/// messages of `burn_messages` until cancelled, recording every reject it sees
/// in `seen_rejects`.
///
/// A call `S` finishes after step 8 has seen it `processing` is only reported
/// with its reject until its status is pruned, `MAX_INGRESS_TTL` later, which
/// merge readiness waits for.
async fn record_rejects(
    agent: Agent,
    burn_messages: Vec<IngressMessage>,
    seen_rejects: SeenRejects,
) {
    loop {
        for message in &burn_messages {
            if seen_rejects
                .lock()
                .unwrap()
                .contains_key(&message.message_id)
            {
                continue;
            }
            // A failed read is retried in the next iteration.
            if let Ok(RequestStatusResponse::Rejected(reject)) =
                request_status(&agent, message.receiver, &message.message_id).await
            {
                seen_rejects
                    .lock()
                    .unwrap()
                    .insert(message.message_id, reject);
            }
        }
        tokio::time::sleep(RETRY_BACKOFF).await;
    }
}

/// The status of the ingress message `message_id` to `receiver`, read via
/// `agent`.
async fn request_status(
    agent: &Agent,
    receiver: Principal,
    message_id: &RequestId,
) -> Result<RequestStatusResponse> {
    let (status, _certificate) = agent
        .request_status_raw(message_id, receiver)
        .await
        .map_err(|e| anyhow!("failed to read the status of ingress message {message_id}: {e}"))?;
    Ok(status)
}

/// Step 7: check that none of the `VIOLATED_CONDITIONS` of the "merge
/// readiness" condition holds for `s_subnet`, i.e. that the condition a subnet
/// merging tool waits for is one this scenario does not satisfy.
///
/// The terms are evaluated by `ic_subnet_merging::readiness`, i.e. by the same
/// code a subnet merging tool evaluates them with. Every term is evaluated
/// repeatedly until all of `VIOLATED_CONDITIONS` are violated at the same
/// evaluation with every replica successfully scraped, so missing data cannot
/// stand in for the violations this scenario is meant to exercise.
async fn check_conditions_violated(
    topology: &TopologySnapshot,
    s_subnet: &SubnetSnapshot,
    logger: &Logger,
) {
    // Not the registry version a proposal labeling `S` as "cooling down" would
    // create, which this test does not submit, but the one of the snapshot the
    // test works with: `Condition::RegistryVersion` holds for it, see
    // `VIOLATED_CONDITIONS`.
    let registry_version = topology.get_registry_version().get();
    info!(
        logger,
        "Step 7: Checking that subnet S violates the individual conditions for merging it away, \
         for V={registry_version}",
    );

    let subnets = subnet_node_ips(topology);
    let terms = retry_with_msg_async!(
        format!(
            "waiting for subnet {} to violate the conditions {VIOLATED_CONDITIONS:?} all at once",
            s_subnet.subnet_id
        ),
        logger,
        CONDITIONS_TIMEOUT,
        CONDITIONS_BACKOFF,
        || async {
            let readiness =
                evaluate_merge_readiness(&subnets, s_subnet.subnet_id, registry_version).await?;
            if !readiness.scrape_failures.is_empty() {
                bail!(
                    "cannot check readiness violations with incomplete metrics: {}",
                    readiness
                        .scrape_failures
                        .iter()
                        .map(|(subnet_id, err)| format!("subnet {subnet_id}: {err}"))
                        .collect::<Vec<_>>()
                        .join("; "),
                );
            }
            let terms = readiness.terms;
            let satisfied: Vec<&str> = VIOLATED_CONDITIONS
                .iter()
                .map(|condition| term(&terms, *condition))
                .filter(|term| term.satisfied)
                .map(|term| term.description.as_str())
                .collect();
            if !satisfied.is_empty() {
                bail!(
                    "{} of the {} conditions hold: {}",
                    satisfied.len(),
                    VIOLATED_CONDITIONS.len(),
                    satisfied.join("; "),
                );
            }
            Ok(terms)
        }
    )
    .await
    .unwrap_or_else(|e| {
        panic!(
            "subnet S did not violate all the conditions for merging it away that this scenario \
             is meant to violate, or they could not be evaluated: {e}"
        )
    });

    for term in &terms {
        let mark = if term.satisfied { "x" } else { " " };
        info!(logger, "  [{mark}] {}", term.description);
    }
    info!(
        logger,
        "Step 7 done: subnet S violates all of the conditions {VIOLATED_CONDITIONS:?}"
    );
}

/// The nodes of every subnet, which is what the merge readiness condition is
/// evaluated on.
fn subnet_node_ips(topology: &TopologySnapshot) -> SubnetNodeIps {
    topology
        .subnets()
        .map(|subnet| {
            (
                subnet.subnet_id,
                subnet.nodes().map(|node| node.get_ip_addr()).collect(),
            )
        })
        .collect()
}

/// The term of `terms` stating `condition`.
fn term(terms: &[Term], condition: Condition) -> &Term {
    terms
        .iter()
        .find(|term| term.condition == condition)
        .unwrap_or_else(|| panic!("the readiness condition has no term for {condition:?}"))
}

/// Starts an endless loop of calls from `canister` to `peer` (on another
/// subnet): `canister` is made to execute the loop body below once, via an
/// ingress message; from there on the reply (or reject) callback of every call
/// to `peer` fires a new call.
///
/// The loop body cannot contain itself, so its continuation re-enters it
/// indirectly: `canister` holds the loop body in its global data and the
/// continuation calls `canister` itself, passing the global data as the payload
/// for the callee (i.e. `canister`) to execute.
///
/// The loop body replies (to the ingress message or to the self-call that
/// triggered this iteration) as soon as it has fired the call to `peer`. This
/// keeps the number of open call contexts bounded (had it not replied, every
/// iteration would have left behind one open call context) and it makes each
/// iteration consist of one self-call plus one cross-subnet call.
///
/// The iteration counter (the global counter of `canister`) does not count the
/// iterations whose call to `peer` was rejected with `SYS_TRANSIENT`, so that
/// it stalls while messages to `peer` are held back, e.g. because `peer`'s
/// subnet is cooling down.
async fn start_call_loop(canister: &UniversalCanister<'_>, peer: Principal) {
    // The continuation: run `ops`, then re-enter the loop body. Its callbacks
    // must not reply, as the loop body has already replied.
    let continuation = |ops: PayloadBuilder| {
        ops.call_simple(
            canister.canister_id(),
            "update",
            call_args()
                .eval_other_side(wasm().get_global_data())
                .on_reply(wasm().noop())
                .on_reject(wasm().noop()),
        )
        .build()
    };
    // The loop body: call `peer`, counting the iteration unless the call is
    // rejected with `SYS_TRANSIENT`, and continue the loop.
    let loop_body = wasm()
        .call_simple(
            peer,
            "update",
            call_args()
                .other_side(wasm().reply_data(&[]))
                .on_reply(continuation(wasm().inc_global_counter()))
                .on_reject(continuation(wasm().reject_code().int_to_blob().if_neq(
                    (RejectCode::SysTransient as u32).to_le_bytes(),
                    wasm().inc_global_counter(),
                ))),
        )
        .reply_data(&[])
        .build();

    canister
        .update(wasm().set_global_data(&loop_body).reply_data(&[]))
        .await
        .expect("setting the loop body as the global data should succeed");
    canister
        .update(loop_body)
        .await
        .expect("starting the call loop should succeed");
}

/// The payload of the endless loops of `U3`, `U5`, `U7`, `U9` and `U11`: bump the
/// global counter, so that the test can observe (via a query) that the payload
/// started executing, and then loop until the global data is set to
/// `LOOP_BREAK_TRIGGER`, which this test never does.
///
/// The canister never responds to the call it is executing, so that call
/// context stays open forever.
fn endless_loop() -> Vec<u8> {
    wasm()
        .inc_global_counter()
        .loop_until_global_data_set(LOOP_BREAK_TRIGGER, &[])
        .build()
}

/// The payload of an update call that calls `callee` with `endless_loop()` as the
/// payload for `callee` to execute. As `callee` does not respond until its global
/// data is set, neither does the caller, so the caller's ingress message stays
/// `processing` until then.
fn endless_loop_call(callee: Principal) -> Vec<u8> {
    wasm()
        .call_simple(callee, "update", call_args().other_side(endless_loop()))
        .build()
}

/// The payload of the update calls on the `U12_i` of step 8: burn
/// `burn_instructions()` instructions, then reply.
fn burn_payload() -> Vec<u8> {
    wasm()
        .instruction_counter_is_at_least(burn_instructions().get())
        .reply()
        .build()
}

/// Instructions each update call on a `U12_i` burns: the instruction limit of an
/// update call on an Application subnet, so every call runs for as long as an
/// update call can, and ends in an error as it runs out of instructions (see
/// `is_instruction_limit_reject`). That is fine: the test only checks that the
/// call finishes.
fn burn_instructions() -> NumInstructions {
    SchedulerConfig::application_subnet().max_instructions_per_message
}

/// Whether `reject` is the one of a call that exceeded the instruction limit,
/// which every call burning `burn_instructions()` is.
fn is_instruction_limit_reject(reject: &RejectResponse) -> bool {
    reject.error_code == Some(ErrorCode::CanisterInstructionLimitExceeded.to_string())
}

/// The payload of the update call on `U1`: one management canister
/// `install_code` call per canister in `targets`, installing the universal
/// canister module with an `arg` that makes `canister_init` burn
/// `INIT_INSTRUCTIONS` instructions, followed by a reply.
///
/// `U1` replies as soon as all the calls have been made, which keeps its
/// ingress message from lingering in the ingress history as a `processing`
/// entry; neither callback of the `install_code` calls may respond to that
/// already responded call context, so both are no-ops.
fn install_code_payload(targets: &[Principal]) -> Vec<u8> {
    let init = wasm()
        .instruction_counter_is_at_least(INIT_INSTRUCTIONS)
        .build();
    let module = get_universal_canister_wasm();
    let mut payload = wasm();
    for target in targets {
        payload = payload.call(
            management::install_code(target.as_slice(), &module)
                .with_mode(InstallMode::Install)
                .with_arg(init.clone())
                .on_reply(wasm().noop())
                .on_reject(wasm().noop()),
        );
    }
    payload.reply_data(&[]).build()
}

/// Waits until all of `U1`'s `install_code` requests have left `U1`'s output
/// queue, i.e. until, on every replica, one of them is executing (and hence
/// holds a call context in the subnet call context manager) and the others are
/// enqueued in `subnet`'s subnet input queues. Every `install_code` call
/// executes `INIT_INSTRUCTIONS` instructions, so the first one keeps executing
/// for long enough to observe this state.
///
/// Every subnet message this test made before `U1`'s calls (creating and
/// installing canisters, setting their controller) was waited for. The endless
/// loops of step 5 keep calling `canister_status`, but a paused `install_code`
/// only holds up subnet messages that install code themselves, so these calls
/// keep being executed rather than piling up behind `U1`'s calls. `U1` makes all
/// of its calls in one execution, so they are inducted together: once one of
/// them is executing, the others are enqueued.
async fn await_install_code_requests_inducted(subnet: &SubnetSnapshot, logger: &Logger) {
    let expected_queued = (INSTALL_CODE_TARGETS.len() - 1) as f64;
    let node_ips: Vec<_> = subnet.nodes().map(|node| node.get_ip_addr()).collect();
    retry_with_msg_async!(
        format!(
            "waiting until all {} `install_code` requests are inducted on subnet {}",
            INSTALL_CODE_TARGETS.len(),
            subnet.subnet_id
        ),
        logger,
        INDUCTION_TIMEOUT,
        INDUCTION_BACKOFF,
        || async {
            let metrics = fetch_metrics(
                &node_ips,
                &[
                    METRIC_SUBNET_INPUT_QUEUE_MESSAGES,
                    METRIC_SUBNET_CALL_CONTEXTS,
                ],
            )
            .await?;
            let queued = min_across_replicas(
                &metrics,
                METRIC_SUBNET_INPUT_QUEUE_MESSAGES,
                |labels| labels.get("kind").is_some_and(|kind| kind == "canister"),
                &node_ips,
            );
            let executing = min_across_replicas(
                &metrics,
                METRIC_SUBNET_CALL_CONTEXTS,
                |labels| {
                    labels
                        .get("type")
                        .is_some_and(|ty| ty == LABEL_INSTALL_CODE)
                },
                &node_ips,
            );
            if queued < expected_queued || executing < 1.0 {
                bail!(
                    "at least {queued} request(s) enqueued and {executing} executing per \
                     replica; expected {expected_queued} enqueued and 1 executing"
                );
            }
            Ok(())
        }
    )
    .await
    .unwrap_or_else(|e| panic!("U1's `install_code` requests were not inducted: {e}"));
}

/// Fetches all series of the given metrics from the given nodes.
///
/// Fails if any node cannot be scraped: a condition evaluated across the nodes
/// could otherwise hold on partial data. A series that no node reports is
/// absent though, as a node that responds simply does not export that series.
async fn fetch_metrics(
    node_ips: &[IpAddr],
    metrics: &[&str],
) -> Result<MetricsByReplica, ScrapeError> {
    match fetch_available_metrics(node_ips, metrics).await {
        (metrics, None) => Ok(metrics),
        (_, Some(err)) => Err(err),
    }
}

/// The smallest value any of the given replicas reports for any series of
/// `metric` whose labels match `labels_match`. A replica that reports no such
/// series, or whose metrics are not in `metrics`, reads as zero, and so does
/// an empty `replicas`.
fn min_across_replicas(
    metrics: &MetricsByReplica,
    metric: &str,
    labels_match: impl Fn(&Labels) -> bool,
    replicas: &[IpAddr],
) -> f64 {
    replicas
        .iter()
        .map(|ip| {
            metrics
                .get(ip)
                .and_then(|metrics| replica_values(metrics, metric, &labels_match).reduce(f64::min))
                .unwrap_or(0.0)
        })
        .reduce(f64::min)
        .unwrap_or(0.0)
}

/// Waits until `canister`'s global counter is non-zero, i.e. until the payload
/// of `endless_loop()` started executing on it.
async fn await_loop_started(canister: &UniversalCanister<'_>, name: &str, logger: &Logger) {
    retry_with_msg_async!(
        format!("waiting until {name}'s endless loop started"),
        logger,
        READY_WAIT_TIMEOUT,
        RETRY_BACKOFF,
        || async {
            if global_counter(canister).await? == 0 {
                bail!("{name} has not started executing the endless loop yet");
            }
            Ok(())
        }
    )
    .await
    .unwrap_or_else(|e| panic!("{name}'s endless loop did not start: {e}"));
}

/// Returns `canister`'s global counter, read via a query.
async fn global_counter(canister: &UniversalCanister<'_>) -> Result<u64> {
    let reply = canister
        .query(wasm().get_global_counter().reply_int64())
        .await
        .map_err(|e| anyhow!("failed to read the global counter: {e}"))?;
    let reply: [u8; 8] = reply
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("expected 8 bytes, got {} bytes: {reply:?}", reply.len()))?;
    Ok(u64::from_le_bytes(reply))
}
