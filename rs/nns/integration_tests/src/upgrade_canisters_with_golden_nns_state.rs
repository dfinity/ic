use candid::{CandidType, Decode, Encode, Principal};
use cycles_minting_canister::CyclesCanisterInitPayload;
use ic_base_types::{CanisterId, PrincipalId};
use ic_crypto_sha2::Sha256;
use ic_nervous_system_clients::canister_status::CanisterStatusType;
use ic_nervous_system_common::{ONE_DAY_SECONDS, ONE_HOUR_SECONDS};
use ic_nns_common::pb::v1::NeuronId;
use ic_nns_constants::{
    CYCLES_LEDGER_CANISTER_ID, CYCLES_MINTING_CANISTER_ID, GENESIS_TOKEN_CANISTER_ID,
    GOVERNANCE_CANISTER_ID, LEDGER_CANISTER_ID, LIFELINE_CANISTER_ID, MIGRATION_CANISTER_ID,
    NNS_UI_CANISTER_ID, NODE_REWARDS_CANISTER_ID, PROTOCOL_CANISTER_IDS, REGISTRY_CANISTER_ID,
    ROOT_CANISTER_ID, SNS_WASM_CANISTER_ID,
};
use ic_nns_governance_api::{
    ManageNeuronResponse, MonthlyNodeProviderRewards, Proposal, Vote, manage_neuron_response,
    proposal::Action,
};
use ic_nns_test_utils::state_test_helpers::{
    get_pending_proposals, nns_get_most_recent_monthly_node_provider_rewards, registry_get_value,
    scrape_metrics,
};
use ic_nns_test_utils::{
    common::modify_wasm_bytes,
    state_test_helpers::{
        get_canister_status, nns_cast_vote, nns_create_super_powerful_neuron,
        nns_propose_upgrade_nns_canister, wait_for_canister_upgrade_to_succeed,
    },
};
use ic_nns_test_utils_golden_nns_state::new_state_machine_with_golden_nns_state_or_panic;
use ic_protobuf::registry::routing_table::v1::CanisterIdAllocation;
use ic_registry_keys::make_canister_id_allocation_key;
use ic_registry_transport::pb::v1::high_capacity_registry_get_value_response;
use ic_state_machine_tests::StateMachine;
use ic_types::ingress::WasmResult;
use icp_ledger::Tokens;
use prost::Message;
use registry_canister::pb::v1::{GetSubnetForCanisterRequest, SubnetForCanister};
use serde::Deserialize;
use std::{
    env,
    fmt::{Debug, Formatter},
    fs,
    str::FromStr,
};

struct NnsCanisterUpgrade {
    nns_canister_name: String,
    canister_id: CanisterId,
    environment_variable_name: &'static str,
    wasm_path: String,
    wasm_content: Vec<u8>,
    module_arg: Vec<u8>,
    wasm_hash: [u8; 32],
}

impl NnsCanisterUpgrade {
    fn new(nns_canister_name: &str) -> Self {
        #[rustfmt::skip]
        let (canister_id, environment_variable_name) = match nns_canister_name {
            // NNS Backend
            "cycles-minting" => (CYCLES_MINTING_CANISTER_ID,"CYCLES_MINTING_CANISTER_WASM_PATH"),
            "genesis-token"  => (GENESIS_TOKEN_CANISTER_ID,"GENESIS_TOKEN_CANISTER_WASM_PATH"),
            "governance"     => (GOVERNANCE_CANISTER_ID, "GOVERNANCE_CANISTER_WASM_PATH"),
            "ledger"         => (LEDGER_CANISTER_ID, "LEDGER_CANISTER_WASM_PATH"),
            "lifeline"       => (LIFELINE_CANISTER_ID, "LIFELINE_CANISTER_WASM_PATH"),
            "migration"      => (MIGRATION_CANISTER_ID, "MIGRATION_CANISTER_WASM_PATH"),
            "registry"       => (REGISTRY_CANISTER_ID, "REGISTRY_CANISTER_WASM_PATH"),
            "root"           => (ROOT_CANISTER_ID, "ROOT_CANISTER_WASM_PATH"),
            "sns-wasm"       => (SNS_WASM_CANISTER_ID, "SNS_WASM_CANISTER_WASM_PATH"),

            // The Node Rewards canister is updated with test feature that simulates
            // calls to the management canister in order to retrieve blockmaker statistics for each node.
            // This is necessary because state_machine tests run only with an NNS subnet, where real
            // management canister calls are not possible (Just NNS subnet is present).
            "node-rewards"   => (NODE_REWARDS_CANISTER_ID, "NODE_REWARDS_CANISTER_TEST_WASM_PATH"),
            _ => panic!("Not a known NNS canister type: {nns_canister_name}",),
        };

        let module_arg = if nns_canister_name == "cycles-minting" {
            Encode!(
                &(Some(CyclesCanisterInitPayload {
                    cycles_ledger_canister_id: Some(CYCLES_LEDGER_CANISTER_ID),
                    ledger_canister_id: None,
                    governance_canister_id: None,
                    minting_account_id: None,
                    last_purged_notification: None,
                    exchange_rate_canister: None,
                }))
            )
            .unwrap()
        } else if nns_canister_name == "ledger" {
            Encode!(&()).unwrap()
        } else if nns_canister_name == "migration" {
            #[derive(CandidType, Deserialize, Default)]
            struct MigrationCanisterInitArgs {
                allowlist: Option<Vec<Principal>>,
            }
            Encode!(&MigrationCanisterInitArgs::default()).unwrap()
        } else {
            vec![]
        };

        let nns_canister_name = nns_canister_name.to_string();
        let wasm_path = env::var(environment_variable_name)
            .unwrap_or_else(|err| panic!("{err}: {environment_variable_name}",));
        let wasm_content = fs::read(&wasm_path).unwrap();
        let wasm_hash = Sha256::hash(&wasm_content);

        Self {
            nns_canister_name,
            canister_id,
            environment_variable_name,
            wasm_path,
            wasm_content,
            module_arg,
            wasm_hash,
        }
    }

    fn modify_wasm_but_preserve_behavior(&mut self) {
        let old_wasm_hash = self.wasm_hash;

        self.wasm_content = modify_wasm_bytes(&self.wasm_content, 42);
        self.wasm_hash = Sha256::hash(&self.wasm_content);

        assert_ne!(self.wasm_hash, old_wasm_hash, "{self:#?}");
    }

    fn controller_principal_id(&self) -> PrincipalId {
        let result = if self.nns_canister_name == "root" {
            LIFELINE_CANISTER_ID
        } else {
            ROOT_CANISTER_ID
        };

        PrincipalId::from(result)
    }
}

impl Debug for NnsCanisterUpgrade {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        let Self {
            nns_canister_name,
            canister_id,
            environment_variable_name,
            wasm_path,
            wasm_hash,
            module_arg,

            wasm_content: _,
        } = self;

        let wasm_hash = wasm_hash.map(|element| format!("{element:02X}")).join("");
        let wasm_hash = &wasm_hash;

        let module_arg = module_arg
            .iter()
            .map(|element| format!("{element:02X}"))
            .collect::<Vec<_>>()
            .join("");
        let module_arg = &module_arg;

        formatter
            .debug_struct("NnsCanisterUpgrade")
            .field("nns_canister_name", nns_canister_name)
            .field("wasm_path", wasm_path)
            .field("wasm_hash", wasm_hash)
            .field("module_arg", module_arg)
            .field("canister_id", canister_id)
            .field("environment_variable_name", environment_variable_name)
            .finish()
    }
}

/// Returns a list of well-known public neurons. Impersonating these neurons to vote a certain way
/// should be able to make the proposals pass instantly.
fn get_well_known_public_neurons() -> Vec<(NeuronId, PrincipalId)> {
    [
        (
            27,
            "4vnki-cqaaa-aaaaa-aaaaa-aaaaa-aaaaa-aaaaa-aaaaa-aaaaa-aaaaa-aae",
        ),
        (
            28,
            "4vnki-cqaaa-aaaaa-aaaaa-aaaaa-aaaaa-aaaaa-aaaaa-aaaaa-aaaaa-aae",
        ),
    ]
    .into_iter()
    .map(|(id, principal_str)| {
        let id = NeuronId { id };
        let principal = PrincipalId::from_str(principal_str).unwrap();
        (id, principal)
    })
    .collect()
}

/// Votes yes on the proposal with the given ID using well-known public neurons. Note that this is
/// needed because we should no longer be able to create a neuron with a huge stake and pass
/// proposals using this new neuron, as voting power spikes are automatically detected and a defense
/// mechanism is in place to prevent this exact situation. Instead, here we use the super power
/// given by the StateMachine test framework where any principal can be impersonated, which is
/// clearly unavailable on the mainnet.
fn vote_yes_with_well_known_public_neurons(state_machine: &StateMachine, proposal_id: u64) {
    for (voter_neuron_id, voter_controller) in get_well_known_public_neurons() {
        // Note that the voting can fail if the proposal already reaches absolute
        // majority and the NNS Governance starts to upgrade.
        let _ = nns_cast_vote(
            state_machine,
            voter_controller,
            voter_neuron_id,
            proposal_id,
            Vote::Yes,
        );
    }
}

/// Makes DFINITY "leader" neurons (IDs 27 and 28) vote no on proposals that
/// upgrade an NNS canister.
///
/// This is so that the upgrades performed by this test (via proposal) do not
/// get clobbered by such pre-existing proposals.
///
/// Such votes are not absolutely guaranteed to block such proposals, but they
/// would generally be very effective.
/// assert_upgraded_canisters_still_run_checked_out_code catches when such
/// proposals slip through.
fn vote_down_pending_nns_canister_upgrades(state_machine: &StateMachine) {
    for proposal_info in get_pending_proposals(state_machine) {
        let proposal_id = proposal_info.id.unwrap();
        let proposal = proposal_info.proposal.unwrap();
        if !is_nns_canister_upgrade(&proposal) {
            continue;
        }

        let title = proposal.title.unwrap_or_default();
        println!(
            "Voting down pre-existing proposal {} ({title:?}), so that it does not \
             replace code that this test installs.",
            proposal_id.id,
        );

        // Cycle through DFINITY's "leader" neurons...
        for (voter_neuron_id, voter_controller) in get_well_known_public_neurons() {
            let vote_result = nns_cast_vote(
                state_machine,
                voter_controller,
                voter_neuron_id,
                proposal_id.id,
                Vote::No,
            );

            // Print warning if voting did not succeed. If the canister gets
            // clobbered, assert_upgraded_canisters_still_run_checked_out_code
            // will detect that later.
            match &vote_result {
                Ok(ManageNeuronResponse {
                    command: Some(manage_neuron_response::Command::RegisterVote(_)),
                }) => continue,

                _ => {
                    println!(
                        "🚨 Neuron {} FAILED to vote No on proposal {} ({title:?}). If that \
                        proposal gets executed, it might replace code that this test \
                        installs. Result: {vote_result:?}",
                        voter_neuron_id.id, proposal_id.id,
                    );
                }
            }
        }
    }
}

/// Returns whether the proposal would install code in an NNS canister. To wit,
/// whether its action is InstallCode.
fn is_nns_canister_upgrade(proposal: &Proposal) -> bool {
    matches!(proposal.action, Some(Action::InstallCode(_)))
}

#[test]
fn test_upgrade_canisters_with_golden_nns_state() {
    // Step 0: Read configuration. To wit, what canisters does the user want to upgrade in this
    // test? To do this, they set the NNS_CANISTER_UPGRADE_SEQUENCE environment variable.

    let all_canisters = [
        "cycles-minting",
        "ledger",
        "lifeline",
        "migration",
        "registry",
        "node-rewards",
        "root",
        "sns-wasm",
        // Governance is upgraded last, because in general, it is the one that
        // calls other NNS canisters (e.g. Root, Registry, SNS-WASM) as part
        // of proposal execution.
        "governance",
        "genesis-token",
    ]
    .join(",");

    let mut nns_canister_upgrade_sequence = env::var("NNS_CANISTER_UPGRADE_SEQUENCE")
        .unwrap_or_else(|_err| {
            panic!(
                "This test requires that the NNS_CANISTER_UPGRADE_SEQUENCE environment\n\
                 variable be set to something like 'governance,registry'.\n\
                 That is, it should be a comma-separated list of canister names.\n\
                 Alternatively, 'all' is equivalent to\n\
                 '{all_canisters}'\n\
                 (these are all the supported canister names, a large subset of\n\
                 those listed in rs/nns/canister_ids.json).",
            );
        });

    if nns_canister_upgrade_sequence == "all" {
        nns_canister_upgrade_sequence = all_canisters;
    }

    // TODO: The node-rewards canister must always be upgraded because its test WASM
    // simulates management canister calls for blockmaker statistics, which are not
    // possible in state_machine tests (only the NNS subnet is present). Without this
    // forced upgrade, the canister would run production code that fails in this environment.
    if !nns_canister_upgrade_sequence
        .split(',')
        .any(|canister_name| canister_name == "node-rewards")
    {
        nns_canister_upgrade_sequence.push_str(",node-rewards");
    }

    let mut nns_canister_upgrade_sequence = nns_canister_upgrade_sequence
        .split(',')
        .map(NnsCanisterUpgrade::new)
        .collect::<Vec<NnsCanisterUpgrade>>();

    // Step 1: Prepare the world

    // Step 1.1: Load golden nns state into a StateMachine.
    // TODO: Use PocketIc instead of StateMachine.
    let state_machine = new_state_machine_with_golden_nns_state_or_panic();

    state_machine.reject_remote_callbacks();

    // Keep pre-existing proposals from replacing code that this test installs.
    vote_down_pending_nns_canister_upgrades(&state_machine);

    // Step 1.2: Create a super powerful Neuron.
    println!("Creating super powerful Neuron.");
    let neuron_controller = PrincipalId::new_self_authenticating(&[1, 2, 3, 4]);
    let neuron_id = nns_create_super_powerful_neuron(
        &state_machine,
        neuron_controller,
        // Note that this number is chosen so that such an increase in voting power does not reach
        // 50% of the current voting power, which would be considered a spike and triggers a defense
        // mechanism designed to prevent a sudden takeover of the NNS.
        Tokens::from_tokens(100_000_000).unwrap(),
    );
    println!("Done creating super powerful Neuron.");

    let mut repetition_number = 1;
    // In order that nns_canister_upgrade_sequence can be modified outside this
    // lambda, this lambda takes it as an argument, rather than "inheriting" it
    // from the outer scope.
    let mut perform_sequence_of_upgrades =
        |nns_canister_upgrade_sequence: &[NnsCanisterUpgrade]| {
            for nns_canister_upgrade in nns_canister_upgrade_sequence {
                let NnsCanisterUpgrade {
                    nns_canister_name,
                    canister_id,
                    wasm_content,
                    module_arg,
                    wasm_hash,

                    wasm_path: _,
                    environment_variable_name: _,
                } = nns_canister_upgrade;
                println!("\nCurrent canister: {nns_canister_name}");

                // Step 1.3: Assert that the upgrade we are about to perform would
                // actually change the code in the canister. (This is "just" a
                // pre-flight check).
                let status_result = get_canister_status(
                    &state_machine,
                    nns_canister_upgrade.controller_principal_id(),
                    *canister_id,
                    CanisterId::ic_00(), // callee: management (virtual) canister.
                )
                .unwrap();
                assert_eq!(
                    status_result.status,
                    CanisterStatusType::Running,
                    "{status_result:#?}",
                );
                assert_ne!(
                    status_result.module_hash.as_ref().unwrap(),
                    &wasm_hash,
                    "Current code is the same as what is running in mainnet?!\n{status_result:#?}",
                );

                // Step 2: Call code under test: Upgrade the (current) canister.
                println!(
                    "Proposing to upgrade NNS {nns_canister_name} (attempt {repetition_number})...",
                );

                let proposal_id = nns_propose_upgrade_nns_canister(
                    &state_machine,
                    neuron_controller,
                    neuron_id,
                    *canister_id,
                    wasm_content.clone(),
                    module_arg.clone(),
                );

                // Impersonate some public neurons to vote on the proposal. Note that we do not
                // check whether votes succeed, as the governance upgrade can start at any point
                // which will make the canister unresponsive.
                vote_yes_with_well_known_public_neurons(&state_machine, proposal_id.id);

                // Step 3: Verify result(s): In a short while, the canister should
                // be running the new code.
                wait_for_canister_upgrade_to_succeed(
                    &state_machine,
                    *canister_id,
                    wasm_hash,
                    nns_canister_upgrade.controller_principal_id(),
                    true,
                );
                println!(
                    "Attempt {repetition_number} to upgrade {nns_canister_name} was successful."
                );
            }

            repetition_number += 1;
        };

    let metrics_before = sanity_check::fetch_metrics(&state_machine);

    perform_sequence_of_upgrades(&nns_canister_upgrade_sequence);

    // Modify all WASMs, but preserve their behavior.
    for nns_canister_upgrade in &mut nns_canister_upgrade_sequence {
        nns_canister_upgrade.modify_wasm_but_preserve_behavior();
    }

    perform_sequence_of_upgrades(&nns_canister_upgrade_sequence);

    sanity_check::fetch_and_check_metrics_after_advancing_time(
        &state_machine,
        metrics_before,
        &nns_canister_upgrade_sequence,
    );

    check_canisters_are_all_protocol_canisters(&state_machine);

    let is_registry_upgraded = nns_canister_upgrade_sequence
        .iter()
        .any(|nns_canister_upgrade| nns_canister_upgrade.canister_id == REGISTRY_CANISTER_ID);
    if is_registry_upgraded {
        check_canister_id_allocation_covers_mainnet_history(&state_machine);
        check_get_subnet_for_canister_after_moving_misplaced_shard(&state_machine);
    }
}

/// pae4o-o6dxf-xki7q-ezclx-znyd6-fnk6w-vkv5z-5lfwh-xym2i-otrrw-fqe, the subnet that is assigned
/// the canister IDs [0x300000, 0x3fffff] on mainnet.
const MAINNET_SUBNET_OF_CANISTER_INDEX_0X300000: &str =
    "pae4o-o6dxf-xki7q-ezclx-znyd6-fnk6w-vkv5z-5lfwh-xym2i-otrrw-fqe";

// The registry canister moves a mainnet routing table shard to the key that matches its entries
// when it is upgraded (see `move_mainnet_misplaced_routing_table_shard`). While that shard is under
// the wrong key, `get_subnet_for_canister` reports that no subnet is assigned to the canister IDs
// in [0x30399c, 0x3fffff].
fn check_get_subnet_for_canister_after_moving_misplaced_shard(state_machine: &StateMachine) {
    let expected_subnet_id =
        PrincipalId::from_str(MAINNET_SUBNET_OF_CANISTER_INDEX_0X300000).unwrap();

    for canister_index in [0x300000, 0x30399b, 0x30399c, 0x3fffff] {
        let canister_id = CanisterId::from_u64(canister_index);
        let request = GetSubnetForCanisterRequest {
            principal: Some(canister_id.get()),
        };
        let result = state_machine
            .query(
                REGISTRY_CANISTER_ID,
                "get_subnet_for_canister",
                Encode!(&request).unwrap(),
            )
            .unwrap();
        let WasmResult::Reply(reply) = result else {
            panic!("get_subnet_for_canister({canister_id}) was rejected: {result:?}");
        };
        let response = Decode!(&reply, Result<SubnetForCanister, String>).unwrap();

        assert_eq!(
            response,
            Ok(SubnetForCanister {
                subnet_id: Some(expected_subnet_id),
            }),
            "get_subnet_for_canister({canister_id}) (canister index {canister_index:#x})",
        );
    }
}

/// One past the largest canister index that mainnet had allocated to a subnet by registry version
/// 65131.
const MIN_MAINNET_NEXT_UNALLOCATED_CANISTER_INDEX: u64 = 0xa00_0000;

// The registry canister backfills the `CanisterIdAllocation` from the full history of the routing
// table when it is upgraded.
fn check_canister_id_allocation_covers_mainnet_history(state_machine: &StateMachine) {
    let response = registry_get_value(state_machine, make_canister_id_allocation_key().as_bytes());
    let Some(high_capacity_registry_get_value_response::Content::Value(bytes)) = response.content
    else {
        panic!("The registry has no CanisterIdAllocation after the upgrade: {response:#?}");
    };
    let next_unallocated_canister_index = CanisterIdAllocation::decode(bytes.as_slice())
        .unwrap()
        .next_unallocated_canister_index;

    assert!(
        next_unallocated_canister_index >= MIN_MAINNET_NEXT_UNALLOCATED_CANISTER_INDEX,
        "The backfilled next_unallocated_canister_index {next_unallocated_canister_index:#x} is \
         below {MIN_MAINNET_NEXT_UNALLOCATED_CANISTER_INDEX:#x}, the value found by replaying \
         mainnet registry history.",
    );
}

/// Panics if any of the given canisters no longer runs the WASM that this test
/// installed in it (via proposal).
///
/// A canister changing out from under this test is unusual, but can happen if
/// the golden state has some upgrade proposals that go in later. When that
/// happens, tests fail in confusing ways. This assert makes such situations
/// less confusing.
///
/// Example of strange effect of canisters unexpectedly re-upgraded: node
/// provider rewards never get distributed, because the replacement node-rewards
/// canister lacks the hacky test feature that injects node performance metrics.
fn assert_upgraded_canisters_still_run_checked_out_code(
    state_machine: &StateMachine,
    nns_canister_upgrades: &[NnsCanisterUpgrade],
) {
    let format_hash = |hash: &[u8]| -> String {
        hash.iter()
            .map(|byte| format!("{byte:02X}"))
            .collect::<Vec<String>>()
            .join("")
    };

    let mut defects = vec![];

    for nns_canister_upgrade in nns_canister_upgrades {
        let NnsCanisterUpgrade {
            nns_canister_name,
            canister_id,
            wasm_hash,
            ..
        } = nns_canister_upgrade;

        let status_result = get_canister_status(
            state_machine,
            nns_canister_upgrade.controller_principal_id(),
            *canister_id,
            CanisterId::ic_00(), // callee: Management (virtual) canister.
        )
        .unwrap();

        let observed_module_hash = status_result.module_hash.unwrap_or_default();
        if observed_module_hash != wasm_hash {
            defects.push(format!(
                "{nns_canister_name} ({canister_id}): expected module hash {}, \
                 but found {}.",
                format_hash(wasm_hash),
                format_hash(&observed_module_hash),
            ));
        }
    }

    assert!(
        defects.is_empty(),
        "Some canisters no longer run the WASM that this test installed. Most \
         likely, an upgrade proposal that was already in the golden state got \
         executed after this test upgraded the canister(s). To see which \
         proposal(s), search the log for \"Successfully executed proposal\".\n{}",
        defects.join("\n"),
    );
}

// Check that all canisters in the NNS subnet (except for exempted ones) are protocol canisters. If
// this fails, either add the canister id into `non_protocol_canister_ids_in_nns_subnet` or
// `PROTOCOL_CANISTER_IDS`.
fn check_canisters_are_all_protocol_canisters(state_machine: &StateMachine) {
    let canister_ids = state_machine.get_canister_ids();
    let non_protocol_canister_ids_in_nns_subnet = [
        NNS_UI_CANISTER_ID,
        SNS_WASM_CANISTER_ID,
        MIGRATION_CANISTER_ID, /* TODO: temporary fix until this canister has real state */
    ];

    for canister_id in canister_ids {
        if non_protocol_canister_ids_in_nns_subnet.contains(&canister_id) {
            continue;
        }
        assert!(
            PROTOCOL_CANISTER_IDS.contains(&&canister_id),
            "Canister {canister_id} is in the NNS subnet but not a protocol canister",
        );
    }
}

mod sanity_check {
    use super::*;
    use ic_nns_governance::governance::NODE_PROVIDER_REWARD_PERIOD_SECONDS;
    use ic_nns_governance_api::DateUtc;
    use ic_types::Time;
    use std::time::SystemTime;

    /// Metrics fetched from canisters either before or after testing.
    pub struct Metrics {
        governance_prometheus_metrics: prometheus_parse::Scrape,
        governance_most_recent_monthly_node_provider_rewards: MonthlyNodeProviderRewards,
    }

    /// Fetches metrics from canisters.
    pub fn fetch_metrics(state_machine: &StateMachine) -> Metrics {
        let governance_prometheus_metrics = scrape_metrics(state_machine, GOVERNANCE_CANISTER_ID);
        let governance_most_recent_monthly_node_provider_rewards =
            nns_get_most_recent_monthly_node_provider_rewards(state_machine).unwrap();

        Metrics {
            governance_prometheus_metrics,
            governance_most_recent_monthly_node_provider_rewards,
        }
    }

    /// Fetches metrics from canisters after advancing time and checks that they are as expected,
    /// comparing them to the metrics fetched before the upgrade.
    pub fn fetch_and_check_metrics_after_advancing_time(
        state_machine: &StateMachine,
        before: Metrics,
        nns_canister_upgrades: &[NnsCanisterUpgrade],
    ) {
        let most_recent_node_provider_rewards_timestamp_seconds = before
            .governance_most_recent_monthly_node_provider_rewards
            .timestamp;
        advance_until_new_node_provider_rewards_distributed(
            state_machine,
            most_recent_node_provider_rewards_timestamp_seconds,
            nns_canister_upgrades,
        );

        // Advance time to ensure at least one set of voting rewards, which
        // happen once per day. This is usually not necessary, since most of the
        // time, the previous statement advances by more than 1 day. But since
        // it does not ALWAYS do that, we also do this.
        advance_for_voting_rewards(state_machine);

        assert_upgraded_canisters_still_run_checked_out_code(state_machine, nns_canister_upgrades);

        let after = fetch_metrics(state_machine);

        // Log the (new) latest node provider rewards.
        let after_start_date = after
            .governance_most_recent_monthly_node_provider_rewards
            .start_date
            .clone()
            .unwrap();
        let after_end_date = after
            .governance_most_recent_monthly_node_provider_rewards
            .end_date
            .clone()
            .unwrap();
        println!(
            "new node provider rewards date range: {:?} - {:?}",
            after_start_date, after_end_date,
        );

        MetricsBeforeAndAfter { before, after }.check_all();
    }

    /// Runs state_machine until a new set of node provider rewards has been
    /// distributed.
    ///
    /// The new node provider rewards is supposed to occur 1 "month" after the
    /// most recent one. This advances past that somewhat to allow the actual
    /// work of distributing node provider rewards to be performed.
    ///
    /// Panics if no node provider reward occurs after a generous amount of
    /// time. Before doing so, checks whether any of nns_canister_upgrades got
    /// replaced. This is to detect when a pre-existing proposal clobbers one of
    /// the canisters with some other WASM.
    fn advance_until_new_node_provider_rewards_distributed(
        state_machine: &StateMachine,
        most_recent_node_provider_rewards_timestamp_seconds: u64,
        nns_canister_upgrades: &[NnsCanisterUpgrade],
    ) {
        let expected_new_node_provider_rewards_timestamp_seconds =
            most_recent_node_provider_rewards_timestamp_seconds
                .checked_add(NODE_PROVIDER_REWARD_PERIOD_SECONDS)
                .unwrap();
        let expected_new_node_provider_rewards_timestamp =
            Time::from_secs_since_unix_epoch(expected_new_node_provider_rewards_timestamp_seconds)
                .unwrap();

        // Arrive at slightly before the next node provider rewards.
        advance_time_gradually(
            state_machine,
            expected_new_node_provider_rewards_timestamp
                // Saturation happens when this test runs shortly after node
                // provider rewards are due in real life. This is uncommon, of
                // course, since node provider rewards only happens once per
                // month, but it does happen every so often.
                .saturating_duration_since(state_machine.get_time())
                .as_secs()
                .saturating_sub(1),
        );

        // Advance with much finer granularity, because node provider rewards
        // (the thing we want to accomplish) requires lots of canister calls.
        const NODE_PROVIDER_REWARDS_TIMEOUT_SECONDS: usize = 3600;
        // Do NOT spam the Governance canister with requests, because that will
        // impede its progress on the very thing we want it to accomplish,
        // distributing node provider rewards.
        const NODE_PROVIDER_REWARDS_FETCH_INTERVAL: usize = 60;
        for tick in 0..NODE_PROVIDER_REWARDS_TIMEOUT_SECONDS {
            state_machine.advance_time(std::time::Duration::from_secs(1));
            state_machine.tick();

            if (tick + 1) % NODE_PROVIDER_REWARDS_FETCH_INTERVAL == 0 {
                let timestamp = nns_get_most_recent_monthly_node_provider_rewards(state_machine)
                    .unwrap()
                    .timestamp;
                if timestamp >= expected_new_node_provider_rewards_timestamp_seconds {
                    // Success!
                    return;
                }
            }
        }

        assert_upgraded_canisters_still_run_checked_out_code(state_machine, nns_canister_upgrades);

        let time_since_due = state_machine
            .get_time()
            .saturating_duration_since(expected_new_node_provider_rewards_timestamp)
            .as_secs();
        panic!(
            "No new node provider rewards appeared. (A reasonable amount of time \
             was given. They were supposed to occur at \
             {expected_new_node_provider_rewards_timestamp}, {time_since_due} seconds ago.)",
        );
    }

    // Advances time by slightly more than 1 day, because voting rewards happen
    // once per day.
    fn advance_for_voting_rewards(state_machine: &StateMachine) {
        advance_time_gradually(
            state_machine,
            ONE_DAY_SECONDS
                // Put us slightly past the line. This probably isn't
                // necessary, but also isn't harmful.
                .saturating_add(10),
        );

        // This is to make sure that voting rewards have a chance to run.
        for _ in 0..50 {
            state_machine.advance_time(std::time::Duration::from_secs(1));
            state_machine.tick();
        }
    }

    fn advance_time_gradually(state_machine: &StateMachine, total_seconds: u64) {
        let start_real_time = SystemTime::now();

        const STEP_SECONDS: u64 = 6 * ONE_HOUR_SECONDS;
        let mut remaining_seconds = total_seconds;
        while remaining_seconds > 0 {
            let step_seconds = STEP_SECONDS.clamp(0, remaining_seconds);
            state_machine.advance_time(std::time::Duration::from_secs(step_seconds));
            state_machine.tick();
            remaining_seconds -= step_seconds;
        }

        let end_real_time = SystemTime::now();
        println!(
            "Advanced simulated time by {} s. \
             This took {:?} of real time (from {:?} to {:?}).",
            total_seconds,
            end_real_time.duration_since(start_real_time).unwrap(),
            start_real_time,
            end_real_time,
        );
    }

    // E.g. passing 2025-12-31 returns 2026-01-01.
    fn next_date(date: &DateUtc) -> DateUtc {
        let date = time::Date::from_calendar_date(
            i32::try_from(date.year).unwrap(),
            time::Month::try_from(u8::try_from(date.month).unwrap()).unwrap(),
            u8::try_from(date.day).unwrap(),
        )
        .unwrap();

        let result = date.next_day().unwrap();

        DateUtc {
            year: result.year() as u32,
            month: u8::from(result.month()) as u32,
            day: result.day() as u32,
        }
    }

    struct MetricsBeforeAndAfter {
        before: Metrics,
        after: Metrics,
    }

    impl MetricsBeforeAndAfter {
        /// Checks a list of metrics:
        /// - The stable/wasm memory size should not double or halve.
        /// - The number of proposals should not decrease by more than 50%.
        /// - The number of neurons should be within 5% of the before value.
        /// - The latest reward event timestamp should have increased.
        /// - The total minted node provider rewards should be +-20% of the before value.
        /// - The node provider rewards timestamp should have increased.
        fn check_all(&self) {
            self.check_metric(
                |metrics| governance_gauge_value(metrics, "governance_stable_memory_size_bytes"),
                |before, after| {
                    assert_not_increased_too_much(before, after, "stable memory size", 0.1);
                },
            );

            self.check_metric(
                |metrics| governance_gauge_value(metrics, "governance_total_memory_size_bytes"),
                |before, after| {
                    assert_not_increased_too_much(before, after, "wasm memory size", 0.5);
                    assert_not_decreased_too_much(before, after, "wasm memory size", 0.8);
                },
            );

            self.check_metric(
                |metrics| {
                    governance_gauge_value(
                        metrics,
                        "governance_latest_reward_event_timestamp_seconds",
                    )
                },
                |before, after| {
                    assert_increased(before, after, "latest voting reward event timestamp");
                },
            );
            self.check_metric(
                |metrics| governance_gauge_value(metrics, "governance_proposals_total"),
                |before, after| {
                    assert_not_decreased_too_much(before, after, "number of proposals", 0.5);
                },
            );
            self.check_metric(
                |metrics| governance_gauge_value(metrics, "governance_neurons_total"),
                |before, after| {
                    assert_not_decreased_too_much(before, after, "number of neurons", 0.05);
                    assert_not_increased_too_much(before, after, "number of neurons", 0.05);
                },
            );
            self.check_metric(
                |metrics| {
                    total_minted_node_rewards_value(
                        &metrics.governance_most_recent_monthly_node_provider_rewards,
                    )
                },
                |before, after| {
                    assert_not_increased_too_much(
                        before,
                        after,
                        "total minted node provider rewards",
                        0.30,
                    );
                    assert_not_decreased_too_much(
                        before,
                        after,
                        "total minted node provider rewards",
                        0.30,
                    );
                },
            );

            // This is redundant vs. advance_until_new_node_provider_rewards_distributed.
            self.check_metric(
                |metrics| {
                    metrics
                        .governance_most_recent_monthly_node_provider_rewards
                        .timestamp
                },
                |before, after| {
                    assert_increased(before, after, "node provider rewards timestamp");
                },
            );

            // Check that the new node provider rewards start on the day after
            // the previous one ends.
            let before_end_date = self
                .before
                .governance_most_recent_monthly_node_provider_rewards
                .end_date
                .clone()
                .unwrap();
            assert_eq!(
                self.after
                    .governance_most_recent_monthly_node_provider_rewards
                    .start_date,
                Some(next_date(&before_end_date)),
            );
        }

        fn check_metric<T>(&self, transform: impl Fn(&Metrics) -> T, assertion: impl Fn(T, T)) {
            let before_value = transform(&self.before);
            let after_value = transform(&self.after);
            assertion(before_value, after_value);
        }
    }

    fn governance_gauge_value(metrics: &Metrics, name: &str) -> f64 {
        let metric = metrics
            .governance_prometheus_metrics
            .samples
            .iter()
            .find(|sample| sample.metric == name)
            .unwrap();
        if let prometheus_parse::Value::Gauge(value) = &metric.value {
            *value
        } else {
            panic!("{name} is not a gauge");
        }
    }

    fn total_minted_node_rewards_value(
        most_recent_monthly_node_provider_rewards: &MonthlyNodeProviderRewards,
    ) -> f64 {
        let total_rewards = most_recent_monthly_node_provider_rewards
            .rewards
            .iter()
            .map(|reward| reward.amount_e8s as f64)
            .sum::<f64>();
        let xdr_permyriad_per_icp = *most_recent_monthly_node_provider_rewards
            .xdr_conversion_rate
            .as_ref()
            .unwrap()
            .xdr_permyriad_per_icp
            .as_ref()
            .unwrap();
        total_rewards * (xdr_permyriad_per_icp as f64) / 10_000_f64
    }

    #[track_caller]
    fn assert_not_increased_too_much(before: f64, after: f64, name: &str, diff: f64) {
        assert!(
            after < before * (1.0 + diff),
            "After upgrading and advancing time, {name} increased too much. Before: {before}, After: {after}"
        );
    }

    #[track_caller]
    fn assert_not_decreased_too_much(before: f64, after: f64, name: &str, diff: f64) {
        assert!(
            after > before * (1.0 - diff),
            "After upgrading and advancing time, {name} decreased too much. Before: {before}, After: {after}"
        );
    }

    #[track_caller]
    fn assert_increased<T>(before: T, after: T, name: &str)
    where
        T: PartialOrd + std::fmt::Display,
    {
        assert!(
            after > before,
            "After upgrading and advancing time, {name} did not increase. Before: {before}, After: {after}"
        );
    }
}
