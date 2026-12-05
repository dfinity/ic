use candid::{CandidType, Decode, Encode, Principal, Reserved};
use canister_test::Project;
use ic_base_types::{CanisterId, PrincipalId};
use ic_config::execution_environment::Config;
use ic_config::subnet_config::SchedulerConfig;
use ic_management_canister_types::{CanisterLogRecord, CanisterSettings};
use ic_management_canister_types_private::{
    CanisterChangeDetails, CanisterInfoRequest, CanisterInfoResponse, Payload as _,
};
use ic_nervous_system_common_test_utils::get_gauge;
use ic_transport_types::Envelope;
use ic_transport_types::EnvelopeContent::Call;
use ic_universal_canister::{CallArgs, UNIVERSAL_CANISTER_WASM, wasm};
use itertools::Itertools;
use pocket_ic::{
    CreateCanisterParams, CreateCanisterPlacement, ErrorCode, PocketIcBuilder, Time,
    common::rest::{
        CanisterCyclesCostSchedule, ExtendedSubnetConfigSet, IcpFeatures, IcpFeaturesConfig,
        SubnetSpec,
    },
    nonblocking::PocketIc,
};
use prometheus_parse::Scrape;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    time::Duration,
};
use strum::{Display, EnumIter, IntoEnumIterator};

pub const REGISTRY_CANISTER_ID: CanisterId = CanisterId::from_u64(0);
pub const MIGRATION_CANISTER_ID: CanisterId = CanisterId::from_u64(17);

#[derive(Clone, Debug, CandidType, Deserialize)]
struct MigrateCanisterArgs {
    pub migrated_canister_id: Principal,
    pub replaced_canister_id: Principal,
}

#[derive(CandidType, Deserialize, Default)]
struct MigrationCanisterInitArgs {
    allowlist: Option<Vec<Principal>>,
}

#[derive(Clone, Debug, CandidType, Deserialize)]
pub enum ValidationError {
    MigrationsDisabled(Reserved),
    RateLimited(Reserved),
    ValidationInProgress { canister: Principal },
    MigrationInProgress { canister: Principal },
    CanisterNotFound { canister: Principal },
    SameSubnet(Reserved),
    CallerNotController { canister: Principal },
    NotController { canister: Principal },
    MigratedCanisterNotStopped(Reserved),
    MigratedCanisterNotReady(Reserved),
    ReplacedCanisterNotStopped(Reserved),
    ReplacedCanisterHasSnapshots(Reserved),
    MigratedCanisterInsufficientCycles(Reserved),
    ReplacedCanisterInsufficientCycles(Reserved),
    CloudEngineSubnet { subnet: Principal },
    CallFailed { reason: String },
}

#[derive(Clone, Display, PartialEq, Debug, CandidType, Deserialize)]
enum MigrationStatus {
    #[strum(to_string = "MigrationStatus::InProgress {{ status: {status} }}")]
    InProgress { status: String },
    #[strum(to_string = "MigrationStatus::Failed {{ reason: {reason}, time: {time} }}")]
    Failed { reason: String, time: u64 },
    #[strum(to_string = "MigrationStatus::Succeeded {{ time: {time} }}")]
    Succeeded { time: u64 },
}

#[derive(Clone, Debug, CandidType, Deserialize)]
struct RetryControllerRecoveryArgs {
    pub canister_id: Principal,
}

#[derive(Clone, Debug, PartialEq, CandidType, Deserialize)]
enum RetryControllerRecoveryError {
    NotFound(Reserved),
    CallerNotAuthorized(Reserved),
    RetryInProgress(Reserved),
    RateLimited(Reserved),
    Failed { reason: String },
}

pub struct Setup {
    pub pic: PocketIc,
    pub migrated_canisters: Vec<Principal>,
    pub replaced_canisters: Vec<Principal>,
    pub migrated_canister_controllers: Vec<Principal>,
    pub replaced_canister_controllers: Vec<Principal>,
    pub migrated_canister_subnet: Principal,
    pub replaced_canister_subnet: Principal,
    /// Controller of the NNS canisters including MC
    pub system_controller: Principal,
}

pub struct Settings {
    pub num_migrations: u64,
    pub mc_controls_migrated_canister: bool,
    pub mc_controls_replaced_canister: bool,
    pub enough_cycles: bool,
    pub allowlist: Option<Vec<Principal>>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            num_migrations: 1,
            mc_controls_migrated_canister: true,
            mc_controls_replaced_canister: true,
            enough_cycles: true,
            allowlist: None,
        }
    }
}

/// Sets up PocketIc with the registry canister, the migration canister and two canisters on different app subnets.
async fn setup(
    Settings {
        num_migrations,
        mc_controls_migrated_canister,
        mc_controls_replaced_canister,
        enough_cycles,
        allowlist,
    }: Settings,
) -> Setup {
    let pic = PocketIcBuilder::new()
        .with_icp_features(IcpFeatures {
            registry: Some(IcpFeaturesConfig::DefaultConfig),
            ..Default::default()
        })
        .with_application_subnet()
        .with_application_subnet()
        // A third application subnet hosts the default effective canister ID so
        // that the two application subnets used for the migrated and replaced
        // canisters can both be deleted (the subnet containing the default
        // effective canister ID cannot be deleted).
        .with_application_subnet()
        .build_async()
        .await;

    let system_controller = Principal::anonymous();
    let c1 = Principal::self_authenticating(vec![1]);
    let c2 = Principal::self_authenticating(vec![2]);
    let c3 = Principal::self_authenticating(vec![3]);
    // Setup a unique controller each, and a shared one.
    let migrated_canister_controllers = vec![c1, c2];
    let replaced_canister_controllers = vec![c1, c3];

    // install fresh version of registry canister:
    let registry_wasm = Project::cargo_bin_maybe_from_env("registry-canister", &[]);
    pic.upgrade_canister(
        REGISTRY_CANISTER_ID.into(),
        registry_wasm.bytes(),
        vec![],
        Some(Principal::from_text("r7inp-6aaaa-aaaaa-aaabq-cai").unwrap()), /* root canister */
    )
    .await
    .unwrap();

    let migration_canister_wasm = Project::cargo_bin_maybe_from_env("migration-canister", &[]);

    pic.create_canister_with_id(
        Some(system_controller),
        Some(CanisterSettings {
            controllers: Some(vec![system_controller]),
            ..Default::default()
        }),
        MIGRATION_CANISTER_ID.into(),
    )
    .await
    .unwrap();
    pic.install_canister(
        MIGRATION_CANISTER_ID.into(),
        migration_canister_wasm.bytes(),
        Encode!(&MigrationCanisterInitArgs {
            allowlist: allowlist.clone()
        })
        .unwrap(),
        Some(system_controller),
    )
    .await;

    let topology = pic.topology().await;
    // Exclude the subnet hosting the default effective canister ID since it
    // cannot be deleted (some tests delete the migrated/replaced subnets).
    let default_subnet = topology
        .get_subnet(Principal::from(
            topology.default_effective_canister_id.clone(),
        ))
        .expect("default effective canister ID must belong to a subnet");
    let subnets: Vec<_> = topology
        .get_app_subnets()
        .into_iter()
        .filter(|subnet| *subnet != default_subnet)
        .collect();
    let migrated_canister_subnet = subnets[0];
    let replaced_canister_subnet = subnets[1];

    let mut migrated_canisters = vec![];
    let mut replaced_canisters = vec![];
    for _ in 0..num_migrations {
        // migrated canister
        let mut new_controllers = migrated_canister_controllers.clone();
        if mc_controls_migrated_canister {
            new_controllers.push(MIGRATION_CANISTER_ID.into());
        }
        if let Some(ref allowlist) = allowlist {
            new_controllers.extend(allowlist.clone());
        }
        let cycles = if enough_cycles {
            None
        } else {
            Some(40_000_000_000)
        };
        let migrated_canister = pic
            .create_canister_with_params(
                Some(c1),
                CreateCanisterParams {
                    cycles,
                    settings: Some(CanisterSettings {
                        controllers: Some(new_controllers),
                        ..Default::default()
                    }),
                    placement: Some(CreateCanisterPlacement::SubnetId(migrated_canister_subnet)),
                },
            )
            .await
            .unwrap();
        if enough_cycles {
            pic.add_cycles(migrated_canister, u128::MAX / 2).await;
        }
        pic.stop_canister(migrated_canister, Some(c1))
            .await
            .unwrap();
        migrated_canisters.push(migrated_canister);

        // replaced canister
        let mut new_controllers = replaced_canister_controllers.clone();
        if mc_controls_replaced_canister {
            new_controllers.push(MIGRATION_CANISTER_ID.into());
        }
        if let Some(ref allowlist) = allowlist {
            new_controllers.extend(allowlist.clone());
        }
        let replaced_canister = pic
            .create_canister_with_params(
                Some(c1),
                CreateCanisterParams {
                    cycles,
                    settings: Some(CanisterSettings {
                        controllers: Some(new_controllers),
                        ..Default::default()
                    }),
                    placement: Some(CreateCanisterPlacement::SubnetId(replaced_canister_subnet)),
                },
            )
            .await
            .unwrap();
        if enough_cycles {
            pic.add_cycles(replaced_canister, u128::MAX / 2).await;
        }
        pic.stop_canister(replaced_canister, Some(c1))
            .await
            .unwrap();
        replaced_canisters.push(replaced_canister)
    }
    Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        replaced_canister_controllers,
        migrated_canister_subnet,
        replaced_canister_subnet,
        system_controller,
    }
}

async fn migrate_canister(
    pic: &PocketIc,
    sender: Principal,
    args: &MigrateCanisterArgs,
) -> Result<(), ValidationError> {
    let res = pic
        .update_call(
            MIGRATION_CANISTER_ID.into(),
            sender,
            "migrate_canister",
            Encode!(args).unwrap(),
        )
        .await
        .unwrap();
    Decode!(&res, Result<(), Option<ValidationError>>)
        .unwrap()
        .map_err(|err| err.unwrap())
}

async fn get_status(
    pic: &PocketIc,
    sender: Principal,
    args: &MigrateCanisterArgs,
) -> Option<MigrationStatus> {
    let res = pic
        .update_call(
            MIGRATION_CANISTER_ID.into(),
            sender,
            "migration_status",
            Encode!(args).unwrap(),
        )
        .await
        .unwrap();
    Decode!(&res, Option<MigrationStatus>).unwrap()
}

async fn retry_controller_recovery(
    pic: &PocketIc,
    sender: Principal,
    canister_id: Principal,
) -> Result<(), RetryControllerRecoveryError> {
    let res = pic
        .update_call(
            MIGRATION_CANISTER_ID.into(),
            sender,
            "retry_controller_recovery",
            Encode!(&RetryControllerRecoveryArgs { canister_id }).unwrap(),
        )
        .await
        .unwrap();
    Decode!(&res, Result<(), Option<RetryControllerRecoveryError>>)
        .unwrap()
        .map_err(|err| err.unwrap())
}

async fn fetch_metrics(pic: &PocketIc) -> Scrape {
    let http_request = ic_http_types::HttpRequest {
        method: "GET".to_string(),
        url: "/metrics".to_string(),
        headers: vec![],
        body: serde_bytes::ByteBuf::default(),
    };

    let res = pic
        .query_call(
            MIGRATION_CANISTER_ID.into(),
            Principal::anonymous(),
            "http_request",
            Encode!(&http_request).unwrap(),
        )
        .await
        .unwrap();

    let response = Decode!(&res, ic_http_types::HttpResponse).unwrap();

    let iterator = String::from_utf8(response.body.into_vec())
        .unwrap()
        .lines()
        .map(|s| Ok(s.to_owned()))
        .collect::<Vec<_>>()
        .into_iter();

    prometheus_parse::Scrape::parse(iterator).unwrap()
}

/// Advances time by a second and executes enough ticks that the state machine
/// can make progress.
async fn advance(pic: &PocketIc) {
    pic.advance_time(Duration::from_millis(1000)).await;
    for _ in 0..10 {
        pic.tick().await;
    }
}

#[derive(Default, Debug)]
struct Logs {
    map: HashMap<u64, String>,
}

impl Logs {
    pub fn add(&mut self, logs: Vec<CanisterLogRecord>) {
        for x in logs.into_iter() {
            self.map
                .insert(x.idx, String::from_utf8(x.content).unwrap());
        }
    }

    pub fn in_order(&self) -> Vec<(u64, String)> {
        self.map
            .iter()
            .sorted()
            .map(|(k, v)| (*k, v.clone()))
            .collect()
    }

    /// Takes a Vec of expected log substrings and checks that they occur
    /// in the given order. Other, unrelated logs may be interspersed and
    /// this will still return true.
    pub fn contains_in_order(&self, expected: Vec<&str>) -> bool {
        let mut logs = VecDeque::from(
            self.in_order()
                .into_iter()
                .map(|(_k, v)| v)
                .filter(|x| !x.is_empty())
                .collect::<Vec<String>>(),
        );
        if logs.is_empty() {
            println!("Empty Logs do not contain any expected substring.");
            return false;
        }
        let mut next = String::from("");
        for exp in expected.iter().filter(|x| !x.is_empty()) {
            while !next.contains(exp) {
                next = match logs.pop_front() {
                    Some(next) => next,
                    None => {
                        println!("Logs do not contain (in order): '{exp}'.");
                        return false;
                    }
                }
            }
        }
        true
    }
}

/// The in-progress migration states, in the order a migration advances through
/// them. `Display` yields the exact status string reported by the migration
/// canister (matching `RequestState::name()`), and `EnumIter` lets tests iterate
/// over every state without a hand-maintained list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Display, EnumIter)]
enum MigrationState {
    Accepted,
    ControllersChanged,
    StoppedAndReady,
    RenamedReplacedCanister,
    UpdatedRoutingTable,
    RoutingTableChangeAccepted,
    MigratedCanisterDeleted,
    RestoredControllers,
}

async fn assert_in_progress_state_stable(
    pic: &PocketIc,
    sender: Principal,
    args: &MigrateCanisterArgs,
    expected: MigrationState,
) {
    let s1 = match get_status(pic, sender, args).await.unwrap() {
        MigrationStatus::InProgress { status } => status,
        s => panic!("expected InProgress, got {:?}", s),
    };
    println!("State: {s1}");
    for _ in 0..5 {
        pic.tick().await;
    }
    let s2 = match get_status(pic, sender, args).await.unwrap() {
        MigrationStatus::InProgress { status } => status,
        s => panic!("expected InProgress, got {:?}", s),
    };
    println!("State: {s2}");
    assert_eq!(s1, s2, "state changed without advancing time");
    assert_eq!(s1, expected.to_string());
}

/// Drives a fresh migration to the given steady state.
/// Assumes `migrate_canister` has NOT yet been called; calls it here.
async fn bring_to_state(
    pic: &PocketIc,
    sender: Principal,
    args: &MigrateCanisterArgs,
    target_state: MigrationState,
) {
    let regular_advances: usize = match target_state {
        MigrationState::Accepted => 0,
        MigrationState::ControllersChanged => 1,
        MigrationState::StoppedAndReady => 2,
        MigrationState::RenamedReplacedCanister => 3,
        MigrationState::UpdatedRoutingTable => 4,
        MigrationState::RoutingTableChangeAccepted => 5,
        // `MigratedCanisterDeleted` and `RestoredControllers` take the same
        // number of regular advances: reaching `MigratedCanisterDeleted`
        // already requires all 6 advances, and the transition to
        // `RestoredControllers` is not driven by another regular advance but by
        // a timed wait (360 s) followed by an advance, handled separately below.
        MigrationState::MigratedCanisterDeleted => 6,
        MigrationState::RestoredControllers => 6,
    };

    migrate_canister(pic, sender, args).await.unwrap();

    for _ in 0..regular_advances {
        advance(pic).await;
    }

    if target_state == MigrationState::RestoredControllers {
        // MigratedCanisterDeleted waits 360 s before restoring controllers.
        pic.advance_time(Duration::from_secs(360)).await;
        advance(pic).await;
    }

    let status = get_status(pic, sender, args).await.unwrap();
    assert_eq!(
        status,
        MigrationStatus::InProgress {
            status: target_state.to_string()
        },
        "failed to reach state {target_state}"
    );
}

async fn canister_info(
    pic: &PocketIc,
    proxy_canister: Principal,
    canister_id: Principal,
) -> CanisterInfoResponse {
    let canister_id = CanisterId::unchecked_from_principal(PrincipalId(canister_id));
    let canister_info_request = CanisterInfoRequest::new(canister_id, Some(20)); // 20 entries is the maximum requested amount
    let call_args = CallArgs::default().other_side(canister_info_request.encode());
    let payload = wasm()
        .call_simple(CanisterId::ic_00(), "canister_info", call_args)
        .build();
    let res = pic
        .update_call(proxy_canister, Principal::anonymous(), "update", payload)
        .await
        .unwrap();
    CanisterInfoResponse::decode(&res).unwrap()
}

#[tokio::test]
async fn migration_succeeds() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        system_controller,
        replaced_canister_subnet,
        ..
    } = setup(Settings::default()).await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];

    // We deploy a universal canister acting as a proxy canister
    // for retrieving canister history.
    let proxy_canister = pic.create_canister().await;
    pic.add_cycles(proxy_canister, 1_000_000_000_000).await;
    pic.install_canister(
        proxy_canister,
        UNIVERSAL_CANISTER_WASM.to_vec(),
        vec![],
        None,
    )
    .await;

    // We deploy the universal canister WASM to the "replaced" canister
    // so that we can call it via the "migrated" canister ID
    // after renaming.
    pic.add_cycles(replaced_canister, 1_000_000_000_000).await;
    pic.install_canister(
        replaced_canister,
        UNIVERSAL_CANISTER_WASM.to_vec(),
        vec![],
        Some(sender),
    )
    .await;

    // There is 1 entry in the canister history of the "migrated" canister before migrating:
    // creation.
    let migrated_canister_info = canister_info(&pic, proxy_canister, migrated_canister).await;
    assert_eq!(migrated_canister_info.total_num_changes(), 1);
    assert!(matches!(
        migrated_canister_info.changes()[0].details(),
        CanisterChangeDetails::CanisterCreation(_)
    ));
    // There are 2 entries in the canister history of the "replaced" canister before migrating:
    // creation and installation.
    let replaced_canister_info = canister_info(&pic, proxy_canister, replaced_canister).await;
    assert_eq!(replaced_canister_info.total_num_changes(), 2);
    assert!(matches!(
        replaced_canister_info.changes()[0].details(),
        CanisterChangeDetails::CanisterCreation(_)
    ));
    assert!(matches!(
        replaced_canister_info.changes()[1].details(),
        CanisterChangeDetails::CanisterCodeDeployment(_)
    ));

    migrate_canister(
        &pic,
        sender,
        &MigrateCanisterArgs {
            migrated_canister_id: migrated_canister,
            replaced_canister_id: replaced_canister,
        },
    )
    .await
    .unwrap();

    let mut logs = Logs::default();

    for _ in 0..100 {
        // advance time by a lot such that the task which waits 6m can succeed quickly.
        pic.advance_time(Duration::from_secs(250)).await;
        pic.tick().await;

        let log = pic
            .fetch_canister_logs(MIGRATION_CANISTER_ID.into(), system_controller)
            .await
            .unwrap();
        logs.add(log);
    }

    // Test that the state machine transitions in expected order
    assert!(logs.contains_in_order(vec![
        "Entering `accepted` with 1 pending",
        "Exiting `accepted` with 1 successful",
        "Entering `controllers_changed` with 1 pending",
        "Exiting `controllers_changed` with 1 successful",
        "Entering `stopped` with 1 pending",
        "Exiting `stopped` with 1 successful",
        "Entering `renamed_replaced_canister` with 1 pending",
        "Exiting `renamed_replaced_canister` with 1 successful",
        "Entering `updated_routing_table` with 1 pending",
        "Exiting `updated_routing_table` with 1 successful",
        "Entering `routing_table_change_accepted` with 1 pending",
        "Exiting `routing_table_change_accepted` with 1 successful",
        "Entering `migrated_canister_deleted` with 1 pending",
        "Exiting `migrated_canister_deleted` with 1 successful",
    ]));

    let migrated_canister_new_subnet = pic.get_subnet(migrated_canister).await.unwrap();
    assert_eq!(migrated_canister_new_subnet, replaced_canister_subnet);
    pic.start_canister(migrated_canister, Some(sender))
        .await
        .unwrap();
    pic.update_call(migrated_canister, sender, "update", wasm().reply().build())
        .await
        .unwrap();

    // We check the canister history of the "migrated" canister after renaming.
    let migrated_canister_info = canister_info(&pic, proxy_canister, migrated_canister).await;
    // There are 4 changes of the "migrated" canister after renaming:
    // creation, controllers change, renaming, and controllers change.
    assert_eq!(migrated_canister_info.total_num_changes(), 4);
    // There are 5 entries in the canister history of the "migrated" canister after renaming:
    // creation, installation, controllers change of the "replaced" canister before renaming,
    // then renaming, and controllers change.
    let canister_history = migrated_canister_info.changes();
    assert_eq!(canister_history.len(), 5);
    assert!(matches!(
        canister_history[0].details(),
        CanisterChangeDetails::CanisterCreation(_)
    ));
    assert!(matches!(
        canister_history[1].details(),
        CanisterChangeDetails::CanisterCodeDeployment(_)
    ));
    assert!(matches!(
        canister_history[2].details(),
        CanisterChangeDetails::CanisterControllersChange(_)
    ));
    assert!(matches!(
        canister_history[3].details(),
        CanisterChangeDetails::CanisterRename(_)
    ));
    assert!(matches!(
        canister_history[4].details(),
        CanisterChangeDetails::CanisterControllersChange(_)
    ));
    // The second-to-last entry in canister history is the renaming entry.
    let rename_details = canister_history[canister_history.len() - 2].details();
    match rename_details {
        CanisterChangeDetails::CanisterRename(rename_record) => {
            assert_eq!(rename_record.canister_id(), PrincipalId(replaced_canister));
            // There were 3 entries in the canister history of the "replaced" canister before renaming:
            // creation, installation, and controllers change.
            assert_eq!(rename_record.total_num_changes(), 3);
            let rename_to = rename_record.rename_to();
            assert_eq!(rename_to.canister_id(), PrincipalId(migrated_canister));
            // There were 2 entries in the canister history of the "migrated" canister before renaming:
            // creation and controllers change.
            assert_eq!(rename_to.total_num_changes(), 2);
            assert_eq!(rename_record.requested_by(), PrincipalId(sender));
        }
        _ => panic!("Unexpected canister history entry: {:?}", rename_details),
    };
}

async fn call_request(
    pic: &PocketIc,
    ingress_expiry: u64,
    canister_id: Principal,
) -> (reqwest::Response, [u8; 32]) {
    let content = Call {
        nonce: None,
        ingress_expiry,
        sender: Principal::anonymous(),
        canister_id,
        method_name: "update".to_string(),
        arg: wasm().reply().build(),
        sender_info: None,
    };
    let envelope = Envelope {
        content: std::borrow::Cow::Borrowed(&content),
        sender_pubkey: None,
        sender_sig: None,
        sender_delegation: None,
    };

    let mut serialized_bytes = Vec::new();
    let mut serializer = serde_cbor::Serializer::new(&mut serialized_bytes);
    serializer.self_describe().unwrap();
    envelope.serialize(&mut serializer).unwrap();

    let endpoint = format!(
        "instances/{}/api/v2/canister/{}/call",
        pic.instance_id,
        canister_id.to_text()
    );
    let client = reqwest::Client::new();
    let resp = client
        .post(pic.get_server_url().join(&endpoint).unwrap())
        .header(reqwest::header::CONTENT_TYPE, "application/cbor")
        .body(serialized_bytes)
        .send()
        .await
        .unwrap();
    (resp, *content.to_request_id())
}

#[tokio::test]
async fn replay_call_after_migration() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        ..
    } = setup(Settings::default()).await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];

    assert_eq!(
        get_gauge(
            &fetch_metrics(&pic).await,
            "migration_canister_num_successes_in_past_24_h"
        ),
        0.0
    );

    // We deploy the universal canister WASM
    // to both the "migrated" and "replaced" canisters
    // so that we can call the "migrated" canister ID
    // both before and after renaming.
    for canister_id in [migrated_canister, replaced_canister] {
        pic.add_cycles(canister_id, 1_000_000_000_000).await;
        pic.install_canister(
            canister_id,
            UNIVERSAL_CANISTER_WASM.to_vec(),
            vec![],
            Some(sender),
        )
        .await;
    }

    // We restart the "migrated" canister for a moment so that
    // we can send an update call to it.
    pic.start_canister(migrated_canister, Some(sender))
        .await
        .unwrap();

    // We manually submit an update call so that
    // we can replay the exact same HTTP request later.
    let ingress_expiry = pic.get_time().await.as_nanos_since_unix_epoch() + 330_000_000_000;
    let (resp, _) = call_request(&pic, ingress_expiry, migrated_canister).await;
    assert_eq!(resp.status(), reqwest::StatusCode::ACCEPTED);

    // We stop the "migrated" canister again so that
    // we can kick off canister migration.
    pic.stop_canister(migrated_canister, Some(sender))
        .await
        .unwrap();

    let args = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister,
        replaced_canister_id: replaced_canister,
    };
    migrate_canister(&pic, sender, &args).await.unwrap();

    loop {
        let status = get_status(&pic, sender, &args).await;
        if let MigrationStatus::Succeeded { .. } = status.unwrap() {
            break;
        }
        // We proceed in small steps here so that
        // we reply the update call as soon as possible.
        pic.advance_time(Duration::from_secs(1)).await;
        pic.tick().await;
    }

    assert_eq!(
        get_gauge(
            &fetch_metrics(&pic).await,
            "migration_canister_num_successes_in_past_24_h"
        ),
        1.0
    );

    // We restart the "migrated" canister right away.
    pic.start_canister(migrated_canister, Some(sender))
        .await
        .unwrap();

    // Replaying the update call from before should fail.
    let (resp, _) = call_request(&pic, ingress_expiry, migrated_canister).await;
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
    let message = String::from_utf8(resp.bytes().await.unwrap().to_vec()).unwrap();
    assert!(message.contains("Invalid request expiry"));
    assert_eq!(
        get_gauge(
            &fetch_metrics(&pic).await,
            "migration_canister_num_successes_in_past_24_h"
        ),
        1.0
    );
}

#[tokio::test]
async fn metrics() {
    let Setup { pic, .. } = setup(Settings::default()).await;

    let metrics = fetch_metrics(&pic).await;

    assert_eq!(
        get_gauge(&metrics, "migration_canister_num_successes_in_past_24_h"),
        0.0
    );

    assert_eq!(
        get_gauge(&metrics, "migration_canister_migrations_enabled"),
        1.0
    );

    assert_eq!(
        get_gauge(&metrics, "migration_canister_requests_in_flight"),
        0.0
    );

    assert_eq!(oldest_request_age(&metrics), 0.0);
}

const OLDEST_REQUEST_AGE_METRIC: &str = "migration_canister_oldest_request_in_flight_age_seconds";

/// Reads the age (in seconds) of the oldest request in flight.
/// The metric is always set and equal to 0 if no request is in flight.
fn oldest_request_age(metrics: &Scrape) -> f64 {
    get_gauge(metrics, OLDEST_REQUEST_AGE_METRIC)
}

#[tokio::test]
async fn oldest_request_in_flight_metric() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        ..
    } = setup(Settings {
        num_migrations: 2,
        ..Default::default()
    })
    .await;
    let sender = migrated_canister_controllers[0];
    let first = MigrateCanisterArgs {
        migrated_canister_id: migrated_canisters[0],
        replaced_canister_id: replaced_canisters[0],
    };
    let second = MigrateCanisterArgs {
        migrated_canister_id: migrated_canisters[1],
        replaced_canister_id: replaced_canisters[1],
    };

    // Bump the time to 2022-01-01T00:00:00Z so that the requests are not
    // accepted at the UNIX epoch and thus their age is not equal to the
    // current IC time (which would make the assertions below vacuous).
    pic.set_time(Time::from_nanos_since_unix_epoch(
        1_640_995_200 * 1_000_000_000,
    ))
    .await;

    // Without any request in flight, the metric is 0.
    assert_eq!(oldest_request_age(&fetch_metrics(&pic).await), 0.0);

    migrate_canister(&pic, sender, &first).await.unwrap();
    pic.advance_time(Duration::from_secs(10)).await;
    pic.tick().await;

    // The age of the (only) request in flight grows with time.
    let metrics = fetch_metrics(&pic).await;
    assert_eq!(
        get_gauge(&metrics, "migration_canister_requests_in_flight"),
        1.0
    );
    let age = oldest_request_age(&metrics);
    assert!((10.0..100.0).contains(&age), "unexpected age {age}");

    // A second, younger request does not affect the metric:
    // it keeps reporting the age of the first request.
    migrate_canister(&pic, sender, &second).await.unwrap();
    let metrics = fetch_metrics(&pic).await;
    assert_eq!(
        get_gauge(&metrics, "migration_canister_requests_in_flight"),
        2.0
    );
    let age = oldest_request_age(&metrics);
    assert!((10.0..100.0).contains(&age), "unexpected age {age}");

    // Drive both migrations to completion. We advance time by a lot so that
    // the task waiting for 6 minutes can succeed quickly.
    for _ in 0..100 {
        pic.advance_time(Duration::from_secs(250)).await;
        pic.tick().await;
    }
    for args in [&first, &second] {
        assert!(matches!(
            get_status(&pic, sender, args).await.unwrap(),
            MigrationStatus::Succeeded { .. }
        ));
    }

    // Successful requests are not in flight anymore.
    let metrics = fetch_metrics(&pic).await;
    assert_eq!(
        get_gauge(&metrics, "migration_canister_requests_in_flight"),
        0.0
    );
    assert_eq!(oldest_request_age(&metrics), 0.0);
}

#[tokio::test]
async fn oldest_request_in_flight_metric_reset_on_failure() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        ..
    } = setup(Settings::default()).await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let args = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister,
        replaced_canister_id: replaced_canisters[0],
    };

    migrate_canister(&pic, sender, &args).await.unwrap();
    pic.advance_time(Duration::from_secs(10)).await;
    pic.tick().await;

    // The request has been accepted and thus its age is reported by the metric.
    let metrics = fetch_metrics(&pic).await;
    assert_eq!(
        get_gauge(&metrics, "migration_canister_requests_in_flight"),
        1.0
    );
    let age = oldest_request_age(&metrics);
    assert!(age >= 10.0, "unexpected age {age}");

    // Validation succeeded. Now we break migration by interfering.
    pic.start_canister(migrated_canister, Some(sender))
        .await
        .unwrap();
    for _ in 0..4 {
        advance(&pic).await;
    }
    let MigrationStatus::Failed { .. } = get_status(&pic, sender, &args).await.unwrap() else {
        panic!("expected the migration to fail")
    };

    // Failed requests are not in flight anymore either.
    let metrics = fetch_metrics(&pic).await;
    assert_eq!(
        get_gauge(&metrics, "migration_canister_requests_in_flight"),
        0.0
    );
    assert_eq!(oldest_request_age(&metrics), 0.0);
}

async fn concurrent_migration(
    pic: &PocketIc,
    sender: Principal,
    args1: MigrateCanisterArgs,
    args2: MigrateCanisterArgs,
    duplicate_canister: Principal,
) {
    let msg_id1 = pic
        .submit_call(
            MIGRATION_CANISTER_ID.into(),
            sender,
            "migrate_canister",
            Encode!(&args1).unwrap(),
        )
        .await
        .unwrap();
    let msg_id2 = pic
        .submit_call(
            MIGRATION_CANISTER_ID.into(),
            sender,
            "migrate_canister",
            Encode!(&args2).unwrap(),
        )
        .await
        .unwrap();
    let raw_res1 = pic.await_call(msg_id1).await.unwrap();
    let raw_res2 = pic.await_call(msg_id2).await.unwrap();
    let res1 = Decode!(&raw_res1, Result<(), Option<ValidationError>>)
        .unwrap()
        .map_err(|err| err.unwrap());
    let res2 = Decode!(&raw_res2, Result<(), Option<ValidationError>>)
        .unwrap()
        .map_err(|err| err.unwrap());

    // One of the concurrent calls is a success and the other one is the expected validation error.
    assert!(res1.is_ok() || res2.is_ok());
    assert!(res1.is_err() || res2.is_err());
    if let Err(err) = res1 {
        assert!(
            matches!(err, ValidationError::ValidationInProgress { canister } if canister == duplicate_canister)
        );
    }
    if let Err(err) = res2 {
        assert!(
            matches!(err, ValidationError::ValidationInProgress { canister } if canister == duplicate_canister)
        );
    }
}

#[tokio::test]
async fn concurrent_migration_migrated_canister() {
    const NUM_MIGRATIONS: usize = 2;
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        ..
    } = setup(Settings {
        num_migrations: NUM_MIGRATIONS as u64,
        ..Settings::default()
    })
    .await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister1 = replaced_canisters[0];
    let replaced_canister2 = replaced_canisters[1];

    let args1 = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister,
        replaced_canister_id: replaced_canister1,
    };
    let args2 = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister,
        replaced_canister_id: replaced_canister2,
    };
    concurrent_migration(&pic, sender, args1, args2, migrated_canister).await;
}

#[tokio::test]
async fn concurrent_migration_replaced_canister() {
    const NUM_MIGRATIONS: usize = 2;
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        ..
    } = setup(Settings {
        num_migrations: NUM_MIGRATIONS as u64,
        ..Settings::default()
    })
    .await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister1 = migrated_canisters[0];
    let migrated_canister2 = migrated_canisters[1];
    let replaced_canister = replaced_canisters[0];

    let args1 = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister1,
        replaced_canister_id: replaced_canister,
    };
    let args2 = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister2,
        replaced_canister_id: replaced_canister,
    };
    concurrent_migration(&pic, sender, args1, args2, replaced_canister).await;
}

async fn canister_changed_before_migration<F, Fut>(setup: &Setup, race: F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = Principal>,
{
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        ..
    } = setup;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];

    let args = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister,
        replaced_canister_id: replaced_canister,
    };
    migrate_canister(pic, sender, &args).await.unwrap();

    // Change the canister (migrated or replaced) right away after requesting its migration;
    // in particular, before the (accepted) request is processed in a timer.
    let canister = race().await;
    assert!(canister == migrated_canister || canister == replaced_canister);

    for _ in 0..10 {
        // Advance time so that timers are triggered.
        pic.advance_time(Duration::from_secs(1)).await;
        pic.tick().await;
    }

    let status = get_status(pic, sender, &args).await;
    assert!(matches!(
        status.unwrap(),
        MigrationStatus::Failed {reason, ..} if reason.contains(&format!("Failed to set the migration canister as the exclusive controller of canister {}", canister))
    ));
}

#[tokio::test]
async fn migrated_canister_controllers_changed_before_migration() {
    let setup = setup(Settings::default()).await;

    let pic = &setup.pic;
    let sender = setup.migrated_canister_controllers[0];
    let migrated_canister = setup.migrated_canisters[0];
    let race = || async {
        pic.set_controllers(migrated_canister, Some(sender), vec![sender])
            .await
            .unwrap();
        migrated_canister
    };
    canister_changed_before_migration(&setup, race).await;
}

#[tokio::test]
async fn migrated_canister_deleted_before_migration() {
    let setup = setup(Settings::default()).await;

    let pic = &setup.pic;
    let sender = setup.migrated_canister_controllers[0];
    let migrated_canister = setup.migrated_canisters[0];
    let race = || async {
        pic.delete_canister(migrated_canister, Some(sender))
            .await
            .unwrap();
        migrated_canister
    };
    canister_changed_before_migration(&setup, race).await;
}

#[tokio::test]
async fn replaced_canister_controllers_changed_before_migration() {
    let setup = setup(Settings::default()).await;

    let pic = &setup.pic;
    let sender = setup.migrated_canister_controllers[0];
    let replaced_canister = setup.replaced_canisters[0];
    let race = || async {
        pic.set_controllers(replaced_canister, Some(sender), vec![sender])
            .await
            .unwrap();
        replaced_canister
    };
    canister_changed_before_migration(&setup, race).await;
}

#[tokio::test]
async fn replaced_canister_deleted_before_migration() {
    let setup = setup(Settings::default()).await;

    let pic = &setup.pic;
    let sender = setup.migrated_canister_controllers[0];
    let replaced_canister = setup.replaced_canisters[0];
    let race = || async {
        pic.delete_canister(replaced_canister, Some(sender))
            .await
            .unwrap();
        replaced_canister
    };
    canister_changed_before_migration(&setup, race).await;
}

#[tokio::test]
async fn validation_fails_not_allowlisted() {
    let special_caller = Principal::self_authenticating(vec![42]);
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        ..
    } = setup(Settings {
        allowlist: Some(vec![special_caller]),
        ..Settings::default()
    })
    .await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];

    let Err(ValidationError::MigrationsDisabled(Reserved)) = migrate_canister(
        &pic,
        sender,
        &MigrateCanisterArgs {
            migrated_canister_id: migrated_canister,
            replaced_canister_id: replaced_canister,
        },
    )
    .await
    else {
        panic!()
    };
    // but allowlisted principal succeeds
    migrate_canister(
        &pic,
        special_caller,
        &MigrateCanisterArgs {
            migrated_canister_id: migrated_canister,
            replaced_canister_id: replaced_canister,
        },
    )
    .await
    .unwrap();

    pic.advance_time(Duration::from_secs(250)).await;
    advance(&pic).await;
}

#[tokio::test]
async fn validation_fails_not_found() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        ..
    } = setup(Settings::default()).await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];
    let nonexistent_canister = Principal::from_text("222ay-6aaaa-aaaah-alvrq-cai").unwrap();

    let err = migrate_canister(
        &pic,
        sender,
        &MigrateCanisterArgs {
            migrated_canister_id: nonexistent_canister,
            replaced_canister_id: replaced_canister,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, ValidationError::CanisterNotFound {canister} if canister == nonexistent_canister)
    );

    let err = migrate_canister(
        &pic,
        sender,
        &MigrateCanisterArgs {
            migrated_canister_id: migrated_canister,
            replaced_canister_id: nonexistent_canister,
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(err, ValidationError::CanisterNotFound {canister} if canister == nonexistent_canister)
    );
}

#[tokio::test]
async fn validation_fails_same_canister() {
    let Setup {
        pic,
        migrated_canisters,
        migrated_canister_controllers,
        ..
    } = setup(Settings::default()).await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];

    let Err(ValidationError::SameSubnet(Reserved)) = migrate_canister(
        &pic,
        sender,
        &MigrateCanisterArgs {
            migrated_canister_id: migrated_canister,
            replaced_canister_id: migrated_canister,
        },
    )
    .await
    else {
        panic!()
    };
}

#[tokio::test]
async fn validation_fails_same_subnet() {
    let Setup {
        pic,
        migrated_canisters,
        migrated_canister_subnet,
        migrated_canister_controllers,
        ..
    } = setup(Settings::default()).await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];

    // Create a replaced canister on the same subnet.
    let mut new_controllers = migrated_canister_controllers.clone();
    new_controllers.push(MIGRATION_CANISTER_ID.into());
    let replaced_canister = pic
        .create_canister_on_subnet(
            Some(sender),
            Some(CanisterSettings {
                controllers: Some(new_controllers),
                ..Default::default()
            }),
            migrated_canister_subnet,
        )
        .await;

    let Err(ValidationError::SameSubnet(Reserved)) = migrate_canister(
        &pic,
        sender,
        &MigrateCanisterArgs {
            migrated_canister_id: migrated_canister,
            replaced_canister_id: replaced_canister,
        },
    )
    .await
    else {
        panic!()
    };
}

#[tokio::test]
async fn validation_fails_caller_not_controller() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        replaced_canister_controllers,
        ..
    } = setup(Settings::default()).await;
    // sender not controller of migrated canister
    let bad_sender = replaced_canister_controllers[1];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];
    let Err(ValidationError::CallerNotController { canister }) = migrate_canister(
        &pic,
        bad_sender,
        &MigrateCanisterArgs {
            migrated_canister_id: migrated_canister,
            replaced_canister_id: replaced_canister,
        },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(canister, migrated_canister);

    // sender not controller of replaced canister
    let bad_sender = migrated_canister_controllers[1];
    let Err(ValidationError::CallerNotController { canister }) = migrate_canister(
        &pic,
        bad_sender,
        &MigrateCanisterArgs {
            migrated_canister_id: migrated_canister,
            replaced_canister_id: replaced_canister,
        },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(canister, replaced_canister);
}

#[tokio::test]
async fn validation_fails_mc_not_migrated_canister_controller() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        ..
    } = setup(Settings {
        mc_controls_migrated_canister: false,
        ..Default::default()
    })
    .await;
    // MC not controller of migrated canister
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];
    let Err(ValidationError::NotController { canister }) = migrate_canister(
        &pic,
        sender,
        &MigrateCanisterArgs {
            migrated_canister_id: migrated_canister,
            replaced_canister_id: replaced_canister,
        },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(canister, migrated_canister);
}

#[tokio::test]
async fn validation_fails_mc_not_replaced_canister_controller() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        ..
    } = setup(Settings {
        mc_controls_replaced_canister: false,
        ..Default::default()
    })
    .await;
    // MC not controller of replaced canister
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];
    let Err(ValidationError::NotController { canister }) = migrate_canister(
        &pic,
        sender,
        &MigrateCanisterArgs {
            migrated_canister_id: migrated_canister,
            replaced_canister_id: replaced_canister,
        },
    )
    .await
    else {
        panic!()
    };
    assert_eq!(canister, replaced_canister);
}

#[tokio::test]
async fn validation_fails_not_stopped() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        ..
    } = setup(Settings::default()).await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];

    pic.start_canister(migrated_canister, Some(sender))
        .await
        .unwrap();
    assert!(matches!(
        migrate_canister(
            &pic,
            sender,
            &MigrateCanisterArgs {
                migrated_canister_id: migrated_canister,
                replaced_canister_id: replaced_canister
            }
        )
        .await,
        Err(ValidationError::MigratedCanisterNotStopped(Reserved))
    ));

    pic.stop_canister(migrated_canister, Some(sender))
        .await
        .unwrap();

    pic.start_canister(replaced_canister, Some(sender))
        .await
        .unwrap();
    assert!(matches!(
        migrate_canister(
            &pic,
            sender,
            &MigrateCanisterArgs {
                migrated_canister_id: migrated_canister,
                replaced_canister_id: replaced_canister
            }
        )
        .await,
        Err(ValidationError::ReplacedCanisterNotStopped(Reserved))
    ));
}

#[tokio::test]
async fn validation_fails_disabled() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        system_controller,
        ..
    } = setup(Settings::default()).await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];
    // disable canister API
    pic.update_call(
        MIGRATION_CANISTER_ID.into(),
        system_controller,
        "disable_api",
        Encode!().unwrap(),
    )
    .await
    .unwrap();

    assert!(matches!(
        migrate_canister(
            &pic,
            sender,
            &MigrateCanisterArgs {
                migrated_canister_id: migrated_canister,
                replaced_canister_id: replaced_canister
            }
        )
        .await,
        Err(ValidationError::MigrationsDisabled(Reserved))
    ));
}

#[tokio::test]
async fn validation_fails_snapshot() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        replaced_canister_controllers,
        ..
    } = setup(Settings::default()).await;
    let sender = replaced_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];
    // install a minimal Wasm module
    pic.install_canister(
        replaced_canister,
        b"\x00\x61\x73\x6d\x01\x00\x00\x00".to_vec(),
        vec![],
        Some(sender),
    )
    .await;
    let _ = pic
        .take_canister_snapshot(replaced_canister, Some(sender), None)
        .await
        .unwrap();
    assert!(matches!(
        migrate_canister(
            &pic,
            sender,
            &MigrateCanisterArgs {
                migrated_canister_id: migrated_canister,
                replaced_canister_id: replaced_canister
            }
        )
        .await,
        Err(ValidationError::ReplacedCanisterHasSnapshots(Reserved))
    ));
}

#[tokio::test]
async fn validation_fails_insufficient_cycles() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        ..
    } = setup(Settings {
        enough_cycles: false,
        ..Default::default()
    })
    .await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];

    assert!(matches!(
        migrate_canister(
            &pic,
            sender,
            &MigrateCanisterArgs {
                migrated_canister_id: migrated_canister,
                replaced_canister_id: replaced_canister
            }
        )
        .await,
        Err(ValidationError::MigratedCanisterInsufficientCycles(
            Reserved
        ))
    ));
}

/// Returns the freezing threshold (in cycles) of the given canister
/// extended by 12 hours of its current idle cycles consumption.
async fn freezing_threshold_cycles_in_12h(
    pic: &PocketIc,
    canister: Principal,
    controller: Principal,
) -> u128 {
    const SECONDS_PER_DAY: u128 = 24 * 60 * 60;
    let status = pic
        .canister_status(canister, Some(controller))
        .await
        .unwrap();
    let freezing_threshold = u128::try_from(status.settings.freezing_threshold.0).unwrap();
    let idle_cycles_burned_per_day = u128::try_from(status.idle_cycles_burned_per_day.0).unwrap();
    idle_cycles_burned_per_day * (freezing_threshold + 12 * 60 * 60) / SECONDS_PER_DAY
}

/// Sets the freezing threshold of the given canister so that the canister
/// becomes frozen (at its current idle burn rate) after roughly `duration`.
async fn set_freezing_threshold_to_freeze_after(
    pic: &PocketIc,
    canister: Principal,
    controller: Principal,
    duration: Duration,
) {
    const SECONDS_PER_DAY: u128 = 24 * 60 * 60;
    let status = pic
        .canister_status(canister, Some(controller))
        .await
        .unwrap();
    let cycles = u128::try_from(status.cycles.0).unwrap();
    let idle_cycles_burned_per_day = u128::try_from(status.idle_cycles_burned_per_day.0).unwrap();
    assert!(idle_cycles_burned_per_day > 0);
    // The canister is frozen once its balance drops below
    // `idle_cycles_burned_per_day * freezing_threshold / SECONDS_PER_DAY`.
    let freezing_threshold =
        cycles * SECONDS_PER_DAY / idle_cycles_burned_per_day - duration.as_secs() as u128;
    pic.update_canister_settings(
        canister,
        Some(controller),
        CanisterSettings {
            freezing_threshold: Some(freezing_threshold.into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
}

/// Sets up a migration in which both canisters have sufficient cycles
/// (and a freezing threshold such that they do not become frozen soon)
/// and a memory allocation of 1 GiB.
async fn setup_with_100t_cycles() -> (Setup, MigrateCanisterArgs) {
    // `enough_cycles: false` creates the canisters with a small balance so that
    // they can be topped up to exactly 100T cycles below. The `u128::MAX / 2` cycles
    // that `enough_cycles: true` adds are too many for a canister to be close to
    // freezing: the freezing threshold this would take does not fit into
    // the `u64` number of seconds that a freezing threshold is limited to.
    let setup = setup(Settings {
        enough_cycles: false,
        ..Default::default()
    })
    .await;
    let sender = setup.migrated_canister_controllers[0];
    let migrated_canister = setup.migrated_canisters[0];
    let replaced_canister = setup.replaced_canisters[0];
    const CYCLES: u128 = 100_000_000_000_000;
    for canister in [migrated_canister, replaced_canister] {
        let balance = setup.pic.cycle_balance(canister).await;
        setup.pic.add_cycles(canister, CYCLES - balance).await;
        assert_eq!(setup.pic.cycle_balance(canister).await, CYCLES);
        // A memory allocation makes the idle burn rate substantial (so that a
        // freezing threshold derived from it is not absurdly high) and independent
        // of small changes in the canister's memory usage (e.g., due to canister history).
        // It must be set before validation: the migration canister sets the memory
        // allocation again when it makes itself the exclusive controller, based on
        // the memory allocation at validation time.
        set_memory_allocation(&setup.pic, canister, sender, 1 << 30)
            .await
            .unwrap();
    }
    let args = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister,
        replaced_canister_id: replaced_canister,
    };
    (setup, args)
}

const FREEZING_SOON: Duration = Duration::from_secs(6 * 60 * 60);

#[tokio::test]
async fn validation_fails_migrated_canister_freezing_soon() {
    let (setup, args) = setup_with_100t_cycles().await;
    let sender = setup.migrated_canister_controllers[0];
    // The migrated canister would not become frozen within 24 hours and it has
    // more cycles than the migration costs, but it would not have cycles for
    // 12 hours of runway after paying for the migration.
    set_freezing_threshold_to_freeze_after(
        &setup.pic,
        args.migrated_canister_id,
        sender,
        Duration::from_secs(24 * 60 * 60),
    )
    .await;
    assert!(matches!(
        migrate_canister(&setup.pic, sender, &args).await,
        Err(ValidationError::MigratedCanisterInsufficientCycles(
            Reserved
        ))
    ));
}

#[tokio::test]
async fn validation_fails_replaced_canister_freezing_soon() {
    let (setup, args) = setup_with_100t_cycles().await;
    let sender = setup.migrated_canister_controllers[0];
    set_freezing_threshold_to_freeze_after(
        &setup.pic,
        args.replaced_canister_id,
        sender,
        FREEZING_SOON,
    )
    .await;
    assert!(matches!(
        migrate_canister(&setup.pic, sender, &args).await,
        Err(ValidationError::ReplacedCanisterInsufficientCycles(
            Reserved
        ))
    ));
}

#[tokio::test]
async fn after_validation_freezing_soon() {
    for (which, expected_reason) in [
        (
            "migrated",
            "Migrated canister does not have sufficient cycles for the migration",
        ),
        (
            "replaced",
            "Replaced canister does not have sufficient cycles to not become frozen",
        ),
    ] {
        let (setup, args) = setup_with_100t_cycles().await;
        let sender = setup.migrated_canister_controllers[0];
        migrate_canister(&setup.pic, sender, &args).await.unwrap();
        // The original controllers can still change the canister settings
        // until the migration canister becomes their exclusive controller.
        let canister = if which == "migrated" {
            args.migrated_canister_id
        } else {
            args.replaced_canister_id
        };
        set_freezing_threshold_to_freeze_after(&setup.pic, canister, sender, FREEZING_SOON).await;
        for _ in 0..4 {
            advance(&setup.pic).await;
        }
        let status = get_status(&setup.pic, sender, &args).await;
        let MigrationStatus::Failed { ref reason, .. } = status.clone().unwrap() else {
            panic!("Unexpected status: {:?}", status.unwrap())
        };
        assert!(reason.contains(expected_reason), "{reason}");
    }
}

#[tokio::test]
async fn status_correct() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        ..
    } = setup(Settings::default()).await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];
    let args = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister,
        replaced_canister_id: replaced_canister,
    };
    migrate_canister(&pic, sender, &args).await.unwrap();

    let status = get_status(&pic, sender, &args).await;
    assert_eq!(
        status.unwrap(),
        MigrationStatus::InProgress {
            status: "Accepted".to_string()
        }
    );

    advance(&pic).await;
    let status = get_status(&pic, sender, &args).await;
    assert_eq!(
        status.unwrap(),
        MigrationStatus::InProgress {
            status: "ControllersChanged".to_string()
        }
    );

    advance(&pic).await;
    let status = get_status(&pic, sender, &args).await;
    assert_eq!(
        status.unwrap(),
        MigrationStatus::InProgress {
            status: "StoppedAndReady".to_string()
        }
    );

    advance(&pic).await;
    let status = get_status(&pic, sender, &args).await;
    assert_eq!(
        status.unwrap(),
        MigrationStatus::InProgress {
            status: "RenamedReplacedCanister".to_string()
        }
    );

    advance(&pic).await;
    let status = get_status(&pic, sender, &args).await;
    assert_eq!(
        status.unwrap(),
        MigrationStatus::InProgress {
            status: "UpdatedRoutingTable".to_string()
        }
    );

    advance(&pic).await;
    let status = get_status(&pic, sender, &args).await;
    assert_eq!(
        status.unwrap(),
        MigrationStatus::InProgress {
            status: "RoutingTableChangeAccepted".to_string()
        }
    );

    advance(&pic).await;
    let status = get_status(&pic, sender, &args).await;
    assert_eq!(
        status.unwrap(),
        MigrationStatus::InProgress {
            status: "MigratedCanisterDeleted".to_string()
        }
    );
    pic.advance_time(Duration::from_secs(360)).await;
    advance(&pic).await;
    let status = get_status(&pic, sender, &args).await;
    assert_eq!(
        status.unwrap(),
        MigrationStatus::InProgress {
            status: "RestoredControllers".to_string()
        }
    );
}

#[tokio::test]
async fn after_validation_migrated_canister_not_stopped() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        ..
    } = setup(Settings::default()).await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];
    let args = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister,
        replaced_canister_id: replaced_canister,
    };
    migrate_canister(&pic, sender, &args).await.unwrap();
    // validation succeeded. now we break migration by interfering.
    pic.start_canister(migrated_canister, Some(sender))
        .await
        .unwrap();
    advance(&pic).await;
    advance(&pic).await;
    advance(&pic).await;
    advance(&pic).await;
    let status = get_status(&pic, sender, &args).await;
    let MigrationStatus::Failed { ref reason, .. } = status.unwrap() else {
        panic!()
    };
    assert_eq!(reason, &"Migrated canister is not stopped.".to_string());
}

#[tokio::test]
async fn after_validation_replaced_canister_not_stopped() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        ..
    } = setup(Settings::default()).await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];
    let args = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister,
        replaced_canister_id: replaced_canister,
    };
    migrate_canister(&pic, sender, &args).await.unwrap();
    // validation succeeded. now we break migration by interfering.
    pic.start_canister(replaced_canister, Some(sender))
        .await
        .unwrap();
    advance(&pic).await;
    advance(&pic).await;
    advance(&pic).await;
    advance(&pic).await;
    let status = get_status(&pic, sender, &args).await;
    let MigrationStatus::Failed { ref reason, .. } = status.unwrap() else {
        panic!()
    };
    assert_eq!(reason, &"Replaced canister is not stopped.".to_string());
}

#[tokio::test]
async fn after_validation_replaced_canister_has_snapshot() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        replaced_canister_controllers,
        ..
    } = setup(Settings::default()).await;
    let sender = replaced_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];
    let args = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister,
        replaced_canister_id: replaced_canister,
    };
    migrate_canister(&pic, sender, &args).await.unwrap();
    // validation succeeded. now we break migration by interfering.
    // install a minimal Wasm module
    pic.install_canister(
        replaced_canister,
        b"\x00\x61\x73\x6d\x01\x00\x00\x00".to_vec(),
        vec![],
        Some(sender),
    )
    .await;
    let _ = pic
        .take_canister_snapshot(replaced_canister, Some(sender), None)
        .await
        .unwrap();

    advance(&pic).await;
    advance(&pic).await;
    advance(&pic).await;
    advance(&pic).await;
    let status = get_status(&pic, sender, &args).await;
    let MigrationStatus::Failed { ref reason, .. } = status.unwrap() else {
        panic!()
    };
    assert_eq!(reason, &"Replaced canister has snapshots.".to_string());
}

#[tokio::test]
async fn after_validation_insufficient_cycles() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        replaced_canister_controllers,
        ..
    } = setup(Settings {
        enough_cycles: false,
        ..Default::default()
    })
    .await;
    let sender = replaced_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];
    // Top up just enough to pass validation, keeping the surplus minimal so that
    // the reinstall below burns enough to drop below the required amount.
    let required_cycles = 10_000_000_000_000
        + freezing_threshold_cycles_in_12h(&pic, migrated_canister, sender).await;
    let balance = pic.cycle_balance(migrated_canister).await;
    pic.add_cycles(migrated_canister, required_cycles - balance)
        .await;
    let args = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister,
        replaced_canister_id: replaced_canister,
    };
    migrate_canister(&pic, sender, &args).await.unwrap();
    // ..but then burn some cycles by reinstalling to get under the required amount.
    pic.reinstall_canister(
        migrated_canister,
        b"\x00\x61\x73\x6d\x01\x00\x00\x00".to_vec(),
        vec![],
        Some(sender),
    )
    .await
    .unwrap();
    advance(&pic).await;
    advance(&pic).await;
    advance(&pic).await;
    advance(&pic).await;
    let status = get_status(&pic, sender, &args).await;
    let MigrationStatus::Failed { ref reason, .. } = status.clone().unwrap() else {
        panic!("Unexpected status: {:?}", status.unwrap())
    };
    assert!(reason.contains("Migrated canister does not have sufficient cycles"));
}

/// The migration fails if the memory usage of the migrated or replaced canister grew after
/// validation: the memory allocation that the migration canister sets for those canisters when
/// making itself their exclusive controller only reserves memory for the canister history
/// entries that the migration canister records for them.
#[tokio::test]
async fn after_validation_memory_usage_grew() {
    for interfere_with_migrated_canister in [true, false] {
        let Setup {
            pic,
            migrated_canisters,
            replaced_canisters,
            migrated_canister_controllers,
            ..
        } = setup(Settings::default()).await;
        // The first controller of the migrated canister is also a controller
        // of the replaced canister.
        let sender = migrated_canister_controllers[0];
        let migrated_canister = migrated_canisters[0];
        let replaced_canister = replaced_canisters[0];
        let args = MigrateCanisterArgs {
            migrated_canister_id: migrated_canister,
            replaced_canister_id: replaced_canister,
        };
        migrate_canister(&pic, sender, &args).await.unwrap();
        // Validation succeeded. Now we break migration by interfering: installing a minimal
        // Wasm module increases the memory usage of the canister.
        let canister = if interfere_with_migrated_canister {
            migrated_canister
        } else {
            replaced_canister
        };
        pic.install_canister(
            canister,
            b"\x00\x61\x73\x6d\x01\x00\x00\x00".to_vec(),
            vec![],
            Some(sender),
        )
        .await;
        for _ in 0..4 {
            advance(&pic).await;
        }
        let status = get_status(&pic, sender, &args).await;
        let MigrationStatus::Failed { ref reason, .. } = status.clone().unwrap() else {
            panic!("Unexpected status: {:?}", status.unwrap())
        };
        let expected_reason = if interfere_with_migrated_canister {
            "Migrated canister memory usage grew."
        } else {
            "Replaced canister memory usage grew."
        };
        assert_eq!(reason, expected_reason);

        pic.drop().await;
    }
}

/// The amount of memory that the migration canister reserves for the canister history
/// entries it records for the migrated and replaced canisters
/// (see `MEMORY_RESERVED_FOR_CANISTER_HISTORY` in the migration canister).
const MEMORY_RESERVED_FOR_CANISTER_HISTORY: u64 = 16 * 1024;

/// Number of canisters used to fill up the memory of a subnet.
const NUM_FILLER_CANISTERS: usize = 8;

/// Returns the memory usage and the memory allocation of the given canister.
async fn memory_usage_and_allocation(
    pic: &PocketIc,
    canister_id: Principal,
    sender: Principal,
) -> (u64, u64) {
    let status = pic
        .canister_status(canister_id, Some(sender))
        .await
        .unwrap();
    (
        status.memory_size.0.try_into().unwrap(),
        status.settings.memory_allocation.0.try_into().unwrap(),
    )
}

async fn set_memory_allocation(
    pic: &PocketIc,
    canister_id: Principal,
    sender: Principal,
    memory_allocation: u64,
) -> Result<(), pocket_ic::RejectResponse> {
    pic.update_canister_settings(
        canister_id,
        Some(sender),
        CanisterSettings {
            memory_allocation: Some(memory_allocation.into()),
            ..Default::default()
        },
    )
    .await
}

/// Fills up the memory of the given subnet by creating `NUM_FILLER_CANISTERS` canisters
/// and growing their memory allocations until the subnet cannot accommodate
/// a canister history entry any more. Returns the filler canisters (controlled by `sender`)
/// so that the subnet memory can be freed again by shrinking their memory allocations.
///
/// The available subnet memory is split evenly among the subnet's execution threads and thus
/// a single message can only ever allocate `1 / scheduler_cores` of the subnet's remaining
/// memory capacity: this is why the memory allocations must be grown in many steps. We grow
/// them by as much as possible, halving the step size whenever a step does not fit any more.
/// Once a step of a single byte does not fit, the subnet's remaining memory capacity is less
/// than `scheduler_cores` bytes.
async fn fill_subnet_memory(
    pic: &PocketIc,
    subnet_id: Principal,
    sender: Principal,
) -> Vec<Principal> {
    let create_canister = || async {
        pic.create_canister_with_params(
            Some(sender),
            CreateCanisterParams {
                // Plenty of cycles to cover the storage reservation
                // for the canister's memory allocation.
                cycles: Some(u128::MAX / 2),
                settings: Some(CanisterSettings {
                    controllers: Some(vec![sender]),
                    reserved_cycles_limit: Some((u128::MAX / 2).into()),
                    ..Default::default()
                }),
                placement: Some(CreateCanisterPlacement::SubnetId(subnet_id)),
            },
        )
        .await
        .unwrap()
    };

    // The canister used to check that the subnet memory is indeed exhausted at the end.
    // It must be created (and must not have a memory allocation) before filling up
    // the subnet memory.
    let probe_canister = create_canister().await;
    let mut filler_canisters: Vec<(Principal, u64)> = vec![];
    for _ in 0..NUM_FILLER_CANISTERS {
        filler_canisters.push((create_canister().await, 0));
    }

    let scheduler_cores = SchedulerConfig::application_subnet().scheduler_cores as u64;
    let mut step = Config::default().subnet_memory_capacity.get() / scheduler_cores;
    let mut i = 0;
    while step > 0 {
        let (canister, allocation) = &mut filler_canisters[i % NUM_FILLER_CANISTERS];
        if set_memory_allocation(pic, *canister, sender, *allocation + step)
            .await
            .is_ok()
        {
            *allocation += step;
            i += 1;
        } else {
            step /= 2;
        }
    }

    // Changing the controllers of the probe canister records a canister history entry
    // which the subnet cannot accommodate any more.
    let err = pic
        .set_controllers(probe_canister, Some(sender), vec![sender])
        .await
        .unwrap_err();
    // The error must be about the subnet's memory capacity (and not, e.g., about the capacity
    // for Wasm custom sections which produces a different message with the same suffix).
    assert!(
        err.error_code == ErrorCode::SubnetOversubscribed
            && err
                .reject_message
                .contains("of memory but only 0 B are available in the subnet"),
        "subnet memory has not been exhausted: {err:?}"
    );

    filler_canisters
        .into_iter()
        .map(|(canister, _)| canister)
        .collect()
}

/// The migration canister bumps the memory allocation of the migrated and replaced canisters
/// (unless it is already higher, in which case it is left unchanged)
/// when it makes itself their exclusive controller and restores the original memory allocation
/// when it restores the original controllers.
#[tokio::test]
async fn memory_allocation_bumped_and_restored() {
    /// The memory allocation of a canister before the migration.
    #[derive(Clone, Copy)]
    enum InitialMemoryAllocation {
        /// No memory allocation, i.e., the memory allocation is bumped
        /// from and restored to zero.
        Unset,
        /// A memory allocation way above the memory usage of the canister plus
        /// the memory reserved for its canister history, i.e., the memory allocation
        /// is not bumped at all.
        Absolute(u64),
        /// A memory allocation exceeding the memory usage of the canister by the given
        /// amount, which is less than the memory reserved for its canister history, i.e.,
        /// the memory allocation is bumped from and restored to a non-zero value.
        AboveMemoryUsage(u64),
    }
    use InitialMemoryAllocation::*;

    // The migrated and replaced canister use distinct initial memory allocations so that
    // restoring the memory allocation of the wrong canister would be caught.
    for (migrated_memory_allocation, replaced_memory_allocation) in [
        (Unset, Unset),
        (Absolute(1 << 30), Absolute(2 << 30)),
        (AboveMemoryUsage(1024), AboveMemoryUsage(2048)),
    ] {
        let Setup {
            pic,
            migrated_canisters,
            replaced_canisters,
            migrated_canister_controllers,
            ..
        } = setup(Settings::default()).await;
        let sender = migrated_canister_controllers[0];
        let migrated_canister = migrated_canisters[0];
        let replaced_canister = replaced_canisters[0];
        let mc: Principal = MIGRATION_CANISTER_ID.into();
        let mut memory_before = vec![];
        for (canister, initial_memory_allocation) in [
            (migrated_canister, migrated_memory_allocation),
            (replaced_canister, replaced_memory_allocation),
        ] {
            let (memory_usage, _) = memory_usage_and_allocation(&pic, canister, mc).await;
            let memory_allocation_before = match initial_memory_allocation {
                Unset => 0,
                Absolute(memory_allocation) => memory_allocation,
                AboveMemoryUsage(excess) => {
                    assert!(0 < excess && excess < MEMORY_RESERVED_FOR_CANISTER_HISTORY);
                    memory_usage + excess
                }
            };
            if memory_allocation_before != 0 {
                set_memory_allocation(&pic, canister, sender, memory_allocation_before)
                    .await
                    .unwrap();
            }
            // Setting the memory allocation does not change the memory usage.
            assert_eq!(
                memory_usage_and_allocation(&pic, canister, mc).await,
                (memory_usage, memory_allocation_before)
            );
            memory_before.push((canister, memory_usage, memory_allocation_before));
        }

        let args = MigrateCanisterArgs {
            migrated_canister_id: migrated_canister,
            replaced_canister_id: replaced_canister,
        };
        bring_to_state(&pic, sender, &args, MigrationState::ControllersChanged).await;

        // The memory allocation of both canisters is bumped to cover the canister history entries
        // recorded by the migration canister unless it is already higher, in which case
        // it is left unchanged.
        for (canister, memory_usage_before, memory_allocation_before) in memory_before.clone() {
            let (_, memory_allocation) = memory_usage_and_allocation(&pic, canister, mc).await;
            let expected_memory_allocation = std::cmp::max(
                memory_allocation_before,
                memory_usage_before + MEMORY_RESERVED_FOR_CANISTER_HISTORY,
            );
            assert_eq!(memory_allocation, expected_memory_allocation);
        }

        // Once the migration completes, the original memory allocation is restored.
        for _ in 0..10 {
            advance(&pic).await;
        }
        pic.advance_time(Duration::from_secs(360)).await;
        for _ in 0..10 {
            advance(&pic).await;
        }
        let status = get_status(&pic, sender, &args).await;
        let MigrationStatus::Succeeded { .. } = status.as_ref().unwrap() else {
            panic!("status: {:?}", status.unwrap());
        };
        // The replaced canister is addressed with the migrated canister's ID after the migration
        // and thus its original memory allocation must be restored.
        let (_, memory_allocation) =
            memory_usage_and_allocation(&pic, migrated_canister, sender).await;
        let (_, _, replaced_memory_allocation_before) = memory_before[1];
        assert_eq!(memory_allocation, replaced_memory_allocation_before);

        pic.drop().await;
    }
}

/// The migration completes even if the subnet of the replaced canister runs out of memory
/// after the migration canister took exclusive control of the replaced canister: recording
/// canister history entries for the replaced canister (e.g., when renaming it) is covered
/// by the memory allocation that the migration canister set for the replaced canister.
#[tokio::test]
async fn migration_succeeds_when_subnet_memory_exhausted() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        replaced_canister_subnet,
        ..
    } = setup(Settings::default()).await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];
    let args = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister,
        replaced_canister_id: replaced_canister,
    };
    // Drive the migration to the state right before the replaced canister is renamed.
    bring_to_state(&pic, sender, &args, MigrationState::StoppedAndReady).await;

    // Now we fill up the memory of the subnet of the replaced canister.
    fill_subnet_memory(&pic, replaced_canister_subnet, sender).await;

    for _ in 0..10 {
        advance(&pic).await;
    }
    pic.advance_time(Duration::from_secs(360)).await;
    for _ in 0..10 {
        advance(&pic).await;
    }
    let status = get_status(&pic, sender, &args).await;
    let MigrationStatus::Succeeded { .. } = status.as_ref().unwrap() else {
        panic!("status: {:?}", status.unwrap());
    };
    // The controllers and the original memory allocation of the replaced canister
    // (addressed with the migrated canister's ID after the migration) are restored.
    let mut migrated_canister_controllers_after = pic.get_controllers(migrated_canister).await;
    migrated_canister_controllers_after.sort();
    let mut expected_controllers = migrated_canister_controllers;
    expected_controllers.retain(|x| x != &MIGRATION_CANISTER_ID.get().0);
    expected_controllers.sort();
    assert_eq!(migrated_canister_controllers_after, expected_controllers);
    let (_, memory_allocation) = memory_usage_and_allocation(&pic, migrated_canister, sender).await;
    assert_eq!(memory_allocation, 0);
}

/// A failed migration is recovered even if the subnet of the migrated canister runs out of
/// memory after the migration canister took exclusive control of the migrated canister:
/// restoring the original controllers records a canister history entry which is covered by
/// the memory freed when restoring the original memory allocation in the very same call.
/// The original memory allocation is restored for both the migrated and replaced canisters.
#[tokio::test]
async fn migration_failure_recovers_when_subnet_memory_exhausted() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        mut migrated_canister_controllers,
        migrated_canister_subnet,
        ..
    } = setup(Settings::default()).await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];
    let args = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister,
        replaced_canister_id: replaced_canister,
    };
    bring_to_state(&pic, sender, &args, MigrationState::ControllersChanged).await;

    // Now we fill up the memory of the subnet of the migrated canister.
    fill_subnet_memory(&pic, migrated_canister_subnet, sender).await;

    // The migration canister is the exclusive controller of the migrated canister at this point
    // and thus we break the migration by starting the migrated canister on its behalf.
    pic.start_canister(migrated_canister, Some(MIGRATION_CANISTER_ID.into()))
        .await
        .unwrap();

    for _ in 0..10 {
        advance(&pic).await;
    }
    // The request is recorded as failed, i.e., the recovery of the original controllers
    // (and memory allocation) of the migrated and replaced canisters completed.
    let status = get_status(&pic, sender, &args).await;
    let MigrationStatus::Failed { ref reason, .. } = status.clone().unwrap() else {
        panic!("Unexpected status: {:?}", status.unwrap())
    };
    assert_eq!(reason, "Migrated canister is not stopped.");
    let mut migrated_canister_controllers_after = pic.get_controllers(migrated_canister).await;
    migrated_canister_controllers_after.sort();
    migrated_canister_controllers.sort();
    assert_eq!(
        migrated_canister_controllers_after,
        migrated_canister_controllers
    );
    for canister in [migrated_canister, replaced_canister] {
        let (_, memory_allocation) = memory_usage_and_allocation(&pic, canister, sender).await;
        assert_eq!(memory_allocation, 0);
    }
}

/// If restoring the original controllers of a canister fails after a failed migration
/// (here because the subnet of the migrated canister cannot accommodate the canister history
/// entry recorded by restoring the controllers), then the controller recovery of that canister
/// is aborted, the request is recorded as failed, and the original controllers of the canister
/// can retry its controller recovery later.
#[tokio::test]
async fn migration_failure_controller_recovery_aborted_and_retried() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        mut migrated_canister_controllers,
        mut replaced_canister_controllers,
        migrated_canister_subnet,
        ..
    } = setup(Settings::default()).await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];
    let mc: Principal = MIGRATION_CANISTER_ID.into();
    let args = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister,
        replaced_canister_id: replaced_canister,
    };
    bring_to_state(&pic, sender, &args, MigrationState::ControllersChanged).await;

    // The migration canister is the exclusive controller of the migrated canister at this point.
    // On its behalf, we reset the memory allocation of the migrated canister (to its original value)
    // so that restoring the original controllers (and memory allocation) frees no memory.
    set_memory_allocation(&pic, migrated_canister, mc, 0)
        .await
        .unwrap();

    // Now we fill up the memory of the subnet of the migrated canister.
    let filler_canisters = fill_subnet_memory(&pic, migrated_canister_subnet, sender).await;

    // We break the migration by starting the migrated canister on behalf of the migration canister.
    pic.start_canister(migrated_canister, Some(mc))
        .await
        .unwrap();

    for _ in 0..10 {
        advance(&pic).await;
    }
    // The request is recorded as failed although the controller recovery of the migrated
    // canister has been aborted.
    let status = get_status(&pic, sender, &args).await;
    let MigrationStatus::Failed { ref reason, .. } = status.clone().unwrap() else {
        panic!("Unexpected status: {:?}", status.unwrap())
    };
    assert!(
        reason.starts_with("Migrated canister is not stopped.")
            && reason.contains(&format!(
                "Restoring the original controllers of canister {migrated_canister} failed"
            ))
            && reason.contains("retry_controller_recovery"),
        "Unexpected reason: {reason}"
    );
    // The migration canister remains the exclusive controller of the migrated canister,
    // but the original controllers of the replaced canister have been restored.
    assert_eq!(pic.get_controllers(migrated_canister).await, vec![mc]);
    let mut replaced_canister_controllers_after = pic.get_controllers(replaced_canister).await;
    replaced_canister_controllers_after.sort();
    replaced_canister_controllers.sort();
    assert_eq!(
        replaced_canister_controllers_after,
        replaced_canister_controllers
    );
    let metrics = fetch_metrics(&pic).await;
    assert_eq!(
        get_gauge(&metrics, "migration_canister_aborted_controller_recoveries"),
        1.0
    );
    assert_eq!(
        get_gauge(&metrics, "migration_canister_requests_in_flight"),
        0.0
    );

    // Only the original controllers may retry the controller recovery of the migrated canister.
    let not_controller = Principal::self_authenticating(vec![42]);
    assert_eq!(
        retry_controller_recovery(&pic, not_controller, migrated_canister).await,
        Err(RetryControllerRecoveryError::CallerNotAuthorized(Reserved))
    );
    // The controller recovery of the replaced canister has not been aborted.
    assert_eq!(
        retry_controller_recovery(&pic, sender, replaced_canister).await,
        Err(RetryControllerRecoveryError::NotFound(Reserved))
    );

    // Retrying fails as long as the subnet memory is exhausted.
    let err = retry_controller_recovery(&pic, sender, migrated_canister)
        .await
        .unwrap_err();
    let RetryControllerRecoveryError::Failed { ref reason } = err else {
        panic!("Unexpected error: {err:?}");
    };
    assert!(
        reason.contains("available in the subnet"),
        "Unexpected reason: {reason}"
    );
    assert_eq!(pic.get_controllers(migrated_canister).await, vec![mc]);

    // Free up the subnet memory.
    set_memory_allocation(&pic, filler_canisters[0], sender, 0)
        .await
        .unwrap();

    // Now retrying succeeds: the original controllers and memory allocation are restored.
    retry_controller_recovery(&pic, sender, migrated_canister)
        .await
        .unwrap();
    let mut migrated_canister_controllers_after = pic.get_controllers(migrated_canister).await;
    migrated_canister_controllers_after.sort();
    migrated_canister_controllers.sort();
    assert_eq!(
        migrated_canister_controllers_after,
        migrated_canister_controllers
    );
    let (_, memory_allocation) = memory_usage_and_allocation(&pic, migrated_canister, sender).await;
    assert_eq!(memory_allocation, 0);

    // The aborted controller recovery has been removed.
    assert_eq!(
        retry_controller_recovery(&pic, sender, migrated_canister).await,
        Err(RetryControllerRecoveryError::NotFound(Reserved))
    );
    let metrics = fetch_metrics(&pic).await;
    assert_eq!(
        get_gauge(&metrics, "migration_canister_aborted_controller_recoveries"),
        0.0
    );
}

#[tokio::test]
async fn failure_controllers_restored() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        mut migrated_canister_controllers,
        mut replaced_canister_controllers,
        ..
    } = setup(Settings::default()).await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];
    let args = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister,
        replaced_canister_id: replaced_canister,
    };
    migrate_canister(&pic, sender, &args).await.unwrap();
    // Validation succeeded. Now we break migration by interfering.
    pic.start_canister(migrated_canister, Some(sender))
        .await
        .unwrap();
    advance(&pic).await;
    advance(&pic).await;
    advance(&pic).await;
    advance(&pic).await;
    let status = get_status(&pic, sender, &args).await;
    let MigrationStatus::Failed { .. } = status.unwrap() else {
        panic!()
    };
    let mut migrated_canister_controllers_after = pic.get_controllers(migrated_canister).await;
    let mut replaced_canister_controllers_after = pic.get_controllers(replaced_canister).await;
    migrated_canister_controllers_after.sort();
    replaced_canister_controllers_after.sort();
    migrated_canister_controllers.sort();
    replaced_canister_controllers.sort();
    // On failure, the MC should remain controller such that user can retry.
    assert_eq!(
        migrated_canister_controllers,
        migrated_canister_controllers_after
    );
    assert_eq!(
        replaced_canister_controllers,
        replaced_canister_controllers_after
    );
}

#[tokio::test]
async fn success_controllers_restored() {
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        mut migrated_canister_controllers,
        ..
    } = setup(Settings::default()).await;
    let sender = migrated_canister_controllers[0];
    let migrated_canister = migrated_canisters[0];
    let replaced_canister = replaced_canisters[0];
    let args = MigrateCanisterArgs {
        migrated_canister_id: migrated_canister,
        replaced_canister_id: replaced_canister,
    };
    migrate_canister(&pic, sender, &args).await.unwrap();
    for _ in 0..10 {
        advance(&pic).await;
    }
    pic.advance_time(Duration::from_secs(360)).await;
    for _ in 0..10 {
        advance(&pic).await;
    }
    let status = get_status(&pic, sender, &args).await;
    let MigrationStatus::Succeeded { .. } = status.as_ref().unwrap() else {
        panic!("status: {:?}", status.unwrap());
    };
    let mut migrated_canister_controllers_after = pic.get_controllers(migrated_canister).await;
    migrated_canister_controllers_after.sort();
    // On success, the MC should have removed itself from the controllers.
    migrated_canister_controllers.retain(|x| x != &MIGRATION_CANISTER_ID.get().0);
    migrated_canister_controllers.sort();
    assert_eq!(
        migrated_canister_controllers,
        migrated_canister_controllers_after
    );
}

// parallel processing
#[tokio::test]
async fn parallel_migrations() {
    const NUM_MIGRATIONS: usize = 51;
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        migrated_canister_controllers,
        ..
    } = setup(Settings {
        num_migrations: NUM_MIGRATIONS as u64,
        ..Settings::default()
    })
    .await;

    for i in 0..NUM_MIGRATIONS - 1 {
        migrate_canister(
            &pic,
            migrated_canister_controllers[0],
            &MigrateCanisterArgs {
                migrated_canister_id: migrated_canisters[i],
                replaced_canister_id: replaced_canisters[i],
            },
        )
        .await
        .unwrap();
    }
    // The last one should fail due to rate limit
    let err = migrate_canister(
        &pic,
        migrated_canister_controllers[0],
        &MigrateCanisterArgs {
            migrated_canister_id: migrated_canisters[NUM_MIGRATIONS - 1],
            replaced_canister_id: replaced_canisters[NUM_MIGRATIONS - 1],
        },
    )
    .await;
    assert!(matches!(err, Err(ValidationError::RateLimited(Reserved))));

    for _ in 0..10 {
        advance(&pic).await;
    }
    for i in 0..NUM_MIGRATIONS - 1 {
        let status = get_status(
            &pic,
            migrated_canister_controllers[0],
            &MigrateCanisterArgs {
                migrated_canister_id: migrated_canisters[i],
                replaced_canister_id: replaced_canisters[i],
            },
        )
        .await;
        let MigrationStatus::InProgress { ref status } = status.unwrap() else {
            panic!()
        };
        assert_eq!(status, "MigratedCanisterDeleted");
    }
}

#[tokio::test]
async fn parallel_validations() {
    const NUM_MIGRATIONS: usize = 260;
    let Setup {
        pic,
        migrated_canisters,
        replaced_canisters,
        ..
    } = setup(Settings {
        num_migrations: NUM_MIGRATIONS as u64,
        ..Settings::default()
    })
    .await;

    let mut msg_ids = vec![];
    for i in 0..NUM_MIGRATIONS {
        let id = pic
            .submit_call(
                MIGRATION_CANISTER_ID.into(),
                Principal::anonymous(),
                "migrate_canister",
                Encode!(&MigrateCanisterArgs {
                    migrated_canister_id: migrated_canisters[i],
                    replaced_canister_id: replaced_canisters[i],
                })
                .unwrap(),
            )
            .await
            .unwrap();

        msg_ids.push(id);
    }
    advance(&pic).await;

    let mut not_controller_counter = 0;
    let mut rate_limited_counter = 0;
    for msg_id in msg_ids.into_iter() {
        let res = pic.await_call(msg_id).await.unwrap();
        let res = Decode!(&res, Result<(), Option<ValidationError>>)
            .unwrap()
            .map_err(|err| err.unwrap());
        match res {
            Err(ValidationError::CallerNotController { .. }) => not_controller_counter += 1,
            Err(ValidationError::RateLimited(Reserved)) => rate_limited_counter += 1,
            _ => {
                panic!()
            }
        }
    }
    assert_eq!(not_controller_counter, 200);
    assert_eq!(rate_limited_counter, 60);
}

async fn migrate_with_cloud_engine_subnet(
    migrated_on_cloud_engine: bool,
    replaced_on_cloud_engine: bool,
) -> Result<(), ValidationError> {
    let pic = PocketIcBuilder::new_with_config(ExtendedSubnetConfigSet {
        application: vec![SubnetSpec::default(), SubnetSpec::default()],
        cloud_engine: vec![
            SubnetSpec::default().with_cost_schedule(CanisterCyclesCostSchedule::Free),
            SubnetSpec::default().with_cost_schedule(CanisterCyclesCostSchedule::Free),
        ],
        ..Default::default()
    })
    .with_icp_features(IcpFeatures {
        registry: Some(IcpFeaturesConfig::DefaultConfig),
        ..Default::default()
    })
    .build_async()
    .await;

    let system_controller = Principal::anonymous();
    let c1 = Principal::self_authenticating(vec![1]);

    let registry_wasm = Project::cargo_bin_maybe_from_env("registry-canister", &[]);
    pic.upgrade_canister(
        REGISTRY_CANISTER_ID.into(),
        registry_wasm.bytes(),
        vec![],
        Some(Principal::from_text("r7inp-6aaaa-aaaaa-aaabq-cai").unwrap()),
    )
    .await
    .unwrap();

    let migration_canister_wasm = Project::cargo_bin_maybe_from_env("migration-canister", &[]);
    pic.create_canister_with_id(
        Some(system_controller),
        Some(CanisterSettings {
            controllers: Some(vec![system_controller]),
            ..Default::default()
        }),
        MIGRATION_CANISTER_ID.into(),
    )
    .await
    .unwrap();
    pic.install_canister(
        MIGRATION_CANISTER_ID.into(),
        migration_canister_wasm.bytes(),
        Encode!(&MigrationCanisterInitArgs { allowlist: None }).unwrap(),
        Some(system_controller),
    )
    .await;

    let topology = pic.topology().await;
    let app_subnets = topology.get_app_subnets();
    let cloud_engine_subnets = topology.get_cloud_engines();

    let controllers = vec![c1, MIGRATION_CANISTER_ID.into()];

    let migrated_subnet = if migrated_on_cloud_engine {
        cloud_engine_subnets[0]
    } else {
        app_subnets[0]
    };
    let migrated_canister = pic
        .create_canister_with_params(
            Some(c1),
            CreateCanisterParams {
                cycles: None,
                settings: Some(CanisterSettings {
                    controllers: Some(controllers.clone()),
                    ..Default::default()
                }),
                placement: Some(CreateCanisterPlacement::SubnetId(migrated_subnet)),
            },
        )
        .await
        .unwrap();
    pic.add_cycles(migrated_canister, u128::MAX / 2).await;
    pic.stop_canister(migrated_canister, Some(c1))
        .await
        .unwrap();

    let replaced_subnet = if replaced_on_cloud_engine {
        cloud_engine_subnets[1]
    } else {
        app_subnets[1]
    };
    let replaced_canister = pic
        .create_canister_with_params(
            Some(c1),
            CreateCanisterParams {
                cycles: None,
                settings: Some(CanisterSettings {
                    controllers: Some(controllers),
                    ..Default::default()
                }),
                placement: Some(CreateCanisterPlacement::SubnetId(replaced_subnet)),
            },
        )
        .await
        .unwrap();
    pic.add_cycles(replaced_canister, u128::MAX / 2).await;
    pic.stop_canister(replaced_canister, Some(c1))
        .await
        .unwrap();

    migrate_canister(
        &pic,
        c1,
        &MigrateCanisterArgs {
            migrated_canister_id: migrated_canister,
            replaced_canister_id: replaced_canister,
        },
    )
    .await
}

#[tokio::test]
async fn validation_fails_cloud_engine_subnet() {
    let result = migrate_with_cloud_engine_subnet(false, true).await;
    let Err(ValidationError::CloudEngineSubnet { .. }) = result else {
        panic!("unexpected result: {:?}", result)
    };

    let result = migrate_with_cloud_engine_subnet(true, false).await;
    let Err(ValidationError::CloudEngineSubnet { .. }) = result else {
        panic!("unexpected result: {:?}", result)
    };
}

#[tokio::test]
async fn validation_succeeds_both_app_subnets() {
    migrate_with_cloud_engine_subnet(false, false)
        .await
        .unwrap();
}

#[tokio::test]
async fn validation_fails_both_cloud_engine_subnets() {
    let result = migrate_with_cloud_engine_subnet(true, true).await;
    let Err(ValidationError::CloudEngineSubnet { .. }) = result else {
        panic!("unexpected result: {:?}", result)
    };
}

#[tokio::test]
async fn migration_states_explicit() {
    for state in MigrationState::iter() {
        let Setup {
            pic,
            migrated_canisters,
            replaced_canisters,
            migrated_canister_controllers,
            ..
        } = setup(Settings::default()).await;
        let sender = migrated_canister_controllers[0];
        let args = MigrateCanisterArgs {
            migrated_canister_id: migrated_canisters[0],
            replaced_canister_id: replaced_canisters[0],
        };
        bring_to_state(&pic, sender, &args, state).await;
        assert_in_progress_state_stable(&pic, sender, &args, state).await;
    }
}

#[tokio::test]
async fn migration_completes_after_subnet_deletion() {
    for state in MigrationState::iter() {
        for delete_source in [true, false] {
            let Setup {
                pic,
                migrated_canisters,
                replaced_canisters,
                migrated_canister_controllers,
                replaced_canister_controllers,
                migrated_canister_subnet,
                replaced_canister_subnet,
                ..
            } = setup(Settings::default()).await;
            let sender = migrated_canister_controllers[0];
            let args = MigrateCanisterArgs {
                migrated_canister_id: migrated_canisters[0],
                replaced_canister_id: replaced_canisters[0],
            };

            bring_to_state(&pic, sender, &args, state).await;

            let subnet_to_delete = if delete_source {
                migrated_canister_subnet
            } else {
                replaced_canister_subnet
            };
            pic.delete_subnet(subnet_to_delete).await;

            for _ in 0..10 {
                let status = get_status(&pic, sender, &args).await.unwrap();
                match status {
                    MigrationStatus::InProgress { .. } => {}
                    MigrationStatus::Succeeded { .. } | MigrationStatus::Failed { .. } => break,
                }
                // Advance time in big steps to fast-forward through the state
                // machine's longest timed wait (the ~360 s wait in
                // `MigratedCanisterDeleted`) without hundreds of tiny ticks.
                // The step is kept below `MAX_INGRESS_TTL` (5 min) so a single
                // jump doesn't leap clear over the ingress-expiry window and
                // expire in-flight ingress messages.
                pic.advance_time(Duration::from_secs(250)).await;
                advance(&pic).await;
            }
            // `delete_source == true` deletes the source subnet (the subnet of
            // the migrated canister) and keeps the target subnet (the subnet of
            // the replaced canister); `delete_source == false` does the opposite.
            let source_subnet = migrated_canister_subnet;
            let target_subnet = replaced_canister_subnet;
            let source_deleted = delete_source;
            let target_deleted = !delete_source;

            // We use `get_subnet` (instead of `canister_status`) to determine on
            // which subnet a canister lives: `canister_status` would be an
            // ingress message that is rejected at submission time (and makes the
            // client panic) if the canister's subnet has been deleted.
            let status = get_status(&pic, sender, &args).await.unwrap();
            let migrated_subnet = pic.get_subnet(migrated_canisters[0]).await;
            let replaced_subnet = pic.get_subnet(replaced_canisters[0]).await;
            match status {
                MigrationStatus::Succeeded { .. } => {
                    // The migration moved the migrated canister to the target
                    // subnet and removed it from the source subnet (so the source
                    // subnet no longer contains it). If the target subnet was
                    // deleted, the migrated canister no longer exists anywhere.
                    assert_eq!(
                        migrated_subnet,
                        (!target_deleted).then_some(target_subnet),
                        "state={state}, delete_source={delete_source}: migrated canister should be on the target subnet (or gone if it was deleted)"
                    );
                    // The replaced canister was consumed by the migration.
                    assert_eq!(
                        replaced_subnet, None,
                        "state={state}, delete_source={delete_source}: replaced canister should have been consumed by the migration"
                    );
                }
                MigrationStatus::Failed { .. } => {
                    // The migration did not move the migrated canister; it remains
                    // on the source subnet. If the source subnet was deleted, it
                    // no longer exists anywhere.
                    assert_eq!(
                        migrated_subnet,
                        (!source_deleted).then_some(source_subnet),
                        "state={state}, delete_source={delete_source}: migrated canister should remain on the source subnet (or gone if it was deleted)"
                    );
                    // The replaced canister was left untouched on the target subnet.
                    assert_eq!(
                        replaced_subnet,
                        (!target_deleted).then_some(target_subnet),
                        "state={state}, delete_source={delete_source}: replaced canister should remain on the target subnet (or gone if it was deleted)"
                    );
                }
                MigrationStatus::InProgress { .. } => panic!(
                    "state={state}, delete_source={delete_source}: expected Succeeded or Failed, got InProgress"
                ),
            }

            // `get_subnet` only reflects the routing table (i.e. which subnet a
            // canister ID is routed to), not whether the canister actually
            // exists. Whenever a canister still routes to a subnet, that subnet
            // is alive (so `canister_status` won't be rejected at ingress
            // submission time) and the canister must actually exist there, which
            // we confirm by querying its status on behalf of a controller.
            let migration_canister: Principal = MIGRATION_CANISTER_ID.into();
            for (canister, subnet, which, original_controllers) in [
                (
                    migrated_canisters[0],
                    migrated_subnet,
                    "migrated",
                    &migrated_canister_controllers,
                ),
                (
                    replaced_canisters[0],
                    replaced_subnet,
                    "replaced",
                    &replaced_canister_controllers,
                ),
            ] {
                if subnet.is_some() {
                    let canister_status = pic
                        .canister_status(canister, Some(sender))
                        .await
                        .unwrap_or_else(|err| {
                            panic!(
                                "state={state}, delete_source={delete_source}: {which} canister routes to {subnet:?} but canister_status failed: {err:?}"
                            )
                        });
                    // The migration restores the original (user) controllers. The
                    // migration canister may still be a controller only if it was
                    // already one before the migration and the migration never
                    // took exclusive control (otherwise it removes itself), so we
                    // disregard it when comparing against the original controllers.
                    let mut controllers: Vec<Principal> = canister_status
                        .settings
                        .controllers
                        .into_iter()
                        .filter(|controller| *controller != migration_canister)
                        .collect();
                    controllers.sort();
                    let mut expected_controllers = original_controllers.clone();
                    expected_controllers.sort();
                    assert_eq!(
                        controllers, expected_controllers,
                        "state={state}, delete_source={delete_source}: {which} canister controllers were not restored to the original controllers"
                    );
                }
            }

            pic.drop().await;
        }
    }
}
