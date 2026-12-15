use super::*;

use crate::{
    neuron::Visibility,
    pb::v1::{Followees, NeuronState, Topic, governance_error::ErrorType},
    test_utils::{MockEnvironment, MockRandomness},
};

use ic_nervous_system_canisters::{cmc::MockCMC, ledger::MockIcpLedger};
use ic_nervous_system_common::{E8, ONE_YEAR_SECONDS};
use ic_nns_common::pb::v1::NeuronId;
use ic_nns_governance_api::{
    CreateNeuronRequest, Governance as GovernanceApi, NetworkEconomics,
    manage_neuron::{SetFollowing, set_following::FolloweesForTopic},
};
use maplit::hashmap;
use std::{cell::RefCell, sync::Arc};

static NOW_SECONDS: u64 = 1_234_567_890;
static CALLER: PrincipalId = PrincipalId::new_user_test_id(1);

thread_local! {
    static MOCK_ENVIRONMENT: Arc<MockEnvironment> = Arc::new(
        MockEnvironment::new(vec![], NOW_SECONDS));
    static TEST_GOVERNANCE: RefCell<Governance> = RefCell::new(Governance::new_uninitialized(
        MOCK_ENVIRONMENT.with(|env| env.clone()),
        Arc::new(MockIcpLedger::default()),
        Arc::new(MockCMC::default()),
        Box::new(MockRandomness::new()),
    ));
}

fn mock_ledger_for_success(expected_amount_e8s: u64, expected_fee_e8s: u64) -> MockIcpLedger {
    let mut mock_ledger = MockIcpLedger::new();
    mock_ledger
        .expect_icrc2_transfer_from()
        .withf(
            move |from, to, observed_amount_e8s, observed_fee_e8s, _memo| {
                from.owner == CALLER.0
                    && to.owner == GOVERNANCE_CANISTER_ID.get().0
                    && to.subaccount.is_some()
                    && *observed_amount_e8s == expected_amount_e8s
                    && *observed_fee_e8s == expected_fee_e8s
            },
        )
        .times(1)
        .returning(|_, _, _, _, _| Ok(42));
    mock_ledger
}

fn mock_ledger_for_no_transfer() -> MockIcpLedger {
    let mut mock_ledger = MockIcpLedger::new();
    mock_ledger.expect_icrc2_transfer_from().never();
    mock_ledger
}

fn set_governance_for_test(mock_ledger: MockIcpLedger) {
    let governance = Governance::new(
        GovernanceApi {
            economics: Some(NetworkEconomics::with_default_values()),
            ..Default::default()
        },
        MOCK_ENVIRONMENT.with(|env| env.clone()),
        Arc::new(mock_ledger),
        Arc::new(MockCMC::default()),
        Box::new(MockRandomness::new()),
    );

    TEST_GOVERNANCE.set(governance);
}

fn neuron_count() -> usize {
    TEST_GOVERNANCE.with_borrow(|governance| governance.neuron_store.len())
}

/// Adds a neuron that a new neuron can name as a followee. Its controller is
/// not `CALLER`.
fn add_followee_neuron(id: u64, visibility: Visibility, hot_keys: Vec<PrincipalId>) {
    let neuron = NeuronBuilder::new_for_test(
        id,
        DissolveStateAndAge::NotDissolving {
            dissolve_delay_seconds: ONE_YEAR_SECONDS,
            aging_since_timestamp_seconds: NOW_SECONDS,
        },
    )
    .with_visibility(visibility)
    .with_hot_keys(hot_keys)
    .build();
    TEST_GOVERNANCE
        .with_borrow_mut(|governance| governance.add_neuron(id, neuron))
        .unwrap();
}

/// Returns a request by `CALLER` for a neuron that follows `followee` on the
/// Governance topic.
fn request_following(followee: u64) -> CreateNeuronRequest {
    CreateNeuronRequest {
        source_subaccount: None,
        amount_e8s: Some(10 * E8),
        controller: None,
        followees: Some(SetFollowing {
            topic_following: Some(vec![FolloweesForTopic {
                topic: Some(Topic::Governance as i32),
                followees: Some(vec![NeuronId { id: followee }]),
            }]),
        }),
        dissolve_delay_seconds: None,
        dissolving: None,
        auto_stake_maturity: None,
    }
}

#[tokio::test]
async fn test_create_neuron_with_defaults() {
    // Use exactly the minimum stake (1 ICP) to verify the boundary is accepted.
    let amount_e8s = E8;

    set_governance_for_test(mock_ledger_for_success(amount_e8s, 10_000));

    let request = CreateNeuronRequest {
        source_subaccount: None,
        amount_e8s: Some(amount_e8s),
        controller: None,
        followees: None,
        dissolve_delay_seconds: None,
        dissolving: None,
        auto_stake_maturity: None,
    };

    let result = Governance::create_neuron(&TEST_GOVERNANCE, CALLER, request)
        .await
        .unwrap();

    let neuron_id = result.neuron_id.unwrap();

    let neuron = TEST_GOVERNANCE.with_borrow(|governance| {
        governance
            .neuron_store
            .with_neuron(&neuron_id, |n| n.clone())
            .unwrap()
    });

    assert_eq!(neuron.controller(), CALLER);
    assert_eq!(neuron.cached_neuron_stake_e8s, amount_e8s);
    assert_eq!(
        neuron.dissolve_delay_seconds(NOW_SECONDS),
        INITIAL_NEURON_DISSOLVE_DELAY
    );
    assert_eq!(neuron.state(NOW_SECONDS), NeuronState::NotDissolving);
    assert_eq!(neuron.auto_stake_maturity, None);
}

#[tokio::test]
async fn test_create_neuron_with_custom_values() {
    let amount_e8s = 10 * E8;
    let source_subaccount = Some(vec![1_u8; 32]);
    let controller = PrincipalId::new_user_test_id(42);
    let dissolve_delay_seconds = ONE_YEAR_SECONDS * 2;

    set_governance_for_test(mock_ledger_for_success(amount_e8s, 10_000));
    // The followees are private, so both CALLER and the new neuron's controller
    // must be among their hot keys.
    for followee in [100, 101, 200] {
        add_followee_neuron(followee, Visibility::Private, vec![CALLER, controller]);
    }

    let request = CreateNeuronRequest {
        source_subaccount,
        amount_e8s: Some(amount_e8s),
        controller: Some(controller),
        followees: Some(SetFollowing {
            topic_following: Some(vec![
                FolloweesForTopic {
                    topic: Some(Topic::Governance as i32),
                    followees: Some(vec![NeuronId { id: 100 }, NeuronId { id: 101 }]),
                },
                FolloweesForTopic {
                    topic: Some(Topic::NetworkEconomics as i32),
                    followees: Some(vec![NeuronId { id: 200 }]),
                },
            ]),
        }),
        dissolve_delay_seconds: Some(dissolve_delay_seconds),
        dissolving: Some(true),
        auto_stake_maturity: Some(true),
    };

    let result = Governance::create_neuron(&TEST_GOVERNANCE, CALLER, request)
        .await
        .unwrap();

    let neuron_id = result.neuron_id.unwrap();

    let neuron = TEST_GOVERNANCE.with_borrow(|governance| {
        governance
            .neuron_store
            .with_neuron(&neuron_id, |n| n.clone())
            .unwrap()
    });

    assert_eq!(neuron.controller(), controller);
    assert_eq!(neuron.cached_neuron_stake_e8s, amount_e8s);
    assert_eq!(
        neuron.dissolve_delay_seconds(NOW_SECONDS),
        dissolve_delay_seconds
    );
    assert_eq!(neuron.state(NOW_SECONDS), NeuronState::Dissolving);
    assert_eq!(
        neuron.dissolved_at_timestamp_seconds(),
        Some(NOW_SECONDS + dissolve_delay_seconds)
    );
    assert_eq!(neuron.auto_stake_maturity, Some(true));
    assert_eq!(
        neuron.followees,
        hashmap! {
            (Topic::Governance as i32) => Followees {
                followees: vec![NeuronId { id: 100 }, NeuronId { id: 101 }],
            },
            (Topic::NetworkEconomics as i32) => Followees {
                followees: vec![NeuronId { id: 200 }],
            },
        }
    );
}

#[tokio::test]
async fn test_create_neuron_invalid_followees() {
    set_governance_for_test(mock_ledger_for_no_transfer());
    let neuron_count_before = neuron_count();

    let invalid_followees = SetFollowing {
        topic_following: Some(vec![
            FolloweesForTopic {
                topic: Some(Topic::Governance as i32),
                followees: Some(vec![NeuronId { id: 100 }]),
            },
            FolloweesForTopic {
                topic: Some(Topic::Governance as i32),
                followees: Some(vec![NeuronId { id: 101 }]),
            },
        ]),
    };

    let request = CreateNeuronRequest {
        source_subaccount: None,
        amount_e8s: Some(10 * E8),
        controller: None,
        followees: Some(invalid_followees),
        dissolve_delay_seconds: None,
        dissolving: None,
        auto_stake_maturity: None,
    };

    let result = Governance::create_neuron(&TEST_GOVERNANCE, CALLER, request).await;

    assert!(result.is_err());
    let error = result.unwrap_err();
    assert_eq!(error.error_type, ErrorType::InvalidCommand as i32);
    assert!(
        error.error_message.to_lowercase().contains("topic"),
        "Error message should mention 'topic': {}",
        error.error_message
    );
    assert_eq!(
        neuron_count(),
        neuron_count_before,
        "No new neurons should be created on error"
    );
}

#[tokio::test]
async fn test_create_neuron_amount_below_minimum() {
    set_governance_for_test(mock_ledger_for_no_transfer());
    let neuron_count_before = neuron_count();

    let request = CreateNeuronRequest {
        source_subaccount: None,
        amount_e8s: Some(E8 - 1), // 1 e8 below minimum stake (1 ICP)
        controller: None,
        followees: None,
        dissolve_delay_seconds: None,
        dissolving: None,
        auto_stake_maturity: None,
    };

    let result = Governance::create_neuron(&TEST_GOVERNANCE, CALLER, request).await;

    assert!(result.is_err());
    let error = result.unwrap_err();
    assert_eq!(error.error_type, ErrorType::InsufficientFunds as i32);
    assert!(
        error.error_message.to_lowercase().contains("minimum"),
        "Error message should mention 'minimum': {}",
        error.error_message
    );
    assert_eq!(
        neuron_count(),
        neuron_count_before,
        "No new neurons should be created on error"
    );
}

#[tokio::test]
async fn test_create_neuron_missing_amount() {
    set_governance_for_test(mock_ledger_for_no_transfer());
    let neuron_count_before = neuron_count();

    let request = CreateNeuronRequest {
        source_subaccount: None,
        amount_e8s: None, // Missing amount
        controller: None,
        followees: None,
        dissolve_delay_seconds: None,
        dissolving: None,
        auto_stake_maturity: None,
    };

    let result = Governance::create_neuron(&TEST_GOVERNANCE, CALLER, request).await;

    assert!(result.is_err());
    let error = result.unwrap_err();
    assert_eq!(error.error_type, ErrorType::InvalidCommand as i32);
    assert!(
        error.error_message.to_lowercase().contains("amount"),
        "Error message should mention 'amount': {}",
        error.error_message
    );
    assert_eq!(
        neuron_count(),
        neuron_count_before,
        "No new neurons should be created on error"
    );
}

#[tokio::test]
async fn test_create_neuron_invalid_source_subaccount() {
    set_governance_for_test(mock_ledger_for_no_transfer());
    let neuron_count_before = neuron_count();

    let request = CreateNeuronRequest {
        source_subaccount: Some(vec![1_u8; 31]), // Invalid length (not 32 bytes)
        amount_e8s: Some(10 * E8),
        controller: None,
        followees: None,
        dissolve_delay_seconds: None,
        dissolving: None,
        auto_stake_maturity: None,
    };

    let result = Governance::create_neuron(&TEST_GOVERNANCE, CALLER, request).await;

    assert!(result.is_err());
    let error = result.unwrap_err();
    assert_eq!(error.error_type, ErrorType::InvalidCommand as i32);
    assert!(
        error.error_message.to_lowercase().contains("subaccount"),
        "Error message should mention 'subaccount': {}",
        error.error_message
    );
    assert_eq!(
        neuron_count(),
        neuron_count_before,
        "No new neurons should be created on error"
    );
}

#[tokio::test]
async fn test_create_neuron_dissolve_delay_less_than_minimum() {
    set_governance_for_test(mock_ledger_for_no_transfer());

    let request = CreateNeuronRequest {
        source_subaccount: None,
        amount_e8s: Some(10 * E8),
        controller: None,
        followees: None,
        dissolve_delay_seconds: Some(100), // Less than INITIAL_NEURON_DISSOLVE_DELAY
        dissolving: None,
        auto_stake_maturity: None,
    };

    let result = Governance::create_neuron(&TEST_GOVERNANCE, CALLER, request).await;

    assert!(result.is_err());
    let error = result.unwrap_err();
    assert_eq!(error.error_type, ErrorType::InvalidCommand as i32);
    assert!(
        error
            .error_message
            .to_lowercase()
            .contains("dissolve delay"),
        "Error message should mention 'dissolve delay': {}",
        error.error_message
    );
}

#[tokio::test]
async fn test_create_neuron_cannot_follow_private_neuron() {
    set_governance_for_test(mock_ledger_for_no_transfer());
    add_followee_neuron(100, Visibility::Private, vec![]);
    let neuron_count_before = neuron_count();

    let result = Governance::create_neuron(&TEST_GOVERNANCE, CALLER, request_following(100)).await;

    let error = result.unwrap_err();
    assert_eq!(error.error_type, ErrorType::PreconditionFailed as i32);
    assert!(
        error.error_message.contains("private"),
        "Error message should mention 'private': {}",
        error.error_message
    );
    assert_eq!(
        neuron_count(),
        neuron_count_before,
        "No new neurons should be created on error"
    );
}

#[tokio::test]
async fn test_create_neuron_can_follow_private_neuron_with_controller_as_hot_key() {
    set_governance_for_test(mock_ledger_for_success(10 * E8, 10_000));
    add_followee_neuron(100, Visibility::Private, vec![CALLER]);

    let result = Governance::create_neuron(&TEST_GOVERNANCE, CALLER, request_following(100))
        .await
        .unwrap();

    let neuron_id = result.neuron_id.unwrap();
    let followees = TEST_GOVERNANCE.with_borrow(|governance| {
        governance
            .neuron_store
            .with_neuron(&neuron_id, |neuron| neuron.followees.clone())
            .unwrap()
    });
    assert_eq!(
        followees,
        hashmap! {
            (Topic::Governance as i32) => Followees {
                followees: vec![NeuronId { id: 100 }],
            },
        }
    );
}

#[tokio::test]
async fn test_create_neuron_rejection_does_not_depend_on_controller() {
    set_governance_for_test(mock_ledger_for_no_transfer());
    // Neuron 100 is private. Its hot keys include one candidate controller, but not CALLER.
    let hot_key_controller = PrincipalId::new_user_test_id(42);
    let unrelated_controller = PrincipalId::new_user_test_id(43);
    add_followee_neuron(100, Visibility::Private, vec![hot_key_controller]);
    let neuron_count_before = neuron_count();

    let mut errors = vec![];
    for controller in [hot_key_controller, unrelated_controller] {
        let request = CreateNeuronRequest {
            controller: Some(controller),
            ..request_following(100)
        };
        let result = Governance::create_neuron(&TEST_GOVERNANCE, CALLER, request).await;
        errors.push(result.unwrap_err());
    }

    // CALLER may not follow neuron 100, so it must get the same answer whatever the controller's
    // relationship to neuron 100 is.
    assert_eq!(errors[0], errors[1]);
    assert_eq!(errors[0].error_type, ErrorType::PreconditionFailed as i32);
    assert!(
        errors[0].error_message.contains(&CALLER.to_string()),
        "Error message should name the caller: {}",
        errors[0].error_message
    );
    assert_eq!(
        neuron_count(),
        neuron_count_before,
        "No new neurons should be created on error"
    );
}

#[tokio::test]
async fn test_create_neuron_cannot_follow_nonexistent_neuron() {
    set_governance_for_test(mock_ledger_for_no_transfer());
    let neuron_count_before = neuron_count();

    let result = Governance::create_neuron(&TEST_GOVERNANCE, CALLER, request_following(100)).await;

    let error = result.unwrap_err();
    assert_eq!(error.error_type, ErrorType::PreconditionFailed as i32);
    assert!(
        error.error_message.contains("does not exist"),
        "Error message should mention 'does not exist': {}",
        error.error_message
    );
    assert_eq!(
        neuron_count(),
        neuron_count_before,
        "No new neurons should be created on error"
    );
}
