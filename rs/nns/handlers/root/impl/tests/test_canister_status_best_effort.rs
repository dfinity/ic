use candid::Encode;
use ic_base_types::PrincipalId;
use ic_nervous_system_clients::canister_id_record::CanisterIdRecord;
use ic_nns_constants::{GOVERNANCE_CANISTER_ID, ROOT_CANISTER_ID};
use ic_nns_test_utils::{common::NnsInitPayloadsBuilder, state_test_helpers::setup_nns_canisters};
use ic_state_machine_tests::{ErrorCode, StateMachine};
use ic_types::ingress::{IngressState, IngressStatus};
use std::time::Duration;

/// Root's canister_status method calls the management canister using a
/// best-effort call. Such a call has a deadline (300 seconds, the default of
/// `Call::bounded_wait`). If the deadline passes before the response arrives,
/// the system rejects the call with SYS_UNKNOWN, rather than letting root wait
/// indefinitely.
#[test]
fn test_canister_status_fails_once_call_deadline_expires() {
    // Step 1: Prepare the world.
    let state_machine = StateMachine::new();
    setup_nns_canisters(&state_machine, NnsInitPayloadsBuilder::new().build());

    // Step 2: Run the code under test.

    // Step 2.1: Execute exactly one round. In it, root receives the ingress
    // message, and calls the management canister. The response to that call is
    // only delivered in a later round.
    let message_id = state_machine.send_ingress(
        PrincipalId::new_anonymous(),
        ROOT_CANISTER_ID,
        "canister_status",
        Encode!(&CanisterIdRecord::from(GOVERNANCE_CANISTER_ID)).unwrap(),
    );
    let status = state_machine.ingress_status(&message_id);
    let IngressStatus::Known { state, .. } = status else {
        panic!("Ingress message should be known after the first round: {status:?}");
    };
    assert_eq!(state, IngressState::Processing);

    // Step 2.2: Let the deadline of root's call pass before the next round,
    // which would otherwise deliver the management canister's response.
    state_machine.advance_time(Duration::from_secs(10 * 60));
    state_machine.tick();

    // Step 3: Verify result. Root's call got rejected with SYS_UNKNOWN (= 6),
    // which root's canister_status method surfaces by trapping.
    let status = state_machine.ingress_status(&message_id);
    let IngressStatus::Known {
        state: IngressState::Failed(error),
        ..
    } = status
    else {
        panic!("Ingress message should have failed: {status:?}");
    };
    assert_eq!(error.code(), ErrorCode::CanisterCalledTrap, "{error:?}");
    let description = error.description();
    for key_phrase in ["(6,", "deadline"] {
        assert!(
            description.contains(key_phrase),
            "{key_phrase:?} not in {description:?}"
        );
    }
}
