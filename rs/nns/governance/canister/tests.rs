use super::*;
use candid_parser::utils::{CandidSource, service_equal};

/// This is NOT affected by
///
///   1. comments (in ./registry.did)
///   2. whitespace
///   3. order of type definitions
///   4. names of types
///   5. etc.
///
/// Whereas, this test fails in the following cases
///
///   1. extra (or missing) fields
///   2. differences in field names
///   3. etc.
///
/// If this test passes, that does NOT mean that the API has evolved safely;
/// there is a different test for that (namely,
/// candid_changes_are_backwards_compatible). This test does not compare the
/// current working copy against master. Rather, it only compares ./canister.rs
/// to governance.did.
#[test]
fn test_implemented_interface_matches_declared_interface_exactly() {
    #[cfg(feature = "test")]
    let declared_interface = include_str!("governance_test.did");
    #[cfg(not(feature = "test"))]
    let declared_interface = include_str!("governance.did");
    let declared_interface = CandidSource::Text(declared_interface);

    // The line below generates did types and service definition from the
    // methods annotated with `candid_method` above. The definition is then
    // obtained with `__export_service()`.
    candid::export_service!();
    let implemented_interface_str = __export_service();
    let implemented_interface = CandidSource::Text(&implemented_interface_str);

    let result = service_equal(declared_interface, implemented_interface);
    assert!(result.is_ok(), "{:?}\n\n", result.unwrap_err());
}

#[test]
fn test_convert_register_vote_request_to_manage_neuron_request() {
    // Step 1: Prepare the world.
    let request = RegisterVoteRequest {
        neuron_id: Some(NeuronIdProto { id: 42 }),
        proposal_id: Some(ProposalIdProto { id: 7 }),
        vote: Some(Vote::No),
    };

    // Step 2: Run the code under test.
    let manage_neuron_request = convert_register_vote_request_to_manage_neuron_request(request);

    // Step 3: Verify result(s).
    assert_eq!(
        manage_neuron_request,
        ManageNeuronRequest {
            id: Some(NeuronIdProto { id: 42 }),
            command: Some(ManageNeuronCommandRequest::RegisterVote(RegisterVote {
                proposal: Some(ProposalIdProto { id: 7 }),
                vote: Vote::No as i32,
            })),
            neuron_id_or_subaccount: None,
        },
    );
}

#[test]
fn test_convert_register_vote_request_to_manage_neuron_request_without_vote() {
    // Step 1: Prepare the world. Every field is missing.
    let request = RegisterVoteRequest::default();

    // Step 2: Run the code under test.
    let manage_neuron_request = convert_register_vote_request_to_manage_neuron_request(request);

    // Step 3: Verify result(s). Missing fields are passed along as missing, so
    // that manage_neuron reports them. A missing vote becomes Unspecified,
    // which manage_neuron rejects.
    assert_eq!(
        manage_neuron_request,
        ManageNeuronRequest {
            id: None,
            command: Some(ManageNeuronCommandRequest::RegisterVote(RegisterVote {
                proposal: None,
                vote: Vote::Unspecified as i32,
            })),
            neuron_id_or_subaccount: None,
        },
    );
}

#[test]
fn test_convert_manage_neuron_response_to_register_vote_result_ok() {
    let response = ManageNeuronResponse {
        command: Some(manage_neuron_response::Command::RegisterVote(
            manage_neuron_response::RegisterVoteResponse {},
        )),
    };

    let result = convert_manage_neuron_response_to_register_vote_result(response);

    assert_eq!(result, Ok(manage_neuron_response::RegisterVoteResponse {}));
}

#[test]
fn test_convert_manage_neuron_response_to_register_vote_result_error() {
    let error = GovernanceError {
        error_type: ErrorType::NotAuthorized as i32,
        error_message: "Caller is not authorized to vote for neuron.".to_string(),
    };
    let response = ManageNeuronResponse {
        command: Some(manage_neuron_response::Command::Error(error.clone())),
    };

    let result = convert_manage_neuron_response_to_register_vote_result(response);

    assert_eq!(result, Err(error));
}

#[test]
fn test_convert_manage_neuron_response_to_register_vote_result_unexpected() {
    let response = ManageNeuronResponse { command: None };

    let result = convert_manage_neuron_response_to_register_vote_result(response);

    let error = result.unwrap_err();
    assert_eq!(error.error_type, ErrorType::Unspecified as i32);
    assert!(error.error_message.contains("unexpected"), "{error:?}");
}
