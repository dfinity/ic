//! Unit tests

use crate::subnet_merging_canister::*;
use candid::Principal;
use candid_parser::utils::{CandidSource, service_equal};

#[test]
fn test_implemented_interface_matches_declared_interface_exactly() {
    let declared_interface = CandidSource::Text(include_str!("../subnet_merging_canister.did"));

    // The line below generates did types and service definition.
    // The service definition is then obtained with `__export_service()`.
    candid::export_service!();
    let implemented_interface_str = __export_service();
    let implemented_interface = CandidSource::Text(&implemented_interface_str);

    let result = service_equal(declared_interface, implemented_interface);
    assert!(result.is_ok(), "{:?}\n\n", result.unwrap_err());
}

#[test]
fn merged_cup_delay_exceeds_the_ingress_expiry_bound() {
    use crate::validation::MIN_MERGED_CUP_DELAY_AFTER_SOURCE_CUP;
    use ic_limits::{MAX_INGRESS_TTL, PERMITTED_DRIFT_AT_VALIDATOR};

    // A subnet accepts no ingress message expiring later than this past the
    // time of a block.
    assert!(
        MIN_MERGED_CUP_DELAY_AFTER_SOURCE_CUP >= MAX_INGRESS_TTL + PERMITTED_DRIFT_AT_VALIDATOR
    );
}
