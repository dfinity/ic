//! Unit tests

use crate::subnet_merging_canister::*;
use crate::validation::MIN_MERGED_CUP_DELAY_AFTER_SOURCE_CUP;
use candid::Principal;
use candid_parser::utils::{CandidSource, service_equal};
use ic_limits::{MAX_INGRESS_TTL, PERMITTED_DRIFT_AT_VALIDATOR};
use std::time::Duration;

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

/// The slack of `MIN_MERGED_CUP_DELAY_AFTER_SOURCE_CUP` over the latest
/// expiry of an ingress message a subnet accepts, past the time of a block.
const MERGED_CUP_DELAY_SLACK: Duration = Duration::from_secs(30);

#[test]
fn merged_cup_delay_is_the_ingress_expiry_bound_plus_slack() {
    // A subnet accepts no ingress message expiring later than
    // `MAX_INGRESS_TTL` plus `PERMITTED_DRIFT_AT_VALIDATOR` past the time of a
    // block.
    assert_eq!(
        MIN_MERGED_CUP_DELAY_AFTER_SOURCE_CUP,
        MAX_INGRESS_TTL + PERMITTED_DRIFT_AT_VALIDATOR + MERGED_CUP_DELAY_SLACK
    );
}
