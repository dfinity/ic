//! Unit tests

use crate::MAINNET_ROOT_KEY_DER;
use crate::subnet_merging_canister::*;
use crate::validation::{DER_PREFIX, parse_der_public_key};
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
fn parses_the_mainnet_root_key() {
    let key = parse_der_public_key(MAINNET_ROOT_KEY_DER).unwrap();
    assert_eq!(&MAINNET_ROOT_KEY_DER[DER_PREFIX.len()..], key.as_slice());
}

#[test]
fn rejects_malformed_der_public_keys() {
    let der = [DER_PREFIX.as_slice(), &[1; 96]].concat();
    assert!(parse_der_public_key(&der).is_ok());

    // Too short, too long, and with a different prefix.
    assert!(parse_der_public_key(&der[..der.len() - 1]).is_err());
    assert!(parse_der_public_key(&[der.as_slice(), &[1]].concat()).is_err());
    let mut wrong_prefix = der.clone();
    wrong_prefix[0] ^= 1;
    assert!(parse_der_public_key(&wrong_prefix).is_err());
}
