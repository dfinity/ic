//! Unit tests

use crate::subnet_merging_canister::*;
use crate::validation::parse_subnet_public_key;
use candid::Principal;
use candid_parser::utils::{CandidSource, service_equal};
use ic_protobuf::registry::crypto::v1::{AlgorithmId, PublicKey as PublicKeyProto};
use prost::Message;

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
fn parses_subnet_public_keys() {
    let public_key = |algorithm: AlgorithmId, key_value: Vec<u8>| {
        PublicKeyProto {
            version: 0,
            algorithm: algorithm as i32,
            key_value,
            proof_data: None,
            timestamp: None,
        }
        .encode_to_vec()
    };
    let key = [1; 96];
    assert_eq!(
        parse_subnet_public_key(&public_key(AlgorithmId::ThresBls12381, key.to_vec())),
        Ok(key)
    );

    // Too short, too long, of another algorithm, and not a public key.
    for (value, expected_error) in [
        (
            public_key(AlgorithmId::ThresBls12381, key[1..].to_vec()),
            "95 bytes long",
        ),
        (
            public_key(AlgorithmId::ThresBls12381, [key.as_slice(), &[1]].concat()),
            "97 bytes long",
        ),
        (
            public_key(AlgorithmId::Ed25519, key.to_vec()),
            "not a BLS12-381 threshold public key",
        ),
        (vec![0xff], "failed to decode the public key"),
    ] {
        let err = parse_subnet_public_key(&value).unwrap_err();
        assert!(err.contains(expected_error), "{err}");
    }
}
