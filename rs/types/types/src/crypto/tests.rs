use super::*;
use crate::NodeId;
use strum::IntoEnumIterator;

#[test]
fn should_correctly_convert_i32_to_algorithm_id() {
    // ensure _all_ algorithm IDs are compared (i.e., no algorithm was forgotten)
    assert_eq!(AlgorithmId::iter().count(), 22);

    assert_eq!(AlgorithmId::from(0), AlgorithmId::Unspecified);
    assert_eq!(AlgorithmId::from(1), AlgorithmId::MultiBls12_381);
    assert_eq!(AlgorithmId::from(2), AlgorithmId::ThresBls12_381);
    assert_eq!(AlgorithmId::from(3), AlgorithmId::SchnorrSecp256k1);
    assert_eq!(AlgorithmId::from(4), AlgorithmId::StaticDhSecp256k1);
    assert_eq!(AlgorithmId::from(5), AlgorithmId::HashSha256);
    assert_eq!(AlgorithmId::from(6), AlgorithmId::Tls);
    assert_eq!(AlgorithmId::from(7), AlgorithmId::Ed25519);
    assert_eq!(AlgorithmId::from(8), AlgorithmId::Secp256k1);
    assert_eq!(AlgorithmId::from(9), AlgorithmId::Groth20_Bls12_381);
    assert_eq!(AlgorithmId::from(10), AlgorithmId::NiDkg_Groth20_Bls12_381);
    assert_eq!(AlgorithmId::from(11), AlgorithmId::EcdsaP256);
    assert_eq!(AlgorithmId::from(12), AlgorithmId::EcdsaSecp256k1);
    assert_eq!(AlgorithmId::from(13), AlgorithmId::IcCanisterSignature);
    assert_eq!(AlgorithmId::from(14), AlgorithmId::RsaSha256);
    assert_eq!(AlgorithmId::from(15), AlgorithmId::ThresholdEcdsaSecp256k1);
    assert_eq!(AlgorithmId::from(16), AlgorithmId::MegaSecp256k1);
    assert_eq!(AlgorithmId::from(17), AlgorithmId::ThresholdEcdsaSecp256r1);
    assert_eq!(AlgorithmId::from(18), AlgorithmId::ThresholdSchnorrBip340);
    assert_eq!(AlgorithmId::from(19), AlgorithmId::ThresholdEd25519);
    assert_eq!(AlgorithmId::from(20), AlgorithmId::VetKD);
    assert_eq!(AlgorithmId::from(21), AlgorithmId::MlDsa65);

    // Verify that an unknown i32 maps onto Placeholder
    assert_eq!(AlgorithmId::from(42), AlgorithmId::Unspecified);

    // Verify that an i32 that doesn't fit into a u8 maps onto Placeholder
    assert_eq!(AlgorithmId::from(420), AlgorithmId::Unspecified);
}

#[test]
fn should_correctly_convert_algorithm_id_to_i32() {
    // ensure _all_ algorithm IDs are compared (i.e., no algorithm was forgotten)
    assert_eq!(AlgorithmId::iter().count(), 22);

    assert_eq!(AlgorithmId::Unspecified as i32, 0);
    assert_eq!(AlgorithmId::MultiBls12_381 as i32, 1);
    assert_eq!(AlgorithmId::ThresBls12_381 as i32, 2);
    assert_eq!(AlgorithmId::SchnorrSecp256k1 as i32, 3);
    assert_eq!(AlgorithmId::StaticDhSecp256k1 as i32, 4);
    assert_eq!(AlgorithmId::HashSha256 as i32, 5);
    assert_eq!(AlgorithmId::Tls as i32, 6);
    assert_eq!(AlgorithmId::Ed25519 as i32, 7);
    assert_eq!(AlgorithmId::Secp256k1 as i32, 8);
    assert_eq!(AlgorithmId::Groth20_Bls12_381 as i32, 9);
    assert_eq!(AlgorithmId::NiDkg_Groth20_Bls12_381 as i32, 10);
    assert_eq!(AlgorithmId::EcdsaP256 as i32, 11);
    assert_eq!(AlgorithmId::EcdsaSecp256k1 as i32, 12);
    assert_eq!(AlgorithmId::IcCanisterSignature as i32, 13);
    assert_eq!(AlgorithmId::RsaSha256 as i32, 14);
    assert_eq!(AlgorithmId::ThresholdEcdsaSecp256k1 as i32, 15);
    assert_eq!(AlgorithmId::MegaSecp256k1 as i32, 16);
    assert_eq!(AlgorithmId::ThresholdEcdsaSecp256r1 as i32, 17);
    assert_eq!(AlgorithmId::ThresholdSchnorrBip340 as i32, 18);
    assert_eq!(AlgorithmId::ThresholdEd25519 as i32, 19);
    assert_eq!(AlgorithmId::VetKD as i32, 20);
    assert_eq!(AlgorithmId::MlDsa65 as i32, 21);
}

#[test]
fn should_correctly_convert_algorithm_id_to_u8() {
    // ensure _all_ algorithm IDs are compared (i.e., no algorithm was forgotten)
    assert_eq!(AlgorithmId::iter().count(), 22);

    let tests: Vec<(AlgorithmId, u8)> = vec![
        (AlgorithmId::Unspecified, 0),
        (AlgorithmId::MultiBls12_381, 1),
        (AlgorithmId::ThresBls12_381, 2),
        (AlgorithmId::SchnorrSecp256k1, 3),
        (AlgorithmId::StaticDhSecp256k1, 4),
        (AlgorithmId::HashSha256, 5),
        (AlgorithmId::Tls, 6),
        (AlgorithmId::Ed25519, 7),
        (AlgorithmId::Secp256k1, 8),
        (AlgorithmId::Groth20_Bls12_381, 9),
        (AlgorithmId::NiDkg_Groth20_Bls12_381, 10),
        (AlgorithmId::EcdsaP256, 11),
        (AlgorithmId::EcdsaSecp256k1, 12),
        (AlgorithmId::IcCanisterSignature, 13),
        (AlgorithmId::RsaSha256, 14),
        (AlgorithmId::ThresholdEcdsaSecp256k1, 15),
        (AlgorithmId::MegaSecp256k1, 16),
        (AlgorithmId::ThresholdEcdsaSecp256r1, 17),
        (AlgorithmId::ThresholdSchnorrBip340, 18),
        (AlgorithmId::ThresholdEd25519, 19),
        (AlgorithmId::VetKD, 20),
        (AlgorithmId::MlDsa65, 21),
    ];

    for (algorithm_id, expected_discriminant) in tests {
        assert_eq!(u8::from(algorithm_id), expected_discriminant);
    }
}

#[test]
fn should_correctly_convert_usize_to_key_purpose() {
    // ensure _all_ key purposes are compared (i.e., no key purpose was forgotten)
    assert_eq!(KeyPurpose::iter().count(), 6);

    assert_eq!(KeyPurpose::from(0), KeyPurpose::Placeholder);
    assert_eq!(KeyPurpose::from(1), KeyPurpose::NodeSigning);
    assert_eq!(KeyPurpose::from(2), KeyPurpose::QueryResponseSigning);
    assert_eq!(KeyPurpose::from(3), KeyPurpose::DkgDealingEncryption);
    assert_eq!(KeyPurpose::from(4), KeyPurpose::CommitteeSigning);
    assert_eq!(KeyPurpose::from(5), KeyPurpose::IDkgMEGaEncryption);

    // Verify that an unknown usize maps onto Placeholder
    assert_eq!(AlgorithmId::from(42), AlgorithmId::Unspecified);
}

#[test]
fn should_not_have_any_algorithm_id_that_does_not_fit_into_u8() {
    for algorithm_id in AlgorithmId::iter() {
        assert!(algorithm_id as isize >= (u8::MIN as isize));
        assert!(algorithm_id as isize <= (u8::MAX as isize));
    }
}

#[test]
fn should_have_consistent_logic_for_tecdsa_algorithm_identification() {
    let tecdsa_algos = AlgorithmId::all_threshold_ecdsa_algorithms();

    for algorithm_id in AlgorithmId::iter() {
        let is_tecdsa = algorithm_id.is_threshold_ecdsa();

        assert_eq!(is_tecdsa, tecdsa_algos.contains(&algorithm_id));
    }
}

#[cfg(test)]
impl KeyPurpose {
    fn as_str(&self) -> &'static str {
        match self {
            KeyPurpose::Placeholder => "",
            KeyPurpose::NodeSigning => "node_signing",
            KeyPurpose::QueryResponseSigning => "query_response_signing",
            KeyPurpose::DkgDealingEncryption => "dkg_dealing_encryption",
            KeyPurpose::CommitteeSigning => "committee_signing",
            KeyPurpose::IDkgMEGaEncryption => "idkg_mega_encryption",
        }
    }
}

#[test]
fn should_correctly_convert_between_enum_and_string() {
    for i in 0..KeyPurpose::iter().count() {
        if i == 0 {
            continue;
        }
        let key_purpose = KeyPurpose::from(i);
        let converted_key_purpose = key_purpose.as_str();
        assert_eq!(
            KeyPurpose::from_str(converted_key_purpose).unwrap(),
            key_purpose
        );
    }
}

pub fn set_of(node_ids: &[NodeId]) -> BTreeSet<NodeId> {
    let mut dealers = BTreeSet::new();
    node_ids.iter().for_each(|node_id| {
        dealers.insert(*node_id);
    });
    dealers
}

mod current_node_public_keys {
    use super::*;
    use ic_crypto_internal_types::curves::bls12_381;
    use ic_crypto_internal_types::sign::eddsa::ed25519::PublicKey as ed25519PublicKey;

    #[test]
    fn should_count_correctly_empty_node_public_keys() {
        let node_public_keys = CurrentNodePublicKeys {
            node_signing_public_key: None,
            committee_signing_public_key: None,
            tls_certificate: None,
            dkg_dealing_encryption_public_key: None,
            idkg_dealing_encryption_public_key: None,
        };
        assert_eq!(0, node_public_keys.get_pub_keys_and_cert_count());
    }

    #[test]
    fn should_count_correctly_full_node_public_keys() {
        let node_public_keys = all_current_node_public_keys();
        assert_eq!(5, node_public_keys.get_pub_keys_and_cert_count());
    }

    #[test]
    fn should_count_correctly_partial_node_public_keys() {
        let node_public_keys = CurrentNodePublicKeys {
            committee_signing_public_key: None,
            dkg_dealing_encryption_public_key: None,
            ..all_current_node_public_keys()
        };
        assert_eq!(3, node_public_keys.get_pub_keys_and_cert_count());
    }

    fn all_current_node_public_keys() -> CurrentNodePublicKeys {
        CurrentNodePublicKeys {
            node_signing_public_key: Some(valid_node_signing_key()),
            committee_signing_public_key: Some(valid_committee_signing_public_key()),
            tls_certificate: Some(valid_tls_certificate()),
            dkg_dealing_encryption_public_key: Some(valid_dkg_dealing_encryption_public_key()),
            idkg_dealing_encryption_public_key: Some(valid_idkg_dealing_encryption_public_key()),
        }
    }

    fn valid_node_signing_key() -> PublicKey {
        PublicKey {
            version: 0,
            algorithm: AlgorithmId::Ed25519 as i32,
            key_value: [0; ed25519PublicKey::SIZE].to_vec(),
            proof_data: None,
            timestamp: None,
        }
    }

    fn valid_committee_signing_public_key() -> PublicKey {
        PublicKey {
            version: 0,
            algorithm: AlgorithmId::MultiBls12_381 as i32,
            key_value: [0_u8; bls12_381::G2Bytes::SIZE].to_vec(),
            proof_data: Some([0_u8; bls12_381::G1Bytes::SIZE].to_vec()),
            timestamp: None,
        }
    }

    fn valid_tls_certificate() -> X509PublicKeyCert {
        X509PublicKeyCert {
            certificate_der: vec![],
        }
    }

    fn valid_dkg_dealing_encryption_public_key() -> PublicKey {
        PublicKey {
            version: 0,
            algorithm: AlgorithmId::Groth20_Bls12_381 as i32,
            key_value: [0_u8; bls12_381::G1Bytes::SIZE].to_vec(),
            proof_data: None,
            timestamp: None,
        }
    }

    fn valid_idkg_dealing_encryption_public_key() -> PublicKey {
        PublicKey {
            version: 0,
            algorithm: AlgorithmId::MegaSecp256k1 as i32,
            key_value: vec![],
            proof_data: None,
            timestamp: None,
        }
    }
}

mod error_messages {
    use crate::crypto::error::{MalformedDataError, MalformedPublicKeyError};
    use crate::crypto::{AlgorithmId, CryptoError, MAX_ELLIPSIZED_HEX_BYTES, ellipsized_hex};

    #[test]
    fn should_hex_encode_short_byte_strings_in_full() {
        let bytes = vec![0xab_u8; MAX_ELLIPSIZED_HEX_BYTES];

        assert_eq!(ellipsized_hex(&bytes), hex::encode(&bytes));
    }

    #[test]
    fn should_ellipsize_long_byte_strings() {
        let bytes = vec![0xab_u8; MAX_ELLIPSIZED_HEX_BYTES + 1];

        let hex = ellipsized_hex(&bytes);

        assert_eq!(
            hex,
            format!(
                "{}... ({} bytes)",
                hex::encode(&bytes[..MAX_ELLIPSIZED_HEX_BYTES]),
                bytes.len()
            )
        );
    }

    #[test]
    fn should_bound_the_length_of_error_messages_for_large_byte_strings() {
        let bytes = vec![0xab_u8; 5 * 1024 * 1024];

        let errors = [
            CryptoError::MalformedPublicKey {
                algorithm: AlgorithmId::Ed25519,
                key_bytes: Some(bytes.clone()),
                internal_error: "some error".to_string(),
            },
            CryptoError::MalformedSignature {
                algorithm: AlgorithmId::Ed25519,
                sig_bytes: bytes.clone(),
                internal_error: "some error".to_string(),
            },
            CryptoError::SignatureVerification {
                algorithm: AlgorithmId::Ed25519,
                public_key_bytes: bytes.clone(),
                sig_bytes: bytes.clone(),
                internal_error: "some error".to_string(),
            },
        ];

        for error in errors {
            assert!(
                error.to_string().len() < 1024,
                "error message not bounded: {}",
                &error.to_string()[..256]
            );
        }
    }

    #[test]
    fn should_render_absent_byte_strings_without_hex_prefix() {
        let public_key_error = MalformedPublicKeyError {
            algorithm: AlgorithmId::Unspecified,
            key_bytes: None,
            internal_error: "some error".to_string(),
        };
        let data_error = MalformedDataError {
            algorithm: AlgorithmId::Unspecified,
            internal_error: "some error".to_string(),
            data: None,
        };

        assert_eq!(
            public_key_error.to_string(),
            "Malformed Unspecified public key: <none>. Internal error: some error"
        );
        assert_eq!(
            data_error.to_string(),
            "Malformed Unspecified data: <none>. Internal error: some error"
        );
    }

    #[test]
    fn should_hex_encode_present_byte_strings() {
        let error = MalformedPublicKeyError {
            algorithm: AlgorithmId::Ed25519,
            key_bytes: Some(vec![0x01, 0x02, 0x03]),
            internal_error: "some error".to_string(),
        };

        assert_eq!(
            error.to_string(),
            "Malformed Ed25519 public key: 0x010203. Internal error: some error"
        );
    }
}
