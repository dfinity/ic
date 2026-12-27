use assert_matches::assert_matches;
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use ic_crypto_internal_basic_sig_der_utils::subject_public_key_info_der;
use ic_crypto_internal_test_vectors::test_data;
use ic_crypto_standalone_sig_verifier::{
    KeyBytesContentType, ecdsa_p256_signature_from_der_bytes, user_public_key_from_bytes,
    verify_basic_sig_by_public_key,
};
use ic_crypto_test_utils_reproducible_rng::ReproducibleRng;
use simple_asn1::oid;

use ic_types::crypto::{AlgorithmId, CryptoError};
use rand::{CryptoRng, RngExt};

const MESSAGE: &str = "some message";

#[test]
fn should_correctly_parse_der_encoded_ecdsa_p256_pk() {
    let pk_der = hex::decode(test_data::ECDSA_P256_PK_DER_HEX).unwrap();
    let (pk, bytes_type) = user_public_key_from_bytes(&pk_der).unwrap();
    assert_eq!(pk.algorithm_id, AlgorithmId::EcdsaP256);
    assert_eq!(bytes_type, KeyBytesContentType::EcdsaP256PublicKeyDer);
}

#[test]
fn should_correctly_parse_der_encoded_iccsa_pubkey() {
    let pubkey = b"public key".to_vec();
    let pubkey_der =
        subject_public_key_info_der(oid!(1, 3, 6, 1, 4, 1, 56387, 1, 2), &pubkey).unwrap();

    let (parsed_pubkey, content_type) = user_public_key_from_bytes(&pubkey_der).unwrap();

    assert_eq!(parsed_pubkey.algorithm_id, AlgorithmId::IcCanisterSignature);
    assert_eq!(parsed_pubkey.key, pubkey);
    assert_eq!(
        content_type,
        KeyBytesContentType::IcCanisterSignatureAlgPublicKeyDer
    );
}

#[test]
fn should_correctly_parse_der_encoded_safari_ecdsa_p256_pk() {
    let pk_der = hex::decode(test_data::SAFARI_ECDSA_P256_PK_DER_HEX).unwrap();
    let (pk, bytes_type) = user_public_key_from_bytes(&pk_der).unwrap();
    assert_eq!(pk.algorithm_id, AlgorithmId::EcdsaP256);
    assert_eq!(bytes_type, KeyBytesContentType::EcdsaP256PublicKeyDer);
}

#[test]
fn should_correctly_parse_der_encoded_chrome_ecdsa_p256_pk() {
    let pk_der = hex::decode(test_data::CHROME_ECDSA_P256_PK_DER_HEX).unwrap();
    let (pk, bytes_type) = user_public_key_from_bytes(&pk_der).unwrap();
    assert_eq!(pk.algorithm_id, AlgorithmId::EcdsaP256);
    assert_eq!(bytes_type, KeyBytesContentType::EcdsaP256PublicKeyDer);
}

#[test]
fn should_correctly_parse_der_encoded_firefox_ecdsa_p256_pk() {
    let pk_der = hex::decode(test_data::FIREFOX_ECDSA_P256_PK_DER_HEX).unwrap();
    let (pk, bytes_type) = user_public_key_from_bytes(&pk_der).unwrap();
    assert_eq!(pk.algorithm_id, AlgorithmId::EcdsaP256);
    assert_eq!(bytes_type, KeyBytesContentType::EcdsaP256PublicKeyDer);
}

#[test]
fn should_correctly_parse_der_encoded_ecdsa_secp256k1_pk() {
    let pk_der = hex::decode(test_data::ECDSA_SECP256K1_PK_DER_HEX).unwrap();
    let (pk, bytes_type) = user_public_key_from_bytes(&pk_der).unwrap();
    assert_eq!(pk.algorithm_id, AlgorithmId::EcdsaSecp256k1);
    assert_eq!(bytes_type, KeyBytesContentType::EcdsaSecp256k1PublicKeyDer);
}

#[test]
fn should_correctly_parse_der_encoded_ml_dsa_65_pk() {
    let key_pair = new_ml_dsa_65_key_pair(&mut ReproducibleRng::new());
    let pk_der = ml_dsa_65_pk_der(&key_pair);

    let (pk, bytes_type) = user_public_key_from_bytes(&pk_der).unwrap();

    assert_eq!(pk.algorithm_id, AlgorithmId::MlDsa65);
    assert_eq!(pk.key, pk_der);
    assert_eq!(bytes_type, KeyBytesContentType::MlDsa65PublicKeyDer);
}

#[test]
fn should_verify_signature_with_parsed_ml_dsa_65_pk() {
    let key_pair = new_ml_dsa_65_key_pair(&mut ReproducibleRng::new());
    let mut sig = vec![0; ML_DSA_65_SIGNING.signature_len()];
    key_pair.sign(MESSAGE.as_bytes(), &mut sig).unwrap();

    let (pk, _) = user_public_key_from_bytes(&ml_dsa_65_pk_der(&key_pair)).unwrap();

    assert_eq!(
        verify_basic_sig_by_public_key(pk.algorithm_id, MESSAGE.as_bytes(), &sig, &pk.key),
        Ok(())
    );
}

#[test]
fn should_fail_parsing_malformed_ml_dsa_65_pk() {
    let key_pair = new_ml_dsa_65_key_pair(&mut ReproducibleRng::new());
    let pk_raw = key_pair.public_key().as_ref();
    let pk_der = ml_dsa_65_pk_der(&key_pair);
    let der_with_pk =
        |pk: &[u8]| subject_public_key_info_der(oid!(2, 16, 840, 1, 101, 3, 4, 3, 18), pk).unwrap();
    assert_eq!(der_with_pk(pk_raw), pk_der);

    for malformed_pk_der in [
        der_with_pk(&[]),
        der_with_pk(&pk_raw[1..]),
        der_with_pk(&[pk_raw, &[0]].concat()),
        pk_der[..pk_der.len() - 1].to_vec(),
        [pk_der.as_slice(), &[0]].concat(),
    ] {
        let result = user_public_key_from_bytes(&malformed_pk_der);
        assert_matches!(result, Err(CryptoError::MalformedPublicKey { .. }));
    }
}

const SIG_OF_MSG_2_WITH_ECDSA_P256_PK_1_DER_HEX: &str = "3045022100c69c75c6d6c449ea936094476e8bfcad90d831a6437a87117615add6d6a5168802201e2e4535976794286fa264eb81d7b14b3f168ab7f62ad5c0b9d6ebfc64eb0c8c";

#[test]
fn should_fail_parse_raw_ed25519_pk() {
    let pk_raw = hex::decode(test_data::ED25519_PK_1_RFC8032_HEX).unwrap();
    let result = user_public_key_from_bytes(&pk_raw);
    assert!(result.is_err());
}

#[test]
fn should_correctly_parse_der_encoded_openssl_ecdsa_p256_pk() {
    let rng = &mut ReproducibleRng::new();
    let pk_der = ic_secp256r1::PrivateKey::generate_using_rng(rng)
        .public_key()
        .serialize_der();
    let (pk, bytes_type) = user_public_key_from_bytes(&pk_der).unwrap();
    assert_eq!(pk.algorithm_id, AlgorithmId::EcdsaP256);
    assert_eq!(bytes_type, KeyBytesContentType::EcdsaP256PublicKeyDer);
}

#[test]
fn should_correctly_parse_der_encoded_ecdsa_p256_sig() {
    let rng = &mut ReproducibleRng::new();
    let (_, sig_der) = new_p256_pk_and_sig_der(rng);
    let sig = ecdsa_p256_signature_from_der_bytes(&sig_der).unwrap();
    assert_eq!(sig.0.len(), 64);
}

#[test]
fn should_fail_parsing_corrupted_der_encoded_ecdsa_p256_sig() {
    let rng = &mut ReproducibleRng::new();
    let (_, sig_der) = new_p256_pk_and_sig_der(rng);
    let sig_result = ecdsa_p256_signature_from_der_bytes(&sig_der[1..]);
    assert!(sig_result.is_err());
}

#[test]
fn should_correctly_parse_der_encoded_signature() {
    let sig_der = hex::decode(SIG_OF_MSG_2_WITH_ECDSA_P256_PK_1_DER_HEX).unwrap();
    let _sig = ecdsa_p256_signature_from_der_bytes(&sig_der).unwrap();
}

#[test]
fn should_fail_parsing_a_corrupted_der_encoded_signature() {
    let mut sig_der = hex::decode(SIG_OF_MSG_2_WITH_ECDSA_P256_PK_1_DER_HEX).unwrap();
    sig_der[0] += 1;
    let sig_result = ecdsa_p256_signature_from_der_bytes(&sig_der);
    assert!(sig_result.is_err());
    assert!(sig_result.unwrap_err().is_malformed_signature());
}

#[test]
fn should_fail_parsing_corrupted_raw_pk() {
    let pk_raw = hex::decode(test_data::ED25519_PK_1_RFC8032_HEX).unwrap();
    let pk_result = user_public_key_from_bytes(&pk_raw[1..]);
    assert!(pk_result.is_err());
}

#[test]
fn should_fail_parsing_corrupted_der_pk() {
    let pk_der = hex::decode(test_data::FIREFOX_ECDSA_P256_PK_DER_HEX).unwrap();
    let pk_result = user_public_key_from_bytes(&pk_der[1..]);
    assert!(pk_result.is_err());
}

#[test]
fn should_fail_parsing_ec_keys_on_unsupported_curves() {
    // valid public keys generated with openssl
    const VALID_PRIME192V1_PUBKEY_DER_HEX: &str = "3049301306072a8648ce3d020106082a8648ce3d0301010332000425adc4047e9dcf0d7efbe6bb6e76794555c51f0dfd6f7f90f3067f69e17e989d5969f68e9aefbef70a1788af0b86c03e";
    const VALID_PRIME239V2_PUBKEY_DER_HEX: &str = "3055301306072a8648ce3d020106082a8648ce3d030105033e00046e1e1bf9e0b7b341d118f6a9acb08c1300af5804617098387b37e705625d6ff0ba958781f35dcec26f568481777a4827aea87c92a6ee0e48c72ce733";

    for valid_pubkey_der_hex in [
        VALID_PRIME192V1_PUBKEY_DER_HEX,
        VALID_PRIME239V2_PUBKEY_DER_HEX,
    ]
    .iter()
    {
        let pk_der = hex::decode(valid_pubkey_der_hex).expect("invalid hex");
        let pk_result = user_public_key_from_bytes(&pk_der);
        assert!(pk_result.is_err());
    }
}

fn new_ml_dsa_65_key_pair<R: CryptoRng>(rng: &mut R) -> PqdsaKeyPair {
    PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &rng.random::<[u8; 32]>()).unwrap()
}

fn ml_dsa_65_pk_der(key_pair: &PqdsaKeyPair) -> Vec<u8> {
    key_pair.public_key().as_der().unwrap().as_ref().to_vec()
}

// Generates a new P256 key pair, and computes an ECDSA signature on MESSAGE.
// Returns the generated public key and the signature, both DER-encoded.
fn new_p256_pk_and_sig_der<R: CryptoRng>(rng: &mut R) -> (Vec<u8>, Vec<u8>) {
    let sk = ic_secp256r1::PrivateKey::generate_using_rng(rng);
    let pk_der = sk.public_key().serialize_der();
    let sig_der = sk.sign_message_with_der_encoded_sig(MESSAGE.as_bytes());
    (pk_der, sig_der)
}
