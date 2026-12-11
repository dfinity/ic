use assert_matches::assert_matches;
use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use ic_crypto_internal_basic_sig_ml_dsa_65::*;
use ic_crypto_test_utils_ml_dsa_65::{PrivateKey, SEED_BYTES};
use ic_crypto_test_utils_reproducible_rng::reproducible_rng;
use ic_types::crypto::{AlgorithmId, CryptoError};
use rand::RngExt;

const MESSAGE: &[u8] = b"\x0Aic-request some request id";

/// Returns a key pair from RustCrypto's `ml-dsa`, which is independent of the
/// AWS-LC code under test.
fn random_key<R: rand::CryptoRng>(rng: &mut R) -> PrivateKey {
    PrivateKey::generate_using_rng(rng)
}

fn public_key(key: &PrivateKey) -> PublicKey {
    PublicKey::from_raw(&key.public_key_raw()).expect("valid public key")
}

#[test]
fn should_verify_signatures_of_independent_implementation() {
    let rng = &mut reproducible_rng();
    for _ in 0..10 {
        let key = random_key(rng);
        let message: Vec<u8> = (0..rng.random_range(0..200))
            .map(|_| rng.random())
            .collect();
        let signature = key.sign(&message);
        assert_eq!(signature.len(), SIGNATURE_BYTES);
        assert_eq!(public_key(&key).verify(&message, &signature), Ok(()));
    }
}

#[test]
fn should_derive_same_public_key_from_seed_as_independent_implementation() {
    let rng = &mut reproducible_rng();
    for _ in 0..10 {
        let seed: [u8; SEED_BYTES] = rng.random();
        let aws_lc_key_pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).unwrap();
        assert_eq!(
            aws_lc_key_pair.public_key().as_ref(),
            PrivateKey::from_seed(&seed).public_key_raw()
        );
    }
}

#[test]
fn should_reject_signature_under_other_key() {
    let rng = &mut reproducible_rng();
    let signature = random_key(rng).sign(MESSAGE);
    let other = public_key(&random_key(rng));
    assert_matches!(
        other.verify(MESSAGE, &signature),
        Err(CryptoError::SignatureVerification { algorithm: AlgorithmId::MlDsa65, public_key_bytes, sig_bytes, .. })
            if public_key_bytes == other.serialize_raw() && sig_bytes == signature
    );
}

#[test]
fn should_reject_signature_on_other_message() {
    let key = random_key(&mut reproducible_rng());
    let signature = key.sign(MESSAGE);
    let mut other_message = MESSAGE.to_vec();
    other_message[0] ^= 1;
    assert_matches!(
        public_key(&key).verify(&other_message, &signature),
        Err(CryptoError::SignatureVerification { .. })
    );
    assert_matches!(
        public_key(&key).verify(&MESSAGE[1..], &signature),
        Err(CryptoError::SignatureVerification { .. })
    );
}

#[test]
fn should_reject_signature_with_a_flipped_bit_in_any_byte() {
    let rng = &mut reproducible_rng();
    let key = random_key(rng);
    let public_key = public_key(&key);
    let signature = key.sign(MESSAGE);
    for i in 0..SIGNATURE_BYTES {
        let mut corrupted = signature.clone();
        corrupted[i] ^= 1 << rng.random_range(0..8);
        assert_matches!(
            public_key.verify(MESSAGE, &corrupted),
            Err(CryptoError::SignatureVerification { .. }),
            "flipped bit in byte {i} was not detected"
        );
    }
}

#[test]
fn should_reject_signature_of_wrong_length() {
    let key = random_key(&mut reproducible_rng());
    let signature = key.sign(MESSAGE);
    let mut too_long = signature.clone();
    too_long.push(0);
    for wrong in [&[][..], &signature[..SIGNATURE_BYTES - 1], &too_long[..]] {
        assert_matches!(
            public_key(&key).verify(MESSAGE, wrong),
            Err(CryptoError::MalformedSignature { algorithm: AlgorithmId::MlDsa65, sig_bytes, .. })
                if sig_bytes == wrong
        );
    }
}

#[test]
fn should_roundtrip_raw_encoding() {
    let public_key = public_key(&random_key(&mut reproducible_rng()));
    let raw = public_key.serialize_raw();
    assert_eq!(raw.len(), PUBLIC_KEY_BYTES);
    assert_eq!(PublicKey::from_raw(&raw), Ok(public_key));
}

#[test]
fn should_reject_raw_key_of_wrong_length() {
    let public_key = public_key(&random_key(&mut reproducible_rng()));
    let raw = public_key.serialize_raw();
    let mut too_long = raw.clone();
    too_long.push(0);
    for wrong in [&[][..], &raw[..PUBLIC_KEY_BYTES - 1], &too_long[..]] {
        assert_matches!(
            PublicKey::from_raw(wrong),
            Err(CryptoError::MalformedPublicKey { algorithm: AlgorithmId::MlDsa65, key_bytes: Some(key_bytes), .. })
                if key_bytes == wrong
        );
    }
}
