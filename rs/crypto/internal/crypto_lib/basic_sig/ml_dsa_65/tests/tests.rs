use assert_matches::assert_matches;
use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use ic_crypto_internal_basic_sig_ml_dsa_65::*;
use ic_crypto_test_utils_reproducible_rng::reproducible_rng;
use ic_types::crypto::{AlgorithmId, CryptoError};
use rand::RngExt;

const MESSAGE: &[u8] = b"\x0Aic-request some request id";

fn random_key<R: rand::CryptoRng>(rng: &mut R) -> PqdsaKeyPair {
    let seed: [u8; 32] = rng.random();
    PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).expect("valid seed")
}

fn sign(key: &PqdsaKeyPair, message: &[u8]) -> Vec<u8> {
    let mut signature = vec![0; SIGNATURE_BYTES];
    let len = key.sign(message, &mut signature).expect("signing succeeds");
    assert_eq!(len, SIGNATURE_BYTES);
    signature
}

fn public_key(key: &PqdsaKeyPair) -> PublicKey {
    PublicKey::from_raw(key.public_key().as_ref()).expect("valid public key")
}

#[test]
fn should_verify_valid_signatures() {
    let rng = &mut reproducible_rng();
    for _ in 0..10 {
        let key = random_key(rng);
        let message: Vec<u8> = (0..rng.random_range(0..200))
            .map(|_| rng.random())
            .collect();
        let signature = sign(&key, &message);
        assert_eq!(public_key(&key).verify(&message, &signature), Ok(()));
    }
}

#[test]
fn should_reject_signature_under_other_key() {
    let rng = &mut reproducible_rng();
    let signature = sign(&random_key(rng), MESSAGE);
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
    let signature = sign(&key, MESSAGE);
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
    let signature = sign(&key, MESSAGE);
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
    let signature = sign(&key, MESSAGE);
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
