use assert_matches::assert_matches;
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, PqdsaKeyPair};
use ic_crypto_internal_basic_sig_ml_dsa_65::*;
use ic_crypto_test_utils_reproducible_rng::{ReproducibleRng, reproducible_rng};
use ic_types::crypto::{AlgorithmId, CryptoError};
use rand::RngExt;

const MESSAGE: &[u8] = b"\x0Aic-request some request id";

fn random_key<R: rand::CryptoRng>(rng: &mut R) -> PrivateKey {
    PrivateKey::generate_using_rng(rng)
}

#[test]
fn should_verify_own_signatures() {
    let rng = &mut reproducible_rng();
    for _ in 0..10 {
        let key = random_key(rng);
        let message: Vec<u8> = (0..rng.random_range(0..200))
            .map(|_| rng.random())
            .collect();
        let signature = key.sign(&message);
        assert_eq!(signature.len(), SIGNATURE_BYTES);
        assert_eq!(key.public_key().verify(&message, &signature), Ok(()));
    }
}

#[test]
fn should_produce_different_signatures_that_both_verify_since_signing_is_hedged() {
    let key = random_key(&mut reproducible_rng());
    let first = key.sign(MESSAGE);
    let second = key.sign(MESSAGE);
    assert_ne!(first, second);
    assert_eq!(key.public_key().verify(MESSAGE, &first), Ok(()));
    assert_eq!(key.public_key().verify(MESSAGE, &second), Ok(()));
}

#[test]
fn should_reject_signature_under_other_key() {
    let rng = &mut reproducible_rng();
    let signature = random_key(rng).sign(MESSAGE);
    let other = random_key(rng).public_key();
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
        key.public_key().verify(&other_message, &signature),
        Err(CryptoError::SignatureVerification { .. })
    );
    assert_matches!(
        key.public_key().verify(&MESSAGE[1..], &signature),
        Err(CryptoError::SignatureVerification { .. })
    );
}

#[test]
fn should_reject_signature_with_a_flipped_bit_in_any_byte() {
    let rng = &mut reproducible_rng();
    let key = random_key(rng);
    let public_key = key.public_key();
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
            key.public_key().verify(MESSAGE, wrong),
            Err(CryptoError::MalformedSignature { algorithm: AlgorithmId::MlDsa65, sig_bytes, .. })
                if sig_bytes == wrong
        );
    }
}

#[test]
fn should_derive_same_key_from_same_seed_and_different_keys_from_different_seeds() {
    let rng = &mut reproducible_rng();
    let seed: [u8; SEED_BYTES] = rng.random();
    let mut other_seed = seed;
    other_seed[SEED_BYTES - 1] ^= 1;

    let public_key = PrivateKey::from_seed(&seed).public_key();
    assert_eq!(PrivateKey::from_seed(&seed).public_key(), public_key);
    assert_ne!(PrivateKey::from_seed(&other_seed).public_key(), public_key);
}

#[test]
fn should_roundtrip_raw_and_der_encodings() {
    let public_key = random_key(&mut reproducible_rng()).public_key();
    let raw = public_key.serialize_raw();
    let der = public_key.serialize_der();

    assert_eq!(raw.len(), PUBLIC_KEY_BYTES);
    assert_eq!(der.len(), DER_BYTES);
    assert_eq!(der, [DER_PREFIX.as_slice(), &raw].concat());
    assert_eq!(PublicKey::from_raw(&raw), Ok(public_key.clone()));
    assert_eq!(PublicKey::from_der_spki(&der), Ok(public_key));
}

#[test]
fn should_encode_der_exactly_as_aws_lc() {
    let rng = &mut reproducible_rng();
    let seed: [u8; SEED_BYTES] = rng.random();
    let aws_lc_key_pair = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &seed).unwrap();
    let aws_lc_der = aws_lc_key_pair.public_key().as_der().unwrap();

    let public_key = PrivateKey::from_seed(&seed).public_key();
    assert_eq!(public_key.serialize_der(), aws_lc_der.as_ref());
}

#[test]
fn should_reject_raw_key_of_wrong_length() {
    let public_key = random_key(&mut reproducible_rng()).public_key();
    let raw = public_key.serialize_raw();
    let mut too_long = raw.clone();
    too_long.push(0);
    // AWS-LC on its own would also accept the DER encoding here.
    let der = public_key.serialize_der();
    for wrong in [
        &[][..],
        &raw[..PUBLIC_KEY_BYTES - 1],
        &too_long[..],
        &der[..],
    ] {
        assert_matches!(
            PublicKey::from_raw(wrong),
            Err(CryptoError::MalformedPublicKey { algorithm: AlgorithmId::MlDsa65, key_bytes: Some(key_bytes), .. })
                if key_bytes == wrong
        );
    }
}

#[test]
fn should_reject_non_canonical_or_wrong_der_encodings() {
    let raw = random_key(&mut reproducible_rng())
        .public_key()
        .serialize_raw();
    let der = [DER_PREFIX.as_slice(), &raw].concat();
    let with_prefix = |prefix: &[u8]| [prefix, &raw].concat();

    let mut ml_dsa_44_oid = DER_PREFIX;
    ml_dsa_44_oid[16] = 0x11;
    let mut ml_dsa_87_oid = DER_PREFIX;
    ml_dsa_87_oid[16] = 0x13;
    let mut unused_bits = DER_PREFIX;
    unused_bits[21] = 0x01;
    let mut trailing_byte = der.clone();
    trailing_byte.push(0);

    let wrong_encodings = [
        // Parameters present as NULL.
        with_prefix(&[
            0x30, 0x82, 0x07, 0xB4, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03,
            0x04, 0x03, 0x12, 0x05, 0x00, 0x03, 0x82, 0x07, 0xA1, 0x00,
        ]),
        // Outer length in non-minimal long form.
        with_prefix(&[
            0x30, 0x83, 0x00, 0x07, 0xB2, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
            0x03, 0x04, 0x03, 0x12, 0x03, 0x82, 0x07, 0xA1, 0x00,
        ]),
        with_prefix(&ml_dsa_44_oid),
        with_prefix(&ml_dsa_87_oid),
        with_prefix(&unused_bits),
        trailing_byte,
        der[..DER_BYTES - 1].to_vec(),
        DER_PREFIX.to_vec(),
        raw.clone(),
        vec![],
    ];

    for wrong in wrong_encodings {
        assert_matches!(
            PublicKey::from_der_spki(&wrong),
            Err(CryptoError::MalformedPublicKey { algorithm: AlgorithmId::MlDsa65, key_bytes: Some(key_bytes), .. })
                if key_bytes == wrong
        );
    }
}

#[test]
fn should_not_print_private_key_material_in_debug_output() {
    let key = random_key(&mut reproducible_rng());
    let debug = format!("{key:?}");
    assert!(debug.starts_with("PrivateKey { public_key: PublicKey { raw: \""));
    assert!(debug.ends_with("\" }, .. }"));
    assert!(debug.contains(&hex::encode(key.public_key().serialize_raw())));
}

#[test]
fn should_generate_keys_reproducibly_from_rng() {
    let seed = reproducible_rng().random();
    let mut rng = ReproducibleRng::from_seed_for_debugging(seed);
    let mut same_rng = ReproducibleRng::from_seed_for_debugging(seed);
    assert_eq!(
        PrivateKey::generate_using_rng(&mut rng).public_key(),
        PrivateKey::generate_using_rng(&mut same_rng).public_key()
    );
}
