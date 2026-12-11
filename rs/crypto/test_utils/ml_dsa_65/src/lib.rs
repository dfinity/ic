//! ML-DSA-65 key pairs and signatures (FIPS 204) for tests.
//!
//! Signing uses RustCrypto's `ml-dsa`, an implementation independent of the
//! AWS-LC code that verifies ingress signatures, so tests check one against the
//! other. Signatures are pure ML-DSA, deterministic, with the empty context
//! string.

use ml_dsa::signature::Keypair;
use ml_dsa::{MlDsa65, Seed, SigningKey};

/// Byte length of the seed ξ that ML-DSA key generation expands into a key pair.
pub const SEED_BYTES: usize = 32;

/// An ML-DSA-65 private key that signs test messages.
pub struct PrivateKey {
    key: SigningKey<MlDsa65>,
}

impl PrivateKey {
    /// Derives a key pair from the seed ξ (`ML-DSA.KeyGen_internal` in FIPS 204).
    pub fn from_seed(seed: &[u8; SEED_BYTES]) -> Self {
        Self {
            key: SigningKey::from_seed(&Seed::from(*seed)),
        }
    }

    /// Generates a key pair from a seed drawn from `rng`.
    pub fn generate_using_rng<R: rand::CryptoRng>(rng: &mut R) -> Self {
        let mut seed = [0_u8; SEED_BYTES];
        rng.fill_bytes(&mut seed);
        Self::from_seed(&seed)
    }

    /// Returns the raw public key: the 1952 bytes of `pkEncode`.
    pub fn public_key_raw(&self) -> Vec<u8> {
        self.key.verifying_key().encode().to_vec()
    }

    /// Signs `message` with deterministic pure ML-DSA-65 and the empty context.
    pub fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.key
            .expanded_key()
            .sign_deterministic(message, &[])
            .expect("ML-DSA-65 signing with the empty context must succeed")
            .encode()
            .to_vec()
    }
}

impl std::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PrivateKey").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_dsa::{EncodedVerifyingKey, Signature, VerifyingKey};

    #[test]
    fn should_sign_deterministically_with_the_empty_context() {
        let key = PrivateKey::from_seed(&[42; SEED_BYTES]);
        let signature = key.sign(b"message");
        assert_eq!(signature.len(), 3309);
        assert_eq!(signature, key.sign(b"message"));

        let public_key = key.public_key_raw();
        assert_eq!(public_key.len(), 1952);
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(public_key.as_slice()).unwrap();
        let verifying_key = VerifyingKey::<MlDsa65>::decode(&encoded);
        let signature = Signature::<MlDsa65>::try_from(signature.as_slice()).unwrap();
        assert!(verifying_key.verify_with_context(b"message", &[], &signature));
        assert!(!verifying_key.verify_with_context(b"other message", &[], &signature));
    }
}
