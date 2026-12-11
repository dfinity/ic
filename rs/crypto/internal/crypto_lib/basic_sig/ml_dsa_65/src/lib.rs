//! ML-DSA-65 signatures (FIPS 204) for user signatures on ingress messages.
//!
//! Signatures are pure ML-DSA with the empty context string. The cryptography is
//! AWS-LC's, via `aws-lc-rs`.
#![forbid(unsafe_code)]

use aws_lc_rs::signature::{ML_DSA_65, ParsedPublicKey};
use ic_types::crypto::{AlgorithmId, CryptoError, CryptoResult};

/// Byte length of a raw ML-DSA-65 public key (`pkEncode` in FIPS 204).
pub const PUBLIC_KEY_BYTES: usize = 1952;

/// Byte length of an ML-DSA-65 signature (`sigEncode` in FIPS 204).
pub const SIGNATURE_BYTES: usize = 3309;

/// An ML-DSA-65 public key, usable for signature verification.
#[derive(Clone)]
pub struct PublicKey {
    key: ParsedPublicKey,
}

impl PublicKey {
    /// Parses a raw public key: the [`PUBLIC_KEY_BYTES`] bytes of `pkEncode`.
    pub fn from_raw(bytes: &[u8]) -> CryptoResult<Self> {
        // `ParsedPublicKey::new` also accepts DER, and tries it before the raw
        // encoding. The length check rejects DER-encoded ML-DSA-65 keys, which
        // are longer. A raw key that starts with the ML-DSA-44
        // SubjectPublicKeyInfo header is still parsed as DER and then rejected.
        // Key generation produces such a key with negligible probability.
        if bytes.len() != PUBLIC_KEY_BYTES {
            return Err(malformed_public_key(
                bytes,
                format!("expected {PUBLIC_KEY_BYTES} bytes, got {}", bytes.len()),
            ));
        }
        let key = ParsedPublicKey::new(&ML_DSA_65, bytes)
            .map_err(|e| malformed_public_key(bytes, format!("{e:?}")))?;
        Ok(Self { key })
    }

    /// Returns the raw public key: the [`PUBLIC_KEY_BYTES`] bytes of `pkEncode`.
    pub fn serialize_raw(&self) -> Vec<u8> {
        self.key.as_ref().to_vec()
    }

    /// Verifies a pure ML-DSA-65 signature on `message` with the empty context.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> CryptoResult<()> {
        if signature.len() != SIGNATURE_BYTES {
            return Err(CryptoError::MalformedSignature {
                algorithm: AlgorithmId::MlDsa65,
                sig_bytes: signature.to_vec(),
                internal_error: format!(
                    "expected {SIGNATURE_BYTES} bytes, got {}",
                    signature.len()
                ),
            });
        }
        self.key
            .verify_sig(message, signature)
            .map_err(|e| CryptoError::SignatureVerification {
                algorithm: AlgorithmId::MlDsa65,
                public_key_bytes: self.serialize_raw(),
                sig_bytes: signature.to_vec(),
                internal_error: format!("{e:?}"),
            })
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.key.as_ref() == other.key.as_ref()
    }
}

impl Eq for PublicKey {}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PublicKey")
            .field("raw", &hex::encode(self.key.as_ref()))
            .finish()
    }
}

fn malformed_public_key(bytes: &[u8], internal_error: String) -> CryptoError {
    CryptoError::MalformedPublicKey {
        algorithm: AlgorithmId::MlDsa65,
        key_bytes: Some(bytes.to_vec()),
        internal_error,
    }
}
