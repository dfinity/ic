//! ML-DSA-65 signatures (FIPS 204) for user signatures on ingress messages.
//!
//! Signatures are pure ML-DSA with the empty context string. Public keys are
//! encoded as SubjectPublicKeyInfo with the `id-ml-dsa-65` algorithm identifier
//! and absent parameters (RFC 9881). The cryptography is AWS-LC's, via
//! `aws-lc-rs`.
#![forbid(unsafe_code)]

use aws_lc_rs::signature::{ML_DSA_65, ParsedPublicKey};
use ic_types::crypto::{AlgorithmId, CryptoError, CryptoResult};

/// Byte length of a raw ML-DSA-65 public key (`pkEncode` in FIPS 204).
pub const PUBLIC_KEY_BYTES: usize = 1952;

/// Byte length of an ML-DSA-65 signature (`sigEncode` in FIPS 204).
pub const SIGNATURE_BYTES: usize = 3309;

/// DER encoding of everything in an ML-DSA-65 SubjectPublicKeyInfo that precedes
/// the raw public key.
///
/// All lengths are fixed, so every RFC 9881 ML-DSA-65 key is this prefix followed
/// by the [`PUBLIC_KEY_BYTES`] raw key bytes.
#[rustfmt::skip]
pub const DER_PREFIX: [u8; 22] = [
    // SEQUENCE, 1970 bytes
    0x30, 0x82, 0x07, 0xB2,
    // SEQUENCE (AlgorithmIdentifier), 11 bytes
    0x30, 0x0B,
    // OBJECT IDENTIFIER 2.16.840.1.101.3.4.3.18 (id-ml-dsa-65), no parameters
    0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
    // BIT STRING, 1953 bytes, no unused bits
    0x03, 0x82, 0x07, 0xA1, 0x00,
];

/// Byte length of the DER-encoded SubjectPublicKeyInfo of an ML-DSA-65 key.
pub const DER_BYTES: usize = DER_PREFIX.len() + PUBLIC_KEY_BYTES;

/// An ML-DSA-65 public key, usable for signature verification.
#[derive(Clone)]
pub struct PublicKey {
    /// Parsed from the canonical DER encoding, which `key.as_ref()` returns.
    key: ParsedPublicKey,
}

impl PublicKey {
    /// Parses a DER-encoded SubjectPublicKeyInfo as specified in RFC 9881.
    ///
    /// Only the canonical encoding is accepted: [`DER_PREFIX`] followed by the raw
    /// key. Every key therefore has exactly one accepted encoding, which keeps the
    /// self-authenticating principal derived from these bytes unique.
    pub fn from_der_spki(bytes: &[u8]) -> CryptoResult<Self> {
        match bytes.strip_prefix(&DER_PREFIX) {
            Some(raw) if raw.len() == PUBLIC_KEY_BYTES => Self::parse_canonical_der(bytes, bytes),
            _ => Err(malformed_public_key(
                bytes,
                format!("expected {DER_BYTES} bytes starting with the ML-DSA-65 SPKI prefix"),
            )),
        }
    }

    /// Parses a raw public key: the [`PUBLIC_KEY_BYTES`] bytes of `pkEncode`.
    pub fn from_raw(bytes: &[u8]) -> CryptoResult<Self> {
        if bytes.len() != PUBLIC_KEY_BYTES {
            return Err(malformed_public_key(
                bytes,
                format!("expected {PUBLIC_KEY_BYTES} bytes, got {}", bytes.len()),
            ));
        }
        Self::parse_canonical_der(&[DER_PREFIX.as_slice(), bytes].concat(), bytes)
    }

    /// Parses `der`, which must be [`DER_PREFIX`] followed by a raw key. Errors
    /// report `input`, the bytes the caller was given.
    ///
    /// `ParsedPublicKey::new` accepts both DER and raw keys and tries DER first,
    /// ignoring trailing bytes. Given a raw key that happens to start with another
    /// algorithm's SubjectPublicKeyInfo header, it would parse that header and
    /// reject the key, so it is only ever given the canonical DER encoding.
    fn parse_canonical_der(der: &[u8], input: &[u8]) -> CryptoResult<Self> {
        let key = ParsedPublicKey::new(&ML_DSA_65, der)
            .map_err(|e| malformed_public_key(input, format!("{e:?}")))?;
        Ok(Self { key })
    }

    /// Returns the raw public key: the [`PUBLIC_KEY_BYTES`] bytes of `pkEncode`.
    pub fn serialize_raw(&self) -> Vec<u8> {
        self.raw().to_vec()
    }

    /// Returns the DER-encoded SubjectPublicKeyInfo as specified in RFC 9881.
    pub fn serialize_der(&self) -> Vec<u8> {
        self.key.as_ref().to_vec()
    }

    fn raw(&self) -> &[u8] {
        &self.key.as_ref()[DER_PREFIX.len()..]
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
            .field("raw", &hex::encode(self.raw()))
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
