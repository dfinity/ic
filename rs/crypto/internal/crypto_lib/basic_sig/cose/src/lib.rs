use ic_crypto_internal_basic_sig_rsa_pkcs1::RsaPublicKey;
use ic_types::crypto::{AlgorithmId, CryptoError, CryptoResult};

type CborMap = std::collections::BTreeMap<serde_cbor_2::Value, serde_cbor_2::Value>;

/// A public key that was parsed from COSE format
///
/// Each variant wraps the standard DER encoding of a key for that
/// algorithm
#[derive(Eq, PartialEq, Debug)]
enum CosePublicKey {
    EcdsaP256Sha256(Vec<u8>),
    RsaPkcs1v15Sha256(Vec<u8>),
    Ed25519(Vec<u8>),
}

/// The maximum length of a CBOR-encoded COSE key. The largest supported key
/// (RSA-4096) is ~0.5 KiB.
pub const MAX_COSE_PUBLIC_KEY_LEN: usize = 4096;

// see https://tools.ietf.org/html/rfc8152 section 8.1
const COSE_PARAM_KTY: serde_cbor_2::Value = serde_cbor_2::Value::Integer(1);
const COSE_PARAM_ALG: serde_cbor_2::Value = serde_cbor_2::Value::Integer(3);
const COSE_PARAM_KEY_OPS: serde_cbor_2::Value = serde_cbor_2::Value::Integer(4);

// see https://datatracker.ietf.org/doc/html/rfc8152#section-13
const COSE_KTY_EC2: serde_cbor_2::Value = serde_cbor_2::Value::Integer(2);
const COSE_PARAM_EC2_CRV: serde_cbor_2::Value = serde_cbor_2::Value::Integer(-1);
const COSE_PARAM_EC2_X: serde_cbor_2::Value = serde_cbor_2::Value::Integer(-2);
const COSE_PARAM_EC2_Y: serde_cbor_2::Value = serde_cbor_2::Value::Integer(-3);

// see https://datatracker.ietf.org/doc/html/rfc8152#section-8.1 and
// https://datatracker.ietf.org/doc/html/rfc8152#section-13.1
const COSE_ALG_ES256: serde_cbor_2::Value = serde_cbor_2::Value::Integer(-7);
const COSE_EC2_CRV_P256: serde_cbor_2::Value = serde_cbor_2::Value::Integer(1);

// https://datatracker.ietf.org/doc/html/rfc8812#section-2
const COSE_ALG_RS256: serde_cbor_2::Value = serde_cbor_2::Value::Integer(-257);

// https://datatracker.ietf.org/doc/html/rfc8230#section-4
const COSE_KTY_RSA: serde_cbor_2::Value = serde_cbor_2::Value::Integer(3);
const COSE_PARAM_RSA_N: serde_cbor_2::Value = serde_cbor_2::Value::Integer(-1);
const COSE_PARAM_RSA_E: serde_cbor_2::Value = serde_cbor_2::Value::Integer(-2);

// see https://datatracker.ietf.org/doc/html/rfc8152#section-13.2
const COSE_KTY_OKP: serde_cbor_2::Value = serde_cbor_2::Value::Integer(1);
const COSE_PARAM_OKP_CRV: serde_cbor_2::Value = serde_cbor_2::Value::Integer(-1);
const COSE_PARAM_OKP_X: serde_cbor_2::Value = serde_cbor_2::Value::Integer(-2);

// see https://datatracker.ietf.org/doc/html/rfc8152#section-8.2
const COSE_ALG_EDDSA: serde_cbor_2::Value = serde_cbor_2::Value::Integer(-8);
const COSE_OKP_CRV_ED25519: serde_cbor_2::Value = serde_cbor_2::Value::Integer(6);

#[derive(Copy, Clone, Eq, PartialEq, Debug)]
/// An error that occurred while parsing the COSE key
enum CosePublicKeyParseError {
    /// The key is malformed (not valid CBOR with COSE formatting)
    MalformedPublicKey(AlgorithmId),
    /// The key seems valid, but is for an algorithm that is not supported
    AlgorithmNotSupported,
    /// The key is longer than [`MAX_COSE_PUBLIC_KEY_LEN`]
    KeyTooLong,
}

impl CosePublicKey {
    /// Parse a COSE public key (RFC 8152) in CBOR encoding
    ///
    /// # Arguments
    /// * `pk_cose` the CBOR-encoded COSE public key
    /// # Errors
    /// * `AlgorithmNotSupported` if some unsupported algorithm is used
    /// * `KeyTooLong` if the public key is longer than
    ///   [`MAX_COSE_PUBLIC_KEY_LEN`]
    /// * `MalformedPublicKey` if the public key could not be parsed
    /// # Returns
    /// The decoded public key
    pub fn from_cbor(pk_cose: &[u8]) -> Result<Self, CosePublicKeyParseError> {
        if pk_cose.len() > MAX_COSE_PUBLIC_KEY_LEN {
            return Err(CosePublicKeyParseError::KeyTooLong);
        }
        let parsed_value: serde_cbor_2::value::Value = serde_cbor_2::from_slice(pk_cose)
            .map_err(|_| CosePublicKeyParseError::MalformedPublicKey(AlgorithmId::Unspecified))?;

        if let serde_cbor_2::Value::Map(fields) = parsed_value {
            let kty =
                fields
                    .get(&COSE_PARAM_KTY)
                    .ok_or(CosePublicKeyParseError::MalformedPublicKey(
                        AlgorithmId::Unspecified,
                    ))?;
            let alg =
                fields
                    .get(&COSE_PARAM_ALG)
                    .ok_or(CosePublicKeyParseError::MalformedPublicKey(
                        AlgorithmId::Unspecified,
                    ))?;

            if *kty == COSE_KTY_EC2 && *alg == COSE_ALG_ES256 {
                Self::parse_ecdsa_p256(&fields)
            } else if *kty == COSE_KTY_RSA && *alg == COSE_ALG_RS256 {
                Self::parse_rsa_pkcs1_sha256(&fields)
            } else if *kty == COSE_KTY_OKP && *alg == COSE_ALG_EDDSA {
                Self::parse_eddsa_ed25519(&fields)
            } else {
                // Some other algorithm
                Err(CosePublicKeyParseError::AlgorithmNotSupported)
            }
        } else {
            Err(CosePublicKeyParseError::MalformedPublicKey(
                AlgorithmId::Unspecified,
            )) // not a map!
        }
    }

    fn verify_key_ops(fields: &CborMap) -> Result<(), CosePublicKeyParseError> {
        if let Some(key_ops) = fields.get(&COSE_PARAM_KEY_OPS)
            && *key_ops != serde_cbor_2::Value::Text("verify".to_string())
        {
            return Err(CosePublicKeyParseError::AlgorithmNotSupported);
        }

        Ok(())
    }

    /// Parse a COSE ECDSA key
    fn parse_ecdsa_p256(fields: &CborMap) -> Result<Self, CosePublicKeyParseError> {
        Self::verify_key_ops(fields)?;

        let crv =
            fields
                .get(&COSE_PARAM_EC2_CRV)
                .ok_or(CosePublicKeyParseError::MalformedPublicKey(
                    AlgorithmId::EcdsaP256,
                ))?;

        if *crv != COSE_EC2_CRV_P256 {
            // Some ECDSA we don't support
            return Err(CosePublicKeyParseError::AlgorithmNotSupported);
        }

        let x =
            fields
                .get(&COSE_PARAM_EC2_X)
                .ok_or(CosePublicKeyParseError::MalformedPublicKey(
                    AlgorithmId::EcdsaP256,
                ))?;
        let y =
            fields
                .get(&COSE_PARAM_EC2_Y)
                .ok_or(CosePublicKeyParseError::MalformedPublicKey(
                    AlgorithmId::EcdsaP256,
                ))?;

        match (x, y) {
            (serde_cbor_2::Value::Bytes(x), serde_cbor_2::Value::Bytes(y)) => {
                // RFC 8152 section 13.1.1 requires leading zeros are included
                if x.len() != 32 || y.len() != 32 {
                    return Err(CosePublicKeyParseError::MalformedPublicKey(
                        AlgorithmId::EcdsaP256,
                    ));
                }

                let pk = ic_secp256r1::PublicKey::deserialize_from_xy(x, y).map_err(|_| {
                    CosePublicKeyParseError::MalformedPublicKey(AlgorithmId::EcdsaP256)
                })?;

                let der = pk.serialize_der();
                Ok(Self::EcdsaP256Sha256(der))
            }
            (_, _) => Err(CosePublicKeyParseError::MalformedPublicKey(
                AlgorithmId::EcdsaP256,
            )),
        }
    }

    /// Parse a COSE EdDSA / Ed25519 key
    fn parse_eddsa_ed25519(fields: &CborMap) -> Result<Self, CosePublicKeyParseError> {
        Self::verify_key_ops(fields)?;

        let crv =
            fields
                .get(&COSE_PARAM_OKP_CRV)
                .ok_or(CosePublicKeyParseError::MalformedPublicKey(
                    AlgorithmId::Ed25519,
                ))?;

        if *crv != COSE_OKP_CRV_ED25519 {
            // EdDSA over a curve we don't support (e.g. Ed448)
            return Err(CosePublicKeyParseError::AlgorithmNotSupported);
        }

        let x =
            fields
                .get(&COSE_PARAM_OKP_X)
                .ok_or(CosePublicKeyParseError::MalformedPublicKey(
                    AlgorithmId::Ed25519,
                ))?;

        match x {
            serde_cbor_2::Value::Bytes(x) => {
                let pk = ic_ed25519::PublicKey::deserialize_raw(x).map_err(|_| {
                    CosePublicKeyParseError::MalformedPublicKey(AlgorithmId::Ed25519)
                })?;

                let der = pk.serialize_rfc8410_der();
                Ok(Self::Ed25519(der))
            }
            _ => Err(CosePublicKeyParseError::MalformedPublicKey(
                AlgorithmId::Ed25519,
            )),
        }
    }

    fn parse_rsa_pkcs1_sha256(fields: &CborMap) -> Result<Self, CosePublicKeyParseError> {
        Self::verify_key_ops(fields)?;

        let e =
            fields
                .get(&COSE_PARAM_RSA_E)
                .ok_or(CosePublicKeyParseError::MalformedPublicKey(
                    AlgorithmId::RsaSha256,
                ))?;
        let n =
            fields
                .get(&COSE_PARAM_RSA_N)
                .ok_or(CosePublicKeyParseError::MalformedPublicKey(
                    AlgorithmId::RsaSha256,
                ))?;

        match (e, n) {
            (serde_cbor_2::Value::Bytes(e), serde_cbor_2::Value::Bytes(n)) => {
                let key = RsaPublicKey::from_components(e, n).map_err(|_| {
                    CosePublicKeyParseError::MalformedPublicKey(AlgorithmId::RsaSha256)
                })?;
                let der = key.as_der().to_vec();
                Ok(Self::RsaPkcs1v15Sha256(der))
            }
            (_, _) => Err(CosePublicKeyParseError::MalformedPublicKey(
                AlgorithmId::RsaSha256,
            )),
        }
    }

    /// Return the algorithm ID associated with this public key
    fn algorithm_id(&self) -> AlgorithmId {
        match self {
            Self::EcdsaP256Sha256(_) => AlgorithmId::EcdsaP256,
            Self::RsaPkcs1v15Sha256(_) => AlgorithmId::RsaSha256,
            Self::Ed25519(_) => AlgorithmId::Ed25519,
        }
    }

    /// Return the standard DER encoding of this public key
    fn encoded_key(&self) -> Vec<u8> {
        match self {
            Self::EcdsaP256Sha256(der) => der.to_vec(),
            Self::RsaPkcs1v15Sha256(der) => der.to_vec(),
            Self::Ed25519(der) => der.to_vec(),
        }
    }
}

/// Parse a CBOR-encoded key in the COSE (RFC 8152) format
///
/// # Arguments
/// * `pk_cose` the CBOR-encoded COSE key
/// # Errors
/// * `MalformedPublicKey` if the data is longer than
///   [`MAX_COSE_PUBLIC_KEY_LEN`] or could not be CBOR-decoded
/// * `AlgorithmNotSupported` if the key was decoded but is some unsupported
///   algorithm
///
/// # Returns
/// The decoded key as an SPKI
pub fn parse_cose_public_key(pk_cose: &[u8]) -> CryptoResult<(AlgorithmId, Vec<u8>)> {
    match CosePublicKey::from_cbor(pk_cose) {
        Ok(key) => Ok((key.algorithm_id(), key.encoded_key())),
        Err(CosePublicKeyParseError::MalformedPublicKey(algorithm)) => {
            Err(CryptoError::MalformedPublicKey {
                algorithm,
                key_bytes: Some(pk_cose.to_vec()),
                internal_error: "Failed to parse COSE public key".to_string(),
            })
        }
        Err(CosePublicKeyParseError::AlgorithmNotSupported) => {
            Err(CryptoError::AlgorithmNotSupported {
                algorithm: AlgorithmId::Unspecified,
                reason: "Algorithm not supported in COSE parser".to_string(),
            })
        }
        Err(CosePublicKeyParseError::KeyTooLong) => Err(CryptoError::MalformedPublicKey {
            algorithm: AlgorithmId::Unspecified,
            key_bytes: Some(pk_cose.to_vec()),
            internal_error: format!(
                "COSE public key length {} exceeds the maximum of {MAX_COSE_PUBLIC_KEY_LEN}",
                pk_cose.len()
            ),
        }),
    }
}
