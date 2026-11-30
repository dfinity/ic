//! Validation of the artifacts of a subnet merge.

use crate::CupInfo;
use candid::Principal;
use ic_certification::{Certificate, LookupResult};
use ic_protobuf::types::v1 as pb;
use ic_state_manifest::{
    MAX_SUPPORTED_STATE_SYNC_VERSION, Manifest, ManifestValidationError, MetaManifest,
    decode_manifest, merge::merge_consistent_manifests, meta_manifest_hash,
};
use ic_types::{
    consensus::catchup::CatchUpContentProtobufBytes, crypto::Signable, state_sync::StateSyncVersion,
};
use ic_verify_bls_signature::verify_bls_signature;
use prost::Message;

/// A BLS12-381 threshold public key, i.e. a compressed G2 point.
pub(crate) type BlsPublicKey = [u8; 96];

/// The DER encoding of the root key of the ICP mainnet.
pub const MAINNET_ROOT_KEY_DER: &[u8] = &[
    0x30, 0x81, 0x82, 0x30, 0x1d, 0x06, 0x0d, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xdc, 0x7c, 0x05,
    0x03, 0x01, 0x02, 0x01, 0x06, 0x0c, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xdc, 0x7c, 0x05, 0x03,
    0x02, 0x01, 0x03, 0x61, 0x00, 0x81, 0x4c, 0x0e, 0x6e, 0xc7, 0x1f, 0xab, 0x58, 0x3b, 0x08, 0xbd,
    0x81, 0x37, 0x3c, 0x25, 0x5c, 0x3c, 0x37, 0x1b, 0x2e, 0x84, 0x86, 0x3c, 0x98, 0xa4, 0xf1, 0xe0,
    0x8b, 0x74, 0x23, 0x5d, 0x14, 0xfb, 0x5d, 0x9c, 0x0c, 0xd5, 0x46, 0xd9, 0x68, 0x5f, 0x91, 0x3a,
    0x0c, 0x0b, 0x2c, 0xc5, 0x34, 0x15, 0x83, 0xbf, 0x4b, 0x43, 0x92, 0xe4, 0x67, 0xdb, 0x96, 0xd6,
    0x5b, 0x9b, 0xb4, 0xcb, 0x71, 0x71, 0x12, 0xf8, 0x47, 0x2e, 0x0d, 0x5a, 0x4d, 0x14, 0x50, 0x5f,
    0xfd, 0x74, 0x84, 0xb0, 0x12, 0x91, 0x09, 0x1c, 0x5f, 0x87, 0xb9, 0x88, 0x83, 0x46, 0x3f, 0x98,
    0x09, 0x1a, 0x0b, 0xaa, 0xae,
];

/// The DER encoding of a BLS12-381 threshold public key is this prefix followed
/// by the key.
pub(crate) const DER_PREFIX: [u8; 37] = [
    0x30, 0x81, 0x82, 0x30, 0x1d, 0x06, 0x0d, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xdc, 0x7c, 0x05,
    0x03, 0x01, 0x02, 0x01, 0x06, 0x0c, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0xdc, 0x7c, 0x05, 0x03,
    0x02, 0x01, 0x03, 0x61, 0x00,
];

/// The domain separator of the signature of a certificate, which signs the
/// root hash of its tree.
const IC_STATE_ROOT_DOMAIN_SEPARATOR: &[u8] = b"\x0Dic-state-root";

/// Parses the DER encoding of a BLS12-381 threshold public key.
pub(crate) fn parse_der_public_key(der: &[u8]) -> Result<BlsPublicKey, String> {
    der.strip_prefix(DER_PREFIX.as_slice())
        .and_then(|key| BlsPublicKey::try_from(key).ok())
        .ok_or_else(|| {
            format!(
                "{} is not the DER encoding of a BLS12-381 threshold public key",
                hex::encode(der)
            )
        })
}

// The checks of a merge, split into steps that `submit_merge` runs in separate
// messages, as a merge of large states takes more instructions than a single
// message may. Together, they check that the artifacts are those of the merge
// of a source subnet into a destination subnet:
// * the CUP of either subnet is signed with the public key of the subnet that
//   its certificate certifies, and its certificate is signed with the root key,
//   either directly or through a delegation to the subnet itself
//   (`verify_halting_cup`);
// * the root hash of the manifest of either subnet is the state hash of its CUP
//   (`decode_manifest_of` and `check_root_hash`);
// * the root hash of the merged manifest is the state hash of the merged CUP
//   (`decode_merged_cup` and `check_root_hash`), and the merged manifest is the
//   result of merging the manifests of the two subnets (`merge` and
//   `check_merged`);
// * the merged CUP is above the CUPs of the two subnets, in height and in time,
//   as the merged state is newer than the states it is merged from
//   (`check_merged`).
//
// The merged CUP is the CUP the destination subnet is recovered from, which is
// not signed. Users check it, as well as that the two subnets halted at their
// CUPs and were not recovered since, against the registry instead, using what
// `Cup::into_info` returns.

/// Checks that the source and destination subnets of a merge differ.
pub(crate) fn check_distinct_subnets(
    source_subnet_id: Principal,
    destination_subnet_id: Principal,
) -> Result<(), String> {
    if source_subnet_id == destination_subnet_id {
        return Err(format!(
            "the source and destination subnets are both {source_subnet_id}"
        ));
    }
    Ok(())
}

/// Verifies `cup`, the CUP `subnet_id` halted at, against the public key of
/// `subnet_id` that `certificate` certifies, verifying `certificate` against
/// `root_key`.
pub(crate) fn verify_halting_cup(
    root_key: &BlsPublicKey,
    subnet_id: Principal,
    certificate: &[u8],
    cup: &[u8],
) -> Result<Cup, String> {
    let subnet_public_key = verify_subnet_public_key(certificate, subnet_id, root_key)
        .map_err(|err| format!("certificate: {err}"))?;
    verify_cup(cup, &subnet_public_key).map_err(|err| format!("CUP: {err}"))
}

/// Decodes the merged CUP, which is not signed.
pub(crate) fn decode_merged_cup(bytes: &[u8]) -> Result<Cup, String> {
    decode_cup(bytes)
        .map(|(_, cup)| cup)
        .map_err(|err| format!("merged CUP: {err}"))
}

/// Decodes a protobuf encoded `state.sync.v1.Manifest`.
pub(crate) fn decode_manifest_of(bytes: &[u8]) -> Result<Manifest, String> {
    decode_manifest(bytes).map_err(|err| format!("manifest: {err}"))
}

/// Checks that the root hash of a manifest, given by `meta_manifest`, the
/// meta-manifest of its encoding, is the state hash of `cup`.
///
/// A manifest whose encoding hashes to the state hash of a CUP is the one the
/// subnet computed, so it is internally consistent without being checked.
pub(crate) fn check_root_hash(meta_manifest: &MetaManifest, cup: &Cup) -> Result<(), String> {
    // From `V2` on, the root hash of a manifest is the hash of its meta-manifest.
    if meta_manifest.version < StateSyncVersion::V2
        || meta_manifest.version > MAX_SUPPORTED_STATE_SYNC_VERSION
    {
        return Err(format!(
            "manifest: {}",
            ManifestValidationError::UnsupportedManifestVersion {
                manifest_version: meta_manifest.version,
                max_supported_version: MAX_SUPPORTED_STATE_SYNC_VERSION,
            }
        ));
    }
    let root_hash = meta_manifest_hash(meta_manifest);
    if root_hash.as_slice() != cup.state_hash {
        return Err(format!(
            "manifest: {}",
            ManifestValidationError::InvalidRootHash {
                expected_hash: cup.state_hash.clone(),
                actual_hash: root_hash.to_vec(),
            }
        ));
    }
    Ok(())
}

/// Merges the manifests of the destination and source subnets, which are
/// internally consistent, as `check_root_hash` checked their root hashes.
pub(crate) fn merge(
    destination_manifest: &Manifest,
    source_manifest: &Manifest,
) -> Result<Manifest, String> {
    merge_consistent_manifests(destination_manifest, source_manifest)
        .map_err(|err| format!("failed to merge the manifests: {err}"))
}

/// Checks that `merged_manifest`, the encoding of the merged manifest, is
/// `expected_merged_manifest`, the encoding of the result of merging the
/// manifests of the source and destination subnets, and that `merged_cup` is
/// above the CUPs of the two subnets.
pub(crate) fn check_merged(
    merged_manifest: &[u8],
    expected_merged_manifest: &[u8],
    merged_cup: &Cup,
    source_cup: &Cup,
    destination_cup: &Cup,
) -> Result<(), String> {
    if merged_manifest != expected_merged_manifest {
        return Err(
            "the merged manifest is not the result of merging the manifests of the destination \
             and source subnets"
                .to_string(),
        );
    }
    for (label, cup) in [("source", source_cup), ("destination", destination_cup)] {
        if merged_cup.height <= cup.height {
            return Err(format!(
                "the merged CUP is at height {}, not above the height {} of the CUP of the \
                 {label} subnet",
                merged_cup.height, cup.height
            ));
        }
        if merged_cup.time <= cup.time {
            return Err(format!(
                "the merged CUP is at time {}, not after the time {} of the CUP of the {label} \
                 subnet",
                merged_cup.time, cup.time
            ));
        }
    }
    Ok(())
}

/// Returns the public key of `subnet_id` that `certificate`, a CBOR encoded
/// certificate (e.g. of a `read_state` response for
/// `/subnet/<subnet_id>/public_key`), certifies. The certificate must be signed
/// with `root_key`, or by `subnet_id` itself with a delegation signed with
/// `root_key`.
pub(crate) fn verify_subnet_public_key(
    certificate: &[u8],
    subnet_id: Principal,
    root_key: &BlsPublicKey,
) -> Result<BlsPublicKey, String> {
    let certificate = decode_certificate(certificate)?;
    let Some(delegation) = &certificate.delegation else {
        verify_certificate_signature(&certificate, root_key)?;
        return lookup_subnet_public_key(&certificate, subnet_id);
    };

    if delegation.subnet_id != subnet_id.as_slice() {
        return Err(format!(
            "the certificate is delegated to subnet {} rather than to subnet {subnet_id}",
            Principal::try_from_slice(&delegation.subnet_id)
                .map(|id| id.to_string())
                .unwrap_or_else(|_| hex::encode(&delegation.subnet_id))
        ));
    }
    let delegation_certificate =
        decode_certificate(&delegation.certificate).map_err(|err| format!("delegation: {err}"))?;
    if delegation_certificate.delegation.is_some() {
        return Err("the delegation is delegated itself".to_string());
    }
    verify_certificate_signature(&delegation_certificate, root_key)
        .map_err(|err| format!("delegation: {err}"))?;
    let subnet_public_key = lookup_subnet_public_key(&delegation_certificate, subnet_id)
        .map_err(|err| format!("delegation: {err}"))?;
    verify_certificate_signature(&certificate, &subnet_public_key)?;
    Ok(subnet_public_key)
}

fn decode_certificate(bytes: &[u8]) -> Result<Certificate, String> {
    serde_cbor::from_slice(bytes).map_err(|err| format!("failed to decode the certificate: {err}"))
}

fn verify_certificate_signature(
    certificate: &Certificate,
    key: &BlsPublicKey,
) -> Result<(), String> {
    let mut message = IC_STATE_ROOT_DOMAIN_SEPARATOR.to_vec();
    message.extend_from_slice(&certificate.tree.digest());
    verify_bls_signature(&certificate.signature, &message, key)
        .map_err(|()| "the signature of the certificate is invalid".to_string())
}

fn lookup_subnet_public_key(
    certificate: &Certificate,
    subnet_id: Principal,
) -> Result<BlsPublicKey, String> {
    match certificate
        .tree
        .lookup_path([b"subnet".as_slice(), subnet_id.as_slice(), b"public_key"])
    {
        LookupResult::Found(der) => parse_der_public_key(der),
        _ => Err(format!(
            "the certificate does not contain the public key of subnet {subnet_id}"
        )),
    }
}

/// The parts of a CUP that the validation looks at.
pub(crate) struct Cup {
    height: u64,
    /// The batch time of the state the CUP refers to, in nanoseconds since the
    /// Unix epoch.
    time: u64,
    /// The registry version of the DKG summary of the CUP.
    registry_version: u64,
    state_hash: Vec<u8>,
}

impl Cup {
    pub(crate) fn into_info(self, subnet_id: Principal) -> CupInfo {
        CupInfo {
            subnet_id,
            height: self.height,
            time_nanos: self.time,
            registry_version: self.registry_version,
            state_hash: self.state_hash,
        }
    }
}

/// Decodes a protobuf encoded `types.v1.CatchUpPackage`.
///
/// The parts of the CUP are read from its protobuf encoding, which is what a
/// CUP signature signs, rather than from an `ic_types` `CatchUpPackage`: the
/// conversion to the latter checks the hashes the CUP holds of its block and
/// random beacon, which are computed through `std::hash::Hash`, whose encoding
/// of `usize` (e.g. the length of a collection) depends on the pointer width,
/// so that a canister (on `wasm32`) does not recompute the hashes a replica
/// computes.
fn decode_cup(bytes: &[u8]) -> Result<(pb::CatchUpPackage, Cup), String> {
    let proto = pb::CatchUpPackage::decode(bytes)
        .map_err(|err| format!("failed to decode the CUP: {err}"))?;
    let content = pb::CatchUpContent::decode(proto.content.as_slice())
        .map_err(|err| format!("failed to decode the content of the CUP: {err}"))?;
    let block = content.block.ok_or("the CUP holds no block")?;
    let Some(pb::DkgPayload {
        val: Some(pb::dkg_payload::Val::Summary(summary)),
    }) = block.dkg_payload
    else {
        return Err("the block of the CUP is not a summary block".to_string());
    };
    let cup = Cup {
        height: block.height,
        time: block.time,
        registry_version: summary.registry_version,
        state_hash: content.state_hash,
    };
    Ok((proto, cup))
}

/// Decodes a protobuf encoded `types.v1.CatchUpPackage` and verifies that it is
/// signed with `subnet_public_key`.
fn verify_cup(bytes: &[u8], subnet_public_key: &BlsPublicKey) -> Result<Cup, String> {
    let (proto, cup) = decode_cup(bytes)?;
    let message = CatchUpContentProtobufBytes::from(&proto).as_signed_bytes();
    verify_bls_signature(&proto.signature, &message, subnet_public_key)
        .map_err(|()| "the signature of the CUP is invalid".to_string())?;
    Ok(cup)
}
