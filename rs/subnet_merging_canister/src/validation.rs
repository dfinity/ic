//! Validation of the artifacts of a subnet merge.

use crate::CupInfo;
use crate::registry::VersionedValue;
use candid::Principal;
use ic_protobuf::registry::crypto::v1::{AlgorithmId, PublicKey as PublicKeyProto};
use ic_protobuf::registry::subnet::v1::{
    CatchUpPackageContents, SubnetRecord, catch_up_package_contents::CupType,
};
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

/// Parses the value of the registry record of the threshold signing public key
/// of a subnet, a protobuf encoded `registry.crypto.v1.PublicKey`.
pub(crate) fn parse_subnet_public_key(value: &[u8]) -> Result<BlsPublicKey, String> {
    let public_key = PublicKeyProto::decode(value)
        .map_err(|err| format!("failed to decode the public key: {err}"))?;
    if public_key.algorithm != AlgorithmId::ThresBls12381 as i32 {
        return Err(format!(
            "the public key is of algorithm {}, not a BLS12-381 threshold public key",
            public_key.algorithm
        ));
    }
    BlsPublicKey::try_from(public_key.key_value.as_slice()).map_err(|_| {
        format!(
            "the public key is {} bytes long, not {}",
            public_key.key_value.len(),
            std::mem::size_of::<BlsPublicKey>()
        )
    })
}

// The checks of a merge, split into steps that `submit_merge` runs in separate
// messages, as a merge of large states takes more instructions than a single
// message may. The records of the registry that they look at are looked up in
// the registry canister (see `crate::registry`). Together, they check that the
// artifacts are those of the merge of a source subnet into a destination
// subnet, and that the destination subnet was recovered from the merged state:
// * the CUP of either subnet is signed with the public key that the registry
//   holds for the subnet at the registry version of the CUP
//   (`halting_cup_registry_version` and `verify_halting_cup`);
// * either subnet halted at its CUP, as its subnet record at the registry
//   version of the CUP has `halt_at_cup_height` set (`check_halts`): consensus
//   decides whether a subnet halts at a CUP from its subnet record at the
//   registry version of the CUP, so the subnet produces no block above the CUP,
//   whatever later registry versions say, until it is recovered;
// * the destination subnet was recovered from the merged CUP, and from no other
//   CUP after halting: its CUP contents were changed for a recovery at the
//   given registry version, which the merged CUP is read from, and before that,
//   last changed at or before the registry version of its CUP
//   (`merged_cup_from_registry`);
// * the source subnet was not recovered after halting: its CUP contents were
//   not changed after the registry version of its CUP until they were deleted,
//   with the subnet, at the given registry version (`check_source_deleted`);
// * the root hash of the manifest of either subnet is the state hash of its CUP
//   (`decode_manifest_of` and `check_root_hash`);
// * the root hash of the merged manifest is the state hash of the merged CUP
//   (`check_root_hash`), and the merged manifest is the result of merging the
//   manifests of the two subnets (`merge` and `check_merged`);
// * the merged CUP is above the CUPs of the two subnets, in height and in time,
//   as the merged state is newer than the states it is merged from
//   (`check_merged`).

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

/// The registry version of `cup`, the CUP a subnet halted at, i.e. the version
/// at which the registry holds the public key that `cup` is signed with.
pub(crate) fn halting_cup_registry_version(cup: &[u8]) -> Result<u64, String> {
    decode_cup(cup)
        .map(|(_, cup)| cup.registry_version)
        .map_err(|err| format!("CUP: {err}"))
}

/// Verifies `cup`, the CUP a subnet halted at, against `subnet_public_key`, the
/// public key of the subnet.
pub(crate) fn verify_halting_cup(
    cup: &[u8],
    subnet_public_key: &BlsPublicKey,
) -> Result<Cup, String> {
    verify_cup(cup, subnet_public_key).map_err(|err| format!("CUP: {err}"))
}

/// Checks that `subnet_record`, the subnet record of a subnet at the registry
/// version of the CUP the subnet halted at, makes the subnet halt at that CUP.
pub(crate) fn check_halts(subnet_record: &SubnetRecord, cup: &Cup) -> Result<(), String> {
    if !subnet_record.halt_at_cup_height {
        return Err(format!(
            "the subnet does not halt at its CUP, as its subnet record at the registry version \
             {} of the CUP does not have halt_at_cup_height set",
            cup.registry_version
        ));
    }
    Ok(())
}

/// The CUP the destination subnet was recovered from at registry version
/// `merged_registry_version`, read from `recovery`, the CUP contents of the
/// destination subnet at that version.
///
/// Checks that the CUP contents were changed for a recovery at that version,
/// after the registry version of `destination_cup`, the CUP the destination
/// subnet halted at, and that, before that, they were last changed at
/// `previous_version` (as looked up at `merged_registry_version - 1`), at or
/// before the registry version of `destination_cup`, i.e. that the destination
/// subnet was not recovered from another CUP after halting.
///
/// If they were last changed exactly at the registry version of
/// `destination_cup`, for a recovery, the subnet made `destination_cup` after
/// that recovery, not before: the registry gives a recovered subnet a new
/// public key at the version of its recovery (`do_recover_subnet`), so a CUP
/// of that version that the subnet made before does not verify against the
/// public key the registry holds at that version. Only a recovery with a
/// `registry_store_uri`, as used to recover the NNS subnet, keeps the key.
pub(crate) fn merged_cup_from_registry(
    merged_registry_version: u64,
    recovery: Option<VersionedValue<CatchUpPackageContents>>,
    previous_version: Option<u64>,
    destination_cup: &Cup,
) -> Result<Cup, String> {
    if merged_registry_version <= destination_cup.registry_version {
        return Err(format!(
            "the merged registry version {merged_registry_version} is not above the registry \
             version {} of the CUP of the subnet",
            destination_cup.registry_version
        ));
    }
    let Some(recovery) = recovery else {
        return Err(format!(
            "the registry holds no CUP contents of the subnet at the merged registry version \
             {merged_registry_version}"
        ));
    };
    if recovery.version != merged_registry_version {
        return Err(format!(
            "the CUP contents of the subnet were not changed at the merged registry version \
             {merged_registry_version}, but last at version {}",
            recovery.version
        ));
    }
    let Some(CupType::Recovery(recovery_args)) = recovery.value.cup_type else {
        return Err(format!(
            "the CUP contents of the subnet at the merged registry version \
             {merged_registry_version} are not for a recovery"
        ));
    };
    match previous_version {
        Some(previous_version) if previous_version <= destination_cup.registry_version => (),
        Some(previous_version) => {
            return Err(format!(
                "the subnet was recovered after halting, as its CUP contents were changed at \
                 version {previous_version}, after the registry version {} of its CUP",
                destination_cup.registry_version
            ));
        }
        None => {
            return Err(format!(
                "the registry holds no CUP contents of the subnet at version {}",
                merged_registry_version - 1
            ));
        }
    }
    Ok(Cup {
        height: recovery_args.height,
        time: recovery_args.time,
        registry_version: merged_registry_version,
        state_hash: recovery_args.state_hash,
    })
}

/// Checks that the source subnet was deleted at registry version
/// `deletion_registry_version`, after the registry version of `source_cup`, the
/// CUP the source subnet halted at, and that it was not recovered after
/// halting, given `at_deletion`, the CUP contents of the source subnet at
/// `deletion_registry_version`, and `before_deletion_version`, the version of
/// their last change as looked up at `deletion_registry_version - 1`.
///
/// Deleting a subnet deletes its CUP contents, and nothing else does, so the
/// CUP contents were not changed after the registry version of `source_cup`
/// until the subnet was deleted. A change exactly at that version is a recovery
/// before `source_cup`, see `merged_cup_from_registry`.
pub(crate) fn check_source_deleted(
    deletion_registry_version: u64,
    at_deletion: Option<VersionedValue<CatchUpPackageContents>>,
    before_deletion_version: Option<u64>,
    source_cup: &Cup,
) -> Result<(), String> {
    if deletion_registry_version <= source_cup.registry_version {
        return Err(format!(
            "the deletion registry version {deletion_registry_version} is not above the \
             registry version {} of the CUP of the subnet",
            source_cup.registry_version
        ));
    }
    if let Some(at_deletion) = at_deletion {
        return Err(format!(
            "the subnet was not deleted at the deletion registry version \
             {deletion_registry_version}, as the registry holds its CUP contents, last changed at \
             version {}",
            at_deletion.version
        ));
    }
    match before_deletion_version {
        Some(version) if version <= source_cup.registry_version => Ok(()),
        Some(version) => Err(format!(
            "the subnet was recovered after halting, as its CUP contents were changed at version \
             {version}, after the registry version {} of its CUP",
            source_cup.registry_version
        )),
        None => Err(format!(
            "the subnet was not deleted at the deletion registry version \
             {deletion_registry_version}, as the registry holds no CUP contents of the subnet at \
             version {}",
            deletion_registry_version - 1
        )),
    }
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
