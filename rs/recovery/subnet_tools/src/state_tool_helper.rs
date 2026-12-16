//! Wrappers around the `state_tool` commands these tools run on the states
//! they download and produce.

use ic_base_types::SubnetId;
use ic_protobuf::registry::subnet::v1::SubnetRecord;
use ic_recovery::{
    error::{RecoveryError, RecoveryResult},
    file_sync_helper::write_file,
};
use ic_registry_routing_table::CanisterIdRange;
use ic_registry_subnet_type::SubnetType;
use ic_types::{Height, Time};
use slog::Logger;

use std::{
    fs::File,
    path::{Path, PathBuf},
};

/// Computes manifest of a checkpoint at `dir` and writes it to `output_path`.
pub fn compute_manifest(dir: &Path, output_path: &Path) -> RecoveryResult<()> {
    ic_state_tool::commands::manifest::compute_manifest(dir)
        .map_err(|err| {
            RecoveryError::StateToolError(format!("Failed to compute the state manifest: {err}"))
        })
        .and_then(|manifest| write_file(output_path, manifest))
}

/// Reads the manifest that the state manager persisted for the checkpoint at
/// `height` of the state at `state_root` (an `ic_state` directory), and writes
/// it to `output_path` in the format of [compute_manifest].
pub fn read_persisted_manifest(
    state_root: &Path,
    height: Height,
    output_path: &Path,
) -> RecoveryResult<()> {
    ic_state_tool::commands::manifest::persisted_manifest(state_root, height)
        .map_err(|err| {
            RecoveryError::StateToolError(format!("Failed to read the state manifest: {err}"))
        })
        .and_then(|manifest| write_file(output_path, manifest))
}

/// Whether the state at `state_root` (an `ic_state` directory) holds a
/// persisted manifest of the checkpoint at `height`, i.e. whether the state
/// manager has persisted it yet.
pub fn has_persisted_manifest(state_root: &Path, height: Height) -> RecoveryResult<bool> {
    ic_state_tool::commands::manifest::has_persisted_manifest(state_root, height).map_err(|err| {
        RecoveryError::StateToolError(format!("Failed to read the persisted manifests: {err}"))
    })
}

/// Verifies whether the textual representation of a manifest matches its root hash, and
/// returns the root hash.
pub fn verify_manifest(manifest_path: &Path) -> RecoveryResult<String> {
    let manifest_file =
        File::open(manifest_path).map_err(|err| RecoveryError::file_error(manifest_path, err))?;

    ic_state_tool::commands::verify_manifest::verify_manifest(manifest_file)
        .map_err(|err| {
            RecoveryError::StateToolError(format!("Failed to verify the state manifest: {err}"))
        })
        .map(hex::encode)
}

/// Splits a manifest, to verify the manifests resulting from a subnet split.
pub fn split_manifest(
    manifest_path: &Path,
    source_subnet: SubnetId,
    destination_subnet: SubnetId,
    batch_time: Time,
    canister_id_ranges: &[CanisterIdRange],
    subnet_type: SubnetType,
    output_path: &Path,
) -> RecoveryResult<()> {
    let mut output_file =
        File::create(output_path).map_err(|err| RecoveryError::file_error(output_path, err))?;

    ic_state_tool::commands::split_manifest::do_split_manifest(
        manifest_path.to_path_buf(),
        source_subnet,
        destination_subnet,
        subnet_type,
        batch_time,
        canister_id_ranges.to_vec(),
        &mut output_file,
    )
    .map_err(|err| RecoveryError::StateToolError(format!("Failed to split the manifest: {err}")))?;

    Ok(())
}

/// Computes the manifest expected of the state merged from the states whose
/// manifests are at `destination_manifest_path` (the state of the destination
/// subnet of a merge) and `source_manifest_path` (the state of the subnet that
/// is merged away), and writes it to `output_path`.
pub fn merge_manifests(
    destination_manifest_path: &Path,
    source_manifest_path: &Path,
    output_path: &Path,
) -> RecoveryResult<()> {
    ic_state_tool::commands::merge_manifest::merge_manifest(
        destination_manifest_path,
        source_manifest_path,
    )
    .map_err(|err| RecoveryError::StateToolError(format!("Failed to merge the manifests: {err}")))
    .and_then(|manifest| write_file(output_path, manifest))
}

/// Assembles the checkpoint at `output` from the checkpoints at `base` (the
/// state of the destination subnet of a merge) and `source` (the state of the
/// subnet that is merged away).
pub fn merge_checkpoints(base: &Path, source: &Path, output: &Path) -> RecoveryResult<()> {
    ic_state_tool::commands::merge::do_merge(
        base.to_path_buf(),
        source.to_path_buf(),
        output.to_path_buf(),
    )
    .map_err(|err| RecoveryError::StateToolError(format!("Failed to merge the states: {err}")))
}

/// Loads the replicated state from the checkpoint at `dir`, the checkpoint at
/// `height`, without modifying it, and checks that its invariants hold and that
/// it does not exceed any capacity of a subnet with the settings of
/// `subnet_record`. If the state results from a subnet merge, also checks that
/// the adjustments of the first round after the merge raise no critical error
/// and leave an entry in the ingress history for every message in the ingress
/// history of the checkpoints in `merged_from`, the checkpoints it was merged
/// from, and as many entries as these ingress histories in total. Violations
/// found while loading are logged to `logger`.
pub fn check_state_invariants(
    dir: &Path,
    height: Height,
    merged_from: &[PathBuf],
    subnet_record: &SubnetRecord,
    logger: &Logger,
) -> RecoveryResult<()> {
    ic_state_tool::commands::check_invariants::check_invariants(
        dir.to_path_buf(),
        height,
        merged_from,
        subnet_record,
        logger.clone(),
    )
    .map_err(|err| RecoveryError::validation_failed("The state invariants do not hold", err))
}
