//! Computes the manifest of a checkpoint, or reads the one the state manager
//! persisted.

use ic_protobuf::state::v1 as pb;
use ic_state_manager::{
    manifest::{manifest_from_path, manifest_hash},
    state_sync::types::Manifest,
};
use ic_types::Height;
use prost::Message;
use std::path::{Path, PathBuf};

/// Computes the manifest (chunk hashes, file hashes and root hash) of the
/// checkpoint rooted at `path`.
pub fn do_compute_manifest(path: PathBuf) -> Result<(), String> {
    println!("{}", compute_manifest(&path)?);

    Ok(())
}

pub fn compute_manifest(path: &Path) -> Result<String, String> {
    let manifest = manifest_from_path(path).map_err(|e| {
        format!(
            "Failed to compute manifest of checkpoint at {}: {}",
            path.display(),
            e
        )
    })?;

    Ok(format_manifest(&manifest))
}

/// Reads the manifest of the checkpoint at `height` that the state manager
/// persisted to the `states_metadata.pbuf` file at `states_metadata_path`, and
/// renders it like [compute_manifest] does.
pub fn manifest_from_states_metadata(
    states_metadata_path: &Path,
    height: Height,
) -> Result<String, String> {
    let manifest = read_states_metadata(states_metadata_path)?
        .by_height
        .remove(&height.get())
        .and_then(|metadata| metadata.manifest)
        .ok_or_else(|| {
            format!(
                "The states metadata at {} holds no manifest of the checkpoint at height {}",
                states_metadata_path.display(),
                height
            )
        })?;
    let manifest = Manifest::try_from(manifest).map_err(|e| {
        format!(
            "Failed to decode the manifest of the checkpoint at height {} from the states \
             metadata at {}: {}",
            height,
            states_metadata_path.display(),
            e
        )
    })?;

    Ok(format_manifest(&manifest))
}

/// Whether the `states_metadata.pbuf` file at `states_metadata_path` holds a
/// manifest of the checkpoint at `height`.
///
/// The state manager persists the manifest of a checkpoint only some time after
/// the checkpoint is verified, so a verified checkpoint may have no persisted
/// manifest yet. A missing file holds no manifest.
pub fn states_metadata_has_manifest(
    states_metadata_path: &Path,
    height: Height,
) -> Result<bool, String> {
    if !states_metadata_path.exists() {
        return Ok(false);
    }
    Ok(read_states_metadata(states_metadata_path)?
        .by_height
        .get(&height.get())
        .is_some_and(|metadata| metadata.manifest.is_some()))
}

fn read_states_metadata(states_metadata_path: &Path) -> Result<pb::StatesMetadata, String> {
    let bytes = std::fs::read(states_metadata_path).map_err(|e| {
        format!(
            "Failed to read the states metadata at {}: {}",
            states_metadata_path.display(),
            e
        )
    })?;
    pb::StatesMetadata::decode(&bytes[..]).map_err(|e| {
        format!(
            "Failed to decode the states metadata at {}: {}",
            states_metadata_path.display(),
            e
        )
    })
}

fn format_manifest(manifest: &Manifest) -> String {
    format!(
        "{}\n\nROOT HASH: {}",
        manifest,
        hex::encode(manifest_hash(manifest))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_state_machine_tests::StateMachineBuilder;

    #[test]
    fn persisted_manifest_matches_computed_manifest() {
        let env = StateMachineBuilder::new().build();
        env.checkpointed_tick();
        env.state_manager.flush_tip_channel();
        let state_layout = env.state_manager.state_layout();
        let height = Height::new(1);

        let checkpoint = state_layout.checkpoint_verified(height).unwrap();
        assert_eq!(
            manifest_from_states_metadata(&state_layout.states_metadata(), height).unwrap(),
            compute_manifest(checkpoint.raw_path()).unwrap()
        );

        let err = manifest_from_states_metadata(&state_layout.states_metadata(), Height::new(2))
            .unwrap_err();
        assert!(err.contains("holds no manifest"), "{err}");
    }

    #[test]
    fn only_persisted_manifests_are_reported() {
        let env = StateMachineBuilder::new().build();
        env.checkpointed_tick();
        env.state_manager.flush_tip_channel();
        let states_metadata = env.state_manager.state_layout().states_metadata();

        assert!(states_metadata_has_manifest(&states_metadata, Height::new(1)).unwrap());
        assert!(!states_metadata_has_manifest(&states_metadata, Height::new(2)).unwrap());

        let tmp = tempfile::TempDir::new().unwrap();
        let missing = tmp.path().join("states_metadata.pbuf");
        assert!(!states_metadata_has_manifest(&missing, Height::new(1)).unwrap());

        // A metadata entry without a manifest, as for a checkpoint whose
        // manifest is still being computed.
        let mut metadata = pb::StatesMetadata::default();
        metadata
            .by_height
            .insert(1, pb::StateMetadata { manifest: None });
        std::fs::write(&missing, metadata.encode_to_vec()).unwrap();
        assert!(!states_metadata_has_manifest(&missing, Height::new(1)).unwrap());
    }
}
