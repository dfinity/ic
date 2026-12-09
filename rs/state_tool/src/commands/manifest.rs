//! Computes the manifest of a checkpoint, or reads the one the state manager
//! persisted.

use ic_logger::no_op_logger;
use ic_metrics::MetricsRegistry;
use ic_protobuf::state::{sync::v1 as pb_sync, v1 as pb};
use ic_state_layout::StateLayout;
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

/// Reads the manifest that the state manager persisted for the checkpoint at
/// `height` of the state at `state_root` (an `ic_state` directory), and renders
/// it like [compute_manifest] does. Fails if there is none (see
/// [has_persisted_manifest]).
pub fn persisted_manifest(state_root: &Path, height: Height) -> Result<String, String> {
    let (manifest, path) = find_persisted_manifest(state_root, height)?;
    let manifest = manifest.ok_or_else(|| {
        format!(
            "The state at {} holds no persisted manifest of the checkpoint at height {}: {} {}",
            state_root.display(),
            height,
            path.display(),
            if path.exists() {
                "has none for that height"
            } else {
                "is missing"
            }
        )
    })?;
    let manifest = Manifest::try_from(manifest).map_err(|e| {
        format!(
            "Failed to decode the persisted manifest of the checkpoint at height {} of the state \
             at {} (from {}): {}",
            height,
            state_root.display(),
            path.display(),
            e
        )
    })?;

    Ok(format_manifest(&manifest))
}

/// Whether the state at `state_root` (an `ic_state` directory) holds a
/// persisted manifest of the checkpoint at `height`, in the checkpoint's
/// manifest file (see `StateLayout::manifest_file`). A missing file holds no
/// manifest.
///
/// The state manager persists the manifest of a checkpoint only some time after
/// the checkpoint is verified, so a verified checkpoint may have no persisted
/// manifest yet.
pub fn has_persisted_manifest(state_root: &Path, height: Height) -> Result<bool, String> {
    Ok(find_persisted_manifest(state_root, height)?.0.is_some())
}

/// Returns the manifest persisted for the checkpoint at `height` of the state at
/// `state_root`, if any (see [has_persisted_manifest]), and the file it was
/// looked up in.
fn find_persisted_manifest(
    state_root: &Path,
    height: Height,
) -> Result<(Option<pb_sync::Manifest>, PathBuf), String> {
    let layout = StateLayout::new_no_init(
        no_op_logger(),
        state_root.to_path_buf(),
        &MetricsRegistry::new(),
    );
    let path = layout.manifest_file(height);
    let manifest = read_proto::<pb::StateMetadata>(&path)?.and_then(|metadata| metadata.manifest);
    Ok((manifest, path))
}

/// Decodes the protobuf message in the file at `path`, or returns `None` if
/// there is no such file.
fn read_proto<T: Message + Default>(path: &Path) -> Result<Option<T>, String> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("Failed to read {}: {}", path.display(), e)),
    };
    T::decode(&bytes[..])
        .map(Some)
        .map_err(|e| format!("Failed to decode {}: {}", path.display(), e))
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
            persisted_manifest(state_layout.raw_path(), height).unwrap(),
            compute_manifest(checkpoint.raw_path()).unwrap()
        );

        let err = persisted_manifest(state_layout.raw_path(), Height::new(2)).unwrap_err();
        assert!(err.contains("holds no persisted manifest"), "{err}");
        let missing = state_layout.manifest_file(Height::new(2));
        assert!(
            err.contains(&format!("{} is missing", missing.display())),
            "{err}"
        );
    }

    #[test]
    fn only_persisted_manifests_are_reported() {
        let env = StateMachineBuilder::new().build();
        env.checkpointed_tick();
        env.state_manager.flush_tip_channel();
        let state_root = env.state_manager.state_layout().raw_path();

        assert!(has_persisted_manifest(state_root, Height::new(1)).unwrap());
        assert!(!has_persisted_manifest(state_root, Height::new(2)).unwrap());

        let tmp = tempfile::TempDir::new().unwrap();
        assert!(!has_persisted_manifest(tmp.path(), Height::new(1)).unwrap());
        assert!(!has_persisted_manifest(&tmp.path().join("missing"), Height::new(1)).unwrap());
    }
}
