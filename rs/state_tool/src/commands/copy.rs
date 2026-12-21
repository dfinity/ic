use ic_logger::no_op_logger;
use ic_metrics::MetricsRegistry;
use ic_protobuf::state::v1 as pb;
use ic_state_layout::StateLayout;
use ic_types::Height;
use prost::Message;
use std::io::Read;
use std::path::{Path, PathBuf};

pub enum Heights {
    All,
    Latest,
    Explicit(Vec<(Height, Option<Height>)>),
}

/// Copy checkpoints from the state directory at `source` to the state directory at `destination`.
///
/// If `heights` is `Heights::All`, all checkpoints from the source are copied. If it is `Heights::Latest` only the maximum height
/// from `src` is copied (no-op if there are no checkpoints).
/// Otherwise, only listed checkpoints are copied.
/// Optionally, if the heights are listed explicitly then the copied checkpoints can be given a different height in the destination.
///
/// The checkpoints' persisted manifests are copied too (see `StateLayout::manifest_file`): from
/// the source's `states_metadata.pbuf`, if an earlier release left one, else from their own files.
/// If an earlier release left a `states_metadata.pbuf` at the destination, its entries for the
/// copied checkpoints are updated too.
pub fn do_copy(source: PathBuf, destination: PathBuf, heights: Heights) -> Result<(), String> {
    let src_layout = StateLayout::new_no_init(no_op_logger(), source, &MetricsRegistry::new());
    let dst_layout =
        StateLayout::try_new(no_op_logger(), destination, &MetricsRegistry::new()).unwrap();

    let heights = match heights {
        Heights::All => src_layout
            .verified_checkpoint_heights()
            .unwrap()
            .into_iter()
            .map(|h| (h, None))
            .collect(),
        Heights::Latest => src_layout
            .verified_checkpoint_heights()
            .unwrap()
            .last()
            .map(|h| vec![(*h, None)])
            .unwrap_or_default(),
        Heights::Explicit(heights) => heights,
    };

    // Replace (h, None) with (h, h) and (h, Some(x)) with (h, x)
    let heights = heights
        .into_iter()
        .map(|(src, dst)| {
            let dst = dst.unwrap_or(src);
            (src, dst)
        })
        .collect();

    do_copy_with_state_layouts(&src_layout, &dst_layout, heights)
}

fn do_copy_with_state_layouts(
    src_layout: &StateLayout,
    dst_layout: &StateLayout,
    heights: Vec<(Height, Height)>,
) -> Result<(), String> {
    if heights.is_empty() {
        return Ok(());
    }

    // Check if all checkpoints exist at the source and none exist at the destination.
    // We do this before copying anything to avoid partially copying checkpoints.
    for (src_height, dst_height) in heights.iter() {
        if let Ok(cp_layout) = dst_layout.checkpoint_verified(*dst_height) {
            return Err(format!(
                "Checkpoint {} already exists at {}",
                dst_height,
                cp_layout.raw_path().display()
            ));
        }

        if src_layout.checkpoint_verified(*src_height).is_err() {
            return Err(format!("Checkpoint {src_height} does not exist at src"));
        }
    }

    // Left by an earlier release, which persisted the manifests of all checkpoints
    // there. It ran after any manifest file was written, so it takes precedence (as
    // in the state manager).
    let src_metadata = load_states_metadata_if_any(src_layout)?;
    // Likewise, it takes precedence over the manifest files at the destination.
    let mut dst_metadata = load_states_metadata_if_any(dst_layout)?;

    // Remove any manifests persisted for the destination heights first, durably, so
    // that an interrupted copy leaves none rather than another checkpoint's.
    let dst_heights: Vec<_> = heights.iter().map(|(_, dst_height)| *dst_height).collect();
    dst_layout.remove_manifests(&dst_heights).map_err(|e| {
        format!("Failed to remove the manifests of checkpoints {dst_heights:?}: {e}")
    })?;
    if let Some(dst_metadata) = &mut dst_metadata {
        for dst_height in &dst_heights {
            dst_metadata.by_height.remove(&dst_height.get());
        }
        write_metadata_proto(dst_layout, dst_metadata)
            .map_err(|e| format!("Failed to write metadata: {e}"))?;
    }

    for (src_height, dst_height) in heights {
        dst_layout
            .copy_and_sync_checkpoint(
                &format!("import_{dst_height}"),
                &src_layout
                    .checkpoints()
                    .join(StateLayout::checkpoint_name(src_height)),
                &dst_layout
                    .checkpoints()
                    .join(StateLayout::checkpoint_name(dst_height)),
                None,
            )
            .map_err(|e| format!("Failed to copy checkpoint. Not all states might have been copied and some metadata might be missing: {e}"))?;

        let manifest = source_manifest(src_layout, src_height, src_metadata.as_ref())
            .and_then(|manifest| {
                write_manifest(dst_layout, dst_height, manifest.as_ref())?;
                Ok(manifest)
            })
            .map_err(|e| format!("Failed to copy the manifest of checkpoint {src_height}: {e}"))?;
        if let (Some(dst_metadata), Some(manifest)) = (&mut dst_metadata, manifest) {
            dst_metadata.by_height.insert(dst_height.get(), manifest);
        }
    }

    if let Some(dst_metadata) = dst_metadata {
        write_metadata_proto(dst_layout, &dst_metadata).map_err(|e| {
            format!(
                "Failed to write metadata. Metadata might be missing or corrupted in destination: {e}"
            )
        })?;
    }

    Ok(())
}

/// Loads the states metadata at `layout`, if an earlier release left one there.
fn load_states_metadata_if_any(layout: &StateLayout) -> Result<Option<pb::StatesMetadata>, String> {
    if !layout.states_metadata().exists() {
        return Ok(None);
    }
    load_metadata_proto(&layout.states_metadata())
        .map(Some)
        .map_err(|e| format!("Failed to read metadata: {e}"))
}

/// Returns the persisted manifest of the source checkpoint at `src_height`, if
/// any: its entry in `src_metadata` (the source's states metadata, if any),
/// else its manifest file. An undecodable manifest file counts as none.
fn source_manifest(
    src_layout: &StateLayout,
    src_height: Height,
    src_metadata: Option<&pb::StatesMetadata>,
) -> Result<Option<pb::StateMetadata>, std::io::Error> {
    match src_metadata {
        Some(metadata) => Ok(metadata.by_height.get(&src_height.get()).cloned()),
        None => match std::fs::read(src_layout.manifest_file(src_height)) {
            Ok(buf) => Ok(pb::StateMetadata::decode(&buf[..]).ok()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(err),
        },
    }
}

/// Persists `manifest` as that of the destination checkpoint at `dst_height`.
/// Without one, removes any manifest file there, which would be another
/// checkpoint's.
fn write_manifest(
    dst_layout: &StateLayout,
    dst_height: Height,
    manifest: Option<&pb::StateMetadata>,
) -> Result<(), std::io::Error> {
    let dst = dst_layout.manifest_file(dst_height);
    match manifest {
        Some(manifest) => std::fs::write(&dst, manifest.encode_to_vec()),
        None => match std::fs::remove_file(&dst) {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            result => result,
        },
    }
}

/// Writes `metadata` as the states metadata at `layout`, durably: into a
/// temporary file, synced and then renamed over it, with its directory synced.
fn write_metadata_proto(
    layout: &StateLayout,
    metadata: &pb::StatesMetadata,
) -> Result<(), std::io::Error> {
    use std::io::Write;

    let path = layout.states_metadata();
    let tmp = layout.tmp().join("states_metadata.pbuf");
    let mut file = std::fs::File::create(&tmp)?;
    file.write_all(&metadata.encode_to_vec())?;
    file.sync_all()?;
    std::fs::rename(&tmp, &path)?;
    std::fs::File::open(layout.raw_path())?.sync_all()
}

fn load_metadata_proto(path: &Path) -> Result<pb::StatesMetadata, std::io::Error> {
    if path.exists() {
        let mut file = std::fs::File::open(path)?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf)?;
        Ok(pb::StatesMetadata::decode(&buf[..]).unwrap_or_default())
    } else {
        Ok(pb::StatesMetadata::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_state_machine_tests::StateMachineBuilder;
    use tempfile::TempDir;

    #[test]
    fn copy_test() {
        let env = StateMachineBuilder::new().build();
        env.checkpointed_tick();
        env.state_manager.flush_tip_channel();

        let tmp_dir = TempDir::new().unwrap();
        let dst_layout = StateLayout::try_new(
            no_op_logger(),
            tmp_dir.path().to_path_buf(),
            &MetricsRegistry::new(),
        )
        .unwrap();

        assert!(dst_layout.verified_checkpoint_heights().unwrap().is_empty());

        do_copy_with_state_layouts(
            env.state_manager.state_layout(),
            &dst_layout,
            vec![(Height::new(1), Height::new(1))],
        )
        .unwrap();

        assert_eq!(
            dst_layout.verified_checkpoint_heights().unwrap(),
            vec![Height::new(1)]
        );
        assert!(dst_layout.manifest_file(Height::new(1)).exists());

        env.checkpointed_tick();
        env.checkpointed_tick();
        env.state_manager.flush_tip_channel();

        do_copy_with_state_layouts(
            env.state_manager.state_layout(),
            &dst_layout,
            vec![(Height::new(3), Height::new(3))],
        )
        .unwrap();

        assert_eq!(
            dst_layout.verified_checkpoint_heights().unwrap(),
            vec![Height::new(1), Height::new(3)]
        );
    }

    #[test]
    fn multiple_copy_test() {
        let env = StateMachineBuilder::new()
            .with_remove_old_states(false)
            .build();
        env.checkpointed_tick();
        env.checkpointed_tick();
        env.checkpointed_tick();
        env.state_manager.flush_tip_channel();

        let tmp_dir = TempDir::new().unwrap();
        let dst_layout = StateLayout::try_new(
            no_op_logger(),
            tmp_dir.path().to_path_buf(),
            &MetricsRegistry::new(),
        )
        .unwrap();

        assert!(dst_layout.verified_checkpoint_heights().unwrap().is_empty());

        do_copy_with_state_layouts(
            env.state_manager.state_layout(),
            &dst_layout,
            vec![
                (Height::new(1), Height::new(1)),
                (Height::new(3), Height::new(3)),
            ],
        )
        .unwrap();

        assert_eq!(
            dst_layout.verified_checkpoint_heights().unwrap(),
            vec![Height::new(1), Height::new(3)]
        );
        assert!(dst_layout.manifest_file(Height::new(1)).exists());
        assert!(dst_layout.manifest_file(Height::new(3)).exists());
    }

    #[test]
    fn rename_copy_test() {
        let env = StateMachineBuilder::new().build();
        env.checkpointed_tick();
        env.state_manager.flush_tip_channel();

        let tmp_dir = TempDir::new().unwrap();
        let dst_layout = StateLayout::try_new(
            no_op_logger(),
            tmp_dir.path().to_path_buf(),
            &MetricsRegistry::new(),
        )
        .unwrap();

        assert!(dst_layout.verified_checkpoint_heights().unwrap().is_empty());

        do_copy_with_state_layouts(
            env.state_manager.state_layout(),
            &dst_layout,
            vec![(Height::new(1), Height::new(4))],
        )
        .unwrap();

        assert_eq!(
            dst_layout.verified_checkpoint_heights().unwrap(),
            vec![Height::new(4)]
        );
        assert!(dst_layout.manifest_file(Height::new(4)).exists());
    }

    #[test]
    fn copy_takes_the_manifest_from_the_states_metadata_of_an_earlier_release() {
        let env = StateMachineBuilder::new().build();
        env.checkpointed_tick();
        env.state_manager.flush_tip_channel();
        // As left by an earlier release: the manifest in the states metadata
        // only.
        let src_layout = env.state_manager.state_layout();
        let manifest = std::fs::read(src_layout.manifest_file(Height::new(1))).unwrap();
        let mut states_metadata = pb::StatesMetadata::default();
        states_metadata
            .by_height
            .insert(1, pb::StateMetadata::decode(&manifest[..]).unwrap());
        std::fs::write(
            src_layout.states_metadata(),
            states_metadata.encode_to_vec(),
        )
        .unwrap();
        std::fs::remove_file(src_layout.manifest_file(Height::new(1))).unwrap();

        let tmp_dir = TempDir::new().unwrap();
        let dst_layout = StateLayout::try_new(
            no_op_logger(),
            tmp_dir.path().to_path_buf(),
            &MetricsRegistry::new(),
        )
        .unwrap();
        do_copy_with_state_layouts(
            src_layout,
            &dst_layout,
            vec![(Height::new(1), Height::new(2))],
        )
        .unwrap();

        assert_eq!(
            std::fs::read(dst_layout.manifest_file(Height::new(2))).unwrap(),
            manifest
        );
        assert!(!dst_layout.states_metadata().exists());
    }

    #[test]
    fn copy_updates_the_states_metadata_left_at_the_destination() {
        let env = StateMachineBuilder::new().build();
        env.checkpointed_tick();
        env.state_manager.flush_tip_channel();
        let src_layout = env.state_manager.state_layout();
        let manifest = pb::StateMetadata::decode(
            &std::fs::read(src_layout.manifest_file(Height::new(1))).unwrap()[..],
        )
        .unwrap();

        let tmp_dir = TempDir::new().unwrap();
        let dst_layout = StateLayout::try_new(
            no_op_logger(),
            tmp_dir.path().to_path_buf(),
            &MetricsRegistry::new(),
        )
        .unwrap();
        // As left by an earlier release, with an entry for another checkpoint
        // at height 4.
        let mut states_metadata = pb::StatesMetadata::default();
        states_metadata
            .by_height
            .insert(4, pb::StateMetadata { manifest: None });
        std::fs::write(
            dst_layout.states_metadata(),
            states_metadata.encode_to_vec(),
        )
        .unwrap();

        do_copy_with_state_layouts(
            src_layout,
            &dst_layout,
            vec![(Height::new(1), Height::new(4))],
        )
        .unwrap();

        let states_metadata = load_metadata_proto(&dst_layout.states_metadata()).unwrap();
        assert_eq!(states_metadata.by_height.get(&4), Some(&manifest));
    }

    #[test]
    fn copy_removes_a_stale_manifest_at_the_destination() {
        let env = StateMachineBuilder::new().build();
        env.checkpointed_tick();
        env.state_manager.flush_tip_channel();
        let src_layout = env.state_manager.state_layout();
        // A source checkpoint whose manifest was not persisted.
        std::fs::remove_file(src_layout.manifest_file(Height::new(1))).unwrap();

        let tmp_dir = TempDir::new().unwrap();
        let dst_layout = StateLayout::try_new(
            no_op_logger(),
            tmp_dir.path().to_path_buf(),
            &MetricsRegistry::new(),
        )
        .unwrap();
        std::fs::write(dst_layout.manifest_file(Height::new(1)), b"stale").unwrap();

        do_copy_with_state_layouts(
            src_layout,
            &dst_layout,
            vec![(Height::new(1), Height::new(1))],
        )
        .unwrap();

        assert!(!dst_layout.manifest_file(Height::new(1)).exists());
    }
}
