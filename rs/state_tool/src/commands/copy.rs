use ic_logger::no_op_logger;
use ic_metrics::MetricsRegistry;
use ic_state_layout::StateLayout;
use ic_types::Height;
use std::path::PathBuf;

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
/// The checkpoints' persisted manifests are copied too (see `StateLayout::manifest_file`).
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

        copy_manifest(src_layout, dst_layout, src_height, dst_height)
            .map_err(|e| format!("Failed to copy the manifest of checkpoint {src_height}: {e}"))?;
    }

    Ok(())
}

/// Copies the manifest persisted for the source checkpoint at `src_height` (see
/// `StateLayout::manifest_file`), if any, as that of the destination checkpoint
/// at `dst_height`. Without one, removes any manifest file at the destination,
/// which would be another checkpoint's.
fn copy_manifest(
    src_layout: &StateLayout,
    dst_layout: &StateLayout,
    src_height: Height,
    dst_height: Height,
) -> Result<(), std::io::Error> {
    let src = src_layout.manifest_file(src_height);
    let dst = dst_layout.manifest_file(dst_height);
    if src.exists() {
        return std::fs::copy(&src, &dst).map(|_| ());
    }
    match std::fs::remove_file(&dst) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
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
}
