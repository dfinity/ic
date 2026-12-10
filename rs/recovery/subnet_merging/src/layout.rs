use crate::subnet_merging::TargetSubnet;

use ic_base_types::SubnetId;
use ic_protobuf::types::v1 as pb;
use ic_recovery::{
    CHECKPOINTS, IC_STATE, Recovery, STATES_METADATA,
    error::{RecoveryError, RecoveryResult},
    file_sync_helper::{create_dir, read_file, remove_dir, write_bytes, write_file},
};
use ic_state_layout::StateLayout;
use ic_types::Height;
use prost::Message;
use serde::{Deserialize, Serialize};
use slog::{Logger, warn};

use std::path::{Path, PathBuf};

/// The file in which the tool records a registry version at which the subnet
/// that is merged away is labeled "cooling down", i.e. the `V` of the merge
/// readiness condition, together with the id of that subnet.
const COOLING_DOWN_REGISTRY_VERSION_FILE: &str = "cooling_down_registry_version.json";

/// The file in which the tool records a registry version at which no canister
/// ID range is routed to the subnet that is merged away anymore, together with
/// the id of that subnet.
const MERGE_REGISTRY_VERSION_FILE: &str = "merge_registry_version.json";

/// The file in which the tool records the registry versions that the subnet
/// merging canister (`rs/subnet_merging_canister`) takes with the merge,
/// together with the id of the subnet that is merged away.
const SUBMIT_MERGE_REGISTRY_VERSIONS_FILE: &str = "submit_merge_registry_versions.json";

/// The directory, within a working directory, that mirrors the data directory
/// of a node.
const DATA: &str = "data";

/// The registry versions that `submit_merge` of the subnet merging canister
/// takes.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
pub(crate) struct SubmitMergeRegistryVersions {
    /// The registry version at which the destination subnet was recovered from
    /// the merged state, i.e. at which its `catch_up_package_contents` registry
    /// record was changed for the recovery.
    pub(crate) merged_registry_version: u64,
    /// The registry version at which the source subnet was deleted.
    pub(crate) source_deletion_registry_version: u64,
}

/// The contents of `SUBMIT_MERGE_REGISTRY_VERSIONS_FILE`.
#[derive(Debug, Deserialize, PartialEq, Serialize)]
struct RecordedSubmitMergeRegistryVersions {
    source_subnet_id: SubnetId,
    #[serde(flatten)]
    registry_versions: SubmitMergeRegistryVersions,
}

/// The contents of `COOLING_DOWN_REGISTRY_VERSION_FILE` and
/// `MERGE_REGISTRY_VERSION_FILE`.
#[derive(Debug, Deserialize, PartialEq, Serialize)]
struct RecordedRegistryVersion {
    source_subnet_id: SubnetId,
    registry_version: u64,
}

#[derive(Clone)]
/// Describes the layout of the working directory of subnet merging:
///
/// |-- root/
/// |  |-- ${source_subnet_id}.manifest
/// |  |-- ${destination_subnet_id}.manifest
/// |  |-- ${source_subnet_id}.pem
/// |  |-- ${destination_subnet_id}.pem
/// |  |-- cooling_down_registry_version.json
/// |  |-- expected_merged.manifest
/// |  |-- merge_registry_version.json
/// |  |-- merged.manifest
/// |  |-- nns.pem
/// |  |-- node_states_metadata_${source_subnet_id}.pbuf
/// |  |-- node_states_metadata_${destination_subnet_id}.pbuf
/// |  |-- submit_merge_registry_versions.json
/// |  |-- ${source_subnet_id}.pruned_state_tree.cbor
/// |  |-- ${destination_subnet_id}.pruned_state_tree.cbor
/// |  |-- halting_cup_${source_subnet_id}.pb
/// |  |-- halting_cup_${destination_subnet_id}.pb
/// |  |-- source_working_dir/           (the source subnet's)
/// |  |   |-- data/
/// |  |   |   |-- ic_state/states_metadata.pbuf
/// |  |   |   |-- ic_state/checkpoints/
/// |  |   |   |   |-- ${halting_height}/
/// |  |-- destination_working_dir/      (the destination subnet's)
/// |  |   |-- data/
/// |  |   |   |-- ic_state/states_metadata.pbuf
/// |  |   |   |-- ic_state/checkpoints/
/// |  |   |   |   |-- ${halting_height}/
/// |  |-- merged_working_dir/           (the merged state)
/// |  |   |-- data/
/// |  |   |   |-- ic_state/checkpoints/
/// |  |   |   |   |-- ${recovery_height}/
/// |  |   |-- upload/
/// |  |   |   |-- ic_state/         (a copy of the merged state)
/// |  |   |-- old_ic_state/         (the state a local upload found on the node)
pub(crate) struct Layout {
    root: PathBuf,
}

impl Layout {
    /// Creates the working directories of the two subnets being merged and of
    /// the merged state, and warns if one of the two subnets already holds
    /// checkpoints, e.g. from an earlier merge.
    pub(crate) fn new(recovery: &Recovery, logger: &Logger) -> RecoveryResult<Self> {
        let layout = Self {
            root: recovery.recovery_dir.clone(),
        };

        for target_subnet in [TargetSubnet::Source, TargetSubnet::Destination] {
            let checkpoints_dir = layout.checkpoints_dir(target_subnet);
            let has_checkpoints = std::fs::read_dir(&checkpoints_dir)
                .is_ok_and(|mut entries| entries.next().is_some());
            if has_checkpoints {
                warn!(
                    logger,
                    "{} already holds checkpoints. This is expected when resuming a merge, but \
                     otherwise they are likely left over from an earlier merge on this machine.",
                    checkpoints_dir.display(),
                );
            }

            create_dir(&layout.data_dir(target_subnet))?;
        }
        create_dir(&layout.merged_work_dir().join(DATA))?;

        Ok(layout)
    }

    pub(crate) fn nns_public_key_file(&self) -> PathBuf {
        self.root.join("nns.pem")
    }

    /// A layout rooted at `root`, none of whose directories are created.
    pub(crate) fn at(root: PathBuf) -> Self {
        Self { root }
    }

    /// The manifest of the merged state.
    pub(crate) fn merged_state_manifest_file(&self) -> PathBuf {
        self.root.join("merged.manifest")
    }

    /// The manifest the merged state is expected to have, derived from the
    /// manifests of the two downloaded states.
    pub(crate) fn expected_merged_state_manifest_file(&self) -> PathBuf {
        self.root.join("expected_merged.manifest")
    }

    pub(crate) fn actual_manifest_file(&self, subnet_id: SubnetId) -> PathBuf {
        self.root.join(format!("{subnet_id}.manifest"))
    }

    /// A copy of the `states_metadata.pbuf` of the node of `subnet_id`, taken
    /// while its replica may still be running, to check whether the replica
    /// has persisted the manifest of the checkpoint to download yet.
    pub(crate) fn node_states_metadata_file(&self, subnet_id: SubnetId) -> PathBuf {
        self.root
            .join(format!("node_states_metadata_{subnet_id}.pbuf"))
    }

    pub(crate) fn subnet_public_key_file(&self, subnet_id: SubnetId) -> PathBuf {
        self.root.join(format!("{subnet_id}.pem"))
    }

    pub(crate) fn pruned_state_tree_file(&self, subnet_id: SubnetId) -> PathBuf {
        self.root
            .join(format!("{subnet_id}.pruned_state_tree.cbor"))
    }

    pub(crate) fn work_dir(&self, target_subnet: TargetSubnet) -> PathBuf {
        match target_subnet {
            TargetSubnet::Source => self.root.join("source_working_dir"),
            TargetSubnet::Destination => self.root.join("destination_working_dir"),
        }
    }

    pub(crate) fn data_dir(&self, target_subnet: TargetSubnet) -> PathBuf {
        self.work_dir(target_subnet).join(DATA)
    }

    pub(crate) fn ic_state_dir(&self, target_subnet: TargetSubnet) -> PathBuf {
        self.data_dir(target_subnet).join(IC_STATE)
    }

    /// The downloaded `states_metadata.pbuf`, in which the state manager of
    /// the node persisted the manifests of its checkpoints.
    pub(crate) fn states_metadata_file(&self, target_subnet: TargetSubnet) -> PathBuf {
        self.ic_state_dir(target_subnet).join(STATES_METADATA)
    }

    pub(crate) fn checkpoints_dir(&self, target_subnet: TargetSubnet) -> PathBuf {
        self.ic_state_dir(target_subnet).join(CHECKPOINTS)
    }

    /// The downloaded checkpoint at `height`.
    pub(crate) fn checkpoint_dir(&self, target_subnet: TargetSubnet, height: Height) -> PathBuf {
        self.checkpoints_dir(target_subnet)
            .join(StateLayout::checkpoint_name(height))
    }

    /// The working directory of the merged state, which is assembled locally
    /// rather than downloaded from a subnet.
    pub(crate) fn merged_work_dir(&self) -> PathBuf {
        self.root.join("merged_working_dir")
    }

    /// The state directory of the merged state, i.e. what is uploaded to the
    /// destination subnet.
    pub(crate) fn merged_ic_state_dir(&self) -> PathBuf {
        self.merged_work_dir().join(DATA).join(IC_STATE)
    }

    /// A copy of the merged state, which the tool moves into place when it runs
    /// on the node of the destination subnet: unlike the merged state itself,
    /// the copy shares no files with the downloaded states.
    pub(crate) fn merged_ic_state_copy_dir(&self) -> PathBuf {
        self.merged_work_dir().join("upload").join(IC_STATE)
    }

    pub(crate) fn merged_checkpoints_dir(&self) -> PathBuf {
        self.merged_ic_state_dir().join(CHECKPOINTS)
    }

    /// The merged checkpoint at `height`.
    pub(crate) fn merged_checkpoint_dir(&self, height: Height) -> PathBuf {
        self.merged_checkpoints_dir()
            .join(StateLayout::checkpoint_name(height))
    }

    /// Removes everything in the checkpoints directory of `target_subnet`
    /// except the checkpoint at `height`.
    pub(crate) fn remove_checkpoints_except(
        &self,
        target_subnet: TargetSubnet,
        height: Height,
    ) -> RecoveryResult<()> {
        let checkpoints_dir = self.checkpoints_dir(target_subnet);
        let entries = match std::fs::read_dir(&checkpoints_dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(RecoveryError::file_error(&checkpoints_dir, err)),
        };
        let kept = StateLayout::checkpoint_name(height);
        for entry in entries {
            let path = entry
                .map_err(|err| RecoveryError::file_error(&checkpoints_dir, err))?
                .path();
            if path.file_name().is_some_and(|name| *name == *kept) {
                continue;
            }
            if path.is_dir() {
                remove_dir(&path)?;
            } else {
                std::fs::remove_file(&path).map_err(|err| RecoveryError::file_error(&path, err))?;
            }
        }
        Ok(())
    }

    /// A registry version at which the subnet that is merged away is labeled
    /// "cooling down", i.e. the `V` of the merge readiness condition.
    ///
    /// The version is recorded together with the id of the subnet, so that a
    /// run resumed with a different subnet to merge away does not evaluate the
    /// readiness condition against a version that says nothing about it.
    pub(crate) fn write_cooling_down_registry_version(
        &self,
        source_subnet_id: SubnetId,
        version: u64,
    ) -> RecoveryResult<()> {
        write_file(
            &self.root.join(COOLING_DOWN_REGISTRY_VERSION_FILE),
            encode_registry_version(source_subnet_id, version),
        )
    }

    /// Reads the registry version recorded for `source_subnet_id`, failing if
    /// it was recorded for a different subnet.
    pub(crate) fn read_cooling_down_registry_version(
        &self,
        source_subnet_id: SubnetId,
    ) -> RecoveryResult<u64> {
        read_registry_version(
            &self.root.join(COOLING_DOWN_REGISTRY_VERSION_FILE),
            source_subnet_id,
        )
    }

    /// A registry version at which no canister ID range is routed to the subnet
    /// that is merged away anymore, i.e. the one every other subnet has to have
    /// reached before that subnet may be deleted. Recorded together with the id
    /// of the subnet, like the one of
    /// [Self::write_cooling_down_registry_version].
    pub(crate) fn write_merge_registry_version(
        &self,
        source_subnet_id: SubnetId,
        version: u64,
    ) -> RecoveryResult<()> {
        write_file(
            &self.root.join(MERGE_REGISTRY_VERSION_FILE),
            encode_registry_version(source_subnet_id, version),
        )
    }

    /// Reads the registry version recorded by
    /// [Self::write_merge_registry_version] for `source_subnet_id`, failing if
    /// it was recorded for a different subnet.
    pub(crate) fn read_merge_registry_version(
        &self,
        source_subnet_id: SubnetId,
    ) -> RecoveryResult<u64> {
        read_registry_version(
            &self.root.join(MERGE_REGISTRY_VERSION_FILE),
            source_subnet_id,
        )
    }

    /// The file holding the registry versions that the subnet merging canister
    /// takes with the merge.
    pub(crate) fn submit_merge_registry_versions_file(&self) -> PathBuf {
        self.root.join(SUBMIT_MERGE_REGISTRY_VERSIONS_FILE)
    }

    /// Records the registry versions that the subnet merging canister takes
    /// with the merge, so that they do not have to be looked up to submit the
    /// merge. Recorded together with the id of the subnet that is merged away,
    /// like the one of [Self::write_cooling_down_registry_version].
    pub(crate) fn write_submit_merge_registry_versions(
        &self,
        source_subnet_id: SubnetId,
        registry_versions: SubmitMergeRegistryVersions,
    ) -> RecoveryResult<()> {
        write_file(
            &self.submit_merge_registry_versions_file(),
            serde_json::to_string_pretty(&RecordedSubmitMergeRegistryVersions {
                source_subnet_id,
                registry_versions,
            })
            .expect("Failed to serialize the registry versions"),
        )
    }

    /// Reads the registry versions recorded by
    /// [Self::write_submit_merge_registry_versions] for `source_subnet_id`,
    /// failing if they were recorded for a different subnet.
    pub(crate) fn read_submit_merge_registry_versions(
        &self,
        source_subnet_id: SubnetId,
    ) -> RecoveryResult<SubmitMergeRegistryVersions> {
        let path = self.submit_merge_registry_versions_file();
        let error = |err: String| {
            RecoveryError::UnexpectedError(format!(
                "Failed to read the registry versions at {}: {err}",
                path.display()
            ))
        };
        let recorded: RecordedSubmitMergeRegistryVersions =
            serde_json::from_str(&read_file(&path)?).map_err(|err| error(err.to_string()))?;
        if recorded.source_subnet_id != source_subnet_id {
            return Err(error(format!(
                "the registry versions were recorded for subnet {}, not for subnet \
                 {source_subnet_id}",
                recorded.source_subnet_id
            )));
        }
        Ok(recorded.registry_versions)
    }

    /// The file holding the CUP `subnet_id` halts at, as a
    /// `types.v1.CatchUpPackage` protobuf, i.e. in the format of the CUP file
    /// of a replica.
    pub(crate) fn halting_cup_file(&self, subnet_id: SubnetId) -> PathBuf {
        self.root.join(format!("halting_cup_{subnet_id}.pb"))
    }

    /// Records the CUP `subnet_id` halts at, as served by a node of the
    /// subnet, so that the state downloaded later can be validated against it
    /// without downloading the CUP again.
    pub(crate) fn write_halting_cup(
        &self,
        subnet_id: SubnetId,
        cup: &pb::CatchUpPackage,
    ) -> RecoveryResult<()> {
        write_bytes(&self.halting_cup_file(subnet_id), cup.encode_to_vec())
    }
}

fn read_registry_version(path: &Path, source_subnet_id: SubnetId) -> RecoveryResult<u64> {
    decode_registry_version(&read_file(path)?, source_subnet_id).map_err(|err| {
        RecoveryError::UnexpectedError(format!(
            "Failed to read the registry version at {}: {err}",
            path.display()
        ))
    })
}

fn encode_registry_version(source_subnet_id: SubnetId, version: u64) -> String {
    serde_json::to_string_pretty(&RecordedRegistryVersion {
        source_subnet_id,
        registry_version: version,
    })
    .expect("Failed to serialize the registry version")
}

fn decode_registry_version(contents: &str, source_subnet_id: SubnetId) -> Result<u64, String> {
    let recorded: RecordedRegistryVersion =
        serde_json::from_str(contents).map_err(|err| err.to_string())?;
    if recorded.source_subnet_id != source_subnet_id {
        return Err(format!(
            "the registry version was recorded for subnet {}, not for subnet {source_subnet_id}",
            recorded.source_subnet_id
        ));
    }
    Ok(recorded.registry_version)
}

#[cfg(test)]
mod tests {
    use super::*;

    use ic_base_types::PrincipalId;

    fn subnet_id(id: u64) -> SubnetId {
        SubnetId::from(PrincipalId::new_subnet_test_id(id))
    }

    #[test]
    fn registry_version_round_trips() {
        let contents = encode_registry_version(subnet_id(1), 42);
        assert_eq!(decode_registry_version(&contents, subnet_id(1)), Ok(42));
    }

    #[test]
    fn registry_version_of_another_subnet_is_rejected() {
        let contents = encode_registry_version(subnet_id(1), 42);
        let err = decode_registry_version(&contents, subnet_id(2)).unwrap_err();
        assert!(err.contains("not for subnet"), "{err}");
    }

    #[test]
    fn submit_merge_registry_versions_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let layout = Layout::at(dir.path().to_path_buf());
        let registry_versions = SubmitMergeRegistryVersions {
            merged_registry_version: 42,
            source_deletion_registry_version: 45,
        };
        assert!(
            layout
                .read_submit_merge_registry_versions(subnet_id(1))
                .is_err()
        );

        layout
            .write_submit_merge_registry_versions(subnet_id(1), registry_versions)
            .unwrap();

        assert_eq!(
            layout
                .read_submit_merge_registry_versions(subnet_id(1))
                .unwrap(),
            registry_versions
        );
        let err = layout
            .read_submit_merge_registry_versions(subnet_id(2))
            .unwrap_err()
            .to_string();
        assert!(err.contains("not for subnet"), "{err}");
    }

    #[test]
    fn halting_cup_round_trips() {
        let root =
            std::env::temp_dir().join(format!("subnet_merging_layout_test_{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let layout = Layout { root: root.clone() };
        let cup = pb::CatchUpPackage {
            content: vec![1, 2, 3],
            signature: vec![4, 5],
            signer: None,
        };

        layout.write_halting_cup(subnet_id(1), &cup).unwrap();

        assert_eq!(
            pb::CatchUpPackage::read_from_file(layout.halting_cup_file(subnet_id(1))).unwrap(),
            cup
        );
        assert!(pb::CatchUpPackage::read_from_file(layout.halting_cup_file(subnet_id(2))).is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_the_checkpoint_at_the_given_height_is_kept() {
        let root = std::env::temp_dir().join(format!(
            "subnet_merging_layout_checkpoints_test_{}",
            std::process::id()
        ));
        let layout = Layout { root: root.clone() };
        let target_subnet = TargetSubnet::Source;

        // Nothing to remove before the first download.
        layout
            .remove_checkpoints_except(target_subnet, Height::new(100))
            .unwrap();

        let kept = layout.checkpoint_dir(target_subnet, Height::new(100));
        let other = layout.checkpoint_dir(target_subnet, Height::new(200));
        let stray_file = layout.checkpoints_dir(target_subnet).join("stray");
        std::fs::create_dir_all(&kept).unwrap();
        std::fs::write(kept.join("partial"), b"").unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(&stray_file, b"").unwrap();

        layout
            .remove_checkpoints_except(target_subnet, Height::new(100))
            .unwrap();
        assert!(kept.join("partial").exists());
        assert!(!other.exists());
        assert!(!stray_file.exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn malformed_registry_version_is_rejected() {
        assert!(decode_registry_version("42", subnet_id(1)).is_err());
    }
}
