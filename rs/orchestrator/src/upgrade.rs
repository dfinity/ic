use crate::{
    catch_up_package_provider::CatchUpPackageProvider,
    error::{OrchestratorError, OrchestratorResult},
    metrics::OrchestratorMetrics,
    orchestrator::SubnetAssignment,
    processes::MultipleProcessesManager,
    registry_helper::RegistryHelper,
};
use async_trait::async_trait;
use guest_upgrade_server::DiskEncryptionKeyExchangeServerAgent;
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, StatusCode, body::Bytes};
use hyper_rustls::HttpsConnectorBuilder;
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use ic_config::{Config, ConfigSource};
use ic_consensus_cup_utils::get_master_public_keys;
use ic_crypto_tls_interfaces::TlsConfig;
use ic_http_utils::file_downloader::FileDownloader;
use ic_image_upgrader::{
    ImageUpgrader, ManagebootRunner, UpgradeOutcome,
    error::{UpgradeError, UpgradeResult},
};
use ic_interfaces_registry::RegistryClient;
use ic_logger::{ReplicaLogger, error, info, warn};
use ic_protobuf::{proxy::try_from_option_field, types::v1 as pb};
use ic_registry_client_helpers::subnet::SubnetRegistry;
use ic_registry_local_store::{LocalStore, LocalStoreImpl};
use ic_registry_replicator::RegistryReplicator;
use ic_types::{
    NodeId, PlatformVersion, RegistryVersion, ReplicaVersion, SubnetId,
    consensus::{CatchUpPackage, HasHeight, upgrade::UpgradeStateResponse},
    crypto::threshold_sig::ni_dkg::{NiDkgId, NiDkgTargetSubnet},
};
use std::{
    collections::BTreeMap,
    ffi::{CString, OsString},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

const KEY_CHANGES_FILENAME: &str = "key_changed_metric.cbor";

/// How long to poll the local replica's `/_/upgrade_state` for a Phase 2 permit.
const UPGRADE_STATE_POLL_TIMEOUT: Duration = Duration::from_secs(10);

/// The systemd-sysext extension installed by `fast-upgrader.sh` during Phase 1.
/// Its presence on disk is the signal that Phase 1 completed (the overlay was
/// merged over the root filesystem). It survives the orchestrator restart that
/// Phase 1 triggers, so its presence — together with a prepared image — is how
/// the restarted orchestrator derives that it is in Phase 2.
const FAST_UPGRADE_OVERLAY_PATH: &str = "/var/lib/extensions/ic-upgrade.raw";

#[cfg(not(test))]
const TIMEOUT_IGNORE_UP_TO_DATE_REPLICATOR: Duration = Duration::from_secs(1800); // 30 minutes
// For ease of testing, we reduce this timeout in tests.
#[cfg(test)]
const TIMEOUT_IGNORE_UP_TO_DATE_REPLICATOR: Duration = Duration::from_secs(5);

#[must_use = "This may be a `Stop` variant, which should be handled"]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum OrchestratorControlFlow {
    /// The node is assigned to the subnet with the given subnet id.
    Assigned(SubnetId),
    /// The node is in the process of leaving subnet with the given id.
    Leaving(SubnetId),
    /// The node is unassigned.
    Unassigned,
    /// The node should stop the orchestrator.
    Stop,
}

/// Trait for the registry replicator used by the upgrade module.
#[async_trait]
#[cfg_attr(test, mockall::automock)]
pub trait RegistryReplicatorForUpgrade: Send + Sync {
    /// Stops polling and sets the local registry data to what is contained in the provided local store.
    async fn stop_polling_and_set_local_registry_data(&self, new_local_store: &dyn LocalStore);

    /// Returns true if the replicator has replicated all versions that were certified before the
    /// replicator was started.
    fn has_replicated_all_versions_certified_before_init(&self) -> bool;
}

#[async_trait]
impl RegistryReplicatorForUpgrade for RegistryReplicator {
    async fn stop_polling_and_set_local_registry_data(&self, new_local_store: &dyn LocalStore) {
        self.stop_polling_and_set_local_registry_data(new_local_store)
            .await
    }

    fn has_replicated_all_versions_certified_before_init(&self) -> bool {
        self.has_replicated_all_versions_certified_before_init()
    }
}

/// Provides function to continuously check the Registry to determine if this
/// node should upgrade to a new release package, and if so, downloads and
/// extracts this release package and exec's the orchestrator binary contained
/// within.
pub(crate) struct Upgrade {
    pub registry: Arc<RegistryHelper>,
    pub metrics: Arc<OrchestratorMetrics>,
    processes_manager: MultipleProcessesManager,
    manageboot_runner: Box<dyn ManagebootRunner>,
    cup_provider: CatchUpPackageProvider,
    subnet_assignment: Arc<RwLock<SubnetAssignment>>,
    platform_version: PlatformVersion,
    replica_config_file: PathBuf,
    pub image_path: PathBuf,
    registry_replicator: Arc<dyn RegistryReplicatorForUpgrade>,
    init_time: Instant,
    pub logger: ReplicaLogger,
    node_id: NodeId,
    disk_encryption_key_exchange_agent: Option<DiskEncryptionKeyExchangeServerAgent>,
    /// The replica version that is prepared by 'prepare_upgrade' to upgrade to.
    pub prepared_upgrade_version: Option<ReplicaVersion>,
    pub orchestrator_data_directory: PathBuf,
    /// TLS config used to talk to the local replica over HTTPS (e.g. when
    /// polling `/_/upgrade_state` for a Phase 2 permit).
    crypto_tls_config: Arc<dyn TlsConfig>,
}

impl Upgrade {
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn new(
        registry: Arc<RegistryHelper>,
        metrics: Arc<OrchestratorMetrics>,
        processes_manager: MultipleProcessesManager,
        manageboot_runner: Box<dyn ManagebootRunner>,
        cup_provider: CatchUpPackageProvider,
        subnet_assignment: Arc<RwLock<SubnetAssignment>>,
        platform_version: PlatformVersion,
        replica_config_file: PathBuf,
        node_id: NodeId,
        registry_replicator: Arc<dyn RegistryReplicatorForUpgrade>,
        release_content_dir: PathBuf,
        logger: ReplicaLogger,
        orchestrator_data_directory: PathBuf,
        disk_encryption_key_exchange_agent: Option<DiskEncryptionKeyExchangeServerAgent>,
        crypto_tls_config: Arc<dyn TlsConfig>,
    ) -> Self {
        let init_time = Instant::now();

        let mut value = Self {
            registry,
            metrics,
            processes_manager,
            manageboot_runner,
            cup_provider,
            subnet_assignment,
            node_id,
            platform_version,
            replica_config_file,
            image_path: release_content_dir.join("image.bin"),
            registry_replicator,
            init_time,
            logger: logger.clone(),
            prepared_upgrade_version: None,
            orchestrator_data_directory,
            disk_encryption_key_exchange_agent,
            crypto_tls_config,
        };
        // Restore the prepared version from disk so it survives an orchestrator
        // restart (Phase 1 of a fast upgrade restarts `ic-replica.service`).
        value.prepared_upgrade_version = match value.read_persisted_prepared_version() {
            Ok(v) => v,
            Err(e) => {
                warn!(logger, "Couldn't read persisted prepared version: {e}");
                None
            }
        };
        if let Err(e) = value.report_reboot_time() {
            warn!(logger, "Cannot report the reboot time: {}", e);
        }
        if let Err(e) = report_master_public_key_changed_metric(
            value.orchestrator_data_directory.join(KEY_CHANGES_FILENAME),
            &value.metrics,
        ) {
            warn!(
                logger,
                "Cannot report master public key changed metric: {}", e
            );
        }
        value.confirm_boot().await;
        value
    }

    fn report_reboot_time(&self) -> OrchestratorResult<()> {
        let elapsed_time = self.get_time_since_last_reboot_trigger()?;
        self.metrics
            .reboot_duration
            .set(elapsed_time.as_secs() as i64);
        Ok(())
    }

    /// This function is responsible for:
    /// 1. Determining whether we are assigned to a subnet or unassigned. The field
    ///    `self.subnet_assignment` is updated accordingly for other tasks of the orchestrator to
    ///    use.
    /// 2. Detecting if a recovery is taking place (i.e. there is a CUP in the registry with higher
    ///    height than any available).
    /// 3. Downloading and upgrading to a new replica version if necessary.
    /// 4. Launching the child processes if assigned to a subnet.
    /// 5. Stopping the child processes and removing the node state if leaving the subnet.
    pub(crate) async fn check(&mut self) -> OrchestratorResult<OrchestratorControlFlow> {
        let latest_registry_version = self.registry.get_latest_version();

        let maybe_local_cup_proto = self.cup_provider.get_local_cup_proto();
        let maybe_local_cup = maybe_local_cup_proto.as_ref().and_then(|proto| {
            CatchUpPackage::try_from(proto)
                .inspect_err(|err| {
                    error!(self.logger, "Failed to deserialize CatchUpPackage: {}", err);
                })
                .ok()
        });
        // Determine the subnet_id using the local CUP.
        let mut subnet_id = match (&maybe_local_cup, &maybe_local_cup_proto) {
            (Some(cup), _) => get_subnet_id(&self.registry, cup).map_err(|err| {
                OrchestratorError::UpgradeError(format!(
                    "Couldn't determine the subnet id: {err:?}"
                ))
            })?,
            (None, Some(proto)) => {
                // We found a local CUP proto that we can't deserialize. This may only happen
                // if this is the first CUP we are reading on a new replica version after an
                // upgrade. This means we have to be an assigned node, otherwise we would have
                // left the subnet and deleted the CUP before upgrading to this version.
                // The only way to leave this branch is via subnet recovery.
                self.metrics.critical_error_cup_deserialization_failed.inc();

                // Try to find the subnet ID by deserializing only the NiDkgId. If it fails
                // we will have to recover using failover nodes.
                let nidkg_id: NiDkgId = try_from_option_field(proto.signer.clone(), "NiDkgId")
                    .map_err(|err| {
                        OrchestratorError::UpgradeError(format!(
                            "Couldn't deserialize NiDkgId to determine the subnet id: {err:?}"
                        ))
                    })?;

                match nidkg_id.target_subnet {
                    NiDkgTargetSubnet::Local => nidkg_id.dealer_subnet,
                    NiDkgTargetSubnet::Remote(_) => {
                        // If this CUP was created by a remote subnet, then it is a
                        // genesis/recovery/post-split CUP.
                        // In all cases, we look up our subnet at the latest registry version.
                        // Doing so can have the following undesired effects:
                        //   - Leaving the subnet even though we were still part of the DKG
                        //   committee. As long as not too many nodes (including us) were swapped
                        //   out, there should still be some fault tolerance.
                        //   Moreover, requests involving Consensus (IDKG, HTTP outcalls, etc.) may
                        //   fail/timeout.
                        //   - We may have been assigned to a different subnet than the one that CUP
                        //   is for. In that case, we will potentially join the new subnet with a
                        //   different subnet's CUP. The other nodes will invalidate it and this
                        //   should not affect the new subnet's operation. At some point, it is
                        //   advisable to swap us out and we will become unassigned.
                        match self.registry.get_subnet_id(latest_registry_version) {
                            Ok(subnet_id) => subnet_id,
                            Err(OrchestratorError::NodeUnassignedError(_, _)) => {
                                // If the registry says that we are unassigned, this unassignment
                                // must have happened after the registry CUP triggering the upgrade.
                                // Otherwise we would have left the subnet before upgrading. This means
                                // we will trust the registry and go ahead with removing the node's state
                                // including the broken local CUP.

                                // Update the assignment first. If removing state below fails, we
                                // would not want to stay stuck at `Unknown` even though we know at
                                // this point that we are unassigned.
                                *self.subnet_assignment.write().unwrap() =
                                    SubnetAssignment::Unassigned;

                                self.remove_state().await.inspect_err(|_| {
                                    self.metrics.critical_error_state_removal_failed.inc();
                                })?;

                                return Ok(OrchestratorControlFlow::Unassigned);
                            }
                            Err(other) => return Err(other),
                        }
                    }
                }
            }
            (None, None) => {
                // If there is no local CUP, we check the registry for subnet assignment.
                match self.registry.get_subnet_id(latest_registry_version) {
                    Ok(subnet_id) => {
                        info!(self.logger, "Assignment to subnet {} detected", subnet_id);
                        subnet_id
                    }
                    Err(OrchestratorError::NodeUnassignedError(_, _)) => {
                        // At this point, we know we are unassigned. We return from the function
                        // here, after checking for an upgrade as an unassigned node.
                        *self.subnet_assignment.write().unwrap() = SubnetAssignment::Unassigned;

                        return self
                            .check_for_upgrade_as_unassigned(latest_registry_version)
                            .await;
                    }
                    Err(other) => return Err(other),
                }
            }
        };

        // When we arrived here, we are an assigned node.
        *self.subnet_assignment.write().unwrap() = SubnetAssignment::Assigned(subnet_id);

        // Always check if there is an ongoing NNS recovery on failover nodes. If we indeed are in
        // this scenario and everything succeeds, the process restarts and the below function will
        // not return.
        // We perform this check _before_ we fetch and persist the latest CUP, because if the latter
        // indeed triggers this scenario but the registry download fails, the next iteration of the
        // loop will fail to parse the CUP's subnet ID since that CUP corresponds to the new
        // registry. Instead, we persist the CUP only after we have successfully downloaded the
        // registry, just before we restart the process.
        self.download_registry_and_restart_if_nns_failover_nodes_recovery(
            subnet_id,
            latest_registry_version,
        )
        .await?;

        let old_subnet_id = subnet_id;

        // Get the latest available CUP from the disk, peers or registry and
        // persist it if necessary.
        let latest_cup = self
            .cup_provider
            .get_latest_cup(maybe_local_cup_proto, subnet_id, latest_registry_version)
            .await?;
        // Replace the subnet ID of the local CUP with the subnet ID of the latest CUP.
        // In the vast majority of cases, they will be identical. In case of a subnet split, this is
        // not necessarily the case, and we want the rest of this function to consider the new
        // subnet ID.
        subnet_id = get_subnet_id(&self.registry, &latest_cup).map_err(|err| {
            OrchestratorError::UpgradeError(format!(
                "Couldn't determine the subnet id of the latest CUP: {err:?}"
            ))
        })?;

        if subnet_id != old_subnet_id {
            info!(
                self.logger,
                "The latest CUP (registry version={}, height={}) is for a different subnet (subnet_id={}) \
                than the local CUP (subnet_id={}), indicating that this orchestrator has detected that it \
                was part of the destination nodes of a subnet split.",
                latest_cup.content.registry_version(),
                latest_cup.height(),
                subnet_id,
                old_subnet_id,
            );

            // Update the subnet assignment to the new subnet ID such that the value returned by
            // this function matches the `subnet_assignment`
            *self.subnet_assignment.write().unwrap() = SubnetAssignment::Assigned(subnet_id);
        }

        // If we replaced the previous local CUP, compare potential threshold master public keys with
        // the ones in the new CUP, to make sure they haven't changed. Raise an alert if they did.
        if let Some(old_cup) = maybe_local_cup
            && old_cup.height() < latest_cup.height()
        {
            compare_master_public_keys(
                &old_cup,
                &latest_cup,
                self.metrics.as_ref(),
                self.orchestrator_data_directory.join(KEY_CHANGES_FILENAME),
                &self.logger,
            );
        }

        if !latest_cup.is_signed() {
            info!(
                self.logger,
                "The latest CUP (registry version={}, height={}) is unsigned: \
                a subnet genesis/recovery is in progress",
                latest_cup.content.registry_version(),
                latest_cup.height(),
            );
        }

        // Now when we have the most recent CUP, we check if we're still assigned.
        // If not, go into unassigned state.
        let flow = match should_node_become_unassigned(
            self.registry.get_registry_client(),
            latest_registry_version,
            self.node_id,
            subnet_id,
            &latest_cup,
        ) {
            UnassignmentDecision::StayInSubnet => OrchestratorControlFlow::Assigned(subnet_id),
            UnassignmentDecision::Later => OrchestratorControlFlow::Leaving(subnet_id),
            UnassignmentDecision::Now => {
                // We are no longer part of the subnet.

                self.stop_children()?;

                self.remove_state().await.inspect_err(|_| {
                    self.metrics.critical_error_state_removal_failed.inc();
                })?;

                // Update the assignment last. If stopping children or removing state above failed,
                // let us keep our assignment to `Assigned` until we successfully performed the
                // steps above.
                *self.subnet_assignment.write().unwrap() = SubnetAssignment::Unassigned;

                return Ok(OrchestratorControlFlow::Unassigned);
            }
        };

        // If we arrived here, we have the newest CUP and we're still assigned.
        // Now we check if this CUP requires a new replica version.
        let cup_registry_version = latest_cup.content.registry_version();
        let new_replica_version = self
            .registry
            .get_replica_version(subnet_id, cup_registry_version)?;
        if new_replica_version != *self.replica_version() {
            // Skip the upgrade pre-checks (recalled versions, replicator
            // catch-up) when Phase 1 already ran: the overlay is present, meaning
            // the upgrade was already approved and executed. These gates are for
            // the *initial* upgrade decision, not for continuing an in-progress
            // fast upgrade to Phase 2 (permit-gated reboot). Without this skip,
            // the restarted orchestrator would block forever on the "registry
            // data not recent enough" delay before reaching the Phase 2 logic.
            let phase1_done = std::path::Path::new(FAST_UPGRADE_OVERLAY_PATH).exists();
            if !phase1_done {
                self.ensure_upgrade_should_be_executed(
                    subnet_id,
                    latest_registry_version,
                    &new_replica_version,
                )?;
            }

            info!(
                self.logger,
                "Starting version upgrade at CUP registry version {}: {} -> {}",
                cup_registry_version,
                self.replica_version(),
                new_replica_version
            );

            // execute_upgrade handles both phases: Phase 1 (prepare + fast
            // upgrade / fallback) and Phase 2 (overlay present → permit-gated
            // reboot). The outcome tells us how to drive the control loop.
            match self
                .execute_upgrade(&new_replica_version)
                .await
                .map_err(OrchestratorError::from)?
            {
                UpgradeOutcome::Rebooting => return Ok(OrchestratorControlFlow::Stop),
                UpgradeOutcome::FastUpgraded => {
                    // Phase 1 fast upgrade succeeded. The fast upgrader (started
                    // non-blocking) is restarting `ic-replica.service`, so SIGTERM
                    // is already in flight. Record the new replica version and
                    // return Assigned so the loop reaches its cancellation point
                    // and the orchestrator exits cleanly. On restart, the overlay
                    // presence drives Phase 2 inside execute_upgrade.
                    self.platform_version.replica_version = new_replica_version.clone();
                    return Ok(OrchestratorControlFlow::Assigned(subnet_id));
                }
                UpgradeOutcome::WaitingForPermit => {
                    // Phase 2 pending but no permit yet. We must still ensure the
                    // replica child is running (it serves the /_/upgrade_state
                    // endpoint we poll for permits), and it may not have been
                    // started yet after the Phase 1 restart.
                    self.ensure_children_are_running(
                        subnet_id,
                        &latest_cup,
                        latest_registry_version,
                    )?;
                    return Ok(OrchestratorControlFlow::Assigned(subnet_id));
                }
            }
        }

        // If we arrive here, we are on the newest replica version.
        // This will start new child processes if any of them is not running, or restart them if
        // needed.
        self.ensure_children_are_running(subnet_id, &latest_cup, latest_registry_version)?;

        // This will trigger an image download if one is already scheduled but we did
        // not arrive at the corresponding CUP yet.
        self.prepare_upgrade_if_scheduled(subnet_id, latest_registry_version)
            .await?;

        Ok(flow)
    }

    pub fn node_id(&self) -> NodeId {
        self.node_id
    }

    // Special case for when we are doing bootstrap subnet recovery for
    // nns and replacing the local registry store. Because we replace the
    // contents of the local registry store in the process of doing this, we
    // will not perpetually hit this case, and thus it is not important to
    // check the height.
    async fn download_registry_and_restart_if_nns_failover_nodes_recovery(
        &mut self,
        subnet_id: SubnetId,
        registry_version: RegistryVersion,
    ) -> OrchestratorResult<()> {
        let Some(registry_store_uri) = self
            .registry
            .get_registry_client()
            .get_cup_contents(subnet_id, registry_version)
            .ok()
            .and_then(|record| record.value)
            .and_then(|registry_contents| registry_contents.registry_store_uri)
        else {
            return Ok(());
        };

        let registry_cup_proto = self
            .registry
            .get_registry_cup(registry_version, subnet_id)
            .map(pb::CatchUpPackage::from)
            .map_err(|_| OrchestratorError::MakeRegistryCupError(subnet_id, registry_version))?;

        warn!(
            self.logger,
            "Downloading registry data from {} with hash {} for subnet recovery",
            registry_store_uri.uri,
            registry_store_uri.hash,
        );
        let downloader = FileDownloader::new(Some(self.logger.clone()));
        let local_store_location = tempfile::tempdir().map_err(|e| {
            OrchestratorError::IoError("Failed to create temporary directory".to_string(), e)
        })?;
        downloader
            .download_and_extract_tar(
                &registry_store_uri.uri,
                local_store_location.path(),
                Some(registry_store_uri.hash),
            )
            .await
            .map_err(OrchestratorError::FileDownloadError)?;

        self.cup_provider.persist_cup(&registry_cup_proto)?;

        if let Err(e) = self.stop_children() {
            // Even though we fail to stop child processes, we should still
            // replace the registry local store, so we simply issue a warning.
            warn!(self.logger, "Failed to stop children with error {:?}", e);
        }

        let new_local_store = LocalStoreImpl::new(local_store_location.path());
        self.registry_replicator
            .stop_polling_and_set_local_registry_data(&new_local_store)
            .await;

        // Restart the current process to pick up the new local store.
        // The call should not return. If it does, it is an error.
        Err(reexec_current_process(&self.logger))
    }

    async fn remove_state(&self) -> OrchestratorResult<()> {
        // Reset the key changed errors counter to not raise alerts in other subnets
        self.metrics.master_public_key_changed_errors.reset();
        let tmpdir = tempfile::Builder::new()
            .prefix("ic_config")
            .tempdir()
            .map_err(|err| {
                OrchestratorError::IoError("Couldn't create a temporary directory".into(), err)
            })?;
        let replica_config = Config::load_with_tmpdir(
            ConfigSource::File(self.replica_config_file.clone()),
            tmpdir.path().to_path_buf(),
        );
        remove_node_state(
            &replica_config,
            &self.cup_provider.get_cup_path(),
            &self.orchestrator_data_directory,
        )
        .map_err(OrchestratorError::UpgradeError)?;
        info!(self.logger, "Subnet state removed");

        let instant = Instant::now();
        sync_and_trim_fs(&self.logger)
            .await
            .map_err(OrchestratorError::UpgradeError)?;
        let elapsed = instant.elapsed().as_millis();
        self.metrics.fstrim_duration.set(elapsed as i64);
        self.metrics.fstrim_total.inc();
        info!(
            self.logger,
            "Filesystem synced and trimmed in {}ms", elapsed
        );

        Ok(())
    }

    // Checks if the subnet record for the given subnet_id contains a different
    // replica version. If it is the case, the image will be downloaded. This
    // allows us to decrease the upgrade downtime.
    async fn prepare_upgrade_if_scheduled(
        &mut self,
        subnet_id: SubnetId,
        registry_version: RegistryVersion,
    ) -> OrchestratorResult<()> {
        let expected_replica_version = self
            .registry
            .get_replica_version(subnet_id, registry_version)?;
        if expected_replica_version != *self.replica_version() {
            info!(
                self.logger,
                "Replica version upgrade detected at registry version {}: {} -> {}",
                registry_version,
                self.replica_version(),
                expected_replica_version
            );
            self.prepare_upgrade(&expected_replica_version).await?
        }
        Ok(())
    }

    async fn check_for_upgrade_as_unassigned(
        &mut self,
        registry_version: RegistryVersion,
    ) -> OrchestratorResult<OrchestratorControlFlow> {
        // If the node is a boundary node, we upgrade to that version, otherwise we upgrade to the unassigned version
        let replica_version = self
            .registry
            .get_api_boundary_node_version(self.node_id, registry_version)
            .or_else(|err| match err {
                OrchestratorError::ApiBoundaryNodeMissingError(_, _) => self
                    .registry
                    .get_unassigned_replica_version(registry_version),
                err => Err(err),
            })?;

        if *self.replica_version() == replica_version {
            return Ok(OrchestratorControlFlow::Unassigned);
        }

        info!(
            self.logger,
            "Replica upgrade on unassigned node detected: old version {}, new version {}",
            self.replica_version(),
            replica_version
        );

        // Unassigned nodes don't participate in subnet-coordinated Phase 2, so if
        // Phase 1 already ran (overlay present), just commit the reboot directly
        // instead of re-running the fast upgrade.
        if std::path::Path::new(FAST_UPGRADE_OVERLAY_PATH).exists() {
            info!(
                self.logger,
                "Phase 1 already done on unassigned node; committing reboot"
            );
            self.commit_upgrade_and_reboot().await?;
            return Ok(OrchestratorControlFlow::Stop);
        }

        match self
            .execute_upgrade(&replica_version)
            .await
            .map_err(OrchestratorError::from)?
        {
            UpgradeOutcome::Rebooting => Ok(OrchestratorControlFlow::Stop),
            UpgradeOutcome::FastUpgraded => {
                // The fast upgrader is restarting our service; record the new
                // version and stay unassigned. SIGTERM will exit this process.
                self.platform_version.replica_version = replica_version;
                Ok(OrchestratorControlFlow::Unassigned)
            }
            // Unreachable: the overlay pre-check above means Phase 2 (which is
            // the only source of WaitingForPermit) can't be entered here. If it
            // ever happens, reboot directly (unassigned nodes don't wait on
            // subnet permits).
            UpgradeOutcome::WaitingForPermit => Ok(OrchestratorControlFlow::Stop),
        }
    }

    /// Ensure that an upgrade to the given `new_replica_version` should be executed.
    /// Returns an error if the upgrade should be delayed or blocked, for example due to the new
    /// replica version being recalled.
    fn ensure_upgrade_should_be_executed(
        &self,
        subnet_id: SubnetId,
        latest_registry_version: RegistryVersion,
        new_replica_version: &ReplicaVersion,
    ) -> OrchestratorResult<()> {
        if subnet_id == self.registry.get_root_subnet_id(latest_registry_version)? {
            // Upgrades on the NNS subnet are never blocked or delayed.
            return Ok(());
        }

        // Until the replicator has caught up with the registry canister, we cannot be entirely sure
        // that the latest registry version that we have locally correctly reflects the recalled
        // replica versions. Thus, we delay the upgrade until then.
        // An exception is made after some time as a safeguard against staying stuck in this state
        // forever, for example if the NNS subnet is unreachable for an extended period of time.
        if !self
            .registry_replicator
            .has_replicated_all_versions_certified_before_init()
            && self.init_time.elapsed() < TIMEOUT_IGNORE_UP_TO_DATE_REPLICATOR
        {
            self.metrics
                .replica_version_upgrade_prevented
                .with_label_values(&[new_replica_version.as_ref(), "replicator_not_caught_up"])
                .inc();

            return Err(OrchestratorError::UpgradeError(format!(
                "Delaying upgrade to {} until registry data is recent enough. Latest registry version: {}",
                new_replica_version, latest_registry_version
            )));
        }

        let recalled_versions = self
            .registry
            .get_recalled_replica_versions(subnet_id, latest_registry_version)?;

        if recalled_versions.contains(new_replica_version) {
            // The new replica version has been recalled. Do not upgrade.
            self.metrics
                .replica_version_upgrade_prevented
                .with_label_values(&[new_replica_version.as_ref(), "version_recalled"])
                .inc();

            return Err(OrchestratorError::UpgradeError(format!(
                "Not upgrading to recalled replica version {} at registry version {}",
                new_replica_version, latest_registry_version
            )));
        }

        Ok(())
    }

    /// Stop all child processes, including the replica, and wait until they have exited.
    pub fn stop_children(&mut self) -> OrchestratorResult<()> {
        self.processes_manager.stop_all()
    }

    /// Start all child processes appropriate for this node, restarting them if needed.
    /// `cup` must be the latest CUP, i.e. the one persisted to disk.
    fn ensure_children_are_running(
        &mut self,
        subnet_id: SubnetId,
        cup: &CatchUpPackage,
        registry_version: RegistryVersion,
    ) -> OrchestratorResult<()> {
        self.processes_manager.start_all(
            self.platform_version.clone(),
            subnet_id,
            cup,
            registry_version,
        )
    }

    fn replica_version(&self) -> &ReplicaVersion {
        &self.platform_version.replica_version
    }

    // ── Phase 1: fast upgrade (bind-mount overlay + restart services) ──

    /// Try Phase 1 fast upgrade. Returns `Ok(true)` on success, `Ok(false)` if
    /// not eligible (no `overlay.img` in the upgrade image).
    ///
    /// Preparation (download + `manageboot.sh upgrade-install`) MUST be done by
    /// the caller ([`ImageUpgrader::execute_upgrade`]); this only checks for the
    /// extracted overlay and invokes the fast upgrader.
    ///
    /// The fast upgrader is started with `systemd-run --no-block` so that it
    /// returns immediately: `fast-upgrader.sh` ends by restarting
    /// `ic-replica.service`, which sends SIGTERM to *this* orchestrator process.
    /// If we blocked here (`--wait`) we would deadlock — the fast upgrader would
    /// be waiting inside `systemctl try-restart` for us to exit, while we'd be
    /// waiting for the fast upgrader to finish. With `--no-block` we return
    /// `Ok(true)` promptly, the upgrade loop reaches its cancellation point and
    /// the orchestrator exits cleanly; systemd then restarts it for Phase 2.
    ///
    /// TODO(phase1): add blocklist check (skip if target version previously failed).
    /// TODO(phase1): add rollback on failure (unmount + restart on old binary).
    async fn try_fast_upgrade(
        &mut self,
        version: &ReplicaVersion,
    ) -> Result<bool, Box<dyn std::error::Error + Send + Sync>> {
        // Check if overlay.img was extracted by `manageboot.sh upgrade-install`.
        let overlay_path = std::path::Path::new("/var/upgrades/overlay.img");

        if !overlay_path.exists() {
            info!(
                self.logger,
                "No overlay.img found at {}, skipping fast upgrade",
                overlay_path.display()
            );
            return Ok(false);
        }

        info!(
            self.logger,
            "Attempting fast upgrade to {} using {}",
            version,
            overlay_path.display()
        );

        // TODO(phase1): check overlay_metadata.json for compatibility.

        // Invoke the fast upgrader via the privileged wrapper (`sudo
        // run-fast-upgrader.sh`). The wrapper runs `systemd-run --no-block` as
        // root, which (a) bypasses polkit — the GuestOS has no polkit rules for
        // the non-root ic-replica user — and (b) starts the script as an
        // isolated transient unit so it survives the ic-replica.service cgroup
        // teardown it itself triggers. We wait only for the wrapper, not the
        // transient unit: `--no-block` makes the wrapper return immediately
        // after queuing the unit.
        let child = tokio::process::Command::new("sudo")
            .args([
                "--non-interactive",
                "/opt/ic/bin/run-fast-upgrader.sh",
                version.as_ref(),
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .spawn()?;

        let output = child.wait_with_output().await?;

        let stderr = String::from_utf8_lossy(&output.stderr);
        if !stderr.is_empty() {
            info!(self.logger, "run-fast-upgrader.sh stderr: {}", stderr);
        }

        Ok(output.status.success())
    }

    /// Commit the already-prepared GuestOS image to the alternative boot
    /// partition and trigger a reboot. Extracted from the trait default
    /// `execute_upgrade` so both the fast-upgrade fallback path and Phase 2 can
    /// reuse it without re-running preparation.
    ///
    /// Clears the prepared version (also deleting the persisted file), records
    /// the reboot time, removes the downloaded image, then runs
    /// `manageboot.sh guestos upgrade-commit`.
    async fn commit_upgrade_and_reboot(&mut self) -> UpgradeResult<()> {
        // If we ever retry this function, we re-do all steps.
        self.set_prepared_version(None);

        // Save the time of triggering the reboot if a path is provided.
        if let Err(e) = self.persist_time_of_triggering_reboot() {
            warn!(self.log(), "Cannot persist the time of reboot: {}", e);
        }

        // We could successfully unpack the file above, so we do not need the
        // image anymore.
        std::fs::remove_file(self.image_path())
            .map_err(|e| UpgradeError::IoError("Couldn't delete the image".to_string(), e))?;

        info!(self.log(), "Attempting to reboot");
        let args = ["guestos".as_ref(), "upgrade-commit".as_ref()];
        let out = self.manageboot_runner().run(&args).await.map_err(|e| {
            UpgradeError::IoError(
                format!("Failed to execute manageboot command with args {args:?}"),
                e,
            )
        })?;

        if !out.status.success() {
            warn!(self.log(), "upgrade-commit has failed: {:?}", out.status);
            return Err(UpgradeError::GenericError(
                "upgrade-commit failed".to_string(),
            ));
        }
        info!(self.log(), "Rebooting {:?}", out);
        Ok(())
    }

    // ── Phase 2: permit-gated reboot ──

    /// Poll the local replica's `/_/upgrade_state` endpoint over HTTPS (HTTP/2
    /// via ALPN, the same way the CUP endpoint is polled). During Phase 2, the
    /// block maker issues reboot permits into the replicated state; this endpoint
    /// exposes whether this node currently holds one. The endpoint returns CBOR,
    /// decoded here with `serde_cbor`.
    ///
    /// Returns `Ok(None)` if the endpoint is unreachable (e.g. the replica child
    /// isn't running yet) — the caller treats this as "no permit yet" and
    /// retries. A transient connection failure must NOT propagate as an error,
    /// because that would prevent `ensure_children_are_running` from being
    /// reached (it lives in the `WaitingForPermit` arm of `check()`).
    async fn poll_upgrade_state(&self) -> OrchestratorResult<Option<UpgradeStateResponse>> {
        let err = |msg: String| OrchestratorError::UpgradeError(msg);

        // Build the request URL from this node's registered HTTPS endpoint.
        let http = self
            .registry
            .get_node_record(self.node_id, self.registry.get_latest_version())?
            .and_then(|r| r.http)
            .ok_or_else(|| err(format!("No HTTP endpoint for node {:?}", self.node_id)))?;
        let mut uri = crate::utils::https_endpoint_to_url(&http).map_err(err)?;
        uri.path_segments_mut()
            .map_err(|()| err("URL cannot be a base".to_string()))?
            .push("_")
            .push("upgrade_state");
        let url = uri.to_string();

        // Build a one-shot hyper client with TLS (HTTP/2 negotiated via ALPN),
        // mirroring the CUP fetch path.
        let client_config = self
            .crypto_tls_config
            .client_config(self.node_id, self.registry.get_latest_version())
            .map_err(|e| err(format!("TLS client config for upgrade_state: {e:?}")))?;
        let https = HttpsConnectorBuilder::new()
            .with_tls_config(client_config)
            .https_only()
            .enable_all_versions()
            .build();
        let client = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(1)
            .build::<_, Full<Bytes>>(https);

        let request = Request::builder()
            .method(Method::GET)
            .uri(&url)
            .body(Full::new(Bytes::new()))
            .map_err(|e| err(format!("upgrade_state request build: {e:?}")))?;

        // Connection failures (refused, timeout) are expected while the replica
        // child is still starting up. Treat them as "no permit yet" rather than
        // propagating an error, so the upgrade loop reaches WaitingForPermit
        // (which starts the replica child) instead of failing the check.
        let response =
            match tokio::time::timeout(UPGRADE_STATE_POLL_TIMEOUT, client.request(request)).await {
                Ok(Ok(response)) => response,
                Ok(Err(e)) => {
                    info!(
                        self.logger,
                        "Phase 2: upgrade_state poll failed (will retry): {e}"
                    );
                    return Ok(None);
                }
                Err(_) => {
                    info!(
                        self.logger,
                        "Phase 2: upgrade_state poll timed out (will retry)"
                    );
                    return Ok(None);
                }
            };

        if response.status() != StatusCode::OK {
            info!(
                self.logger,
                "Phase 2: upgrade_state returned HTTP {} (will retry)",
                response.status()
            );
            return Ok(None);
        }

        let bytes = response
            .into_body()
            .collect()
            .await
            .map_err(|e| err(format!("upgrade_state read failed: {e}")))?
            .to_bytes();

        match serde_cbor::from_slice::<UpgradeStateResponse>(&bytes) {
            Ok(decoded) => Ok(Some(decoded)),
            Err(e) => {
                info!(
                    self.logger,
                    "Phase 2: upgrade_state CBOR decode failed (will retry): {e}"
                );
                Ok(None)
            }
        }
    }
}

#[async_trait]
impl ImageUpgrader<ReplicaVersion> for Upgrade {
    type UpgradeType = OrchestratorControlFlow;

    fn get_prepared_version(&self) -> Option<&ReplicaVersion> {
        self.prepared_upgrade_version.as_ref()
    }

    fn set_prepared_version(&mut self, version: Option<ReplicaVersion>) {
        match &version {
            Some(v) => {
                if let Err(e) = self.persist_prepared_version(v) {
                    warn!(self.logger, "Couldn't persist prepared version {v:?}: {e}");
                }
            }
            None => self.clear_persisted_prepared_version(),
        }
        self.prepared_upgrade_version = version
    }

    fn image_path(&self) -> &PathBuf {
        &self.image_path
    }

    fn data_dir(&self) -> Option<&PathBuf> {
        Some(&self.orchestrator_data_directory)
    }

    /// The single entry point for a GuestOS upgrade, handling both phases.
    ///
    /// **Phase 2** (Phase 1 already ran — detected by the overlay being present):
    /// poll for a reboot permit. If held, commit the prepared GuestOS image and
    /// reboot. If not, return [`UpgradeOutcome::WaitingForPermit`] so the caller
    /// keeps serving traffic and retries.
    ///
    /// **Phase 1** (overlay absent): prepare the image (download +
    /// `manageboot.sh upgrade-install`, which also extracts `overlay.img`), then
    /// attempt the fast upgrade via `fast-upgrader.sh`. On success the replica
    /// binaries are swapped in-place and IC services are restarted; the
    /// orchestrator returns [`UpgradeOutcome::FastUpgraded`] and is then
    /// SIGTERM'd and restarted by systemd. On `Ok(false)` (no overlay) or error,
    /// fall back to a regular GuestOS reboot.
    async fn execute_upgrade(&mut self, version: &ReplicaVersion) -> UpgradeResult<UpgradeOutcome> {
        // Phase 2: the overlay applied by Phase 1 is present (it survives the
        // orchestrator restart that Phase 1 triggers). Wait for a permit before
        // committing the reboot; the subnet limits concurrent reboots to ≤ f.
        if std::path::Path::new(FAST_UPGRADE_OVERLAY_PATH).exists() {
            info!(
                self.logger,
                "Phase 2: overlay present, checking for reboot permit"
            );
            let permit_state = self.poll_upgrade_state().await?;
            return match permit_state {
                Some(resp) if resp.has_permit => {
                    info!(
                        self.logger,
                        "Phase 2: permit received; committing GuestOS reboot",
                    );
                    self.commit_upgrade_and_reboot().await?;
                    Ok(UpgradeOutcome::Rebooting)
                }
                _ => {
                    // No permit yet (or endpoint unavailable). Keep serving
                    // traffic on the V2 replica binary / V1 GuestOS.
                    info!(
                        self.logger,
                        "Phase 2: no permit yet (response: {:?}); keeping V2 replica on V1 GuestOS",
                        permit_state
                    );
                    Ok(UpgradeOutcome::WaitingForPermit)
                }
            };
        }

        // Phase 1: prepare is idempotent (a no-op if already prepared, e.g. the
        // image was pre-downloaded). Preparation is persisted so it survives the
        // orchestrator restart that a successful fast upgrade triggers.
        self.prepare_upgrade(version).await?;

        match self.try_fast_upgrade(version).await {
            Ok(true) => {
                info!(self.logger, "Phase 1 fast upgrade to {version} succeeded");
                Ok(UpgradeOutcome::FastUpgraded)
            }
            Ok(false) => {
                info!(
                    self.logger,
                    "Fast upgrade to {version} not eligible; falling back to GuestOS reboot"
                );
                self.commit_upgrade_and_reboot().await?;
                Ok(UpgradeOutcome::Rebooting)
            }
            Err(error) => {
                warn!(
                    self.logger,
                    "Fast upgrade to {version} failed ({error:?}); falling back to GuestOS reboot"
                );
                self.commit_upgrade_and_reboot().await?;
                Ok(UpgradeOutcome::Rebooting)
            }
        }
    }

    fn manageboot_runner(&self) -> &dyn ManagebootRunner {
        self.manageboot_runner.as_ref()
    }

    fn get_release_package_urls_and_hash(
        &self,
        version: &ReplicaVersion,
    ) -> UpgradeResult<(Vec<String>, String)> {
        let record = self
            .registry
            .get_replica_version_record(version.clone(), self.registry.get_latest_version())
            .map_err(UpgradeError::from)?;

        Ok((
            record.release_package_urls,
            record.release_package_sha256_hex,
        ))
    }

    async fn maybe_exchange_disk_encryption_key(
        &mut self,
        version: &ReplicaVersion,
    ) -> UpgradeResult<()> {
        if let Some(agent) = &self.disk_encryption_key_exchange_agent {
            agent
                .exchange_keys(version)
                .await
                .map_err(|e| UpgradeError::DiskEncryptionKeyExchangeError(e.to_string()))
        } else {
            Ok(())
        }
    }

    fn log(&self) -> &ReplicaLogger {
        &self.logger
    }

    fn get_load_balance_number(&self) -> usize {
        // XOR all the u8 in node_id:
        let principal = self.node_id.get().0;
        principal.as_slice().iter().fold(0, |acc, x| acc ^ x) as usize
    }

    async fn check_for_upgrade(&mut self) -> UpgradeResult<OrchestratorControlFlow> {
        self.check().await.map_err(UpgradeError::from)
    }
}

/// Returns the subnet id for the given CUP.
fn get_subnet_id(registry: &RegistryHelper, cup: &CatchUpPackage) -> Result<SubnetId, String> {
    let dkg_summary = &cup
        .content
        .block
        .get_value()
        .payload
        .as_ref()
        .as_summary()
        .dkg;
    // Note that although sometimes CUPs have no signatures (e.g. genesis and
    // recovery CUPs) they always have the signer id (the DKG id), which is taken
    // from the high-threshold transcript when we build a genesis/recovery CUP.
    let dkg_id = &cup.signature.signer;
    // If the DKG key material was signed by the subnet itself — use it, if not, get
    // the subnet id from the registry.
    match dkg_id.target_subnet {
        NiDkgTargetSubnet::Local => Ok(dkg_id.dealer_subnet),
        // If we hit this case, then the local CUP is a genesis, recovery, or post-split CUP of an
        // application subnet or of the NNS subnet recovered on failover nodes. We cannot derive
        // the subnet id from it, so we use the registry version of that CUP and the node id of one
        // of the high-threshold committee members, to find out to which subnet this node belongs
        // to.
        NiDkgTargetSubnet::Remote(_) => {
            let node_id = dkg_summary
                .current_transcripts()
                .values()
                .next()
                .ok_or("No current transcript found")?
                .committee
                .get()
                .iter()
                .next()
                .ok_or("No nodes in current transcript committee found")?;
            match registry.get_subnet_id_from_node_id(*node_id, dkg_summary.registry_version) {
                Ok(Some(subnet_id)) => Ok(subnet_id),
                other => Err(format!(
                    "Couldn't get the subnet id from the registry for node {:?} at registry version {}: {:?}",
                    node_id, dkg_summary.registry_version, other
                )),
            }
        }
    }
}

/// Represents the unassignment decision that the node should take.
#[derive(PartialEq, Eq, Debug)]
enum UnassignmentDecision {
    /// Unassign right now.
    ///
    /// This means that the node is no longer participating in consensus
    /// and can be deemed as unassigned as of now.
    Now,
    /// Unassign later.
    ///
    /// This means that the node is still pariticpating in consensus and
    /// it was only requested for the node to be unassigned in the
    /// registry. Here, the node is still participating in the subnet.
    Later,
    /// Stay in subnet.
    ///
    /// This means that the node is participating in consensus and
    /// there are no requests for this node to leave.
    StayInSubnet,
}

/// Checks if the node still belongs to the subnet it was assigned the last time.
/// We decide this by checking the subnet membership starting from the oldest
/// relevant version of the local CUP and ending with the latest registry
/// version.
fn should_node_become_unassigned(
    registry: &dyn RegistryClient,
    latest_registry_version: RegistryVersion,
    node_id: NodeId,
    subnet_id: SubnetId,
    cup: &CatchUpPackage,
) -> UnassignmentDecision {
    let oldest_relevant_version = cup.get_oldest_registry_version_in_use().get();
    let latest_registry_version = latest_registry_version.get();
    // Make sure that if the latest registry version is for some reason violating
    // the assumption that it's higher/equal than any other version used in the
    // system, we still do not remove the subnet state by a mistake.
    if latest_registry_version < oldest_relevant_version {
        return UnassignmentDecision::StayInSubnet;
    }

    if let Ok(true) =
        registry.is_subnet_deleted(subnet_id, RegistryVersion::from(latest_registry_version))
    {
        return UnassignmentDecision::Now;
    }

    // If the node is at the latest registry version in a subnet it shouldn't be unassigned.
    if node_is_in_subnet_at_version(registry, node_id, subnet_id, latest_registry_version) {
        return UnassignmentDecision::StayInSubnet;
    }

    for version in oldest_relevant_version..latest_registry_version {
        if node_is_in_subnet_at_version(registry, node_id, subnet_id, version) {
            return UnassignmentDecision::Later;
        }
    }

    UnassignmentDecision::Now
}

/// Checks if the given node belongs to the given subnet at the given registry version, by looking
/// at the corresponding subnet record's membership in the registry.
/// If the record is missing, or there is any error (like a corrupted local store), then this
/// function returns true, to avoid removing the subnet state by mistake, as a conservative
/// approach. This function thus assumes that the caller has verified that the subnet ID exists.
///
/// Shortcuts to `false` if the subnet was explicitly deleted.
fn node_is_in_subnet_at_version(
    registry: &dyn RegistryClient,
    node_id: NodeId,
    subnet_id: SubnetId,
    version: u64,
) -> bool {
    if let Ok(true) = registry.is_subnet_deleted(subnet_id, RegistryVersion::from(version)) {
        return false;
    }
    registry
        .get_node_ids_on_subnet(subnet_id, RegistryVersion::from(version))
        .map(|maybe_members| {
            maybe_members
                .map(|members| members.iter().any(|id| id == &node_id))
                .unwrap_or(true)
        })
        .unwrap_or(true)
}

/// Call `sync` and `fstrim` on the data partition
async fn sync_and_trim_fs(logger: &ReplicaLogger) -> Result<(), String> {
    let mut fstrim_script = tokio::process::Command::new("/opt/ic/bin/sync_fstrim.sh");
    info!(logger, "Running command '{:?}'...", fstrim_script);
    match fstrim_script.status().await {
        Ok(status) => {
            if status.success() {
                Ok(())
            } else {
                Err(format!(
                    "Failed to run command '{fstrim_script:?}', return value: {status}"
                ))
            }
        }
        Err(err) => Err(format!(
            "Failed to run command '{fstrim_script:?}', error: {err}"
        )),
    }
}

/// Deletes everything inside `dir` except entries for which `except` returns true.
/// The directory itself is kept.
fn remove_dir_contents_except(
    dir: &Path,
    mut except: impl FnMut(&Path) -> bool,
) -> Result<(), String> {
    for entry in std::fs::read_dir(dir)
        .map_err(|err| format!("Couldn't read the directory {dir:?}: {err:?}"))?
    {
        let entry = entry.map_err(|err| format!("Couldn't read an entry of {dir:?}: {err:?}"))?;
        let path = entry.path();
        if except(&path) {
            continue;
        }
        let file_type = entry
            .file_type()
            .map_err(|err| format!("Couldn't get the file type of {path:?}: {err:?}"))?;
        if file_type.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        }
        .map_err(|err| format!("Couldn't delete {path:?}: {err:?}"))?;
    }
    Ok(())
}

/// Deletes everything inside `dir`.
/// The directory itself is kept.
fn remove_dir_contents(dir: &Path) -> Result<(), String> {
    remove_dir_contents_except(dir, |_| false)
}

/// Deletes the subnet state consisting of the consensus pool, execution state,
/// the local CUP and the persisted error metric of threshold key changes.
fn remove_node_state(
    config: &Config,
    cup_path: &Path,
    orchestrator_data_directory: &Path,
) -> Result<(), String> {
    let consensus_pool_path = &config.artifact_pool.consensus_pool_path;
    // Do not call `remove_dir_all(consensus_pool_path)` to stay idempotent: in case a previous
    // iteration of the loop managed to delete the consensus pool but not the state,
    // `remove_dir_all` would attempt to delete a directory that does not exist and return an error.
    // Instead, we delete the *contents* of the directory.
    remove_dir_contents(consensus_pool_path)?;

    let state_path = config.state_manager.state_root();
    let page_deltas = state_path.join(config.state_manager.page_deltas_dirname());
    // Do not call `remove_dir_all(state_path)` for the same reason.
    // Do not call `remove_dir_contents(state_path)` either, because deleting the `page_deltas`
    // directory results in a SELinux issue: upon deletion of a directory/file, its SELinux class is
    // not persisted if it's recreated. Upon re-creation, the SELinux rights of the creator are
    // applied, not the "old" ones. Deleting the page_deltas directory would thus remove the sandbox
    // capacity to do IO in the page delta files.
    remove_dir_contents_except(&state_path, |path| path == page_deltas)?;
    remove_dir_contents(&page_deltas)?;

    std::fs::remove_file(cup_path)
        .map_err(|err| format!("Couldn't delete the CUP at {cup_path:?}: {err:?}"))?;

    let key_changed_metric = orchestrator_data_directory.join(KEY_CHANGES_FILENAME);
    if key_changed_metric.try_exists().map_err(|err| {
        format!("Failed to check if {key_changed_metric:?} exists, because {err:?}")
    })? {
        std::fs::remove_file(&key_changed_metric).map_err(|err| {
            format!("Couldn't delete the key changes metric at {key_changed_metric:?}: {err:?}")
        })?;
    }

    Ok(())
}

/// Re-execute the current process, exactly as it was originally called.
///
/// On success this function never returns, as the current process image is
/// replaced. It only returns if `execvp` fails.
fn reexec_current_process(logger: &ReplicaLogger) -> OrchestratorError {
    let args: Vec<OsString> = std::env::args_os().collect();
    info!(
        logger,
        "Restarting the current process with the same arguments it was originally executed with: {:?}",
        &args[..]
    );
    let program = PathBuf::from(&args[0]);
    let argv: Vec<CString> = match args
        .iter()
        .map(|arg| CString::new(arg.as_bytes()))
        .collect::<Result<_, _>>()
    {
        Ok(argv) => argv,
        Err(err) => return OrchestratorError::ExecError(program, err.into()),
    };
    // `execvp` looks the program up in `PATH` like the shell does, which
    // matches how the process was originally started. It only returns on
    // failure.
    let err = match nix::unistd::execvp(&argv[0], &argv) {
        Ok(never) => match never {},
        Err(errno) => errno,
    };
    OrchestratorError::ExecError(program, err.into())
}

/// Get threshold master public keys of both CUPs and make sure previous keys weren't changed
/// or deleted. Raise an alert if they were.
fn compare_master_public_keys(
    old_cup: &CatchUpPackage,
    new_cup: &CatchUpPackage,
    metrics: &OrchestratorMetrics,
    path: PathBuf,
    log: &ReplicaLogger,
) {
    let old_public_keys = get_master_public_keys(old_cup, log);
    if old_public_keys.is_empty() {
        return;
    }

    let new_public_keys = get_master_public_keys(new_cup, log);
    let mut changes = BTreeMap::new();

    for (key_id, old_public_key) in old_public_keys {
        let key_id_label = key_id.to_string();

        // Get the metric here already, which will initialize it with zero
        // even if keys haven't changed.
        let metric = metrics
            .master_public_key_changed_errors
            .get_metric_with_label_values(&[&key_id_label])
            .expect("Failed to get master public key changed metric");

        if let Some(new_public_key) = new_public_keys.get(&key_id) {
            if old_public_key != *new_public_key {
                error!(
                    log,
                    "Threshold master public key for {} has changed! Old: {:?}, New: {:?}",
                    key_id,
                    old_public_key,
                    new_public_key,
                );
                metric.inc();
                changes.insert(key_id_label.clone(), metric.get());
            }
        } else {
            error!(
                log,
                "Threshold master public key for {} has been deleted!", key_id,
            );
            metric.inc();
            changes.insert(key_id_label, metric.get());
        }
    }

    // We persist the latest value of the changed metrics, such that we can re-apply them
    // after the restart. As any increase in the value is enough to trigger the alert, it
    // is fine to reset the metric of keys that haven't changed.
    if let Err(e) = persist_master_public_key_changed_metric(path, changes) {
        warn!(
            log,
            "Failed to persist master public key changed metric: {}", e
        )
    }
}

/// Persist the given map of master public key changed metrics in `path`.
fn persist_master_public_key_changed_metric(
    path: PathBuf,
    changes: BTreeMap<String, u64>,
) -> OrchestratorResult<()> {
    let file = std::fs::File::create(path).map_err(OrchestratorError::key_monitoring_error)?;
    serde_cbor_2::to_writer(file, &changes).map_err(OrchestratorError::key_monitoring_error)
}

/// Increment the `master_public_key_changed_errors` metric by the values persisted in the given file.
fn report_master_public_key_changed_metric(
    path: PathBuf,
    metrics: &OrchestratorMetrics,
) -> OrchestratorResult<()> {
    // If the file doesn't exist then there is nothing to report.
    if !path
        .try_exists()
        .map_err(OrchestratorError::key_monitoring_error)?
    {
        return Ok(());
    }
    let file = std::fs::File::open(path).map_err(OrchestratorError::key_monitoring_error)?;
    let key_changes: BTreeMap<String, u64> =
        serde_cbor_2::from_reader(file).map_err(OrchestratorError::key_monitoring_error)?;

    for (key, count) in key_changes {
        metrics
            .master_public_key_changed_errors
            .with_label_values(&[&key])
            .inc_by(count);
    }

    Ok(())
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
mod tests {
    use crate::catch_up_package_provider::LocalCUPReader;
    use crate::catch_up_package_provider::tests::{
        DESTINATION_SUBNET_ID, SOURCE_SUBNET_ID, SPLIT_REGISTRY_VERSION,
        SubnetAwareThresholdSigVerifier, add_subnet_splitting_record, make_post_split_cup,
        make_pre_split_source_cup, make_splitting_cup_for_test, mock_tls_config,
        node_record_serving, start_cup_server,
    };
    use crate::cloud_engine::config::EngineConfig;
    use crate::process_manager::{Process, ProcessRunner, fake::FakeProcessRunner};
    use crate::processes::{
        IcGatewayProcess, IcGatewayProcessConfig, ProcessManager, ReplicaArgs, ReplicaProcess,
        ReplicaProcessConfig,
    };

    use super::*;
    use assert_matches::assert_matches;
    use ic_crypto_test_utils_canister_threshold_sigs::{
        CanisterThresholdSigTestEnvironment, IDkgParticipants, generate_key_transcript,
    };
    use ic_crypto_test_utils_crypto_returning_ok::CryptoReturningOk;
    use ic_crypto_test_utils_ni_dkg::{
        NiDkgTestEnvironment, RandomNiDkgConfig, dummy_transcript_for_tests_with_params,
        run_ni_dkg_and_create_single_transcript,
    };
    use ic_crypto_test_utils_reproducible_rng::{ReproducibleRng, reproducible_rng};
    use ic_interfaces_registry::{
        RegistryClientVersionedResult, RegistryDataProvider, RegistryVersionedRecord,
    };
    use ic_management_canister_types_private::{
        EcdsaCurve, EcdsaKeyId, MasterPublicKeyId, SchnorrAlgorithm, SchnorrKeyId, VetKdCurve,
        VetKdKeyId,
    };
    use ic_metrics::MetricsRegistry;
    use ic_protobuf::log::log_entry::v1::LogEntry;
    use ic_protobuf::registry::subnet::v1::GenesisArgs;
    use ic_protobuf::registry::subnet::v1::{
        CatchUpPackageContents, InitialNiDkgTranscriptRecord, RecoveryArgs,
        catch_up_package_contents::CupType,
    };
    use ic_protobuf::registry::unassigned_nodes_config::v1::UnassignedNodesConfigRecord;
    use ic_protobuf::registry::{
        replica_version::v1::ReplicaVersionRecord,
        subnet::v1::{SubnetRecord, SubnetType},
    };
    use ic_protobuf::types::v1 as pb;
    use ic_registry_client_fake::FakeRegistryClient;
    use ic_registry_keys::{
        ROOT_SUBNET_ID_KEY, make_catch_up_package_contents_key, make_node_record_key,
        make_replica_version_key, make_subnet_record_key, make_unassigned_nodes_config_record_key,
    };
    use ic_registry_proto_data_provider::ProtoRegistryDataProvider;
    use ic_test_utilities_consensus::fake::{Fake, FakeContent};
    use ic_test_utilities_in_memory_logger::InMemoryReplicaLogger;
    use ic_test_utilities_in_memory_logger::assertions::LogEntriesAssert;
    use ic_test_utilities_logger::with_test_replica_logger;
    use ic_test_utilities_registry::{SubnetRecordBuilder, add_subnet_list_record};
    use ic_test_utilities_types::ids::{
        NODE_1, NODE_2, SUBNET_1, SUBNET_42, node_test_id, subnet_test_id,
    };
    use ic_types::crypto::threshold_sig::ni_dkg::NiDkgTargetId;
    use ic_types::{
        Height, PrincipalId, Time,
        batch::ValidationContext,
        consensus::{
            Block, BlockPayload, CatchUpContent, HashedBlock, HashedRandomBeacon, Payload,
            RandomBeacon, RandomBeaconContent, Rank, SummaryPayload,
            dkg::{DkgSummary, PostSplitArgs, SubnetSplittingStatus},
            idkg::{self, MasterKeyTranscript, TranscriptAttributes},
        },
        crypto::{
            AlgorithmId, CryptoHash, CryptoHashOf,
            canister_threshold_sig::idkg::IDkgTranscript,
            threshold_sig::ni_dkg::{NiDkgMasterPublicKeyId, NiDkgTag, NiDkgTranscript},
        },
        registry::RegistryClientError,
        time::UNIX_EPOCH,
    };
    use mockall::mock;
    use prost::Message;
    use rand::Rng;
    use rstest::rstest;
    use slog::Level;
    use std::str::FromStr;
    use std::{
        collections::{BTreeMap, BTreeSet},
        ffi::OsStr,
        net::SocketAddr,
        path::Path,
        process::Output,
    };
    use tempfile::{TempDir, tempdir};

    impl Upgrade {
        pub fn subnet_assignment(&self) -> SubnetAssignment {
            *self.subnet_assignment.read().unwrap()
        }

        pub fn is_replica_running(&self) -> bool {
            self.processes_manager.is_replica_running()
        }

        pub fn is_ic_gateway_running(&self) -> bool {
            self.processes_manager.is_ic_gateway_running()
        }

        pub fn with_registry_replicator(
            mut self,
            replicator: Arc<dyn RegistryReplicatorForUpgrade>,
        ) -> Self {
            self.registry_replicator = replicator;
            self
        }

        /// Verify peer CUPs with [`SubnetAwareThresholdSigVerifier`] instead of
        /// [`CryptoReturningOk`], such that a CUP is accepted only when verified against the
        /// subnet that signed it.
        pub fn with_subnet_aware_cup_verifier(mut self) -> Self {
            self.cup_provider = self
                .cup_provider
                .with_crypto(Arc::new(SubnetAwareThresholdSigVerifier));
            self
        }
    }

    pub struct FakeManagebootRunner;
    #[async_trait]
    impl ManagebootRunner for FakeManagebootRunner {
        async fn run(&self, _args: &[&OsStr]) -> std::io::Result<Output> {
            // Mock implementation that simulates a successful execution of the manageboot command.
            use std::os::unix::process::ExitStatusExt;
            Ok(Output {
                status: std::process::ExitStatus::from_raw(0),
                stdout: vec![],
                stderr: vec![],
            })
        }
    }

    // Helper function to create a CUP with given height and summary payload.
    fn make_cup_with_summary(height: Height, summary_payload: SummaryPayload) -> CatchUpPackage {
        let replica_version = ReplicaVersion::from_str("replica_version_for_cup").unwrap();
        let block = Block::new(
            CryptoHashOf::from(CryptoHash::for_test()),
            Payload::new(
                ic_types::crypto::crypto_hash,
                BlockPayload::Summary(summary_payload),
            ),
            height,
            Rank(46),
            ValidationContext {
                registry_version: RegistryVersion::from(101),
                certified_height: Height::from(42),
                time: UNIX_EPOCH,
            },
            replica_version.clone(),
        );

        CatchUpPackage::fake(CatchUpContent::new(
            HashedBlock::new(ic_types::crypto::crypto_hash, block),
            HashedRandomBeacon::new(
                ic_types::crypto::crypto_hash,
                RandomBeacon::fake(RandomBeaconContent::new(
                    height,
                    CryptoHashOf::from(CryptoHash::for_test()),
                    replica_version,
                )),
            ),
            CryptoHashOf::from(CryptoHash::for_test()),
            None,
        ))
    }

    // Create a CUP for a given subnet id and registry version.
    fn make_local_cup(
        height: Height,
        subnet_id: SubnetId,
        registry_version: RegistryVersion,
    ) -> CatchUpPackage {
        let mut nidkg_summary = DkgSummary::fake();
        nidkg_summary.registry_version = registry_version;
        let mut nidkg_transcripts = nidkg_summary.current_transcripts().clone();
        for transcript in nidkg_transcripts.values_mut() {
            transcript.registry_version = registry_version;
        }
        nidkg_summary = nidkg_summary.with_current_transcripts(nidkg_transcripts);

        let summary_payload = SummaryPayload {
            dkg: nidkg_summary,
            idkg: None,
        };

        let mut cup = make_cup_with_summary(height, summary_payload);

        cup.signature.signer.target_subnet = NiDkgTargetSubnet::Local;
        cup.signature.signer.dealer_subnet = subnet_id;

        cup
    }

    // Create a CUP with a given key transcript.
    fn make_cup_with_key_transcript(
        height: Height,
        key_transcript: Option<(MasterPublicKeyId, KeyTranscript)>,
    ) -> CatchUpPackage {
        let mut nidkg_transcripts = BTreeMap::new();
        let mut idkg_transcripts = BTreeMap::new();
        let mut idkg_key_transcripts = Vec::new();

        if let Some((key_id, transcript)) = key_transcript {
            match (&key_id, transcript) {
                (MasterPublicKeyId::VetKd(_), KeyTranscript::NiDkg(transcript)) => {
                    nidkg_transcripts.insert(transcript.dkg_id.dkg_tag.clone(), transcript);
                }
                (MasterPublicKeyId::Ecdsa(_), KeyTranscript::IDkg(transcript))
                | (MasterPublicKeyId::Schnorr(_), KeyTranscript::IDkg(transcript)) => {
                    idkg_transcripts.insert(transcript.transcript_id, transcript.clone());
                    let unmasked = idkg::UnmaskedTranscriptWithAttributes::new(
                        transcript.to_attributes(),
                        idkg::UnmaskedTranscript::try_from((height, &transcript)).unwrap(),
                    );
                    idkg_key_transcripts.push(MasterKeyTranscript {
                        current: Some(unmasked),
                        next_in_creation: idkg::KeyTranscriptCreation::Begin,
                        master_key_id: key_id.clone().try_into().unwrap(),
                    });
                }
                _ => panic!("Unexpected key ID, transcript combination"),
            }
        }

        let mut idkg = idkg::IDkgPayload::empty(height, subnet_test_id(0), idkg_key_transcripts);
        idkg.idkg_transcripts = idkg_transcripts;

        let summary_payload = SummaryPayload {
            dkg: DkgSummary::fake().with_current_transcripts(nidkg_transcripts),
            idkg: Some(idkg),
        };

        make_cup_with_summary(height, summary_payload)
    }

    fn add_root_subnet_id_to_provider(
        data_provider: &ProtoRegistryDataProvider,
        registry_version: RegistryVersion,
        root_subnet_id: SubnetId,
    ) {
        data_provider
            .add(
                ROOT_SUBNET_ID_KEY,
                registry_version,
                Some(ic_types::subnet_id_into_protobuf(root_subnet_id)),
            )
            .unwrap();
    }

    fn add_replica_version_to_provider(
        data_provider: &ProtoRegistryDataProvider,
        registry_version: RegistryVersion,
        replica_version: &ReplicaVersion,
    ) {
        data_provider
            .add(
                &make_replica_version_key(replica_version),
                registry_version,
                Some(ReplicaVersionRecord {
                    replica_version_id: replica_version.to_string(),
                    release_package_sha256_hex: "sha256".to_string(),
                    release_package_urls: vec![],
                    guest_launch_measurements: None,
                }),
            )
            .unwrap();
    }

    fn initial_ni_dkg_transcript_for_tests(
        target_id: NiDkgTargetId,
        committee: &[NodeId],
        registry_version: RegistryVersion,
        tag: NiDkgTag,
    ) -> InitialNiDkgTranscriptRecord {
        let mut transcript = dummy_transcript_for_tests_with_params(
            committee.to_vec(),
            tag.clone(),
            tag.threshold_for_subnet_of_size(committee.len()) as u32,
            registry_version.get(),
        );
        transcript.dkg_id.target_subnet = NiDkgTargetSubnet::Remote(target_id);
        InitialNiDkgTranscriptRecord::from(transcript)
    }

    fn add_registry_cup_to_provider(
        data_provider: &ProtoRegistryDataProvider,
        registry_version: RegistryVersion,
        cup_scenario: &CUPScenario,
        membership: impl IntoIterator<Item = NodeId>,
    ) {
        let membership_vec = membership.into_iter().collect::<Vec<_>>();

        let rng = &mut reproducible_rng();
        let mut target_id_bytes = [0_u8; 32];
        rng.fill_bytes(&mut target_id_bytes);
        let target_id = NiDkgTargetId::new(target_id_bytes);

        let high_initial_transcript = initial_ni_dkg_transcript_for_tests(
            target_id,
            &membership_vec,
            cup_scenario.registry_version,
            NiDkgTag::HighThreshold,
        );
        let low_initial_transcript = initial_ni_dkg_transcript_for_tests(
            target_id,
            &membership_vec,
            cup_scenario.registry_version,
            NiDkgTag::LowThreshold,
        );

        let cup_contents = CatchUpPackageContents {
            initial_ni_dkg_transcript_high_threshold: Some(high_initial_transcript),
            initial_ni_dkg_transcript_low_threshold: Some(low_initial_transcript),
            cup_type: if cup_scenario.height == Height::from(0) {
                Some(CupType::Genesis(GenesisArgs {}))
            } else {
                Some(CupType::Recovery(RecoveryArgs {
                    height: cup_scenario.height.get(),
                    time: 123,
                    state_hash: CryptoHash::for_test().into_vec(),
                }))
            },
            ..Default::default()
        };

        data_provider
            .add(
                &make_catch_up_package_contents_key(cup_scenario.subnet_id),
                registry_version,
                Some(cup_contents),
            )
            .unwrap();
    }

    fn add_subnet_record_to_provider(
        data_provider: &ProtoRegistryDataProvider,
        registry_version: RegistryVersion,
        subnet_id: SubnetId,
        subnet_type: SubnetType,
        membership: impl AsRef<[NodeId]>,
        replica_version: &ReplicaVersion,
        recalled_replica_versions: impl AsRef<[String]>,
    ) {
        let subnet_record = SubnetRecordBuilder::new()
            .with_membership(membership.as_ref())
            .with_subnet_type(subnet_type.try_into().unwrap())
            .with_replica_version(replica_version.as_ref())
            .with_recalled_replica_version_ids(recalled_replica_versions.as_ref())
            .build();

        data_provider
            .add(
                &make_subnet_record_key(subnet_id),
                registry_version,
                Some(subnet_record),
            )
            .unwrap();
    }

    fn add_unassigned_nodes_config_record(
        data_provider: &ProtoRegistryDataProvider,
        registry_version: RegistryVersion,
        replica_version: &ReplicaVersion,
    ) {
        let unassigned_conifg_record = UnassignedNodesConfigRecord {
            replica_version: replica_version.to_string(),
            ..Default::default()
        };

        data_provider
            .add(
                &make_unassigned_nodes_config_record_key(),
                registry_version,
                Some(unassigned_conifg_record),
            )
            .unwrap();
    }

    async fn create_upgrade_for_test(
        dir: &Path,
        logger: ReplicaLogger,
        test_scenario: UpgradeTestScenario,
        data_provider: Arc<dyn RegistryDataProvider>,
    ) -> Upgrade {
        let UpgradeTestScenario {
            node_id,
            subnet_type,
            has_local_cup,
            initial_subnet_assignment,
            ..
        } = test_scenario.clone();
        let platform_version = test_scenario.platform_version();

        let registry_client = Arc::new(FakeRegistryClient::new(data_provider));
        registry_client.update_to_latest_version();
        let registry = Arc::new(RegistryHelper::new(
            node_id,
            registry_client,
            logger.clone(),
        ));

        let metrics = Arc::new(OrchestratorMetrics::new(&MetricsRegistry::new()));

        let cup_dir = dir.join("cups");
        let cup_path = cup_dir.join("cup.types.v1.CatchUpPackage.pb");
        std::fs::create_dir_all(&cup_dir).unwrap();
        let cup_and_subnet_id = has_local_cup.map(|local_cup| {
            let cup = make_local_cup(
                local_cup.height,
                local_cup.subnet_id,
                local_cup.registry_version,
            );
            let cup_proto = pb::CatchUpPackage::from(cup.clone());
            std::fs::write(&cup_path, cup_proto.encode_to_vec()).unwrap();
            (cup, local_cup.subnet_id)
        });
        let cup_provider = CatchUpPackageProvider::new(
            registry.clone(),
            LocalCUPReader::new(cup_dir, logger.clone()),
            Arc::new(CryptoReturningOk::default()),
            Arc::new(mock_tls_config()),
            logger.clone(),
            node_id,
        );

        let replica_config_file = dir.join("ic.json5");
        let ic_binary_dir = dir.join("ic_binary");
        std::fs::create_dir_all(&ic_binary_dir).unwrap();
        let ic_gateway_env_file = dir.join("ic-gateway.env");
        std::fs::write(&ic_gateway_env_file, b"TEST_KEY=TEST_VALUE").unwrap();

        let mut replica_runner = Box::new(FakeProcessRunner::new());
        let replica_process_config = ReplicaProcessConfig {
            ic_binary_dir: ic_binary_dir.clone(),
            cup_path,
            replica_config_file: replica_config_file.clone(),
        };
        let mut ic_gateway_runner = Box::new(FakeProcessRunner::new());
        let ic_gateway_process_config = IcGatewayProcessConfig {
            ic_binary_dir,
            ic_gateway_env_file,
            acme_cache_dir: dir.join("acme"),
        };
        // ic-gateway only runs with an engine configuration, so cloud engine
        // scenarios need one published.
        let engine_config = Arc::new(RwLock::new(
            matches!(subnet_type, SubnetType::CloudEngine)
                .then(|| EngineConfig::for_test("engine.example.com")),
        ));
        // Start the child processes if the test scenario indicates so
        if test_scenario.were_child_processes_started_previously() {
            let (local_cup, subnet_id) = cup_and_subnet_id
                .expect("child processes are only started previously with a local CUP");
            replica_runner
                .start(
                    ReplicaProcess::build(
                        &replica_process_config,
                        ReplicaArgs {
                            platform_version: platform_version.clone(),
                            subnet_id,
                            cup: &local_cup,
                        },
                    )
                    .unwrap(),
                )
                .unwrap();
            if matches!(subnet_type, SubnetType::CloudEngine) {
                ic_gateway_runner
                    .start(
                        IcGatewayProcess::build(
                            &ic_gateway_process_config,
                            (
                                platform_version.replica_version.clone(),
                                EngineConfig::for_test("engine.example.com"),
                            ),
                        )
                        .unwrap(),
                    )
                    .unwrap();
            }
        }
        let processes_manager = MultipleProcessesManager::new_for_test(
            ProcessManager::new_for_test(
                replica_runner,
                replica_process_config,
                Arc::clone(&metrics),
                logger.clone(),
            ),
            ProcessManager::new_for_test(
                ic_gateway_runner,
                ic_gateway_process_config,
                Arc::clone(&metrics),
                logger.clone(),
            ),
            engine_config,
            Arc::clone(&registry),
        );

        let manageboot_runner = Box::new(FakeManagebootRunner);

        let subnet_assignment = Arc::new(RwLock::new(initial_subnet_assignment));

        let mut registry_replicator = MockRegistryReplicatorForUpgrade::new();
        registry_replicator
            .expect_has_replicated_all_versions_certified_before_init()
            .times(
                if test_scenario.should_call_has_replicated_all_versions_certified_before_init() {
                    1
                } else {
                    0
                },
            )
            .return_const(
                test_scenario
                    .upgrade_to
                    .as_ref()
                    .map(|upgrade| upgrade.has_replicated_versions_before_init)
                    .unwrap_or(false),
            );

        let release_content_dir = dir.join("images");
        std::fs::create_dir_all(&release_content_dir).unwrap();

        let orchestrator_data_dir = dir.join("orchestrator");
        std::fs::create_dir_all(&orchestrator_data_dir).unwrap();

        let mut upgrade_loop = Upgrade::new(
            registry,
            metrics,
            processes_manager,
            manageboot_runner,
            cup_provider,
            subnet_assignment,
            platform_version,
            replica_config_file,
            node_id,
            Arc::new(registry_replicator),
            release_content_dir,
            logger,
            orchestrator_data_dir,
            None,
            Arc::new(mock_tls_config()),
        )
        .await;

        // If the node is supposed to upgrade, manually create a fake image file
        // and set the prepared version to avoid actually downloading the image.
        if let Some(upgrade) = &test_scenario.upgrade_to {
            std::fs::write(upgrade_loop.image_path(), b"fake image data").unwrap();
            upgrade_loop.set_prepared_version(Some(upgrade.replica_version.clone()));
        }

        upgrade_loop
    }

    // Parameters for a local or registry CUP in the test scenario
    #[derive(Clone, Debug)]
    struct CUPScenario {
        height: Height,
        subnet_id: SubnetId,
        registry_version: RegistryVersion,
    }

    impl CUPScenario {
        // Returns the CUP with the higher height between `self` and `other`.
        fn max_height<'a>(&'a self, other: Option<&'a CUPScenario>) -> &'a CUPScenario {
            match other {
                Some(other) if other.height > self.height => other,
                _ => self,
            }
        }
    }

    // Parameters for a replica upgrade in the test scenario
    #[derive(Clone, Debug)]
    struct ReplicaUpgradeScenario {
        // The target replica version of the upgrade
        replica_version: ReplicaVersion,
        // The registry version where the upgrade is effective
        registry_version: RegistryVersion,
        // Whether the target replica version is recalled at the latest registry version
        is_recalled: bool,
        // Whether the replicator has replicated all registry versions that were certified before
        // the replicator was started
        has_replicated_versions_before_init: bool,
    }

    impl ReplicaUpgradeScenario {
        // Returns the expected control flow of the upgrade loop when when the upgrade is about to
        // be executed. We should indeed first check if the replica version was recalled.
        fn should_be_executed(&self) -> OrchestratorResult<OrchestratorControlFlow> {
            if !self.has_replicated_versions_before_init {
                // The replicator has not yet replicated all registry versions that
                // were certified before the replicator was started.
                // Thus, we cannot be sure whether the replica version was recalled
                // or not. We should thus wait until the replicator has caught up.
                Err(OrchestratorError::UpgradeError(format!(
                    "Delaying upgrade to {} until registry data is recent enough.",
                    self.replica_version,
                )))
            } else if self.is_recalled {
                // The replica version was recalled, so we should not upgrade
                Err(OrchestratorError::UpgradeError(format!(
                    "Not upgrading to recalled replica version {}",
                    self.replica_version,
                )))
            } else {
                // The replica version was not recalled, so we are expected to stop
                // and reboot
                Ok(OrchestratorControlFlow::Stop)
            }
        }
    }

    #[derive(Clone, Debug)]
    struct UpgradeTestScenario {
        // Node id of the node under test
        node_id: NodeId,
        // Subnet type of the node under test
        subnet_type: SubnetType,
        // Current replica version of the running orchestrator
        current_replica_version: ReplicaVersion,
        // GuestOS version of the running orchestrator, if different from the
        // replica version (e.g. mid fast upgrade); defaults to the replica version.
        guestos_version: Option<ReplicaVersion>,
        // Whether the node is assigned to a subnet (<=> presence of local CUP)
        // `Some` includes some parameters for the local CUP.
        // `None` means no local CUP, i.e. unassigned.
        has_local_cup: Option<CUPScenario>,
        // Whether there is a registry CUP in the registry
        // For test scenarios with local CUPs, this corresopnds to a recovery CUP.
        // For test scenarios without local CUPs, this corresponds to a genesis CUP.
        // `Some` includes some parameters for the registry CUP.
        // It also contains the registry version where the CUP was added to the registry (which
        // could be different from the CUP's internal registry version).
        // `None` means no registry CUP.
        has_registry_cup: Option<(CUPScenario, RegistryVersion)>,
        // Subnet assignment at the start of the upgrade loop, i.e. the assignment from the previous
        // loop. In particular, `Unknown` means that the node has just rebooted.
        initial_subnet_assignment: SubnetAssignment,
        // Whether the node is leaving the subnet
        // `Some` includes the registry version where the node is removed from the subnet.
        // `None` means the node is staying in the subnet
        is_leaving: Option<RegistryVersion>,
        // Whether there is an upcoming upgrade (<=> different replica version at the CUP's registry
        // version or <=> different replica version for unassigned nodes at the latest registry
        // version)
        // `Some` includes some parameters for the upgrade.
        // `None` means no upgrade.
        upgrade_to: Option<ReplicaUpgradeScenario>,
    }

    impl UpgradeTestScenario {
        fn platform_version(&self) -> PlatformVersion {
            PlatformVersion {
                guestos_version: self
                    .guestos_version
                    .clone()
                    .unwrap_or_else(|| self.current_replica_version.clone()),
                replica_version: self.current_replica_version.clone(),
            }
        }

        // Returns the CUP with the highest height among local and registry CUPs, if any.
        fn highest_cup(&self) -> Option<&CUPScenario> {
            match (&self.has_local_cup, &self.has_registry_cup) {
                (Some(local_cup), Some((registry_cup, _))) => {
                    Some(local_cup.max_height(Some(registry_cup)))
                }
                (Some(local_cup), None) => Some(local_cup),
                (None, Some((registry_cup, _))) => Some(registry_cup),
                (None, None) => None,
            }
        }

        // Starting with an `Assigned` subnet assignment *and* successfully persisting a local CUP
        // should mean that the child processes were started by a previous iteration of the upgrade
        // loop.
        fn were_child_processes_started_previously(&self) -> bool {
            matches!(
                self.initial_subnet_assignment,
                SubnetAssignment::Assigned(_)
            ) && self.has_local_cup.is_some()
        }

        // Returns whether the upgrade loop should call
        // `has_replicated_all_versions_certified_before_init` based on the test scenario
        fn should_call_has_replicated_all_versions_certified_before_init(&self) -> bool {
            let Some(highest_cup) = self.highest_cup() else {
                return false;
            };

            let Some(upgrade) = &self.upgrade_to else {
                return false;
            };

            if highest_cup.registry_version < upgrade.registry_version {
                return false;
            }

            if highest_cup.subnet_id == SUBNET_42 {
                // We are on the NNS subnet, which should never trigger this check
                return false;
            }

            if let Some(leaving_registry_version) = &self.is_leaving {
                return &highest_cup.registry_version < leaving_registry_version;
            }

            true
        }

        // Sets up the registry according to the test scenario
        fn setup_registry(&self) -> Arc<ProtoRegistryDataProvider> {
            let data_provider = Arc::new(ProtoRegistryDataProvider::new());

            // NNS subnet
            let nns_subnet_id = SUBNET_42;
            add_root_subnet_id_to_provider(&data_provider, RegistryVersion::from(1), nns_subnet_id);

            // Another node in the subnet (to avoid having an empty subnet in case the current node
            // leaves)
            let other_node_id = node_test_id(87654321);

            // Initialize the subnet list
            let mut subnet_list = BTreeSet::new();
            subnet_list.insert(nns_subnet_id);
            if let Some(local_cup) = &self.has_local_cup {
                subnet_list.insert(local_cup.subnet_id);
            }
            if let Some((registry_cup, _)) = &self.has_registry_cup {
                subnet_list.insert(registry_cup.subnet_id);
            }
            add_subnet_list_record(&data_provider, 1, subnet_list.into_iter().collect());

            // The current replica version must have been elected in the past
            add_replica_version_to_provider(
                &data_provider,
                RegistryVersion::from(1),
                &self.current_replica_version,
            );

            if let Some((registry_cup, registry_cup_registry_version)) = &self.has_registry_cup {
                // There is a registry CUP at the specified registry version
                add_registry_cup_to_provider(
                    &data_provider,
                    *registry_cup_registry_version,
                    registry_cup,
                    vec![self.node_id, other_node_id],
                );
            }

            if let Some(upgrade) = &self.upgrade_to {
                // Elect the new replica version
                add_replica_version_to_provider(
                    &data_provider,
                    // Usually, replica versions are elected before subnets are upgraded to them.
                    RegistryVersion::from(upgrade.registry_version.get() - 1),
                    &upgrade.replica_version,
                );
            }
            // If the upgrade is to a recalled replica version, we should add that version to the
            // list of recalled versions in the registry at the latest registry version. To make it
            // easier, we will add it to all following subnet record mutations.
            let recalled_replica_versions = if let Some(upgrade) = &self.upgrade_to
                && upgrade.is_recalled
            {
                vec![upgrade.replica_version.to_string()]
            } else {
                vec![]
            };

            if let Some(local_cup) = &self.has_local_cup {
                // The node is part of the subnet at the beginning, including the current replica
                // version
                // Also add another node, in case the current one will leave
                add_subnet_record_to_provider(
                    &data_provider,
                    RegistryVersion::from(1),
                    local_cup.subnet_id,
                    self.subnet_type,
                    vec![self.node_id, other_node_id],
                    &self.current_replica_version,
                    &recalled_replica_versions,
                );

                match (&self.is_leaving, &self.upgrade_to) {
                    (None, None) => {
                        // No change, keep the current replica version and membership
                    }
                    (None, Some(upgrade)) => {
                        // Upgrade the subnet at the specified registry version
                        add_subnet_record_to_provider(
                            &data_provider,
                            upgrade.registry_version,
                            local_cup.subnet_id,
                            self.subnet_type,
                            vec![self.node_id, other_node_id],
                            &upgrade.replica_version,
                            &recalled_replica_versions,
                        );
                    }
                    (Some(leaving_registry_version), None) => {
                        // The node is leaving the subnet, so remove it from the membership at the
                        // specified registry version
                        add_subnet_record_to_provider(
                            &data_provider,
                            *leaving_registry_version,
                            local_cup.subnet_id,
                            self.subnet_type,
                            vec![other_node_id],
                            &self.current_replica_version,
                            &recalled_replica_versions,
                        );
                    }
                    (Some(leaving_registry_version), Some(upgrade))
                        if leaving_registry_version < &upgrade.registry_version =>
                    {
                        // Remove the node from the membership
                        add_subnet_record_to_provider(
                            &data_provider,
                            *leaving_registry_version,
                            local_cup.subnet_id,
                            self.subnet_type,
                            vec![other_node_id],
                            &self.current_replica_version,
                            &recalled_replica_versions,
                        );
                        // And later upgrade the subnet
                        add_subnet_record_to_provider(
                            &data_provider,
                            upgrade.registry_version,
                            local_cup.subnet_id,
                            self.subnet_type,
                            vec![other_node_id],
                            &upgrade.replica_version,
                            &recalled_replica_versions,
                        );
                    }
                    (Some(leaving_registry_version), Some(upgrade))
                        if leaving_registry_version == &upgrade.registry_version =>
                    {
                        // The node is leaving the subnet at the same registry version as the
                        // upgrade.
                        add_subnet_record_to_provider(
                            &data_provider,
                            *leaving_registry_version,
                            local_cup.subnet_id,
                            self.subnet_type,
                            vec![other_node_id],
                            &upgrade.replica_version,
                            &recalled_replica_versions,
                        );
                    }
                    (Some(leaving_registry_version), Some(upgrade)) => {
                        // Upgrade the subnet
                        add_subnet_record_to_provider(
                            &data_provider,
                            upgrade.registry_version,
                            local_cup.subnet_id,
                            self.subnet_type,
                            vec![self.node_id, other_node_id],
                            &upgrade.replica_version,
                            &recalled_replica_versions,
                        );
                        // And later remove the node from the membership
                        add_subnet_record_to_provider(
                            &data_provider,
                            *leaving_registry_version,
                            local_cup.subnet_id,
                            self.subnet_type,
                            vec![other_node_id],
                            &upgrade.replica_version,
                            &recalled_replica_versions,
                        );
                    }
                }
            } else {
                // Set the current replica version for unassigned nodes
                add_unassigned_nodes_config_record(
                    &data_provider,
                    RegistryVersion::from(1),
                    &self.current_replica_version,
                );

                match (&self.has_registry_cup, &self.upgrade_to) {
                    (None, None) => {
                        // No change, keep the current replica version and membership
                    }
                    (None, Some(upgrade)) => {
                        // Upgrade unassigned nodes at the specified registry version
                        add_unassigned_nodes_config_record(
                            &data_provider,
                            upgrade.registry_version,
                            &upgrade.replica_version,
                        );
                    }
                    (Some((registry_cup, registry_cup_registry_version)), None) => {
                        // There is a registry CUP targeting this unassigned node, which implies
                        // that the node is joining the subnet. Thus, adapt the subnet record.
                        add_subnet_record_to_provider(
                            &data_provider,
                            *registry_cup_registry_version,
                            registry_cup.subnet_id,
                            self.subnet_type,
                            vec![self.node_id, other_node_id],
                            &self.current_replica_version,
                            &recalled_replica_versions,
                        );
                    }
                    (Some((registry_cup, registry_cup_registry_version)), Some(upgrade))
                        if registry_cup_registry_version < &upgrade.registry_version =>
                    {
                        // Add the node to the subnet
                        add_subnet_record_to_provider(
                            &data_provider,
                            *registry_cup_registry_version,
                            registry_cup.subnet_id,
                            self.subnet_type,
                            vec![self.node_id, other_node_id],
                            &self.current_replica_version,
                            &recalled_replica_versions,
                        );
                        // And later upgrade the subnet
                        add_subnet_record_to_provider(
                            &data_provider,
                            upgrade.registry_version,
                            registry_cup.subnet_id,
                            self.subnet_type,
                            vec![self.node_id, other_node_id],
                            &upgrade.replica_version,
                            &recalled_replica_versions,
                        );
                    }
                    (Some((registry_cup, registry_cup_registry_version)), Some(upgrade))
                        if registry_cup_registry_version == &upgrade.registry_version =>
                    {
                        add_subnet_record_to_provider(
                            &data_provider,
                            *registry_cup_registry_version,
                            registry_cup.subnet_id,
                            self.subnet_type,
                            vec![self.node_id, other_node_id],
                            &upgrade.replica_version,
                            &recalled_replica_versions,
                        );
                    }
                    (Some((registry_cup, registry_cup_registry_version)), Some(upgrade)) => {
                        // Upgrade unassigned nodes at the specified registry version
                        add_unassigned_nodes_config_record(
                            &data_provider,
                            upgrade.registry_version,
                            &upgrade.replica_version,
                        );
                        // And later add the node to the subnet
                        add_subnet_record_to_provider(
                            &data_provider,
                            *registry_cup_registry_version,
                            registry_cup.subnet_id,
                            self.subnet_type,
                            vec![self.node_id, other_node_id],
                            &upgrade.replica_version,
                            &recalled_replica_versions,
                        );
                    }
                }
            }

            // Finally, the local or registry CUP might have a registry version higher than the
            // latest registry version overall. We thus add a dummy registry record at the maximum
            // registry version that can be requested.
            let max_registry_version = [
                self.has_local_cup.as_ref().map(|cup| cup.registry_version),
                self.has_registry_cup
                    .as_ref()
                    .map(|(cup, _)| cup.registry_version),
                self.has_registry_cup
                    .as_ref()
                    .map(|(_, registry_version)| *registry_version),
                self.is_leaving,
                self.upgrade_to
                    .as_ref()
                    .map(|upgrade| upgrade.registry_version),
            ]
            .iter()
            .filter_map(|x| *x)
            .max()
            .unwrap_or(RegistryVersion::from(1));

            add_replica_version_to_provider(
                &data_provider,
                max_registry_version,
                &ReplicaVersion::from_str("dummy_replica_version").unwrap(),
            );

            data_provider
        }

        // Returns the expected subnet assignment after the upgrade loop.
        // Additionally asserts whether the orchestrator has detected the subnet assignment while
        // unassigned
        fn expected_subnet_assignment(&self, logs: Vec<LogEntry>) -> SubnetAssignment {
            let needle_has_detected_subnet_assignment = "Assignment to subnet";
            let logs_assert = LogEntriesAssert::assert_that(logs);
            let assert_has_detected_subnet_assignment = || {
                logs_assert.has_only_one_message_containing(
                    &Level::Info,
                    needle_has_detected_subnet_assignment,
                );
            };
            let assert_has_not_detected_subnet_assignment = || {
                logs_assert.has_exactly_n_messages_containing(
                    0,
                    &Level::Info,
                    needle_has_detected_subnet_assignment,
                );
            };

            match &self.has_local_cup {
                Some(local_cup) => {
                    let highest_height_cup =
                        local_cup.max_height(self.has_registry_cup.as_ref().map(|(cup, _)| cup));

                    // The subnet assignment log only occurs when the node does not have a local CUP
                    // at the beginning of the upgrade loop.
                    assert_has_not_detected_subnet_assignment();

                    match &self.is_leaving {
                        None => SubnetAssignment::Assigned(local_cup.subnet_id),
                        Some(leaving_registry_version)
                            if &highest_height_cup.registry_version < leaving_registry_version =>
                        {
                            // The node is leaving the subnet, but the CUP's registry version has
                            // not reached the leaving registry version yet, so we are still
                            // assigned
                            SubnetAssignment::Assigned(local_cup.subnet_id)
                        }
                        Some(_leaving_registry_version) => {
                            // The node is leaving the subnet and the CUP's registry version has
                            // reached the leaving registry version, so we are expected to turn
                            // unassigned
                            SubnetAssignment::Unassigned
                        }
                    }
                }
                None => match &self.has_registry_cup {
                    None => {
                        assert_has_not_detected_subnet_assignment();
                        SubnetAssignment::Unassigned
                    }
                    Some((registry_cup, _)) => {
                        // There is a registry CUP, so the node should join the subnet
                        assert_has_detected_subnet_assignment();
                        SubnetAssignment::Assigned(registry_cup.subnet_id)
                    }
                },
            }
        }

        // Returns the expected control flow after the upgrade loop.
        // Additionally asserts whether the orchestrator has prepared for an upgrade
        // Additionally asserts whether the prepared version and image have been cleared
        fn expected_flow(
            &self,
            logs: Vec<LogEntry>,
            upgrade_loop: &Upgrade,
        ) -> OrchestratorResult<OrchestratorControlFlow> {
            let needle_has_prepared_upgrade =
                "Replica version upgrade detected at registry version";
            let logs_assert = LogEntriesAssert::assert_that(logs);
            let assert_has_prepared_upgrade = || {
                logs_assert
                    .has_only_one_message_containing(&Level::Info, needle_has_prepared_upgrade);
            };
            let assert_has_not_prepared_upgrade = || {
                logs_assert.has_exactly_n_messages_containing(
                    0,
                    &Level::Info,
                    needle_has_prepared_upgrade,
                );
            };
            let assert_has_cleared_version_and_image = || {
                assert_eq!(upgrade_loop.get_prepared_version(), None,);
                assert!(!upgrade_loop.image_path().exists());
            };
            let assert_has_not_cleared_version_and_image = |upgrade: &ReplicaUpgradeScenario| {
                assert_eq!(
                    upgrade_loop.get_prepared_version(),
                    Some(&upgrade.replica_version)
                );
                assert!(upgrade_loop.image_path().exists());
            };

            match &self.has_local_cup {
                Some(local_cup) => {
                    let highest_height_cup =
                        local_cup.max_height(self.has_registry_cup.as_ref().map(|(cup, _)| cup));

                    match (&self.is_leaving, &self.upgrade_to) {
                        (None, None) => {
                            assert_has_not_prepared_upgrade();
                            assert_has_cleared_version_and_image();
                            Ok(OrchestratorControlFlow::Assigned(local_cup.subnet_id))
                        }
                        (None, Some(upgrade))
                            if highest_height_cup.registry_version < upgrade.registry_version =>
                        {
                            // An upgrade is scheduled but the CUP's registry version has not
                            // reached the upgrade registry version yet, so we are expected not to
                            // stop and reboot
                            // Though, we should start to download it in advance
                            assert_has_prepared_upgrade();
                            assert_has_not_cleared_version_and_image(upgrade);
                            Ok(OrchestratorControlFlow::Assigned(local_cup.subnet_id))
                        }
                        (None, Some(upgrade)) => {
                            // An upgrade is scheduled and the CUP's registry version has reached
                            // the upgrade registry version.
                            let expected_flow = upgrade.should_be_executed();

                            assert_has_not_prepared_upgrade();
                            if expected_flow.is_ok() {
                                // The upgrade is going to be executed, so the prepared version and
                                // image should be cleared
                                assert_has_cleared_version_and_image();
                            } else {
                                assert_has_not_cleared_version_and_image(upgrade);
                            }

                            expected_flow
                        }
                        (Some(leaving_registry_version), None)
                            if &highest_height_cup.registry_version < leaving_registry_version =>
                        {
                            // The node is leaving the subnet, but the CUP's registry version has
                            // not reached the leaving registry version yet, so we are expected to
                            // be `Leaving`
                            assert_has_not_prepared_upgrade();
                            assert_has_cleared_version_and_image();
                            Ok(OrchestratorControlFlow::Leaving(local_cup.subnet_id))
                        }
                        (Some(_leaving_registry_version), None) => {
                            // The node is leaving the subnet and the CUP's registry version has
                            // reached the leaving registry version, so we are expected to be
                            // `Unassigned`
                            assert_has_not_prepared_upgrade();
                            assert_has_cleared_version_and_image();
                            Ok(OrchestratorControlFlow::Unassigned)
                        }
                        (Some(leaving_registry_version), Some(upgrade))
                            if &highest_height_cup.registry_version < leaving_registry_version
                                && highest_height_cup.registry_version
                                    < upgrade.registry_version =>
                        {
                            // Both leaving and upgrade are scheduled, but the CUP's registry version
                            // has not reached either of them yet, so we are expected to be `Leaving`
                            // Though, we should start to download the upgrade in advance
                            assert_has_prepared_upgrade();
                            assert_has_not_cleared_version_and_image(upgrade);
                            Ok(OrchestratorControlFlow::Leaving(local_cup.subnet_id))
                        }
                        (Some(leaving_registry_version), Some(upgrade))
                            if &highest_height_cup.registry_version < leaving_registry_version =>
                        {
                            // Both leaving and upgrade are scheduled, but the CUP's registry version
                            // has only reached the upgrade registry version, not the leaving registry
                            // version.
                            // We should now first check if the replica version was recalled.
                            let expected_flow = upgrade.should_be_executed();

                            assert_has_not_prepared_upgrade();
                            if expected_flow.is_ok() {
                                // The upgrade is going to be executed, so the prepared version and
                                // image should be cleared
                                assert_has_cleared_version_and_image();
                            } else {
                                assert_has_not_cleared_version_and_image(upgrade);
                            }

                            expected_flow
                        }
                        (Some(_leaving_registry_version), Some(upgrade)) => {
                            // Both leaving and upgrade are scheduled, and the CUP's registry
                            // version has reached the leaving registry version. Regardless of
                            // whether the upgrade registry version has been reached, leaving the
                            // subnet takes precedence, and we are expected to be `Unassigned`
                            assert_has_not_prepared_upgrade();
                            // In that case, the prepared image will be kept
                            assert_has_not_cleared_version_and_image(upgrade);
                            Ok(OrchestratorControlFlow::Unassigned)
                        }
                    }
                }
                None => match (&self.has_registry_cup, &self.upgrade_to) {
                    (None, None) => {
                        assert_has_not_prepared_upgrade();
                        assert_has_cleared_version_and_image();
                        Ok(OrchestratorControlFlow::Unassigned)
                    }
                    (None, Some(_upgrade)) => {
                        // An upgrade is scheduled. Unassigned nodes always instantly upgrade so we
                        // are expected to stop and reboot
                        assert_has_not_prepared_upgrade();
                        assert_has_cleared_version_and_image();
                        Ok(OrchestratorControlFlow::Stop)
                    }
                    (Some((registry_cup, _)), None) => {
                        // The node is joining a subnet, and there is no upgrade scheduled, so we
                        // are expected to turn `Assigned`
                        assert_has_not_prepared_upgrade();
                        assert_has_cleared_version_and_image();
                        Ok(OrchestratorControlFlow::Assigned(registry_cup.subnet_id))
                    }
                    (Some((registry_cup, _)), Some(upgrade))
                        if registry_cup.registry_version < upgrade.registry_version =>
                    {
                        // An upgrade is scheduled but the CUP's registry version has not
                        // reached the upgrade registry version yet, so we are expected to turn
                        // `Assigned` and not stop and reboot
                        // Though, we should start to download the upgrade in advance
                        assert_has_prepared_upgrade();
                        assert_has_not_cleared_version_and_image(upgrade);
                        Ok(OrchestratorControlFlow::Assigned(registry_cup.subnet_id))
                    }
                    (Some((_registry_cup, _)), Some(upgrade)) => {
                        // This scenario can be interpreted as the unassigned node having a
                        // different replica version than the subnet's
                        let expected_flow = upgrade.should_be_executed();

                        assert_has_not_prepared_upgrade();
                        if expected_flow.is_ok() {
                            // The upgrade is going to be executed, so the prepared version and
                            // image should be cleared
                            assert_has_cleared_version_and_image();
                        } else {
                            assert_has_not_cleared_version_and_image(upgrade);
                        }

                        expected_flow
                    }
                },
            }
        }

        // Returns the expected local CUP height *after* the upgrade loop.
        // Additionally asserts whether the orchestrator actively persisted the CUP.
        fn expected_local_cup_height(&self, logs: Vec<LogEntry>) -> Option<Height> {
            let needle_has_persisted_cup = "Persisting CUP";
            let logs_assert = LogEntriesAssert::assert_that(logs);
            let assert_has_persisted_cup = || {
                logs_assert.has_only_one_message_containing(&Level::Info, needle_has_persisted_cup);
            };
            let assert_has_not_persisted_cup = || {
                logs_assert.has_exactly_n_messages_containing(
                    0,
                    &Level::Info,
                    needle_has_persisted_cup,
                );
            };

            match &self.has_local_cup {
                Some(local_cup) => {
                    let highest_height_cup =
                        local_cup.max_height(self.has_registry_cup.as_ref().map(|(cup, _)| cup));

                    // The node was already assigned or has just restarted, the local CUP should
                    // always be persisted
                    assert_has_persisted_cup();

                    // The local CUP remains if not leaving, or leaving later
                    match &self.is_leaving {
                        None => Some(highest_height_cup.height),
                        Some(leaving_registry_version)
                            if &highest_height_cup.registry_version < leaving_registry_version =>
                        {
                            Some(highest_height_cup.height)
                        }
                        Some(_) => None,
                    }
                }
                None => {
                    match &self.has_registry_cup {
                        None => {
                            // Being unassigned, the local CUP remains absent
                            assert_has_not_persisted_cup();
                            None
                        }
                        Some((registry_cup, _)) => {
                            // There is a registry CUP, so the node is joining the subnet,
                            // and the local CUP should be persisted
                            assert_has_persisted_cup();
                            Some(registry_cup.height)
                        }
                    }
                }
            }
        }

        // Asserts whether the orchestrator has removed the local CUP and state if necessary.
        fn assert_removed_state_if_necessary(&self, logs: Vec<LogEntry>) {
            let needle_has_removed_state = "Subnet state removed";
            let logs_assert = LogEntriesAssert::assert_that(logs);
            let assert_has_removed_state = || {
                logs_assert.has_only_one_message_containing(&Level::Info, needle_has_removed_state);
            };
            let assert_has_not_removed_state = || {
                logs_assert.has_exactly_n_messages_containing(
                    0,
                    &Level::Info,
                    needle_has_removed_state,
                );
            };

            let Some(highest_cup) = self.highest_cup() else {
                // There is no CUP at all, so we are unassigned and the state is not actively
                // removed
                assert_has_not_removed_state();
                return;
            };

            // The state should be removed only when leaving
            let Some(leaving_registry_version) = &self.is_leaving else {
                assert_has_not_removed_state();
                return;
            };

            if &highest_cup.registry_version < leaving_registry_version {
                // The node is leaving later, so the state should not be removed now
                assert_has_not_removed_state();
                return;
            }

            // The node is leaving now, so the state should be removed
            assert_has_removed_state();
        }

        // Returns whether the replica process should be running after the upgrade loop.
        // Additionally asserts whether the orchestrator has started *new* child processes
        fn should_replica_process_be_running(&self, logs: Vec<LogEntry>) -> bool {
            let logs_assert = LogEntriesAssert::assert_that(logs);
            let assert_has_started = |process_name: &str| {
                logs_assert.has_only_one_message_containing(
                    &Level::Info,
                    &format!("Starting new {} process", process_name),
                );
            };
            let assert_has_not_started = |process_name: &str| {
                logs_assert.has_exactly_n_messages_containing(
                    0,
                    &Level::Info,
                    &format!("Starting new {} process", process_name),
                );
            };
            let assert_has_started_new_processes = || {
                assert_has_started(ReplicaProcess::NAME);
                if matches!(self.subnet_type, SubnetType::CloudEngine) {
                    assert_has_started(IcGatewayProcess::NAME);
                }
            };
            let assert_has_not_started_new_processes = || {
                assert_has_not_started(ReplicaProcess::NAME);
                assert_has_not_started(IcGatewayProcess::NAME);
            };
            match &self.has_local_cup {
                Some(local_cup) => {
                    // If the child processes were started by the previous iteration of the upgrade
                    // loop, they should not be started again.
                    // Though, if there is a recovery CUP of a higher height than the local CUP,
                    // then the *replica* process (not all children) should be started again to pick
                    // up the new CUP.
                    let assert_has_started_new_processes_if_necessary = || match (
                        &self.has_registry_cup,
                        self.were_child_processes_started_previously(),
                        &self.subnet_type,
                    ) {
                        (Some((registry_cup, _)), false, SubnetType::CloudEngine)
                            if registry_cup.height >= local_cup.height =>
                        {
                            assert_has_started(ReplicaProcess::NAME);
                            assert_has_started(IcGatewayProcess::NAME);
                        }
                        (Some((registry_cup, _)), _, _)
                            if registry_cup.height >= local_cup.height =>
                        {
                            assert_has_started(ReplicaProcess::NAME);
                            assert_has_not_started(IcGatewayProcess::NAME);
                        }
                        (_, true, _) => {
                            assert_has_not_started_new_processes();
                        }
                        (_, false, _) => {
                            assert_has_started_new_processes();
                        }
                    };

                    let highest_height_cup =
                        local_cup.max_height(self.has_registry_cup.as_ref().map(|(cup, _)| cup));

                    match (&self.is_leaving, &self.upgrade_to) {
                        (None, None) => {
                            // Not leaving, so the replica process should be started only if
                            // necessary
                            assert_has_started_new_processes_if_necessary();
                            true
                        }
                        (None, Some(upgrade))
                            if highest_height_cup.registry_version < upgrade.registry_version =>
                        {
                            // An upgrade is scheduled but the CUP's registry version has not
                            // reached the upgrade registry version yet, so the child processes
                            // should be started only if not already running
                            assert_has_started_new_processes_if_necessary();
                            true
                        }
                        (None, Some(_upgrade)) => {
                            // An upgrade is scheduled and the CUP's registry version has reached
                            // the upgrade registry version.
                            // Regardless of whether the upgrade version was recalled or not, note
                            // that the implementation does not stop the child processes, it either
                            // returns an error (if recalled) or just issues a reboot. Thus, in this
                            // unit test, we will assert that the child processes are in the same
                            // state as before.
                            assert_has_not_started_new_processes();
                            self.were_child_processes_started_previously()
                        }
                        (Some(leaving_registry_version), None)
                            if &highest_height_cup.registry_version < leaving_registry_version =>
                        {
                            // The node is leaving the subnet, but the CUP's registry version has
                            // not reached the leaving registry version yet, so the child processes
                            // should be started only if not already running
                            assert_has_started_new_processes_if_necessary();
                            true
                        }
                        (Some(_leaving_registry_version), None) => {
                            // The node is leaving the subnet and the CUP's registry version has
                            // reached the leaving registry version, so we are expected to stop the
                            // child processes
                            assert_has_not_started_new_processes();
                            false
                        }
                        (Some(leaving_registry_version), Some(upgrade))
                            if &highest_height_cup.registry_version < leaving_registry_version
                                && highest_height_cup.registry_version
                                    < upgrade.registry_version =>
                        {
                            // Both leaving and upgrade are scheduled, but the CUP's registry version
                            // has not reached either of them yet, so the child processes should be
                            // started only if not already running
                            assert_has_started_new_processes_if_necessary();
                            true
                        }
                        (Some(leaving_registry_version), Some(_upgrade))
                            if &highest_height_cup.registry_version < leaving_registry_version =>
                        {
                            // An upgrade is scheduled and the CUP's registry version has reached
                            // the upgrade registry version.
                            // Regardless of whether the upgrade version was recalled or not, note
                            // that the implementation does not stop the child processes, it either
                            // returns an error (if recalled) or just issues a reboot. Thus, in this
                            // unit test, we will assert that the child processes is in the same
                            // state as before.
                            assert_has_not_started_new_processes();
                            self.were_child_processes_started_previously()
                        }
                        (Some(_leaving_registry_version), Some(_upgrade)) => {
                            // Both leaving and upgrade are scheduled, and the CUP's registry
                            // version has reached the leaving registry version. Regardless of
                            // whether the upgrade registry version has been reached, leaving the
                            // subnet takes precedence, and we are expected to stop the child
                            // processes
                            assert_has_not_started_new_processes();
                            false
                        }
                    }
                }
                None => {
                    match &self.has_registry_cup {
                        None => {
                            // Being unassigned, the child processes should not be running
                            assert_has_not_started_new_processes();
                            false
                        }
                        Some((registry_cup, _)) => {
                            // There is a registry CUP, so the node is joining the subnet

                            // But there could be an upgrade scheduled in the meantime
                            match &self.upgrade_to {
                                None => {
                                    // No upgrade is scheduled, so the child processes should be
                                    // *started*
                                    assert_has_started_new_processes();
                                    true
                                }
                                Some(upgrade)
                                    if registry_cup.registry_version < upgrade.registry_version =>
                                {
                                    // An upgrade is scheduled but the CUP's registry version has
                                    // not reached the upgrade registry version yet, so the child
                                    // processes should be *started*
                                    assert_has_started_new_processes();
                                    true
                                }
                                Some(_upgrade) => {
                                    // This scenario can be interpreted as the unassigned node
                                    // having a different replica version than the subnet's
                                    // We should upgrade before actually starting the child
                                    // processes (or return early if the version was recalled).
                                    assert_has_not_started_new_processes();
                                    false
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    async fn test_upgrade(test_scenario: UpgradeTestScenario) {
        let data_provider = test_scenario.setup_registry();

        let tmp_dir = tempdir().unwrap();
        let tmp_path = tmp_dir.path();
        let logger = InMemoryReplicaLogger::new();
        let mut upgrade_loop = create_upgrade_for_test(
            tmp_path,
            ReplicaLogger::from(&logger),
            test_scenario.clone(),
            data_provider,
        )
        .await;

        let flow_result = upgrade_loop.check().await;
        let logs = logger.drain_logs();

        // Check orchestrator control flow
        match (
            &flow_result,
            &test_scenario.expected_flow(logs.clone(), &upgrade_loop),
        ) {
            (Ok(actual_flow), Ok(expected_flow)) => {
                assert_eq!(actual_flow, expected_flow);
            }
            (
                Err(OrchestratorError::UpgradeError(actual_error)),
                Err(OrchestratorError::UpgradeError(expected_error)),
            ) => {
                // TODO(CON-1631): introduce distinct enum variants to better compare errors
                assert!(actual_error.contains(expected_error));
            }
            (actual, expected) => {
                panic!("Expected flow result {expected:?}, but got {actual:?}. Logs: {logs:#?}");
            }
        }

        // Check new subnet assignment
        let new_subnet_assignment = upgrade_loop.subnet_assignment();
        assert_eq!(
            new_subnet_assignment,
            test_scenario.expected_subnet_assignment(logs.clone()),
        );

        // Check presence/absence of local CUP, including its height, which
        // tests the recovery case where the recovery CUP would overwrite the
        // local CUP
        let cup_path = tmp_path.join("cups").join("cup.types.v1.CatchUpPackage.pb");
        let local_cup_height = std::fs::read(cup_path)
            .map(|bytes| {
                CatchUpPackage::try_from(&pb::CatchUpPackage::decode(&bytes[..]).unwrap())
                    .unwrap()
                    .height()
            })
            .ok();
        assert_eq!(
            local_cup_height,
            test_scenario.expected_local_cup_height(logs.clone())
        );

        // Check that the state was removed if necessary
        test_scenario.assert_removed_state_if_necessary(logs.clone());

        // Check whether the replica process is running or not
        assert_eq!(
            upgrade_loop.is_replica_running(),
            test_scenario.should_replica_process_be_running(logs),
        );
        if matches!(test_scenario.subnet_type, SubnetType::CloudEngine) {
            // For Cloud Engine subnets, ic-gateway should always be running when the replica is
            assert_eq!(
                upgrade_loop.is_ic_gateway_running(),
                upgrade_loop.is_replica_running()
            );
        } else {
            // For other subnets, ic-gateway should never be running
            assert!(!upgrade_loop.is_ic_gateway_running());
        }

        // Asserting further invariants:
        // - Consistent flow/subnet assignment:
        match flow_result {
            Ok(OrchestratorControlFlow::Assigned(flow_subnet_id))
            | Ok(OrchestratorControlFlow::Leaving(flow_subnet_id)) => {
                assert_matches!(new_subnet_assignment, SubnetAssignment::Assigned(assigned_subnet_id) if assigned_subnet_id == flow_subnet_id);
            }
            Ok(OrchestratorControlFlow::Unassigned) => {
                assert_matches!(new_subnet_assignment, SubnetAssignment::Unassigned);
            }
            Ok(OrchestratorControlFlow::Stop) => {
                assert_matches!(
                    new_subnet_assignment,
                    SubnetAssignment::Assigned(_) | SubnetAssignment::Unassigned
                )
            }
            Err(OrchestratorError::UpgradeError(_)) => {}
            Err(_) => {
                panic!("Unexpected error from upgrade loop");
            }
        }
        // - A successful upgrade loop means the subnet assignment cannot be
        // `Unknown`
        assert!(!matches!(new_subnet_assignment, SubnetAssignment::Unknown));
        // - There is a local CUP after the upgrade loop <=> the subnet assignment
        // must be `Assigned`
        assert_eq!(
            local_cup_height.is_some(),
            matches!(new_subnet_assignment, SubnetAssignment::Assigned(_))
        );
        // - The replica process is running <=> the new subnet assignment is
        // `Assigned` AND (EITHER we are not upgrading OR the replica was
        // already started beforehand)
        assert_eq!(
            upgrade_loop.is_replica_running(),
            matches!(new_subnet_assignment, SubnetAssignment::Assigned(_))
                && (matches!(
                    flow_result,
                    Ok(OrchestratorControlFlow::Assigned(_))
                        | Ok(OrchestratorControlFlow::Leaving(_))
                ) || test_scenario.were_child_processes_started_previously())
        );
        // - As an assigned node:
        if new_subnet_assignment != SubnetAssignment::Unassigned {
            // - If the replicator has not yet replicated all versions before init, then we should never
            // be rebooting
            assert!(
                test_scenario
                    .upgrade_to
                    .as_ref()
                    .map(|u| u.has_replicated_versions_before_init)
                    .is_some_and(|has_replicated| has_replicated)
                    || !matches!(flow_result, Ok(OrchestratorControlFlow::Stop))
            );
            // - If the upgrade version was recalled, then we should never be rebooting
            assert!(
                !test_scenario
                    .upgrade_to
                    .as_ref()
                    .map(|u| u.is_recalled)
                    .is_some_and(|is_recalled| is_recalled)
                    || !matches!(flow_result, Ok(OrchestratorControlFlow::Stop))
            );
        }
    }

    #[rstest]
    #[tokio::test]
    async fn test_upgrade_scenarios(
        #[values(NODE_1)] node_id: NodeId,
        #[values(SubnetType::Application, SubnetType::CloudEngine)] subnet_type: SubnetType,
        #[values(ReplicaVersion::from_str("replica_version_0.1").unwrap())] current_replica_version: ReplicaVersion,
        #[values(None)] guestos_version: Option<ReplicaVersion>,
        #[values(
            None,
            Some(CUPScenario {
                height: Height::from(100),
                subnet_id: SUBNET_1,
                registry_version: RegistryVersion::from(10),
            }),
            Some(CUPScenario {
                height: Height::from(1000),
                subnet_id: SUBNET_1,
                registry_version: RegistryVersion::from(100),
            }),
        )]
        has_local_cup: Option<CUPScenario>,
        #[values(
            None,
            Some((
                CUPScenario {
                    height: Height::from(101),
                    subnet_id: SUBNET_1,
                    registry_version: RegistryVersion::from(51),
                },
                RegistryVersion::from(52),
            )),
            Some((
                CUPScenario {
                    height: Height::from(1001),
                    subnet_id: SUBNET_1,
                    registry_version: RegistryVersion::from(100),
                },
                RegistryVersion::from(101),
            )),
        )]
        has_registry_cup: Option<(CUPScenario, RegistryVersion)>,
        // Note: the initial subnet assignment should normally not be `Assigned` if the node has
        // no local CUP and vice versa. However, we still test these combinations to verify that
        // the code behaves correctly even if such invalid states occur.
        // For example, if the node left the subnet and thus set to `Unassigned` but failed to
        // delete the local CUP because of an IO error in the previous upgrade loop, then they would
        // start the loop with a local CUP but with an `Unassigned` initial subnet assignment.
        #[values(
            SubnetAssignment::Unknown,
            SubnetAssignment::Unassigned,
            SubnetAssignment::Assigned(SUBNET_1)
        )]
        initial_subnet_assignment: SubnetAssignment,
        #[values(
            None,
            Some(RegistryVersion::from(5)),
            Some(RegistryVersion::from(50)),
            Some(RegistryVersion::from(100))
        )]
        is_leaving: Option<RegistryVersion>,
        #[values(false, true)] does_upgrade: bool,
        #[values(ReplicaVersion::from_str("replica_version_0.2").unwrap())] upgrade_replica_version: ReplicaVersion,
        #[values(
            RegistryVersion::from(3),
            RegistryVersion::from(5),
            RegistryVersion::from(10),
            RegistryVersion::from(100),
            RegistryVersion::from(150)
        )]
        upgrade_registry_version: RegistryVersion,
        #[values(false, true)] upgrade_is_recalled: bool,
        #[values(false, true)] upgrade_has_replicated_versions_before_init: bool,
    ) {
        let upgrade_to = does_upgrade.then_some(ReplicaUpgradeScenario {
            replica_version: upgrade_replica_version,
            registry_version: upgrade_registry_version,
            is_recalled: upgrade_is_recalled,
            has_replicated_versions_before_init: upgrade_has_replicated_versions_before_init,
        });

        let test_scenario = UpgradeTestScenario {
            node_id,
            subnet_type,
            current_replica_version,
            guestos_version,
            has_local_cup,
            has_registry_cup,
            initial_subnet_assignment,
            is_leaving,
            upgrade_to,
        };

        if test_scenario.has_local_cup.is_none()
            && test_scenario.has_registry_cup.is_none()
            && matches!(
                test_scenario.initial_subnet_assignment,
                SubnetAssignment::Assigned(_)
            )
        {
            // Invalid scenario: having an `Assigned` initial subnet assignment
            // means that the node previously had a local or registry CUP
            return;
        }

        if test_scenario.has_local_cup.is_none()
            && test_scenario.has_registry_cup.is_some()
            && test_scenario.is_leaving.is_some()
        {
            // Untested scenario: being unassigned, seeing a genesis CUP but
            // instantly having to leave (unlikely in practice and complex to
            // test)
            return;
        }

        if let Some(highest_cup) = test_scenario.highest_cup()
            && let Some(leaving_registry_version) = test_scenario.is_leaving
            && highest_cup.registry_version >= leaving_registry_version
        {
            // TODO(CON-1630): leaving scenario is untested for now as it involves
            // mocking state removal and process (replica) management
            return;
        }

        test_upgrade(test_scenario).await;
    }

    /// Reads back the CUP persisted by the orchestrator under `tmp_path`.
    fn read_local_cup(tmp_path: &Path) -> CatchUpPackage {
        let cup_path = tmp_path.join("cups").join("cup.types.v1.CatchUpPackage.pb");
        CatchUpPackage::try_from(
            &pb::CatchUpPackage::decode(&std::fs::read(cup_path).unwrap()[..]).unwrap(),
        )
        .unwrap()
    }

    /// Asserts on the drained `logs` that the replica was restarted exactly `expected_restarts`
    /// times due to the changed subnet ID after a split.
    fn assert_n_post_split_restarts(
        logs: Vec<LogEntry>,
        expected_restarts: usize,
        new_subnet_id: SubnetId,
    ) -> LogEntriesAssert {
        let asserts = LogEntriesAssert::assert_that(logs);
        asserts
            .has_exactly_n_messages_containing(
                expected_restarts,
                &Level::Info,
                &format!("is for a different subnet (subnet_id={new_subnet_id})"),
            )
            .has_exactly_n_messages_containing(
                expected_restarts,
                &Level::Info,
                &format!("Subnet ID changed from {SOURCE_SUBNET_ID} to {new_subnet_id}"),
            )
            .has_exactly_n_messages_containing(
                expected_restarts,
                &Level::Info,
                "Stopping replica process",
            )
            .has_exactly_n_messages_containing(
                expected_restarts,
                &Level::Info,
                "Starting new replica process",
            );
        asserts
    }

    /// Sets up a registry where the source subnet is split into `SOURCE_SUBNET_ID` and
    /// `DESTINATION_SUBNET_ID` at `SPLIT_REGISTRY_VERSION`, and where the node under test is a
    /// member of `new_subnet_id` after the split.
    ///
    /// Both subnets run `replica_version` before the split and `post_split_replica_version`
    /// afterwards. Passing the same version for both means that the split does not come with a
    /// replica version upgrade.
    ///
    /// `node_id`'s record points at `node_server_addr` and `other_node_id`'s record at
    /// `other_node_server_addr`, such that tests can control which CUP each peer serves.
    fn setup_registry_for_split(
        (node_id, node_server_addr): (NodeId, SocketAddr),
        (other_node_id, other_node_server_addr): (NodeId, SocketAddr),
        replica_version: &ReplicaVersion,
        post_split_replica_version: &ReplicaVersion,
        new_subnet_id: SubnetId,
    ) -> Arc<ProtoRegistryDataProvider> {
        let other_subnet_id = if new_subnet_id == SOURCE_SUBNET_ID {
            DESTINATION_SUBNET_ID
        } else {
            SOURCE_SUBNET_ID
        };
        let no_recalled_replica_versions = Vec::<String>::new();

        let data_provider = Arc::new(ProtoRegistryDataProvider::new());
        add_root_subnet_id_to_provider(&data_provider, RegistryVersion::from(1), SUBNET_42);
        add_subnet_list_record(&data_provider, 1, vec![SUBNET_42, SOURCE_SUBNET_ID]);
        add_replica_version_to_provider(&data_provider, RegistryVersion::from(1), replica_version);
        if post_split_replica_version != replica_version {
            add_replica_version_to_provider(
                &data_provider,
                RegistryVersion::from(1),
                post_split_replica_version,
            );
        }

        // Before the split, both nodes are members of the source subnet.
        add_subnet_record_to_provider(
            &data_provider,
            RegistryVersion::from(1),
            SOURCE_SUBNET_ID,
            SubnetType::Application,
            [node_id, other_node_id],
            replica_version,
            &no_recalled_replica_versions,
        );

        if post_split_replica_version != replica_version {
            // Simulate that the subnet received a replica version upgrade just before the split,
            // which will be caught exactly at the same CUP as the post-split one.
            // (Upgrading the subnet at the same version as the split would not be realistic, but
            // doing it beforehand is totally valid)
            add_subnet_record_to_provider(
                &data_provider,
                SPLIT_REGISTRY_VERSION - RegistryVersion::from(1),
                SOURCE_SUBNET_ID,
                SubnetType::Application,
                [node_id, other_node_id],
                post_split_replica_version,
                &no_recalled_replica_versions,
            );
        }

        // The split itself: the source subnet's CUP contents record is marked with
        // `CupType::SubnetSplitting`, and the two nodes end up in different subnets. The former is
        // how the orchestrator detects the pending split.
        add_subnet_list_record(
            &data_provider,
            SPLIT_REGISTRY_VERSION.get(),
            vec![SUBNET_42, SOURCE_SUBNET_ID, DESTINATION_SUBNET_ID],
        );
        add_subnet_splitting_record(
            &data_provider,
            SPLIT_REGISTRY_VERSION,
            DESTINATION_SUBNET_ID,
        );
        for (subnet_id, member) in [(new_subnet_id, node_id), (other_subnet_id, other_node_id)] {
            add_subnet_record_to_provider(
                &data_provider,
                SPLIT_REGISTRY_VERSION,
                subnet_id,
                SubnetType::Application,
                [member],
                post_split_replica_version,
                &no_recalled_replica_versions,
            );
        }

        for (node, addr) in [
            (node_id, node_server_addr),
            (other_node_id, other_node_server_addr),
        ] {
            data_provider
                .add(
                    &make_node_record_key(node),
                    RegistryVersion::from(1),
                    Some(node_record_serving(addr)),
                )
                .unwrap();
        }

        data_provider
    }

    /// Simulates a subnet split, without a replica version upgrade, from the point of view of a
    /// node that ends up either in the source subnet or in the destination subnet.
    ///
    /// The iteration adopting the post-split CUP must restart the replica if and only if we ended
    /// up in the destination subnet. A further iteration must then be a no-op, i.e. the replica
    /// must not be restarted over and over again for the same post-split CUP.
    #[rstest]
    #[case::stays_in_source(SOURCE_SUBNET_ID)]
    #[case::moves_to_destination(DESTINATION_SUBNET_ID)]
    #[tokio::test]
    async fn test_subnet_split_scenarios(#[case] new_subnet_id: SubnetId) {
        let node_id = NODE_1;
        let other_node_id = NODE_2;
        let current_replica_version = ReplicaVersion::try_from("replica_version_0.1").unwrap();
        let local_cup_height = Height::from(100);
        let post_split_cup_height = Height::from(200);
        // Only destination replicas need to be restarted, because only their subnet ID changes.
        let should_restart_replica = new_subnet_id != SOURCE_SUBNET_ID;

        let (server_addr, _served_cup) = start_cup_server(pb::CatchUpPackage::from(
            make_post_split_cup(vec![node_id], post_split_cup_height, new_subnet_id),
        ))
        .await;

        let test_scenario = UpgradeTestScenario {
            node_id,
            subnet_type: SubnetType::Application,
            current_replica_version: current_replica_version.clone(),
            guestos_version: None,
            has_local_cup: Some(CUPScenario {
                height: local_cup_height,
                subnet_id: SOURCE_SUBNET_ID,
                registry_version: RegistryVersion::from(5),
            }),
            has_registry_cup: None,
            // The child processes were started by a previous iteration of the upgrade loop, such
            // that a restart is observable.
            initial_subnet_assignment: SubnetAssignment::Assigned(SOURCE_SUBNET_ID),
            is_leaving: None,
            upgrade_to: None,
        };
        let data_provider = setup_registry_for_split(
            (node_id, server_addr),
            (other_node_id, server_addr),
            &current_replica_version,
            // The split does not come with a replica version upgrade.
            &current_replica_version,
            new_subnet_id,
        );

        let tmp_dir = tempdir().unwrap();
        let tmp_path = tmp_dir.path();
        let logger = InMemoryReplicaLogger::new();
        let mut upgrade_loop = create_upgrade_for_test(
            tmp_path,
            ReplicaLogger::from(&logger),
            test_scenario,
            data_provider,
        )
        .await
        .with_subnet_aware_cup_verifier();
        assert!(upgrade_loop.is_replica_running());

        let local_cup = || read_local_cup(tmp_path);

        // The iteration adopting the post-split CUP of our own subnet. The pending split recorded
        // in the registry reroutes the peer selection from the local CUP's subnet to our new
        // subnet.
        assert_eq!(
            upgrade_loop.check().await.unwrap(),
            OrchestratorControlFlow::Assigned(new_subnet_id)
        );
        assert_eq!(
            upgrade_loop.subnet_assignment(),
            SubnetAssignment::Assigned(new_subnet_id)
        );
        assert_eq!(local_cup().height(), post_split_cup_height);
        assert_eq!(
            local_cup().subnet_splitting_status(),
            SubnetSplittingStatus::PostSplit(PostSplitArgs { new_subnet_id })
        );
        assert!(upgrade_loop.is_replica_running());

        // One more iteration: the post-split CUP is already applied and the peer doesn't serve a
        // higher one, so nothing should happen anymore. In particular, the replica must not be
        // restarted again.
        assert_eq!(
            upgrade_loop.check().await.unwrap(),
            OrchestratorControlFlow::Assigned(new_subnet_id)
        );
        assert_eq!(
            upgrade_loop.subnet_assignment(),
            SubnetAssignment::Assigned(new_subnet_id)
        );
        assert_eq!(local_cup().height(), post_split_cup_height);
        assert_eq!(
            local_cup().subnet_splitting_status(),
            SubnetSplittingStatus::PostSplit(PostSplitArgs { new_subnet_id })
        );
        assert!(upgrade_loop.is_replica_running());

        // `drain_logs` consumes the logger, and the upgrade loop, the CUP provider and the process
        // managers each log through their own clone of it. So assert on the totals of all
        // iterations at once, which is unambiguous as every asserted message is expected in
        // exactly one of them.
        let expected_restarts = usize::from(should_restart_replica);
        assert_n_post_split_restarts(logger.drain_logs(), expected_restarts, new_subnet_id);
    }

    /// Rare scenario: a replica version upgrade was scheduled just before the split and is observed
    /// at the post-split CUP.
    ///
    /// Whether the node ends up in the source or in the destination subnet, it should execute the
    /// upgrade as soon as it sees that CUP. In particular, a destination node must *not* be
    /// restarted the usual way: it reboots into the new replica version instead.
    /// Source nodes must also reboot into the new version, but they are not restarted normally
    /// anyway.
    #[rstest]
    #[case::source_subnet(SOURCE_SUBNET_ID)]
    #[case::destination_subnet(DESTINATION_SUBNET_ID)]
    #[tokio::test]
    async fn test_subnet_split_with_upgrade_executes_upgrade_instead_of_restarting(
        #[case] new_subnet_id: SubnetId,
    ) {
        let node_id = NODE_1;
        let other_node_id = NODE_2;
        let current_replica_version = ReplicaVersion::try_from("replica_version_0.1").unwrap();
        let upgrade_replica_version = ReplicaVersion::try_from("replica_version_0.2").unwrap();
        let post_split_cup_height = Height::from(200);

        // The peer serves the post-split CUP of our own subnet right away.
        let (server_addr, _served_cup) = start_cup_server(pb::CatchUpPackage::from(
            make_post_split_cup(vec![node_id], post_split_cup_height, new_subnet_id),
        ))
        .await;

        let test_scenario = UpgradeTestScenario {
            node_id,
            subnet_type: SubnetType::Application,
            current_replica_version: current_replica_version.clone(),
            guestos_version: None,
            has_local_cup: Some(CUPScenario {
                height: Height::from(100),
                subnet_id: SOURCE_SUBNET_ID,
                // Lower than [`SPLIT_REGISTRY_VERSION - 1`], such that the local CUP alone would
                // not trigger the upgrade: only the post-split CUP does.
                registry_version: RegistryVersion::from(5),
            }),
            has_registry_cup: None,
            // The child processes were started by a previous iteration of the upgrade loop, such
            // that a restart would be observable.
            initial_subnet_assignment: SubnetAssignment::Assigned(SOURCE_SUBNET_ID),
            is_leaving: None,
            upgrade_to: Some(ReplicaUpgradeScenario {
                replica_version: upgrade_replica_version.clone(),
                registry_version: SPLIT_REGISTRY_VERSION - RegistryVersion::from(1),
                is_recalled: false,
                has_replicated_versions_before_init: true,
            }),
        };
        let data_provider = setup_registry_for_split(
            (node_id, server_addr),
            (other_node_id, server_addr),
            &current_replica_version,
            // Both halves of the split are upgraded at the split.
            &upgrade_replica_version,
            new_subnet_id,
        );

        // Manually replace the mocked registry replicator as `create_upgrade_for_test` otherwise
        // expects it not to be called, because according to the test scenario, the highest CUP has
        // not reached the upgrade registry version yet. However `create_upgrade_for_test` does not
        // take into account CUPs from peers (which is the point of this test).
        let mut registry_replicator = MockRegistryReplicatorForUpgrade::new();
        registry_replicator
            .expect_has_replicated_all_versions_certified_before_init()
            .times(1)
            .return_const(true);

        let tmp_dir = tempdir().unwrap();
        let tmp_path = tmp_dir.path();
        let logger = InMemoryReplicaLogger::new();
        let mut upgrade_loop = create_upgrade_for_test(
            tmp_path,
            ReplicaLogger::from(&logger),
            test_scenario,
            data_provider,
        )
        .await
        .with_registry_replicator(Arc::new(registry_replicator))
        .with_subnet_aware_cup_verifier();
        assert!(upgrade_loop.is_replica_running());

        // Seeing the post-split CUP makes us reboot into the new replica version.
        assert_eq!(
            upgrade_loop.check().await.unwrap(),
            OrchestratorControlFlow::Stop
        );
        assert_eq!(
            upgrade_loop.subnet_assignment(),
            SubnetAssignment::Assigned(new_subnet_id)
        );
        // The upgrade was executed, so the prepared version and the image were consumed.
        assert_eq!(upgrade_loop.get_prepared_version(), None);
        assert!(!upgrade_loop.image_path().exists());

        // The post-split CUP was still persisted, such that the replica of the new version picks up
        // the new DKG material once it comes back up.
        let local_cup = read_local_cup(tmp_path);
        assert_eq!(local_cup.height(), post_split_cup_height);
        assert_eq!(
            local_cup.subnet_splitting_status(),
            SubnetSplittingStatus::PostSplit(PostSplitArgs { new_subnet_id })
        );

        LogEntriesAssert::assert_that(logger.drain_logs())
            .has_only_one_message_containing(
                &Level::Info,
                &format!(
                    "Starting version upgrade at CUP registry version {SPLIT_REGISTRY_VERSION}: {current_replica_version} -> {upgrade_replica_version}"
                ),
            )
            // A destination node still detects that the CUP is for its new subnet, ...
            .has_exactly_n_messages_containing(
                usize::from(new_subnet_id != SOURCE_SUBNET_ID),
                &Level::Info,
                &format!("is for a different subnet (subnet_id={new_subnet_id})"),
            )
            // ... but it must reboot into the new version rather than take the usual restart path.
            .has_exactly_n_messages_containing(0, &Level::Info, "Subnet ID changed from")
            .has_exactly_n_messages_containing(0, &Level::Info, "Stopping replica process")
            .has_exactly_n_messages_containing(0, &Level::Info, "Starting new replica process");
    }

    /// Scenario where one half of the split moves past the split, while the other half — the
    /// node's own post-split subnet — never produces its post-split CUP because of a bug, until it
    /// is eventually recovered.
    ///
    /// The node's own (stuck) peers serve the source chain's *pre-split* CUP, and the healthy
    /// half's peers serve a new `NotScheduled` CUP that was created one interval after the
    /// post-split CUP. The node must never adopt the healthy half's CUP. Otherwise it would
    /// eventually consider itself removed from that subnet and delete the state that only the
    /// stuck half holds.
    ///
    /// Until the stuck subnet is recovered, the node must hold position — track (only) its own
    /// subnet's chain and keep the replica running — including across an orchestrator restart. A
    /// destination node keeps its local CUP and is effectively `Leaving` the source subnet in the
    /// meantime.
    ///
    /// Eventually, the stuck subnet is recovered: a recovery CUP contents record overwrites the
    /// stuck subnet's record — for the source subnet, this overwrites the *splitting* record,
    /// which the pending-split detection must still find at the lower registry versions. The node
    /// must build the registry CUP of its post-split subnet and adopt it through the usual
    /// recovery path, restarting the replica exactly once.
    #[rstest]
    #[case::node_stays_in_stuck_source(SOURCE_SUBNET_ID)]
    #[case::node_moves_to_stuck_destination(DESTINATION_SUBNET_ID)]
    #[tokio::test]
    async fn test_node_of_stuck_subnet_holds_position_until_recovery(
        #[case] stuck_subnet_id: SubnetId,
    ) {
        let node_id = NODE_1;
        let other_node_id = NODE_2;
        let moves_to_destination = stuck_subnet_id == DESTINATION_SUBNET_ID;
        let healthy_subnet_id = if moves_to_destination {
            SOURCE_SUBNET_ID
        } else {
            DESTINATION_SUBNET_ID
        };
        let current_replica_version = ReplicaVersion::try_from("replica_version_0.1").unwrap();
        let local_cup_height = Height::from(100);
        let healthy_chain_height = Height::from(300);
        let recovery_cup_height = Height::from(400);
        let recovery_registry_version = SPLIT_REGISTRY_VERSION + RegistryVersion::from(4);

        // Our own (stuck) peer serves the source chain's latest pre-split CUP.
        let (stuck_server_addr, _stuck_served_cup) = start_cup_server(pb::CatchUpPackage::from(
            make_pre_split_source_cup(vec![node_id, other_node_id], local_cup_height),
        ))
        .await;
        // The healthy half's peers serve its post-split-era chain, which keeps growing.
        let (healthy_server_addr, _healthy_served_cup) =
            start_cup_server(pb::CatchUpPackage::from(make_splitting_cup_for_test(
                vec![other_node_id],
                healthy_chain_height,
                SPLIT_REGISTRY_VERSION,
                // Notice we get past the healthy half's post-split CUP
                SubnetSplittingStatus::NotScheduled,
                /*signer_subnet_id=*/ healthy_subnet_id,
            )))
            .await;

        let test_scenario = UpgradeTestScenario {
            node_id,
            subnet_type: SubnetType::Application,
            current_replica_version: current_replica_version.clone(),
            guestos_version: None,
            has_local_cup: Some(CUPScenario {
                height: local_cup_height,
                subnet_id: SOURCE_SUBNET_ID,
                registry_version: RegistryVersion::from(5),
            }),
            has_registry_cup: None,
            initial_subnet_assignment: SubnetAssignment::Assigned(SOURCE_SUBNET_ID),
            is_leaving: None,
            upgrade_to: None,
        };
        let data_provider = setup_registry_for_split(
            (node_id, stuck_server_addr),
            (other_node_id, healthy_server_addr),
            &current_replica_version,
            &current_replica_version,
            /*new_subnet_id=*/ stuck_subnet_id,
        );

        let tmp_dir = tempdir().unwrap();
        let tmp_path = tmp_dir.path();
        let logger = InMemoryReplicaLogger::new();

        let local_cup = || read_local_cup(tmp_path);

        let held_flow = if moves_to_destination {
            OrchestratorControlFlow::Leaving(SOURCE_SUBNET_ID)
        } else {
            OrchestratorControlFlow::Assigned(SOURCE_SUBNET_ID)
        };

        let mut total_iterations = 0;
        // The second upgrade loop simulates an orchestrator restart over the same directories.
        for iterations in [3, 2] {
            let mut upgrade_loop = create_upgrade_for_test(
                tmp_path,
                ReplicaLogger::from(&logger),
                test_scenario.clone(),
                data_provider.clone(),
            )
            .await
            .with_subnet_aware_cup_verifier();
            assert!(upgrade_loop.is_replica_running());

            for _ in 0..iterations {
                total_iterations += 1;
                assert_eq!(upgrade_loop.check().await.unwrap(), held_flow);
                assert_eq!(
                    upgrade_loop.subnet_assignment(),
                    SubnetAssignment::Assigned(SOURCE_SUBNET_ID)
                );
                assert_eq!(local_cup().height(), local_cup_height);
                assert!(upgrade_loop.is_replica_running());
            }
        }

        // Recovery of the stuck subnet: a recovery CUP contents record overwrites the stuck
        // subnet's record.
        add_registry_cup_to_provider(
            &data_provider,
            recovery_registry_version,
            &CUPScenario {
                height: recovery_cup_height,
                subnet_id: stuck_subnet_id,
                registry_version: recovery_registry_version,
            },
            [node_id],
        );

        // Restart the orchestrator once more; this stands in for the registry replicator having
        // fetched the new registry contents in the meantime.
        let mut upgrade_loop = create_upgrade_for_test(
            tmp_path,
            ReplicaLogger::from(&logger),
            test_scenario.clone(),
            data_provider.clone(),
        )
        .await
        .with_subnet_aware_cup_verifier();
        assert!(upgrade_loop.is_replica_running());

        // The first iteration builds and adopts the (unsigned) registry CUP of our post-split
        // subnet and restarts the replica, like for any recovery.
        total_iterations += 1;
        assert_eq!(
            upgrade_loop.check().await.unwrap(),
            OrchestratorControlFlow::Assigned(stuck_subnet_id)
        );
        assert_eq!(
            upgrade_loop.subnet_assignment(),
            SubnetAssignment::Assigned(stuck_subnet_id)
        );
        assert_eq!(local_cup().height(), recovery_cup_height);
        assert_eq!(
            local_cup().subnet_splitting_status(),
            SubnetSplittingStatus::NotScheduled
        );
        assert!(upgrade_loop.is_replica_running());

        // A further iteration is a no-op: in particular, the replica is not restarted again.
        total_iterations += 1;
        assert_eq!(
            upgrade_loop.check().await.unwrap(),
            OrchestratorControlFlow::Assigned(stuck_subnet_id)
        );
        assert_eq!(local_cup().height(), recovery_cup_height);
        assert!(upgrade_loop.is_replica_running());

        // A destination node fetches its stuck peer's pre-split CUP and rejects it on every
        // iteration, as it does not verify under the destination subnet's key; a staying node
        // accepts it, as it is a legitimate CUP of its own subnet. Neither ever adopts the healthy
        // half's CUPs, and the replica is restarted exactly once, by the recovery.
        let expected_rejections = if moves_to_destination {
            total_iterations
        } else {
            0
        };
        LogEntriesAssert::assert_that(logger.drain_logs())
            .has_exactly_n_messages_containing(
                expected_rejections,
                &Level::Warning,
                "Failed to verify CUP from peer",
            )
            .has_exactly_n_messages_containing(
                usize::from(moves_to_destination),
                &Level::Info,
                &format!("is for a different subnet (subnet_id={stuck_subnet_id})"),
            )
            .has_exactly_n_messages_containing(
                usize::from(moves_to_destination),
                &Level::Info,
                &format!("Subnet ID changed from {SOURCE_SUBNET_ID} to {stuck_subnet_id}"),
            )
            .has_exactly_n_messages_containing(1, &Level::Info, "Found higher unsigned CUP")
            .has_exactly_n_messages_containing(1, &Level::Info, "Stopping replica process")
            .has_exactly_n_messages_containing(1, &Level::Info, "Starting new replica process");
    }

    /// The other perspective of [`test_node_of_stuck_subnet_holds_position_until_recovery`]: the
    /// node's own post-split subnet is healthy and moves past the split, while the other half
    /// stays stuck (its peers keep serving the source chain's *pre-split* CUP).
    ///
    /// The node must adopt its own subnet's first served CUP (restarting the replica if and only
    /// if it ended up in the destination subnet) and then keep tracking its subnet's regular
    /// `NotScheduled` CUPs, completely undisturbed by the stuck half: its peers are never
    /// contacted, since the node selects peers from its own post-split subnet only.
    ///
    /// A node that is a bit late may never see the post-split CUP: by the time it catches up, its
    /// (healthy) subnet only serves later, regular `NotScheduled` CUPs. Adopting one of those must
    /// restart the replica all the same, since the subnet ID changed — this is the
    /// `misses_post_split_cup` variant, where the first served CUP is already `NotScheduled`.
    #[rstest]
    #[case::stays_via_post_split_cup(SOURCE_SUBNET_ID, true)]
    #[case::stays_late_and_misses_post_split_cup(SOURCE_SUBNET_ID, false)]
    #[case::moves_via_post_split_cup(DESTINATION_SUBNET_ID, true)]
    #[case::moves_late_and_misses_post_split_cup(DESTINATION_SUBNET_ID, false)]
    #[tokio::test]
    async fn test_node_of_healthy_subnet_moves_on_while_other_half_is_stuck(
        #[case] healthy_subnet_id: SubnetId,
        #[case] via_post_split_cup: bool,
    ) {
        let node_id = NODE_1;
        let other_node_id = NODE_2;
        let moves_to_destination = healthy_subnet_id == DESTINATION_SUBNET_ID;
        let current_replica_version = ReplicaVersion::try_from("replica_version_0.1").unwrap();
        let post_split_cup_height = Height::from(200);
        let post_summary_cup_height = Height::from(300);

        let first_cup_status = if via_post_split_cup {
            SubnetSplittingStatus::PostSplit(PostSplitArgs {
                new_subnet_id: healthy_subnet_id,
            })
        } else {
            // The node is late: its subnet already moved past the split and only serves regular
            // CUPs.
            SubnetSplittingStatus::NotScheduled
        };
        // Our own (healthy) peer serves our subnet's first CUP after the split.
        let (healthy_server_addr, healthy_served_cup) =
            start_cup_server(pb::CatchUpPackage::from(make_splitting_cup_for_test(
                vec![node_id],
                post_split_cup_height,
                SPLIT_REGISTRY_VERSION,
                first_cup_status,
                /*signer_subnet_id=*/ healthy_subnet_id,
            )))
            .await;
        // The stuck half's peers keep serving the source chain's latest pre-split CUP.
        let (stuck_server_addr, _stuck_served_cup) = start_cup_server(pb::CatchUpPackage::from(
            make_pre_split_source_cup(vec![node_id, other_node_id], Height::from(150)),
        ))
        .await;

        let test_scenario = UpgradeTestScenario {
            node_id,
            subnet_type: SubnetType::Application,
            current_replica_version: current_replica_version.clone(),
            guestos_version: None,
            has_local_cup: Some(CUPScenario {
                height: Height::from(100),
                subnet_id: SOURCE_SUBNET_ID,
                registry_version: RegistryVersion::from(5),
            }),
            has_registry_cup: None,
            initial_subnet_assignment: SubnetAssignment::Assigned(SOURCE_SUBNET_ID),
            is_leaving: None,
            upgrade_to: None,
        };
        let data_provider = setup_registry_for_split(
            (node_id, healthy_server_addr),
            (other_node_id, stuck_server_addr),
            &current_replica_version,
            &current_replica_version,
            /*new_subnet_id=*/ healthy_subnet_id,
        );

        let tmp_dir = tempdir().unwrap();
        let tmp_path = tmp_dir.path();
        let logger = InMemoryReplicaLogger::new();
        let mut upgrade_loop = create_upgrade_for_test(
            tmp_path,
            ReplicaLogger::from(&logger),
            test_scenario,
            data_provider,
        )
        .await
        .with_subnet_aware_cup_verifier();
        assert!(upgrade_loop.is_replica_running());

        let local_cup = || read_local_cup(tmp_path);

        // The first iteration adopts our own subnet's first CUP after the split.
        assert_eq!(
            upgrade_loop.check().await.unwrap(),
            OrchestratorControlFlow::Assigned(healthy_subnet_id)
        );
        assert_eq!(
            upgrade_loop.subnet_assignment(),
            SubnetAssignment::Assigned(healthy_subnet_id)
        );
        assert_eq!(local_cup().height(), post_split_cup_height);
        assert_eq!(local_cup().subnet_splitting_status(), first_cup_status);
        assert!(upgrade_loop.is_replica_running());

        // Our subnet moves on: the next summary produces a regular `NotScheduled` CUP.
        *healthy_served_cup.lock().unwrap() =
            pb::CatchUpPackage::from(make_splitting_cup_for_test(
                vec![node_id],
                post_summary_cup_height,
                SPLIT_REGISTRY_VERSION,
                SubnetSplittingStatus::NotScheduled,
                /*signer_subnet_id=*/ healthy_subnet_id,
            ));

        // The split is behind us now: the regular CUP is adopted without any further restart.
        assert_eq!(
            upgrade_loop.check().await.unwrap(),
            OrchestratorControlFlow::Assigned(healthy_subnet_id)
        );
        assert_eq!(
            upgrade_loop.subnet_assignment(),
            SubnetAssignment::Assigned(healthy_subnet_id)
        );
        assert_eq!(local_cup().height(), post_summary_cup_height);
        assert_eq!(
            local_cup().subnet_splitting_status(),
            SubnetSplittingStatus::NotScheduled
        );
        assert!(upgrade_loop.is_replica_running());

        // A further iteration is a no-op.
        assert_eq!(
            upgrade_loop.check().await.unwrap(),
            OrchestratorControlFlow::Assigned(healthy_subnet_id)
        );
        assert_eq!(local_cup().height(), post_summary_cup_height);
        assert!(upgrade_loop.is_replica_running());

        // The stuck half's peers were never contacted (no CUP ever failed verification), and the
        // replica was restarted at most once: by the adoption of the first CUP of our post-split
        // subnet, if and only if we ended up in the destination subnet.
        let expected_restarts = usize::from(moves_to_destination);
        assert_n_post_split_restarts(logger.drain_logs(), expected_restarts, healthy_subnet_id)
            .has_exactly_n_messages_containing(
                0,
                &Level::Warning,
                "Failed to verify CUP from peer",
            );
    }

    /// If a previous iteration persisted a recovery CUP but failed before restarting the replica,
    /// the next iteration must still restart it, even though the local CUP is not newer than the
    /// latest CUP anymore.
    #[tokio::test]
    async fn test_replica_restarted_if_recovery_cup_persisted_without_restart() {
        let local_cup_height = Height::from(100);
        let test_scenario = UpgradeTestScenario {
            node_id: NODE_1,
            subnet_type: SubnetType::Application,
            current_replica_version: ReplicaVersion::from_str("replica_version_0.1").unwrap(),
            guestos_version: None,
            // The (unsigned) recovery CUP, already persisted by the previous iteration.
            has_local_cup: Some(CUPScenario {
                height: local_cup_height,
                subnet_id: SUBNET_1,
                registry_version: RegistryVersion::from(10),
            }),
            has_registry_cup: None,
            initial_subnet_assignment: SubnetAssignment::Assigned(SUBNET_1),
            is_leaving: None,
            upgrade_to: None,
        };
        let data_provider = test_scenario.setup_registry();

        let tmp_dir = tempdir().unwrap();
        let tmp_path = tmp_dir.path();
        let logger = InMemoryReplicaLogger::new();
        let mut upgrade_loop = create_upgrade_for_test(
            tmp_path,
            ReplicaLogger::from(&logger),
            test_scenario.clone(),
            data_provider,
        )
        .await;

        // The replica is still running with the CUP from before the recovery.
        upgrade_loop.processes_manager.stop_all().unwrap();
        upgrade_loop
            .processes_manager
            .start_all(
                test_scenario.platform_version(),
                SUBNET_1,
                &make_local_cup(Height::from(50), SUBNET_1, RegistryVersion::from(10)),
                RegistryVersion::from(10),
            )
            .unwrap();

        assert_eq!(
            upgrade_loop.check().await.unwrap(),
            OrchestratorControlFlow::Assigned(SUBNET_1)
        );

        assert!(upgrade_loop.is_replica_running());
        assert_eq!(read_local_cup(tmp_path).height(), local_cup_height);
        LogEntriesAssert::assert_that(logger.drain_logs())
            .has_only_one_message_containing(
                &Level::Info,
                "Restarting replica process: Found higher unsigned CUP (height 100 > 50)",
            )
            // One stop and start each from simulating the old replica above, and one each from
            // the restart.
            .has_exactly_n_messages_containing(2, &Level::Info, "Stopping replica process")
            .has_exactly_n_messages_containing(2, &Level::Info, "Starting new replica process");
    }

    #[tokio::test]
    async fn test_ignore_recalled_versions_if_nns() {
        let test_scenario = UpgradeTestScenario {
            node_id: NODE_1,
            subnet_type: SubnetType::System,
            current_replica_version: ReplicaVersion::from_str("replica_version_0.1").unwrap(),
            guestos_version: None,
            has_local_cup: Some(CUPScenario {
                height: Height::from(100),
                // Set as the NNS subnet in `setup_registry`
                subnet_id: SUBNET_42,
                registry_version: RegistryVersion::from(10),
            }),
            has_registry_cup: None,
            initial_subnet_assignment: SubnetAssignment::Unknown,
            is_leaving: None,
            upgrade_to: Some(ReplicaUpgradeScenario {
                replica_version: ReplicaVersion::from_str("replica_version_0.2").unwrap(),
                registry_version: RegistryVersion::from(10),
                is_recalled: true,
                has_replicated_versions_before_init: false,
            }),
        };

        let data_provider = test_scenario.setup_registry();

        let tmp_dir = tempdir().unwrap();
        let tmp_path = tmp_dir.path();
        let logger = InMemoryReplicaLogger::new();
        let mut upgrade_loop = create_upgrade_for_test(
            tmp_path,
            ReplicaLogger::from(&logger),
            test_scenario.clone(),
            data_provider,
        )
        .await;

        let flow_result = upgrade_loop.check().await;

        // Assert that despite the replicator not having replicated all versions before init,
        // and the version being recalled, we proceed with upgrading as it is the NNS subnet.
        assert_matches!(flow_result, Ok(OrchestratorControlFlow::Stop));
    }

    #[tokio::test]
    async fn test_ignore_up_to_date_replicator_after_timeout() {
        let test_scenario = UpgradeTestScenario {
            node_id: NODE_1,
            subnet_type: SubnetType::Application,
            current_replica_version: ReplicaVersion::from_str("replica_version_0.1").unwrap(),
            guestos_version: None,
            has_local_cup: Some(CUPScenario {
                height: Height::from(100),
                subnet_id: SUBNET_1,
                registry_version: RegistryVersion::from(10),
            }),
            has_registry_cup: None,
            initial_subnet_assignment: SubnetAssignment::Unknown,
            is_leaving: None,
            upgrade_to: Some(ReplicaUpgradeScenario {
                replica_version: ReplicaVersion::from_str("replica_version_0.2").unwrap(),
                registry_version: RegistryVersion::from(10),
                is_recalled: true,
                has_replicated_versions_before_init: false,
            }),
        };

        let data_provider = test_scenario.setup_registry();

        let tmp_dir = tempdir().unwrap();
        let tmp_path = tmp_dir.path();
        let logger = InMemoryReplicaLogger::new();
        let mut upgrade_loop = create_upgrade_for_test(
            tmp_path,
            ReplicaLogger::from(&logger),
            test_scenario.clone(),
            data_provider,
        )
        .await;

        // Ensure we hit the timeout
        tokio::time::sleep(TIMEOUT_IGNORE_UP_TO_DATE_REPLICATOR + Duration::from_secs(2)).await;

        let flow_result = upgrade_loop.check().await;

        // Assert that despite the replicator not having replicated all versions before init,
        // we proceed with the our own view of the registry after the timeout.
        assert_matches!(flow_result, Err(OrchestratorError::UpgradeError(err)) if err.contains("Not upgrading to recalled replica version"));
    }

    fn make_ecdsa_key_id() -> MasterPublicKeyId {
        MasterPublicKeyId::Ecdsa(EcdsaKeyId {
            curve: EcdsaCurve::Secp256k1,
            name: "some_ecdsa_key".to_string(),
        })
    }

    fn make_schnorr_key_id() -> MasterPublicKeyId {
        MasterPublicKeyId::Schnorr(SchnorrKeyId {
            algorithm: SchnorrAlgorithm::Ed25519,
            name: "some_eddsa_key".to_string(),
        })
    }

    fn make_vetkd_key_id() -> MasterPublicKeyId {
        MasterPublicKeyId::VetKd(VetKdKeyId {
            curve: VetKdCurve::Bls12_381_G2,
            name: "some_vetkd_key".to_string(),
        })
    }

    fn make_key_ids_for_all_schemes() -> Vec<MasterPublicKeyId> {
        vec![
            make_ecdsa_key_id(),
            make_schnorr_key_id(),
            make_vetkd_key_id(),
        ]
    }

    fn clone_key_id_with_name(key_id: &MasterPublicKeyId, name: &str) -> MasterPublicKeyId {
        let mut key_id = key_id.clone();
        match key_id {
            MasterPublicKeyId::Ecdsa(ref mut key_id) => key_id.name = name.into(),
            MasterPublicKeyId::Schnorr(ref mut key_id) => key_id.name = name.into(),
            MasterPublicKeyId::VetKd(ref mut key_id) => key_id.name = name.into(),
        }
        key_id
    }

    #[derive(Clone)]
    enum KeyTranscript {
        IDkg(IDkgTranscript),
        NiDkg(NiDkgTranscript),
    }

    fn get_master_key_changed_metric(
        key: &MasterPublicKeyId,
        metrics: &OrchestratorMetrics,
    ) -> u64 {
        metrics
            .master_public_key_changed_errors
            .get_metric_with_label_values(&[&key.to_string()])
            .unwrap()
            .get()
    }

    struct Setup {
        rng: ReproducibleRng,
        tmp: TempDir,
        nidkg_registry_version: Option<u64>,
    }

    impl Setup {
        fn new() -> Self {
            Self::new_with_nidkg_registry_version(None)
        }

        fn new_with_nidkg_registry_version(nidkg_registry_version: Option<u64>) -> Self {
            let tmp = tempdir().expect("Unable to create temp directory");
            let rng = reproducible_rng();
            Self {
                rng,
                tmp,
                nidkg_registry_version,
            }
        }

        fn generate_key_transcript(
            &mut self,
            key_id: &MasterPublicKeyId,
        ) -> (MasterPublicKeyId, KeyTranscript) {
            let transcript = match key_id {
                MasterPublicKeyId::Ecdsa(ecdsa_key_id) => match ecdsa_key_id.curve {
                    EcdsaCurve::Secp256k1 => {
                        self.generate_idkg_key_transcript(AlgorithmId::ThresholdEcdsaSecp256k1)
                    }
                    EcdsaCurve::Secp256r1 => {
                        self.generate_idkg_key_transcript(AlgorithmId::ThresholdEcdsaSecp256r1)
                    }
                },
                MasterPublicKeyId::Schnorr(schnorr_key_id) => match schnorr_key_id.algorithm {
                    SchnorrAlgorithm::Bip340Secp256k1 => {
                        self.generate_idkg_key_transcript(AlgorithmId::ThresholdSchnorrBip340)
                    }

                    SchnorrAlgorithm::Ed25519 => {
                        self.generate_idkg_key_transcript(AlgorithmId::ThresholdEd25519)
                    }
                },
                MasterPublicKeyId::VetKd(_) => self.generate_nidkg_key_transcript(key_id),
            };
            (key_id.clone(), transcript)
        }

        fn generate_idkg_key_transcript(&mut self, alg: AlgorithmId) -> KeyTranscript {
            let env = CanisterThresholdSigTestEnvironment::new(1, &mut self.rng);
            let (dealers, receivers) = env.choose_dealers_and_receivers(
                &IDkgParticipants::AllNodesAsDealersAndReceivers,
                &mut self.rng,
            );
            KeyTranscript::IDkg(generate_key_transcript(
                &env,
                &dealers,
                &receivers,
                alg,
                &mut self.rng,
            ))
        }

        fn generate_nidkg_key_transcript(&mut self, key_id: &MasterPublicKeyId) -> KeyTranscript {
            let MasterPublicKeyId::VetKd(vetkd_key_id) = key_id.clone() else {
                panic!("Can't generate nidkg transcript for {key_id}");
            };
            let mut config = RandomNiDkgConfig::builder()
                .dkg_tag(NiDkgTag::HighThresholdForKey(
                    NiDkgMasterPublicKeyId::VetKd(vetkd_key_id),
                ))
                .subnet_size(4);

            if let Some(version) = self.nidkg_registry_version {
                config = config.registry_version(RegistryVersion::new(version));
            }

            let config = config.build(&mut self.rng);
            let env =
                NiDkgTestEnvironment::new_for_config_with_remote_vault(config.get(), &mut self.rng);
            KeyTranscript::NiDkg(run_ni_dkg_and_create_single_transcript(
                config.get(),
                &env.crypto_components,
            ))
        }

        fn path(&self) -> PathBuf {
            self.tmp.path().join(KEY_CHANGES_FILENAME)
        }
    }

    #[test]
    fn test_key_deletion_raises_alert_all_schemes() {
        for key_id in make_key_ids_for_all_schemes() {
            test_key_deletion_raises_alert(key_id)
        }
    }

    fn test_key_deletion_raises_alert(key_id: MasterPublicKeyId) {
        with_test_replica_logger(|log| {
            let mut setup = Setup::new();
            let key = setup.generate_key_transcript(&key_id);

            let c1 = make_cup_with_key_transcript(Height::from(10), Some(key));
            let c2 = make_cup_with_key_transcript(Height::from(100), None);

            let metrics = OrchestratorMetrics::new(&MetricsRegistry::new());

            let before = get_master_key_changed_metric(&key_id, &metrics);
            compare_master_public_keys(&c1, &c2, &metrics, setup.path(), &log);
            let after = get_master_key_changed_metric(&key_id, &metrics);

            assert_eq!(before + 1, after);

            let metrics_new = OrchestratorMetrics::new(&MetricsRegistry::new());
            report_master_public_key_changed_metric(setup.path(), &metrics_new).unwrap();
            let after_restart = get_master_key_changed_metric(&key_id, &metrics_new);

            assert_eq!(after_restart, after);

            // If there are no persisted metrics we should not report anything
            let metrics_new = OrchestratorMetrics::new(&MetricsRegistry::new());
            let path = setup.path().parent().unwrap().join("test");
            report_master_public_key_changed_metric(path, &metrics_new).unwrap();
            let non_existent = get_master_key_changed_metric(&key_id, &metrics_new);

            assert_eq!(non_existent, 0);
        });
    }

    #[test]
    fn test_key_change_raises_alert_all_schemes() {
        for key_id in make_key_ids_for_all_schemes() {
            test_key_change_raises_alert(key_id)
        }
    }

    fn test_key_change_raises_alert(key_id: MasterPublicKeyId) {
        with_test_replica_logger(|log| {
            let mut setup = Setup::new();
            let key1 = setup.generate_key_transcript(&key_id);
            let key2 = setup.generate_key_transcript(&key_id);

            let c1 = make_cup_with_key_transcript(Height::from(10), Some(key1));
            let c2 = make_cup_with_key_transcript(Height::from(100), Some(key2));

            let metrics = OrchestratorMetrics::new(&MetricsRegistry::new());

            let before = get_master_key_changed_metric(&key_id, &metrics);
            compare_master_public_keys(&c1, &c2, &metrics, setup.path(), &log);
            let after = get_master_key_changed_metric(&key_id, &metrics);

            assert_eq!(before + 1, after);
        });
    }

    #[test]
    fn test_key_unchanged_does_not_raise_alert_all_schemes() {
        for key_id in make_key_ids_for_all_schemes() {
            test_key_unchanged_does_not_raise_alert(key_id)
        }
    }

    fn test_key_unchanged_does_not_raise_alert(key_id: MasterPublicKeyId) {
        with_test_replica_logger(|log| {
            let mut setup = Setup::new();
            let key = setup.generate_key_transcript(&key_id);

            let c1 = make_cup_with_key_transcript(Height::from(10), Some(key.clone()));
            let c2 = make_cup_with_key_transcript(Height::from(100), Some(key));

            let metrics = OrchestratorMetrics::new(&MetricsRegistry::new());

            let before = get_master_key_changed_metric(&key_id, &metrics);
            compare_master_public_keys(&c1, &c2, &metrics, setup.path(), &log);
            let after = get_master_key_changed_metric(&key_id, &metrics);

            assert_eq!(before, after);
        });
    }

    #[test]
    fn test_key_id_change_raises_alert_all_schemes() {
        for key_id in make_key_ids_for_all_schemes() {
            test_key_id_change_raises_alert(key_id)
        }
    }

    fn test_key_id_change_raises_alert(key_id1: MasterPublicKeyId) {
        with_test_replica_logger(|log| {
            let mut setup = Setup::new();
            let key = setup.generate_key_transcript(&key_id1);
            let c1 = make_cup_with_key_transcript(Height::from(10), Some(key.clone()));

            let key_id2 = clone_key_id_with_name(&key_id1, "other_key");
            let c2 = if let (MasterPublicKeyId::VetKd(key_id), KeyTranscript::NiDkg(transcript)) =
                (&key_id2, &key.1)
            {
                let mut transcript2 = transcript.clone();
                transcript2.dkg_id.dkg_tag =
                    NiDkgTag::HighThresholdForKey(NiDkgMasterPublicKeyId::VetKd(key_id.clone()));
                make_cup_with_key_transcript(
                    Height::from(100),
                    Some((key_id2, KeyTranscript::NiDkg(transcript2))),
                )
            } else {
                make_cup_with_key_transcript(Height::from(100), Some((key_id2, key.1)))
            };

            let metrics = OrchestratorMetrics::new(&MetricsRegistry::new());

            let before = get_master_key_changed_metric(&key_id1, &metrics);
            compare_master_public_keys(&c1, &c2, &metrics, setup.path(), &log);
            let after = get_master_key_changed_metric(&key_id1, &metrics);

            assert_eq!(before + 1, after);
        });
    }

    #[test]
    fn test_key_created_does_not_raise_alert_all_schemes() {
        for key_id in make_key_ids_for_all_schemes() {
            test_key_created_does_not_raise_alert(key_id)
        }
    }

    fn test_key_created_does_not_raise_alert(key_id: MasterPublicKeyId) {
        with_test_replica_logger(|log| {
            let mut setup = Setup::new();
            let key = setup.generate_key_transcript(&key_id);

            let c1 = make_cup_with_key_transcript(Height::from(10), None);
            let c2 = make_cup_with_key_transcript(Height::from(100), Some(key));

            let metrics = OrchestratorMetrics::new(&MetricsRegistry::new());

            let before = get_master_key_changed_metric(&key_id, &metrics);
            compare_master_public_keys(&c1, &c2, &metrics, setup.path(), &log);
            let after = get_master_key_changed_metric(&key_id, &metrics);

            assert_eq!(before, after);
        });
    }

    #[test]
    fn test_no_keys_created_does_not_raise_alert() {
        with_test_replica_logger(|log| {
            let setup = Setup::new();
            let key_id = make_ecdsa_key_id();

            let c1 = make_cup_with_key_transcript(Height::from(10), None);
            let c2 = make_cup_with_key_transcript(Height::from(100), None);

            let metrics = OrchestratorMetrics::new(&MetricsRegistry::new());

            let before = get_master_key_changed_metric(&key_id, &metrics);
            compare_master_public_keys(&c1, &c2, &metrics, setup.path(), &log);
            let after = get_master_key_changed_metric(&key_id, &metrics);

            assert_eq!(before, after);
        });
    }

    mock! {
        pub FakeRegistryClient{}

        impl RegistryClient for FakeRegistryClient {
                fn get_versioned_value(
                    &self,
                    key: &str,
                    version: RegistryVersion,
                ) -> RegistryClientVersionedResult<Vec<u8>>;

                fn get_key_family(
                    &self,
                    key_prefix: &str,
                    version: RegistryVersion,
                ) -> Result<Vec<String>, RegistryClientError>;

                fn get_latest_version(&self) -> RegistryVersion;
                fn get_version_timestamp(&self, registry_version: RegistryVersion) -> Option<Time>;
        }
    }

    #[derive(Debug)]
    enum NodeInSubnetOnVersion {
        No,
        Yes { from: u64, to: u64 },
    }

    #[test]
    fn test_unassignment_decision() {
        let key_id = make_vetkd_key_id();
        let node_id = NodeId::new(PrincipalId::new_node_test_id(1));
        let subnet_id = SubnetId::new(PrincipalId::new_subnet_test_id(1));

        let empty_subnet = Ok(RegistryVersionedRecord {
            key: "".to_string(),
            version: RegistryVersion::new(0),
            value: Some(SubnetRecord::default().encode_to_vec()),
        });
        let subnet_with_node = Ok(RegistryVersionedRecord {
            key: "".to_string(),
            version: RegistryVersion::new(0),
            value: Some(
                SubnetRecord {
                    membership: vec![node_id.get().to_vec()],
                    ..Default::default()
                }
                .encode_to_vec(),
            ),
        });

        let latest_registry_version = RegistryVersion::from(10);
        for (oldest_relevant_version, node_in_subnet, expected_decision) in [
            // Latest registry version is behind the oldest relevant version
            (
                15,
                NodeInSubnetOnVersion::No,
                UnassignmentDecision::StayInSubnet,
            ),
            // Node is in a subnet at latest registry version
            (
                10,
                NodeInSubnetOnVersion::Yes { from: 5, to: 10 },
                UnassignmentDecision::StayInSubnet,
            ),
            // Node isn't in a subnet at latest registry version
            // but it was between oldest relevant version and latest
            // registry version
            (
                5,
                NodeInSubnetOnVersion::Yes { from: 5, to: 7 },
                UnassignmentDecision::Later,
            ),
            // Node isn't in a subnet at latest registry version
            // and it wasn't from oldest relevant version until
            // the latest registry version
            (
                5,
                NodeInSubnetOnVersion::Yes { from: 1, to: 4 },
                UnassignmentDecision::Now,
            ),
            // Node wasn't ever in a subnet
            (5, NodeInSubnetOnVersion::No, UnassignmentDecision::Now),
        ] {
            let mut registry_client = MockFakeRegistryClient::new();

            let mut setup = Setup::new_with_nidkg_registry_version(Some(oldest_relevant_version));
            let key_transcript = setup.generate_key_transcript(&key_id);
            let cup = make_cup_with_key_transcript(Height::from(15), Some(key_transcript));

            println!(
                "Use-case: {oldest_relevant_version}, {node_in_subnet:?}, {expected_decision:?}"
            );
            match node_in_subnet {
                NodeInSubnetOnVersion::No => registry_client
                    .expect_get_versioned_value()
                    .return_const(empty_subnet.clone()),
                NodeInSubnetOnVersion::Yes { from, to } => {
                    let subnet_with_node = subnet_with_node.clone();
                    let empty_subnet = empty_subnet.clone();
                    registry_client
                        .expect_get_versioned_value()
                        .returning(move |_key, ver| {
                            if from <= ver.get() && ver.get() <= to {
                                subnet_with_node.clone()
                            } else {
                                empty_subnet.clone()
                            }
                        })
                }
            };

            let response = should_node_become_unassigned(
                &registry_client,
                latest_registry_version,
                node_id,
                subnet_id,
                &cup,
            );

            assert!(
                response == expected_decision,
                "Expected {expected_decision:?} but got: {response:?}"
            );
        }
    }

    #[test]
    fn test_unassignment_now_when_subnet_deleted() {
        let key_id = make_vetkd_key_id();
        let node_id = NodeId::new(PrincipalId::new_node_test_id(1));
        let subnet_id = SubnetId::new(PrincipalId::new_subnet_test_id(1));
        let latest_registry_version = RegistryVersion::from(10);
        let oldest_relevant_version = 5;

        let mut registry_client = MockFakeRegistryClient::new();

        let mut setup = Setup::new_with_nidkg_registry_version(Some(oldest_relevant_version));
        let key_transcript = setup.generate_key_transcript(&key_id);
        let cup = make_cup_with_key_transcript(Height::from(15), Some(key_transcript));

        // Return a deleted-subnet record: value is None and version > 0.
        registry_client
            .expect_get_versioned_value()
            .once()
            .return_const(Ok(RegistryVersionedRecord {
                key: make_subnet_record_key(subnet_id),
                version: RegistryVersion::new(1),
                value: None,
            }));

        let response = should_node_become_unassigned(
            &registry_client,
            latest_registry_version,
            node_id,
            subnet_id,
            &cup,
        );

        assert_eq!(response, UnassignmentDecision::Now);
    }

    #[test]
    fn test_stay_in_subnet_on_subnet_missing() {
        let node_id = NodeId::new(PrincipalId::new_node_test_id(1));
        let subnet_id = SubnetId::new(PrincipalId::new_subnet_test_id(1));
        let version = 10;

        let mut registry_client = MockFakeRegistryClient::new();
        registry_client
            .expect_get_versioned_value()
            .times(2)
            .return_const(Ok(RegistryVersionedRecord {
                key: make_subnet_record_key(subnet_id),
                version: RegistryVersion::new(0),
                value: None,
            }));

        assert!(node_is_in_subnet_at_version(
            &registry_client,
            node_id,
            subnet_id,
            version
        ))
    }

    #[test]
    fn test_do_not_stay_in_subnet_on_subnet_deleted() {
        let node_id = NodeId::new(PrincipalId::new_node_test_id(1));
        let subnet_id = SubnetId::new(PrincipalId::new_subnet_test_id(1));
        let version = 10;

        let mut registry_client = MockFakeRegistryClient::new();
        registry_client
            .expect_get_versioned_value()
            .once()
            .return_const(Ok(RegistryVersionedRecord {
                key: make_subnet_record_key(subnet_id),
                version: RegistryVersion::new(1),
                value: None,
            }));

        assert!(!node_is_in_subnet_at_version(
            &registry_client,
            node_id,
            subnet_id,
            version
        ))
    }

    #[test]
    fn test_stay_in_subnet_on_registry_error() {
        let node_id = NodeId::new(PrincipalId::new_node_test_id(1));
        let subnet_id = SubnetId::new(PrincipalId::new_subnet_test_id(1));
        let version = 10;

        let mut registry_client = MockFakeRegistryClient::new();
        registry_client
            .expect_get_versioned_value()
            .times(2)
            .return_const(Err(RegistryClientError::VersionNotAvailable {
                version: RegistryVersion::new(version),
            }));

        assert!(node_is_in_subnet_at_version(
            &registry_client,
            node_id,
            subnet_id,
            version
        ))
    }

    /// Creates a file at `path`, along with any missing parent directories.
    fn create_file(path: &Path) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"content").unwrap();
    }

    /// Returns the sorted names of the entries directly inside `dir`.
    fn dir_entry_names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn remove_dir_contents_except_keeps_only_excepted_entries() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("dir");
        create_file(&dir.join("file"));
        create_file(&dir.join("nested/dir/file"));
        create_file(&dir.join("kept_file"));
        create_file(&dir.join("kept_dir/file"));

        remove_dir_contents_except(&dir, |path| {
            path == dir.join("kept_file") || path == dir.join("kept_dir")
        })
        .unwrap();

        assert_eq!(dir_entry_names(&dir), ["kept_dir", "kept_file"]);
        assert_eq!(dir_entry_names(&dir.join("kept_dir")), ["file"]);
    }

    #[test]
    fn remove_dir_contents_keeps_the_directory_and_can_be_repeated() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("dir");
        create_file(&dir.join("file"));
        create_file(&dir.join("nested/file"));

        for _ in 0..2 {
            remove_dir_contents(&dir).unwrap();
            assert!(dir.exists());
            assert_eq!(dir_entry_names(&dir), Vec::<String>::new());
        }
    }

    #[test]
    fn remove_dir_contents_fails_on_missing_directory() {
        let tmp = tempdir().unwrap();
        let dir = tmp.path().join("missing");

        assert!(!dir.exists());
        assert!(remove_dir_contents(&dir).is_err());
    }

    #[test]
    fn remove_dir_contents_fails_if_path_is_not_a_directory() {
        let tmp = tempdir().unwrap();
        let file = tmp.path().join("file");
        create_file(&file);

        assert!(remove_dir_contents(&file).is_err());
        assert!(file.exists());
    }

    #[test]
    fn remove_node_state_deletes_the_subnet_state() {
        let (config, tmp) = Config::temp_config();
        let consensus_pool = &config.artifact_pool.consensus_pool_path;
        let state_root = config.state_manager.state_root();
        let page_deltas = state_root.join(config.state_manager.page_deltas_dirname());
        let cup_path = tmp.path().join("cup.pb");
        let key_changes_metric = tmp.path().join(KEY_CHANGES_FILENAME);
        let other_orchestrator_file = tmp.path().join("other_file");
        for file in [
            &consensus_pool.join("replica_version"),
            &consensus_pool.join("consensus/data.mdb"),
            &state_root.join("states_metadata.pbuf"),
            &state_root.join("checkpoints/0000000000000064/system_metadata.pbuf"),
            &page_deltas.join("page_delta_file"),
            &cup_path,
            &key_changes_metric,
            &other_orchestrator_file,
        ] {
            create_file(file);
        }

        remove_node_state(&config, &cup_path, tmp.path()).unwrap();

        assert!(consensus_pool.exists());
        assert_eq!(dir_entry_names(consensus_pool), Vec::<String>::new());
        assert!(state_root.exists());
        assert_eq!(
            dir_entry_names(&state_root),
            [config.state_manager.page_deltas_dirname()]
        );
        assert_eq!(dir_entry_names(&page_deltas), Vec::<String>::new());
        assert!(!cup_path.exists());
        assert!(!key_changes_metric.exists());
        assert!(other_orchestrator_file.exists());
    }

    #[test]
    fn remove_node_state_can_be_retried_after_failing_halfway() {
        let (config, tmp) = Config::temp_config();
        let state_root = config.state_manager.state_root();
        let page_deltas = state_root.join(config.state_manager.page_deltas_dirname());
        let cup_path = tmp.path().join("cup.pb");
        for file in [
            &config
                .artifact_pool
                .consensus_pool_path
                .join("replica_version"),
            &state_root.join("states_metadata.pbuf"),
            &cup_path,
        ] {
            create_file(file);
        }

        // With `page_deltas` being a file rather than a directory, emptying it fails. That step
        // comes after emptying the consensus pool and the rest of the state, and before deleting
        // the CUP.
        create_file(&page_deltas);
        let err = remove_node_state(&config, &cup_path, tmp.path()).unwrap_err();
        assert!(err.contains("Couldn't read the directory"), "{err}");
        assert!(cup_path.exists());

        // Retrying succeeds
        std::fs::remove_file(&page_deltas).unwrap();
        std::fs::create_dir(&page_deltas).unwrap();
        remove_node_state(&config, &cup_path, tmp.path()).unwrap();
        assert!(!cup_path.exists());

        // Retrying again fails because the CUP is gone. The upgrade loop should only call this
        // function if there is a local CUP.
        let err = remove_node_state(&config, &cup_path, tmp.path()).unwrap_err();
        assert!(err.contains("Couldn't delete the CUP"), "{err}");
    }
}
