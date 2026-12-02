use async_trait::async_trait;
use ic_http_utils::file_downloader::{FileDownloader, check_file_hash};
use ic_logger::{ReplicaLogger, error, info, warn};
use std::ffi::OsStr;
use std::str::FromStr;
use std::{
    fmt::Debug,
    io::Write,
    path::PathBuf,
    process::Output,
    time::{Duration, SystemTime},
};
use tokio::process::Command;

use crate::error::{UpgradeError, UpgradeResult};

pub mod error;

/// Trait for running manageboot.sh commands.
#[async_trait]
pub trait ManagebootRunner: Send + Sync {
    /// Run the given manageboot command and return its output.
    async fn run(&self, args: &[&OsStr]) -> std::io::Result<Output>;
}

/// Production implementation of [`ManagebootRunner`] that executes the command
/// as a child process.
pub struct ManagebootRunnerImpl {
    binary: PathBuf,
}

impl ManagebootRunnerImpl {
    pub fn new(binary: PathBuf) -> Self {
        Self { binary }
    }
}

#[async_trait]
impl ManagebootRunner for ManagebootRunnerImpl {
    async fn run(&self, args: &[&OsStr]) -> std::io::Result<Output> {
        Command::new(&self.binary).args(args).output().await
    }
}

/// The outcome of [`ImageUpgrader::execute_upgrade`].
#[derive(Debug, PartialEq, Eq)]
pub enum UpgradeOutcome {
    /// The GuestOS was rebooted into the new version.
    Rebooting,
    /// Phase 1 fast upgrade succeeded: the overlay was applied and IC services
    /// are being restarted (which sends SIGTERM to the orchestrator). The
    /// GuestOS was *not* rebooted; Phase 2 (a permit-gated reboot) is pending.
    /// On the next startup the orchestrator derives Phase 2 from the presence of
    /// the applied overlay plus the persisted prepared-version.
    FastUpgraded,
    /// Phase 2 is pending (Phase 1 already ran) but this node does not yet hold a
    /// reboot permit. The caller should keep serving traffic and retry.
    WaitingForPermit,
}

const REBOOT_TIME_FILENAME: &str = "reboot_time.txt";
/// Persisted under the orchestrator data dir; records the version whose image is
/// already unpacked onto the alternative boot partition. Survives the orchestrator
/// restart that Phase 1 triggers, so Phase 2 skips re-preparation.
const PREPARED_VERSION_FILENAME: &str = "prepared_upgrade_version.txt";
const UPGRADE_PROXY_ADDRESS: &str = "hostos:19300";
const UPGRADE_PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const UPGRADE_PROXY_TOTAL_TIMEOUT: Duration = Duration::from_mins(5);

/// Defines the image upgrader trait and default implementation. It receives a generic version identifier `V`
/// and a return value `R` stemming from a periodically called `check_for_upgrade` function.
/// The lifecycle of an image can be described by:
/// 1. Confirming the boot of the current image using the `manageboot.sh` script. Cf. `confirm_boot()`
/// 2. Optionally collecting metrics of the reboot time from disk.
/// 3. Checking for new versions and executing upgrades in a loop, Cf. `upgrade_loop()`
///
/// ```ignore
/// // Version identifier
/// pub type Version = ...;
///
/// // Return value of `check_for_upgrade` to be handled in `upgrade_loop`
/// pub type Value = ...;
///
/// pub struct Upgrader {
///     ...
/// }
///
/// #[async_trait]
/// impl ImageUpgrader<Version, Value> for Upgrader {
///     ...
///
///     /// Called by `prepare_upgrade()` to download the image.
///     fn get_release_package_urls_and_hash(
///         &self,
///         version: &Version,
///     ) -> UpgradeResult<(Vec<String>, String)> {
///         // Collect and return release package information, i.e. from registry.
///         ...
///     }
///
///     // Called periodically by `upgrade_loop()`
///     async fn check_for_upgrade(&mut self) -> UpgradeResult<Value> {
///         // Optional
///         // if latest_version != current_version {
///         //     self.prepare_upgrade(latest_version).await?;
///         // }
///         if latest_version != current_version && time_to_upgrade {
///             // Calls `prepare_upgrade` in case latest_version wasn't prepared
///             self.execute_upgrade(latest_version).await?;
///         }
///         Ok(value)
///     }
/// }
///
/// #[tokio::main]
/// async fn main() {
///     ...
///
///     let upgrade = Upgrader {...};
///
///     upgrade.confirm_boot().await;
///
///     upgrade.upgrade_loop(exit_signal, interval, timeout, |result| async {
///         match result {
///             Err(e) => ..., // timeout
///             Ok(Err(e)) => ..., // error while checking for upgrade
///             Ok(Ok(value)) => ..., // nominal check and no upgrade found
///         }
///     }).await;
/// }
/// ```
///
#[async_trait]
pub trait ImageUpgrader<
    V: Clone + Debug + PartialEq + Eq + Send + Sync + FromStr + std::fmt::Display,
>: Send + Sync where
    <V as FromStr>::Err: Debug,
{
    type UpgradeType;

    /// Return the currently prepared version, if there is one. Default is None.
    /// A version `v` is considered to be prepared if its release package was successfully
    /// downloaded and unpacked after a call to `prepare_upgrade(v)`.
    fn get_prepared_version(&self) -> Option<&V> {
        None
    }
    /// Set or unset the currently prepared version. Default is No-op.
    /// The prepared version is set during `prepare_upgrade()` and unset during the `execute_upgrade()` step.
    fn set_prepared_version(&mut self, _version: Option<V>) {}
    /// Path to the image image download and unpacking destination.
    fn image_path(&self) -> &PathBuf;
    /// Optional data path, used for storing latest reboot time. Default is None.
    fn data_dir(&self) -> Option<&PathBuf> {
        None
    }
    /// Return the logger to be passed to the upgrade functions.
    fn log(&self) -> &ReplicaLogger;
    /// Return the release package urls and SHA256 hex string for the given version.
    /// Used to download the release package during `prepare_upgrade()`.
    fn get_release_package_urls_and_hash(
        &self,
        version: &V,
    ) -> UpgradeResult<(Vec<String>, String)>;

    /// Runs the disk encryption key exchange process for the target version if SEV is active.
    /// NOOP otherwise.
    async fn maybe_exchange_disk_encryption_key(&mut self, version: &V) -> UpgradeResult<()>;

    /// Return the implementation of [`ManagebootRunner`] to be used for running the
    /// `manageboot.sh` commands.
    fn manageboot_runner(&self) -> &dyn ManagebootRunner;

    /// Calls a corresponding script to "confirm" that the base OS could boot
    /// successfully. Without a confirmation the image will be reverted on the next
    /// restart.
    async fn confirm_boot(&self) {
        let args = ["guestos".as_ref(), "confirm".as_ref()];
        if let Err(err) = self.manageboot_runner().run(&args).await {
            error!(self.log(), "Could not confirm the boot: {:?}", err);
        }
    }

    /// Return a value that would differentiate the nodes (but not necessarily unique) in order
    /// to allow them to download the new release package from different URLs.
    fn get_load_balance_number(&self) -> usize;

    /// Downloads release package associated with the given version
    ///
    /// Releases are downloaded using [`FileDownloader::download_file()`] which
    /// returns immediately if the file with matching hash already exists.
    async fn download_release_package(&self, version: &V) -> UpgradeResult<()> {
        let (mut release_package_urls, hash) = self.get_release_package_urls_and_hash(version)?;

        let url_count = release_package_urls.len();
        if url_count == 0 {
            return Err(UpgradeError::GenericError(format!(
                "No download URLs are provided for version {version:?}"
            )));
        }

        // Load-balance, by making each node rotate the `release_package_urls` by some number.
        // Note that the order is the same for everyone; only the starting point is different.
        // This is okay because we do expect the first attempt to be successful.
        release_package_urls.rotate_right(self.get_load_balance_number() % url_count);

        // Return early if we already have the release package downloaded.
        if self.image_path().exists() && check_file_hash(self.image_path(), &hash).is_ok() {
            return Ok(());
        }

        // If we can reach the proxy
        if matches!(
            tokio::time::timeout(
                UPGRADE_PROXY_CONNECT_TIMEOUT,
                tokio::net::TcpStream::connect(UPGRADE_PROXY_ADDRESS),
            )
            .await,
            Ok(Ok(_))
        ) {
            // And downloading from the proxy works, we're done.
            if matches!(
                tokio::time::timeout(
                    UPGRADE_PROXY_TOTAL_TIMEOUT,
                    self.try_download_from_urls(version, &release_package_urls, &hash, true),
                )
                .await,
                Ok(Ok(()))
            ) {
                return Ok(());
            }
        }

        // Otherwise, download the artifact ourselves, directly
        info!(
            self.log(),
            "Could not download through the upgrade proxy, downloading directly"
        );
        self.try_download_from_urls(version, &release_package_urls, &hash, false)
            .await
    }

    /// Downloads release package associated with the given version,
    /// calls the node script that extracts it and copies it to the boot partition.
    /// This function is automatically called by `execute_upgrade()` unless `version`
    /// has already been prepared. Thus it may be called manually in advance, to minimize
    /// downtime of upgrades scheduled at a specific time.
    async fn prepare_upgrade(&mut self, version: &V) -> UpgradeResult<()> {
        // Return immediately if 'version' is already prepared for an upgrade.
        if self.get_prepared_version() == Some(version) {
            return Ok(());
        }

        self.download_release_package(version).await?;

        // The call to `manageboot.sh upgrade-install` could corrupt any previous upgrade preparation.
        // In case this function fails and we do want to leave `prepared_upgrade_version` set. Therefore,
        // clear it here.
        self.set_prepared_version(None);

        let args = [
            "guestos".as_ref(),
            "upgrade-install".as_ref(),
            self.image_path().as_os_str(),
        ];
        let out = self
            .manageboot_runner()
            .run(&args)
            .await
            .map_err(|e| UpgradeError::manageboot_error(e, &args))?;

        if !out.status.success() {
            warn!(
                self.log(),
                "upgrade-install has failed.\nstdout:\n{}\nstderr\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            return Err(UpgradeError::GenericError(
                "upgrade-install failed".to_string(),
            ));
        }

        self.maybe_exchange_disk_encryption_key(version).await?;
        self.set_prepared_version(Some(version.clone()));
        Ok(())
    }

    /// Executes the node upgrade by unpacking the downloaded image (if it didn't happen yet)
    /// and rebooting the node.
    async fn execute_upgrade(&mut self, version: &V) -> UpgradeResult<UpgradeOutcome> {
        match self.get_prepared_version() {
            Some(v) if v == version => {
                info!(
                    self.log(),
                    "Replica version {:?} has already been prepared for upgrade.", v
                )
            }
            _ => self.prepare_upgrade(version).await?,
        };

        // If we ever retry this function, it means we encountered an issue somewhere.
        // To be safe, we should re-do all the steps.
        self.set_prepared_version(None);

        // Save the time of triggering the reboot if a path is provided.
        if let Err(e) = self.persist_time_of_triggering_reboot() {
            warn!(self.log(), "Cannot persist the time of reboot: {}", e);
        }

        // We could successfully unpack the file above, so we do not need the image anymore.
        std::fs::remove_file(self.image_path())
            .map_err(|e| UpgradeError::IoError("Couldn't delete the image".to_string(), e))?;

        info!(self.log(), "Attempting to reboot");
        let args = ["guestos".as_ref(), "upgrade-commit".as_ref()];
        let out = self
            .manageboot_runner()
            .run(&args)
            .await
            .map_err(|e| UpgradeError::manageboot_error(e, &args))?;

        if !out.status.success() {
            warn!(
                self.log(),
                "upgrade-commit has failed.\nstdout:\n{}\nstderr\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            Err(UpgradeError::GenericError(
                "upgrade-commit failed".to_string(),
            ))
        } else {
            info!(self.log(), "Rebooting {:?}", out);
            Ok(UpgradeOutcome::Rebooting)
        }
    }

    /// Return the path of the reboot time file in the data directory.
    fn get_reboot_time_file_path(&self) -> UpgradeResult<PathBuf> {
        match self.data_dir() {
            Some(dir) => Ok(dir.join(REBOOT_TIME_FILENAME)),
            None => Err(UpgradeError::reboot_time_error(
                "`orchestrator_data_directory` is not provided",
            )),
        }
    }

    /// Write the current time to the reboot time file.
    fn persist_time_of_triggering_reboot(&self) -> UpgradeResult<()> {
        let path = self.get_reboot_time_file_path()?;
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(UpgradeError::reboot_time_error)?;
        let mut file = std::fs::File::create(path).map_err(UpgradeError::reboot_time_error)?;
        file.write_all(now.as_secs().to_string().as_bytes())
            .map_err(UpgradeError::reboot_time_error)?;
        Ok(())
    }

    /// Parse the latest reboot time and subtract it from the current time.
    fn get_time_since_last_reboot_trigger(&self) -> UpgradeResult<Duration> {
        let path = self.get_reboot_time_file_path()?;

        let content = std::fs::read(path).map_err(UpgradeError::reboot_time_error)?;
        let text = std::str::from_utf8(&content).map_err(UpgradeError::reboot_time_error)?;
        let then = Duration::new(
            u64::from_str(text).map_err(UpgradeError::reboot_time_error)?,
            0,
        );
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(UpgradeError::reboot_time_error)?;
        let elapsed_time = now - then;
        Ok(elapsed_time)
    }

    /// Return the path of the prepared-version file in the data directory.
    fn get_prepared_version_file_path(&self) -> UpgradeResult<PathBuf> {
        match self.data_dir() {
            Some(dir) => Ok(dir.join(PREPARED_VERSION_FILENAME)),
            None => Err(UpgradeError::GenericError(
                "`orchestrator_data_directory` is not provided".to_string(),
            )),
        }
    }

    /// Persist `version` as the currently prepared version to the data directory,
    /// so it survives an orchestrator restart (Phase 1 of a fast upgrade restarts
    /// `ic-replica.service`, which kills this process). Mirrors
    /// [`Self::persist_time_of_triggering_reboot`].
    fn persist_prepared_version(&self, version: &V) -> UpgradeResult<()> {
        let path = self.get_prepared_version_file_path()?;
        let mut file = std::fs::File::create(path).map_err(|e| {
            UpgradeError::IoError("Couldn't persist prepared version".to_string(), e)
        })?;
        // Use Display (not Debug) so it round-trips through FromStr when read back.
        file.write_all(format!("{version}").as_bytes())
            .map_err(|e| {
                UpgradeError::IoError("Couldn't persist prepared version".to_string(), e)
            })?;
        Ok(())
    }

    /// Read the persisted prepared version back from the data directory.
    /// Returns `Ok(None)` if the file does not exist (no upgrade prepared yet).
    fn read_persisted_prepared_version(&self) -> UpgradeResult<Option<V>> {
        let path = self.get_prepared_version_file_path()?;
        if !path.exists() {
            return Ok(None);
        }
        let content = std::fs::read(&path)
            .map_err(|e| UpgradeError::IoError("Couldn't read prepared version".to_string(), e))?;
        let text = std::str::from_utf8(&content).map_err(|e| {
            UpgradeError::GenericError(format!("Invalid UTF-8 in prepared version file: {e}"))
        })?;
        V::from_str(text.trim()).map(Some).map_err(|e| {
            UpgradeError::GenericError(format!("Couldn't parse prepared version '{text}': {e:?}"))
        })
    }

    /// Remove the persisted prepared-version file, if any.
    fn clear_persisted_prepared_version(&self) {
        if let Ok(path) = self.get_prepared_version_file_path()
            && path.exists()
            && let Err(e) = std::fs::remove_file(&path)
        {
            warn!(
                self.log(),
                "Couldn't delete prepared version file {:?}: {}", path, e
            );
        }
    }

    /// This function is called periodically by `upgrade_loop()`. An implementation should:
    /// * Check if an image upgrade is scheduled.
    /// * Optionally prepare the upgrade in advance using `prepare_upgrade`.
    /// * Once it is time to upgrade, execute it using `execute_upgrade`
    async fn check_for_upgrade(&mut self) -> UpgradeResult<Self::UpgradeType>;

    /// Try to download from a set of urls, returning the last error in case of
    /// failure. If `use_proxy` is set, attempt the downloads through the HostOS
    /// upgrade proxy.
    async fn try_download_from_urls(
        &self,
        version: &V,
        release_package_urls: &[String],
        hash: &str,
        use_proxy: bool,
    ) -> UpgradeResult<()> {
        let logger = self.log();

        // Keep proxy downloads in a separate file to avoid pollution.
        let image_path = if use_proxy {
            self.image_path().with_added_extension("proxy")
        } else {
            self.image_path().clone()
        };

        // We return the last error if download attempts from all the URLs fail.
        // We will always either set `error`, or return `Ok` from this loop.
        let mut error = UpgradeError::GenericError("unreachable".to_string());

        for release_package_url in release_package_urls {
            let release_package_url = if use_proxy {
                &format!("http://{UPGRADE_PROXY_ADDRESS}/{hash}/{release_package_url}")
            } else {
                release_package_url
            };

            let req = format!("Request to download image {version:?} from {release_package_url}");
            let file_downloader =
                FileDownloader::new_with_timeout(Some(logger.clone()), Duration::from_secs(60));
            let start_time = std::time::Instant::now();
            let download_result = file_downloader
                .download_file(release_package_url, &image_path, Some(hash.to_owned()))
                .await;
            let duration = start_time.elapsed();

            if let Err(e) = download_result {
                warn!(logger, "{} failed in {:?}: {:?}", req, duration, e);
                error = UpgradeError::from(e);
            } else {
                info!(logger, "{} processed in {:?}", req, duration);

                if use_proxy {
                    return std::fs::rename(&image_path, self.image_path()).map_err(|e| {
                        UpgradeError::IoError(
                            "Could not move the proxy downloaded image into place".to_string(),
                            e,
                        )
                    });
                } else {
                    return Ok(());
                }
            }
        }

        Err(error)
    }
}
