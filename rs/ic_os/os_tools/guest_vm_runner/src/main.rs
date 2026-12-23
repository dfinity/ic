use crate::guest_direct_boot::{DirectBoot, prepare_direct_boot};
use crate::guest_vm_config::{
    assemble_config_media, generate_vm_config, serial_log_path, vm_domain_name,
};
use crate::hugepages::{read_available_hugepages_gib, reserve_hugepages};
use crate::libvirt::{
    LibvirtConnection, LibvirtConnectionImpl, LibvirtConnectionWithReconnect, LibvirtDomain,
};
use crate::metrics::GuestVmMetrics;
use crate::systemd_notifier::SystemdNotifier;
use crate::upgrade_device_mapper::create_mapped_device_for_upgrade;
use anyhow::{Context, Error, Result, anyhow, bail};
use clap::{Parser, Subcommand, ValueEnum};
use command_runner::{AsyncCommandRunner, RealAsyncCommandRunner};
use config_types::{HostOSConfig, Ipv6Config, VmSlot};
use deterministic_ips::node_type::NodeType;
use deterministic_ips::{MacAddr6Ext, calculate_deterministic_mac};
use ic_device::device_mapping::MappedDevice;
use ic_device::mount::{GptPartitionProvider, PartitionProvider};
use nix::unistd::getuid;
use sev_host::HostSevCertificateProvider;
use std::fmt::{Debug, Formatter};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use strum_macros::AsRefStr;
use tempfile::NamedTempFile;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::sleep;
use tokio_util::sync::CancellationToken;
use tracing::{error, info, warn};
use virt::connect::Connect;
use virt::sys::{
    VIR_DOMAIN_BLOCKED, VIR_DOMAIN_CRASHED, VIR_DOMAIN_DESTROY_GRACEFUL, VIR_DOMAIN_NONE,
    VIR_DOMAIN_RUNNING, VIR_DOMAIN_SHUTDOWN,
};

mod boot_args;
mod guest_direct_boot;
mod guest_vm_config;
mod hugepages;
mod libvirt;
mod metrics;
mod systemd_notifier;
mod upgrade_device_mapper;

const DEFAULT_METRICS_FILE_PATH: &str =
    "/run/node_exporter/collector_textfile/hostos_guestos_service.prom";
const UPGRADE_METRICS_FILE_PATH: &str =
    "/run/node_exporter/collector_textfile/hostos_guestos_upgrade_service.prom";

const CONSOLE_TTY1_PATH: &str = "/dev/tty1";
const CONSOLE_TTY_SERIAL_PATH: &str = "/dev/ttyS0";
const GUESTOS_DEVICE: &str = "/dev/hostlvm/guestos";

const SEV_CERTIFICATE_CACHE_DIR: &str = "/boot/config/sev/certificates";

/// If we cannot decide from the logs within this timeout whether the GuestOS boot succeeded or
/// failed, we dump GuestOS logs on the console.
/// We have an alert that triggers if the subnet is not available after 5 minutes, we use the same
/// timeout here.
const GUESTOS_BOOT_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// How long to wait for GuestOS to complete its own shutdown after receiving the ACPI power-off
/// signal before giving up and letting the force-destroy in Drop take over.
const GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2 * 60);

/// How long a VM may remain in a state that does not execute guest code (in particular PAUSED)
/// before it is treated as stopped and restarted.
#[cfg(not(test))]
const STUCK_STATE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

#[cfg(test)]
const STUCK_STATE_TIMEOUT: Duration = Duration::from_secs(5);

/// With SEV enabled, QEMU needs several minutes after the GuestOS powered off to release the
/// encrypted guest RAM.
const SEV_GRACEFUL_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// The GuestOS will log one of these marker texts on the serial output.
const GUESTOS_BOOT_SUCCESS_MARKER: &str = "GUESTOS BOOT SUCCESS";
const GUESTOS_BOOT_FAILURE_MARKER: &str = "GUESTOS BOOT FAILURE";

/// Returns true if `needle` occurs anywhere in `haystack` (an empty needle always matches).
///
/// A naive search is sufficient here: it runs on individual serial console lines.
fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

#[cfg(test)]
mod contains_subslice_tests {
    use super::*;

    #[test]
    fn finds_markers_in_serial_lines() {
        let line = b"[  12.345] \xff\xfeGUESTOS BOOT SUCCESS\r";
        assert!(contains_subslice(
            line,
            GUESTOS_BOOT_SUCCESS_MARKER.as_bytes()
        ));
        assert!(!contains_subslice(
            line,
            GUESTOS_BOOT_FAILURE_MARKER.as_bytes()
        ));
        assert!(contains_subslice(b"abc", b"abc"));
        assert!(contains_subslice(b"abc", b""));
        assert!(!contains_subslice(b"ab", b"abc"));
        assert!(!contains_subslice(b"", b"a"));
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Debug, ValueEnum, AsRefStr)]
#[strum(serialize_all = "snake_case")]
pub enum GuestVMType {
    Default,
    Upgrade,
}

impl GuestVMType {
    pub fn to_config_type(self) -> config_types::GuestVMType {
        match self {
            GuestVMType::Default => config_types::GuestVMType::Default,
            GuestVMType::Upgrade => config_types::GuestVMType::Upgrade,
        }
    }
}

#[derive(Subcommand)]
enum Command {
    /// Run the GuestOS virtual machine
    Run {
        #[arg(long = "slot")]
        slot: Option<u8>,

        #[arg(long = "type", default_value = "default", value_enum)]
        vm_type: GuestVMType,
    },
    /// Reserve hugepages for the GuestOS virtual machine.
    /// Only allocates hugepages when trusted execution environment (SEV-SNP) is disabled in
    /// the config.
    ReserveHugepages,
}

#[derive(Parser)]
struct Args {
    #[command(subcommand)]
    command: Command,
}

#[tokio::main]
pub async fn main() -> Result<()> {
    ic_os_logging::init_logging();

    // TODO: We could replace this with Linux capabilities but this works well for now.
    if !getuid().is_root() {
        bail!("This program requires root privileges.");
    }

    let args = Args::parse();

    match args.command {
        Command::ReserveHugepages => reserve_hugepages(),
        Command::Run { slot, vm_type } => run(slot, vm_type).await,
    }
}

async fn run(slot: Option<u8>, vm_type: GuestVMType) -> Result<()> {
    let slot = VmSlot::new(slot.unwrap_or(0));

    let startup_message = match vm_type {
        GuestVMType::Default => "Launching GuestOS Virtual Machine...",
        GuestVMType::Upgrade => "Launching Upgrade GuestOS Virtual Machine...",
    };
    info!("{startup_message}");
    for path in [CONSOLE_TTY1_PATH, CONSOLE_TTY_SERIAL_PATH] {
        if let Ok(mut tty) = File::options().write(true).open(path) {
            let _ = writeln!(tty, "\n{startup_message}\n");
            let _ = tty.flush();
        }
    }

    let termination_token = CancellationToken::new();
    setup_signal_handler(termination_token.clone()).context("Failed to setup signal handler")?;

    GuestVmService::create_and_run(slot, vm_type, termination_token).await
}

fn setup_signal_handler(termination_token: CancellationToken) -> Result<()> {
    let mut sigterm = signal(SignalKind::terminate())?;
    let mut sigint = signal(SignalKind::interrupt())?;
    tokio::spawn(async move {
        tokio::select! {
            _ = sigterm.recv() =>  {
                info!("Caught SIGTERM, terminating");
                termination_token.cancel()
            },
            _ = sigint.recv() => {
                info!("Caught SIGINT, terminating");
                termination_token.cancel()
            },
        }
    });
    Ok(())
}

/// Manages a libvirt-based virtual machine
pub struct VirtualMachine {
    domain_id: u32,
    domain_name: String,
    libvirt_connect: Arc<dyn LibvirtConnection>,
    // These fields hold resources (files) that are used by the virtual machine and must be kept
    // alive until the virtual machine is destroyed.
    _config_media: NamedTempFile,
    _direct_boot: Option<DirectBoot>,
}

impl VirtualMachine {
    /// Creates a new virtual machine from the provided XML configuration.
    /// The `config_media` is moved into the struct and deleted when the struct goes out of scope.
    pub async fn new(
        libvirt_connect: Arc<dyn LibvirtConnection>,
        xml_config: &str,
        config_media: NamedTempFile,
        direct_boot: Option<DirectBoot>,
        vm_domain_name: &str,
    ) -> Result<Self, GuestVmServiceError> {
        let mut retries = 3;
        let domain = loop {
            let domain_result = libvirt_connect.create_domain_xml(xml_config, VIR_DOMAIN_NONE);
            match domain_result {
                Ok(domain) => {
                    info!("Domain successfully created: {vm_domain_name}");
                    break domain;
                }
                Err(e) if retries > 0 => {
                    warn!("Domain creation failed, retrying: {e}");
                    // TODO: Monitor if this code path is ever triggered - remove if unused
                    if let Ok(stale_domain) = libvirt_connect.lookup_domain_by_name(vm_domain_name)
                    {
                        warn!(
                            "VM domain '{vm_domain_name}' exists even though create_xml failed, \
                             attempting to destroy it before retry"
                        );
                        if let Err(err) = stale_domain.destroy_flags(VIR_DOMAIN_DESTROY_GRACEFUL) {
                            warn!("destroy_flags failed: {err}");
                        }
                    }
                    retries -= 1;
                    continue;
                }
                Err(e) => Err(e).context("Failed to create domain after retries")?,
            };
        };
        Ok(VirtualMachine {
            domain_id: domain.get_id().context("Domain does not have id")?,
            libvirt_connect,
            domain_name: vm_domain_name.to_string(),
            _config_media: config_media,
            _direct_boot: direct_boot,
        })
    }

    /// Destroys any pre-existing domain with the same name.
    ///
    /// If the domain is found but **inactive** (libvirtd bug –
    /// see <https://gitlab.com/libvirt/libvirt/-/issues/853>), restarts libvirtd and retries
    /// up to 3 times. Returns [`GuestVmServiceError::UnrecoverableNeedsReboot`] if the
    /// domain is still inactive after all attempts.
    async fn try_destroy_existing_vm(
        libvirt_connection: &dyn LibvirtConnection,
        vm_domain_name: &str,
        command_runner: &dyn AsyncCommandRunner,
    ) -> Result<(), GuestVmServiceError> {
        for libvirt_restart_attempt in (0..=3).rev() {
            let existing_domain = match libvirt_connection.lookup_domain_by_name(vm_domain_name) {
                Ok(existing_domain) => existing_domain,
                Err(err)
                    if err
                        .downcast_ref::<virt::error::Error>()
                        .is_some_and(|e| e.code() == virt::error::ErrorNumber::NoDomain) =>
                {
                    info!("No existing domain found, skipping cleanup.");
                    return Ok(());
                }
                Err(err) => {
                    return Err(GuestVmServiceError::Other(
                        err.context("Failed to find domain"),
                    ));
                }
            };

            let domain_active = existing_domain.is_active().unwrap_or_else(|err| {
                warn!(
                    "Failed to check if domain '{vm_domain_name}' is active: {err}. \
                         Assuming it's inactive."
                );
                false
            });

            if domain_active {
                warn!("Existing domain '{vm_domain_name}' is active, attempting to destroy it");
                if let Err(err) = existing_domain.destroy_flags(VIR_DOMAIN_DESTROY_GRACEFUL) {
                    warn!("destroy_flags failed: {err}");
                }
                return Ok(());
            }

            if libvirt_restart_attempt == 0 {
                break;
            }

            // Domain is inactive: restart libvirtd to recover.
            warn!(
                "Existing domain '{vm_domain_name}' is not active - probably hit \
                 https://gitlab.com/libvirt/libvirt/-/issues/853 - restarting libvirtd \
                 ({} attempts remaining)",
                libvirt_restart_attempt
            );

            if let Err(err) = command_runner
                .status(
                    tokio::process::Command::new("systemctl")
                        .arg("restart")
                        .arg("libvirtd")
                        .arg("virtlogd"),
                )
                .await
            {
                warn!("Failed to restart libvirtd: {err}");
            }
        }

        error!("Too many libvirtd restarts, issuing HostOS reboot");
        Err(GuestVmServiceError::UnrecoverableNeedsReboot)
    }

    fn get_domain(&self) -> Result<Box<dyn LibvirtDomain>> {
        self.libvirt_connect
            .lookup_domain_by_id(self.domain_id)
            .context("Domain no longer exists")
    }

    /// Sends an ACPI power-off signal to the GuestOS and waits for it to stop cleanly.
    /// If the GuestOS does not stop within the given timeout, this returns and the
    /// `Drop` impl will force-destroy the domain as a fallback.
    async fn shutdown_gracefully(&self, graceful_shutdown_timeout: Duration) {
        match self.get_domain() {
            Ok(domain) => {
                if let Err(e) = domain.shutdown() {
                    warn!("Failed to send ACPI shutdown signal to GuestOS: {e}");
                    return;
                }
                info!("Sent ACPI shutdown signal to GuestOS, waiting for it to stop...");
            }
            Err(e) => {
                warn!("Failed to get domain for graceful shutdown: {e}");
                return;
            }
        }

        match tokio::time::timeout(graceful_shutdown_timeout, self.wait_for_shutdown()).await {
            Ok(()) => info!("GuestOS shut down gracefully"),
            Err(_) => warn!(
                "GuestOS did not shut down within {:?}, proceeding with force shutdown",
                graceful_shutdown_timeout
            ),
        }
    }

    /// Returns once the VM is no longer running.
    async fn wait_for_shutdown(&self) {
        let mut stuck_since: Option<Instant> = None;
        loop {
            let domain = match self.get_domain() {
                Ok(domain) => domain,
                Err(e) => {
                    warn!("Failed to get domain: {e}");
                    break;
                }
            };
            match domain.get_state() {
                Ok((VIR_DOMAIN_RUNNING, _reason)) => {
                    // all good, VM is running
                    stuck_since = None;
                }
                Ok((VIR_DOMAIN_BLOCKED, _reason)) => {
                    // Blocked on a resource, but still considered running.
                    stuck_since = None;
                }
                Ok((VIR_DOMAIN_SHUTDOWN, reason)) => {
                    warn!("VM shutting down, reason: {reason}");
                    stuck_since = None;
                }
                Ok((VIR_DOMAIN_CRASHED, reason)) => {
                    warn!("VM crashed, reason: {reason}");
                    break;
                }
                // Any other state (PAUSED, SHUTOFF, PMSUSPENDED, NOSTATE) does not execute
                // guest code. A stuck VM never resumes on its own and must be restarted.
                Ok((state, reason)) => match stuck_since {
                    None => {
                        warn!(
                            "VM is in state {state}, reason: {reason}; treating it as stopped \
                             if this persists for more than {STUCK_STATE_TIMEOUT:?}"
                        );
                        stuck_since = Some(Instant::now());
                    }
                    Some(started_at) if started_at.elapsed() >= STUCK_STATE_TIMEOUT => {
                        warn!(
                            "VM is still in state {state}, reason: {reason}, after more than \
                             {STUCK_STATE_TIMEOUT:?}: treating VM as stopped"
                        );
                        break;
                    }
                    Some(_) => {}
                },
                Err(e) => {
                    warn!("Failed to get domain state: {e}");
                    break;
                }
            }

            // Poll every 1s in production and 50ms in tests to speed up tests (in prod, we can
            // wait 1s between polls and we save some CPU cycles).
            #[cfg(not(test))]
            sleep(Duration::from_secs(1)).await;
            #[cfg(test)]
            sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for VirtualMachine {
    /// Ensures the VM is properly shut down when the object is dropped
    fn drop(&mut self) {
        if let Ok(domain) = self.get_domain() {
            info!("Shutting down {} domain gracefully", self.domain_name);
            if let Err(e) = domain.destroy_flags(VIR_DOMAIN_DESTROY_GRACEFUL) {
                warn!("Failed to gracefully destroy domain: {e}");
            }
        }
    }
}

#[derive(thiserror::Error)]
pub enum GuestVmServiceError {
    /// This can happen because QEMU stopped/crashed or because the GuestOS requested reboot.
    #[error("Virtual machine stopped")]
    VirtualMachineStopped,
    /// This can happen if the QEMU process gets stuck and the domain cannot be destroyed,
    /// removed and recreated.
    #[error("Unrecoverable error, HostOS needs reboot")]
    UnrecoverableNeedsReboot,
    #[error("{0}")]
    Other(#[from] Error),
}

impl From<std::io::Error> for GuestVmServiceError {
    fn from(e: std::io::Error) -> Self {
        Self::Other(e.into())
    }
}

impl Debug for GuestVmServiceError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::VirtualMachineStopped => write!(f, "VirtualMachineStopped"),
            Self::UnrecoverableNeedsReboot => write!(f, "UnrecoverableNeedsReboot"),
            Self::Other(e) => e.fmt(f),
        }
    }
}

/// Service responsible for managing the GuestOS virtual machine lifecycle
pub struct GuestVmService {
    metrics: GuestVmMetrics,
    libvirt_connection: Arc<LibvirtConnectionWithReconnect>,
    hostos_config: HostOSConfig,
    systemd_notifier: Arc<dyn SystemdNotifier>,
    console_ttys: Vec<Mutex<Box<dyn Write + Send + Sync>>>,
    guest_vm_slot: VmSlot,
    guest_vm_type: GuestVMType,
    sev_certificate_provider: HostSevCertificateProvider,
    disk_device: PathBuf,
    partition_provider: Box<dyn PartitionProvider>,
    // Partition provider uses the mapped device, so it must be declared after it.
    _upgrade_mapped_device: Option<MappedDevice>,
    guestos_boot_timeout: Duration,
    vm_serial_log_path: PathBuf,
    command_runner: Arc<dyn AsyncCommandRunner>,
}

impl GuestVmService {
    #[cfg(not(target_os = "linux"))]
    pub fn new(guest_vm_type: GuestVMType) -> Result<Self> {
        anyhow::bail!("GuestVM service is only supported on Linux");
    }

    #[cfg(target_os = "linux")]
    pub fn new(guest_vm_slot: VmSlot, guest_vm_type: GuestVMType) -> Result<Self> {
        let metrics = GuestVmMetrics::new(PathBuf::from(Self::metrics_path(guest_vm_type)))
            .context("Failed to create metrics")?;
        let libvirt_connection = LibvirtConnectionWithReconnect::new(Arc::new(|| {
            let connect = Connect::open(None).context("Failed to connect to libvirt")?;
            Ok(Box::new(LibvirtConnectionImpl(connect)))
        }));
        let hostos_config: HostOSConfig =
            config_tool::deserialize_config(config_tool::DEFAULT_HOSTOS_CONFIG_OBJECT_PATH)
                .context("Failed to read HostOS config file")?;
        let console_tty1 = File::options()
            .write(true)
            .open(CONSOLE_TTY1_PATH)
            .context("Failed to open console tty1")?;

        let console_tty_serial = File::options()
            .write(true)
            .open(CONSOLE_TTY_SERIAL_PATH)
            .context("Failed to open console ttyS0")?;

        let sev_certificate_provider = HostSevCertificateProvider::new(
            PathBuf::from(SEV_CERTIFICATE_CACHE_DIR),
            hostos_config
                .icos_settings
                .enable_trusted_execution_environment,
        )
        .context("Could not initialize SEV certificate provider")?;

        let device = PathBuf::from(format!(
            "{GUESTOS_DEVICE}{suffix}",
            suffix = guest_vm_slot.to_suffix()
        ));

        // If this is an Upgrade VM, create a mapped device which protects the data partition of the
        // Guest device.
        let upgrade_mapped_device = (guest_vm_type == GuestVMType::Upgrade)
            .then(|| {
                create_mapped_device_for_upgrade(&device).context("Cannot create mapped device")
            })
            .transpose()?;

        let disk_device = upgrade_mapped_device
            .as_ref()
            .map(|x| x.path())
            .unwrap_or(&device);

        Ok(Self {
            metrics,
            libvirt_connection: Arc::new(libvirt_connection),
            hostos_config,
            guest_vm_slot,
            guest_vm_type,
            systemd_notifier: Arc::new(systemd_notifier::DefaultSystemdNotifier),
            console_ttys: vec![
                Mutex::new(Box::new(console_tty1)),
                Mutex::new(Box::new(console_tty_serial)),
            ],
            sev_certificate_provider,
            partition_provider: Box::new(
                GptPartitionProvider::new(disk_device.to_path_buf())
                    .context("Failed to create partition provider")?,
            ),
            disk_device: disk_device.to_path_buf(),
            _upgrade_mapped_device: upgrade_mapped_device,
            guestos_boot_timeout: GUESTOS_BOOT_TIMEOUT,
            vm_serial_log_path: serial_log_path(guest_vm_type, guest_vm_slot).to_path_buf(),
            command_runner: Arc::new(RealAsyncCommandRunner),
        })
    }

    #[cfg(target_os = "linux")]
    pub async fn create_and_run(
        slot: VmSlot,
        guest_vm_type: GuestVMType,
        termination_token: CancellationToken,
    ) -> Result<()> {
        let mut guest_vm_service = Self::new(slot, guest_vm_type)?;
        guest_vm_service.run(termination_token).await
    }

    pub async fn run(&mut self, termination_token: CancellationToken) -> Result<()> {
        loop {
            match self.run_once(termination_token.clone()).await {
                Ok(()) => return Ok(()),
                Err(GuestVmServiceError::VirtualMachineStopped) => match self.guest_vm_type {
                    GuestVMType::Default => {
                        info!("Guest VM stopped, restarting");
                        continue;
                    }
                    GuestVMType::Upgrade => {
                        info!("Upgrade VM stopped, exiting");
                        return Ok(());
                    }
                },
                Err(GuestVmServiceError::UnrecoverableNeedsReboot) => {
                    info!("Issuing HostOS reboot");
                    let mut cmd = tokio::process::Command::new("reboot");
                    self.command_runner.status(&mut cmd).await?;
                    bail!("Found unrecoverable error, issued reboot");
                }
                Err(GuestVmServiceError::Other(err)) => {
                    self.write_to_console_and_stdout(
                        "ERROR: Failed to start GuestOS virtual machine. Please use the host console for troubleshooting."
                    );
                    self.write_to_console_and_stdout(&format!("{err:?}"));
                    bail!("Error already printed");
                }
            }
        }
    }

    pub async fn run_once(
        &mut self,
        termination_token: CancellationToken,
    ) -> Result<(), GuestVmServiceError> {
        let virtual_machine = match self.start_virtual_machine().await {
            Ok(virtual_machine) => {
                self.metrics.set_service_start(self.guest_vm_type, true);
                virtual_machine
            }
            Err(err) => {
                self.metrics.set_service_start(self.guest_vm_type, false);
                return Err(err);
            }
        };

        // Monitor the VM and the GuestOS boot. If the VM shuts down before the boot monitoring
        // returns, stop the boot monitoring.
        let mut monitor_vm =
            pin!(self.monitor_virtual_machine(&virtual_machine, termination_token));
        tokio::select! {
            // Wait for VM to shut down or for stop signal
            monitor_vm_result = &mut monitor_vm => monitor_vm_result,
            // Monitor GuestOS boot process in the background
            _ = self.monitor_guestos_boot() => monitor_vm.await,
        }
    }

    async fn start_virtual_machine(&mut self) -> Result<VirtualMachine, GuestVmServiceError> {
        VirtualMachine::try_destroy_existing_vm(
            self.libvirt_connection.as_ref(),
            &vm_domain_name(self.guest_vm_type, self.guest_vm_slot),
            self.command_runner.as_ref(),
        )
        .await?;

        let config_media = NamedTempFile::with_prefix("config_media")
            .context("Failed to create config media file")?;

        info!("Extracting direct boot dependencies");
        let enable_tee = self
            .hostos_config
            .icos_settings
            .enable_trusted_execution_environment;
        let direct_boot = prepare_direct_boot(
            self.guest_vm_type,
            enable_tee,
            self.partition_provider.as_ref(),
        )
        .await
        .context("Failed to prepare direct boot")?;

        if direct_boot.is_none() {
            info!(
                "Direct boot dependencies not found (old GuestOS version?). Falling back to \
                 legacy boot."
            );
        }
        if enable_tee && direct_boot.is_none() {
            return Err(GuestVmServiceError::Other(anyhow!(
                "enable_trusted_execution_environment is true but direct boot could not be \
                 configured."
            )));
        }

        self.export_sev_platform_status();

        let sev_certificate_chain_pem = self
            .sev_certificate_provider
            .load_certificate_chain_pem()
            .await
            .context("Failed to load SEV certificate chain")?;

        assemble_config_media(
            &self.hostos_config,
            self.guest_vm_slot,
            self.guest_vm_type,
            sev_certificate_chain_pem,
            config_media.path(),
        )
        .context("Failed to assemble config media")?;

        let available_hugepages_gib = read_available_hugepages_gib();
        info!("Available huge pages: {} GiB", available_hugepages_gib);

        let vm_config = generate_vm_config(
            &self.hostos_config,
            config_media.path(),
            direct_boot.as_ref().map(DirectBoot::to_config),
            &self.disk_device,
            &self.vm_serial_log_path,
            self.guest_vm_slot,
            self.guest_vm_type,
            available_hugepages_gib,
            &self.metrics,
        )
        .context("Failed to generate GuestOS VM config")?;

        info!("Creating GuestOS virtual machine");

        let virtual_machine = VirtualMachine::new(
            self.libvirt_connection.clone(),
            &vm_config,
            config_media,
            direct_boot,
            &vm_domain_name(self.guest_vm_type, self.guest_vm_slot),
        )
        .await?;

        // Notify systemd that we're ready
        self.systemd_notifier.notify_ready()?;

        info!("Started GuestOS virtual machine");

        // Wait before printing messages to console
        // (but not in unit tests otherwise tests take too long to finish).
        #[cfg(not(test))]
        sleep(Duration::from_secs(10)).await;

        self.display_startup_messages()?;

        Ok(virtual_machine)
    }

    /// Exports the SEV firmware version and TCB of the host as metrics, if SEV is enabled.
    fn export_sev_platform_status(&mut self) {
        // These metrics describe the host, not a VM. Export them from only one of the two metrics
        // files, since node_exporter rejects duplicate series.
        if self.guest_vm_type != GuestVMType::Default {
            return;
        }

        match self.sev_certificate_provider.snp_platform_status() {
            Ok(Some(status)) => self.metrics.set_sev_platform_status(&status),
            Ok(None) => {}
            Err(err) => warn!("Failed to export SEV platform status: {err:?}"),
        }
    }

    fn display_startup_messages(&mut self) -> Result<()> {
        self.write_to_console_and_stdout("");
        self.write_to_console_and_stdout("#################################################");
        self.write_to_console_and_stdout("GuestOS virtual machine launched");
        self.write_to_console_and_stdout("IF ONBOARDING, please wait for up to 10 MINUTES for a 'Join request successful!' message");
        self.write_to_console_and_stdout(&format!(
            "Host IPv6 address: {}",
            self.get_host_ipv6_address()
        ));
        self.write_to_console_and_stdout("#################################################");

        Ok(())
    }

    /// Gets the IPv6 address of the host for debugging purposes
    fn get_host_ipv6_address(&self) -> String {
        let generated_mac = calculate_deterministic_mac(
            &self.hostos_config.icos_settings.mgmt_mac,
            self.hostos_config.icos_settings.deployment_environment,
            NodeType::HostOS,
            VmSlot::Plain,
        );

        let Ipv6Config::Deterministic(ipv6_config) =
            &self.hostos_config.network_settings.ipv6_config
        else {
            return "Error: Ipv6Config is not of type Deterministic. Cannot get IPv6 address."
                .to_string();
        };

        match generated_mac.calculate_slaac(&ipv6_config.prefix) {
            Ok(ipv6_addr) => ipv6_addr.to_string(),
            Err(e) => format!("Error: Failed to get IPv6 address: {e}"),
        }
    }

    fn metrics_path(guest_vm_type: GuestVMType) -> &'static Path {
        match guest_vm_type {
            GuestVMType::Default => Path::new(DEFAULT_METRICS_FILE_PATH),
            GuestVMType::Upgrade => Path::new(UPGRADE_METRICS_FILE_PATH),
        }
    }

    /// Monitors the GuestOS boot
    async fn monitor_guestos_boot(&self) {
        match tokio::time::timeout(self.guestos_boot_timeout, self.guestos_boot_success()).await {
            Ok(Ok(true)) => {
                self.write_to_console_and_stdout("GuestOS boot succeeded");
            }
            Ok(Ok(false)) => {
                self.write_to_console_and_stdout("GuestOS boot failed");
            }
            Ok(Err(err)) => {
                self.write_to_console_and_stdout(&format!(
                    "Failed to monitor GuestOS boot state. Caused by: {err:?}"
                ));
            }
            Err(_) => {
                self.write_to_console_and_stdout("GuestOS boot timed out");
            }
        }
    }

    /// Returns whether the GuestOS boot succeeded. The function does not return until
    /// we have evidence that the GuestOS boot succeeded or failed. It can happen that the
    /// function never returns, therefore, it should be used with a timeout (see
    /// monitor_guestos_boot above).
    ///
    /// Returns Ok(true) if GuestOS boot was successful, Ok(false) if GuestOS boot failed and
    /// Err(...) if there was an error during monitoring the GuestOS boot.
    async fn guestos_boot_success(&self) -> Result<bool> {
        while !self.vm_serial_log_path.exists() {
            sleep(Duration::from_secs(1)).await;
        }

        let file = tokio::fs::File::open(&self.vm_serial_log_path).await?;
        let reader = BufReader::new(file);
        // Note: we're not using lines() because the log can contain non-UTF8 characters, so we
        // cannot use the String type.
        let mut lines = reader.split(b'\n');

        loop {
            let Some(line) = lines.next_segment().await? else {
                sleep(Duration::from_secs(1)).await;
                continue;
            };
            if contains_subslice(&line, GUESTOS_BOOT_SUCCESS_MARKER.as_bytes()) {
                return Ok(true);
            }
            if contains_subslice(&line, GUESTOS_BOOT_FAILURE_MARKER.as_bytes()) {
                return Ok(false);
            }
        }
    }

    /// Monitors the virtual machine for shutdown or stop signals
    async fn monitor_virtual_machine(
        &self,
        vm: &VirtualMachine,
        termination_token: CancellationToken,
    ) -> Result<(), GuestVmServiceError> {
        let graceful_shutdown_timeout = if self
            .hostos_config
            .icos_settings
            .enable_trusted_execution_environment
        {
            SEV_GRACEFUL_SHUTDOWN_TIMEOUT
        } else {
            GRACEFUL_SHUTDOWN_TIMEOUT
        };

        tokio::select! {
            biased;
            // Wait for either VM shutdown event or stop signal
            _ = termination_token.cancelled() => {
                info!("Shutting down VM gracefully");
                vm.shutdown_gracefully(graceful_shutdown_timeout).await;
                Ok(())
            },
            _ = vm.wait_for_shutdown() => {
                Err(GuestVmServiceError::VirtualMachineStopped)
            }
        }
    }

    // We have two different ways to log:
    // 1. Log to the console. These logs will show up in the terminal but not in the journal.
    // 2. Log via tracing. These logs will end up in the systemd journal.
    fn write_to_console_and_stdout(&self, message: &str) {
        self.write_to_console(message);
        info!("{message}");
    }

    fn write_to_console(&self, message: &str) {
        for console_tty in &self.console_ttys {
            if let Ok(mut console_tty) = console_tty.lock() {
                let _ignore = writeln!(console_tty, "{message}");
                let _ignore = console_tty.flush();
            }
        }
    }
}

#[cfg(all(test, feature = "integration_tests"))]
mod tests {
    use super::*;
    use crate::libvirt::testing::libvirt_connect_error;
    use crate::libvirt::{MockLibvirtConnection, MockLibvirtDomain};
    use crate::systemd_notifier::testing::MockSystemdNotifier;
    use anyhow::ensure;
    use command_runner::MockAsyncCommandRunner;
    use config_types::{
        DeploymentEnvironment, DeterministicIpv6Config, HostOSDevSettings, HostOSSettings,
        ICOSSettings, NetworkSettings,
    };
    use ic_device::mount::GptPartitionProvider;
    use ic_device::mount::testing::ExtractingFilesystemMounter;
    use nix::sys::signal::SIGTERM;
    use regex::Regex;
    use sev_host::testing::mock_host_sev_certificate_provider;
    use std::collections::VecDeque;
    use std::fs::File;
    use std::os::unix::process::ExitStatusExt;
    use std::path::PathBuf;
    use std::sync::LazyLock;
    use std::time::Instant;
    use tempfile::NamedTempFile;
    use tempfile::TempDir;
    use tokio::task::JoinHandle;
    use virt::connect::Connect;
    use virt::sys::{VIR_DOMAIN_RUNNING, VIR_DOMAIN_RUNNING_BOOTED};

    static GUESTOS_IMAGE: LazyLock<NamedTempFile> = LazyLock::new(|| {
        let icos_image_path =
            std::env::var("ICOS_IMAGE").expect("Could not find ICOS_IMAGE environment variable");
        let tempdir = TempDir::new().expect("Failed to create temp dir");

        assert!(
            std::process::Command::new("tar")
                .args([
                    "-xa",
                    "-f",
                    &icos_image_path,
                    "-C",
                    tempdir.path().to_str().unwrap(),
                    "disk.img"
                ])
                .status()
                .expect("Could not run tar command")
                .success(),
            "Tar returned error"
        );

        let guestos_device = NamedTempFile::with_prefix("guestos_device").unwrap();
        std::fs::rename(tempdir.path().join("disk.img"), guestos_device.path()).unwrap();

        guestos_device
    });

    /// A running service and methods to interact with it from the test code.
    struct TestServiceInstance {
        task: JoinHandle<Result<()>>,
        vm_domain_name: String,
        libvirt_connection: Arc<LibvirtConnectionWithReconnect>,
        console_file: NamedTempFile,
        metrics_file: NamedTempFile,
        systemd_notifier: MockSystemdNotifier,
        termination_token: CancellationToken,
        _sev_certificate_cache_dir: TempDir,
    }

    async fn assert_with_retry(check: impl Fn() -> Result<(), Error>) {
        const DEFAULT_ACTION_TIMEOUT: Duration = Duration::from_secs(5);
        assert_with_retry_timeout(check, DEFAULT_ACTION_TIMEOUT).await;
    }

    async fn assert_with_retry_timeout(check: impl Fn() -> Result<(), Error>, timeout: Duration) {
        let start = Instant::now();
        loop {
            let Err(e) = check() else {
                return;
            };
            if start.elapsed() > timeout {
                panic!("{}", e);
            }
            sleep(Duration::from_millis(100)).await;
        }
    }

    impl TestServiceInstance {
        async fn wait_for_systemd_ready(&mut self) {
            tokio::select! {
                biased;
                    _ = self.systemd_notifier.await_ready() => {/*success*/},
                result = &mut self.task => {
                    panic!("{} stopped before becoming ready. Status: {result:?}", self.vm_domain_name);
                }
            }
        }

        fn try_get_domain(&self) -> Result<Box<dyn LibvirtDomain>> {
            self.libvirt_connection
                .lookup_domain_by_name(&self.vm_domain_name)
        }

        fn get_domain(&self) -> Box<dyn LibvirtDomain> {
            self.try_get_domain().expect("Failed to find VM domain")
        }

        fn check_vm_running(&self) -> Result<()> {
            let domain = self.try_get_domain()?;
            ensure!(
                matches!(domain.get_state(), Ok((VIR_DOMAIN_RUNNING, reason)) if reason == VIR_DOMAIN_RUNNING_BOOTED as i32),
                "VM is not running: {:?}",
                domain.get_state()
            );
            Ok(())
        }

        fn check_vm_shutdown(&self) -> Result<()> {
            ensure!(
                self.libvirt_connection
                    .lookup_domain_by_name(&self.vm_domain_name)
                    .is_err(),
                "VM is still running"
            );
            Ok(())
        }

        fn check_vm_not_exists(&self) -> Result<()> {
            ensure!(
                self.libvirt_connection
                    .lookup_domain_by_name(&self.vm_domain_name)
                    .is_err(),
                "Expected VM domain to not exist"
            );
            Ok(())
        }

        fn read_console(&self) -> String {
            let console_content =
                std::fs::read(&self.console_file).expect("Failed to read console log");
            String::from_utf8(console_content).expect("Console log is not valid UTF-8")
        }

        fn check_metrics_contains(&self, expected: &str) -> Result<()> {
            let metrics = std::fs::read_to_string(&self.metrics_file)
                .context("Failed to read metrics file")?;
            ensure!(
                metrics.contains(expected),
                "Metrics file does not contain expected content '{expected}'\nMetrics content:\n{metrics}"
            );
            Ok(())
        }

        fn check_console_contains(&self, expected_parts: &[&str]) -> Result<()> {
            let console_content = self.read_console();
            for part in expected_parts {
                ensure!(
                    console_content.contains(part),
                    "Console content does not contain '{part}'\nConsole content:\n{console_content}"
                );
            }
            Ok(())
        }

        fn get_config_media_path(&self) -> PathBuf {
            let domain = self.get_domain();
            let vm_config = domain.get_xml_desc(0).unwrap();
            PathBuf::from(
                &Regex::new("<source file='([^']+)'")
                    .unwrap()
                    .captures(&vm_config)
                    .expect("Config media path not found in VM config")[1],
            )
        }

        fn get_kernel_path(&self) -> PathBuf {
            let domain = self.get_domain();
            let vm_config = domain.get_xml_desc(0).unwrap();
            PathBuf::from(
                &Regex::new("<kernel>([^']+)</kernel>")
                    .unwrap()
                    .captures(&vm_config)
                    .expect("Kernel path not found in VM config")[1],
            )
        }

        fn get_kernel_cmdline(&self) -> String {
            let domain = self.get_domain();
            let vm_config = domain.get_xml_desc(0).unwrap();
            Regex::new("<cmdline>([^']+)</cmdline>")
                .unwrap()
                .captures(&vm_config)
                .expect("Kernel cmdline not found in VM config")[1]
                .to_string()
        }

        fn get_disk_path(&self) -> String {
            let domain = self.get_domain();
            let vm_config = domain.get_xml_desc(0).unwrap();
            Regex::new("<source dev='([^']+)'/>")
                .unwrap()
                .captures(&vm_config)
                .expect("disk path not found in VM config")[1]
                .to_string()
        }

        #[allow(dead_code)] // Remove once used
        fn terminate(&self) {
            self.termination_token.cancel();
        }
    }

    /// Test fixture for setting up the test environment
    struct TestFixture {
        libvirt_connection: Arc<LibvirtConnectionWithReconnect>,
        hostos_config: HostOSConfig,
        guestos_device: PathBuf,
        mock_mounter: ExtractingFilesystemMounter,
        guestos_boot_timeout: Duration,
        guest_serial_log: NamedTempFile,
        command_runner: Arc<MockAsyncCommandRunner>,
    }

    impl TestFixture {
        fn new(hostos_config: HostOSConfig) -> TestFixture {
            let libvirt_definition =
                NamedTempFile::new().expect("Failed to create libvirt connection");
            std::fs::write(&libvirt_definition, "<node/>").unwrap();

            let libvirt_connection_factory = move || {
                Ok(Box::new(LibvirtConnectionImpl(Connect::open(Some(&format!(
                    "test://{}",
                    libvirt_definition.path().display()
                )))?)) as Box<dyn LibvirtConnection>)
            };

            TestFixture {
                libvirt_connection: Arc::new(LibvirtConnectionWithReconnect::new(Arc::new(
                    libvirt_connection_factory,
                ))),
                hostos_config,
                guestos_device: GUESTOS_IMAGE.path().to_path_buf(),
                mock_mounter: ExtractingFilesystemMounter::default(),
                guestos_boot_timeout: GUESTOS_BOOT_TIMEOUT,
                guest_serial_log: NamedTempFile::new().unwrap(),
                command_runner: Arc::new(MockAsyncCommandRunner::new()),
            }
        }

        /// Starts a VM service in the background.
        /// This roughly corresponds to invoking `run_guest_vm()` in prod code.
        /// The returned instance can be used to interact with the newly started service.
        fn start_service(&self, guest_vm_type: GuestVMType, slot: VmSlot) -> TestServiceInstance {
            let console_file = NamedTempFile::new().expect("Failed to create console log file");
            let metrics_file = NamedTempFile::new().expect("Failed to create metrics file");
            let systemd_notifier = MockSystemdNotifier::new();
            let termination_token = CancellationToken::new();
            let (sev_certificate_provider, sev_certificate_cache_dir) =
                mock_host_sev_certificate_provider()
                    .expect("Failed to create mock SEV cert provider");
            let device = PathBuf::from(format!(
                "{GUESTOS_DEVICE}{suffix}",
                suffix = slot.to_suffix()
            ));
            let mut service = GuestVmService {
                metrics: GuestVmMetrics::new(metrics_file.path().to_path_buf()).unwrap(),
                libvirt_connection: self.libvirt_connection.clone(),
                hostos_config: self.hostos_config.clone(),
                systemd_notifier: Arc::new(systemd_notifier.clone()),
                console_ttys: vec![Mutex::new(Box::new(
                    File::create(console_file.path()).unwrap(),
                ))],
                partition_provider: Box::new(
                    GptPartitionProvider::with_mounter(
                        self.guestos_device.clone(),
                        Box::new(self.mock_mounter.clone()),
                    )
                    .unwrap(),
                ),
                guest_vm_type,
                guest_vm_slot: slot,
                sev_certificate_provider,
                disk_device: device,
                _upgrade_mapped_device: None,
                guestos_boot_timeout: self.guestos_boot_timeout,
                vm_serial_log_path: self.guest_serial_log.path().to_path_buf(),
                command_runner: self.command_runner.clone(),
            };

            // Start the service in the background
            let termination_token_clone = termination_token.clone();
            let task = tokio::spawn(async move { service.run(termination_token_clone).await });

            TestServiceInstance {
                task,
                console_file,
                metrics_file,
                systemd_notifier,
                termination_token,
                libvirt_connection: self.libvirt_connection.clone(),
                vm_domain_name: vm_domain_name(guest_vm_type, slot),
                _sev_certificate_cache_dir: sev_certificate_cache_dir,
            }
        }
    }

    fn valid_hostos_config() -> HostOSConfig {
        HostOSConfig {
            network_settings: NetworkSettings {
                ipv6_config: Ipv6Config::Deterministic(DeterministicIpv6Config {
                    prefix: "2001:db8::".to_string(),
                    prefix_length: 64,
                    gateway: "2001:db8::1".parse().unwrap(),
                }),
                ..Default::default()
            },
            icos_settings: ICOSSettings {
                deployment_environment: DeploymentEnvironment::Mainnet,
                ..Default::default()
            },
            hostos_settings: HostOSSettings {
                hostos_dev_settings: HostOSDevSettings {
                    vm_cpu: "qemu".to_string(),
                    ..Default::default()
                },
                ..Default::default()
            },
            ..HostOSConfig::default()
        }
    }

    fn invalid_hostos_config() -> HostOSConfig {
        let mut hostos_config = valid_hostos_config();
        hostos_config
            .hostos_settings
            .hostos_dev_settings
            .vm_nr_of_vcpus = 0;
        hostos_config
    }

    #[tokio::test]
    async fn test_run_guest_vm() {
        let fixture = TestFixture::new(valid_hostos_config());
        let mut service = fixture.start_service(GuestVMType::Default, VmSlot::Plain);
        // The signal handlers work on the process level. All unit tests in this file are run in the
        // same process. We must only test the signal handler in one test otherwise a signal sent in
        // one unit test may be caught by a service running in another unit test which leads to
        // unexpected test results.
        // An alternative is `service.terminate()` which fakes termination and does not interfere
        // with other tests.
        setup_signal_handler(service.termination_token.clone()).unwrap();

        // Wait for the service to start the VM and notify systemd
        service.wait_for_systemd_ready().await;

        service
            .check_metrics_contains("hostos_guestos_service_start{vm_type=\"default\"} 1")
            .unwrap();
        service.check_vm_running().unwrap();
        service
            .check_console_contains(&[
                "GuestOS virtual machine launched",
                "2001:db8::6800:d8ff:fecb:f597",
            ])
            .unwrap();

        // No hugepages available in the test environment
        service
            .check_metrics_contains("hostos_guestos_hugepages_enabled{vm_type=\"default\"} 0")
            .unwrap();

        // Ensure that the config media and kernel exist
        let config_media_path = service.get_config_media_path();
        assert!(config_media_path.exists());
        let kernel_path = service.get_kernel_path();
        assert!(kernel_path.exists());

        nix::sys::signal::raise(SIGTERM).expect("Failed to send SIGTERM");

        assert_with_retry(|| service.check_vm_shutdown()).await;
        service
            .task
            .await
            .expect("Could not join task")
            .expect("Task did not return Ok(())");
    }

    #[tokio::test]
    async fn test_vm_killed() {
        let fixture = TestFixture::new(valid_hostos_config());
        let mut service = fixture.start_service(GuestVMType::Default, VmSlot::Plain);
        // Wait for systemd to start the VM
        service.wait_for_systemd_ready().await;

        // Kill the VM
        service.get_domain().destroy_flags(0).unwrap();

        // Assert that the VM is running again after a short delay
        assert_with_retry(|| service.check_vm_running()).await;
    }

    #[tokio::test]
    async fn test_paused_vm_is_restarted() {
        let fixture = TestFixture::new(valid_hostos_config());
        let mut service = fixture.start_service(GuestVMType::Default, VmSlot::Plain);
        // Wait for systemd to start the VM
        service.wait_for_systemd_ready().await;

        // Suspend the VM, as QEMU does on an invalid VMCB
        service.get_domain().suspend().unwrap();

        // Assert that the VM is restarted after STUCK_STATE_TIMEOUT is hit
        assert_with_retry_timeout(
            || service.check_vm_running(),
            Duration::from_secs(5) + STUCK_STATE_TIMEOUT,
        )
        .await;
    }

    #[tokio::test]
    async fn test_transient_pause_does_not_restart_vm() {
        let fixture = TestFixture::new(valid_hostos_config());
        let mut service = fixture.start_service(GuestVMType::Default, VmSlot::Plain);
        // Wait for systemd to start the VM
        service.wait_for_systemd_ready().await;
        let domain_id_before = service.get_domain().get_id().unwrap();

        // Suspend the VM briefly (shorter than STUCK_STATE_TIMEOUT), then resume it
        let domain = service.get_domain();
        domain.suspend().unwrap();
        sleep(Duration::from_millis(1000)).await;
        domain.resume().unwrap();

        // Assert that the same domain is still running (no restart)
        let domain = service.get_domain();
        let (state, _reason) = domain.get_state().unwrap();
        assert_eq!(state, VIR_DOMAIN_RUNNING);
        assert_eq!(domain.get_id().unwrap(), domain_id_before);
    }

    #[tokio::test]
    async fn test_vm_cannot_be_started() {
        let fixture = TestFixture::new(invalid_hostos_config());
        let mut service = fixture.start_service(GuestVMType::Default, VmSlot::Plain);

        // Wait until the service fails
        (&mut service.task)
            .await
            .expect("Service should have failed but did not")
            .unwrap_err();

        service
            .check_metrics_contains("hostos_guestos_service_start{vm_type=\"default\"} 0")
            .unwrap();
        service.check_vm_not_exists().unwrap();
        service
            .check_console_contains(&["Failed to create domain"])
            .unwrap();
    }

    #[tokio::test]
    async fn test_stops_already_running_vm() {
        let fixture = TestFixture::new(valid_hostos_config());

        let mut service1 = fixture.start_service(GuestVMType::Default, VmSlot::Plain);
        service1.wait_for_systemd_ready().await;
        let domain_id1 = service1.get_domain().get_id().unwrap();

        let mut service2 = fixture.start_service(GuestVMType::Default, VmSlot::Plain);
        service2.wait_for_systemd_ready().await;

        // Assert that the first VM was stopped and the second VM is running
        fixture
            .libvirt_connection
            .lookup_domain_by_id(domain_id1)
            .expect_err("Expected domain to not exist");

        service2.check_vm_running().unwrap();
    }

    #[tokio::test]
    async fn test_run_default_and_upgrade_vm_at_once() {
        let fixture = TestFixture::new(valid_hostos_config());

        let mut service1 = fixture.start_service(GuestVMType::Default, VmSlot::Plain);
        service1.wait_for_systemd_ready().await;

        let mut service2 = fixture.start_service(GuestVMType::Upgrade, VmSlot::Plain);
        service2.wait_for_systemd_ready().await;

        // Assert that both VMs are running
        service1.check_vm_running().unwrap();
        service2.check_vm_running().unwrap();

        assert!(
            service1
                .get_kernel_cmdline()
                .contains("root=/dev/disk/by-partuuid/7c0a626e-e5ea-e543-b5c5-300eb8304db7")
        );
        assert!(
            service2
                .get_kernel_cmdline()
                .contains("root=/dev/disk/by-partuuid/a78bc3a8-376c-054a-96e7-3904b915d0c5")
        );

        // Only one of the metrics files may contain the metrics that describe the host
        service1
            .check_metrics_contains("hostos_sev_firmware_info{version=\"1.55.29\"} 1")
            .unwrap();
        assert!(
            service2
                .check_metrics_contains("hostos_sev_firmware_info")
                .is_err()
        );
    }

    #[tokio::test]
    async fn test_run_multiple_guest_vm_at_once() {
        let fixture = TestFixture::new(valid_hostos_config());

        let mut service1 = fixture.start_service(GuestVMType::Default, VmSlot::new(1));
        service1.wait_for_systemd_ready().await;

        let mut service2 = fixture.start_service(GuestVMType::Default, VmSlot::new(64));
        service2.wait_for_systemd_ready().await;

        // Assert that both VMs are running
        service1.check_vm_running().unwrap();
        service2.check_vm_running().unwrap();

        assert!(
            service1
                .get_kernel_cmdline()
                .contains("root=/dev/disk/by-partuuid/7c0a626e-e5ea-e543-b5c5-300eb8304db7")
        );
        assert!(
            service2
                .get_kernel_cmdline()
                .contains("root=/dev/disk/by-partuuid/7c0a626e-e5ea-e543-b5c5-300eb8304db7")
        );
        assert!(service1.get_disk_path() != service2.get_disk_path());
    }

    #[tokio::test]
    async fn test_guestos_boot_success() {
        let mut fixture = TestFixture::new(valid_hostos_config());
        let mut service = fixture.start_service(GuestVMType::Default, VmSlot::Plain);
        service.wait_for_systemd_ready().await;
        writeln!(
            fixture.guest_serial_log,
            "foo bar\n{GUESTOS_BOOT_SUCCESS_MARKER}"
        )
        .unwrap();
        assert_with_retry(|| service.check_console_contains(&["GuestOS boot succeeded"])).await;
    }

    #[tokio::test]
    async fn test_guestos_boot_failure() {
        let mut fixture = TestFixture::new(valid_hostos_config());
        let mut service = fixture.start_service(GuestVMType::Default, VmSlot::Plain);
        service.wait_for_systemd_ready().await;
        writeln!(
            fixture.guest_serial_log,
            "foo bar\n{GUESTOS_BOOT_FAILURE_MARKER}"
        )
        .unwrap();
        assert_with_retry(|| service.check_console_contains(&["GuestOS boot failed"])).await;
    }

    #[tokio::test]
    async fn test_guestos_boot_timeout() {
        let mut fixture = TestFixture::new(valid_hostos_config());
        fixture.guestos_boot_timeout = Duration::from_millis(50);
        let mut service = fixture.start_service(GuestVMType::Default, VmSlot::Plain);
        service.wait_for_systemd_ready().await;
        writeln!(fixture.guest_serial_log, "foo bar").unwrap();
        sleep(Duration::from_millis(500)).await;
        assert_with_retry(|| service.check_console_contains(&["GuestOS boot timed out"])).await;
    }

    /// Verifies that when an existing domain is persistently inactive, libvirtd is restarted
    /// up to 3 times, and if the domain remains inactive after all attempts the service
    /// returns [`GuestVmServiceError::UnrecoverableNeedsReboot`].
    #[tokio::test]
    async fn test_inactive_domain_exhausts_libvirtd_restarts_and_reboots() {
        let mut seq = mockall::Sequence::new();
        let mut mock_command_runner = MockAsyncCommandRunner::new();
        mock_command_runner
            .expect_status()
            .times(3)
            .in_sequence(&mut seq)
            .withf(|cmd| {
                format!("{:?}", cmd.as_std()) == r#""systemctl" "restart" "libvirtd" "virtlogd""#
            })
            .returning(|_| Box::pin(async { Ok(std::process::ExitStatus::from_raw(0)) }));
        mock_command_runner
            .expect_status()
            .once()
            .in_sequence(&mut seq)
            .withf(|cmd| format!("{:?}", cmd.as_std()) == r#""reboot""#)
            .returning(|_| Box::pin(async { Ok(std::process::ExitStatus::from_raw(0)) }));

        let mut fixture = TestFixture::new(valid_hostos_config());

        let libvirt_connection_factory = || {
            // The mock connection always returns an inactive domain. The loop calls
            // lookup_domain_by_name 4 times: once per iteration (3 restart attempts +
            // 1 final check that decides to give up).
            let mut mock_connect = MockLibvirtConnection::new();
            mock_connect
                .expect_lookup_domain_by_name()
                .times(4)
                .returning(|_name| {
                    let mut domain = MockLibvirtDomain::new();
                    domain.expect_is_active().once().returning(|| Ok(false));
                    Ok(Box::new(domain))
                });
            Ok(Box::new(mock_connect) as Box<dyn LibvirtConnection>)
        };
        fixture.libvirt_connection = Arc::new(LibvirtConnectionWithReconnect::new(Arc::new(
            libvirt_connection_factory,
        )));
        fixture.command_runner = Arc::new(mock_command_runner);

        let mut service = fixture.start_service(GuestVMType::Default, VmSlot::Plain);

        // The service should stop with an error indicating an unrecoverable state.
        let err = (&mut service.task)
            .await
            .expect("task should not panic")
            .unwrap_err();
        assert!(
            err.to_string().contains("unrecoverable error"),
            "Expected unrecoverable error, got: {err}"
        );
    }

    /// Verifies that when an existing domain is inactive, libvirtd is restarted. After the restart,
    /// the domain is no longer there and the service starts successfully.
    #[tokio::test]
    async fn test_inactive_domain_triggers_libvirtd_restart() {
        let mut mock_command_runner = MockAsyncCommandRunner::new();
        mock_command_runner.expect_status().once().returning(|cmd| {
            assert_eq!(
                format!("{:?}", cmd.as_std()),
                r#""systemctl" "restart" "libvirtd" "virtlogd""#
            );
            Box::pin(async { Ok(std::process::ExitStatus::from_raw(0)) })
        });

        let mut fixture = TestFixture::new(valid_hostos_config());

        // First connection: domain exists but is inactive → triggers libvirtd restart
        let mut connection_with_inactive_domain = MockLibvirtConnection::new();
        connection_with_inactive_domain
            .expect_lookup_domain_by_name()
            .return_once(|name| {
                assert_eq!(name, "guestos");
                let mut domain = MockLibvirtDomain::new();
                // Simulate libvirt bug where an existing domain gets stuck in an inactive state
                domain.expect_is_active().once().returning(|| Ok(false));
                Ok(Box::new(domain))
            })
            .return_once(|_| Err(libvirt_connect_error().into()));
        let mut orig_libvirt_connection = Arc::into_inner(fixture.libvirt_connection);
        // On the first call, the factory returns the mock connection (simulating the libvirt bug
        // where an existing domain gets stuck in an inactive state). On subsequent calls it uses
        // the real test connection so the VM can be started normally after the restart.
        let connections = Mutex::new(VecDeque::from([
            Box::new(connection_with_inactive_domain) as Box<dyn LibvirtConnection>,
            Box::new(orig_libvirt_connection.take().unwrap()) as Box<dyn LibvirtConnection>,
        ]));
        fixture.libvirt_connection =
            Arc::new(LibvirtConnectionWithReconnect::new(Arc::new(move || {
                Ok(connections.lock().unwrap().pop_front().unwrap())
            })));
        fixture.command_runner = Arc::new(mock_command_runner);

        let mut service = fixture.start_service(GuestVMType::Default, VmSlot::Plain);
        service.wait_for_systemd_ready().await;
    }
}
