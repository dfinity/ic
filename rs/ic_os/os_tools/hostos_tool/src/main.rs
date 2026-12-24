use anyhow::{Result, anyhow};
use clap::{Parser, Subcommand};
use config_tool::{DEFAULT_HOSTOS_CONFIG_OBJECT_PATH, deserialize_config};
use config_types::{HostOSConfig, Ipv6Config, VmSlot};
use deterministic_ips::node_type::NodeType;
use deterministic_ips::{MacAddr6Ext, calculate_deterministic_mac};
use grub::BootAlternative;
use manual_guestos_recovery::{GuestOSRecoveryApp, RecoveryMode};
use network::generate_network_config;
use network::systemd::DEFAULT_SYSTEMD_NETWORK_DIR;
use sev_host::read_snp_platform_status;
use std::path::Path;
use tracing::{info, warn};
use utils::to_cidr;

mod guestos_alternative;
use guestos_alternative::{
    get_current_guestos_alternative, show_guestos_alternative, swap_guestos_alternative,
};

use ic_os_metrics_utils::write_registry_to_file;

mod node_gen;
use node_gen::get_node_gen_registry;

mod sev_metrics;
use sev_metrics::get_sev_metrics_registry;

#[derive(Subcommand)]
pub enum Commands {
    /// Generate systemd network configuration files. Bridges available NIC's for IC IPv6 connectivity.
    GenerateNetworkConfig {
        #[arg(short, long, default_value_t = DEFAULT_SYSTEMD_NETWORK_DIR.to_string(), value_name = "DIR")]
        /// systemd-networkd output directory
        output_directory: String,
    },
    GenerateIpv6Address {
        #[arg(short, long, default_value_t = NodeType::HostOS)]
        node_type: NodeType,
    },
    GenerateMacAddress {
        #[arg(short, long, default_value_t = NodeType::HostOS)]
        node_type: NodeType,
    },
    SetHardwareGenMetric {
        #[arg(
            short = 'o',
            long = "output",
            default_value = "/run/node_exporter/collector_textfile/node_gen.prom"
        )]
        /// Filename to write the prometheus metric for node generation.
        /// Fails if directory doesn't exist.
        output_path: String,
    },
    /// Write the SEV firmware version and the TCB versions as metrics, if SEV is enabled.
    SetSevMetrics {
        #[arg(
            short = 'o',
            long = "output",
            default_value = "/run/node_exporter/collector_textfile/sev.prom"
        )]
        /// Filename to write the prometheus metrics to.
        /// Fails if directory doesn't exist.
        output_path: String,
    },
    /// Launch the Recovery TUI tool for manual node recovery
    ManualRecovery {
        /// Recovery mode: nns requires the recovery hash, tee hides it.
        #[arg(value_enum, default_value_t = RecoveryMode::Nns)]
        mode: RecoveryMode,
    },
    /// Show or swap the GuestOS boot alternative (A/B)
    #[command(name = "guestos-alternative", subcommand)]
    GuestosAlternative(GuestosAlternativeCommands),
}

#[derive(Subcommand)]
pub enum GuestosAlternativeCommands {
    /// Show the current GuestOS boot alternative
    Show,
    /// Swap the GuestOS boot alternative. If no target is given, uses the opposite of the
    /// current one (A -> B or B -> A).
    Swap { target: Option<BootAlternative> },
}

#[derive(Parser)]
struct HostOSArgs {
    #[arg(long, default_value_t = DEFAULT_HOSTOS_CONFIG_OBJECT_PATH.to_string(), value_name = "FILE")]
    hostos_config_object_path: String,

    #[command(subcommand)]
    command: Option<Commands>,
}

pub fn main() -> Result<()> {
    ic_os_logging::init_logging();

    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("ERROR: this only runs on Linux.");
        std::process::exit(1)
    }

    let opts = HostOSArgs::parse();

    match opts.command {
        Some(Commands::SetHardwareGenMetric { output_path }) => {
            write_registry_to_file(&get_node_gen_registry(), Path::new(&output_path))
        }
        Some(Commands::SetSevMetrics { output_path }) => {
            let hostos_config: HostOSConfig = deserialize_config(&opts.hostos_config_object_path)?;

            if !hostos_config
                .icos_settings
                .enable_trusted_execution_environment
            {
                info!("SEV is disabled, not writing SEV metrics");
                return Ok(());
            }

            write_registry_to_file(
                &get_sev_metrics_registry(&read_snp_platform_status()?)?,
                Path::new(&output_path),
            )
        }
        Some(Commands::GenerateNetworkConfig { output_directory }) => {
            let hostos_config: HostOSConfig = deserialize_config(&opts.hostos_config_object_path)?;

            warn!(
                "Network settings config: {:?}",
                &hostos_config.network_settings
            );

            let generated_mac = calculate_deterministic_mac(
                &hostos_config.icos_settings.mgmt_mac,
                hostos_config.icos_settings.deployment_environment,
                NodeType::HostOS,
                VmSlot::Plain,
            );

            generate_network_config(
                &hostos_config.network_settings,
                &generated_mac,
                Path::new(&output_directory),
            )
        }
        Some(Commands::GenerateIpv6Address { node_type }) => {
            let hostos_config: HostOSConfig = deserialize_config(&opts.hostos_config_object_path)?;

            warn!(
                "Network settings config: {:?}",
                &hostos_config.network_settings
            );

            let generated_mac = calculate_deterministic_mac(
                &hostos_config.icos_settings.mgmt_mac,
                hostos_config.icos_settings.deployment_environment,
                node_type,
                VmSlot::Plain,
            );

            warn!("Using generated mac address {generated_mac}");

            let Ipv6Config::Deterministic(ipv6_config) =
                &hostos_config.network_settings.ipv6_config
            else {
                return Err(anyhow!(
                    "Ipv6Config is not of type Deterministic. Cannot generate IPv6 address."
                ));
            };

            let ipv6_address = generated_mac.calculate_slaac(&ipv6_config.prefix)?;
            println!("{}", to_cidr(ipv6_address, ipv6_config.prefix_length));

            Ok(())
        }
        Some(Commands::GenerateMacAddress { node_type }) => {
            let hostos_config: HostOSConfig = deserialize_config(&opts.hostos_config_object_path)?;

            warn!(
                "Network settings config: {:?}",
                &hostos_config.network_settings
            );

            let generated_mac = calculate_deterministic_mac(
                &hostos_config.icos_settings.mgmt_mac,
                hostos_config.icos_settings.deployment_environment,
                node_type,
                VmSlot::Plain,
            );
            println!("{generated_mac}");
            Ok(())
        }
        Some(Commands::ManualRecovery { mode }) => {
            let current_boot_alternative = get_current_guestos_alternative()?;
            let mut app = GuestOSRecoveryApp::new(mode, current_boot_alternative);
            app.run()?;
            Ok(())
        }
        Some(Commands::GuestosAlternative(cmd)) => match cmd {
            GuestosAlternativeCommands::Show => show_guestos_alternative(),
            GuestosAlternativeCommands::Swap { target } => swap_guestos_alternative(target),
        },
        None => Err(anyhow!(
            "No subcommand specified. Run with '--help' for subcommands"
        )),
    }
}
