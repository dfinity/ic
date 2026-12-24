use anyhow::{Context, Result};
use prometheus::{IntGauge, IntGaugeVec, Opts, Registry};
use sev_host::{SnpPlatformStatus, TcbVersion};

/// Returns a prometheus registry containing the SEV firmware version, the security version
/// numbers (SVNs) of the TCB components and the result of the memory alias check in `status`.
///
/// Sample output:
/// ```text
/// # HELP hostos_sev_firmware_info Version of the running SEV firmware
/// # TYPE hostos_sev_firmware_info gauge
/// hostos_sev_firmware_info{version="1.55.29"} 1
/// # HELP hostos_sev_tcb_svn Security version number of a component of the SEV-SNP TCB
/// # TYPE hostos_sev_tcb_svn gauge
/// hostos_sev_tcb_svn{component="snp",tcb="current"} 24
/// hostos_sev_tcb_svn{component="snp",tcb="reported"} 23
/// # HELP hostos_sev_alias_check_complete Whether the memory alias check completed without finding aliases
/// # TYPE hostos_sev_alias_check_complete gauge
/// hostos_sev_alias_check_complete 1
/// ```
pub fn get_sev_metrics_registry(status: &SnpPlatformStatus) -> Result<Registry> {
    let registry = Registry::new();

    let firmware_info = IntGaugeVec::new(
        Opts::new(
            "hostos_sev_firmware_info",
            "Version of the running SEV firmware",
        ),
        &["version"],
    )
    .context("Failed to create firmware info gauge")?;
    let (major, minor) = status.version;
    let version = format!("{major}.{minor}.{}", status.build_id);
    firmware_info.with_label_values(&[version.as_str()]).set(1);
    registry
        .register(Box::new(firmware_info))
        .context("Failed to register firmware info gauge")?;

    let tcb_svn = IntGaugeVec::new(
        Opts::new(
            "hostos_sev_tcb_svn",
            "Security version number of a component of the SEV-SNP TCB",
        ),
        &["tcb", "component"],
    )
    .context("Failed to create TCB SVN gauge")?;
    for (tcb, version) in [
        ("current", &status.platform_tcb_version),
        ("reported", &status.reported_tcb_version),
    ] {
        for (component, svn) in tcb_components(version) {
            tcb_svn
                .with_label_values(&[tcb, component])
                .set(i64::from(svn));
        }
    }
    registry
        .register(Box::new(tcb_svn))
        .context("Failed to register TCB SVN gauge")?;

    let alias_check_complete = IntGauge::new(
        "hostos_sev_alias_check_complete",
        "Whether the memory alias check completed without finding aliases",
    )
    .context("Failed to create alias check gauge")?;
    // The `sev` crate names the field after its first flag, but it holds all of them.
    alias_check_complete.set(i64::from(status.is_rmp_init.alias_check_complete()));
    registry
        .register(Box::new(alias_check_complete))
        .context("Failed to register alias check gauge")?;

    Ok(registry)
}

/// Returns the names and SVNs of the TCB components that exist on this CPU generation.
fn tcb_components(version: &TcbVersion) -> impl Iterator<Item = (&'static str, u8)> {
    [
        ("fmc", version.fmc),
        ("bootloader", version.bootloader),
        ("tee", Some(version.tee)),
        ("snp", Some(version.snp)),
        ("microcode", version.microcode),
    ]
    .into_iter()
    .filter_map(|(component, svn)| Some((component, svn?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use prometheus::TextEncoder;
    use sev_host::testing::mock_snp_platform_status;

    fn encode_metrics(status: &SnpPlatformStatus) -> String {
        TextEncoder::new()
            .encode_to_string(&get_sev_metrics_registry(status).unwrap().gather())
            .unwrap()
    }

    #[test]
    fn test_sev_metrics() {
        // The mock is a Milan platform, which has no FMC.
        assert_eq!(
            encode_metrics(&mock_snp_platform_status()),
            r#"# HELP hostos_sev_alias_check_complete Whether the memory alias check completed without finding aliases
# TYPE hostos_sev_alias_check_complete gauge
hostos_sev_alias_check_complete 0
# HELP hostos_sev_firmware_info Version of the running SEV firmware
# TYPE hostos_sev_firmware_info gauge
hostos_sev_firmware_info{version="1.55.29"} 1
# HELP hostos_sev_tcb_svn Security version number of a component of the SEV-SNP TCB
# TYPE hostos_sev_tcb_svn gauge
hostos_sev_tcb_svn{component="bootloader",tcb="current"} 3
hostos_sev_tcb_svn{component="bootloader",tcb="reported"} 3
hostos_sev_tcb_svn{component="microcode",tcb="current"} 213
hostos_sev_tcb_svn{component="microcode",tcb="reported"} 213
hostos_sev_tcb_svn{component="snp",tcb="current"} 24
hostos_sev_tcb_svn{component="snp",tcb="reported"} 23
hostos_sev_tcb_svn{component="tee",tcb="current"} 0
hostos_sev_tcb_svn{component="tee",tcb="reported"} 0
"#
        );
    }

    #[test]
    fn test_sev_metrics_with_fmc() {
        let mut status = mock_snp_platform_status();
        status.reported_tcb_version.fmc = Some(1);

        let metrics = encode_metrics(&status);
        assert!(
            metrics.contains(r#"hostos_sev_tcb_svn{component="fmc",tcb="reported"} 1"#),
            "Metrics: {metrics}"
        );
    }

    #[test]
    fn test_sev_metrics_with_alias_check_complete() {
        let mut status = mock_snp_platform_status();
        // Bit 1 of the platform status flags is ALIAS_CHECK_COMPLETE.
        status.is_rmp_init.0 = 0b10;

        let metrics = encode_metrics(&status);
        assert!(
            metrics.contains("\nhostos_sev_alias_check_complete 1\n"),
            "Metrics: {metrics}"
        );
    }
}
