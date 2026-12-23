use crate::GuestVMType;
use anyhow::{Context, Result};
use ic_os_metrics_utils::write_registry_to_file;
use prometheus::{IntGaugeVec, Opts, Registry};
use sev_host::{SnpPlatformStatus, TcbVersion};
use std::path::PathBuf;
use tracing::warn;

/// Metrics for the guest VM runner service
pub struct GuestVmMetrics {
    registry: Registry,
    metrics_file_path: PathBuf,

    /// Metric indicating whether the GuestOS service started successfully
    /// Labels: vm_type (default or upgrade)
    pub service_start: IntGaugeVec,

    /// Metric indicating whether hugepages are enabled
    /// Labels: vm_type (default or upgrade)
    pub hugepages_enabled: IntGaugeVec,

    /// Metric carrying the version of the running SEV firmware in a label
    /// Labels: version (e.g. 1.55.29)
    sev_firmware_info: IntGaugeVec,

    /// Metric indicating the security version numbers (SVNs) that make up the SEV-SNP TCB versions
    /// Labels: tcb (current or reported), component (fmc, bootloader, tee, snp or microcode)
    sev_tcb_svn: IntGaugeVec,
}

impl GuestVmMetrics {
    pub fn new(metrics_file_path: PathBuf) -> Result<Self> {
        let registry = Registry::new();

        let service_start = IntGaugeVec::new(
            Opts::new(
                "hostos_guestos_service_start",
                "GuestOS virtual machine define state",
            ),
            &["vm_type"],
        )
        .context("Failed to create service_start gauge")?;

        let hugepages_enabled = IntGaugeVec::new(
            Opts::new(
                "hostos_guestos_hugepages_enabled",
                "Whether hugepages are enabled for the GuestOS VM (1 = enabled, 0 = disabled)",
            ),
            &["vm_type"],
        )
        .context("Failed to create hugepages_enabled gauge")?;

        let sev_firmware_info = IntGaugeVec::new(
            Opts::new(
                "hostos_sev_firmware_info",
                "Version of the running SEV firmware",
            ),
            &["version"],
        )
        .context("Failed to create sev_firmware_info gauge")?;

        let sev_tcb_svn = IntGaugeVec::new(
            Opts::new(
                "hostos_sev_tcb_svn",
                "Security version number of a component of the SEV-SNP TCB",
            ),
            &["tcb", "component"],
        )
        .context("Failed to create sev_tcb_svn gauge")?;

        // Register metrics with the registry
        registry
            .register(Box::new(service_start.clone()))
            .context("Failed to register service_start metric")?;
        registry
            .register(Box::new(hugepages_enabled.clone()))
            .context("Failed to register hugepages_enabled metric")?;
        registry
            .register(Box::new(sev_firmware_info.clone()))
            .context("Failed to register sev_firmware_info metric")?;
        registry
            .register(Box::new(sev_tcb_svn.clone()))
            .context("Failed to register sev_tcb_svn metric")?;

        Ok(Self {
            registry,
            metrics_file_path,
            service_start,
            hugepages_enabled,
            sev_firmware_info,
            sev_tcb_svn,
        })
    }

    /// Sets the service start metric
    pub fn set_service_start(&self, vm_type: GuestVMType, success: bool) {
        self.service_start
            .with_label_values(&[vm_type.as_ref()])
            .set(if success { 1 } else { 0 });

        if let Err(e) = write_registry_to_file(&self.registry, &self.metrics_file_path) {
            warn!("Failed to write metrics to file: {e}");
        }
    }

    /// Sets the hugepages enabled metric
    pub fn set_hugepages_enabled(&self, vm_type: GuestVMType, enabled: bool) {
        self.hugepages_enabled
            .with_label_values(&[vm_type.as_ref()])
            .set(if enabled { 1 } else { 0 });

        if let Err(e) = write_registry_to_file(&self.registry, &self.metrics_file_path) {
            warn!("Failed to write metrics to file: {e}");
        }
    }

    /// Sets the SEV firmware version and TCB metrics
    pub fn set_sev_platform_status(&self, status: &SnpPlatformStatus) {
        let (major, minor) = status.version;
        self.sev_firmware_info.reset();
        self.sev_firmware_info
            .with_label_values(&[format!("{major}.{minor}.{}", status.build_id).as_str()])
            .set(1);

        self.set_sev_tcb_svns("current", &status.platform_tcb_version);
        self.set_sev_tcb_svns("reported", &status.reported_tcb_version);

        if let Err(e) = write_registry_to_file(&self.registry, &self.metrics_file_path) {
            warn!("Failed to write metrics to file: {e}");
        }
    }

    /// Sets the SVNs of the components that exist on this CPU generation
    fn set_sev_tcb_svns(&self, tcb: &str, version: &TcbVersion) {
        for (component, svn) in [
            ("fmc", version.fmc),
            ("bootloader", version.bootloader),
            ("tee", Some(version.tee)),
            ("snp", Some(version.snp)),
            ("microcode", version.microcode),
        ] {
            if let Some(svn) = svn {
                self.sev_tcb_svn
                    .with_label_values(&[tcb, component])
                    .set(svn.into());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sev_host::testing::mock_snp_platform_status;
    use tempfile::NamedTempFile;

    #[test]
    fn test_metrics_values() {
        let temp_file = NamedTempFile::new().unwrap();
        let metrics = GuestVmMetrics::new(temp_file.path().to_path_buf()).unwrap();

        metrics.set_service_start(GuestVMType::Upgrade, false);

        let content = std::fs::read_to_string(temp_file.path()).unwrap();
        assert!(
            content.contains("hostos_guestos_service_start{vm_type=\"upgrade\"} 0"),
            "Content: {content}"
        );
        assert!(
            !content.contains("hostos_guestos_hugepages_enabled"),
            "Content: {content}"
        );

        // Override metrics
        metrics.set_service_start(GuestVMType::Upgrade, true);
        metrics.set_hugepages_enabled(GuestVMType::Upgrade, false);

        let content = std::fs::read_to_string(temp_file.path()).unwrap();
        assert!(
            !content.contains("hostos_guestos_service_start{vm_type=\"upgrade\"} 0"),
            "Content: {content}"
        );
        assert!(
            content.contains("hostos_guestos_service_start{vm_type=\"upgrade\"} 1"),
            "Content: {content}"
        );
        assert!(
            content.contains("hostos_guestos_hugepages_enabled{vm_type=\"upgrade\"} 0"),
            "Content: {content}"
        );
    }

    #[test]
    fn test_sev_platform_status() {
        let temp_file = NamedTempFile::new().unwrap();
        let metrics = GuestVmMetrics::new(temp_file.path().to_path_buf()).unwrap();

        metrics.set_sev_platform_status(&mock_snp_platform_status());

        let content = std::fs::read_to_string(temp_file.path()).unwrap();
        for expected in [
            "hostos_sev_firmware_info{version=\"1.55.29\"} 1",
            "hostos_sev_tcb_svn{component=\"bootloader\",tcb=\"current\"} 3",
            "hostos_sev_tcb_svn{component=\"tee\",tcb=\"current\"} 0",
            "hostos_sev_tcb_svn{component=\"snp\",tcb=\"current\"} 24",
            "hostos_sev_tcb_svn{component=\"microcode\",tcb=\"current\"} 213",
            "hostos_sev_tcb_svn{component=\"snp\",tcb=\"reported\"} 23",
        ] {
            assert!(content.contains(expected), "Content: {content}");
        }
        // Milan has no FMC.
        assert!(!content.contains("fmc"), "Content: {content}");

        // A new firmware version replaces the old one.
        metrics.set_sev_platform_status(&SnpPlatformStatus {
            build_id: 30,
            ..mock_snp_platform_status()
        });

        let content = std::fs::read_to_string(temp_file.path()).unwrap();
        assert!(
            content.contains("version=\"1.55.30\""),
            "Content: {content}"
        );
        assert!(
            !content.contains("version=\"1.55.29\""),
            "Content: {content}"
        );
    }
}
