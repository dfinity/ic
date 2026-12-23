//! SEV-SNP host-side certificate management for IC-OS. Fetches the VCEK
//! (Versioned Chip Endorsement Key) from AMD's key distribution service,
//! caches it locally, and assembles the full certificate chain (VCEK + ASK + ARK)
//! needed for guest attestation verification.

use anyhow::{Context, Result, anyhow};
use der::pem::LineEnding;
use der::{Decode, Document};
use firmware::SevHostFirmware;
use reqwest::{Proxy, Response};
use sev::Generation;
use sev::firmware::host::Identifier;
pub use sev::firmware::host::{SnpPlatformStatus, TcbVersion};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tempfile::NamedTempFile;
use tracing::{error, info, warn};

mod firmware;
pub mod testing;

const SOCKS_PROXY: &str = "socks5://socks5.ic0.app:1080";

pub struct HostSevCertificateProvider {
    implementation: Option<HostSevCertificateProviderImpl>,
}

impl HostSevCertificateProvider {
    /// Creates a HostSevCertificateProvider using `certificate_cache_dir` as a cache.
    /// If `enable_trusted_execution_environment` is false, the provider won't return certificates.
    pub fn new(
        certificate_cache_dir: PathBuf,
        enable_trusted_execution_environment: bool,
    ) -> Result<Self> {
        if !enable_trusted_execution_environment {
            return Ok(Self::new_disabled());
        }

        #[cfg(not(target_os = "linux"))]
        anyhow::bail!("SEV is only supported on Linux");

        #[cfg(target_os = "linux")]
        Ok(Self {
            implementation: Some(HostSevCertificateProviderImpl {
                certificate_cache_dir,
                sev_host_firmware: Box::new(
                    sev::firmware::host::Firmware::open().context("Could not open SEV firmware")?,
                ),
                generation: Generation::identify_host_generation()
                    .context("Could not determine CPU generation")?,
            }),
        })
    }

    /// Creates a HostSevCertificateProvider that doesn't return certificates.
    pub fn new_disabled() -> Self {
        Self {
            implementation: None,
        }
    }

    /// Creates a HostSevCertificateProvider that uses the given `sev_host_firmware` for
    /// querying the platform status.
    pub fn new_for_test(
        certificate_cache_dir: PathBuf,
        sev_host_firmware: Box<dyn SevHostFirmware>,
        generation: Generation,
    ) -> Self {
        Self {
            implementation: Some(HostSevCertificateProviderImpl {
                certificate_cache_dir,
                sev_host_firmware,
                generation,
            }),
        }
    }

    /// Returns the Host's SEV certificate chain as a PEM-formatted string if SEV firmware is
    /// enabled or None if SEV is disabled.
    pub async fn load_certificate_chain_pem(&mut self) -> Result<Option<String>> {
        if let Some(implementation) = &mut self.implementation {
            Ok(Some(implementation.load_certificate_chain_pem().await?))
        } else {
            Ok(None)
        }
    }

    /// Returns the status of the Host's SEV-SNP platform, including the firmware version and the
    /// TCB versions, if SEV firmware is enabled or None if SEV is disabled.
    pub fn snp_platform_status(&mut self) -> Result<Option<SnpPlatformStatus>> {
        self.implementation
            .as_mut()
            .map(|implementation| implementation.snp_platform_status())
            .transpose()
    }
}

struct HostSevCertificateProviderImpl {
    certificate_cache_dir: PathBuf,
    sev_host_firmware: Box<dyn SevHostFirmware>,
    generation: Generation,
}

impl HostSevCertificateProviderImpl {
    pub async fn load_certificate_chain_pem(&mut self) -> Result<String> {
        let (ask, ark) = match self.generation {
            Generation::Milan => (
                sev::certs::snp::builtin::milan::ASK,
                sev::certs::snp::builtin::milan::ARK,
            ),
            Generation::Genoa => (
                sev::certs::snp::builtin::genoa::ASK,
                sev::certs::snp::builtin::genoa::ARK,
            ),
            Generation::Turin => (
                sev::certs::snp::builtin::turin::ASK,
                sev::certs::snp::builtin::turin::ARK,
            ),
            Generation::Venice => {
                anyhow::bail!("SEV-SNP certificate chain is not supported on Venice")
            }
        };

        let chain_pem = format!(
            "{}{}{}",
            self.load_vcek_pem().await?,
            std::str::from_utf8(ask).expect("ASK PEM is invalid UTF-8"),
            std::str::from_utf8(ark).expect("ARK PEM is invalid UTF-8"),
        );

        Ok(chain_pem)
    }

    async fn load_vcek_pem(&mut self) -> Result<String> {
        let vcek_der = self.load_vcek_der().await?;

        let vcek_pem = der::Document::from_der(&vcek_der)
            .context("Failed to parse VCEK")?
            .to_pem("CERTIFICATE", LineEnding::LF)
            .context("Failed to convert VCEK to PEM")?;

        Ok(vcek_pem)
    }

    fn snp_platform_status(&mut self) -> Result<SnpPlatformStatus> {
        self.sev_host_firmware
            .snp_platform_status()
            .context("Failed to get SNP platform status")
    }

    async fn load_vcek_der(&mut self) -> Result<Vec<u8>> {
        let status = self.snp_platform_status()?;
        let chip_id = self
            .sev_host_firmware
            .get_identifier()
            .context("Failed to get chip identifier")?;

        let cache_filename = Self::get_cache_filename(&chip_id, &status)?;
        let cache_path = self.certificate_cache_dir.join(&cache_filename);

        // Return VCEK from file cache if available.
        if cache_path.exists() {
            match fs::read(&cache_path).context("Failed to read cached VCEK") {
                Ok(vcek_der) => {
                    return Ok(vcek_der);
                }
                Err(err) => {
                    warn!("{err:?}");
                }
            }
        }

        let vcek_der = self
            .load_vcek_from_amd_key_server_with_retry(&chip_id, &status)
            .await?;

        if let Err(err) = self
            .save_to_cache(&cache_path, &vcek_der)
            .context("Failed to save VCEK to cache")
        {
            error!("{err:?}");
        }

        Ok(vcek_der)
    }

    fn save_to_cache(&self, cache_path: &Path, vcek_der: &[u8]) -> Result<()> {
        // Ensure cache directory exists
        fs::create_dir_all(&self.certificate_cache_dir)
            .context("Failed to create certificate cache directory")?;

        // Save to temp file and rename to prevent race conditions
        let temp_file = NamedTempFile::with_prefix_in("vcek", &self.certificate_cache_dir)
            .context("Failed to create temporary file")?;
        fs::write(&temp_file, vcek_der).context("Failed to write VCEK")?;
        temp_file
            .persist(cache_path)
            .context("Failed to rename temporary file")?;
        Ok(())
    }

    fn get_hw_id_string(chip_id: &Identifier) -> String {
        chip_id.0.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Returns the bootloader and microcode SVNs of the reported TCB. Both are present on
    /// Milan, Genoa and Turin.
    fn reported_bootloader_and_microcode(status: &SnpPlatformStatus) -> Result<(u8, u8)> {
        let reported_tcb = status.reported_tcb_version;
        let bootloader = reported_tcb
            .bootloader
            .context("Reported TCB has no bootloader SVN")?;
        let microcode = reported_tcb
            .microcode
            .context("Reported TCB has no microcode SVN")?;
        Ok((bootloader, microcode))
    }

    fn get_cache_filename(chip_id: &Identifier, status: &SnpPlatformStatus) -> Result<String> {
        let hw_id = Self::get_hw_id_string(chip_id);
        let reported_tcb = status.reported_tcb_version;
        let (bootloader, microcode) = Self::reported_bootloader_and_microcode(status)?;
        Ok(format!(
            "vcek_{}_bl{:02}_tee{:02}_snp{:02}_ucode{:02}.der",
            hw_id, bootloader, reported_tcb.tee, reported_tcb.snp, microcode
        ))
    }

    async fn load_vcek_from_amd_key_server_with_retry(
        &self,
        chip_id: &Identifier,
        status: &SnpPlatformStatus,
    ) -> Result<Vec<u8>> {
        const MAX_ATTEMPTS: usize = 5;
        for attempt in 1..=MAX_ATTEMPTS {
            info!("Fetching VCEK from AMD key server, attempt {attempt} / {MAX_ATTEMPTS}");
            let result = self
                .load_vcek_from_amd_key_server(chip_id, status)
                .await
                .context("Failed to fetch VCEK from AMD key server, will retry");
            if let Err(err) = result {
                error!("{err:?}");
                tokio::time::sleep(Duration::from_secs(2 * attempt as u64)).await;
            } else {
                return result;
            }
        }
        Err(anyhow!(
            "Failed to fetch VCEK from AMD key server after multiple attempts"
        ))
    }

    async fn load_vcek_from_amd_key_server(
        &self,
        chip_id: &Identifier,
        status: &SnpPlatformStatus,
    ) -> Result<Vec<u8>> {
        let url = Self::get_kds_url(chip_id, status, self.generation)?;

        let response = match Self::load_url(&url, false).await {
            Ok(response) => Ok(response),
            Err(err_no_proxy) => Self::load_url(&url, true).await.map_err(|err_proxy| {
                anyhow!(
                    "Could not connect \
                     Error without proxy: {err_no_proxy:?} \
                     Error with proxy: {err_proxy:?}"
                )
            }),
        };

        let vcek = response
            .with_context(|| format!("Could not fetch VCEK from {url}"))?
            .bytes()
            .await
            .context("Could not extract VCEK from response")?;

        // Verify VCEK DER before returning it.
        Document::from_der(&vcek).context("Failed to parse downloaded VCEK")?;

        Ok(vcek.to_vec())
    }

    async fn load_url(url: &str, with_proxy: bool) -> reqwest::Result<Response> {
        let mut builder = reqwest::Client::builder();
        if with_proxy {
            builder = builder.proxy(Proxy::all(SOCKS_PROXY)?);
        }
        builder
            .build()
            .expect("reqwest Builder failed")
            .get(url)
            .send()
            .await
    }

    fn get_kds_url(
        chip_id: &Identifier,
        status: &SnpPlatformStatus,
        generation: Generation,
    ) -> Result<String> {
        const KDS_CERT_SITE: &str = "https://kdsintf.amd.com";
        const KDS_VCEK: &str = "/vcek/v1";

        let hw_id = Self::get_hw_id_string(chip_id);
        let reported_tcb = status.reported_tcb_version;
        let (bootloader, microcode) = Self::reported_bootloader_and_microcode(status)?;
        Ok(format!(
            "{KDS_CERT_SITE}{KDS_VCEK}/{}/{hw_id}?blSPL={:02}&teeSPL={:02}&snpSPL={:02}&ucodeSPL={:02}",
            generation.titlecase(),
            bootloader,
            reported_tcb.tee,
            reported_tcb.snp,
            microcode,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firmware::MockSevHostFirmware;
    use crate::testing::{
        MOCK_AMD_KEY_SERVER_RESPONSE, MOCK_AMD_KEY_SERVER_URL, MOCK_CACHE_FILENAME,
        mock_host_sev_certificate_provider,
    };
    use sev::certs::snp::{Certificate, Chain, Verifiable, ca};
    use std::fs;
    use tempfile::TempDir;
    use testing::{mock_chip_id, mock_sev_host_firmware, mock_snp_platform_status};

    #[tokio::test]
    async fn test_helper_functions() {
        let chip_id = mock_chip_id();
        let status = mock_snp_platform_status();

        assert_eq!(
            HostSevCertificateProviderImpl::get_cache_filename(&chip_id, &status).unwrap(),
            MOCK_CACHE_FILENAME
        );

        assert_eq!(
            HostSevCertificateProviderImpl::get_kds_url(&chip_id, &status, Generation::Milan)
                .unwrap(),
            MOCK_AMD_KEY_SERVER_URL
        );
    }

    #[tokio::test]
    async fn test_certificate_chain_with_cache() {
        // Filenames on ext4 must be <= 255 bytes
        assert!(MOCK_CACHE_FILENAME.len() <= 255);

        let temp_dir = TempDir::new().unwrap();
        let cache_dir = temp_dir.path().to_path_buf();

        // If we actually tried to query the key server, it would fail because of the non-existing
        // chip id. However, we prepopulate the file cache to test that the file cache is used
        // when available.
        let non_existing_chip_id = Identifier(vec![0; 32]);

        let cache_filename = HostSevCertificateProviderImpl::get_cache_filename(
            &non_existing_chip_id,
            &mock_snp_platform_status(),
        )
        .unwrap();
        let cache_path = cache_dir.join(cache_filename);
        fs::create_dir_all(&cache_dir).unwrap();
        fs::write(
            cache_path,
            rcgen::generate_simple_self_signed([]).unwrap().cert.der(),
        )
        .unwrap();

        let mut firmware = MockSevHostFirmware::new();
        firmware
            .expect_snp_platform_status()
            .return_once(|| Ok(mock_snp_platform_status()));
        firmware
            .expect_get_identifier()
            .return_once(move || Ok(non_existing_chip_id));

        let mut provider = HostSevCertificateProvider::new_for_test(
            cache_dir,
            Box::new(firmware),
            Generation::Milan,
        );

        let chain_pem = provider
            .load_certificate_chain_pem()
            .await
            .expect("Failed to load certificate chain")
            .expect("No certificate chain");

        let cert_count = chain_pem.matches("-----BEGIN CERTIFICATE-----\n").count();
        assert_eq!(
            cert_count, 3,
            "Chain should contain exactly 3 certificates (VCEK, ASK, ARK)"
        );
    }

    #[test]
    fn test_snp_platform_status() {
        let (mut provider, _cache_dir) = mock_host_sev_certificate_provider().unwrap();
        assert_eq!(
            provider.snp_platform_status().unwrap(),
            Some(mock_snp_platform_status())
        );

        assert_eq!(
            HostSevCertificateProvider::new_disabled()
                .snp_platform_status()
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn test_firmware_error() {
        let temp_dir = TempDir::new().unwrap();
        let cache_dir = temp_dir.path().to_path_buf();

        let mut erroring_firmware = MockSevHostFirmware::new();
        erroring_firmware
            .expect_snp_platform_status()
            .return_once(|| Err(sev::error::UserApiError::Unknown));

        assert!(
            HostSevCertificateProvider::new_for_test(
                cache_dir,
                Box::new(erroring_firmware),
                Generation::Milan,
            )
            .load_certificate_chain_pem()
            .await
            .expect_err("Expected error")
            .to_string()
            .contains("Failed to get SNP platform status")
        );
    }

    #[tokio::test]
    async fn test_venice_is_rejected_before_firmware_access() {
        let temp_dir = TempDir::new().unwrap();
        let cache_dir = temp_dir.path().to_path_buf();

        // The mock has no expectations, so any firmware call panics. Without the firmware's chip
        // id and TCB, the provider can't query the AMD key server either.
        let firmware = MockSevHostFirmware::new();

        assert!(
            HostSevCertificateProvider::new_for_test(
                cache_dir,
                Box::new(firmware),
                Generation::Venice,
            )
            .load_certificate_chain_pem()
            .await
            .expect_err("Expected error")
            .to_string()
            .contains("SEV-SNP certificate chain is not supported on Venice")
        );
    }

    #[tokio::test]
    async fn test_invalid_cached_certificate() {
        let temp_dir = TempDir::new().unwrap();
        let cache_dir = temp_dir.path().to_path_buf();

        // Create invalid cache file
        let cache_filename = HostSevCertificateProviderImpl::get_cache_filename(
            &mock_chip_id(),
            &mock_snp_platform_status(),
        )
        .unwrap();
        let cache_path = cache_dir.join(cache_filename);
        fs::write(&cache_path, b"invalid der data").unwrap();

        assert!(
            HostSevCertificateProvider::new_for_test(
                cache_dir,
                Box::new(mock_sev_host_firmware()),
                Generation::Milan,
            )
            .load_certificate_chain_pem()
            .await
            .expect_err("Expected error")
            .to_string()
            .contains("Failed to parse VCEK")
        );
    }

    #[tokio::test]
    async fn test_load_from_amd_key_server() {
        let temp_dir = TempDir::new().unwrap();
        let cache_dir = temp_dir.path().to_path_buf();

        let mut provider = HostSevCertificateProvider::new_for_test(
            cache_dir.clone(),
            Box::new(mock_sev_host_firmware()),
            Generation::Milan,
        );

        // First call should fetch from AMD server and cache
        let chain_pem = provider
            .load_certificate_chain_pem()
            .await
            .expect("Could not load certificate chain")
            .expect("No certificate chain");

        assert_eq!(
            pem::parse_many(chain_pem)
                .expect("Parsing PEMs failed")
                .len(),
            3
        );

        // Verify cached data exists and is not empty
        let cached_data =
            fs::read(cache_dir.join(MOCK_CACHE_FILENAME)).expect("Could not read cached data");
        assert!(!cached_data.is_empty(), "Cached VCEK should not be empty");
    }

    /// Parses a certificate chain in the order `load_certificate_chain_pem` returns it: VCEK,
    /// ASK, ARK.
    fn parse_chain_pem(chain_pem: &str) -> Chain {
        let pems = pem::parse_many(chain_pem).expect("Parsing PEMs failed");
        let [vcek, ask, ark] = pems.as_slice() else {
            panic!(
                "Expected a VCEK, an ASK and an ARK, got {} PEMs",
                pems.len()
            );
        };
        let certificate =
            |pem: &pem::Pem| Certificate::from_der(pem.contents()).expect("Invalid certificate");
        Chain {
            ca: ca::Chain {
                ark: certificate(ark),
                ask: certificate(ask),
            },
            vek: certificate(vcek),
        }
    }

    // MOCK_AMD_KEY_SERVER_RESPONSE is a real VCEK from AMD's key server, so the chain built
    // from it passes the checks that attestation verification runs: the ARK is self-signed,
    // the ARK signs the ASK and the ASK signs the VCEK.
    #[tokio::test]
    async fn test_certificate_chain_with_real_vcek_verifies() {
        let (mut provider, _cache_dir) = mock_host_sev_certificate_provider().unwrap();

        let chain_pem = provider
            .load_certificate_chain_pem()
            .await
            .expect("Failed to load certificate chain")
            .expect("No certificate chain");

        parse_chain_pem(&chain_pem)
            .verify()
            .expect("The real VCEK should verify against the built-in Milan chain");
    }

    #[test]
    fn test_real_vcek_does_not_verify_with_wrong_signature_or_chain() {
        let vcek = Certificate::from_der(MOCK_AMD_KEY_SERVER_RESPONSE).unwrap();

        // The last byte of the DER encoding belongs to the ASK's signature over the VCEK.
        let mut tampered_der = MOCK_AMD_KEY_SERVER_RESPONSE.to_vec();
        *tampered_der.last_mut().unwrap() ^= 1;
        let tampered_vcek = Certificate::from_der(&tampered_der).unwrap();

        for (ca, vek, description) in [
            (
                ca::Chain::from(Generation::Milan),
                tampered_vcek,
                "tampered VCEK",
            ),
            (
                ca::Chain::from(Generation::Genoa),
                vcek,
                "VCEK under the Genoa chain",
            ),
        ] {
            assert!(
                Chain { ca, vek }.verify().is_err(),
                "Verification should fail for the {description}"
            );
        }
    }

    #[test]
    fn test_builtin_ask_ark_are_valid_utf8() {
        for cert in [
            // Milan
            sev::certs::snp::builtin::milan::ASK,
            sev::certs::snp::builtin::milan::ARK,
            // Genoa
            sev::certs::snp::builtin::genoa::ASK,
            sev::certs::snp::builtin::genoa::ARK,
            // Turin
            sev::certs::snp::builtin::turin::ASK,
            sev::certs::snp::builtin::turin::ARK,
        ] {
            std::str::from_utf8(cert).expect("Cert is not valid UTF-8");
        }
    }
}
