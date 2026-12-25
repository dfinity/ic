use std::{
    collections::BTreeMap,
    fs::{self, File},
    net::Ipv6Addr,
    path::{Path, PathBuf},
    str::FromStr,
    time::Duration,
};

use anyhow::{Context, Result, anyhow};
use ic_crypto_sha2::Sha256;
use ic_nns_constants::MIGRATION_CANISTER_ID;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use serde_json::json;
use slog::{Logger, debug, info, warn};

use ic_registry_local_registry::LocalRegistry;

use crate::driver::{
    constants::SSH_USERNAME,
    farm::{DnsRecord, DnsRecordType, HostFeature},
    ic::{AmountOfMemoryKiB, ImageSizeGiB, NrOfVCPUs, VmResourceOverrides},
    ic_gateway_vm::{HasIcGatewayVm, Playnet},
    log_events,
    nested::HasNestedVms,
    resource::DiskImage,
    test_env::{HasIcPrepDir, TestEnv, TestEnvAttribute},
    test_env_api::{
        CreateDnsRecords, HasTopologySnapshot, IcNodeContainer, IcNodeSnapshot, RetrieveIpv4Addr,
        SshSession, TopologySnapshot, scp_recv_from, try_scp_send_to,
    },
    test_setup::{GroupSetup, SystemTestBackend},
    universal_vm::{UniversalVm, UniversalVms},
};
use crate::util::block_on;

const PROMETHEUS_VM_NAME: &str = "prometheus";

/// The SHA-256 hash of the Prometheus VM disk image.
/// The latest hash can be retrieved by checking the latest successful test of the farm repo on the master branch:
/// https://github.com/dfinity-lab/farm/actions?query=branch%3Amaster+is%3Asuccess
/// Following through to the "Upload UVM images to S3" job and copying the <SHA256-HASH> from the line:
/// upload: ../../../../../nix/store/...-nixos-disk-image-out-refs-discarded/nixos.img.zst to s3://dfinity-download/farm/prometheus-vm/<SHA256-HASH>/x86_64-linux/prometheus-vm.img.zst
const DEFAULT_PROMETHEUS_VM_IMG_SHA256: &str =
    "fde6f2a624bdbf7e40fc47a5cadb96a7d007364744bd6fe6e322d142912d584e";

fn get_default_prometheus_vm_img_url() -> String {
    format!(
        "http://download.proxy-global.dfinity.network:8080/farm/prometheus-vm/{DEFAULT_PROMETHEUS_VM_IMG_SHA256}/x86_64-linux/prometheus-vm.img.zst"
    )
}

const PROMETHEUS_DATA_DIR_TARBALL: &str = "prometheus-data-dir.tar.zst";

const PROMETHEUS_CONFIG_DIR_NAME: &str = "prometheus";

/// The directory, next to `prometheus.yml`, holding the Prometheus rule files.
const PROMETHEUS_RULES_DIR_NAME: &str = "rules";

const PROMETHEUS_SCRAPING_TARGETS_DIR: &str = "/etc/prometheus";

const REPLICA_METRICS_PORT: u16 = 9090;
const ORCHESTRATOR_METRICS_PORT: u16 = 9091;
const NODE_EXPORTER_METRICS_PORT: u16 = 9100;
const IC_BOUNDARY_METRICS_PORT: u16 = 9324;
const IC_GATEWAY_METRICS_PORT: u16 = 9325;

const PROMETHEUS_DOMAIN_NAME: &str = "prometheus";
const GRAFANA_DOMAIN_NAME: &str = "grafana";

// Be mindful when modifying this constant, as the event can be consumed by other parties.
const PROMETHEUS_VM_CREATED_EVENT_NAME: &str = "prometheus_vm_created_event";
const GRAFANA_INSTANCE_CREATED_EVENT_NAME: &str = "grafana_instance_created_event";
const IC_PROGRESS_CLOCK_CREATED_EVENT_NAME: &str = "ic_progress_clock_created_event";

const REPLICA_PROMETHEUS_TARGET: &str = "replica.json";
const ORCHESTRATOR_PROMETHEUS_TARGET: &str = "orchestrator.json";
const NODE_EXPORTER_PROMETHEUS_TARGET: &str = "node_exporter.json";
const LEDGER_CANISTER_PROMETHEUS_TARGET: &str = "ledger_canister.json";
const BITCOIN_MAINNET_CANISTER_PROMETHEUS_TARGET: &str = "bitcoin_mainnet_canister.json";
const BITCOIN_TESTNET_CANISTER_PROMETHEUS_TARGET: &str = "bitcoin_testnet_canister.json";
const BITCOIN_WATCHDOG_MAINNET_CANISTER_PROMETHEUS_TARGET: &str =
    "bitcoin_watchdog_mainnet_canister.json";
const BITCOIN_WATCHDOG_TESTNET_CANISTER_PROMETHEUS_TARGET: &str =
    "bitcoin_watchdog_testnet_canister.json";
const DOGECOIN_MAINNET_CANISTER_PROMETHEUS_TARGET: &str = "dogecoin_mainnet_canister.json";
const DOGECOIN_TESTNET_CANISTER_PROMETHEUS_TARGET: &str = "dogecoin_testnet_canister.json";
const MIGRATION_CANISTER_PROMETHEUS_TARGET: &str = "migration_canister.json";
const IC_GATEWAY_PROMETHEUS_TARGET: &str = "ic_gateways.json";
const IC_BOUNDARY_PROMETHEUS_TARGET: &str = "ic_boundary.json";
const NESTED_HOSTS_PROMETHEUS_TARGET: &str = "nested_hosts.json";
const GRAFANA_DASHBOARDS: &str = "grafana_dashboards";

pub struct PrometheusVm {
    universal_vm: UniversalVm,
    scrape_interval: Duration,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PrometheusUrls {
    pub prometheus_url: String,
    pub grafana_url: String,
}

impl TestEnvAttribute for PrometheusUrls {
    fn attribute_name() -> String {
        String::from("prometheus_urls")
    }
}

/// Stores a hash of the Prometheus scraping target JSON files
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PrometheusConfigHash {
    hash: String,
}

impl TestEnvAttribute for PrometheusConfigHash {
    fn attribute_name() -> String {
        "prometheus_config_hash".to_string()
    }
}

impl PrometheusVm {
    pub fn new(env: &TestEnv) -> Self {
        let disk_image = match SystemTestBackend::read_attribute(env) {
            SystemTestBackend::Farm => DiskImage::Url {
                ic_os_image: false,
                url: Url::parse(&get_default_prometheus_vm_img_url()).expect("should not fail!"),
                sha256: String::from(DEFAULT_PROMETHEUS_VM_IMG_SHA256),
            },
            SystemTestBackend::Local => {
                let var = "ENV_DEPS__PROMETHEUS_VM_DISK_IMG_PATH";
                DiskImage::Local {
                    path: PathBuf::from(
                        std::env::var(var)
                            .unwrap_or_else(|_| panic!("Failed to read '{var}' for Local backend")),
                    ),
                }
            }
        };
        PrometheusVm {
            universal_vm: UniversalVm::new(PROMETHEUS_VM_NAME.to_string())
                .with_primary_image(disk_image)
                .with_resource_overrides(VmResourceOverrides {
                    vcpus: Some(NrOfVCPUs::new(2)),
                    memory_kibibytes: Some(AmountOfMemoryKiB::new(16780000)), // 16GiB
                    boot_image_minimal_size_gibibytes: Some(ImageSizeGiB::new(100)),
                })
                .enable_ipv4(),
            scrape_interval: Duration::from_secs(10),
        }
    }

    pub fn with_scrape_interval(mut self, scrape_interval: Duration) -> Self {
        self.scrape_interval = scrape_interval;
        self
    }

    pub fn with_resource_overrides(mut self, vm_resource_overrides: VmResourceOverrides) -> Self {
        self.universal_vm = self
            .universal_vm
            .with_resource_overrides(vm_resource_overrides);
        self
    }

    pub fn with_required_host_features(mut self, required_host_features: Vec<HostFeature>) -> Self {
        self.universal_vm = self
            .universal_vm
            .with_required_host_features(required_host_features);
        self
    }

    pub fn disable_ipv4(mut self) -> Self {
        self.universal_vm.has_ipv4 = false;
        self
    }

    /// Expects the layout of directory to be like:
    /// ```
    /// root
    /// ├── folder1
    /// │   ├── kustomization.yaml
    /// │   ├── dashboard1.json
    /// │   └── dashboard2.json
    /// ├── folder2
    /// │   ├── dashboard3.json
    /// │   ├── dashboard4.json
    /// │   ├── kustomization.yaml
    /// ...
    /// ```
    ///
    /// This process automatically discovers all `*.json` files, which are interpreted as Grafana dashboards. It then copies these files to a destination, where they will be sent to the Prometheus VM for use with the testnets. The expected name of the dashboards directory is determined by reading the `commonAnnotations.k8s-sidecar-target-directory` path from the `kustomize.yaml` file. This value specifies the location where the dashboards should be placed so that the links don't get broken.
    fn transform_dashboards_root_dir(logger: Logger, destination: &Path) -> Result<()> {
        let dashboards_root = PathBuf::from_str(
            &std::env::var("IC_DASHBOARDS_DIR")
                .context("Failed to load `IC_DASHBOARDS_DIR` env variable")?,
        )
        .context("Failed to create PathBuf from the content of `IC_DASHBOARDS_DIR` env variable")?;

        for directory in dashboards_root.read_dir().map_err(|e| {
            anyhow::anyhow!(
                "Failed to read contents of `{}`: {:?}",
                dashboards_root.display(),
                e
            )
        })? {
            let entry = directory?;
            if !entry.path().is_dir() {
                continue;
            }

            let maybe_kustomization = entry
                .path()
                .read_dir()?
                .filter_map(|f| f.ok())
                .find(|f| f.file_name().eq("kustomization.yaml"));

            let dashboard_dir = match maybe_kustomization {
                Some(file) => {
                    kustomization_target_directory(&std::fs::read_to_string(file.path()).unwrap())?
                }
                None => entry.file_name().to_string_lossy().to_string(),
            };
            let dashboard_dir = destination.join(dashboard_dir);

            std::fs::create_dir_all(&dashboard_dir)?;
            info!(
                logger,
                "Created dir for dashboards: {}",
                dashboard_dir.display()
            );

            for maybe_file in entry.path().read_dir()? {
                let file = maybe_file?;

                if !file.path().is_file() && file.path().extension().is_none() {
                    continue;
                }

                // Safe because of previous check
                let path = file.path();
                let extension = path.extension().unwrap();

                // Dashboards are json files
                if extension != "json" {
                    continue;
                }

                let file_name = file.file_name();
                let file_name = file_name.as_os_str().to_str().unwrap();

                let destination_path = dashboard_dir.join(file_name);

                std::fs::copy(file.path(), destination_path)?;
                info!(logger, "Copying `{}` dashboard...", file_name);
            }
        }

        Ok(())
    }

    pub fn start(&self, env: &TestEnv) -> Result<()> {
        // Create a config directory containing the prometheus.yml configuration file.
        let vm_name = &self.universal_vm.name;
        let log = env.logger();
        let config_dir = env
            .single_activate_script_config_dir(
                vm_name,
                &format!(
                    r#"#!/bin/sh
mkdir -p -m 755 {PROMETHEUS_SCRAPING_TARGETS_DIR}
for name in replica orchestrator node_exporter; do
  echo '[]' > "{PROMETHEUS_SCRAPING_TARGETS_DIR}/$name.json"
done
mkdir -p /config/grafana/dashboards
chown -R {SSH_USERNAME}:users {PROMETHEUS_SCRAPING_TARGETS_DIR}
"#
                ),
            )
            .unwrap();

        let grafana_dashboards_dst = config_dir.join("grafana").join("dashboards");
        std::fs::create_dir_all(&grafana_dashboards_dst).unwrap();
        let grafana_dashboards_src = env.get_path(GRAFANA_DASHBOARDS);
        match Self::transform_dashboards_root_dir(log.clone(), &grafana_dashboards_src) {
            Err(e) => {
                warn!(
                    log,
                    "Failed to sync k8s dashboards to grafana. Error: {e:#}"
                )
            }
            _ => {
                debug!(
                    log,
                    "Copying Grafana dashboards from {grafana_dashboards_src:?} to {grafana_dashboards_dst:?} ..."
                );
                TestEnv::shell_copy_with_deref(grafana_dashboards_src, grafana_dashboards_dst)
                    .unwrap();
            }
        }

        let rules_dst = config_dir
            .join(PROMETHEUS_CONFIG_DIR_NAME)
            .join(PROMETHEUS_RULES_DIR_NAME);
        let has_rules = write_prometheus_rule_files(&log, &rules_dst).unwrap_or_else(|e| {
            warn!(log, "Failed to sync k8s Prometheus rules. Error: {e:#}");
            false
        });

        write_prometheus_config_dir(config_dir.clone(), self.scrape_interval, has_rules).unwrap();

        self.universal_vm
            .clone()
            .with_config_dir(config_dir)
            .start(env)?;

        let p8s_urls = match SystemTestBackend::read_attribute(env) {
            SystemTestBackend::Farm => {
                // Log the Prometheus URL so users can browse to it while the test is running.
                let deployed_prometheus_vm = env.get_deployed_universal_vm(vm_name).unwrap();
                let prometheus_vm = deployed_prometheus_vm.get_vm().unwrap();
                let ipv6 = prometheus_vm.ipv6.to_string();
                let suffix = env.create_dns_records(vec![
                    DnsRecord {
                        name: PROMETHEUS_DOMAIN_NAME.to_string(),
                        record_type: DnsRecordType::AAAA,
                        records: vec![ipv6.clone()],
                    },
                    DnsRecord {
                        name: GRAFANA_DOMAIN_NAME.to_string(),
                        record_type: DnsRecordType::AAAA,
                        records: vec![ipv6],
                    },
                ]);
                if self.universal_vm.has_ipv4 {
                    let ipv4 = deployed_prometheus_vm.block_on_ipv4()?.to_string();
                    env.create_dns_records(vec![
                        DnsRecord {
                            name: PROMETHEUS_DOMAIN_NAME.to_string(),
                            record_type: DnsRecordType::A,
                            records: vec![ipv4.clone()],
                        },
                        DnsRecord {
                            name: GRAFANA_DOMAIN_NAME.to_string(),
                            record_type: DnsRecordType::A,
                            records: vec![ipv4],
                        },
                    ]);
                }
                let prometheus_url = format!("http://{PROMETHEUS_DOMAIN_NAME}.{suffix}");
                let grafana_url = format!("http://{GRAFANA_DOMAIN_NAME}.{suffix}");
                let p8s_urls = PrometheusUrls {
                    prometheus_url: prometheus_url.clone(),
                    grafana_url: grafana_url.clone(),
                };
                p8s_urls.write_attribute(env);
                p8s_urls
            }
            SystemTestBackend::Local => {
                // No playnet DNS on Local; expose Prometheus/Grafana via raw
                // IPv6 inside the local backend's network.
                // TODO: this won't actually work since the nginx on the PrometheusVm is configured using virtualHosts.
                let deployed_prometheus_vm = env.get_deployed_universal_vm(vm_name).unwrap();
                let prometheus_vm = deployed_prometheus_vm.get_vm().unwrap();
                let ipv6 = prometheus_vm.ipv6.to_string();
                let prometheus_url = format!("http://[{ipv6}]:9090");
                let grafana_url = format!("http://[{ipv6}]:3000");
                let p8s_urls = PrometheusUrls {
                    prometheus_url,
                    grafana_url,
                };
                p8s_urls.write_attribute(env);
                p8s_urls
            }
        };
        let prometheus_message = format!("Prometheus Web UI at {}", p8s_urls.prometheus_url);
        let grafana_message = format!("Grafana at {}", p8s_urls.grafana_url);
        let ic_progress_clock_message = format!(
            "IC Progress Clock at {}/d/ic-progress-clock/ic-progress-clock?refresh=10s&from=now-5m&to=now",
            p8s_urls.grafana_url
        );
        emit_event(&log, &prometheus_message, PROMETHEUS_VM_CREATED_EVENT_NAME);
        emit_event(&log, &grafana_message, GRAFANA_INSTANCE_CREATED_EVENT_NAME);
        emit_event(
            &log,
            &ic_progress_clock_message,
            IC_PROGRESS_CLOCK_CREATED_EVENT_NAME,
        );
        Ok(())
    }
}

/// Parses a YAML document of the k8s repository.
fn parse_k8s_yaml(yaml: &str) -> Result<serde_json::Value> {
    let options = serde_saphyr::options! {
        // Read words such as `yes` and `on`, and numbers with leading zeros,
        // underscores or an uppercase radix prefix, such as `0123`, `1_000` and
        // `0X1F`, as strings.
        strict_booleans: true,
        leading_zero_numbers_as_strings: true,
        allow_numeric_underscores: false,
        lowercase_radix_prefixes_only: true,
        // Accept null keys and non-finite numbers, such as `.inf`.
        null_as_string: true,
        non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::PassThrough,
    };
    Ok(serde_saphyr::from_str_with_options(yaml, options)?)
}

/// Returns the `commonAnnotations.k8s-sidecar-target-directory` value of a
/// `kustomization.yaml` file.
fn kustomization_target_directory(kustomization: &str) -> Result<String> {
    Ok(parse_k8s_yaml(kustomization)?
        .get("commonAnnotations")
        .ok_or(anyhow::anyhow!(
            "Unexpected yaml schema for kustomization.yaml"
        ))?
        .get("k8s-sidecar-target-directory")
        .ok_or(anyhow::anyhow!(
            "Unexpected yaml schema for kustomization.yaml"
        ))?
        .as_str()
        .ok_or(anyhow::anyhow!("Expected string for the name of directory"))?
        .to_string())
}

/// Converts a `PrometheusRule` resource of the Prometheus Operator, such as
/// the ones in `bases/apps/ic-metrics-configs/rules` of the k8s repository,
/// into the contents of a Prometheus rule file. Returns `None` for a resource
/// of another kind.
fn prometheus_rule_file(resource: &str) -> Result<Option<serde_json::Value>> {
    let resource = parse_k8s_yaml(resource)?;
    if resource.get("kind").and_then(|kind| kind.as_str()) != Some("PrometheusRule") {
        return Ok(None);
    }
    let groups = resource
        .get("spec")
        .and_then(|spec| spec.get("groups"))
        .filter(|groups| groups.is_array())
        .ok_or(anyhow!("PrometheusRule without a `spec.groups` list"))?;
    Ok(Some(json!({ "groups": groups })))
}

/// Returns the name of the Prometheus rule file holding the rules of the k8s
/// resource file `file`, or `None` if `file` is not a YAML file. The name keeps
/// the extension of `file` so that `rules.yaml` and `rules.yml` get distinct
/// rule files.
fn prometheus_rule_file_name(file: &Path) -> Option<String> {
    let name = file.file_name()?.to_str()?;
    matches!(file.extension()?.to_str()?, "yaml" | "yml").then(|| format!("{name}.json"))
}

/// Writes a Prometheus rule file to `destination` for each `PrometheusRule`
/// resource in the `*.yaml` and `*.yml` files of the directory named by the
/// `IC_PROMETHEUS_RULES_DIR` env variable, if set, so that the recording rules
/// the k8s dashboards query are available. Skips, with a warning, a file that
/// cannot be converted. Returns whether it wrote any rule file.
fn write_prometheus_rule_files(log: &Logger, destination: &Path) -> Result<bool> {
    let Ok(rules_dir) = std::env::var("IC_PROMETHEUS_RULES_DIR") else {
        return Ok(false);
    };
    let mut files: Vec<PathBuf> = fs::read_dir(&rules_dir)
        .with_context(|| format!("Failed to read contents of `{rules_dir}`"))?
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<std::io::Result<_>>()?;
    files.sort();
    let mut has_rules = false;
    for file in files {
        let Some(rule_file_name) = prometheus_rule_file_name(&file) else {
            continue;
        };
        let rule_file = fs::read_to_string(&file)
            .map_err(anyhow::Error::from)
            .and_then(|resource| prometheus_rule_file(&resource));
        match rule_file {
            Ok(Some(rule_file)) => {
                fs::create_dir_all(destination)?;
                serde_json::to_writer(File::create(destination.join(rule_file_name))?, &rule_file)?;
                info!(log, "Copying `{}` Prometheus rules...", file.display());
                has_rules = true;
            }
            Ok(None) => {}
            Err(e) => warn!(
                log,
                "Skipping Prometheus rules `{}`. Error: {e:#}",
                file.display()
            ),
        }
    }
    Ok(has_rules)
}

/// The Prometheus trait allows starting a Prometheus VM,
/// configuring its scraping targets based on the latest IC topology
/// and finally downloading its data directory.
pub trait HasPrometheus {
    /// Retrieves a topology snapshot, converts it into p8s scraping target
    /// JSON files and scps them to the prometheus VM.
    fn sync_with_prometheus(&self) -> Result<()>;

    /// Downloads prometheus' data directory to the test artifacts
    /// such that we can run a local p8s on that later.
    ///
    /// Returns `true` if the data directory was downloaded and `false` if no
    /// `PrometheusVm` has been setup. Returning early in the latter case allows
    /// this function to be used in a finalizer where no prometheus server has
    /// been setup.
    fn download_prometheus_data_dir_if_exists(&self) -> bool;
}

impl HasPrometheus for TestEnv {
    fn sync_with_prometheus(&self) -> Result<()> {
        let vm_name = PROMETHEUS_VM_NAME.to_string();
        // Write the scraping target JSON files to the local prometheus config directory.
        let prometheus_config_dir = self.get_universal_vm_config_dir(&vm_name);
        let group_name = GroupSetup::read_attribute(self).infra_group_name;

        let playnet_domain = if Playnet::attribute_exists(self) {
            Some(Playnet::read_attribute(self).playnet_cert.playnet)
        } else {
            None
        };

        // Sync the local registry store with the NNS before picking up the topology
        let prep_dir = self
            .prep_dir("")
            .ok_or_else(|| anyhow!("No no-name Internet Computer"))?;
        let local_store_path = prep_dir.registry_local_store_path();
        match LocalRegistry::new(local_store_path, Duration::from_secs(5)) {
            Ok(local_registry) => {
                if let Err(e) = block_on(local_registry.sync_with_nns()) {
                    warn!(
                        self.logger(),
                        "Failed to sync local registry with NNS: {e:?}. Using cached topology."
                    );
                }
            }
            Err(e) => {
                warn!(
                    self.logger(),
                    "Failed to create local registry for NNS sync: {e:?}. Using cached topology."
                );
            }
        }

        let topology_snapshot = self.safe_topology_snapshot()?;

        sync_prometheus_config_dir(
            prometheus_config_dir.clone(),
            group_name.clone(),
            topology_snapshot,
            &playnet_domain,
        )?;
        sync_prometheus_config_dir_with_ic_gateways(
            self,
            prometheus_config_dir.clone(),
            group_name.clone(),
        )?;
        sync_prometheus_config_dir_with_nested_hosts(
            self,
            prometheus_config_dir.clone(),
            group_name,
        )?;

        let mut target_json_files = vec![
            REPLICA_PROMETHEUS_TARGET,
            ORCHESTRATOR_PROMETHEUS_TARGET,
            NODE_EXPORTER_PROMETHEUS_TARGET,
            IC_BOUNDARY_PROMETHEUS_TARGET,
            IC_GATEWAY_PROMETHEUS_TARGET,
            NESTED_HOSTS_PROMETHEUS_TARGET,
        ];
        if playnet_domain.is_some() {
            target_json_files.push(LEDGER_CANISTER_PROMETHEUS_TARGET);
            target_json_files.push(BITCOIN_MAINNET_CANISTER_PROMETHEUS_TARGET);
            target_json_files.push(BITCOIN_TESTNET_CANISTER_PROMETHEUS_TARGET);
            target_json_files.push(BITCOIN_WATCHDOG_MAINNET_CANISTER_PROMETHEUS_TARGET);
            target_json_files.push(BITCOIN_WATCHDOG_TESTNET_CANISTER_PROMETHEUS_TARGET);
            target_json_files.push(DOGECOIN_MAINNET_CANISTER_PROMETHEUS_TARGET);
            target_json_files.push(DOGECOIN_TESTNET_CANISTER_PROMETHEUS_TARGET);
            target_json_files.push(MIGRATION_CANISTER_PROMETHEUS_TARGET);
        }

        // Hash the contents of the scraping target JSON files and exit early if nothing changed compared to the last time we synced.
        let mut hasher = Sha256::new();
        for file_name in &target_json_files {
            let file_path = prometheus_config_dir.join(file_name);
            let mut file = File::open(file_path)?;
            std::io::copy(&mut file, &mut hasher)?;
        }
        let new_hash = hex::encode(hasher.finish());
        let opt_stored_hash = PrometheusConfigHash::try_read_attribute(self);
        if let Ok(stored_hash) = opt_stored_hash
            && stored_hash.hash == new_hash
        {
            info!(
                self.logger(),
                "No changes in Prometheus scraping targets detected, skipping sync."
            );
            return Ok(());
        }

        // scp the scraping target JSON files to prometheus VM.
        let deployed_prometheus_vm = self.get_deployed_universal_vm(&vm_name)?;
        let session = deployed_prometheus_vm.block_on_ssh_session()?;
        for file in &target_json_files {
            let from = prometheus_config_dir.join(file);
            let to = Path::new(PROMETHEUS_SCRAPING_TARGETS_DIR).join(file);
            try_scp_send_to(self.logger(), &session, &from, &to, 0o644)?;
        }
        PrometheusConfigHash { hash: new_hash }.write_attribute(self);
        Ok(())
    }

    fn download_prometheus_data_dir_if_exists(&self) -> bool {
        // Return early without failing if no prometheus VM has been deployed.
        // This allows this function to be called unconditionally when finalizing.
        let vm_name = String::from(PROMETHEUS_VM_NAME);
        let deployed_prometheus_vm = match self.get_deployed_universal_vm(&vm_name) {
            Err(_) => return false,
            Ok(deployed_prometheus_vm) => deployed_prometheus_vm,
        };

        // Log what we're about to do.
        let log = self.logger();
        let tarball = PathBuf::from(PROMETHEUS_DATA_DIR_TARBALL);
        let prometheus_vm_dir = self.get_deployed_universal_vm_dir(&vm_name);
        let destination = prometheus_vm_dir.join(tarball.clone());
        info!(
            log,
            "Downloading prometheus data directory to {destination:?} ..."
        );

        // First create a tarball of the p8s data directory.
        let tarball_full_path = PathBuf::from("/home").join(SSH_USERNAME).join(tarball);
        // Note that p8s is configured with --enable-feature=memory-snapshot-on-shutdown.
        // This causes p8s to snapshot its memory to its data directory on shutdown.
        // This means we can remove most of the contents of the wal directory
        // from the tarball saving significant space.
        let create_tarball_script = &format!(
            r#"
set -e
# Stop p8s so we can create a clean tarball of its data directory without concurrent writes going on:
sudo systemctl stop prometheus.service
sudo tar -cf "{tarball_full_path:?}" \
    --sparse \
    --use-compress-program="zstd --threads=0 -10" \
    -C /var/lib/prometheus .
# Start p8s again because users might still want to use it if they started their test with --keepalive:
sudo systemctl start prometheus.service
    "#,
        );
        let session = deployed_prometheus_vm
            .block_on_ssh_session()
            .expect("Failed to setup SSH session to {vm_name}");
        deployed_prometheus_vm
            .block_on_bash_script_from_session(&session, create_tarball_script)
            .expect("Failed to create tarball of prometheus data directory");

        // scp the tarball to the local test environment.
        scp_recv_from(log, &session, &tarball_full_path, &destination);
        true
    }
}

#[derive(Serialize)]
struct PrometheusStaticConfig {
    targets: Vec<String>,
    // A BTreeMap is used to ensure a deterministic key ordering in JSON output.
    labels: BTreeMap<String, String>,
}

fn write_prometheus_config_dir(
    config_dir: PathBuf,
    scrape_interval: Duration,
    has_rules: bool,
) -> Result<()> {
    let prometheus_config_dir = config_dir.join(PROMETHEUS_CONFIG_DIR_NAME);
    fs::create_dir_all(prometheus_config_dir.clone())?;

    let ic_boundary_scraping_targets_path =
        Path::new(PROMETHEUS_SCRAPING_TARGETS_DIR).join(IC_BOUNDARY_PROMETHEUS_TARGET);
    let ic_gateways_scraping_targets_path =
        Path::new(PROMETHEUS_SCRAPING_TARGETS_DIR).join(IC_GATEWAY_PROMETHEUS_TARGET);
    let nested_hosts_scraping_targets_path =
        Path::new(PROMETHEUS_SCRAPING_TARGETS_DIR).join(NESTED_HOSTS_PROMETHEUS_TARGET);
    let replica_scraping_targets_path =
        Path::new(PROMETHEUS_SCRAPING_TARGETS_DIR).join(REPLICA_PROMETHEUS_TARGET);
    let orchestrator_scraping_targets_path =
        Path::new(PROMETHEUS_SCRAPING_TARGETS_DIR).join(ORCHESTRATOR_PROMETHEUS_TARGET);
    let node_exporter_scraping_targets_path =
        Path::new(PROMETHEUS_SCRAPING_TARGETS_DIR).join(NODE_EXPORTER_PROMETHEUS_TARGET);
    let ledger_canister_scraping_target_path =
        Path::new(PROMETHEUS_SCRAPING_TARGETS_DIR).join(LEDGER_CANISTER_PROMETHEUS_TARGET);
    let bitcoin_mainnet_canister_scraping_target_path =
        Path::new(PROMETHEUS_SCRAPING_TARGETS_DIR).join(BITCOIN_MAINNET_CANISTER_PROMETHEUS_TARGET);
    let bitcoin_testnet_canister_scraping_target_path =
        Path::new(PROMETHEUS_SCRAPING_TARGETS_DIR).join(BITCOIN_TESTNET_CANISTER_PROMETHEUS_TARGET);
    let bitcoin_watchdog_mainnet_canister_scraping_target_path =
        Path::new(PROMETHEUS_SCRAPING_TARGETS_DIR)
            .join(BITCOIN_WATCHDOG_MAINNET_CANISTER_PROMETHEUS_TARGET);
    let bitcoin_watchdog_testnet_canister_scraping_target_path =
        Path::new(PROMETHEUS_SCRAPING_TARGETS_DIR)
            .join(BITCOIN_WATCHDOG_TESTNET_CANISTER_PROMETHEUS_TARGET);
    let dogecoin_mainnet_canister_scraping_target_path = Path::new(PROMETHEUS_SCRAPING_TARGETS_DIR)
        .join(DOGECOIN_MAINNET_CANISTER_PROMETHEUS_TARGET);
    let dogecoin_testnet_canister_scraping_target_path = Path::new(PROMETHEUS_SCRAPING_TARGETS_DIR)
        .join(DOGECOIN_TESTNET_CANISTER_PROMETHEUS_TARGET);
    let migration_canister_scraping_target_path =
        Path::new(PROMETHEUS_SCRAPING_TARGETS_DIR).join(MIGRATION_CANISTER_PROMETHEUS_TARGET);
    let scrape_interval_str: String = format!("{}s", scrape_interval.as_secs());
    let mut prometheus_config = json!({
        "global": {"scrape_interval": scrape_interval_str},
        "scrape_configs": [
            {
                "job_name": "ic_gateways",
                "fallback_scrape_protocol": "PrometheusText0.0.4",
                "file_sd_configs": [{"files": [ic_gateways_scraping_targets_path]}],
            },
            {
                "job_name": "nested_hosts",
                "fallback_scrape_protocol": "PrometheusText0.0.4",
                "file_sd_configs": [{"files": [nested_hosts_scraping_targets_path]}],
                "scheme": "https",
                "tls_config": {"insecure_skip_verify": true},
            },
            {
                "job_name": "ic_boundary",
                "fallback_scrape_protocol": "PrometheusText0.0.4",
                "file_sd_configs": [{"files": [ic_boundary_scraping_targets_path]}],
            },
            {
                "job_name": "replica",
                "fallback_scrape_protocol": "PrometheusText0.0.4",
                "file_sd_configs": [{"files": [replica_scraping_targets_path]}]
            },
            {
                "job_name": "orchestrator",
                "fallback_scrape_protocol": "PrometheusText0.0.4",
                "file_sd_configs": [{"files": [orchestrator_scraping_targets_path]}]
            },
            {
                "job_name": "node_exporter",
                "fallback_scrape_protocol": "PrometheusText0.0.4",
                "file_sd_configs": [{"files": [node_exporter_scraping_targets_path]}],
                "scheme": "https",
                "tls_config": {"insecure_skip_verify": true},
            },
            {
                "job_name": "ledger-canister",
                "fallback_scrape_protocol": "PrometheusText0.0.4",
                "honor_timestamps": true,
                "metrics_path": "/metrics",
                "scheme": "https",
                "follow_redirects": true,
                "enable_http2": true,
                "file_sd_configs": [{"files": [ledger_canister_scraping_target_path]}],
            },
            {
                "job_name": "bitcoin-mainnet-canister",
                "fallback_scrape_protocol": "PrometheusText0.0.4",
                "honor_timestamps": true,
                "metrics_path": "/metrics",
                "scheme": "https",
                "follow_redirects": true,
                "enable_http2": true,
                "file_sd_configs": [{"files": [bitcoin_mainnet_canister_scraping_target_path]}],
            },
            {
                "job_name": "bitcoin-testnet-canister",
                "fallback_scrape_protocol": "PrometheusText0.0.4",
                "honor_timestamps": true,
                "metrics_path": "/metrics",
                "scheme": "https",
                "follow_redirects": true,
                "enable_http2": true,
                "file_sd_configs": [{"files": [bitcoin_testnet_canister_scraping_target_path]}],
            },
            {
                "job_name": "bitcoin-watchdog-mainnet-canister",
                "fallback_scrape_protocol": "PrometheusText0.0.4",
                "honor_timestamps": true,
                "metrics_path": "/metrics",
                "scheme": "https",
                "follow_redirects": true,
                "enable_http2": true,
                "file_sd_configs": [{"files": [bitcoin_watchdog_mainnet_canister_scraping_target_path]}],
            },
            {
                "job_name": "bitcoin-watchdog-testnet-canister",
                "fallback_scrape_protocol": "PrometheusText0.0.4",
                "honor_timestamps": true,
                "metrics_path": "/metrics",
                "scheme": "https",
                "follow_redirects": true,
                "enable_http2": true,
                "file_sd_configs": [{"files": [bitcoin_watchdog_testnet_canister_scraping_target_path]}],
            },
            {
                "job_name": "dogecoin-mainnet-canister",
                "fallback_scrape_protocol": "PrometheusText0.0.4",
                "honor_timestamps": true,
                "metrics_path": "/metrics",
                "scheme": "https",
                "follow_redirects": true,
                "enable_http2": true,
                "file_sd_configs": [{"files": [dogecoin_mainnet_canister_scraping_target_path]}],
            },
            {
                "job_name": "dogecoin-testnet-canister",
                "fallback_scrape_protocol": "PrometheusText0.0.4",
                "honor_timestamps": true,
                "metrics_path": "/metrics",
                "scheme": "https",
                "follow_redirects": true,
                "enable_http2": true,
                "file_sd_configs": [{"files": [dogecoin_testnet_canister_scraping_target_path]}],
            },
            {
                "job_name": "migration-canister",
                "fallback_scrape_protocol": "PrometheusText0.0.4",
                "honor_timestamps": true,
                "metrics_path": "/metrics",
                "scheme": "https",
                "follow_redirects": true,
                "enable_http2": true,
                "file_sd_configs": [{"files": [migration_canister_scraping_target_path]}],
            },
        ],
    });
    if has_rules {
        // Prometheus resolves this path relative to the directory of `prometheus.yml`.
        prometheus_config["rule_files"] = json!([format!("{PROMETHEUS_RULES_DIR_NAME}/*.json")]);
    }
    let prometheus_config_path = prometheus_config_dir.join("prometheus.yml");
    let prometheus_config_file = File::create(prometheus_config_path)?;
    serde_json::to_writer(prometheus_config_file, &prometheus_config)?;
    Ok(())
}

fn sync_prometheus_config_dir_with_ic_gateways(
    env: &TestEnv,
    prometheus_config_dir: PathBuf,
    group_name: String,
) -> Result<()> {
    let mut ic_gateways_p8s_static_configs: Vec<PrometheusStaticConfig> = Vec::new();

    let ic_gateways: Vec<(String, Ipv6Addr)> = env
        .get_deployed_ic_gateways()?
        .into_iter()
        .map(|gateway| {
            let allocated_vm = gateway.get_vm();
            Ok((allocated_vm.name, allocated_vm.ipv6))
        })
        .collect::<Result<_>>()?;

    for (name, ipv6) in ic_gateways.iter() {
        let labels: BTreeMap<String, String> = [
            ("ic".to_string(), group_name.clone()),
            ("gateways".to_string(), name.to_string()),
        ]
        .into_iter()
        .collect();
        ic_gateways_p8s_static_configs.push(PrometheusStaticConfig {
            targets: vec![format!("[{:?}]:{:?}", ipv6, IC_GATEWAY_METRICS_PORT)],
            labels: labels.clone(),
        });
    }

    ::serde_json::to_writer(
        &File::create(prometheus_config_dir.join(IC_GATEWAY_PROMETHEUS_TARGET))?,
        &ic_gateways_p8s_static_configs,
    )?;

    Ok(())
}

fn sync_prometheus_config_dir_with_nested_hosts(
    env: &TestEnv,
    prometheus_config_dir: PathBuf,
    group_name: String,
) -> Result<()> {
    let mut nested_hosts_p8s_static_configs: Vec<PrometheusStaticConfig> = Vec::new();

    let hosts: Vec<(String, Ipv6Addr)> = env
        .get_all_nested_vms()?
        .into_iter()
        .map(|host| {
            let allocated_vm = host.get_vm()?;
            Ok((allocated_vm.name, allocated_vm.ipv6))
        })
        .collect::<Result<_>>()?;

    for (name, ipv6) in hosts.iter() {
        let labels: BTreeMap<String, String> = [
            ("ic".to_string(), group_name.clone()),
            ("nested_hosts".to_string(), name.to_string()),
        ]
        .into_iter()
        .collect();
        nested_hosts_p8s_static_configs.push(PrometheusStaticConfig {
            targets: vec![format!("[{:?}]:{:?}", ipv6, NODE_EXPORTER_METRICS_PORT)],
            labels: labels.clone(),
        });
    }

    ::serde_json::to_writer(
        &File::create(prometheus_config_dir.join(NESTED_HOSTS_PROMETHEUS_TARGET))?,
        &nested_hosts_p8s_static_configs,
    )?;

    Ok(())
}

fn sync_prometheus_config_dir(
    prometheus_config_dir: PathBuf,
    group_name: String,
    topology_snapshot: TopologySnapshot,
    playnet_domain: &Option<String>,
) -> Result<()> {
    let mut replica_p8s_static_configs: Vec<PrometheusStaticConfig> = Vec::new();
    let mut ic_boundary_p8s_static_configs: Vec<PrometheusStaticConfig> = Vec::new();
    let mut orchestrator_p8s_static_configs: Vec<PrometheusStaticConfig> = Vec::new();
    let mut node_exporter_p8s_static_configs: Vec<PrometheusStaticConfig> = Vec::new();
    for subnet in topology_snapshot.subnets() {
        for node in subnet.nodes() {
            let labels: BTreeMap<String, String> = [
                ("ic".to_string(), group_name.clone()),
                ("ic_node".to_string(), node.node_id.to_string()),
                ("ic_subnet".to_string(), subnet.subnet_id.to_string()),
            ]
            .into_iter()
            .collect();
            replica_p8s_static_configs.push(PrometheusStaticConfig {
                targets: vec![scraping_target_url(&node, REPLICA_METRICS_PORT)],
                labels: labels.clone(),
            });
            orchestrator_p8s_static_configs.push(PrometheusStaticConfig {
                targets: vec![scraping_target_url(&node, ORCHESTRATOR_METRICS_PORT)],
                labels: labels.clone(),
            });
            node_exporter_p8s_static_configs.push(PrometheusStaticConfig {
                targets: vec![scraping_target_url(&node, NODE_EXPORTER_METRICS_PORT)],
                labels,
            });
        }
    }
    for node in topology_snapshot.unassigned_nodes() {
        let labels: BTreeMap<String, String> = [
            ("ic".to_string(), group_name.clone()),
            ("ic_node".to_string(), node.node_id.to_string()),
        ]
        .into_iter()
        .collect();
        orchestrator_p8s_static_configs.push(PrometheusStaticConfig {
            targets: vec![scraping_target_url(&node, ORCHESTRATOR_METRICS_PORT)],
            labels: labels.clone(),
        });
        node_exporter_p8s_static_configs.push(PrometheusStaticConfig {
            targets: vec![scraping_target_url(&node, NODE_EXPORTER_METRICS_PORT)],
            labels,
        });
    }

    for node in topology_snapshot.api_boundary_nodes() {
        let labels: BTreeMap<String, String> = [
            ("ic".to_string(), group_name.clone()),
            ("ic_node".to_string(), node.node_id.to_string()),
            ("ic_api_bn".to_string(), "1".to_string()),
        ]
        .into_iter()
        .collect();
        orchestrator_p8s_static_configs.push(PrometheusStaticConfig {
            targets: vec![scraping_target_url(&node, ORCHESTRATOR_METRICS_PORT)],
            labels: labels.clone(),
        });
        ic_boundary_p8s_static_configs.push(PrometheusStaticConfig {
            targets: vec![scraping_target_url(&node, IC_BOUNDARY_METRICS_PORT)],
            labels: labels.clone(),
        });
        node_exporter_p8s_static_configs.push(PrometheusStaticConfig {
            targets: vec![scraping_target_url(&node, NODE_EXPORTER_METRICS_PORT)],
            labels,
        });
    }

    if let Some(domain) = playnet_domain {
        // ICP ledger canister
        serde_json::to_writer(
            &File::create(prometheus_config_dir.join(LEDGER_CANISTER_PROMETHEUS_TARGET))?,
            &vec![PrometheusStaticConfig {
                targets: vec![format!("ryjl3-tyaaa-aaaaa-aaaba-cai.raw.{}", domain)],
                labels: BTreeMap::from([
                    ("ic".to_string(), group_name.clone()),
                    ("token".to_string(), "icp".to_string()),
                ]),
            }],
        )?;
        // Bitcoin, Dogecoin and migration canisters
        let migration_canister_id = MIGRATION_CANISTER_ID.to_string();
        for (prometheus_target, canister_id) in [
            (
                BITCOIN_MAINNET_CANISTER_PROMETHEUS_TARGET,
                "ghsi2-tqaaa-aaaan-aaaca-cai",
            ),
            (
                BITCOIN_TESTNET_CANISTER_PROMETHEUS_TARGET,
                "g4xu7-jiaaa-aaaan-aaaaq-cai",
            ),
            (
                BITCOIN_WATCHDOG_MAINNET_CANISTER_PROMETHEUS_TARGET,
                "gatoo-6iaaa-aaaan-aaacq-cai",
            ),
            (
                BITCOIN_WATCHDOG_TESTNET_CANISTER_PROMETHEUS_TARGET,
                "gjqfs-iaaaa-aaaan-aaada-cai",
            ),
            (
                DOGECOIN_MAINNET_CANISTER_PROMETHEUS_TARGET,
                "gordg-fyaaa-aaaan-aaadq-cai",
            ),
            (
                DOGECOIN_TESTNET_CANISTER_PROMETHEUS_TARGET,
                "hd7hi-kqaaa-aaaan-aaaea-cai",
            ),
            (
                MIGRATION_CANISTER_PROMETHEUS_TARGET,
                migration_canister_id.as_str(),
            ),
        ] {
            serde_json::to_writer(
                &File::create(prometheus_config_dir.join(prometheus_target))?,
                &vec![PrometheusStaticConfig {
                    targets: vec![format!("{canister_id}.raw.{domain}")],
                    labels: BTreeMap::from([("ic".to_string(), group_name.clone())]),
                }],
            )?;
        }
    }
    for (name, p8s_static_configs) in &[
        (REPLICA_PROMETHEUS_TARGET, replica_p8s_static_configs),
        (
            IC_BOUNDARY_PROMETHEUS_TARGET,
            ic_boundary_p8s_static_configs,
        ),
        (
            ORCHESTRATOR_PROMETHEUS_TARGET,
            orchestrator_p8s_static_configs,
        ),
        (
            NODE_EXPORTER_PROMETHEUS_TARGET,
            node_exporter_p8s_static_configs,
        ),
    ] {
        ::serde_json::to_writer(
            &File::create(prometheus_config_dir.join(name))?,
            &p8s_static_configs,
        )?;
    }
    Ok(())
}

fn scraping_target_url(node: &IcNodeSnapshot, port: u16) -> String {
    format!("[{:?}]:{:?}", node.get_ip_addr(), port)
}

fn emit_event(log: &slog::Logger, message: &str, event_name: &str) {
    let event = log_events::LogEvent::new(event_name.to_string(), message.to_string());
    event.emit_log(log);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target_directory(value: &str) -> Result<String, String> {
        kustomization_target_directory(&format!(
            "commonAnnotations:\n  k8s-sidecar-target-directory: {value}\n"
        ))
        .map_err(|err| err.to_string())
    }

    #[test]
    fn reads_plain_scalars_that_are_not_bools_nulls_or_numbers_as_directory_names() {
        for value in [
            "IC",
            "dashboards",
            "yes",
            "No",
            "on",
            "OFF",
            "y",
            "N",
            "tRUE",
            "0123",
            "00",
            "1_000",
            "0X1F",
            "0O17",
            "0B101",
            "1:20",
            "2001-12-14",
            "nan",
        ] {
            assert_eq!(target_directory(value), Ok(value.to_string()));
        }
        assert_eq!(target_directory("'0x1F'"), Ok("0x1F".to_string()));
    }

    #[test]
    fn rejects_directory_names_that_are_not_strings() {
        for value in [
            "true", "True", "null", "~", "", "0", "+1", "0x1F", "1.0", "1e3", ".inf", ".nan",
            "[a]", "{a: b}",
        ] {
            assert_eq!(
                target_directory(value),
                Err("Expected string for the name of directory".to_string()),
                "{value:?}"
            );
        }
    }

    #[test]
    fn accepts_null_keys_and_non_finite_numbers_elsewhere() {
        for other in ["null: x", "~: x", "x: .inf", "x: -.inf", "x: .nan"] {
            let kustomization =
                format!("commonAnnotations:\n  k8s-sidecar-target-directory: IC\n{other}\n");
            assert_eq!(
                kustomization_target_directory(&kustomization).unwrap(),
                "IC",
                "{other:?}"
            );
        }
    }

    #[test]
    fn converts_prometheus_rules_to_rule_files() {
        let resource = r#"
apiVersion: monitoring.coreos.com/v1
kind: PrometheusRule
metadata:
  labels:
    ic-metrics: "true"
  name: rules
spec:
  groups:
    - name: example
      interval: 1h
      rules:
        - record: job_ic_icsubnet:up:count
          expr: count by (job, ic, ic_subnet) (up{ic=~".+"})
        - alert: ReplicaDown
          expr: up{job="replica"} == 0
          for: 5m
          labels:
            severity: page
"#;
        assert_eq!(
            prometheus_rule_file(resource).unwrap(),
            Some(json!({"groups": [{
                "name": "example",
                "interval": "1h",
                "rules": [
                    {
                        "record": "job_ic_icsubnet:up:count",
                        "expr": "count by (job, ic, ic_subnet) (up{ic=~\".+\"})",
                    },
                    {
                        "alert": "ReplicaDown",
                        "expr": "up{job=\"replica\"} == 0",
                        "for": "5m",
                        "labels": {"severity": "page"},
                    },
                ],
            }]})),
        );
    }

    #[test]
    fn skips_resources_that_are_not_prometheus_rules() {
        for resource in [
            "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: []\n",
            "[]\n",
            "",
        ] {
            assert_eq!(
                prometheus_rule_file(resource).unwrap(),
                None,
                "{resource:?}"
            );
        }
    }

    #[test]
    fn names_rule_files_after_yaml_files() {
        for (file, rule_file_name) in [
            ("/k8s/rules/rules.yaml", Some("rules.yaml.json")),
            ("/k8s/rules/rules.yml", Some("rules.yml.json")),
            ("/k8s/rules/README.md", None),
            ("/k8s/rules/tests", None),
            ("/k8s/rules/yaml", None),
        ] {
            assert_eq!(
                prometheus_rule_file_name(Path::new(file)).as_deref(),
                rule_file_name,
                "{file}"
            );
        }
    }

    #[test]
    fn rejects_prometheus_rules_without_groups() {
        for spec in ["", "spec: {}\n", "spec:\n  groups: x\n"] {
            let resource = format!("kind: PrometheusRule\n{spec}");
            assert_eq!(
                prometheus_rule_file(&resource).unwrap_err().to_string(),
                "PrometheusRule without a `spec.groups` list",
                "{resource:?}"
            );
        }
    }

    #[test]
    fn rejects_kustomizations_without_a_target_directory() {
        for kustomization in ["", "resources: []\n", "commonAnnotations: x\n", "[]\n"] {
            assert_eq!(
                kustomization_target_directory(kustomization)
                    .unwrap_err()
                    .to_string(),
                "Unexpected yaml schema for kustomization.yaml",
                "{kustomization:?}"
            );
        }
    }
}
