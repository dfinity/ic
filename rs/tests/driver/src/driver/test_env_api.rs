#![allow(clippy::disallowed_types)]
//! # The Test Environment API
//!
//! The goal of this module is to provide the user with an extensible,
//! consistent and ergonomic API to access the Test Environment. The Test
//! Env is a file-system directory structure that contains all
//! information about the environment within which the test is executed.
//!
//! In particular, the Test Env contains the registry local store of
//! the Internet Computer under test. The user can access the topology of the
//! Internet Computer through the [TopologySnapshot].
//!
//! ## How to use the topology API
//!
//! The most common usage pattern is as follows:
//!
//! 1. Take a "snapshot" of the topology.
//! 2. Select a node that you want to interact with.
//! 3. Use the agent to install or interact with canisters;
//!
//! ### Take a snapshot of the topology
//!
//! The reason it is called a topology *snapshot* is because it reflects the
//! topology at a fixed registry version. A call to `topology_snapshot()`
//! returns a snapshot at the newest _locally_ available registry version.
//!
//! ```text
//! let topology_snapshot = env.topology_snapshot();
//! ```
//!
//! It is possible to create multiple IC within a test environment. To
//! differentiate IC instance, they can be given a name. For example, a topology
//! snapshot for an Internet Computer instance named `ic1` can be retrieved as
//! follows:
//!
//! ```text
//! let topology_snapshot = env.topology_snapshot_by_name("ic1");
//! ```
//!
//! **Note**: Calling this function does *not* update the local store.
//!
//! ### Selecting a node
//!
//! The topology API has a hierarchical structure that follows, well, the
//! topology of the Internet Computer. The method `subnets()` returns an
//! iterator of `SubnetSnapshot`-objects which--as its name suggest--represents
//! a subnet at the registry version of the underlying topology snapshot.
//! Similar applies to the method `nodes()` on the subnet snapshot.
//!
//! For example, selecting the first node on the first subnet:
//!
//! ```text
//! let node = topology_snapshot
//!     .subnets()
//!     .flat_map(|s| s.nodes())
//!     .next()
//!     .unwrap();
//! ```
//!
//! ### Interacting with a Node
//!
//! As the trait [HasPublicApiUrl] is implemented for [IcNodeSnapshot]. At its
//! core, this trait provides a method `get_public_api_url() -> Url`. In
//! addition, some utility methods are provided.
//!
//! The most common way to interact with the public API is using the `agent-rs`
//! library. For "isolated" interactions, one can use the utility method
//! `with_default_agent()`. For example, the following installs a
//! UniversalCanister on the subnet that the node belongs to and returns its
//! principal id.
//!
//! ```text
//! let ucan_id = node.with_default_agent(|agent| async move {
//!     let ucan = UniversalCanister::new_with_retries(&agent, effective_canister_id, &logger).await;
//!     ucan.canister_id()
//! });
//! ```
//!
//! For example, at a later point, this can be used again to interact with the
//! already installed canister:
//!
//! ```text
//! let ucan_id = node.with_default_agent(move |agent| async move {
//!     let ucan = UniversalCanister::from_canister_id(&agent, ucan_id).await;
//!     // etc.
//! });
//! ```
//!
//! If one wants to retain the agent for later use, one should use the
//! `build_default_agent()` method:
//!
//! ```text
//! let agent = node.build_default_agent();
//! ```
//! Node VMs can be killed, started, or rebooted as follows:
//!
//! ```text
//! node.vm().kill();
//! node.vm().start();
//! node.vm().reboot();
//! ```
//!
//! ## Design Principles
//!
//! (Design Principle  I) Sync by default.
//!
//! Just like rust itself, the API is synchronous (as opposed to async) by
//! default.
//!
//! (Design Principle II) Everything is sync'ed to the file system.
//!
//! The API is just an explorer of the data stored in the file system context.
//! For example, if the user wants to fetch an updated version of the IC's
//! topology, the newest version of the registry must be sync'ed to disk. This
//! way, the local store can be stored away with the test artifacts and used for
//! debugging.
//!
//! (Design Principle II) Be explicit--not smart.
//!
//! It is better to get the user to do the right thing a 100% of the time,
//! rather to provide a convenient API that works only 99% of the time.
//!
//! For example, one of the major challenges when exposing the topology is
//! ensuring read-after-write consistency: After executing a proposal that
//! changes the topology, ideally the local registry is updated to reflect that
//! change. However, when contacting any node on the root subnet, there is no
//! guarantee that that node has caught up with the updated registry version.
//! Even worse, the test might be running a scenario that has the node shut
//! down.
//!
//! Thus, instead of randomly selecting a node to fetch registry updates, it is
//! better to let the user select a node.

use super::{
    config::NODES_INFO,
    driver_setup::SSH_AUTHORIZED_PRIV_KEYS_DIR,
    farm::{DemoCertificate, DnsRecord, HostFeature, PlaynetCertificate},
    test_setup::{GroupSetup, SystemTestBackend},
};
use crate::{
    driver::{
        constants::{self, GROUP_TTL, SSH_USERNAME},
        farm::{Farm, GroupSpec, VmAllocationMode},
        log_events,
        test_env::{HasIcPrepDir, SshKeyGen, TestEnv, TestEnvAttribute},
    },
    retry_with_msg, retry_with_msg_async, retry_with_msg_async_quiet,
    util::{MetricsFetcher, block_on, create_agent},
};
use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use canister_test::{RemoteTestRuntime, Runtime};
use ic_agent::{Agent, AgentError, export::Principal};
use ic_base_types::{CanisterId, PrincipalId};
use ic_canister_client::{Agent as InternalAgent, Sender};
use ic_interfaces_registry::{RegistryClient, RegistryClientResult};
use ic_nervous_system_common_test_keys::TEST_USER1_PRINCIPAL;
use ic_nns_constants::{
    CYCLES_MINTING_CANISTER_ID, EXCHANGE_RATE_CANISTER_ID, GOVERNANCE_CANISTER_ID,
    LIFELINE_CANISTER_ID, REGISTRY_CANISTER_ID,
};
use ic_nns_governance_api::Neuron;
use ic_nns_init::read_initial_mutations_from_local_store_dir;
use ic_nns_test_utils::{
    common::NnsInitPayloadsBuilder,
    itest_helpers::{self, NnsCanisters},
};
use ic_prep_lib::prep_state_directory::IcPrepStateDir;
use ic_protobuf::registry::{
    firewall::v1::FirewallRule, node::v1 as pb_node, replica_version::v1::ReplicaVersionRecord,
    subnet::v1 as pb_subnet, unassigned_nodes_config::v1::UnassignedNodesConfigRecord,
};
use ic_registry_client_helpers::{
    api_boundary_node::ApiBoundaryNodeRegistry,
    firewall::FirewallRegistry,
    node::NodeRegistry,
    replica_version::ReplicaVersionRegistry,
    routing_table::RoutingTableRegistry,
    subnet::{SubnetListRegistry, SubnetRegistry},
    unassigned_nodes::UnassignedNodeRegistry,
};
use ic_registry_keys::FirewallRulesScope;
use ic_registry_local_registry::LocalRegistry;
use ic_registry_routing_table::CanisterIdRange;
use ic_registry_subnet_type::SubnetType;
use ic_types::{
    NodeId, RegistryVersion, ReplicaVersion, SubnetId,
    malicious_behavior::MaliciousBehavior,
    messages::{HttpStatusResponse, ReplicaHealthStatus},
};
use ic_utils::interfaces::ManagementCanister;
use icp_ledger::{AccountIdentifier, LedgerCanisterInitPayload, Tokens};
use registry_canister::init::{RegistryCanisterInitPayload, RegistryCanisterInitPayloadBuilder};
use serde::{Deserialize, Serialize};
use slog::{Logger, debug, info, warn};
use ssh2::Session;
use std::{
    cmp::max,
    collections::{BTreeMap, HashMap, HashSet},
    convert::TryFrom,
    fs,
    future::Future,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream},
    path::{Path, PathBuf},
    str::FromStr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex as TokioMutex;
use url::Url;

pub use super::ic_images::*;
pub use tempfile::tempdir;

pub const READY_WAIT_TIMEOUT: Duration = Duration::from_secs(500);
pub const SSH_RETRY_TIMEOUT: Duration = Duration::from_secs(500);
pub const RETRY_BACKOFF: Duration = Duration::from_secs(5);
const REGISTRY_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const READY_RESPONSE_TIMEOUT: Duration = Duration::from_secs(6);
// NNS canister installation involves sequential canister creation at specific
// IDs followed by parallel installation and controller setup. With ~12
// canisters being created sequentially (~5s each) plus parallel installation
// and controller setting, this typically takes 120-180s but can exceed 160s
// under load.
const NNS_CANISTER_INSTALL_TIMEOUT: Duration = std::time::Duration::from_secs(300);
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SCP_RETRY_TIMEOUT: Duration = Duration::from_secs(60);
const SCP_RETRY_BACKOFF: Duration = Duration::from_secs(5);
const FW_RETRY_TIMEOUT: Duration = Duration::from_secs(60);
const FW_RETRY_BACKOFF: Duration = Duration::from_secs(5);
const METRICS_REGISTRATION_TIMEOUT: Duration = Duration::from_secs(30);
// Be mindful when modifying this constant, as the event can be consumed by other parties.
const IC_TOPOLOGY_EVENT_NAME: &str = "ic_topology_created_event";
const INFRA_GROUP_CREATED_EVENT_NAME: &str = "infra_group_name_created_event";
pub type NodesInfo = HashMap<NodeId, Option<MaliciousBehavior>>;

pub const REPLICA_METRICS_PORT: u16 = 9090;
pub const ORCHESTRATOR_METRICS_PORT: u16 = 9091;

pub fn bail_if_sha256_invalid(sha256: &str, opt_name: &str) -> Result<()> {
    let l = sha256.len();
    if !(l == 64 && sha256.chars().all(|c| c.is_ascii_hexdigit())) {
        bail!("option '{}': invalid sha256 value: {:?}", opt_name, sha256);
    }
    Ok(())
}

/// An immutable snapshot of the Internet Computer topology valid at a
/// particular registry version.
#[derive(Clone)]
pub struct TopologySnapshot {
    registry_version: RegistryVersion,
    local_registry: Arc<LocalRegistry>,
    ic_name: String,
    env: TestEnv,
}

impl std::fmt::Display for TopologySnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        writeln!(
            f,
            "\n============================================== IC TopologySnapshot, registry version {} ==============================================",
            self.registry_version
        )
        .unwrap();
        let max_length_ipv6: usize = max(
            self.subnets()
                .flat_map(|s| s.nodes())
                .map(|n| n.get_ip_addr().to_string().len())
                .max()
                .unwrap_or(0),
            self.unassigned_nodes()
                .map(|s| s.get_ip_addr().to_string().len())
                .max()
                .unwrap_or(0),
        );
        self.subnets().enumerate().for_each(|(idx, s)| {
            writeln!(
                f,
                "Subnet id={}, index={}, type={:?}",
                s.subnet_id,
                idx,
                s.subnet_type(),
            )
            .unwrap();
            s.nodes().enumerate().for_each(|(idx, n)| {
                writeln!(
                    f,
                    "\tNode id={}, ipv6={:<width$}, index={}",
                    n.node_id,
                    n.get_ip_addr(),
                    idx,
                    width = max_length_ipv6,
                )
                .unwrap();
            });
        });
        if self.api_boundary_nodes().count() > 0 {
            writeln!(f, "API boundary nodes:").unwrap();
        }
        self.api_boundary_nodes().enumerate().for_each(|(idx, n)| {
            writeln!(
                f,
                "\tNode id={}, ipv6={:<width$}, domain_name={}, index={}",
                n.node_id,
                n.get_ip_addr(),
                n.get_domain().unwrap_or_else(|| "n/a".to_string()),
                idx,
                width = max_length_ipv6,
            )
            .unwrap()
        });
        if self.unassigned_nodes().count() > 0 {
            writeln!(f, "Unassigned nodes:").unwrap();
        }
        self.unassigned_nodes().enumerate().for_each(|(idx, n)| {
            writeln!(
                f,
                "\tNode id={}, ipv6={:<width$}, index={}",
                n.node_id,
                n.get_ip_addr(),
                idx,
                width = max_length_ipv6,
            )
            .unwrap()
        });
        writeln!(
            f,
            "====================================================================================================================================="
        )
        .unwrap();
        Ok(())
    }
}

impl TopologySnapshot {
    pub fn emit_log_event(&self, log: &slog::Logger) {
        #[derive(Deserialize, Serialize)]
        pub struct NodeView {
            pub id: NodeId,
            pub ipv6: IpAddr,
            pub domain: Option<String>,
        }

        #[derive(Deserialize, Serialize)]
        pub struct SubnetView {
            pub subnet_type: SubnetType,
            pub subnet_id: SubnetId,
            pub nodes: Vec<NodeView>,
        }

        #[derive(Deserialize, Serialize)]
        pub struct TopologyView {
            pub registry_version: String,
            pub subnets: Vec<SubnetView>,
            pub unassigned_nodes: Vec<NodeView>,
            pub api_boundary_nodes: Vec<NodeView>,
        }
        let subnets: Vec<_> = self
            .subnets()
            .map(|s| {
                let nodes: Vec<_> = s
                    .nodes()
                    .map(|n| NodeView {
                        id: n.node_id,
                        ipv6: n.get_ip_addr(),
                        domain: n.get_domain(),
                    })
                    .collect();
                SubnetView {
                    subnet_type: s.subnet_type(),
                    subnet_id: s.subnet_id,
                    nodes,
                }
            })
            .collect();
        let unassigned_nodes: Vec<_> = self
            .unassigned_nodes()
            .map(|n| NodeView {
                id: n.node_id,
                ipv6: n.get_ip_addr(),
                domain: n.get_domain(),
            })
            .collect();
        let api_boundary_nodes: Vec<_> = self
            .api_boundary_nodes()
            .map(|n| NodeView {
                id: n.node_id,
                ipv6: n.get_ip_addr(),
                domain: n.get_domain(),
            })
            .collect();
        let event = log_events::LogEvent::new(
            IC_TOPOLOGY_EVENT_NAME.to_string(),
            TopologyView {
                registry_version: self.registry_version.to_string(),
                subnets,
                unassigned_nodes,
                api_boundary_nodes,
            },
        );
        event.emit_log(log);
    }

    pub fn subnets(&self) -> Box<dyn Iterator<Item = SubnetSnapshot>> {
        Box::new(
            self.local_registry
                .get_subnet_ids(self.registry_version)
                .unwrap_result(self.registry_version, "subnet_ids")
                .into_iter()
                .map(|subnet_id| SubnetSnapshot {
                    subnet_id,
                    registry_version: self.registry_version,
                    local_registry: self.local_registry.clone(),
                    env: self.env.clone(),
                    ic_name: self.ic_name.clone(),
                })
                .collect::<Vec<_>>()
                .into_iter(),
        )
    }

    pub fn subnet_canister_ranges(&self, sub: SubnetId) -> Vec<CanisterIdRange> {
        self.local_registry
            .get_subnet_canister_ranges(self.registry_version, sub)
            .expect("Could not deserialize optional routing table from local registry.")
            .expect("Optional routing table is None in local registry.")
    }

    /// Every node of this IC: the nodes of all subnets, the unassigned nodes
    /// and the API boundary nodes.
    pub fn all_nodes(&self) -> Box<dyn Iterator<Item = IcNodeSnapshot>> {
        Box::new(
            self.subnets()
                .flat_map(|subnet| subnet.nodes())
                .chain(self.unassigned_nodes())
                .chain(self.api_boundary_nodes()),
        )
    }

    pub fn unassigned_nodes(&self) -> Box<dyn Iterator<Item = IcNodeSnapshot>> {
        let assigned_nodes: HashSet<_> = self
            .local_registry
            .get_subnet_ids(self.registry_version)
            .unwrap_result(self.registry_version, "subnet_ids")
            .into_iter()
            .flat_map(|subnet_id| {
                self.local_registry
                    .get_node_ids_on_subnet(subnet_id, self.registry_version)
                    .unwrap_result(
                        self.registry_version,
                        &format!("node_ids_on_subnet(subnet_id={subnet_id})"),
                    )
            })
            .collect();

        let api_boundary_nodes = self
            .local_registry
            .get_api_boundary_node_ids(self.registry_version)
            .unwrap();

        Box::new(
            self.local_registry
                .get_node_ids(self.registry_version)
                .unwrap()
                .into_iter()
                .filter(|node_id| {
                    !assigned_nodes.contains(node_id) && !api_boundary_nodes.contains(node_id)
                })
                .map(|node_id| IcNodeSnapshot {
                    node_id,
                    registry_version: self.registry_version,
                    local_registry: self.local_registry.clone(),
                    env: self.env.clone(),
                    ic_name: self.ic_name.clone(),
                })
                .collect::<Vec<_>>()
                .into_iter(),
        )
    }

    pub fn api_boundary_nodes(&self) -> Box<dyn Iterator<Item = IcNodeSnapshot>> {
        Box::new(
            self.local_registry
                .get_api_boundary_node_ids(self.registry_version)
                .unwrap()
                .into_iter()
                .map(|node_id| IcNodeSnapshot {
                    node_id,
                    registry_version: self.registry_version,
                    local_registry: self.local_registry.clone(),
                    env: self.env.clone(),
                    ic_name: self.ic_name.clone(),
                })
                .collect::<Vec<_>>()
                .into_iter(),
        )
    }

    pub fn system_api_boundary_nodes(&self) -> Box<dyn Iterator<Item = IcNodeSnapshot>> {
        Box::new(
            self.local_registry
                .get_system_api_boundary_node_ids(self.registry_version)
                .unwrap()
                .into_iter()
                .map(|node_id| IcNodeSnapshot {
                    node_id,
                    registry_version: self.registry_version,
                    local_registry: self.local_registry.clone(),
                    env: self.env.clone(),
                    ic_name: self.ic_name.clone(),
                })
                .collect::<Vec<_>>()
                .into_iter(),
        )
    }

    pub fn app_api_boundary_nodes(&self) -> Box<dyn Iterator<Item = IcNodeSnapshot>> {
        Box::new(
            self.local_registry
                .get_app_api_boundary_node_ids(self.registry_version)
                .unwrap()
                .into_iter()
                .map(|node_id| IcNodeSnapshot {
                    node_id,
                    registry_version: self.registry_version,
                    local_registry: self.local_registry.clone(),
                    env: self.env.clone(),
                    ic_name: self.ic_name.clone(),
                })
                .collect::<Vec<_>>()
                .into_iter(),
        )
    }

    pub fn replica_version_records(&self) -> Result<Vec<ReplicaVersionRecord>> {
        self.local_registry
            .get_all_replica_version_records(self.registry_version)?
            .context("get_all_replica_version_records always returns Some (and it did not)")
    }

    /// The firewall rules currently registered for `scope`, in their registered
    /// order, or an empty vector when the scope has no rules.
    ///
    /// A test that proposes a change to a rule set needs these: the registry
    /// canister rejects the proposal unless it carries a hash of the rule set
    /// the change is meant to apply to. The set is not necessarily empty to
    /// begin with — the local backend, for instance, seeds a global rule that
    /// lets the test driver reach the nodes from outside their `/64`.
    pub fn firewall_rules(&self, scope: &FirewallRulesScope) -> Result<Vec<FirewallRule>> {
        Ok(self
            .local_registry
            .get_firewall_rules(scope, self.registry_version)?
            .map(|rule_set| rule_set.entries)
            .unwrap_or_default())
    }

    /// The subnet id of the root subnet.
    ///
    /// This method panics if in the underlying registry, the root subnet id is
    /// not set.
    pub fn root_subnet_id(&self) -> SubnetId {
        self.local_registry
            .get_root_subnet_id(self.registry_version)
            .expect("failed to fetch root subnet id from registry")
            .expect("root subnet id is not set")
    }

    pub fn root_subnet(&self) -> SubnetSnapshot {
        let subnet_id = self.root_subnet_id();
        SubnetSnapshot {
            subnet_id,
            registry_version: self.registry_version,
            local_registry: self.local_registry.clone(),
            env: self.env.clone(),
            ic_name: self.ic_name.clone(),
        }
    }

    /// The unassigned nodes config record, if it exists.
    pub fn unassigned_nodes_config(&self) -> Option<UnassignedNodesConfigRecord> {
        self.local_registry
            .get_unassigned_nodes_config(self.registry_version)
            .expect("Could not deserialize unassigned nodes config from local registry.")
    }

    /// This method blocks and repeatedly fetches updates from the registry
    /// canister until the latest available registry version is newer than the
    /// registry version of this snapshot.
    ///
    /// The registry version of the returned snapshot is the newest available
    /// registry version.
    ///
    /// # Known Limitations
    ///
    /// As the test driver does not implement timeouts on the test level, this
    /// method blocks for a duration of 180 seconds at maximum.
    pub async fn block_for_newer_registry_version(&self) -> Result<TopologySnapshot> {
        let minimum_version = self.local_registry.get_latest_version() + RegistryVersion::from(1);
        let result = self.block_for_min_registry_version(minimum_version).await;
        if let Ok(ref topology) = result {
            info!(self.env.logger(), "{}", topology);
        }
        result
    }

    /// Like `block_for_newer_registry_version` but with a custom `duration` and `backoff`.
    pub async fn block_for_newer_registry_version_within_duration(
        &self,
        duration: Duration,
        backoff: Duration,
    ) -> Result<TopologySnapshot> {
        let minimum_version = self.local_registry.get_latest_version() + RegistryVersion::from(1);
        let result = self
            .block_for_min_registry_version_within_duration(minimum_version, duration, backoff)
            .await;
        if let Ok(ref topology) = result {
            info!(self.env.logger(), "{}", topology);
        }
        result
    }

    /// This method blocks and repeatedly fetches updates from the registry
    /// canister until the latest available registry version is higher or equal
    /// to `min_version`.
    ///
    /// The registry version of the returned snapshot is the newest available
    /// registry version.
    ///
    /// Note that this method will immediately return if `min_version` is
    /// less than or equal to the latest available version.
    ///
    /// # Known Limitations
    ///
    /// As the test driver does not implement timeouts on the test level, this
    /// method blocks for a duration of 180 seconds at maximum.
    pub async fn block_for_min_registry_version(
        &self,
        min_version: RegistryVersion,
    ) -> Result<TopologySnapshot> {
        let duration = Duration::from_secs(180);
        let backoff = Duration::from_secs(2);
        self.block_for_min_registry_version_within_duration(min_version, duration, backoff)
            .await
    }

    /// Like `block_for_min_registry_version` but with a custom `duration` and `backoff`.
    pub async fn block_for_min_registry_version_within_duration(
        &self,
        min_version: RegistryVersion,
        duration: Duration,
        backoff: Duration,
    ) -> Result<TopologySnapshot> {
        let mut latest_version = self.local_registry.get_latest_version();
        if min_version > latest_version {
            latest_version = retry_with_msg_async_quiet!(
                format!(
                    "check if latest registry version >= {}",
                    min_version.to_string()
                ),
                &self.env.logger(),
                duration,
                backoff,
                || async move {
                    self.local_registry.sync_with_nns().await?;
                    let latest_version = self.local_registry.get_latest_version();
                    if latest_version >= min_version {
                        Ok(latest_version)
                    } else {
                        bail!(
                            "latest_version: {}, expected minimum version: {}",
                            latest_version,
                            min_version
                        )
                    }
                }
            )
            .await?;
        }
        Ok(Self {
            registry_version: latest_version,
            local_registry: self.local_registry.clone(),
            ic_name: self.ic_name.clone(),
            env: self.env.clone(),
        })
    }

    /// This method blocks and repeatedly fetches updates from the registry
    /// canister until the latest (locally) available registry version
    /// matches the (globally) latest registry version from the NNS.
    ///
    /// This globally newest registry version is the registry version of the
    /// returned snapshot.
    ///
    /// # Known Limitations
    ///
    /// As the test driver does not implement timeouts on the test level, this
    /// method blocks for a duration of 720 seconds at maximum.
    pub async fn block_for_newest_mainnet_registry_version(&self) -> Result<TopologySnapshot> {
        let duration = Duration::from_secs(720);
        let backoff = Duration::from_secs(2);
        let prev_version: Arc<TokioMutex<RegistryVersion>> =
            Arc::new(TokioMutex::new(self.local_registry.get_latest_version()));
        let version = retry_with_msg_async_quiet!(
            "block_for_newest_mainnet_registry_version",
            &self.env.logger(),
            duration,
            backoff,
            || {
                let prev_version = prev_version.clone();
                async move {
                    let mut prev_version = prev_version.lock().await;
                    self.local_registry.sync_with_nns().await?;
                    let version = self.local_registry.get_latest_version();
                    info!(
                        &self.env.logger(),
                        "previous registry version: {}; obtained from NNS: {}",
                        prev_version,
                        version.clone()
                    );
                    if version == *prev_version {
                        info!(
                            &self.env.logger(),
                            "registry version obtained from NNS saturated at {}",
                            version.clone()
                        );
                        Ok(version)
                    } else {
                        *prev_version = version;
                        bail!(
                            "latest registry version obtained from NNS: {}; saturating ...",
                            version
                        )
                    }
                }
            }
        )
        .await?;
        Ok(Self {
            registry_version: version,
            local_registry: self.local_registry.clone(),
            ic_name: self.ic_name.clone(),
            env: self.env.clone(),
        })
    }
}

/// Panics if not found.
pub fn find_subnet_that_hosts_canister_id(
    topology_snapshot: &TopologySnapshot,
    canister_id: CanisterId,
) -> SubnetSnapshot {
    // Scan for subnet
    let mut subnets = topology_snapshot
        .subnets()
        .filter(|subnet| {
            subnet
                .subnet_canister_ranges()
                .into_iter()
                .any(|canister_id_range| canister_id_range.contains(&canister_id))
        })
        .collect::<Vec<_>>();

    // Only one subnet.
    assert_eq!(
        subnets.len(),
        1,
        "{:#?}\n\n{:#?}",
        subnets
            .into_iter()
            .map(|subnet| subnet.subnet_id)
            .collect::<Vec<_>>(),
        topology_snapshot
            .subnets()
            .map(|subnet| (subnet.subnet_id, subnet.subnet_canister_ranges()))
            .collect::<Vec<_>>(),
    );

    subnets.pop().unwrap()
}

#[derive(Clone)]
pub struct SubnetSnapshot {
    pub subnet_id: SubnetId,
    ic_name: String,
    registry_version: RegistryVersion,
    local_registry: Arc<LocalRegistry>,
    env: TestEnv,
}

impl SubnetSnapshot {
    pub fn subnet_type(&self) -> SubnetType {
        let subnet_record = self.raw_subnet_record();
        SubnetType::try_from(subnet_record.subnet_type)
            .expect("Could not transform from protobuf subnet type")
    }

    pub fn subnet_canister_ranges(&self) -> Vec<CanisterIdRange> {
        self.local_registry
            .get_subnet_canister_ranges(self.registry_version, self.subnet_id)
            .expect("Could not deserialize optional routing table from local registry.")
            .expect("Optional routing table is None in local registry.")
    }

    pub fn raw_subnet_record(&self) -> pb_subnet::SubnetRecord {
        self.raw_subnet_record_at_version(self.registry_version)
    }

    pub fn raw_subnet_record_at_version(
        &self,
        registry_version: RegistryVersion,
    ) -> pb_subnet::SubnetRecord {
        self.local_registry
            .get_subnet_record(self.subnet_id, registry_version)
            .unwrap_result(
                registry_version,
                &format!("subnet_record(subnet_id={})", self.subnet_id),
            )
    }
}

pub fn new_subnet_runtime(subnet: &SubnetSnapshot) -> Runtime {
    let node = subnet.nodes().next().unwrap();

    let agent = InternalAgent::new(
        node.get_public_url(),
        Sender::from_keypair(&ic_test_identity::TEST_IDENTITY_KEYPAIR),
    );

    Runtime::Remote(RemoteTestRuntime {
        agent,
        effective_canister_id: node.effective_canister_id(),
    })
}

#[derive(Clone)]
pub struct IcNodeSnapshot {
    pub ic_name: String,
    pub node_id: NodeId,
    registry_version: RegistryVersion,
    local_registry: Arc<LocalRegistry>,
    env: TestEnv,
}

impl IcNodeSnapshot {
    pub fn is_malicious(&self) -> bool {
        self.malicious_behavior().is_some()
    }

    pub fn malicious_behavior(&self) -> Option<MaliciousBehavior> {
        let nodes_info: NodesInfo = self
            .env
            .read_json_object(NODES_INFO)
            .expect("Couldn't read info of the nodes from a file.");
        nodes_info
            .get(&self.node_id)
            .unwrap_or_else(|| {
                panic!(
                    "Node with id={} is not found in the {} file.",
                    self.node_id, NODES_INFO
                );
            })
            .clone()
    }

    fn raw_node_record(&self) -> pb_node::NodeRecord {
        self.local_registry
            .get_node_record(self.node_id, self.registry_version)
            .unwrap_result(
                self.registry_version,
                &format!("node_record(node_id={})", self.node_id),
            )
    }

    fn http_endpoint_to_url(http: &pb_node::ConnectionEndpoint) -> Url {
        let host_str = match IpAddr::from_str(&http.ip_addr.clone()) {
            Ok(v) if v.is_ipv6() => format!("[{v}]"),
            Ok(v) => v.to_string(),
            Err(_) => http.ip_addr.clone(),
        };

        let url = format!("http://{}:{}/", host_str, http.port);
        Url::parse(&url).expect("Could not parse Url")
    }

    pub fn get_ip_addr(&self) -> IpAddr {
        let node_record = self.raw_node_record();
        let connection_endpoint = node_record.http.expect("Node doesn't have URL");
        IpAddr::from_str(&connection_endpoint.ip_addr).expect("Missing IP address in the node")
    }

    pub fn get_ipv4_configuration(&self) -> Option<pb_node::IPv4InterfaceConfig> {
        let node_record = self.raw_node_record();
        node_record.public_ipv4_config
    }

    pub fn get_domain(&self) -> Option<String> {
        let node_record = self.raw_node_record();
        node_record.domain
    }

    pub fn node_reward_type(&self) -> pb_node::NodeRewardType {
        let node_record = self.raw_node_record();
        node_record.node_reward_type()
    }

    pub fn subnet_id(&self) -> Option<SubnetId> {
        self.local_registry
            .get_subnet_ids(self.registry_version)
            .unwrap_result(self.registry_version, "subnet_ids")
            .into_iter()
            .find(|subnet_id| {
                self.local_registry
                    .get_node_ids_on_subnet(*subnet_id, self.registry_version)
                    .unwrap_result(
                        self.registry_version,
                        &format!("node_ids_on_subnet(subnet_id={subnet_id})"),
                    )
                    .contains(&self.node_id)
            })
    }

    pub fn is_api_boundary_node(&self) -> bool {
        self.local_registry
            .get_api_boundary_node_ids(self.registry_version)
            .unwrap()
            .contains(&self.node_id)
    }

    pub fn await_api_bn_healthy(&self) -> Result<()> {
        block_on(self.await_api_bn_healthy_async())
    }

    pub async fn await_api_bn_healthy_async(&self) -> Result<()> {
        let domain = self
            .get_domain()
            .ok_or_else(|| anyhow!("API BN has no domain configured"))?;
        let api_bn_addr = SocketAddr::new(self.get_ip_addr(), 443);
        let log = self.env.logger();

        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .danger_accept_invalid_certs(true)
            .resolve(&domain, api_bn_addr)
            .build()
            .map_err(|e| anyhow!("Failed to build HTTP client: {e}"))?;

        retry_with_msg_async!(
            format!("await_api_bn_healthy for {domain}"),
            &log,
            READY_WAIT_TIMEOUT,
            RETRY_BACKOFF,
            || async {
                let url = format!("https://{domain}/health");
                info!(log, "Checking API BN health endpoint {url}");

                let response = client.get(&url).send().await;

                match response {
                    Ok(resp) => {
                        if resp.status().is_success() {
                            info!(log, "API BN with domain {domain} is healthy");
                            Ok(())
                        } else {
                            bail!(
                                "API BN with domain {domain} returned non-success status: {}",
                                resp.status()
                            )
                        }
                    }
                    Err(e) => {
                        bail!("API BN with domain {domain} not reachable: {e}")
                    }
                }
            }
        )
        .await
    }

    pub fn effective_canister_id(&self) -> PrincipalId {
        match self.subnet_id() {
            Some(subnet_id) => {
                let canister_ranges = self
                    .local_registry
                    .get_subnet_canister_ranges(self.registry_version, subnet_id)
                    .expect("Could not deserialize optional routing table from local registry.")
                    .expect("Optional routing table is None in local registry.");
                match canister_ranges.first() {
                    Some(range) => range.start.get(),
                    None => {
                        warn!(
                            self.env.logger(),
                            "No canister ranges found for subnet_id={}", subnet_id
                        );
                        PrincipalId::default()
                    }
                }
            }
            None => {
                warn!(
                    self.env.logger(),
                    "Node {} is not assigned to any subnet", self.node_id
                );
                PrincipalId::default()
            }
        }
    }

    pub fn get_last_canister_id_in_allocation_ranges(&self) -> PrincipalId {
        match self.subnet_id() {
            Some(subnet_id) => {
                let canister_ranges = self
                    .local_registry
                    .get_subnet_canister_ranges(self.registry_version, subnet_id)
                    .expect("Could not deserialize optional routing table from local registry.")
                    .expect("Optional routing table is None in local registry.");
                match canister_ranges.last() {
                    Some(range) => range.end.get(),
                    None => PrincipalId::default(),
                }
            }
            None => PrincipalId::default(),
        }
    }

    pub fn canister_installer<'a>(&'a self, wasm_name: &str) -> CanisterInstaller<'a> {
        CanisterInstaller::new(self, wasm_name)
    }

    pub fn canister_installer_from_env<'a>(&'a self, env_name: &str) -> CanisterInstaller<'a> {
        CanisterInstaller::new(
            self,
            std::env::var(env_name).unwrap_or_else(|err| panic!("{env_name} not set: {err}")),
        )
    }

    pub fn canister_installer_with_raw_wasm<'a>(
        &'a self,
        raw_wasm: Vec<u8>,
    ) -> CanisterInstaller<'a> {
        CanisterInstaller::new_with_raw_wasm(self, raw_wasm)
    }

    /// Load wasm binary from the artifacts directory (see [HasArtifacts]) and
    /// install it on the target node.
    ///
    /// # Panics
    ///
    /// This function panics if the canister `name` could not be loaded, is not
    /// a wasm module or the installation fails.
    pub fn create_and_install_canister_with_arg(
        &self,
        name: &str,
        arg: Option<Vec<u8>>,
    ) -> Principal {
        self.canister_installer(name)
            .with_optional_arg(arg)
            .block_on_install()
            .expect("Could not install install the canister")
    }

    pub fn wait_for_orchestrator_fw_rule(&self, logger: &Logger) -> Result<()> {
        let result = retry_with_msg!(
            "wait_for_orchestrator_rule",
            logger.clone(),
            FW_RETRY_TIMEOUT,
            FW_RETRY_BACKOFF,
            || self.wait_for_orchestrator_fw_rule_once(logger)
        );

        result.context("Timed out waiting for orchestrator rule.".to_string())
    }

    fn wait_for_orchestrator_fw_rule_once(&self, logger: &Logger) -> Result<()> {
        // This checks that the rule to block access from the ic-http-adapter to
        // all locally-configured addressess was applied.
        // This is a hardcoded rule that is applied regardless of what is in the registry.
        // Hence a change in the registry won't affect this check.
        let script = r#"
            set -e
            ADAPTER_UID=$(id -u ic-http-adapter)
            RULE_PATTERN="meta skuid $ADAPTER_UID fib daddr type local"

            sudo nft list chain ip6 filter OUTPUT | grep -qF "$RULE_PATTERN"
        "#;

        match self.block_on_bash_script(script) {
            Ok(_) => Ok(()),
            Err(e) => {
                debug!(logger, "Orchestrator rule not yet found.");
                Err(e)
            }
        }
    }

    pub fn insert_egress_accept_rule_for_outcalls_adapter(
        &self,
        target: SocketAddr,
    ) -> Result<String> {
        self.insert_egress_rule_for_outcalls_adapter(target, "accept")
    }

    pub fn insert_egress_reject_rule_for_outcalls_adapter(
        &self,
        target: SocketAddr,
    ) -> Result<String> {
        self.insert_egress_rule_for_outcalls_adapter(target, "reject")
    }

    fn insert_egress_rule_for_outcalls_adapter(
        &self,
        target: SocketAddr,
        action: &str,
    ) -> Result<String> {
        let ip = target.ip();
        let port = target.port();
        let node_id = self.node_id;

        let family = match ip {
            std::net::IpAddr::V4(_) => "ip",
            std::net::IpAddr::V6(_) => "ip6",
        };

        let script = format!(
            r#"
            set -e
            ADAPTER_UID=$(id -u ic-http-adapter)
            echo "Inserting {action} rule on node {node_id} for destination {target}..."

            sudo nft "insert rule {family} filter OUTPUT meta skuid $ADAPTER_UID {family} daddr {ip} tcp dport {port} {action}"
            "#
        );

        self.block_on_bash_script(&script).context(format!(
            "Failed to insert egress {action} rule on node {node_id} for target {target}"
        ))
    }

    pub fn assert_metrics_values(&self, metrics_to_check: &BTreeMap<&str, u64>, port: u16) {
        if metrics_to_check.is_empty() {
            return;
        }

        block_on(async {
            let metrics_fetcher = MetricsFetcher::new_with_port(
                std::iter::once(self.clone()),
                metrics_to_check.keys().map(ToString::to_string).collect(),
                port,
            );
            // The replica serves its metrics before it has registered the metrics to check, so
            // a scrape right after the orchestrator (re)started it can contain none of them.
            // Such a scrape is retried for a while.
            let start = Instant::now();
            let metrics = loop {
                match metrics_fetcher.fetch::<u64>().await {
                    Ok(metrics)
                        if metrics.is_empty() && start.elapsed() < METRICS_REGISTRATION_TIMEOUT =>
                    {
                        info!(
                            self.env.logger(),
                            "None of the metrics to check is served by node {} on port {port} yet. \
                            Retrying in {RETRY_BACKOFF:?}.",
                            self.node_id
                        );
                        tokio::time::sleep(RETRY_BACKOFF).await;
                    }
                    Ok(metrics) => break metrics,
                    Err(e) => {
                        info!(
                            self.env.logger(),
                            "Could not fetch replica metrics for node {}: {e:?}", self.node_id
                        );
                        return;
                    }
                }
            };
            assert!(
                !metrics.is_empty(),
                "No error counters were found in metrics for node {} on port {port}",
                self.node_id
            );
            for (name, value) in metrics {
                // Assert the metrics to check are prefix-free. This allows to specify a metric name
                // prefix to check all metrics with that prefix.
                let mut metrics_to_check = metrics_to_check
                    .iter()
                    .filter(|(metric_name, _)| name.starts_with(**metric_name))
                    .map(|(_, max_value)| *max_value);
                let max_value = metrics_to_check.next().unwrap_or_default();
                // Assert that the iterator only had one element, i.e. the metrics to check are
                // prefix-free.
                assert!(
                    metrics_to_check.count() == 0,
                    "The metric `{name}` is not prefix-free with respect to the other metrics to check. \
                    This is not allowed. Please specify a prefix-free set of metrics to check."
                );

                assert!(
                    value[0] <= max_value,
                    "The metric `{name}` on node {} exceeded the maximum allowed value: \
                    {} > {max_value}. \
                    If this is expected to happen in the test, \
                    create `SystemTestGroup` with `remove_metrics_to_check(\"{name}\")` or \
                    with `update_orchestrator_metrics_to_check(\"{name}\", $max_value)`",
                    self.node_id,
                    value[0],
                );
            }
        });
    }
}

pub struct CanisterInstaller<'a> {
    node: &'a IcNodeSnapshot,
    wasm: Vec<u8>,
    arg: Option<Vec<u8>>,
    cycles_amount: Option<u128>,
    effective_canister_id: PrincipalId,
}

impl<'a> CanisterInstaller<'a> {
    pub fn new<P>(node: &'a IcNodeSnapshot, wasm_name: P) -> Self
    where
        P: AsRef<Path>,
    {
        Self::new_with_raw_wasm(node, load_wasm(wasm_name))
    }

    pub fn new_with_raw_wasm(node: &'a IcNodeSnapshot, wasm: Vec<u8>) -> Self {
        Self {
            wasm,
            arg: None,
            cycles_amount: None,
            effective_canister_id: node.effective_canister_id(),
            node,
        }
    }

    pub fn with_optional_arg(mut self, arg: Option<Vec<u8>>) -> Self {
        self.arg = arg;

        self
    }

    pub fn with_cycles_amount(mut self, cycles_amount: u128) -> Self {
        self.cycles_amount = Some(cycles_amount);

        self
    }

    pub fn with_effective_canister_id(mut self, effective_canister_id: PrincipalId) -> Self {
        self.effective_canister_id = effective_canister_id;

        self
    }

    pub fn block_on_install(self) -> Result<Principal> {
        block_on(self.install())
    }

    pub async fn install(self) -> Result<Principal> {
        let agent = self.node.build_default_agent_async().await;
        // Create a canister.
        let mgr = ManagementCanister::create(&agent);
        let canister_id = mgr
            .create_canister()
            .as_provisional_create_with_amount(self.cycles_amount)
            .with_effective_canister_id(self.effective_canister_id)
            .call_and_wait()
            .await
            .map_err(|err| anyhow!("Couldn't create canister with provisional API: {err}"))?
            .0;

        let mut install_code = mgr.install_code(&canister_id, &self.wasm);
        if let Some(arg) = self.arg {
            install_code = install_code.with_raw_arg(arg)
        }
        install_code
            .call_and_wait()
            .await
            .map_err(|err| anyhow!("Couldn't install canister: {err}"))?;

        Ok(canister_id)
    }
}

pub trait HasTopologySnapshot {
    fn safe_topology_snapshot(&self) -> Result<TopologySnapshot>;
    fn safe_topology_snapshot_by_name(&self, name: &str) -> Result<TopologySnapshot>;
    /// The topology snapshot of every internet computer that has an ic-prep
    /// directory in this environment (`HasIcPrepDir::ic_names`), named or not,
    /// as `(ic_name, snapshot)`. One `Result` per IC, so an IC whose registry
    /// is not written yet does not hide the others.
    fn safe_topology_snapshots(&self) -> Vec<(String, Result<TopologySnapshot>)>;
    fn create_topology_snapshot<S: ToString, P: AsRef<Path>>(
        name: S,
        local_store_path: P,
        env: TestEnv,
    ) -> Result<TopologySnapshot> {
        let local_registry = Arc::new(LocalRegistry::new(
            local_store_path,
            REGISTRY_QUERY_TIMEOUT,
        )?);
        let registry_version = local_registry.get_latest_version();
        Ok(TopologySnapshot {
            local_registry,
            registry_version,
            ic_name: name.to_string(),
            env,
        })
    }

    fn topology_snapshot(&self) -> TopologySnapshot {
        self.safe_topology_snapshot()
            .unwrap_or_else(|e| panic!("Could not save topology snapshot because {e:?}"))
    }
    fn topology_snapshot_by_name(&self, name: &str) -> TopologySnapshot {
        self.safe_topology_snapshot_by_name(name)
            .unwrap_or_else(|e| {
                panic!("Could not save topology snapshot by name {name} because {e:?}")
            })
    }
}

impl HasTopologySnapshot for TestEnv {
    fn safe_topology_snapshot(&self) -> Result<TopologySnapshot> {
        let prep_dir = self
            .prep_dir("")
            .ok_or_else(|| anyhow!("No no-name Internet Computer"))?;
        let local_store_path = prep_dir.registry_local_store_path();
        Self::create_topology_snapshot("", local_store_path, self.clone())
    }

    fn safe_topology_snapshot_by_name(&self, name: &str) -> Result<TopologySnapshot> {
        let prep_dir = self
            .prep_dir(name)
            .ok_or_else(|| anyhow!("No snapshot for internet computer: {name:?}"))?;
        let local_store_path = prep_dir.registry_local_store_path();
        Self::create_topology_snapshot(name, local_store_path, self.clone())
    }

    fn safe_topology_snapshots(&self) -> Vec<(String, Result<TopologySnapshot>)> {
        self.ic_names()
            .into_iter()
            .map(|name| {
                let snapshot = self.safe_topology_snapshot_by_name(&name);
                (name, snapshot)
            })
            .collect()
    }
}

pub trait GetFirstHealthyNodeSnapshot {
    fn get_first_healthy_node_snapshot_where<F: Fn(&SubnetSnapshot) -> bool>(
        &self,
        subnet_pred: F,
    ) -> IcNodeSnapshot;

    fn get_first_healthy_node_snapshot_from_nth_subnet_where<F: Fn(&SubnetSnapshot) -> bool>(
        &self,
        subnet_pred: F,
        n: usize,
    ) -> IcNodeSnapshot;

    fn get_first_healthy_node_snapshot(&self) -> IcNodeSnapshot;
    fn get_first_healthy_application_node_snapshot(&self) -> IcNodeSnapshot;
    fn get_first_healthy_system_node_snapshot(&self) -> IcNodeSnapshot;
    fn get_first_healthy_verified_application_node_snapshot(&self) -> IcNodeSnapshot;
    fn get_first_healthy_nns_node_snapshot(&self) -> IcNodeSnapshot;
    fn get_first_healthy_non_nns_node_snapshot(&self) -> IcNodeSnapshot;
    fn get_first_healthy_system_but_not_nns_node_snapshot(&self) -> IcNodeSnapshot;
}

impl<T: HasTopologySnapshot> GetFirstHealthyNodeSnapshot for T {
    fn get_first_healthy_node_snapshot_where<F: Fn(&SubnetSnapshot) -> bool>(
        &self,
        subnet_pred: F,
    ) -> IcNodeSnapshot {
        self.get_first_healthy_node_snapshot_from_nth_subnet_where(subnet_pred, 0)
    }
    fn get_first_healthy_node_snapshot_from_nth_subnet_where<F: Fn(&SubnetSnapshot) -> bool>(
        &self,
        subnet_pred: F,
        n: usize,
    ) -> IcNodeSnapshot {
        let subnet = self
            .topology_snapshot()
            .subnets()
            .filter(subnet_pred)
            .nth(n)
            .expect("Expected there to be at least one subnet that matched the predicate!");

        let random_node = subnet
            .nodes()
            .next()
            .expect("Expected there to be at least one node in the subnet!");

        random_node.await_status_is_healthy().unwrap_or_else(|e| {
            panic!(
                "Expected random node {:?} to be healthy but got error {e:?}",
                random_node.node_id
            )
        });
        random_node
    }
    fn get_first_healthy_node_snapshot(&self) -> IcNodeSnapshot {
        self.get_first_healthy_node_snapshot_where(|_| true)
    }
    fn get_first_healthy_application_node_snapshot(&self) -> IcNodeSnapshot {
        self.get_first_healthy_node_snapshot_where(|s| s.subnet_type() == SubnetType::Application)
    }
    fn get_first_healthy_system_node_snapshot(&self) -> IcNodeSnapshot {
        self.get_first_healthy_node_snapshot_where(|s| s.subnet_type() == SubnetType::System)
    }
    fn get_first_healthy_verified_application_node_snapshot(&self) -> IcNodeSnapshot {
        self.get_first_healthy_node_snapshot_where(|s| {
            s.subnet_type() == SubnetType::VerifiedApplication
        })
    }
    fn get_first_healthy_nns_node_snapshot(&self) -> IcNodeSnapshot {
        let root_subnet_id = self.topology_snapshot().root_subnet_id();
        self.get_first_healthy_node_snapshot_where(|s| s.subnet_id == root_subnet_id)
    }
    fn get_first_healthy_non_nns_node_snapshot(&self) -> IcNodeSnapshot {
        let root_subnet_id = self.topology_snapshot().root_subnet_id();
        self.get_first_healthy_node_snapshot_where(|s| s.subnet_id != root_subnet_id)
    }
    fn get_first_healthy_system_but_not_nns_node_snapshot(&self) -> IcNodeSnapshot {
        let root_subnet_id = self.topology_snapshot().root_subnet_id();
        self.get_first_healthy_node_snapshot_where(|s| {
            s.subnet_type() == SubnetType::System && s.subnet_id != root_subnet_id
        })
    }
}

pub trait HasRegistryLocalStore {
    fn registry_local_store_path(&self, name: &str) -> Option<PathBuf>;
}

impl HasRegistryLocalStore for TestEnv {
    fn registry_local_store_path(&self, name: &str) -> Option<PathBuf> {
        self.prep_dir(name).map(|d| d.registry_local_store_path())
    }
}

pub trait HasFarmUrl {
    fn get_farm_url(&self) -> Result<Url>;
}

impl<T: HasTestEnv> HasFarmUrl for T {
    fn get_farm_url(&self) -> Result<Url> {
        let dep_rel_path = "farm_base_url";
        let url = read_dependency_to_string(dep_rel_path)
            .unwrap_or_else(|_| FarmBaseUrl::read_attribute(&self.test_env()).to_string());
        Ok(Url::parse(&url)?)
    }
}

/// Returns the build version specified by the build. May be an actual version or a
/// placeholder version. See build files for exact semantics.
pub fn get_ic_build_version() -> ReplicaVersion {
    ReplicaVersion::try_from(read_dependency_from_env_to_string("IC_VERSION_FILE").unwrap())
        .expect("Invalid ReplicaVersion")
}

pub fn get_mainnet_nns_revision() -> Result<ReplicaVersion> {
    let replica_version = ReplicaVersion::try_from(
        std::env::var("MAINNET_NNS_GUESTOS_REVISION_ENV")
            .expect("could not read mainnet nns version from environment"),
    )?;

    Ok(replica_version)
}

pub fn get_mainnet_application_subnet_revision() -> Result<ReplicaVersion> {
    let replica_version = ReplicaVersion::try_from(
        std::env::var("MAINNET_APP_GUESTOS_REVISION_ENV")
            .expect("could not read mainnet application subnet version from environment"),
    )?;

    Ok(replica_version)
}

pub fn get_build_setupos_config_image_tool() -> PathBuf {
    get_dependency_path_from_env("ENV_DEPS__SETUPOS_BUILD_CONFIG")
}

pub trait HasGroupSetup {
    fn create_group_setup(&self, group_base_name: String, no_group_ttl: bool);
}

/// Name of the environment variable that controls the VM allocation mode used
/// when creating a Farm group. The value must match one of the serde rename
/// strings of [`VmAllocationMode`] (e.g. `performanceOptimizedAllocation`).
const VM_ALLOCATION_MODE_ENV_VAR: &str = "VM_ALLOCATION_MODE";

fn vm_allocation_mode_from_env() -> Option<VmAllocationMode> {
    let raw = match std::env::var(VM_ALLOCATION_MODE_ENV_VAR) {
        Ok(v) if !v.is_empty() => v,
        _ => return None,
    };
    let mode = serde_json::from_value::<VmAllocationMode>(serde_json::Value::String(raw.clone()))
        .unwrap_or_else(|e| {
            panic!(
                "Invalid value {raw:?} for environment variable {VM_ALLOCATION_MODE_ENV_VAR}: {e}"
            )
        });
    Some(mode)
}

/// Name of the environment variable that controls whether the Farm group is
/// created with a required host feature restricting allocation to the local
/// DC, i.e. the DC of the machine running the test as specified by the `DC`
/// environment variable. Accepted values are `1`/`true` and `0`/`false`.
const ALLOCATE_TESTNET_TO_LOCAL_DC_ENV_VAR: &str = "ALLOCATE_TESTNET_TO_LOCAL_DC";

fn allocate_testnet_to_local_dc_from_env() -> bool {
    let raw = match std::env::var(ALLOCATE_TESTNET_TO_LOCAL_DC_ENV_VAR) {
        Ok(v) if !v.is_empty() => v,
        _ => return false,
    };
    match raw.as_str() {
        "1" | "true" => true,
        "0" | "false" => false,
        _ => panic!(
            "Invalid value {raw:?} for environment variable {ALLOCATE_TESTNET_TO_LOCAL_DC_ENV_VAR}: \
             accepted values are \"1\", \"true\", \"0\" and \"false\""
        ),
    }
}

impl HasGroupSetup for TestEnv {
    fn create_group_setup(&self, group_base_name: String, no_group_ttl: bool) {
        let log = self.logger();
        let vm_allocation_mode = vm_allocation_mode_from_env();
        if GroupSetup::attribute_exists(self) {
            let group_setup = GroupSetup::read_attribute(self);
            info!(
                log,
                "Group {} already set up.", group_setup.infra_group_name
            );
        } else {
            // GROUP_TTL should be enough for the setup task to allocate the group on SystemTestBackend::Farm
            // Afterwards, the group's TTL should be bumped via a keepalive task
            let timeout = if no_group_ttl { None } else { Some(GROUP_TTL) };
            let group_setup = GroupSetup::new(group_base_name.clone(), timeout);
            match SystemTestBackend::read_attribute(self) {
                SystemTestBackend::Farm => {
                    let required_host_features = allocate_testnet_to_local_dc_from_env()
                        .then(|| std::env::var("DC").ok())
                        .flatten()
                        .map(|dc| vec![HostFeature::DC(dc)])
                        .unwrap_or_default();
                    info!(
                        log,
                        "Creating group {} with required_host_features: {:?} and vm_allocation_mode: {:?} ...",
                        group_setup.infra_group_name,
                        required_host_features,
                        vm_allocation_mode,
                    );

                    let farm_base_url = FarmBaseUrl::read_attribute(self);
                    let farm = Farm::new(farm_base_url.into(), self.logger());
                    let group_spec = GroupSpec {
                        vm_allocation_mode,
                        required_host_features,
                        preferred_network: None,
                        metadata: None,
                    };
                    farm.create_group(
                        &group_setup.group_base_name,
                        &group_setup.infra_group_name,
                        group_setup.group_timeout,
                        group_spec,
                    )
                    .unwrap();
                }
                SystemTestBackend::Local => {
                    info!(
                        log,
                        "Creating local group {} ...", group_setup.infra_group_name,
                    );
                    let backend = crate::driver::local_backend::LocalBackend::from_test_env(self)
                        .expect("LocalBackend::from_test_env failed");
                    backend
                        .create_group(&group_setup.infra_group_name)
                        .expect("LocalBackend::create_group failed");
                }
            };
            group_setup.write_attribute(self);
            self.ssh_keygen().expect("ssh key generation failed");
            emit_group_event(&log, &group_setup.infra_group_name);
        }
    }
}

/// All test env objects are associated with the test env itself and thus should
/// implement this trait.
pub trait HasTestEnv {
    /// Returns a TestEnv associated with a given object.
    fn test_env(&self) -> TestEnv;
}

impl HasTestEnv for TestEnv {
    fn test_env(&self) -> TestEnv {
        self.clone()
    }
}

impl HasTestEnv for IcNodeSnapshot {
    fn test_env(&self) -> TestEnv {
        self.env.clone()
    }
}

impl HasTestEnv for SubnetSnapshot {
    fn test_env(&self) -> TestEnv {
        self.env.clone()
    }
}

impl HasTestEnv for TopologySnapshot {
    fn test_env(&self) -> TestEnv {
        self.env.clone()
    }
}

/// Returns the name of the Internet Computer instance that this object is
/// associated with.
///
/// In case of the no-name Internet Computer the empty string is returned.
pub trait HasIcName: HasTestEnv {
    fn ic_name(&self) -> String;
}

impl HasIcName for TopologySnapshot {
    fn ic_name(&self) -> String {
        self.ic_name.clone()
    }
}

impl HasIcName for SubnetSnapshot {
    fn ic_name(&self) -> String {
        self.ic_name.clone()
    }
}

impl HasIcName for IcNodeSnapshot {
    fn ic_name(&self) -> String {
        self.ic_name.clone()
    }
}

pub fn get_dependency_path<P: AsRef<Path>>(p: P) -> PathBuf {
    p.as_ref().to_path_buf()
}

/// Return the (actual) path of the (runfiles-relative) artifact in environment variable `v`.
pub fn get_dependency_path_from_env(v: &str) -> PathBuf {
    let path_from_env =
        std::env::var(v).unwrap_or_else(|_| panic!("Environment variable {v} not set"));
    get_dependency_path(path_from_env)
}

pub fn read_dependency_to_string<P: AsRef<Path>>(p: P) -> Result<String> {
    let dep_path = get_dependency_path(p);
    if dep_path.exists() {
        let result = fs::read_to_string(&dep_path)
            .unwrap_or_else(|e| panic!("Couldn't read content of the {dep_path:?} file: {e:?}"))
            .trim_end()
            .to_string();
        Ok(result)
    } else {
        Err(anyhow!("Couldn't find dependency {dep_path:?}"))
    }
}

pub fn read_dependency_from_env_to_string(v: &str) -> Result<String> {
    let path_from_env =
        std::env::var(v).unwrap_or_else(|_| panic!("Environment variable {v} not set"));
    read_dependency_to_string(path_from_env)
}

pub fn load_wasm<P: AsRef<Path>>(p: P) -> Vec<u8> {
    let mut wasm_bytes = std::fs::read(get_dependency_path(&p))
        .unwrap_or_else(|e| panic!("Could not read WASM from {:?}: {e:?}", p.as_ref()));

    if p.as_ref().extension().unwrap() == "wat" {
        wasm_bytes = wat::parse_bytes(&wasm_bytes)
            .expect("Could not compile wat to wasm")
            .to_vec();
    }

    if wasm_bytes.is_empty() {
        panic!("WASM read from {:?} was empty", p.as_ref());
    }

    if !(wasm_bytes.starts_with(WASM_MAGIC_BYTES)
        || wasm_bytes.starts_with(GZIPPED_WASM_MAGIC_BYTES))
    {
        let ff: [u8; 4] = wasm_bytes[..4]
            .try_into()
            .expect("fewer than 4 bytes in wasm");
        panic!(
            "Invalid magic bytes for wasm module: {:?} (first four bytes read as {ff:?})",
            p.as_ref()
        );
    }
    wasm_bytes
}

pub fn execute_bash_script_from_session(session: &Session, script: &str) -> Result<String> {
    let mut channel = session.channel_session()?;
    channel.exec("bash").map_err(|e| {
        anyhow::anyhow!("Failed to execute bash on SSH channel: {:?}. This may occur during system reboot or network instability.", e)
    })?;

    channel.write_all(script.as_bytes())?;
    channel.flush()?;
    channel.send_eof()?;
    let mut out = String::new();
    channel.read_to_string(&mut out)?;
    let mut err = String::new();
    channel.stderr().read_to_string(&mut err)?;
    // The server may send the exit status after its EOF but always before closing the channel.
    // Wait for the close, as otherwise exit_status() may return its default of 0.
    channel.wait_close().map_err(|e| {
        anyhow!(
            "block_on_bash_script: failed to wait for the channel to close: {e}. Output: {out} Err: {err}"
        )
    })?;
    let exit_status = channel.exit_status()?;
    if exit_status != 0 {
        bail!("block_on_bash_script: exit_status = {exit_status:?}. Output: {out} Err: {err}");
    }
    Ok(out)
}

#[async_trait]
pub trait SshSession: HasTestEnv {
    /// Return the address of the SSH server to connect to.
    fn get_host_ip(&self) -> Result<IpAddr>;

    /// Return an SSH session to the machine referenced from self authenticating with the given user.
    fn get_ssh_session(&self) -> Result<Session> {
        let env = self.test_env();
        let ip = self.get_host_ip()?;

        get_ssh_session_from_env(&env, ip).context("Failed to get SSH session")
    }

    /// Return an SSH session to the machine referenced from self authenticating with the given user.
    /// This is the async version of `get_ssh_session`.
    async fn get_ssh_session_async(&self) -> Result<Session> {
        let env = self.test_env();
        let ip = self.get_host_ip()?;

        tokio::task::spawn_blocking(move || {
            get_ssh_session_from_env(&env, ip).context("Failed to get SSH session")
        })
        .await
        .expect("Getting SSH session task panicked")
    }

    /// Convenience wrapper for `block_on_ssh_session_with_timeout` with a default timeout.
    fn block_on_ssh_session(&self) -> Result<Session> {
        self.block_on_ssh_session_with_timeout(SSH_RETRY_TIMEOUT)
    }

    /// Try a number of times to establish an SSH session to the machine referenced from self authenticating with the given user.
    fn block_on_ssh_session_with_timeout(&self, timeout: Duration) -> Result<Session> {
        let ip = self.get_host_ip()?;
        retry_with_msg!(
            format!("get_ssh_session to {ip}"),
            self.test_env().logger(),
            timeout,
            RETRY_BACKOFF,
            || { self.get_ssh_session() }
        )
    }

    /// Try a number of times to establish an SSH session to the machine referenced from self authenticating with the given user.
    /// This is the async version of `block_on_ssh_session`.
    async fn block_on_ssh_session_async(&self) -> Result<Session> {
        let ip = self.get_host_ip()?;
        retry_with_msg_async!(
            format!("get_ssh_session to {ip}"),
            &self.test_env().logger(),
            SSH_RETRY_TIMEOUT,
            RETRY_BACKOFF,
            || self.get_ssh_session_async()
        )
        .await
    }

    fn block_on_bash_script(&self, script: &str) -> Result<String> {
        let session = self.block_on_ssh_session()?;
        execute_bash_script_from_session(&session, script)
    }

    async fn block_on_bash_script_async(&self, script: &str) -> Result<String> {
        let session = self.block_on_ssh_session_async().await?;
        let script = script.to_string();
        tokio::task::spawn_blocking(move || execute_bash_script_from_session(&session, &script))
            .await
            .expect("Executing bash script task panicked")
    }

    fn block_on_bash_script_from_session(&self, session: &Session, script: &str) -> Result<String> {
        execute_bash_script_from_session(session, script)
    }

    /// Is it accessible via ssh with the `admin` user.
    /// Waits until connection is ready.
    fn await_can_login_as_admin_via_ssh(&self) -> Result<()> {
        let sess = self.block_on_ssh_session()?;
        let mut channel = sess.channel_session()?;
        channel.exec("echo ready")?;
        let mut s = String::new();
        channel.read_to_string(&mut s)?;
        if s.trim() == "ready" {
            Ok(())
        } else {
            bail!("Failed receive from ssh session")
        }
    }
}

pub trait RetrieveIpv4Addr {
    /// Try a number of times to retrieve the IPv4 address from the machine referenced from self.
    fn block_on_ipv4_from_session(&self, session: &Session) -> Result<Ipv4Addr>;

    /// Try a number of times to retrieve the IPv4 address from the machine referenced from self.
    fn block_on_ipv4(&self) -> Result<Ipv4Addr>;
}

impl HasVmName for IcNodeSnapshot {
    fn vm_name(&self) -> String {
        self.node_id.to_string()
    }
}

pub trait HasVmName {
    /// Returns a name of an associated VM.
    fn vm_name(&self) -> String;
}

pub trait HasMetricsUrl {
    fn get_metrics_url(&self) -> Option<Url>;
}

impl HasMetricsUrl for IcNodeSnapshot {
    fn get_metrics_url(&self) -> Option<Url> {
        let node_record = self.raw_node_record();
        node_record.http.map(|me| {
            let mut url = IcNodeSnapshot::http_endpoint_to_url(&me);
            let _ = url.set_port(Some(REPLICA_METRICS_PORT));
            url
        })
    }
}

/// Any entity (boundary node or IC node) that exposes a public API over http
/// implements this trait.
#[async_trait]
pub trait HasPublicApiUrl: HasTestEnv + Send + Sync {
    fn get_public_url(&self) -> Url;

    /// The ip address the domain in `get_public_url` should resolve to
    fn get_public_addr(&self) -> SocketAddr;

    /// Should return `true` to signal that invalid TLS certs will be used
    fn uses_snake_oil_certs(&self) -> bool {
        false
    }

    fn uses_dns(&self) -> bool {
        false
    }

    fn status(&self) -> Result<HttpStatusResponse> {
        block_on(self.status_async())
    }

    async fn status_async(&self) -> Result<HttpStatusResponse> {
        let url = self.get_public_url();
        let addr = self.get_public_addr();

        let client = reqwest::Client::builder()
            .danger_accept_invalid_certs(self.uses_snake_oil_certs())
            .timeout(READY_RESPONSE_TIMEOUT);
        let client = match (self.uses_dns(), url.domain()) {
            (false, Some(domain)) => client.resolve(domain, addr),
            _ => client,
        };
        let response = client
            .build()
            .expect("cannot build a reqwest client")
            .get(url.join("api/v2/status").expect("failed to join URLs"))
            .send()
            .await?;

        let status = response.status();
        let body = response
            .bytes()
            .await
            .context("failed to read the body of the status response")?
            .to_vec();
        if status.is_client_error() || status.is_server_error() {
            bail!(
                "status check failed with {status}: `{}`",
                String::from_utf8_lossy(&body)
            );
        }

        let cbor_response =
            serde_cbor::from_slice(&body).context("the status response is not encoded as CBOR")?;
        serde_cbor::value::from_value::<HttpStatusResponse>(cbor_response)
            .context("failed to deserialize the status response to HttpStatusResponse")
    }

    /// The status-endpoint reports `healthy`.
    fn status_is_healthy(&self) -> Result<bool> {
        block_on(self.status_is_healthy_async())
    }

    async fn status_is_healthy_async(&self) -> Result<bool> {
        match self.status_async().await {
            Ok(s) if s.replica_health_status.is_some() => {
                let healthy = Some(ReplicaHealthStatus::Healthy) == s.replica_health_status;
                if !healthy {
                    info!(
                        self.test_env().logger(),
                        "Replica not yet healthy, status: {}",
                        s.replica_health_status
                            .map(|s| s.as_ref().to_string())
                            .unwrap_or("unknown".to_string())
                    );
                }
                Ok(healthy)
            }
            Ok(_) => {
                warn!(
                    self.test_env().logger(),
                    "Health status not set in status response!"
                );
                Ok(false)
            }
            Err(e) => Err(e), // return the error, don't log it too.
        }
    }

    /// Waits until the is_healthy() returns true
    fn await_status_is_healthy(&self) -> Result<()> {
        block_on(self.await_status_is_healthy_async())
    }

    async fn await_status_is_healthy_async(&self) -> Result<()> {
        self.await_status_is_healthy_with_retries_async(READY_WAIT_TIMEOUT, RETRY_BACKOFF)
            .await
    }

    async fn await_status_is_healthy_with_retries_async(
        &self,
        timeout: Duration,
        backoff: Duration,
    ) -> Result<()> {
        retry_with_msg_async!(
            &format!("await_status_is_healthy of {}", self.get_public_url()),
            &self.test_env().logger(),
            timeout,
            backoff,
            || async {
                self.status_is_healthy_async()
                    .await
                    .and_then(|s| if !s { bail!("Not ready!") } else { Ok(()) })
            }
        )
        .await
    }

    /// Checks if the Orchestrator dashboard endpoint is accessible
    fn is_orchestrator_dashboard_accessible(ip: Ipv6Addr, timeout_secs: u64) -> bool {
        let dashboard_endpoint = format!("http://[{ip}]:7070");

        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(timeout_secs))
            .build()
            .expect("Failed to build HTTP client");

        let resp = match client.get(&dashboard_endpoint).send() {
            Ok(resp) => resp,
            Err(e) => {
                eprintln!("Failed to send request: {e}");
                return false;
            }
        };

        if !resp.status().is_success() {
            eprintln!(
                "Orchestrator dashboard returned non-success status: {}",
                resp.status()
            );
            return false;
        }

        resp.text().is_ok()
    }

    /// Waits until the is_healthy() returns an error three times in a row
    fn await_status_is_unavailable(&self) -> Result<()> {
        let mut count = 0;
        retry_with_msg!(
            &format!("await_status_is_unavailable of {}", self.get_public_url()),
            self.test_env().logger(),
            READY_WAIT_TIMEOUT,
            RETRY_BACKOFF,
            || match self.status_is_healthy() {
                Err(_) => {
                    count += 1;
                    if count >= 3 {
                        Ok(())
                    } else {
                        Err(anyhow!("Status was unavailable {count} times in a row."))
                    }
                }
                Ok(_) => {
                    count = 0;
                    Err(anyhow!("Status is still available"))
                }
            }
        )
    }

    /// Waits until the Orchestrator dashboard endpoint is accessible
    fn await_orchestrator_dashboard_accessible(&self) -> anyhow::Result<()> {
        let mut count = 0;
        retry_with_msg!(
            &format!(
                "await_orchestrator_dashboard_accessible for {}",
                self.get_public_addr().ip()
            ),
            self.test_env().logger(),
            READY_WAIT_TIMEOUT,
            RETRY_BACKOFF,
            || {
                let ip = match self.get_public_addr().ip() {
                    IpAddr::V6(ip) => ip,
                    IpAddr::V4(_) => panic!("Expected IPv6 address"),
                };
                if Self::is_orchestrator_dashboard_accessible(ip, 5) {
                    Ok(())
                } else {
                    count += 1;
                    Err(anyhow::anyhow!(
                        "Orchestrator dashboard not available, attempt {count}"
                    ))
                }
            }
        )
    }

    fn build_default_agent(&self) -> Agent {
        block_on(self.build_default_agent_async())
    }

    fn with_default_agent<F, Fut, R>(&self, op: F) -> R
    where
        F: FnOnce(Agent) -> Fut + 'static,
        Fut: Future<Output = R>,
    {
        block_on(async move {
            let agent = self.build_default_agent_async().await;
            op(agent).await
        })
    }

    async fn build_default_agent_async(&self) -> Agent {
        self.try_build_default_agent_async()
            .await
            .expect("Could not create agent")
    }

    async fn try_build_default_agent_async(&self) -> Result<Agent, AgentError>;
}

#[async_trait]
impl HasPublicApiUrl for IcNodeSnapshot {
    fn get_public_url(&self) -> Url {
        let node_record = self.raw_node_record();

        // API boundary nodes listen on port 443, while replicas listen on port 8080
        if self.is_api_boundary_node() {
            match self.get_ip_addr() {
                IpAddr::V4(ipv4) => Url::parse(&format!("https://{ipv4}")).unwrap(),
                IpAddr::V6(ipv6) => Url::parse(&format!("https://[{ipv6}]")).unwrap(),
            }
        } else {
            IcNodeSnapshot::http_endpoint_to_url(&node_record.http.expect("Node doesn't have URL"))
        }
    }

    fn get_public_addr(&self) -> SocketAddr {
        let node_record = self.raw_node_record();
        let connection_endpoint = node_record.http.expect("Node doesn't have URL");
        SocketAddr::new(
            IpAddr::from_str(&connection_endpoint.ip_addr).expect("Missing IP address in the node"),
            0,
        )
    }

    fn uses_snake_oil_certs(&self) -> bool {
        let node_record = self.raw_node_record();
        node_record.domain.is_some()
    }

    async fn try_build_default_agent_async(&self) -> Result<Agent, AgentError> {
        let url = self.get_public_url().to_string();
        create_agent(&url).await
    }
}

#[derive(Default, Clone)]
pub struct NnsCustomizations {
    /// Summarizes the custom parameters that a newly installed NNS should have.
    pub ledger_balances: Option<HashMap<AccountIdentifier, Tokens>>,
    pub neurons: Option<Vec<Neuron>>,
    pub install_at_ids: bool,
    pub registry_canister_init_payload: RegistryCanisterInitPayload,
    /// Optional init args for the engine controller canister. When `Some`,
    /// installed in place of the canister's hard-coded defaults.
    pub engine_controller_init_args:
        Option<ic_nns_test_utils::itest_helpers::EngineControllerInitArgs>,
}

impl NnsCustomizations {
    pub fn with_balance(mut self, account_identifier: AccountIdentifier, amount: Tokens) -> Self {
        self.ledger_balances
            .get_or_insert_default()
            .insert(account_identifier, amount);
        self
    }
}

pub struct NnsInstallationBuilder {
    customizations: NnsCustomizations,
    installation_timeout: Duration,
    is_subnet_rental_canister_enabled: bool,
    is_exchange_rate_canister_enabled: bool,
}

impl Default for NnsInstallationBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl NnsInstallationBuilder {
    pub fn new() -> Self {
        Self {
            customizations: NnsCustomizations::default(),
            installation_timeout: NNS_CANISTER_INSTALL_TIMEOUT,
            is_subnet_rental_canister_enabled: false,
            is_exchange_rate_canister_enabled: false,
        }
    }

    pub fn with_overall_timeout(mut self, duration: Duration) -> Self {
        self.installation_timeout = duration;
        self
    }

    pub fn at_ids(mut self) -> Self {
        self.customizations.install_at_ids = true;
        self
    }

    pub fn with_customizations(mut self, customizations: NnsCustomizations) -> Self {
        self.customizations = customizations;
        self
    }

    pub fn with_subnet_rental_canister(mut self) -> Self {
        self.is_subnet_rental_canister_enabled = true;
        self
    }

    pub fn with_engine_controller_init_args(
        mut self,
        args: ic_nns_test_utils::itest_helpers::EngineControllerInitArgs,
    ) -> Self {
        self.customizations.engine_controller_init_args = Some(args);
        self
    }

    /// WARNING: Due to technical limitations, this does not actually cause
    /// Exchange Rate canister (XRC) to be created. Rather, this just makes the
    /// Cycles Minting canister aware of the XRC. Creating XRC is done outside
    /// of Self. The technical limitation is related to the fact that XRC is NOT
    /// hosted on the NNS subnet, but rather on the II subnet.
    pub fn with_exchange_rate_canister(mut self) -> Self {
        self.is_exchange_rate_canister_enabled = true;
        self
    }

    pub fn with_balance(mut self, account_identifier: AccountIdentifier, amount: Tokens) -> Self {
        self.customizations = self.customizations.with_balance(account_identifier, amount);
        self
    }

    pub fn install(&self, node: &IcNodeSnapshot, test_env: &TestEnv) -> Result<()> {
        let log = test_env.logger();
        let ic_name = node.ic_name();
        let url = node.get_public_url();
        let prep_dir = match test_env.prep_dir(&ic_name) {
            Some(v) => v,
            None => bail!("Prep Dir for IC {:?} does not exist.", ic_name),
        };
        let nns_subnet_id = node
            .subnet_id()
            .expect("NNS installation node must belong to a subnet");
        info!(log, "Wait for node reporting healthy status");
        node.await_status_is_healthy().unwrap();

        let install_future = install_nns_canisters(&log, url, &prep_dir, self, nns_subnet_id);
        block_on(async {
            let timeout_result =
                tokio::time::timeout(self.installation_timeout, install_future).await;
            if timeout_result.is_err() {
                panic!(
                    "nns canisters were not installed within timeout of {} sec",
                    self.installation_timeout.as_secs()
                );
            }
        });
        Ok(())
    }
}

/// Installs the registry canister on the NNS subnet, initializing it with the testnet's topology.
///
/// An optional `customize` closure allows additional registry init parameters to be set. Any mutations
/// will be added _after_ the initial mutations.
pub fn install_registry_canister_with_testnet_topology(
    env: &TestEnv,
    customize: Option<impl FnOnce(&mut RegistryCanisterInitPayloadBuilder)>,
) {
    let node = env.get_first_healthy_nns_node_snapshot();
    let url = node.get_public_url();
    let prep_dir = env
        .prep_dir(&node.ic_name())
        .expect("Prep Dir does not exist");

    let registry_local_store = prep_dir.registry_local_store_path();
    let initial_mutations = read_initial_mutations_from_local_store_dir(&registry_local_store);

    let mut builder = RegistryCanisterInitPayloadBuilder::new();
    for mutation in initial_mutations {
        builder.push_init_mutate_request(mutation);
    }
    if let Some(f) = customize {
        f(&mut builder)
    }

    let registry_init_payload = builder.build();

    let agent = InternalAgent::new(
        url,
        Sender::from_keypair(&ic_test_identity::TEST_IDENTITY_KEYPAIR),
    );
    let runtime = Runtime::Remote(RemoteTestRuntime {
        agent,
        effective_canister_id: REGISTRY_CANISTER_ID.into(),
    });

    block_on(async {
        let mut canister = runtime
            .create_canister_max_cycles_with_retries()
            .await
            .expect("Failed to create registry canister");
        assert_eq!(
            canister.canister_id(),
            REGISTRY_CANISTER_ID,
            "Failed to create registry canister at expected ID 0. Call this method before creating any other canisters."
        );
        itest_helpers::install_registry_canister(&mut canister, registry_init_payload).await;
    });
}

pub trait HasRegistryVersion {
    fn get_registry_version(&self) -> RegistryVersion;
}

impl HasRegistryVersion for TopologySnapshot {
    fn get_registry_version(&self) -> RegistryVersion {
        self.registry_version
    }
}

impl HasRegistryVersion for SubnetSnapshot {
    fn get_registry_version(&self) -> RegistryVersion {
        self.registry_version
    }
}

impl HasRegistryVersion for IcNodeSnapshot {
    fn get_registry_version(&self) -> RegistryVersion {
        self.registry_version
    }
}

/// A node container is implemented for structures in the topology that contain
/// nodes.
pub trait IcNodeContainer {
    /// Returns an iterator of IC nodes. Note that, this might include
    /// unassigned nodes if called on [TopologySnapshot], for example.
    fn nodes(&self) -> Box<dyn Iterator<Item = IcNodeSnapshot>>;

    fn await_all_nodes_healthy(&self) -> Result<()>;
}

impl IcNodeContainer for SubnetSnapshot {
    fn nodes(&self) -> Box<dyn Iterator<Item = IcNodeSnapshot>> {
        let node_ids = self
            .local_registry
            .get_node_ids_on_subnet(self.subnet_id, self.registry_version)
            .unwrap_result(
                self.registry_version,
                &format!("node_ids_on_subnet(subnet_id={})", self.subnet_id),
            );

        Box::new(
            node_ids
                .into_iter()
                .map(|node_id| IcNodeSnapshot {
                    node_id,
                    ic_name: self.ic_name.clone(),
                    registry_version: self.registry_version,
                    local_registry: self.local_registry.clone(),
                    env: self.env.clone(),
                })
                .collect::<Vec<_>>()
                .into_iter(),
        )
    }

    fn await_all_nodes_healthy(&self) -> Result<()> {
        let mut jhs = vec![];
        for node in self.nodes() {
            jhs.push(std::thread::spawn(move || node.await_status_is_healthy()));
        }
        #[allow(clippy::needless_collect)]
        let res: Vec<_> = jhs.into_iter().map(|j| j.join().unwrap()).collect();
        res.into_iter().try_for_each(|x| x)
    }
}

/* ### VM Control ### */

pub trait VmControl {
    fn kill(&self);
    fn reboot(&self);
    fn start(&self);
}

pub enum HostedVm {
    Farm {
        farm: Farm,
        group_name: String,
        vm_name: String,
    },
    Local {
        backend: Arc<crate::driver::local_backend::LocalBackend>,
        group_name: String,
        vm_name: String,
    },
}

/// VmControl enables a user to interact with VMs, i.e. change their state.
/// All functions belonging to this trait crash if a respective operation is for any reason
/// unsuccessful.
impl VmControl for HostedVm {
    fn kill(&self) {
        match self {
            HostedVm::Farm {
                farm,
                group_name,
                vm_name,
            } => farm
                .destroy_vm(group_name, vm_name)
                .expect("could not kill VM"),
            HostedVm::Local {
                backend,
                group_name,
                vm_name,
            } => backend
                .destroy_vm(group_name, vm_name)
                .expect("could not kill VM"),
        }
    }

    fn reboot(&self) {
        match self {
            HostedVm::Farm {
                farm,
                group_name,
                vm_name,
            } => farm
                .reboot_vm(group_name, vm_name)
                .expect("could not reboot VM"),
            HostedVm::Local {
                backend,
                group_name,
                vm_name,
            } => backend
                .reboot_vm(group_name, vm_name)
                .expect("could not reboot VM"),
        }
    }

    fn start(&self) {
        match self {
            HostedVm::Farm {
                farm,
                group_name,
                vm_name,
            } => farm
                .start_vm(group_name, vm_name)
                .expect("could not start VM"),
            HostedVm::Local {
                backend,
                group_name,
                vm_name,
            } => backend
                .start_vm(group_name, vm_name)
                .expect("could not start VM"),
        }
    }
}

pub trait HasVm {
    /// Returns a handle used for controlling a VM, i.e. starting, stopping and rebooting.
    fn vm(&self) -> Box<dyn VmControl>;
}

impl<T> HasVm for T
where
    T: HasTestEnv + HasVmName,
{
    /// Returns a handle used for controlling a VM, i.e. starting, stopping and rebooting.
    fn vm(&self) -> Box<dyn VmControl> {
        let env = self.test_env();
        let pot_setup = GroupSetup::read_attribute(&env);
        let vm_name = self.vm_name();
        let group_name = pot_setup.infra_group_name;

        match SystemTestBackend::read_attribute(&env) {
            SystemTestBackend::Farm => {
                let farm_base_url = self.get_farm_url().unwrap();
                let farm = Farm::new(farm_base_url, env.logger());
                Box::new(HostedVm::Farm {
                    farm,
                    group_name,
                    vm_name,
                })
            }
            SystemTestBackend::Local => {
                let backend = crate::driver::local_backend::LocalBackend::from_test_env(&env)
                    .expect("LocalBackend::from_test_env failed");
                Box::new(HostedVm::Local {
                    backend,
                    group_name,
                    vm_name,
                })
            }
        }
    }
}

pub fn get_ssh_session_from_env(env: &TestEnv, ip: IpAddr) -> Result<Session> {
    let tcp = TcpStream::connect_timeout(&SocketAddr::new(ip, 22), TCP_CONNECT_TIMEOUT)?;
    let mut sess = Session::new()?;
    sess.set_tcp_stream(tcp);
    // Set a timeout for the SSH handshake and authentication to prevent
    // indefinite hangs when the remote host accepts TCP but stalls during
    // the SSH protocol exchange.
    sess.set_timeout(30_000);
    sess.handshake()?;
    let priv_key_path = env
        .get_path(SSH_AUTHORIZED_PRIV_KEYS_DIR)
        .join(SSH_USERNAME);
    sess.userauth_pubkey_file(SSH_USERNAME, None, priv_key_path.as_path(), None)?;
    // Clear the timeout so subsequent operations on this session
    // (e.g. long-running commands) are not subject to the handshake timeout.
    sess.set_timeout(0);
    Ok(sess)
}

impl SshSession for IcNodeSnapshot {
    fn get_host_ip(&self) -> Result<IpAddr> {
        let node_record = self.raw_node_record();
        let connection_endpoint = node_record.http.unwrap();
        IpAddr::from_str(&connection_endpoint.ip_addr).context("Failed to parse IP address")
    }
}

/* ### Auxiliary functions & helpers ### */

/// Try executing the given closure of type `FnMut() -> Result<R>` but retry in case it returns an `Err`.
/// Don't use `panic!` in your closure if you need it to be retried. Return an `Err` instead.
/// The macro will also log the given message before attempting to execute the closure, every time it's being retried and when it succceeds.
/// The log messages will include the source file path and code location of the macro call site.
#[macro_export]
macro_rules! retry_with_msg {
    ($msg:expr_2021, $log:expr_2021, $timeout:expr_2021, $backoff:expr_2021, $f:expr_2021) => {
        $crate::driver::test_env_api::retry(
            format!("{} [{}:{}]", $msg, file!(), line!()),
            $log,
            $timeout,
            $backoff,
            $f,
        )
    };
}

pub fn retry<S: AsRef<str>, F, R>(
    msg: S,
    log: slog::Logger,
    timeout: Duration,
    backoff: Duration,
    mut f: F,
) -> Result<R>
where
    F: FnMut() -> Result<R>,
{
    let msg = msg.as_ref();
    let mut attempt = 1;
    let start = Instant::now();
    debug!(
        log,
        "Func=\"{msg}\" is being retried for the maximum of {timeout:?} with a linear backoff of {backoff:?}"
    );
    loop {
        match f() {
            Ok(v) => {
                debug!(
                    log,
                    "Func=\"{msg}\" succeeded after {:?} on attempt {attempt}",
                    start.elapsed()
                );
                break Ok(v);
            }
            Err(err) => {
                let err_msg = err.to_string();
                if start.elapsed() > timeout {
                    break Err(err.context(format!(
                        "Func=\"{msg}\" timed out after {:?} on attempt {attempt}. Last error: {err_msg}", start.elapsed()
                    )));
                }
                debug!(
                    log,
                    "Func=\"{msg}\" failed on attempt {attempt}. Error: {}",
                    trunc_error(err_msg)
                );
                std::thread::sleep(backoff);
                attempt += 1;
            }
        }
    }
}

fn trunc_error(err_str: String) -> String {
    let mut short_e = err_str.replace('\n', "\\n ");
    short_e.truncate(200);
    short_e.push_str("...");
    short_e
}

/// Try executing the given closure of type `Fn() -> Fut` where `Fut: Future<Output = Result<R>>` but retry in case the future returns an `Err`.
/// Don't use `panic!` in your closure if you need it to be retried. Return an `Err` instead.
/// The macro will also log the given message before attempting to execute the closure, every time it's being retried and when it succceeds.
/// The log messages will include the source file path and code location of the macro call site.
#[macro_export]
macro_rules! retry_with_msg_async {
    ($msg:expr_2021, $log:expr_2021, $timeout:expr_2021, $backoff:expr_2021, $f:expr_2021) => {
        $crate::driver::test_env_api::retry_async(
            format!("{} [{}:{}]", $msg, file!(), line!()),
            $log,
            $timeout,
            $backoff,
            $f,
        )
    };
}

/// This is a quieter version of retry_with_msg_async that only logs the initial attempt and final result, not every intermediate failure.
#[macro_export]
macro_rules! retry_with_msg_async_quiet {
    ($msg:expr_2021, $log:expr_2021, $timeout:expr_2021, $backoff:expr_2021, $f:expr_2021) => {
        $crate::driver::test_env_api::retry_async_quiet(
            format!("{} [{}:{}]", $msg, file!(), line!()),
            $log,
            $timeout,
            $backoff,
            $f,
        )
    };
}

#[macro_export]
macro_rules! retry_agent_on_transport_errors {
    ($msg:expr, $log:expr, $timeout:expr, $backoff:expr, $f:expr) => {
        $crate::retry_with_msg_async!($msg, $log, $timeout, $backoff, || async {
            match $f.await {
                Err(AgentError::TransportError(e)) => Err(anyhow::anyhow!("transport error: {e}")),
                other => Ok(other),
            }
        })
    };
    ($msg:expr, $log:expr, $f:expr) => {
        $crate::retry_agent_on_transport_errors!(
            $msg,
            $log,
            std::time::Duration::from_secs(120),
            std::time::Duration::from_secs(5),
            $f
        )
    };
}

pub async fn retry_async<S: AsRef<str>, F, Fut, R>(
    msg: S,
    log: &slog::Logger,
    timeout: Duration,
    backoff: Duration,
    f: F,
) -> Result<R>
where
    Fut: Future<Output = Result<R>>,
    F: Fn() -> Fut,
{
    let msg = msg.as_ref();
    let mut attempt = 1;
    let start = Instant::now();
    debug!(
        log,
        "Func=\"{msg}\" is being retried for the maximum of {timeout:?} with a constant backoff of {backoff:?}"
    );
    loop {
        match f().await {
            Ok(v) => {
                debug!(
                    log,
                    "Func=\"{msg}\" succeeded after {:?} on attempt {attempt}",
                    start.elapsed()
                );
                break Ok(v);
            }
            Err(err) => {
                let err_msg = format!("{err:?}");
                if start.elapsed() > timeout {
                    break Err(err.context(format!(
                        "Func=\"{msg}\" timed out after {:?} on attempt {attempt}. Last error: {err_msg}",
                        start.elapsed(),
                    )));
                }
                debug!(
                    log,
                    "Func=\"{msg}\" failed on attempt {attempt}. Error: {}",
                    trunc_error(err_msg)
                );
                tokio::time::sleep(backoff).await;
                attempt += 1;
            }
        }
    }
}

/// A quieter version of `retry_async` that only logs the initial attempt and final result.
/// This reduces log noise when there are many retry attempts.
pub async fn retry_async_quiet<S: AsRef<str>, F, Fut, R>(
    msg: S,
    log: &slog::Logger,
    timeout: Duration,
    backoff: Duration,
    f: F,
) -> Result<R>
where
    Fut: Future<Output = Result<R>>,
    F: Fn() -> Fut,
{
    let msg = msg.as_ref();
    let mut attempt = 1;
    let start = Instant::now();
    debug!(
        log,
        "Func=\"{msg}\" is being retried for the maximum of {timeout:?} with a constant backoff of {backoff:?}"
    );
    loop {
        match f().await {
            Ok(v) => {
                debug!(
                    log,
                    "Func=\"{msg}\" succeeded after {:?} on attempt {attempt}",
                    start.elapsed()
                );
                break Ok(v);
            }
            Err(err) => {
                let err_msg = format!("{err:?}");
                if start.elapsed() > timeout {
                    break Err(err.context(format!(
                        "Func=\"{msg}\" timed out after {:?} on attempt {attempt}. \n Last error: {err_msg}",
                        start.elapsed(),
                    )));
                }
                debug!(log, "Func=\"{msg}\" failed on attempt {attempt}",);
                tokio::time::sleep(backoff).await;
                attempt += 1;
            }
        }
    }
}

pub fn secs(sec: u64) -> Duration {
    Duration::from_secs(sec)
}

impl<T> RegistryResultHelper<T> for RegistryClientResult<T> {
    fn unwrap_result(self, registry_version: RegistryVersion, key_name: &str) -> T {
        match self {
            Ok(value) => value.unwrap_or_else(|| {
                panic!("registry (v.{registry_version}) does not have value for key `{key_name}`")
            }),
            Err(err) => {
                panic!("registry (v.{registry_version}) error: {err}")
            }
        }
    }
}

trait RegistryResultHelper<T> {
    fn unwrap_result(self, registry_version: RegistryVersion, key_name: &str) -> T;
}

/// How many ICP should TEST_USER1 have after ICP ledger initialization.
///
/// The starting balance of one user should be sufficient for most test scenarios but less than `Tokens::MAX` as that is the upper bound on the sum of all minted tokens.
pub const TEST_USER1_STARTING_TOKENS: Tokens = Tokens::from_e8s(u64::MAX / 2);

/// Installs the NNS canister versions provided by `canister_wasm_strategy`, with `customizations`, on the node given by `url` using the initial registry created by `ic-prep`, stored under `registry_local_store`.
pub async fn install_nns_canisters(
    logger: &Logger,
    url: Url,
    ic_prep_state_dir: &IcPrepStateDir,
    nns_installation_builder: &NnsInstallationBuilder,
    nns_subnet_id: SubnetId,
) {
    info!(
        logger,
        "Compiling/installing NNS canisters (might take a while)."
    );

    let NnsCustomizations {
        install_at_ids,
        ledger_balances,
        neurons,
        mut registry_canister_init_payload,
        engine_controller_init_args,
    } = nns_installation_builder.customizations.clone();

    let mut init_payloads = NnsInitPayloadsBuilder::new();

    // If the caller did not supply explicit engine-controller init args, fall
    // back to authorizing `TEST_NEURON_1_OWNER_PRINCIPAL` and pinning the
    // initial DKG subnet to the NNS subnet we're installing on. This matches
    // what the typical testnet setup wants and avoids every testnet repeating
    // the same wiring.
    let engine_controller_init_args = engine_controller_init_args.unwrap_or_else(|| {
        ic_nns_test_utils::itest_helpers::EngineControllerInitArgs {
            authorized_caller: Some(
                ic_nervous_system_common_test_keys::TEST_NEURON_1_OWNER_PRINCIPAL.0,
            ),
            initial_dkg_subnet_id: Some(nns_subnet_id.get().0),
        }
    });
    init_payloads.with_engine_controller_init_args(engine_controller_init_args);

    if nns_installation_builder.is_subnet_rental_canister_enabled {
        init_payloads.with_subnet_rental_canister();
    }
    if nns_installation_builder.is_exchange_rate_canister_enabled {
        init_payloads.with_exchange_rate_canister(EXCHANGE_RATE_CANISTER_ID);
    }

    // Neurons.
    {
        let mut ledger_balances = ledger_balances.unwrap_or_default();
        let neurons = neurons.unwrap_or_default();
        ledger_balances.insert(
            LIFELINE_CANISTER_ID.get().into(),
            Tokens::from_tokens(10_000).unwrap(),
        );
        ledger_balances.insert((*TEST_USER1_PRINCIPAL).into(), TEST_USER1_STARTING_TOKENS);
        if ledger_balances.len() > 100 {
            let first_100_ledger_balances: HashMap<AccountIdentifier, Tokens> = ledger_balances
                .iter()
                .take(100)
                .map(|(x, y)| (*x, *y))
                .collect();
            info!(
                logger,
                "Initial ledger (showing the first 100 entries out of {}): {:?}",
                ledger_balances.len(),
                first_100_ledger_balances
            );
        } else {
            info!(logger, "Initial ledger: {:?}", ledger_balances);
        }

        let ledger_init_payload = LedgerCanisterInitPayload::builder()
            .minting_account(GOVERNANCE_CANISTER_ID.get().into())
            .initial_values(ledger_balances)
            .send_whitelist(HashSet::from([CYCLES_MINTING_CANISTER_ID]))
            .build()
            .unwrap();

        init_payloads
            .with_test_neurons()
            .with_additional_neurons(neurons)
            .with_ledger_init_state(ledger_init_payload);
    }

    let registry_local_store = ic_prep_state_dir.registry_local_store_path();
    let initial_mutations = read_initial_mutations_from_local_store_dir(&registry_local_store);
    if !registry_canister_init_payload.mutations.is_empty() {
        panic!(
            "Provided registry canister init payload via NnsCustomizations weren't empty! These will be overriden by local store registry mutations"
        );
    }
    registry_canister_init_payload.mutations = initial_mutations;
    init_payloads.registry = {
        let mut builder = RegistryCanisterInitPayloadBuilder::new();

        for mutation in registry_canister_init_payload.mutations {
            builder.push_init_mutate_request(mutation);
        }

        if registry_canister_init_payload
            .is_swapping_feature_enabled
            .unwrap_or_default()
        {
            builder.enable_swapping_feature_globally();
        }
        for caller in registry_canister_init_payload
            .swapping_whitelisted_callers
            .unwrap_or_default()
        {
            builder.whitelist_swapping_feature_caller(caller);
        }
        for subnet in registry_canister_init_payload
            .swapping_enabled_subnets
            .unwrap_or_default()
        {
            builder.enable_swapping_feature_for_subnet(subnet);
        }
        if registry_canister_init_payload
            .is_subnet_splitting_enabled
            .unwrap_or_default()
        {
            builder.enable_subnet_splitting();
        }

        builder
    };

    let agent = InternalAgent::new(
        url,
        Sender::from_keypair(&ic_test_identity::TEST_IDENTITY_KEYPAIR),
    );
    let runtime = Runtime::Remote(RemoteTestRuntime {
        agent,
        effective_canister_id: REGISTRY_CANISTER_ID.into(),
    });

    if install_at_ids {
        NnsCanisters::set_up_at_ids(&runtime, init_payloads.build()).await;
    } else {
        NnsCanisters::set_up(&runtime, init_payloads.build()).await;
    }
}

/// A short wasm module that is a legal canister binary.
pub(crate) const WASM_MAGIC_BYTES: &[u8] = &[0, 97, 115, 109];

/// See https://ic-interface-spec.netlify.app/#canister-module-format
pub(crate) const GZIPPED_WASM_MAGIC_BYTES: &[u8] = &[31, 139, 8, 0];

pub trait CreateDnsRecords {
    /// Creates DNS records under the suffix: `.<group-name>.farm.dfinity.systems`.
    /// The records will be garbage collected some time after the group has expired.
    /// The suffix will be returned from this function such that the FQDNs can be constructed.
    fn create_dns_records(&self, dns_records: Vec<DnsRecord>) -> String;

    /// Creates DNS records under the suffix: `.<domain>.demo.farm.dfinity.systems`.
    /// The records will be garbage collected some time after the group has expired.
    /// The suffix will be returned from this function such that the FQDNs can be constructed.
    fn create_demo_dns_records(&self, domain: &str, dns_records: Vec<DnsRecord>) -> String;
}

impl<T> CreateDnsRecords for T
where
    T: HasTestEnv,
{
    fn create_dns_records(&self, dns_records: Vec<DnsRecord>) -> String {
        let env = self.test_env();
        let log = env.logger();
        if SystemTestBackend::read_attribute(&env) == SystemTestBackend::Local {
            slog::warn!(
                log,
                "LocalBackend: create_dns_records is a no-op ({} records ignored)",
                dns_records.len()
            );
            return "local.invalid".to_string();
        }
        let farm_base_url = self.get_farm_url().unwrap();
        let farm = Farm::new(farm_base_url, log);
        let group_setup = GroupSetup::read_attribute(&env);
        let group_name = group_setup.infra_group_name;
        farm.create_dns_records(&group_name, dns_records)
            .expect("Failed to create DNS records")
    }

    fn create_demo_dns_records(&self, domain: &str, dns_records: Vec<DnsRecord>) -> String {
        let env = self.test_env();
        let log = env.logger();
        if SystemTestBackend::read_attribute(&env) == SystemTestBackend::Local {
            slog::warn!(
                log,
                "LocalBackend: create_demo_dns_records is a no-op for domain {domain}"
            );
            return "local.invalid".to_string();
        }
        let farm_base_url = self.get_farm_url().unwrap();
        let farm = Farm::new(farm_base_url, log);
        let group_setup = GroupSetup::read_attribute(&env);
        let group_name = group_setup.infra_group_name;
        farm.create_demo_dns_records(&group_name, domain, dns_records)
            .unwrap_or_else(|_| panic!("Failed to create demo DNS records for domain {}", domain))
    }
}

pub trait CreatePlaynetDnsRecords {
    /// Creates DNS records under the suffix: `.ic{ix}.farm.dfinity.systems`
    /// where `ix` is the index of the acquired playnet.
    ///
    /// The records will be garbage collected some time after the group has expired.
    /// The suffix will be returned from this function such that the FQDNs can be constructed.
    fn create_playnet_dns_records(&self, dns_records: Vec<DnsRecord>) -> String;
}

impl<T> CreatePlaynetDnsRecords for T
where
    T: HasTestEnv,
{
    fn create_playnet_dns_records(&self, dns_records: Vec<DnsRecord>) -> String {
        let env = self.test_env();
        let log = env.logger();
        if SystemTestBackend::read_attribute(&env) == SystemTestBackend::Local {
            slog::warn!(
                log,
                "LocalBackend: create_playnet_dns_records is a no-op ({} records ignored)",
                dns_records.len()
            );
            return "local.invalid".to_string();
        }
        let farm_base_url = self.get_farm_url().unwrap();
        let farm = Farm::new(farm_base_url, log);
        let group_setup = GroupSetup::read_attribute(&env);
        let group_name = group_setup.infra_group_name;
        farm.create_playnet_dns_records(&group_name, dns_records)
            .expect("Failed to create playnet DNS records")
    }
}

pub trait AcquirePlaynetCertificate {
    /// Get a certificate signed by Let's Encrypt from farm
    /// for the domain `*.farm.dfinity.systems`.
    fn acquire_playnet_certificate(&self) -> PlaynetCertificate;
}

impl<T> AcquirePlaynetCertificate for T
where
    T: HasTestEnv,
{
    fn acquire_playnet_certificate(&self) -> PlaynetCertificate {
        let env = self.test_env();
        let log = env.logger();
        if SystemTestBackend::read_attribute(&env) == SystemTestBackend::Local {
            panic!(
                "LocalBackend: acquire_playnet_certificate is not supported (no TLS playnet); guard the caller with SystemTestBackend::Farm"
            );
        }
        let farm_base_url = self.get_farm_url().unwrap();
        let farm = Farm::new(farm_base_url, log);
        let group_setup = GroupSetup::read_attribute(&env);
        let group_name = group_setup.infra_group_name;
        farm.acquire_playnet_certificate(&group_name)
            .expect("Failed to acquire a certificate for a playnet")
    }
}

pub trait AcquireDemoCertificate {
    /// Get a certificate signed by Let's Encrypt from farm
    /// for the domain `<domain>.demo.farm.dfinity.systems`.
    fn acquire_demo_certificate(&self, domain: &str) -> DemoCertificate;
}

impl<T> AcquireDemoCertificate for T
where
    T: HasTestEnv,
{
    fn acquire_demo_certificate(&self, domain: &str) -> DemoCertificate {
        let env = self.test_env();
        let log = env.logger();
        let farm_base_url = self.get_farm_url().unwrap();
        let farm = Farm::new(farm_base_url, log);
        let group_setup = GroupSetup::read_attribute(&env);
        let group_name = group_setup.infra_group_name;
        farm.acquire_demo_certificate(&group_name, domain)
            .unwrap_or_else(|_| panic!("Failed to acquire a certificate for domain {}", domain))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FarmBaseUrl {
    url: Url,
}

impl FarmBaseUrl {
    pub fn new_or_default(url: Option<Url>) -> Self {
        let url = match url {
            Some(url) => url,
            None => Url::parse(constants::DEFAULT_FARM_BASE_URL).unwrap(),
        };
        Self { url }
    }
}

impl std::fmt::Display for FarmBaseUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.url)
    }
}

impl From<FarmBaseUrl> for Url {
    fn from(value: FarmBaseUrl) -> Self {
        value.url
    }
}

impl TestEnvAttribute for FarmBaseUrl {
    fn attribute_name() -> String {
        "farm_url".to_string()
    }
}

pub fn emit_group_event(log: &slog::Logger, group: &str) {
    #[derive(Deserialize, Serialize)]
    pub struct GroupName {
        message: String,
        group: String,
    }
    let event = log_events::LogEvent::new(
        INFRA_GROUP_CREATED_EVENT_NAME.to_string(),
        GroupName {
            message: "Created new InfraProvider group".to_string(),
            group: group.to_string(),
        },
    );
    event.emit_log(log);
}

/// Copy a local file via SSH to a remote host.
pub fn scp_send_to(
    log: Logger,
    session: &Session,
    from_local: &std::path::Path,
    to_remote: &std::path::Path,
    mode: i32,
) {
    try_scp_send_to(log, session, from_local, to_remote, mode).unwrap_or_else(|e| panic!("{e:#}"));
}

/// Copy a local file via SSH to a remote host, returning an `Err` on failure
/// instead of panicking like [`scp_send_to`].
pub fn try_scp_send_to(
    log: Logger,
    session: &Session,
    from_local: &std::path::Path,
    to_remote: &std::path::Path,
    mode: i32,
) -> Result<()> {
    let size = fs::metadata(from_local)
        .with_context(|| format!("Failed to read metadata for local path {from_local:?}"))?
        .len();
    retry_with_msg!(
        format!("scp-ing local {from_local:?} of {size:?} B to remote {to_remote:?}"),
        log.clone(),
        SCP_RETRY_TIMEOUT,
        SCP_RETRY_BACKOFF,
        || {
            let mut remote_file = session.scp_send(to_remote, mode, size, None)?;
            let mut from_file = std::fs::File::open(from_local)?;
            std::io::copy(&mut from_file, &mut remote_file)?;
            remote_file.flush()?;
            remote_file.send_eof()?;
            remote_file.wait_eof()?;
            remote_file.close()?;
            remote_file.wait_close()?;

            info!(
                log,
                "scp-ed local {from_local:?} of {size:?} B to remote {to_remote:?} ."
            );
            Ok(())
        }
    )
    .with_context(|| format!("Failed to scp local {from_local:?} to remote {to_remote:?}"))
}

/// Copy a file from a remote host to a local file.
pub fn scp_recv_from(
    log: Logger,
    session: &Session,
    from_remote: &std::path::Path,
    to_local: &std::path::Path,
) {
    retry_with_msg!(
        format!("scp-ing remote {from_remote:?} to local {to_local:?}"),
        log.clone(),
        SCP_RETRY_TIMEOUT,
        SCP_RETRY_BACKOFF,
        || {
            let (mut remote_file, scp_file_stat) = session.scp_recv(from_remote)?;
            let size = scp_file_stat.size();
            info!(
                log,
                "scp-ing remote {from_remote:?} of {size:?} B to local {to_local:?} ..."
            );
            let mut to_file = std::fs::File::create(to_local)?;
            std::io::copy(&mut remote_file, &mut to_file)?;
            remote_file.send_eof()?;
            remote_file.wait_eof()?;
            remote_file.close()?;
            remote_file.wait_close()?;

            info!(
                log,
                "scp-ed remote {from_remote:?} of {size:?} B to local {to_local:?}."
            );
            Ok(())
        }
    )
    .unwrap_or_else(|e| {
        panic!("Failed to scp remote {from_remote:?} to local {to_local:?} because: {e}")
    });
}
