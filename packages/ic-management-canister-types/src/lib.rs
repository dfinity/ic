#![doc = include_str!("../README.md")]

use candid::{CandidType, Nat, Principal, Reserved};
use serde::{Deserialize, Serialize};

/// # Canister ID.
pub type CanisterId = Principal;

/// # Canister ID Record
///
/// A record containing only a `canister_id` field.
///
/// The argument or result type of various Management Canister methods are aliases of this type.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct CanisterIdRecord {
    /// Canister ID.
    pub canister_id: CanisterId,
}

/// # Chunk hash.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct ChunkHash {
    /// The hash of an uploaded chunk
    #[serde(with = "serde_bytes")]
    pub hash: Vec<u8>,
}

/// # Log Visibility.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub enum LogVisibility {
    /// Controllers.
    #[default]
    #[serde(rename = "controllers")]
    Controllers,
    /// Public.
    #[serde(rename = "public")]
    Public,
    /// Allowed viewers.
    #[serde(rename = "allowed_viewers")]
    AllowedViewers(Vec<Principal>),
}

/// # Snapshot Visibility.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub enum SnapshotVisibility {
    /// Controllers.
    #[default]
    #[serde(rename = "controllers")]
    Controllers,
    /// Public.
    #[serde(rename = "public")]
    Public,
    /// Allowed viewers.
    #[serde(rename = "allowed_viewers")]
    AllowedViewers(Vec<Principal>),
}

/// # Status Visibility.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub enum StatusVisibility {
    /// Controllers.
    #[default]
    #[serde(rename = "controllers")]
    Controllers,
    /// Public.
    #[serde(rename = "public")]
    Public,
    /// Allowed viewers.
    #[serde(rename = "allowed_viewers")]
    AllowedViewers(Vec<Principal>),
}

/// # Environment Variable.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct EnvironmentVariable {
    /// Name of the environment variable.
    pub name: String,
    /// Value of the environment variable.
    pub value: String,
}

/// # Canister Settings
///
/// For arguments of [`create_canister`](https://docs.internetcomputer.org/references/management-canister/#create_canister),
/// [`update_settings`](https://docs.internetcomputer.org/references/management-canister/#update_settings) and
/// [`provisional_create_canister_with_cycles`](https://docs.internetcomputer.org/references/management-canister/#provisional_create_canister_with_cycles).
///
/// All fields are `Option` types, allowing selective settings/updates.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct CanisterSettings {
    /// A list of at most 10 principals.
    ///
    /// The principals in this list become the *controllers* of the canister.
    ///
    /// Default value: A list containing only the caller of the `create_canister` call.
    pub controllers: Option<Vec<Principal>>,
    /// Indicates how much compute power should be guaranteed to this canister,
    /// expressed as a percentage of the maximum compute power that a single canister can allocate.
    ///
    /// If the IC cannot provide the requested allocation,
    /// for example because it is oversubscribed, the call will be **rejected**.
    ///
    /// Must be a number between 0 and 100, inclusively.
    ///
    /// Default value: `0`
    pub compute_allocation: Option<Nat>,
    /// Indicates how much memory (bytes) the canister is allowed to use in total.
    ///
    /// If the IC cannot provide the requested allocation,
    /// for example because it is oversubscribed, the call will be **rejected**.
    ///
    /// If set to 0, then memory growth of the canister will be best-effort and subject to the available memory on the IC.
    ///
    /// Must be a number between 0 and 2<sup>48</sup> (i.e 256TB), inclusively.
    ///
    /// Default value: `0`
    pub memory_allocation: Option<Nat>,
    /// Indicates a length of time in seconds.
    /// A canister is considered frozen whenever the IC estimates that the canister would be depleted of cycles
    /// before `freezing_threshold` seconds pass, given the canister's current size and the IC's current cost for storage.
    ///
    /// Must be a number between 0 and 2<sup>64</sup>-1, inclusively.
    ///
    /// Default value: `2_592_000` (approximately 30 days).
    pub freezing_threshold: Option<Nat>,
    /// Indicates the upper limit on [`CanisterStatusResult::reserved_cycles`] of the canister.
    ///
    /// Must be a number between 0 and 2<sup>128</sup>-1, inclusively.
    ///
    /// Default value: `5_000_000_000_000` (5 trillion cycles).
    pub reserved_cycles_limit: Option<Nat>,
    /// Indicates the minimum number of cycles required for an incoming call
    /// from a different canister. Calls from a different canister with fewer
    /// cycles are rejected with a `CanisterError` at no cycles cost to the callee.
    /// Self-calls (from the canister itself) and ingress messages are not affected
    /// (`canister_inspect_message` hook can be used to filter ingress messages, albeit only via non-replicated execution).
    ///
    /// Must be a number between 0 and 2<sup>128</sup>-1, inclusively.
    ///
    /// Default value: `0` (i.e., no minimum enforced).
    pub minimum_incoming_canister_call_cycles: Option<Nat>,
    /// Defines who is allowed to read the canister's logs.
    ///
    /// Default value: [`LogVisibility::Controllers`].
    pub log_visibility: Option<LogVisibility>,
    /// Indicates the upper limit on the memory used for canister logs (bytes).
    ///
    /// Default value: `4096`.
    pub log_memory_limit: Option<Nat>,
    /// Defines who is allowed to read the canister's snapshots.
    ///
    /// Default value: [`SnapshotVisibility::Controllers`].
    pub snapshot_visibility: Option<SnapshotVisibility>,
    /// Defines who is allowed to read the canister's status.
    ///
    /// Default value: [`StatusVisibility::Controllers`].
    pub status_visibility: Option<StatusVisibility>,
    /// Indicates the upper limit on the WASM heap memory (bytes) consumption of the canister.
    ///
    /// Must be a number between 0 and 2<sup>48</sup>-1 (i.e 256TB), inclusively.
    ///
    /// Default value: `3_221_225_472` (3 GiB).
    pub wasm_memory_limit: Option<Nat>,
    /// Indicates the threshold on the remaining wasm memory size of the canister in bytes.
    ///
    /// If the remaining wasm memory size of the canister is below the threshold, execution of the "on low wasm memory" hook is scheduled.
    ///
    /// Must be a number between 0 and 2<sup>48</sup> (i.e 256TB), inclusively.
    ///
    /// Default value: `0` (i.e., the "on low wasm memory" hook is never scheduled).
    pub wasm_memory_threshold: Option<Nat>,

    /// A list of environment variables.
    ///
    /// These variables are accessible to the canister during execution
    /// and can be used to configure canister behavior without code changes.
    /// Each key must be unique.
    ///
    /// Default value: `null` (i.e., no environment variables provided).
    pub environment_variables: Option<Vec<EnvironmentVariable>>,
}

/// # Definite Canister Settings
///
/// Represents the actual settings in effect.
///
/// For return of [`canister_status`](https://docs.internetcomputer.org/references/management-canister/#canister_status).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct DefiniteCanisterSettings {
    /// Controllers of the canister.
    pub controllers: Vec<Principal>,
    /// Guaranteed compute allocation as a percentage of the maximum compute power that a single canister can allocate.
    pub compute_allocation: Nat,
    /// Total memory (bytes) the canister is allowed to use.
    pub memory_allocation: Nat,
    /// Time in seconds after which the canister is considered frozen.
    pub freezing_threshold: Nat,
    /// Upper limit on [`CanisterStatusResult::reserved_cycles`] of the canister.
    pub reserved_cycles_limit: Nat,
    /// Minimum number of cycles required for an incoming call from a different canister.
    pub minimum_incoming_canister_call_cycles: Nat,
    /// Visibility of canister logs.
    pub log_visibility: LogVisibility,
    /// Upper limit on the memory used for canister logs (bytes).
    pub log_memory_limit: Nat,
    /// Visibility of canister snapshots.
    pub snapshot_visibility: SnapshotVisibility,
    /// Visibility of canister status.
    pub status_visibility: StatusVisibility,
    /// Upper limit on the WASM heap memory (bytes) consumption of the canister.
    pub wasm_memory_limit: Nat,
    /// Threshold on the remaining wasm memory size of the canister in bytes.
    pub wasm_memory_threshold: Nat,
    /// A list of environment variables.
    pub environment_variables: Vec<EnvironmentVariable>,
}

/// # Create Canister Args
///
/// Argument type of [`create_canister`](https://docs.internetcomputer.org/references/management-canister/#create_canister).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct CreateCanisterArgs {
    /// Canister settings.
    pub settings: Option<CanisterSettings>,
    /// Must match the canister's [`canister_version`](https://docs.internetcomputer.org/references/ic-interface-spec/canister-interface/#system-api-canister-version) value when specified.
    pub sender_canister_version: Option<u64>,
}

/// # Create Canister Result
///
/// Result type of [`create_canister`](https://docs.internetcomputer.org/references/management-canister/#create_canister).
pub type CreateCanisterResult = CanisterIdRecord;

/// # Update Settings Args
///
/// Argument type of [`update_settings`](https://docs.internetcomputer.org/references/management-canister/#update_settings).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct UpdateSettingsArgs {
    /// Canister ID of the canister whose settings are to be updated.
    pub canister_id: CanisterId,
    ///Canister settings.
    pub settings: CanisterSettings,
    /// Must match the canister's [`canister_version`](https://docs.internetcomputer.org/references/ic-interface-spec/canister-interface/#system-api-canister-version) value when specified.
    pub sender_canister_version: Option<u64>,
}

/// # Upload Chunk Args
///
/// Argument type of [`upload_chunk`](https://docs.internetcomputer.org/references/management-canister/#upload_chunk).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct UploadChunkArgs {
    /// The canister whose chunk store the chunk will be uploaded to.
    pub canister_id: CanisterId,
    /// The chunk bytes (max size 1MB).
    #[serde(with = "serde_bytes")]
    pub chunk: Vec<u8>,
}

/// # Upload Chunk Result
///
/// Result type of [`upload_chunk`](https://docs.internetcomputer.org/references/management-canister/#upload_chunk).
pub type UploadChunkResult = ChunkHash;

/// # Clear Chunk Store Args
///
/// Argument type of [`clear_chunk_store`](https://docs.internetcomputer.org/references/management-canister/#clear_chunk_store).
pub type ClearChunkStoreArgs = CanisterIdRecord;

/// # Stored Chunks Args
///
/// Argument type of [`stored_chunks`](https://docs.internetcomputer.org/references/management-canister/#stored_chunks).
pub type StoredChunksArgs = CanisterIdRecord;

/// # Stored Chunks Result
///
/// Result type of [`stored_chunks`](https://docs.internetcomputer.org/references/management-canister/#stored_chunks).
pub type StoredChunksResult = Vec<ChunkHash>;

/// # Canister Install Mode
///
/// See [`InstallCodeArgs`].
#[derive(
    CandidType,
    Serialize,
    Deserialize,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Clone,
    Copy,
    Default,
)]
pub enum CanisterInstallMode {
    /// A fresh install of a new canister.
    #[default]
    #[serde(rename = "install")]
    Install,
    /// Reinstalling a canister that was already installed.
    #[serde(rename = "reinstall")]
    Reinstall,
    /// Upgrade an existing canister.
    #[serde(rename = "upgrade")]
    Upgrade(Option<UpgradeFlags>),
}

/// # Upgrade Flags
///
/// See [`CanisterInstallMode::Upgrade`].
#[derive(
    CandidType,
    Serialize,
    Deserialize,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Clone,
    Copy,
    Default,
)]
pub struct UpgradeFlags {
    /// If set to `true`, the `pre_upgrade` step will be skipped during the canister upgrade.
    pub skip_pre_upgrade: Option<bool>,
    /// If set to [`WasmMemoryPersistence::Keep`], the WASM heap memory will be preserved instead of cleared.
    pub wasm_memory_persistence: Option<WasmMemoryPersistence>,
}

/// # Wasm Memory Persistence
///
/// See [`UpgradeFlags::wasm_memory_persistence`].
#[derive(
    CandidType,
    Serialize,
    Deserialize,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Clone,
    Copy,
    Default,
)]
pub enum WasmMemoryPersistence {
    /// Preserve heap memory.
    #[serde(rename = "keep")]
    Keep,
    /// Clear heap memory.
    #[default]
    #[serde(rename = "replace")]
    Replace,
}

/// # WASM Module
pub type WasmModule = Vec<u8>;

/// # Install Code Args
///
/// Argument type of [`install_code`](https://docs.internetcomputer.org/references/management-canister/#install_code).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct InstallCodeArgs {
    /// Canister install mode.
    pub mode: CanisterInstallMode,
    /// Canister ID.
    pub canister_id: CanisterId,
    /// Code to be installed.
    pub wasm_module: WasmModule,
    /// The argument to be passed to `canister_init` or `canister_post_upgrade`.
    #[serde(with = "serde_bytes")]
    pub arg: Vec<u8>,
    /// Must match the canister's [`canister_version`](https://docs.internetcomputer.org/references/ic-interface-spec/canister-interface/#system-api-canister-version) value when specified.
    pub sender_canister_version: Option<u64>,
}

/// # Install Chunked Code Args
///
/// Argument type of [`install_chunked_code`](https://docs.internetcomputer.org/references/management-canister/#install_chunked_code).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct InstallChunkedCodeArgs {
    /// Canister install mode.
    pub mode: CanisterInstallMode,
    /// Principal of the canister being installed.
    pub target_canister: CanisterId,
    /// The canister in whose chunk storage the chunks are stored (defaults to `target_canister` if not specified).
    pub store_canister: Option<CanisterId>,
    /// The list of chunks that make up the canister wasm.
    pub chunk_hashes_list: Vec<ChunkHash>,
    /// The sha256 hash of the wasm.
    #[serde(with = "serde_bytes")]
    pub wasm_module_hash: Vec<u8>,
    /// The argument to be passed to `canister_init` or `canister_post_upgrade`.
    #[serde(with = "serde_bytes")]
    pub arg: Vec<u8>,
    /// Must match the canister's [`canister_version`](https://docs.internetcomputer.org/references/ic-interface-spec/canister-interface/#system-api-canister-version) value when specified.
    pub sender_canister_version: Option<u64>,
}

/// # Uninstall Code Args
///
/// Argument type of [`uninstall_code`](https://docs.internetcomputer.org/references/management-canister/#uninstall_code).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct UninstallCodeArgs {
    /// Canister ID.
    pub canister_id: CanisterId,
    /// Must match the canister's [`canister_version`](https://docs.internetcomputer.org/references/ic-interface-spec/canister-interface/#system-api-canister-version) value when specified.
    pub sender_canister_version: Option<u64>,
}

/// # Start Canister Args
///
/// Argument type of [`start_canister`](https://docs.internetcomputer.org/references/management-canister/#start_canister).
pub type StartCanisterArgs = CanisterIdRecord;

/// # Stop Canister Args
///
/// Argument type of [`stop_canister`](https://docs.internetcomputer.org/references/management-canister/#stop_canister).
pub type StopCanisterArgs = CanisterIdRecord;

/// # Canister Status Args
///
/// Argument type of [`canister_status`](https://docs.internetcomputer.org/references/management-canister/#canister_status).
pub type CanisterStatusArgs = CanisterIdRecord;

/// # Canister Status Result
///
/// Result type of [`canister_status`](https://docs.internetcomputer.org/references/management-canister/#canister_status).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct CanisterStatusResult {
    /// Status of the canister.
    pub status: CanisterStatusType,
    /// Indicates whether a stopped canister is ready to be migrated to another subnet
    /// (i.e., whether it has empty queues and flushed streams).
    pub ready_for_migration: bool,
    /// The canister version.
    pub version: u64,
    /// Canister settings in effect.
    pub settings: DefiniteCanisterSettings,
    /// A SHA256 hash of the module installed on the canister. This is null if the canister is empty.
    pub module_hash: Option<Vec<u8>>,
    /// The memory size taken by the canister.
    pub memory_size: Nat,
    /// The detailed metrics on the memory consumption of the canister.
    pub memory_metrics: MemoryMetrics,
    /// The cycle balance of the canister.
    pub cycles: Nat,
    /// The reserved cycles balance of the canister.
    ///
    /// These are cycles that are reserved by the resource reservation mechanism on storage allocation.
    /// See also the [`CanisterSettings::reserved_cycles_limit`] parameter in canister settings.
    pub reserved_cycles: Nat,
    /// Amount of cycles burned per day.
    pub idle_cycles_burned_per_day: Nat,
    /// Query statistics.
    pub query_stats: QueryStats,
}

/// # Canister Status Type
///
/// Status of a canister.
///
/// See [`CanisterStatusResult::status`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Copy,
)]
pub enum CanisterStatusType {
    /// The canister is running.
    #[serde(rename = "running")]
    Running,
    /// The canister is stopping.
    #[serde(rename = "stopping")]
    Stopping,
    /// The canister is stopped.
    #[serde(rename = "stopped")]
    Stopped,
}

/// # Memory Metrics
///
/// Memory metrics of a canister.
///
/// See [`CanisterStatusResult::memory_metrics`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct MemoryMetrics {
    /// Represents the Wasm memory usage of the canister, i.e. the heap memory used by the canister's WebAssembly code.
    pub wasm_memory_size: Nat,
    /// Represents the stable memory usage of the canister.
    pub stable_memory_size: Nat,
    /// Represents the memory usage of the global variables that the canister is using.
    pub global_memory_size: Nat,
    /// Represents the memory occupied by the Wasm binary that is currently installed on the canister.
    pub wasm_binary_size: Nat,
    /// Represents the memory used by custom sections defined by the canister.
    pub custom_sections_size: Nat,
    /// Represents the memory used for storing the canister's history.
    pub canister_history_size: Nat,
    /// Represents the memory used by the Wasm chunk store of the canister.
    pub wasm_chunk_store_size: Nat,
    /// Represents the memory consumed by all snapshots that belong to this canister.
    pub snapshots_size: Nat,
    /// Represents the memory used by the canister's log store.
    pub log_memory_store_size: Nat,
}

/// # Query Stats
///
/// Query statistics.
///
/// See [`CanisterStatusResult::query_stats`].
#[derive(
    CandidType, Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
pub struct QueryStats {
    /// Total number of query calls.
    pub num_calls_total: Nat,
    /// Total number of instructions executed by query calls.
    pub num_instructions_total: Nat,
    /// Total number of payload bytes use for query call requests.
    pub request_payload_bytes_total: Nat,
    /// Total number of payload bytes use for query call responses.
    pub response_payload_bytes_total: Nat,
}

/// # Canister Info Args
///
/// Argument type of [`canister_info`](https://docs.internetcomputer.org/references/management-canister/#canister_info).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct CanisterInfoArgs {
    /// Canister ID.
    pub canister_id: Principal,
    /// Number of most recent changes requested to be retrieved from canister history.
    /// No changes are retrieved if this field is null.
    pub num_requested_changes: Option<u64>,
}

/// # Canister Info Result
///
/// Result type of [`canister_info`](https://docs.internetcomputer.org/references/management-canister/#canister_info).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct CanisterInfoResult {
    /// Total number of changes ever recorded in canister history.
    ///
    /// This might be higher than the number of canister changes in `recent_changes`
    /// because the IC might drop old canister changes from its history
    /// (with `20` most recent canister changes to always remain in the list).
    pub total_num_changes: u64,
    /// The canister changes stored in the order from the oldest to the most recent.
    pub recent_changes: Vec<Change>,
    /// A SHA256 hash of the module installed on the canister. This is null if the canister is empty.
    pub module_hash: Option<Vec<u8>>,
    /// Controllers of the canister.
    pub controllers: Vec<Principal>,
}

/// # Canister Metadata Args
///
/// Argument type of [`canister_metadata`](https://docs.internetcomputer.org/references/management-canister/#canister_metadata).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct CanisterMetadataArgs {
    /// Canister ID.
    pub canister_id: Principal,
    /// Identifies canister's metadata contained in a custom section whose name has the form
    /// `icp:public <name>` or `icp:private <name>`.
    pub name: String,
}

/// # Canister Metadata Result
///
/// Result type of [`canister_metadata`](https://docs.internetcomputer.org/references/management-canister/#canister_metadata).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct CanisterMetadataResult {
    /// The content of canister's metadata identified by the given `name`.
    #[serde(with = "serde_bytes")]
    pub value: Vec<u8>,
}

/// # From User Record
///
/// Details about a canister change initiated by a user.
///
/// See [`ChangeOrigin::FromUser`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct FromUserRecord {
    /// Principal of the user.
    pub user_id: Principal,
}

/// # From Canister Record
///
/// Details about a canister change initiated by a canister (called _originator_).
///
/// See [`ChangeOrigin::FromCanister`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct FromCanisterRecord {
    /// Canister ID of the _originator_.
    pub canister_id: Principal,
    /// Canister version of the _originator_ when the _originator_ initiated the change.
    ///
    /// This is null if the original does not include its canister version
    /// in the field `sender_canister_version` of the management canister payload.
    pub canister_version: Option<u64>,
}

/// # Change Origin
///
/// Provides details on who initiated a canister change.
///
/// See [`Change::origin`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub enum ChangeOrigin {
    /// The change was initiated by a user.
    #[serde(rename = "from_user")]
    FromUser(FromUserRecord),
    /// The change was initiated by a canister.
    #[serde(rename = "from_canister")]
    FromCanister(FromCanisterRecord),
}

/// # Creation Record
///
/// Details about a canister creation.
///
/// See [`ChangeDetails::Creation`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct CreationRecord {
    /// Initial set of canister controllers.
    pub controllers: Vec<Principal>,
    /// Hash of the environment variables.
    pub environment_variables_hash: Option<Vec<u8>>,
}

/// # Code Deployment Mode
///
/// The mode with which a canister is installed.
///
/// See [`CodeDeploymentRecord::mode`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Copy,
)]
pub enum CodeDeploymentMode {
    /// A fresh install of a new canister.
    #[serde(rename = "install")]
    Install,
    /// Reinstalling a canister that was already installed.
    #[serde(rename = "reinstall")]
    Reinstall,
    /// Upgrade an existing canister.
    #[serde(rename = "upgrade")]
    Upgrade,
}

/// # Code Deployment Record
///
/// Details about a canister code deployment.
///
/// See [`ChangeDetails::CodeDeployment`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct CodeDeploymentRecord {
    /// Deployment mode.
    pub mode: CodeDeploymentMode,
    /// A SHA256 hash of the new module installed on the canister.
    #[serde(with = "serde_bytes")]
    pub module_hash: Vec<u8>,
    /// A SHA256 hash of the init/post-upgrade argument of `install_code`.
    /// `None` for entries recorded before `args_hash` started being recorded in canister history.
    pub args_hash: Option<Vec<u8>>,
}

/// # Load Snapshot Record
///
/// Details about loading canister snapshot.
///
/// See [`ChangeDetails::LoadSnapshot`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct LoadSnapshotRecord {
    /// The canister ID of the canister from which the snapshot was loaded
    /// (if that canister ID is different than the canister ID onto which the snapshot is loaded).
    pub from_canister_id: Option<Principal>,
    /// The ID of the snapshot that was loaded.
    pub snapshot_id: SnapshotId,
    /// The version of the canister at the time that the snapshot was taken.
    pub canister_version: u64,
    /// The timestamp at which the snapshot was taken.
    pub taken_at_timestamp: u64,
    /// The source from which the snapshot was taken.
    pub source: SnapshotSource,
}

/// # Rename To Record
///
/// Details about the new canister ID in a rename operation.
///
/// Contains the canister ID, version, and total number of changes of the new canister ID.
/// After renaming, the total number of canister changes reported by the IC method `canister_info`
/// is overridden to this value.
///
/// See [`RenameCanisterRecord::rename_to`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct RenameToRecord {
    /// The new canister ID.
    pub canister_id: Principal,
    /// The version of the new canister.
    pub version: u64,
    /// The total number of changes in the new canister's history.
    /// This value overrides the total reported by `canister_info` after renaming.
    pub total_num_changes: u64,
}

/// # Rename Canister Record
///
/// Details about a canister rename operation.
///
/// Canister renaming is described by the canister ID and the total number of canister changes
/// before renaming as well as the canister ID, version, and total number of changes of the new
/// canister ID. Because only a dedicated NNS canister can perform canister renaming, the actual
/// principal who requested canister renaming is recorded in the [`requested_by`](Self::requested_by) field.
///
/// After renaming, the total number of canister changes reported by the IC method `canister_info`
/// is overridden to the total number of canister changes of the new canister ID. Canister changes
/// referring to the canister ID before renaming are preserved.
///
/// See [`ChangeDetails::RenameCanister`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct RenameCanisterRecord {
    /// The canister ID before renaming.
    pub canister_id: Principal,
    /// The total number of changes in the canister's history before renaming.
    pub total_num_changes: u64,
    /// Details about the new canister ID after renaming.
    pub rename_to: RenameToRecord,
    /// The principal that requested the rename operation.
    ///
    /// Because only a dedicated NNS canister can perform canister renaming,
    /// this field records the actual principal who requested it.
    pub requested_by: Principal,
}

/// # Controllers Change Record
///
/// Details about updating canister controllers.
///
/// See [`ChangeDetails::ControllersChange`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct ControllersChangeRecord {
    /// The complete new set of canister controllers.
    pub controllers: Vec<Principal>,
}

/// # Change Details
///
/// Provides details on the respective canister change.
///
/// See [`Change::details`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub enum ChangeDetails {
    /// The change was canister creation.
    #[serde(rename = "creation")]
    Creation(CreationRecord),
    /// The change was canister uninstallation.
    #[serde(rename = "code_uninstall")]
    CodeUninstall,
    /// The change was canister code deployment.
    #[serde(rename = "code_deployment")]
    CodeDeployment(CodeDeploymentRecord),
    /// The change was loading a canister snapshot.
    #[serde(rename = "load_snapshot")]
    LoadSnapshot(LoadSnapshotRecord),
    /// The change was updating canister controllers.
    #[serde(rename = "controllers_change")]
    ControllersChange(ControllersChangeRecord),
    /// The change was renaming a canister.
    #[serde(rename = "rename_canister")]
    RenameCanister(RenameCanisterRecord),
}

/// # Change
///
/// Represents a canister change as stored in the canister history.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct Change {
    /// The system timestamp (in nanoseconds since Unix Epoch) at which the change was performed.
    pub timestamp_nanos: u64,
    /// The canister version after performing the change.
    pub canister_version: u64,
    /// The change's origin (a user or a canister).
    pub origin: ChangeOrigin,
    /// The change's details.
    pub details: Option<ChangeDetails>,
}

/// # Delete Canister Args
///
/// Argument type of [`delete_canister`](https://docs.internetcomputer.org/references/management-canister/#delete_canister).
pub type DeleteCanisterArgs = CanisterIdRecord;

/// # Deposit Cycles Args
///
/// Argument type of [`deposit_cycles`](https://docs.internetcomputer.org/references/management-canister/#deposit_cycles).
pub type DepositCyclesArgs = CanisterIdRecord;

/// # Raw Rand Result
///
/// Result type of [`raw_rand`](https://docs.internetcomputer.org/references/management-canister/#raw_rand).
pub type RawRandResult = Vec<u8>;

/// # HTTP Request Args
///
/// Argument type of [`http_request`](https://docs.internetcomputer.org/references/management-canister/#http_request).
#[derive(CandidType, Deserialize, Debug, PartialEq, Eq, Clone, Default)]
pub struct HttpRequestArgs {
    /// The requested URL.
    pub url: String,
    /// The maximal size of the response in bytes.
    ///
    /// If None, 2MB will be the limit. It may be at most 2MB, or 4MB if the outcall is
    /// made by a bounded-wait call from a canister on the same subnet.
    /// This value affects the cost of the http request and it is highly recommended
    /// to set it as low as possible to avoid unnecessary extra costs.
    ///
    /// See also the [pricing section of HTTP outcalls documentation](https://docs.internetcomputer.org/references/cycles-costs/#https-outcalls).
    pub max_response_bytes: Option<u64>,
    /// The method of HTTP request.
    pub method: HttpMethod,
    /// List of HTTP request headers and their corresponding values.
    pub headers: Vec<HttpHeader>,
    /// Optionally provide request body.
    pub body: Option<Vec<u8>>,
    /// Name of the transform function which is `func (transform_args) -> (http_response) query`.
    pub transform: Option<TransformContext>,
    /// If `Some(false)`, the HTTP request will be made by single replica instead of all nodes in the subnet.
    pub is_replicated: Option<bool>,
    /// The pricing mechanism to apply to this request: `1` ("legacy") or `2` ("pay-as-you-go").
    ///
    /// If None, `1` is used. Version `1` is deprecated: version `2` is to become the default,
    /// after which version `1` will be removed. Version `2` prices the resources the call
    /// actually consumes rather than `max_response_bytes`.
    ///
    /// The field is not validated. Any value other than `1` or `2` is priced with version `1`
    /// and no error is returned.
    pub pricing_version: Option<u32>,
}

/// # HTTP Request Result
///
/// Result type of [`http_request`](https://docs.internetcomputer.org/references/management-canister/#http_request).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct HttpRequestResult {
    /// The response status (e.g. 200, 404).
    pub status: candid::Nat,
    /// List of HTTP response headers and their corresponding values.
    pub headers: Vec<HttpHeader>,
    /// The response’s body.
    #[serde(with = "serde_bytes")]
    pub body: Vec<u8>,
}

/// # HTTP Method.
///
/// Represents a HTTP method.
///
/// See [`HttpRequestArgs::method`].
#[derive(
    CandidType,
    Serialize,
    Deserialize,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Clone,
    Copy,
    Default,
)]
pub enum HttpMethod {
    /// GET
    #[default]
    #[serde(rename = "get")]
    GET,
    /// HEAD
    #[serde(rename = "head")]
    HEAD,
    /// POST
    #[serde(rename = "post")]
    POST,
    /// PUT
    #[serde(rename = "put")]
    PUT,
    /// DELETE
    #[serde(rename = "delete")]
    DELETE,
    /// PATCH
    #[serde(rename = "patch")]
    PATCH,
}

/// # HTTP Header.
///
/// Represents a HTTP header.
///
/// See [`HttpRequestArgs::headers`] and [`HttpRequestResult::headers`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct HttpHeader {
    /// Name of the header.
    pub name: String,
    /// Value of the header.
    pub value: String,
}

/// # Transform Context.
///
/// ```text
/// record {
///     function : func(record { response : http_request_result; context : blob }) -> (http_request_result) query;
///     context : blob;
/// };
/// ```
///
/// See [`HttpRequestArgs::transform`].
#[derive(CandidType, Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct TransformContext {
    /// `func(record { response : http_request_result; context : blob }) -> (http_request_result) query;`.
    pub function: TransformFunc,

    /// Context to be passed to `transform` function to transform HTTP response for consensus
    #[serde(with = "serde_bytes")]
    pub context: Vec<u8>,
}

mod transform_func {
    #![allow(missing_docs)]
    use super::{HttpRequestResult, TransformArgs};
    candid::define_function!(pub TransformFunc : (TransformArgs) -> (HttpRequestResult) query);
}

/// # Transform Function.
///
/// The "transform" function of type:
/// ```text
/// func(record { response : http_request_result; context : blob }) -> (http_request_result) query
/// ```
#[doc(inline)]
pub use transform_func::TransformFunc;

/// # Transform Args.
///
/// ```text
/// record {
///     response : http_response;
///     context : blob;
/// }
/// ```
///
/// See [`TransformContext`].
#[derive(CandidType, Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TransformArgs {
    /// Raw response from remote service, to be transformed
    pub response: HttpRequestResult,

    /// Context for response transformation
    #[serde(with = "serde_bytes")]
    pub context: Vec<u8>,
}

/// # Flexible HTTP Request Args
///
/// Argument type of [`flexible_http_request`](https://docs.internetcomputer.org/references/management-canister/#flexible_http_request).
///
/// As for [`HttpRequestArgs`], except that there is no `is_replicated` and no
/// `pricing_version` (a flexible outcall is always priced with pricing version `2`),
/// and the committee can be sized with [`Self::replication`].
#[derive(CandidType, Deserialize, Debug, PartialEq, Eq, Clone, Default)]
pub struct FlexibleHttpRequestArgs {
    /// The requested URL.
    pub url: String,
    /// The maximal size of any single node's response in bytes.
    ///
    /// If None, 2MB will be the limit. It may be at most 2MB, or 4MB if the outcall is
    /// made by a bounded-wait call from a canister on the same subnet. This bounds the
    /// response but does not set the
    /// price, since a flexible outcall is charged for the resources it consumes.
    pub max_response_bytes: Option<u64>,
    /// The method of HTTP request.
    ///
    /// `PUT`, `DELETE` and `PATCH` are accepted only when the replication counts are
    /// deterministic, that is when `min_responses`, `max_responses` and `total_requests`
    /// are all equal.
    pub method: HttpMethod,
    /// List of HTTP request headers and their corresponding values.
    pub headers: Vec<HttpHeader>,
    /// Optionally provide request body.
    pub body: Option<Vec<u8>>,
    /// Name of the transform function which is `func (transform_args) -> (http_response) query`.
    ///
    /// Each node runs it on its own response.
    pub transform: Option<TransformContext>,
    /// How many nodes issue the request, and how many responses the caller requires
    /// and will accept.
    ///
    /// If None, the defaults of `floor(2 / 3 * N) + 1`, `N` and `N` are used for
    /// `min_responses`, `max_responses` and `total_requests`, where `N` is the number
    /// of nodes on the subnet.
    pub replication: Option<ReplicationCounts>,
}

/// # Replication Counts.
///
/// How many nodes perform a flexible HTTP outcall and how many responses the caller
/// requires and will accept.
///
/// The caller must ensure that `0 <= min_responses <= max_responses <= total_requests`
/// and `1 <= total_requests <= N`, where `N` is the number of nodes on the subnet, as
/// returned by [`ic_cdk::api::subnet_self_node_count`](https://docs.rs/ic-cdk/latest/ic_cdk/api/fn.subnet_self_node_count.html).
///
/// See [`FlexibleHttpRequestArgs::replication`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct ReplicationCounts {
    /// The fewest responses a successful outcall may carry.
    ///
    /// This determines when the outcall returns.
    pub min_responses: u32,
    /// The most responses the caller is willing to receive.
    pub max_responses: u32,
    /// How many nodes issue the HTTP request.
    pub total_requests: u32,
}

/// # Flexible HTTP Request Result
///
/// Result type of [`flexible_http_request`](https://docs.internetcomputer.org/references/management-canister/#flexible_http_request).
///
/// Both arms are delivered as a reply rather than as a reject. Only failures detected
/// before the requests are issued, such as invalid arguments or too few attached
/// cycles, are delivered as a reject.
#[derive(CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub enum FlexibleHttpRequestResult {
    /// Between `min_responses` and `max_responses` individual responses.
    ///
    /// The responses do not identify the node that produced them and their order is
    /// not specified.
    #[serde(rename = "ok")]
    Ok(Vec<HttpRequestResult>),
    /// The outcall could not meet the requested replication.
    #[serde(rename = "err")]
    Err(FlexibleHttpRequestErr),
}

/// # Flexible HTTP Request Err
///
/// The error arm of [`FlexibleHttpRequestResult`].
#[derive(CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, Clone, Default)]
pub struct FlexibleHttpRequestErr {
    /// Why the outcall as a whole failed to meet the requested replication.
    pub global_error: Option<FlexibleHttpGlobalError>,
    /// What the individual nodes did.
    ///
    /// Which nodes appear depends on the error, and the vector is not guaranteed to
    /// list every node the outcall was issued to.
    pub node_details: Vec<FlexibleHttpNodeDetail>,
    /// A textual error message.
    pub message: String,
}

/// # Flexible HTTP Global Error.
///
/// See [`FlexibleHttpRequestErr::global_error`].
#[derive(CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub enum FlexibleHttpGlobalError {
    /// Fewer than `min_responses` responses were collected before a system-defined timeout.
    #[serde(rename = "timeout")]
    Timeout(Reserved),
    /// What the nodes left unspent of the attached cycles no longer covers delivering
    /// any result the outcall could still produce.
    #[serde(rename = "out_of_cycles")]
    OutOfCycles(Reserved),
    /// No combination of at least `min_responses` available responses could fit into
    /// the total result limit.
    #[serde(rename = "responses_too_large")]
    ResponsesTooLarge(Reserved),
    /// More than `total_requests - min_responses` nodes returned reject responses, so
    /// at least `min_responses` successful responses can never be collected.
    #[serde(rename = "too_many_rejects")]
    TooManyRejects(Reserved),
}

/// # Flexible HTTP Node Detail.
///
/// What one node did. See [`FlexibleHttpRequestErr::node_details`].
#[derive(CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub struct FlexibleHttpNodeDetail {
    /// The node this entry is about.
    pub node_id: Principal,
    /// The resources the node used.
    pub report: HttpRequestResourceReport,
    /// Diagnostic detail about what the node did.
    pub error: Option<FlexibleHttpNodeError>,
}

/// # HTTP Request Resource Report.
///
/// An accounting of the resources one node used. See [`FlexibleHttpNodeDetail::report`].
///
/// Every field is optional: a field is absent when the corresponding resource is not
/// reported. An implementation may leave the whole report empty, so do not rely on it
/// to diagnose a failure.
#[derive(CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, Clone, Default)]
pub struct HttpRequestResourceReport {
    /// Bytes of the HTTP response, before transformation.
    pub raw_response_bytes: Option<ResourceUsage<u64>>,
    /// Time between sending the request and fully receiving the response.
    pub http_roundtrip_time_ms: Option<ResourceUsage<u64>>,
    /// Instructions the transform function used.
    pub transform_instructions: Option<ResourceUsage<u64>>,
    /// Bytes of the response after transformation.
    pub transformed_response_bytes: Option<ResourceUsage<u64>>,
    /// Cycles the node spent.
    pub cycles: Option<ResourceUsage<Nat>>,
}

/// # Resource Usage.
///
/// Whether a resource was consumed, and how much, or whether it ran over its budget.
///
/// See [`HttpRequestResourceReport`].
#[derive(CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, Clone)]
pub enum ResourceUsage<T> {
    /// The amount consumed.
    #[serde(rename = "used")]
    Used(T),
    /// The node failed because this resource ran over its budget.
    #[serde(rename = "exceeded")]
    Exceeded(Reserved),
}

/// # Flexible HTTP Node Error.
///
/// See [`FlexibleHttpNodeDetail::error`].
///
/// The `code` values are diagnostic strings and are not a fixed enumeration, so do not
/// branch on them.
#[derive(CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, Clone, Default)]
pub struct FlexibleHttpNodeError {
    /// A short diagnostic code.
    pub code: String,
    /// A textual message.
    pub message: String,
}

/// # ECDSA Key ID.
///
/// See [`EcdsaPublicKeyArgs::key_id`] and [`SignWithEcdsaArgs::key_id`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct EcdsaKeyId {
    /// Curve of the key.
    pub curve: EcdsaCurve,
    /// Name of the key.
    pub name: String,
}

/// # ECDSA Curve.
#[derive(
    CandidType,
    Serialize,
    Deserialize,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Clone,
    Copy,
    Default,
)]
pub enum EcdsaCurve {
    /// secp256k1
    #[default]
    #[serde(rename = "secp256k1")]
    Secp256k1,
    /// secp256r1
    #[serde(rename = "secp256r1")]
    Secp256r1,
}

impl From<EcdsaCurve> for u32 {
    fn from(val: EcdsaCurve) -> Self {
        match val {
            EcdsaCurve::Secp256k1 => 0,
            EcdsaCurve::Secp256r1 => 1,
        }
    }
}

/// # ECDSA Public Key Args.
///
/// Argument type of [`ecdsa_public_key`](https://docs.internetcomputer.org/references/management-canister/#ecdsa_public_key).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct EcdsaPublicKeyArgs {
    /// Canister id, default to the canister id of the caller if `None`.
    pub canister_id: Option<CanisterId>,
    /// A vector of variable length byte strings.
    pub derivation_path: Vec<Vec<u8>>,
    /// The key ID.
    pub key_id: EcdsaKeyId,
}

/// # ECDSA Public Key Result.
///
/// Result type of [`ecdsa_public_key`](https://docs.internetcomputer.org/references/management-canister/#ecdsa_public_key).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct EcdsaPublicKeyResult {
    /// An ECDSA public key encoded in SEC1 compressed form.
    #[serde(with = "serde_bytes")]
    pub public_key: Vec<u8>,
    /// Can be used to deterministically derive child keys of the [`public_key`](Self::public_key).
    #[serde(with = "serde_bytes")]
    pub chain_code: Vec<u8>,
}

/// # Sign With ECDSA Args.
///
/// Argument type of [`sign_with_ecdsa`](https://docs.internetcomputer.org/references/management-canister/#sign_with_ecdsa).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct SignWithEcdsaArgs {
    /// Hash of the message with length of 32 bytes.
    #[serde(with = "serde_bytes")]
    pub message_hash: Vec<u8>,
    /// A vector of variable length byte strings.
    pub derivation_path: Vec<Vec<u8>>,
    /// The key ID.
    pub key_id: EcdsaKeyId,
}

/// # Sign With ECDSA Result.
///
/// Result type of [`sign_with_ecdsa`](https://docs.internetcomputer.org/references/management-canister/#sign_with_ecdsa).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct SignWithEcdsaResult {
    /// Encoded as the concatenation of the SEC1 encodings of the two values `r` and `s`.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// # Schnorr Key ID.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct SchnorrKeyId {
    /// Algorithm of the key.
    pub algorithm: SchnorrAlgorithm,
    /// Name of the key.
    pub name: String,
}

/// # Schnorr Algorithm.
///
/// See [`SchnorrKeyId::algorithm`].
#[derive(
    CandidType,
    Serialize,
    Deserialize,
    Debug,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Clone,
    Copy,
    Default,
)]
pub enum SchnorrAlgorithm {
    /// BIP-340 secp256k1.
    #[serde(rename = "bip340secp256k1")]
    #[default]
    Bip340secp256k1,
    /// ed25519.
    #[serde(rename = "ed25519")]
    Ed25519,
}

impl From<SchnorrAlgorithm> for u32 {
    fn from(val: SchnorrAlgorithm) -> Self {
        match val {
            SchnorrAlgorithm::Bip340secp256k1 => 0,
            SchnorrAlgorithm::Ed25519 => 1,
        }
    }
}

/// # Schnorr Public Key Args.
///
/// Argument type of [`schnorr_public_key`](https://docs.internetcomputer.org/references/management-canister/#schnorr_public_key).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct SchnorrPublicKeyArgs {
    /// Canister id, default to the canister id of the caller if `None`.
    pub canister_id: Option<CanisterId>,
    /// A vector of variable length byte strings.
    pub derivation_path: Vec<Vec<u8>>,
    /// The key ID.
    pub key_id: SchnorrKeyId,
}

/// # Schnorr Public Key Result.
///
/// Result type of [`schnorr_public_key`](https://docs.internetcomputer.org/references/management-canister/#schnorr_public_key).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct SchnorrPublicKeyResult {
    /// An Schnorr public key encoded in SEC1 compressed form.
    #[serde(with = "serde_bytes")]
    pub public_key: Vec<u8>,
    /// Can be used to deterministically derive child keys of the `public_key`.
    #[serde(with = "serde_bytes")]
    pub chain_code: Vec<u8>,
}

/// # Schnorr Aux.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub enum SchnorrAux {
    #[serde(rename = "bip341")]
    Bip341(Bip341),
}

/// # Bip341 variant of Schnorr Aux.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct Bip341 {
    /// Merkle tree root hash.
    pub merkle_root_hash: Vec<u8>,
}

/// # Sign With Schnorr Args.
///
/// Argument type of [`sign_with_schnorr`](https://docs.internetcomputer.org/references/management-canister/#sign_with_schnorr).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct SignWithSchnorrArgs {
    /// Message to be signed.
    #[serde(with = "serde_bytes")]
    pub message: Vec<u8>,
    /// A vector of variable length byte strings.
    pub derivation_path: Vec<Vec<u8>>,
    /// The key ID.
    pub key_id: SchnorrKeyId,
    /// Schnorr auxiliary inputs.
    pub aux: Option<SchnorrAux>,
}

/// # Sign With Schnorr Result.
///
/// Result type of [`sign_with_schnorr`](https://docs.internetcomputer.org/references/management-canister/#sign_with_schnorr).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct SignWithSchnorrResult {
    /// The signature.
    ///
    /// The encoding of the signature depends on the key ID's algorithm.
    /// See [`sign_with_schnorr`](https://docs.internetcomputer.org/references/management-canister/#sign_with_schnorr) for more details.
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}

/// # The curve used for key derivation.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Copy,
)]
pub enum VetKDCurve {
    /// BLS12-381 G2
    #[serde(rename = "bls12_381_g2")]
    #[allow(non_camel_case_types)]
    Bls12_381_G2,
}

impl From<VetKDCurve> for u32 {
    fn from(val: VetKDCurve) -> Self {
        match val {
            VetKDCurve::Bls12_381_G2 => 0,
        }
    }
}

#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct VetKDKeyId {
    /// The curve used for key derivation.
    pub curve: VetKDCurve,
    /// The name of the key.
    pub name: String,
}

/// # VetKD public key request.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct VetKDPublicKeyArgs {
    /// Canister id, defaults to the canister id of the caller if `None`.
    pub canister_id: Option<CanisterId>,
    /// The context of the key derivation.
    pub context: Vec<u8>,
    /// The key id.
    pub key_id: VetKDKeyId,
}

/// # VetKD public key reply.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct VetKDPublicKeyResult {
    /// The public key.
    pub public_key: Vec<u8>,
}

/// # VetKD derive key request.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct VetKDDeriveKeyArgs {
    /// The input of the key derivation.
    pub input: Vec<u8>,
    /// The context of the key derivation.
    pub context: Vec<u8>,
    /// The transport public key used to encrypt the derived key.
    pub transport_public_key: Vec<u8>,
    /// The id of the key deployed on the Internet Computer.
    pub key_id: VetKDKeyId,
}

/// # VetKD derive key reply.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct VetKDDeriveKeyResult {
    /// The derived key encrypted with the transport public key.
    pub encrypted_key: Vec<u8>,
}

/// # Node Metrics History Args.
///
/// Argument type of [`node_metrics_history`](https://docs.internetcomputer.org/references/management-canister/#node_metrics_history).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct NodeMetricsHistoryArgs {
    /// Subnet ID.
    pub subnet_id: Principal,
    /// The returned time series will start at this timestamp.
    pub start_at_timestamp_nanos: u64,
}

/// # Node Metrics History Result.
///
/// Result type of [`node_metrics_history`](https://docs.internetcomputer.org/references/management-canister/#node_metrics_history).
pub type NodeMetricsHistoryResult = Vec<NodeMetricsHistoryRecord>;

/// # Node Metrics History Record.
///
/// A record in [`NodeMetricsHistoryResult`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct NodeMetricsHistoryRecord {
    /// Timestamp of the record.
    pub timestamp_nanos: u64,
    /// Metrics of the nodes.
    pub node_metrics: Vec<NodeMetrics>,
}

/// # Node Metrics.
///
/// See [`NodeMetricsHistoryRecord::node_metrics`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct NodeMetrics {
    /// Node ID.
    pub node_id: Principal,
    /// Number of blocks proposed by this node.
    pub num_blocks_proposed_total: u64,
    /// Number of failed block proposals by this node.
    pub num_block_failures_total: u64,
}

/// # Subnet Info Args.
///
/// Argument type of [`subnet_info`](https://docs.internetcomputer.org/references/management-canister/#subnet_info).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct SubnetInfoArgs {
    /// Subnet ID.
    pub subnet_id: Principal,
}

/// # Subnet Info Result.
///
/// Result type of [`subnet_info`](https://docs.internetcomputer.org/references/management-canister/#subnet_info).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct SubnetInfoResult {
    /// Replica version of the subnet.
    pub replica_version: String,
    /// Registry version of the subnet.
    pub registry_version: u64,
}

/// # Subnet Metrics Args.
///
/// Argument type of [`subnet_metrics`](https://docs.internetcomputer.org/references/management-canister/#subnet_metrics).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct SubnetMetricsArgs {
    /// Subnet ID.
    pub subnet_id: Principal,
}

/// # Subnet Metrics Result.
///
/// Result type of [`subnet_metrics`](https://docs.internetcomputer.org/references/management-canister/#subnet_metrics).
///
/// This API is EXPERIMENTAL and may evolve in a non-backward-compatible way.
///
/// # Freshness
///
/// Only `block_height` is current as of the block in which the call is executed.
/// The other five are read from the subnet's aggregated metrics, which the replica
/// updates at the *end* of a round, so they describe the state as of an earlier
/// block:
///
/// - `num_canisters`, `consumed_cycles_total`, `update_transactions_total` and
///   `million_round_instructions_total` are as of the end of the previous round.
/// - `canister_state_bytes` is recomputed only every 10 rounds, because summing it
///   over every canister is expensive and it does not need to be exact. It can
///   therefore be up to ten rounds stale, and reads as `0` for the first rounds
///   after the subnet is created.
///
/// All but `million_round_instructions_total` are the same values, with the same
/// staleness, that `read_state` returns for the `/subnet/<subnet_id>/metrics` path,
/// so those agree; that field has no `read_state` counterpart.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct SubnetMetricsResult {
    /// Height of the block in whose execution the call is processed.
    /// Monotonically non-decreasing for a given subnet; the heights of different
    /// subnets are unrelated.
    pub block_height: Nat,
    /// Number of canisters on the subnet, as of the end of the previous round.
    pub num_canisters: Nat,
    /// Total size in bytes of the state taken by the canisters on the subnet, as
    /// of the end of the previous round.
    ///
    /// Recomputed only every 10 rounds, so this can be up to ten rounds stale
    /// (and reads as `0` for the first rounds after the subnet is created). See
    /// the type-level "Freshness" note.
    pub canister_state_bytes: Nat,
    /// Total cycles removed from circulation on the subnet by all current and
    /// deleted canisters, as of the end of the previous round.
    pub consumed_cycles_total: Nat,
    /// Total number of transactions processed on the subnet, i.e. the total
    /// number of messages executed in replicated mode, as of the end of the
    /// previous round.
    pub update_transactions_total: Nat,
    /// Total instructions the subnet accounted for across the execution phases of
    /// all rounds, as of the end of the previous round, counted in units of one
    /// million and rounded up: a value of 42 means 42 million instructions.
    ///
    /// Covers both executed Wasm and the fixed per-execution and per-canister
    /// scheduler overheads plus non-Wasm charges (compilation, chunk assembly,
    /// snapshots), so this is not a Wasm instruction meter.
    pub million_round_instructions_total: Nat,
}

/// # Canister ID Range.
///
/// A closed range of canister IDs, both endpoints inclusive.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct CanisterIdRange {
    /// Start of the range (inclusive).
    pub start: CanisterId,
    /// End of the range (inclusive).
    pub end: CanisterId,
}

/// # List Canisters Result.
///
/// Result type of [`list_canisters`](https://docs.internetcomputer.org/references/management-canister/#list_canisters).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct ListCanistersResult {
    /// Canister IDs of existing canisters on the subnet, encoded as a list of closed ranges.
    pub canisters: Vec<CanisterIdRange>,
}

/// # Provisional Create Canister With Cycles Args.
///
/// Argument type of [`provisional_create_canister_with_cycles`](https://docs.internetcomputer.org/references/management-canister/#provisional_create_canister_with_cycles).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct ProvisionalCreateCanisterWithCyclesArgs {
    /// The created canister will have this amount of cycles.
    pub amount: Option<Nat>,
    /// Canister settings.
    pub settings: Option<CanisterSettings>,
    /// If set, the canister will be created under this id.
    pub specified_id: Option<CanisterId>,
    /// Must match the canister's [`canister_version`](https://docs.internetcomputer.org/references/ic-interface-spec/canister-interface/#system-api-canister-version) value when specified.
    pub sender_canister_version: Option<u64>,
}

/// # Provisional Create Canister With Cycles Result.
///
/// Result type of [`provisional_create_canister_with_cycles`](https://docs.internetcomputer.org/references/management-canister/#provisional_create_canister_with_cycles).
pub type ProvisionalCreateCanisterWithCyclesResult = CanisterIdRecord;

/// # Provisional Top Up Canister Args.
///
/// Argument type of [`provisional_top_up_canister`](https://docs.internetcomputer.org/references/management-canister/#provisional_top_up_canister).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct ProvisionalTopUpCanisterArgs {
    /// Canister ID.
    pub canister_id: CanisterId,
    /// Amount of cycles to be added.
    pub amount: Nat,
}

/// # Snapshot ID.
///
/// See [`Snapshot::id`].
pub type SnapshotId = Vec<u8>;

/// # Snapshot.
///
/// A snapshot of the canister's state at a given point in time.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone, Default,
)]
pub struct Snapshot {
    /// Snapshot ID.
    pub id: SnapshotId,
    /// Timestamp at which the snapshot was taken.
    pub taken_at_timestamp: u64,
    /// Total size of the snapshot in bytes.
    pub total_size: u64,
}

/// # Take Canister Snapshot Args.
///
/// Argument type of [`take_canister_snapshot`](https://docs.internetcomputer.org/references/management-canister/#take_canister_snapshot).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct TakeCanisterSnapshotArgs {
    /// Canister ID.
    pub canister_id: CanisterId,
    /// An optional snapshot ID to be replaced by the new snapshot.
    ///
    /// The snapshot identified by the specified ID will be deleted once a new snapshot has been successfully created.
    pub replace_snapshot: Option<SnapshotId>,
    /// If true, uninstall the canister code after taking the snapshot.
    pub uninstall_code: Option<bool>,
    /// Must match the canister's [`canister_version`](https://docs.internetcomputer.org/references/ic-interface-spec/canister-interface/#system-api-canister-version) value when specified.
    pub sender_canister_version: Option<u64>,
}

/// # Take Canister Snapshot Result.
///
/// Result type of [`take_canister_snapshot`](https://docs.internetcomputer.org/references/management-canister/#take_canister_snapshot).
pub type TakeCanisterSnapshotResult = Snapshot;

/// # Load Canister Snapshot Args.
///
/// Argument type of [`load_canister_snapshot`](https://docs.internetcomputer.org/references/management-canister/#load_canister_snapshot).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct LoadCanisterSnapshotArgs {
    /// Canister ID.
    pub canister_id: CanisterId,
    /// ID of the snapshot to be loaded.
    pub snapshot_id: SnapshotId,
    /// Must match the canister's [`canister_version`](https://docs.internetcomputer.org/references/ic-interface-spec/canister-interface/#system-api-canister-version) value when specified.
    pub sender_canister_version: Option<u64>,
}

/// # List Canister Snapshots Args.
///
/// Argument type of [`list_canister_snapshots`](https://docs.internetcomputer.org/references/management-canister/#list_canister_snapshots).
pub type ListCanisterSnapshotsArgs = CanisterIdRecord;

/// # List Canister Snapshots Result.
///
/// Result type of [`list_canister_snapshots`](https://docs.internetcomputer.org/references/management-canister/#list_canister_snapshots).
pub type ListCanisterSnapshotsResult = Vec<Snapshot>;

/// # Delete Canister Snapshot Args.
///
/// Argument type of [`delete_canister_snapshot`](https://docs.internetcomputer.org/references/management-canister/#delete_canister_snapshot).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct DeleteCanisterSnapshotArgs {
    /// Canister ID.
    pub canister_id: CanisterId,
    /// ID of the snapshot to be deleted.
    pub snapshot_id: SnapshotId,
}

/// # Read Canister Snapshot Metadata Args.
///
/// Argument type of [`read_canister_snapshot_metadata`](https://docs.internetcomputer.org/references/management-canister/#read_canister_snapshot_metadata).
#[derive(CandidType, Serialize, Deserialize, Debug, Clone)]
pub struct ReadCanisterSnapshotMetadataArgs {
    /// Canister ID.
    pub canister_id: CanisterId,
    /// ID of the snapshot to be read.
    pub snapshot_id: SnapshotId,
}

/// # Read Canister Snapshot Metadata Result.
///
/// Result type of [`read_canister_snapshot_metadata`](https://docs.internetcomputer.org/references/management-canister/#read_canister_snapshot_metadata).
#[derive(CandidType, Serialize, Deserialize, Debug, Clone)]
pub struct ReadCanisterSnapshotMetadataResult {
    /// How the snapshot was created.
    pub source: Option<SnapshotSource>,
    /// The Unix nanosecond timestamp the snapshot was taken at.
    pub taken_at_timestamp: u64,
    /// The size of the Wasm module in bytes.
    pub wasm_module_size: u64,
    /// The exported WebAssembly global variables of the canister.
    pub globals: Vec<Option<SnapshotMetadataGlobal>>,
    /// The size of the Wasm heap memory in bytes.
    pub wasm_memory_size: u64,
    /// The size of the stable memory in bytes.
    pub stable_memory_size: u64,
    /// Hashes of the chunks in the Wasm chunk store.
    pub wasm_chunk_store: StoredChunksResult,
    /// The version of the canister at the time the snapshot was taken.
    pub canister_version: u64,
    /// The certified data of the canister.
    #[serde(with = "serde_bytes")]
    pub certified_data: Vec<u8>,
    /// The status of the canister's global timer.
    pub global_timer: Option<CanisterTimer>,
    /// The status of the on-low-Wasm-memory hook.
    pub on_low_wasm_memory_hook_status: Option<OnLowWasmMemoryHookStatus>,
}

/// # Snapshot Source.
///
/// How a canister snapshot was created.
///
/// See [`ReadCanisterSnapshotMetadataResult::source`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub enum SnapshotSource {
    /// The snapshot was taken from a running canister.
    #[serde(rename = "taken_from_canister")]
    TakenFromCanister(Reserved),
    /// The snapshot was created by uploading metadata and data.
    #[serde(rename = "metadata_upload")]
    MetadataUpload(Reserved),
}

/// # Snapshot Metadata Global.
///
/// An exported WebAssembly global variable of a canister snapshot.
///
/// See [`ReadCanisterSnapshotMetadataResult::globals`].
#[derive(CandidType, Serialize, Deserialize, Debug, Clone)]
pub enum SnapshotMetadataGlobal {
    /// A 32-bit integer.
    #[serde(rename = "i32")]
    I32(i32),
    /// A 64-bit integer.
    #[serde(rename = "i64")]
    I64(i64),
    /// A 32-bit floating point number.
    #[serde(rename = "f32")]
    F32(f32),
    /// A 64-bit floating point number.
    #[serde(rename = "f64")]
    F64(f64),
    /// A 128-bit integer.
    #[serde(rename = "v128")]
    V128(Nat),
}

/// # Canister Timer.
///
/// The status of a canister's global timer.
///
/// See [`ReadCanisterSnapshotMetadataResult::global_timer`].
#[derive(CandidType, Serialize, Deserialize, Debug, Clone)]
pub enum CanisterTimer {
    /// The global timer is not set.
    #[serde(rename = "inactive")]
    Inactive,
    /// The global timer is set to fire at the given Unix nanosecond timestamp.
    #[serde(rename = "active")]
    Active(u64),
}

/// # On Low Wasm Memory Hook Status.
///
/// The execution status of the on-low-Wasm-memory hook.
///
/// See [`ReadCanisterSnapshotMetadataResult::on_low_wasm_memory_hook_status`].
#[derive(CandidType, Serialize, Deserialize, Debug, Clone)]
pub enum OnLowWasmMemoryHookStatus {
    /// The hook's trigger condition is not satisfied.
    #[serde(rename = "condition_not_satisfied")]
    ConditionNotSatisfied,
    /// The hook is scheduled to run.
    #[serde(rename = "ready")]
    Ready,
    /// The hook has already been executed.
    #[serde(rename = "executed")]
    Executed,
}

/// # Read Canister Snapshot Data Args.
///
/// Argument type of [`read_canister_snapshot_data`](https://docs.internetcomputer.org/references/management-canister/#read_canister_snapshot_data).
#[derive(CandidType, Serialize, Deserialize, Debug, Clone)]
pub struct ReadCanisterSnapshotDataArgs {
    /// Canister ID.
    pub canister_id: CanisterId,
    /// ID of the snapshot.
    pub snapshot_id: SnapshotId,
    /// The region of the snapshot to read.
    pub kind: SnapshotDataKind,
}

/// # Snapshot Data Kind.
///
/// Identifies a region within a snapshot to read.
///
/// See [`ReadCanisterSnapshotDataArgs::kind`].
#[derive(CandidType, Serialize, Deserialize, Debug, Clone)]
pub enum SnapshotDataKind {
    /// Wasm module.
    #[serde(rename = "wasm_module")]
    WasmModule {
        /// Offset in bytes.
        offset: u64,
        /// Size of the data in bytes.
        size: u64,
    },
    /// Wasm memory.
    #[serde(rename = "wasm_memory")]
    WasmMemory {
        /// Offset in bytes.
        offset: u64,
        /// Size of the data in bytes.
        size: u64,
    },
    /// Stable memory.
    #[serde(rename = "stable_memory")]
    StableMemory {
        /// Offset in bytes.
        offset: u64,
        /// Size of the data in bytes.
        size: u64,
    },
    /// Chunk hash.
    #[serde(rename = "wasm_chunk")]
    WasmChunk {
        /// The hash of the chunk.
        #[serde(with = "serde_bytes")]
        hash: Vec<u8>,
    },
}

/// # Read Canister Snapshot Data Result.
///
/// Result type of [`read_canister_snapshot_data`](https://docs.internetcomputer.org/references/management-canister/#read_canister_snapshot_data).
#[derive(CandidType, Serialize, Deserialize, Debug, Clone)]
pub struct ReadCanisterSnapshotDataResult {
    /// The requested chunk of snapshot data.
    #[serde(with = "serde_bytes")]
    pub chunk: Vec<u8>,
}

/// # Upload Canister Snapshot Metadata Args.
///
/// Argument type of [`upload_canister_snapshot_metadata`](https://docs.internetcomputer.org/references/management-canister/#upload_canister_snapshot_metadata).
#[derive(CandidType, Serialize, Deserialize, Debug, Clone)]
pub struct UploadCanisterSnapshotMetadataArgs {
    /// Canister ID.
    pub canister_id: CanisterId,
    /// An optional snapshot ID to be replaced by the new snapshot.
    ///
    /// The snapshot identified by the specified ID will be deleted once a new snapshot has been successfully created.
    pub replace_snapshot: Option<SnapshotId>,
    /// The size of the Wasm module.
    pub wasm_module_size: u64,
    /// The globals.
    pub globals: Vec<SnapshotMetadataGlobal>,
    /// The size of the Wasm memory.
    pub wasm_memory_size: u64,
    /// The size of the stable memory.
    pub stable_memory_size: u64,
    /// The certified data.
    pub certified_data: Vec<u8>,
    /// The status of the global timer.
    pub global_timer: Option<CanisterTimer>,
    /// The status of the low wasm memory hook.
    pub on_low_wasm_memory_hook_status: Option<OnLowWasmMemoryHookStatus>,
}

/// # Upload Canister Snapshot Metadata Result.
///
/// Result type of [`upload_canister_snapshot_metadata`](https://docs.internetcomputer.org/references/management-canister/#upload_canister_snapshot_metadata).
#[derive(CandidType, Serialize, Deserialize, Debug, Clone)]
pub struct UploadCanisterSnapshotMetadataResult {
    /// The ID of the snapshot.
    pub snapshot_id: SnapshotId,
}

/// # Upload Canister Snapshot Data Args.
///
/// Argument type of [`upload_canister_snapshot_data`](https://docs.internetcomputer.org/references/management-canister/#upload_canister_snapshot_data).
#[derive(CandidType, Serialize, Deserialize, Debug, Clone)]
pub struct UploadCanisterSnapshotDataArgs {
    /// Canister ID.
    pub canister_id: CanisterId,
    /// ID of the snapshot.
    pub snapshot_id: SnapshotId,
    /// The region of the snapshot to write.
    pub kind: SnapshotDataOffset,
    /// The chunk of data to upload.
    pub chunk: Vec<u8>,
}

/// # Snapshot Data Offset.
///
/// Identifies a region within a snapshot to write.
///
/// See [`UploadCanisterSnapshotDataArgs::kind`].
#[derive(CandidType, Serialize, Deserialize, Debug, Clone)]
pub enum SnapshotDataOffset {
    /// Wasm module.
    #[serde(rename = "wasm_module")]
    WasmModule {
        /// Offset in bytes.
        offset: u64,
    },
    /// Wasm memory.
    #[serde(rename = "wasm_memory")]
    WasmMemory {
        /// Offset in bytes.
        offset: u64,
    },
    /// Stable memory.
    #[serde(rename = "stable_memory")]
    StableMemory {
        /// Offset in bytes.
        offset: u64,
    },
    /// Wasm chunk.
    #[serde(rename = "wasm_chunk")]
    WasmChunk,
}

/// # Canister Log Filter.
///
/// Filter for canister log records.
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub enum CanisterLogFilter {
    /// Filter logs by index range `[start, end)`.
    #[serde(rename = "by_idx")]
    ByIdx {
        /// Start of the range (inclusive).
        start: u64,
        /// End of the range (exclusive).
        ///
        /// If `end <= start`, the range is empty.
        end: u64,
    },
    /// Filter logs by timestamp range `[start, end)`.
    #[serde(rename = "by_timestamp_nanos")]
    ByTimestampNanos {
        /// Start of the range (inclusive).
        start: u64,
        /// End of the range (exclusive).
        ///
        /// If `end <= start`, the range is empty.
        end: u64,
    },
}

/// # Fetch Canister Logs Args.
///
/// Argument type of [`fetch_canister_logs`](https://docs.internetcomputer.org/references/management-canister/#fetch_canister_logs).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct FetchCanisterLogsArgs {
    /// Canister ID.
    pub canister_id: CanisterId,
    /// Optional filter for the returned log records.
    pub filter: Option<CanisterLogFilter>,
}

/// # Canister Log Record
///
/// See [`FetchCanisterLogsResult::canister_log_records`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct CanisterLogRecord {
    /// The index of the log record.
    pub idx: u64,
    /// The timestamp of the log record.
    pub timestamp_nanos: u64,
    /// The content of the log record.
    #[serde(with = "serde_bytes")]
    pub content: Vec<u8>,
}

/// # Fetch Canister Logs Result.
///
/// Result type of [`fetch_canister_logs`](https://docs.internetcomputer.org/references/management-canister/#fetch_canister_logs).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct FetchCanisterLogsResult {
    /// The logs of the canister.
    pub canister_log_records: Vec<CanisterLogRecord>,
}

/// # Cycles Consumed.
///
/// Breakdown of cycles consumed by a canister.
///
/// The amounts cover everything consumed since April 2023, as far back as any
/// per-use-case record of a canister goes; [`Self::http_outcalls`] is the one
/// exception (see there).
///
/// See [`CanisterMetricsResult::cycles_consumed`].
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct CyclesConsumed {
    /// Cycles consumed for memory storage.
    pub memory: Nat,
    /// Cycles consumed for compute allocation.
    pub compute_allocation: Nat,
    /// Cycles consumed for ingress induction.
    pub ingress_induction: Nat,
    /// Cycles consumed for instruction execution.
    pub instructions: Nat,
    /// Cycles consumed for request and response transmission.
    pub request_and_response_transmission: Nat,
    /// Cycles consumed when the canister was uninstalled by the system due to running out of cycles.
    ///
    /// This is only updated on system-triggered uninstallation (i.e. the canister ran out of
    /// cycles). Explicit calls to [`uninstall_code`](https://docs.internetcomputer.org/references/management-canister/#uninstall_code)
    /// do not update this metric; in that case other metrics (e.g. [`ingress_induction`](Self::ingress_induction))
    /// may be updated instead.
    pub uninstall: Nat,
    /// Cycles consumed for canister creation.
    pub canister_creation: Nat,
    /// Cycles consumed for HTTP outcalls.
    ///
    /// Unlike the other fields, covers only the outcalls made since May 2026: no
    /// per-canister total from before then is retained.
    pub http_outcalls: Nat,
    /// Cycles burned (i.e. not returned to the canister).
    pub burned_cycles: Nat,
}

/// # Canister Metrics Args.
///
/// Argument type of [`canister_metrics`](https://docs.internetcomputer.org/references/management-canister/#canister_metrics).
pub type CanisterMetricsArgs = CanisterIdRecord;

/// # Canister Metrics Result.
///
/// Result type of [`canister_metrics`](https://docs.internetcomputer.org/references/management-canister/#canister_metrics).
#[derive(
    CandidType, Serialize, Deserialize, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Clone,
)]
pub struct CanisterMetricsResult {
    /// Cycles consumed by the canister.
    pub cycles_consumed: CyclesConsumed,
}
