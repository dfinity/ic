use crate::canister_logs::fetch_canister_logs;
use crate::canister_manager::CanisterManager;
use crate::canister_manager::types::{
    CanisterManagerError, CanisterManagerResponse, DtsInstallCodeResult, InstallCodeContext,
    PausedInstallCodeExecution,
};
use crate::canister_settings::CanisterSettings;
use crate::execution::call_or_task::execute_call_or_task;
use crate::execution::common::{
    CanisterAccess, canister_info, finish_call_with_error, list_canisters, replicated_call_method,
    validate_replicated_call, validate_sender_on_subnet,
};
use crate::execution::inspect_message;
use crate::execution::response::execute_response;
use crate::execution_environment_metrics::{
    ExecutionEnvironmentMetrics, SUBMITTED_OUTCOME_LABEL, SUCCESS_STATUS_LABEL,
};
use crate::http_streams;
use crate::hypervisor::Hypervisor;
use crate::ic00_permissions::Ic00MethodPermissions;
use crate::metrics::{CallTreeMetrics, CallTreeMetricsImpl, IngressFilterMetrics};
use candid::Encode;
use ic_base_types::PrincipalId;
use ic_config::execution_environment::Config as ExecutionConfig;
use ic_config::flag_status::FlagStatus;
use ic_crypto_utils_canister_threshold_sig::derive_threshold_public_key;
use ic_cycles_account_manager::{
    CyclesAccountManager, CyclesAccountManagerSubnetConfig, IngressInductionCost,
    ResourceSaturation,
};
use ic_embedders::wasmtime_embedder::system_api::{ExecutionParameters, InstructionLimits};
use ic_error_types::{ErrorCode, RejectCode, UserError};
use ic_interfaces::execution_environment::{
    ExecutionMode, IngressHistoryWriter, RegistryExecutionSettings, SubnetAvailableMemory,
};
use ic_limits::MAX_PAIRED_PRE_SIGNATURES;
use ic_logger::{ReplicaLogger, error, info, warn};
use ic_management_canister_types_private::{
    CanisterChangeDetails, CanisterChangeOrigin, CanisterHttpRequestArgs, CanisterIdRecord,
    CanisterInfoRequest, CanisterInstallMode, CanisterMetadataRequest, CanisterMetricsArgs,
    ClearChunkStoreArgs, CreateCanisterArgs, DeleteCanisterSnapshotArgs, ECDSAPublicKeyArgs,
    ECDSAPublicKeyResponse, EmptyBlob, FetchCanisterLogsRequest, FlexibleCanisterHttpRequestArgs,
    HttpStreamArgs, HttpStreamOpenArgs, HttpStreamReadArgs, HttpStreamWriteArgs, IC_00,
    InstallChunkedCodeArgs, InstallCodeArgsV2, ListCanisterSnapshotArgs, LoadCanisterSnapshotArgs,
    MasterPublicKeyId, Method as Ic00Method, NodeMetricsHistoryArgs, Payload as Ic00Payload,
    ProvisionalCreateCanisterWithCyclesArgs, ProvisionalTopUpCanisterArgs,
    ReadCanisterSnapshotDataArgs, ReadCanisterSnapshotMetadataArgs, RenameCanisterArgs,
    ReshareChainKeyArgs, SchnorrAlgorithm, SchnorrPublicKeyArgs, SchnorrPublicKeyResponse,
    SetupInitialDKGArgs, SignWithECDSAArgs, SignWithSchnorrArgs, SignWithSchnorrAux,
    StoredChunksArgs, SubnetInfoArgs, SubnetInfoResponse, SubnetMetricsArgs, SubnetMetricsResponse,
    TakeCanisterSnapshotArgs, UninstallCodeArgs, UpdateSettingsArgs,
    UploadCanisterSnapshotDataArgs, UploadCanisterSnapshotMetadataArgs, UploadChunkArgs,
    VetKdDeriveKeyArgs, VetKdPublicKeyArgs, VetKdPublicKeyResult,
};
use ic_metrics::MetricsRegistry;
use ic_registry_provisional_whitelist::ProvisionalWhitelist;
use ic_registry_resource_limits::ResourceLimits;
use ic_registry_subnet_type::SubnetType;
use ic_replicated_state::canister_state::{
    NextExecution,
    system_state::{PausedExecutionId, wasm_chunk_store::CHUNK_SIZE},
};
use ic_replicated_state::metadata_state::subnet_call_context_manager::{
    EcdsaArguments, InstallCodeCall, InstallCodeCallId, PreSignatureStash, ReshareChainKeyContext,
    SchnorrArguments, SetupInitialDkgContext, SignWithThresholdContext, StopCanisterCall,
    SubnetCallContext, ThresholdArguments, VetKdArguments,
};
use ic_replicated_state::{
    CanisterState, CanisterStatus, ExecutionTask, NetworkTopology, ReplicatedState,
};
use ic_types::batch::ChainKeyData;
use ic_types::canister_http::{
    CanisterHttpContextKind, CanisterHttpRequestContext, HTTP_STREAM_SLOT_TIMEOUT,
    MAX_CANISTER_HTTP_RESPONSE_BYTES, PricingVersion, RefundStatus,
};
use ic_types::consensus::idkg::IDkgMasterPublicKeyId;
use ic_types::crypto::{
    ExtendedDerivationPath,
    canister_threshold_sig::{MasterPublicKey, PublicKey},
    threshold_sig::ni_dkg::{NiDkgMasterPublicKeyId, NiDkgTargetId},
};
use ic_types::ingress::{IngressState, IngressStatus, WasmResult};
use ic_types::messages::{
    CanisterCall, CanisterCallOrTask, CanisterMessage, CanisterMessageOrTask, CanisterTask,
    MAX_INTER_CANISTER_PAYLOAD_IN_BYTES, MessageId, Payload, RejectContext, Request, Response,
    SignedIngress, StopCanisterCallId, StopCanisterContext, SubnetMessage,
    extract_effective_canister_id,
};
use ic_types::methods::{Callback, SystemMethod, WasmMethod};
use ic_types::{
    CanisterId, ExecutionRound, Height, NumBytes, NumInstructions, RegistryVersion, ReplicaVersion,
    SubnetId, Time,
};
use ic_types_cycles::{
    CanisterCyclesCostSchedule, CompoundCycles, Cycles, CyclesUseCase, ECDSAOutcalls, Instructions,
    NominalCycles, SchnorrOutcalls, VetKd,
};
use ic_utils_thread::deallocator_thread::{DeallocationSender, DeallocatorThread};
use ic_wasm_types::WasmHash;
use num_traits::{SaturatingAdd, SaturatingSub};
use phantom_newtype::AmountOf;
use prometheus::IntCounter;
use rand::Rng;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::convert::{Into, TryFrom};
use std::fmt;
use std::num::NonZeroU64;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use strum::ParseError;

#[cfg(test)]
mod tests;

enum ThresholdSignatureCycles {
    Ecdsa(CompoundCycles<ECDSAOutcalls>),
    Schnorr(CompoundCycles<SchnorrOutcalls>),
    VetKd(CompoundCycles<VetKd>),
}

impl ThresholdSignatureCycles {
    fn real(&self) -> Cycles {
        match &self {
            ThresholdSignatureCycles::Ecdsa(ecdsa) => ecdsa.real(),
            ThresholdSignatureCycles::Schnorr(schnorr) => schnorr.real(),
            ThresholdSignatureCycles::VetKd(vetkd) => vetkd.real(),
        }
    }

    fn nominal(&self) -> NominalCycles {
        match &self {
            ThresholdSignatureCycles::Ecdsa(ecdsa) => ecdsa.nominal(),
            ThresholdSignatureCycles::Schnorr(schnorr) => schnorr.nominal(),
            ThresholdSignatureCycles::VetKd(vetkd) => vetkd.nominal(),
        }
    }
}

/// The response of the executed message created by the `ic0.msg_reply()`
/// or `ic0.msg_reject()` System API functions.
/// If the execution failed or did not call these System API functions,
/// then the response is empty.
#[derive(Debug)]
pub enum ExecutionResponse {
    Ingress((MessageId, IngressStatus)),
    Request(Response),
    Empty,
}

/// The data structure returned by
/// `ExecutionEnvironment.execute_canister_input()`.
#[derive(Debug)]
pub enum ExecuteMessageResult {
    Finished {
        /// The new state of the canister after execution.
        canister: CanisterState,

        /// The response of the executed message. The caller needs to either push it
        /// to the output queue of the canister or update the ingress status.
        response: ExecutionResponse,

        /// The number of instructions used by the message execution.
        instructions_used: NumInstructions,

        /// The size of the heap delta the canister produced
        heap_delta: NumBytes,

        /// The call duration, if the call context completed.
        call_duration: Option<Duration>,
    },
    Paused {
        /// The old state of the canister before execution
        /// with some changes necessary for DTS.
        canister: CanisterState,

        /// The paused execution that the caller can either resume or abort.
        paused_execution: Box<dyn PausedExecution>,

        /// If the original message was an ingress message, then this field
        /// contains an ingress status with the state `Processing`.
        ingress_status: Option<(MessageId, IngressStatus)>,
    },
}

/// The result of executing a subnet message.
///
/// Most messages will end up in the `Finished` state once the management
/// canister handles them.
///
/// `Processing` can occur for messages that do not complete immediately, like
/// stop_canister requests or the ones that need to be handled by consensus.
#[derive(Debug)]
enum ExecuteSubnetMessageResult {
    Processing,
    Finished {
        response: Result<(Vec<u8>, Option<CanisterId>), UserError>,
        refund: Cycles,
    },
}

pub enum ExecuteSubnetMessageResultType {
    Paused,
    Processing,
    Finished,
}

/// Contains counters needed to keep track of unexpected errors.
#[derive(Clone)]
pub struct RoundCounters<'a> {
    pub execution_refund_error: &'a IntCounter,
    pub state_changes_error: &'a IntCounter,
    pub invalid_system_call_error: &'a IntCounter,
    pub charging_from_balance_error: &'a IntCounter,
    pub unexpected_response_error: &'a IntCounter,
    pub response_cycles_refund_error: &'a IntCounter,
    pub invalid_canister_state_error: &'a IntCounter,
    pub ingress_with_cycles_error: &'a IntCounter,
}

/// Contains round-specific context necessary for resuming a paused execution.
#[derive(Clone)]
pub struct RoundContext<'a> {
    pub network_topology: Arc<NetworkTopology>,
    pub hypervisor: &'a Hypervisor,
    pub cycles_account_manager: &'a CyclesAccountManager,
    pub counters: RoundCounters<'a>,
    pub log: &'a ReplicaLogger,
    pub time: Time,
    pub cost_schedule: CanisterCyclesCostSchedule,
}

/// Keeps track of instruction remaining in the current execution round.
/// This type is useful for deterministic time slicing because it allows
/// to distinguish a round instructions from a message instructions.
///
/// Another motivation for this type is that `NumInstructions` is backed
/// by an unsigned integer and loses information below zero whereas this
/// type is signed and works well if Wasm execution overshoots the limit
/// making the remaining instructions negative.
pub struct RoundInstructionsTag;
pub type RoundInstructions = AmountOf<RoundInstructionsTag, i64>;

/// Orphan rules prevent defining `From` / `Into` helpers, so we have to define
/// standalone helpers.
pub fn as_round_instructions(n: NumInstructions) -> RoundInstructions {
    RoundInstructions::from(i64::try_from(n.get()).unwrap_or(i64::MAX))
}
pub fn as_num_instructions(a: RoundInstructions) -> NumInstructions {
    NumInstructions::from(u64::try_from(a.get()).unwrap_or(0))
}

/// Contains limits (or budget) for various resources that affect duration of
/// a round such as
/// - executed instructions,
/// - produced heap delta,
/// - allocated bytes,
/// - etc.
///
/// This struct is passed by a mutable reference throughout the entire
/// execution layer:
/// - the scheduler initializes the limits at the start of each round.
/// - high-level execution functions pass the reference through.
/// - low-level execution functions decrease the limits based on the data returned
///   by the Wasm executor.
///
/// A recommended pattern for adding a new limit:
/// - the limit is represented as a signed integer to avoid losing information when
///   a Wasm execution overshoots the limit.
/// - the round stops when the limit reaches zero.
/// - the scheduler (and any other high-level caller) can compute consumption of
///   some function `foo()` as follows:
///   ```text
///   let limit_before = round_limits.$limit;
///   foo(..., &mut round_limits);
///   let consumption = limit_before - round_limits.$limit;
///   ```
///
/// Note that other entry-points of the execution layer such as the query handler,
/// inspect message, benchmarks, tests also have to initialize the round limits.
/// In such cases the "round" should be considered as a trivial round consisting
/// of a single message.
#[derive(Clone, Debug, Default)]
pub struct RoundLimits {
    /// Keeps track of remaining instructions in this execution round.
    pub instructions: RoundInstructions,

    /// Keeps track of the available storage memory. It decreases if
    /// - Wasm execution grows the Wasm/stable memory.
    /// - Wasm execution pushes a new guaranteed response request to the output
    ///   queue.
    pub subnet_available_memory: SubnetAvailableMemory,

    /// The number of outgoing calls that can still be made across the subnet before
    /// canisters are limited to their own callback quota.
    /// This is a soft cap which can be exceeded when executing canisters on threads.
    pub subnet_available_callbacks: i64,

    // TODO would be nice to change that to available, but this requires
    // a lot of changes since available allocation sits in CanisterManager config
    pub compute_allocation_used: u64,

    /// Keeps track of the memory reserved for executing response handlers.
    pub subnet_memory_reservation: NumBytes,
}

impl RoundLimits {
    /// Returns true if the instructions limit has been reached.
    pub fn instructions_reached(&self) -> bool {
        self.instructions <= RoundInstructions::from(0)
    }

    /// Deducts the given number of instructions from the remaining round
    /// instructions, saturating at the minimum value to avoid an overflow.
    pub fn deduct_instructions(&mut self, instructions: RoundInstructions) {
        self.instructions = self.instructions.saturating_sub(&instructions);
    }
}

/// Accumulates instructions used and cycles consumed for those instructions while executing
/// a management operation so that, if the operation fails, the cycles consumed before the
/// failure can be charged and the instructions can be accounted for.
pub(crate) struct ConsumedCyclesForInstructions<'a> {
    consumed_cycles: CompoundCycles<Instructions>,
    instructions_used: NumInstructions,
    install_code_debit: NumInstructions,
    cycles_account_manager: &'a CyclesAccountManager,
    log: &'a ReplicaLogger,
}

impl<'a> ConsumedCyclesForInstructions<'a> {
    pub(crate) fn new(
        cycles_account_manager: &'a CyclesAccountManager,
        cost_schedule: CanisterCyclesCostSchedule,
        log: &'a ReplicaLogger,
    ) -> Self {
        Self {
            consumed_cycles: CompoundCycles::new(Cycles::zero(), cost_schedule),
            instructions_used: NumInstructions::new(0),
            install_code_debit: NumInstructions::new(0),
            cycles_account_manager,
            log,
        }
    }

    pub(crate) fn add(
        &mut self,
        cycles: CompoundCycles<Instructions>,
        instructions: NumInstructions,
    ) {
        self.consumed_cycles += cycles;
        self.instructions_used += instructions;
    }

    /// Returns `true` if nothing has been accumulated, i.e. `apply` would be a
    /// no-op. Used to assert that paths which deliberately throw the
    /// accumulator away cannot lose a charge.
    pub(crate) fn is_empty(&self) -> bool {
        self.consumed_cycles.is_zero()
            && self.instructions_used.get() == 0
            && self.install_code_debit.get() == 0
    }

    /// Accumulates instructions that count towards the `install_code` rate
    /// limit of the canister, i.e., instructions used by management operations
    /// that install code on the canister (and thus compile a Wasm module).
    ///
    /// The debit is only applied if the management operation fails: on success
    /// the operation itself is responsible for updating the canister's
    /// `install_code_debit`.
    ///
    /// The caller is responsible for only accumulating instructions if
    /// rate limiting of instructions is enabled.
    pub(crate) fn add_install_code_debit(&mut self, instructions: NumInstructions) {
        self.install_code_debit += instructions;
    }

    pub(crate) fn apply(
        self,
        canister: &mut CanisterState,
        round_limits: &mut RoundLimits,
        subnet_cycles_config: CyclesAccountManagerSubnetConfig,
        failed_charge: &IntCounter,
    ) {
        canister.scheduler_state.install_code_debit += self.install_code_debit;
        let memory_usage = canister.memory_usage();
        let message_memory_usage = canister.message_memory_usage();
        let res = self.cycles_account_manager.consume_cycles_for_final_instructions(
            &mut canister.system_state,
            memory_usage,
            message_memory_usage,
            self.consumed_cycles,
            subnet_cycles_config,
            true, /* we only log the error, but do not return it to the user => do reveal top up balance */
        );
        if let Err(err) = res {
            failed_charge.inc();
            error!(
                self.log,
                "[EXC-BUG]: Failed to charge {:?} cycles on canister {}: {}",
                self.consumed_cycles,
                canister.canister_id(),
                err
            );
        }
        round_limits.deduct_instructions(as_round_instructions(self.instructions_used));
    }
}

impl fmt::Debug for ConsumedCyclesForInstructions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsumedCyclesForInstructions")
            .field("consumed_cycles", &self.consumed_cycles)
            .field("instructions_used", &self.instructions_used)
            .field("install_code_debit", &self.install_code_debit)
            .finish()
    }
}

/// Represent a paused execution that can be resumed or aborted.
pub trait PausedExecution: std::fmt::Debug + Send {
    /// Resumes a paused execution.
    /// It takes:
    /// - the canister state,
    /// - system parameters that can change while the execution is in progress,
    ///   e.g., the current subnet memory saturation,
    /// - helpers.
    ///
    /// If the execution finishes, then it returns the new canister state and
    /// the result of the execution.
    #[allow(clippy::too_many_arguments)]
    fn resume(
        self: Box<Self>,
        canister: CanisterState,
        round_context: RoundContext,
        round_limits: &mut RoundLimits,
        subnet_memory_saturation: ResourceSaturation,
        subnet_size: usize,
        call_tree_metrics: &dyn CallTreeMetrics,
        deallocation_sender: &DeallocationSender,
    ) -> ExecuteMessageResult;

    /// Aborts the paused execution.
    /// Returns the original message and the cycles prepaid for execution.
    fn abort(
        self: Box<Self>,
        log: &ReplicaLogger,
    ) -> (CanisterMessageOrTask, CompoundCycles<Instructions>);

    /// Returns a reference to the message or task being executed.
    fn input(&self) -> CanisterMessageOrTask;
}

/// Stores all paused executions keyed by their ids.
#[derive(Default)]
struct PausedExecutionRegistry {
    // A counter that increases monotonically until it wraps around.
    // Wrapping around is not a problem because all paused executions
    // are aborted before the next checkpoint and there cannot be
    // more than 2^64 paused executions between two checkpoints.
    next_id: u64,

    // Paused executions of ordinary canister messages.
    paused_execution: HashMap<PausedExecutionId, Box<dyn PausedExecution>>,

    // Paused executions of `install_code` subnet messages.
    paused_install_code: HashMap<PausedExecutionId, Box<dyn PausedInstallCodeExecution>>,
}

// The replies that can be returned for a `stop_canister` request.
#[derive(Eq, PartialEq, Debug)]
enum StopCanisterReply {
    // The stop request was completed successfully.
    Completed,
    // The stop request timed out.
    Timeout,
}

/// ExecutionEnvironment is the component responsible for executing messages
/// on the IC.
pub struct ExecutionEnvironment {
    log: ReplicaLogger,
    hypervisor: Arc<Hypervisor>,
    canister_manager: Arc<CanisterManager>,
    ingress_history_writer: Arc<dyn IngressHistoryWriter<State = ReplicatedState>>,
    metrics: ExecutionEnvironmentMetrics,
    call_tree_metrics: CallTreeMetricsImpl,
    config: ExecutionConfig,
    cycles_account_manager: Arc<CyclesAccountManager>,
    own_subnet_id: SubnetId,
    own_subnet_type: SubnetType,
    // Global registry of all the paused executions and install code executions
    // on the current subnet.
    paused_execution_registry: Arc<Mutex<PausedExecutionRegistry>>,
    // This scaling factor accounts for the execution threads running in
    // parallel and potentially reserving resources. It should be initialized to
    // the number of scheduler cores.
    scheduler_cores: usize,
    deallocator_thread: DeallocatorThread,
}

/// This is a helper enum that indicates whether the current DTS execution of
/// install_code is the first execution or not.
#[derive(Eq, PartialEq, Debug)]
pub enum DtsInstallCodeStatus {
    StartingFirstExecution,
    ResumingPausedOrAbortedExecution,
}

impl fmt::Display for DtsInstallCodeStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let status = match &self {
            DtsInstallCodeStatus::StartingFirstExecution => "StartingFirstExecution",
            DtsInstallCodeStatus::ResumingPausedOrAbortedExecution => {
                "ResumingPausedOrAbortedExecution"
            }
        };
        write!(f, "{status}")
    }
}

impl ExecutionEnvironment {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        log: ReplicaLogger,
        hypervisor: Arc<Hypervisor>,
        canister_manager: Arc<CanisterManager>,
        ingress_history_writer: Arc<dyn IngressHistoryWriter<State = ReplicatedState>>,
        metrics_registry: &MetricsRegistry,
        own_subnet_id: SubnetId,
        own_subnet_type: SubnetType,
        config: ExecutionConfig,
        cycles_account_manager: Arc<CyclesAccountManager>,
        scheduler_cores: usize,
    ) -> Self {
        // Assert the flag implication: DTS => sandboxing.
        assert_eq!(
            config.canister_sandboxing_flag,
            FlagStatus::Enabled,
            "Deterministic time slicing works only with canister sandboxing."
        );

        let metrics = ExecutionEnvironmentMetrics::new(metrics_registry);
        // Deallocate `SystemStates` and `ExecutionStates` in the background. Sleep for
        // 0.1 ms between deallocations, to spread out the load on the memory allocator
        // (the 0.1 ms was determined by running a benchmark with thousands of messages
        // executed per round and checking CPU profiles to ensure that the vast majority
        // of deallocations happened on the background thread).
        let deallocator_thread =
            DeallocatorThread::new("ExecutionDeallocator", Duration::from_micros(100));
        Self {
            log,
            hypervisor,
            canister_manager,
            ingress_history_writer,
            metrics,
            call_tree_metrics: CallTreeMetricsImpl::new(metrics_registry),
            config,
            cycles_account_manager,
            own_subnet_id,
            own_subnet_type,
            paused_execution_registry: Default::default(),
            scheduler_cores,
            deallocator_thread,
        }
    }

    pub fn state_changes_error(&self) -> &IntCounter {
        &self.metrics.state_changes_error
    }

    pub fn canister_not_found_error(&self) -> &IntCounter {
        &self.metrics.canister_not_found_error
    }

    /// Computes the current amount of memory available for execution.
    ///
    /// Time complexity: `O(|canisters|)`.
    pub fn scaled_subnet_available_memory(&self, state: &ReplicatedState) -> SubnetAvailableMemory {
        let memory_taken = state.memory_taken();
        SubnetAvailableMemory::new_scaled(
            self.subnet_memory_capacity(state.resource_limits()).get() as i64
                - self.config.subnet_memory_reservation.get() as i64
                - memory_taken.execution().get() as i64,
            state
                .metadata
                .guaranteed_response_message_memory_capacity()
                .get() as i64
                - memory_taken.guaranteed_response_messages().get() as i64,
            self.config
                .subnet_wasm_custom_sections_memory_capacity
                .get() as i64
                - memory_taken.wasm_custom_sections().get() as i64,
            // We apply the scaling factor `self.scheduler_cores`
            // consistently with the scaling factor of `ResourceSaturation`
            // in the function `self.subnet_memory_saturation`.
            NonZeroU64::new(self.scheduler_cores.max(1) as u64)
                .expect("scaling_factor must be non zero"),
        )
    }

    /// Returns the scaled subnet memory reservation.
    pub fn scaled_subnet_memory_reservation(&self) -> NumBytes {
        // This function computes the scaled subnet memory reservation per thread.
        // We apply the scaling factor `self.scheduler_cores`
        // consistently with the scaling factor of `SubnetAvailableMemory`
        // in the function `self.scaled_subnet_available_memory`.
        // and the scaling factor of `ResourceSaturation`
        // in the function `self.subnet_memory_saturation`.
        let scaling_factor = self.scheduler_cores.max(1) as u64;
        debug_assert_ne!(scaling_factor, 0);
        NumBytes::from(self.config.subnet_memory_reservation.get() / scaling_factor)
    }

    /// Computes the current amount of guaranteed response message memory available
    /// on the subnet.
    ///
    /// This is a more efficient alternative to `memory_taken()` for cases when only
    /// the guaranteed response message memory usage is necessary.
    ///
    /// Time complexity: `O(|canisters|)`.
    pub fn subnet_available_guaranteed_response_message_memory(
        &self,
        state: &ReplicatedState,
    ) -> i64 {
        state
            .metadata
            .guaranteed_response_message_memory_capacity()
            .get() as i64
            - state.guaranteed_response_message_memory_taken().get() as i64
    }

    /// Computes number of callbacks available up to the subnet's callback soft cap.
    ///
    /// Time complexity: `O(|canisters|)`.
    pub fn subnet_available_callbacks(&self, state: &ReplicatedState) -> i64 {
        self.config
            .subnet_callback_soft_limit
            .saturating_sub(state.callback_count()) as i64
    }

    /// Executes a management operation on the canister state
    /// for a given canister ID.
    ///
    /// The management operation is represented by a closure
    /// taking the canister state, message, and round limits
    /// as arguments along with a mutable argument of type
    /// `ConsumedCyclesForInstructions` tracking instructions used
    /// and cycles consumed for those instructions while executing
    /// the management operation so that, if the operation fails,
    /// the cycles consumed before the failure can be charged and
    /// the instructions can be accounted for.
    ///
    /// The cycles and memory usage changes of the operation are accounted for
    /// after the operation succeeded: the saved canister state (before the
    /// operation) is compared against the updated canister state (and thus the
    /// changes include any canister history recorded by the operation). The
    /// instructions charged for at that point are the operation's
    /// `CanisterManagerResponse::instructions_to_charge_on_success`, i.e. the ones it did
    /// not already charge for itself.
    ///
    /// If the operation fails with an error (or accounting for the memory usage
    /// change of a successful operation fails), then
    /// - changes to the canister state, message, and round limits
    ///   are discarded;
    /// - instructions used (before the failure) are accounted for
    ///   in round limits;
    /// - cycles consumed for those instructions are charged.
    ///
    /// Note. It is expected that the cycles consumed for instructions
    /// executed before the failure can actually be charged.
    /// This means that no cycles should be recorded
    /// in `ConsumedCyclesForInstructions` and the operation should
    /// return an appropriate "out of cycles" `CanisterManagerError`.
    fn execute_mgmt_operation_on_canister<F>(
        &self,
        canister_id: CanisterId,
        op: F,
        state: &mut ReplicatedState,
        msg: &mut CanisterCall,
        round_limits: &mut RoundLimits,
        current_round: ExecutionRound,
    ) -> ExecuteSubnetMessageResult
    where
        F: for<'a, 'b> FnOnce(
            &mut CanisterState,
            &mut CanisterCall,
            &mut RoundLimits,
            &'b mut ConsumedCyclesForInstructions<'a>,
        ) -> Result<CanisterManagerResponse, CanisterManagerError>,
    {
        let cost_schedule = state.get_own_cost_schedule();
        let subnet_cycles_config = state.get_own_subnet_cycles_config();
        let sender = *msg.sender();
        let resource_saturation = self.subnet_memory_saturation(
            &round_limits.subnet_available_memory,
            state.resource_limits(),
        );
        let mut consumed_cycles = ConsumedCyclesForInstructions::new(
            &self.cycles_account_manager,
            cost_schedule,
            &self.log,
        );
        match state.canister_state_make_mut(&canister_id) {
            Some(canister) => {
                let saved_canister = canister.clone();
                let saved_msg = msg.clone();
                let saved_round_limits = round_limits.clone();
                let op_result = op(canister, msg, round_limits, &mut consumed_cycles);
                let result = op_result.and_then(|response| {
                    self.canister_manager
                        .cycles_and_memory_usage_checks_and_updates(
                            canister,
                            round_limits,
                            response.instructions_to_charge_on_success,
                            sender,
                            &saved_canister,
                            &resource_saturation,
                            subnet_cycles_config,
                        )
                        .map(|()| response)
                });
                match result {
                    Ok(response) => self.process_canister_manager_result(
                        Ok(response),
                        state,
                        msg,
                        current_round,
                    ),
                    Err(err) => {
                        *canister = saved_canister;
                        *msg = saved_msg;
                        *round_limits = saved_round_limits;
                        consumed_cycles.apply(
                            canister,
                            round_limits,
                            subnet_cycles_config,
                            &self.metrics.failed_subnet_message_charge,
                        );
                        self.process_canister_manager_result(Err(err), state, msg, current_round)
                    }
                }
            }
            None => {
                let err = UserError::new(
                    ErrorCode::CanisterNotFound,
                    format!("Canister {} not found.", canister_id),
                );
                ExecuteSubnetMessageResult::Finished {
                    response: Err(err),
                    refund: msg.take_cycles(),
                }
            }
        }
    }

    /// Executes a replicated message sent to a subnet.
    ///
    /// Returns the new replicated state and an optional number of instructions
    /// consumed by the message execution.
    #[allow(clippy::cognitive_complexity)]
    #[allow(clippy::too_many_arguments)]
    pub fn execute_subnet_message(
        &self,
        msg: SubnetMessage,
        mut state: ReplicatedState,
        instruction_limits: InstructionLimits,
        rng: &mut dyn Rng,
        chain_key_data: &ChainKeyData,
        replica_version: &ReplicaVersion,
        registry_settings: &RegistryExecutionSettings,
        current_round: ExecutionRound,
        round_limits: &mut RoundLimits,
    ) -> (ReplicatedState, ExecuteSubnetMessageResultType) {
        let since = Instant::now(); // Start logging execution time.

        let mut msg = match msg {
            SubnetMessage::Response(response) => {
                let time = state.time();
                let context = state.metadata.subnet_call_context_manager.retrieve_context(
                    response.originator_reply_callback,
                    time,
                    &self.log,
                );
                if let Some(SubnetCallContext::CanisterHttpRequest(context)) = &context
                    && let CanisterHttpContextKind::StreamSlot { stream } = context.kind
                {
                    let env = http_streams::Env {
                        cycles_account_manager: &self.cycles_account_manager,
                        own_subnet_type: self.own_subnet_type,
                        registry_settings,
                        enabled: self.http_streams_enabled(&state),
                    };
                    let outcome = match &response.response_payload {
                        Payload::Data(_) => "update",
                        Payload::Reject(_) if time >= context.time + HTTP_STREAM_SLOT_TIMEOUT => {
                            "timeout"
                        }
                        Payload::Reject(_) => "reject",
                    };
                    self.metrics
                        .http_outcalls_metrics
                        .stream_slot_answers
                        .with_label_values(&[outcome])
                        .inc();
                    http_streams::apply_update(
                        &env,
                        &mut state,
                        stream,
                        response.originator_reply_callback,
                        context.time,
                        &response.response_payload,
                    );
                    return (state, ExecuteSubnetMessageResultType::Finished);
                }
                return match context {
                    None => (state, ExecuteSubnetMessageResultType::Finished),
                    Some(context) => {
                        let time_elapsed =
                            state.time().saturating_duration_since(context.get_time());
                        let request = context.get_request();

                        if let SubnetCallContext::CanisterHttpRequest(context) = &context {
                            let old_price = self.cycles_account_manager.http_request_fee(
                                context.variable_parts_size(),
                                context.max_response_bytes,
                                state.get_own_subnet_cycles_config(),
                            );

                            let new_price = self.cycles_account_manager.http_request_fee_beta(
                                context.variable_parts_size(),
                                context.max_response_bytes,
                                state.get_own_subnet_cycles_config(),
                                NumBytes::from(response.payload_size_bytes()),
                            );

                            self.metrics.observe_http_outcall_price_change(
                                old_price.nominal(),
                                new_price.nominal(),
                            );
                            self.metrics
                                .observe_http_outcall_delivered(context, &response);

                            let max_response_size = match context.max_response_bytes {
                                Some(response_size) => response_size.get(),
                                // Defaults to maximum response size.
                                None => MAX_CANISTER_HTTP_RESPONSE_BYTES,
                            };

                            info!(
                                self.log,
                                "Canister Http request with payload_size {}, max_response_size {}, subnet_size {}, reply_callback_id {}, sender {}, process_id {}",
                                response.payload_size_bytes().get(),
                                max_response_size,
                                context.subnet_size.get(),
                                context.request.sender_reply_callback,
                                context.request.sender,
                                std::process::id(),
                            );
                        }

                        self.metrics.observe_subnet_message(
                            &request.method_name,
                            time_elapsed.as_secs_f64(),
                            &match &response.response_payload {
                                Payload::Data(_) => Ok(()),
                                Payload::Reject(_) => Err(ErrorCode::CanisterRejectedMessage),
                            },
                        );

                        if let (
                            SubnetCallContext::SignWithThreshold(threshold_context),
                            Payload::Data(_),
                        ) = (&context, &response.response_payload)
                        {
                            *state
                                .metadata
                                .subnet_metrics
                                .threshold_signature_agreements
                                .entry(threshold_context.key_id())
                                .or_default() += 1;
                        }

                        state.push_subnet_output_response(
                            Response {
                                originator: request.sender,
                                respondent: CanisterId::from(self.own_subnet_id),
                                originator_reply_callback: request.sender_reply_callback,
                                refund: request.payment,
                                response_payload: response.response_payload.clone(),
                                deadline: request.deadline,
                            }
                            .into(),
                        );

                        (state, ExecuteSubnetMessageResultType::Finished)
                    }
                };
            }

            SubnetMessage::Ingress(msg) => CanisterCall::Ingress(msg),
            SubnetMessage::Request(msg) => CanisterCall::Request(msg),
        };

        let timestamp_nanos = state.time();
        let method = Ic00Method::from_str(msg.method_name());
        let payload = msg.method_payload();

        if let Ok(permissions) = method.map(Ic00MethodPermissions::new)
            && let Err(err) = permissions.verify(&msg, &state)
        {
            let refund = msg.take_cycles();
            return self.finish_subnet_message_execution(
                state,
                msg,
                ExecuteSubnetMessageResult::Finished {
                    response: Err(err),
                    refund,
                },
                since,
                current_round,
            );
        }

        let result: ExecuteSubnetMessageResult = match method {
            Ok(Ic00Method::InstallCode) => {
                // Tail call is needed for deterministic time slicing here to
                // properly handle the case of a paused execution.
                return self.execute_install_code(
                    msg,
                    None,
                    None,
                    DtsInstallCodeStatus::StartingFirstExecution,
                    state,
                    instruction_limits,
                    round_limits,
                    current_round,
                );
            }

            Ok(Ic00Method::InstallChunkedCode) => {
                // Tail call is needed for deterministic time slicing here to
                // properly handle the case of a paused execution.
                return self.execute_install_code(
                    msg,
                    None,
                    None,
                    DtsInstallCodeStatus::StartingFirstExecution,
                    state,
                    instruction_limits,
                    round_limits,
                    current_round,
                );
            }

            Ok(Ic00Method::SignWithECDSA) => match &msg {
                CanisterCall::Request(request) => {
                    if payload.is_empty() {
                        use ic_types::messages;
                        state.push_subnet_output_response(
                            Response {
                                originator: request.sender,
                                respondent: CanisterId::from(self.own_subnet_id),
                                originator_reply_callback: request.sender_reply_callback,
                                refund: request.payment,
                                response_payload: messages::Payload::Reject(
                                    messages::RejectContext::new(
                                        ic_error_types::RejectCode::CanisterReject,
                                        "An empty message cannot be signed",
                                    ),
                                ),
                                deadline: request.deadline,
                            }
                            .into(),
                        );
                        return (state, ExecuteSubnetMessageResultType::Finished);
                    }

                    match SignWithECDSAArgs::decode(payload) {
                        Err(err) => ExecuteSubnetMessageResult::Finished {
                            response: Err(err),
                            refund: msg.take_cycles(),
                        },
                        Ok(args) => {
                            let key_id = MasterPublicKeyId::Ecdsa(args.key_id.clone());
                            match get_master_public_key(
                                &chain_key_data.master_public_keys,
                                self.own_subnet_id,
                                &key_id,
                            ) {
                                Err(err) => ExecuteSubnetMessageResult::Finished {
                                    response: Err(err),
                                    refund: msg.take_cycles(),
                                },
                                Ok(_) => {
                                    let derivation_path = args.derivation_path.into_inner();
                                    self.metrics.observe_derivation_path(
                                        Ic00Method::SignWithECDSA,
                                        &derivation_path,
                                    );
                                    match self.sign_with_threshold(
                                        (**request).clone(),
                                        ThresholdArguments::Ecdsa(EcdsaArguments {
                                            key_id: args.key_id,
                                            message_hash: args.message_hash,
                                            pre_signature: None,
                                        }),
                                        derivation_path,
                                        registry_settings
                                            .chain_key_settings
                                            .get(&key_id)
                                            .map(|setting| setting.max_queue_size)
                                            .unwrap_or_default(),
                                        &mut state,
                                    ) {
                                        Err(err) => ExecuteSubnetMessageResult::Finished {
                                            response: Err(err),
                                            refund: msg.take_cycles(),
                                        },
                                        Ok(()) => {
                                            self.metrics.observe_message_with_label(
                                                &request.method_name,
                                                since.elapsed().as_secs_f64(),
                                                SUBMITTED_OUTCOME_LABEL.into(),
                                                SUCCESS_STATUS_LABEL.into(),
                                            );
                                            ExecuteSubnetMessageResult::Processing
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                CanisterCall::Ingress(_) => {
                    self.reject_unexpected_ingress(Ic00Method::SignWithECDSA)
                }
            },

            Ok(Ic00Method::CreateCanister) => {
                let subnet_admins = state.get_own_subnet_admins();
                if subnet_admins.is_none()
                    && let CanisterCall::Ingress(_) = msg
                {
                    self.reject_unexpected_ingress(Ic00Method::CreateCanister)
                } else {
                    match CreateCanisterArgs::decode(payload) {
                        Err(err) => ExecuteSubnetMessageResult::Finished {
                            response: Err(err),
                            refund: msg.take_cycles(),
                        },
                        Ok(args) => {
                            // Start logging execution time for `create_canister`.
                            let since = Instant::now();

                            let cycles = msg.take_cycles();

                            let sender_canister_version = args.get_sender_canister_version();

                            let settings = args.settings.unwrap_or_default();
                            let result = match CanisterSettings::try_from(settings) {
                                Err(err) => ExecuteSubnetMessageResult::Finished {
                                    response: Err(err.into()),
                                    refund: cycles,
                                },
                                Ok(settings) => {
                                    let resource_limits = state.resource_limits();
                                    self.create_canister(
                                        msg.canister_change_origin(sender_canister_version),
                                        cycles,
                                        settings,
                                        registry_settings,
                                        &mut state,
                                        round_limits,
                                        resource_limits,
                                    )
                                }
                            };
                            info!(
                                self.log,
                                "Finished executing create_canister message after {:?} with result: {:?}",
                                since.elapsed().as_secs_f64(),
                                result
                            );

                            result
                        }
                    }
                }
            }

            Ok(Ic00Method::UninstallCode) => match UninstallCodeArgs::decode(payload) {
                Err(err) => ExecuteSubnetMessageResult::Finished {
                    response: Err(err),
                    refund: msg.take_cycles(),
                },
                Ok(args) => {
                    let time = state.time();
                    self.uninstall_code(
                        msg.canister_change_origin(args.get_sender_canister_version()),
                        args.get_canister_id(),
                        &mut state,
                        &mut msg,
                        round_limits,
                        time,
                        current_round,
                    )
                }
            },

            Ok(Ic00Method::UpdateSettings) => {
                match UpdateSettingsArgs::decode(payload) {
                    Err(err) => ExecuteSubnetMessageResult::Finished {
                        response: Err(err),
                        refund: msg.take_cycles(),
                    },
                    Ok(args) => {
                        // Start logging execution time for `update_settings`.
                        let since = Instant::now();

                        let canister_id = args.get_canister_id();
                        let sender_canister_version = args.get_sender_canister_version();

                        let result = match CanisterSettings::try_from(args.settings) {
                            Err(err) => ExecuteSubnetMessageResult::Finished {
                                response: Err(err.into()),
                                refund: msg.take_cycles(),
                            },
                            Ok(settings) => self.update_settings(
                                timestamp_nanos,
                                msg.canister_change_origin(sender_canister_version),
                                settings,
                                canister_id,
                                &mut state,
                                &mut msg,
                                round_limits,
                                current_round,
                            ),
                        };
                        // The induction cost of `UpdateSettings` is charged
                        // after applying the new settings to allow users to
                        // decrease the freezing threshold if it was set too
                        // high that topping up the canister is not feasible.
                        if let CanisterCall::Ingress(ingress) = &msg {
                            let subnet_cycles_config = state.get_own_subnet_cycles_config();
                            if let Ok(canister) = canister_make_mut(canister_id, &mut state)
                                && self
                                    .cycles_account_manager
                                    .is_delayed_ingress_induction_cost(&ingress.method_payload)
                            {
                                let bytes_to_charge =
                                    ingress.method_payload.len() + ingress.method_name.len();
                                let induction_cost = self
                                    .cycles_account_manager
                                    .ingress_induction_cost_from_bytes(
                                        NumBytes::from(bytes_to_charge as u64),
                                        subnet_cycles_config,
                                    );
                                let memory_usage = canister.memory_usage();
                                let message_memory_usage = canister.message_memory_usage();
                                // This call may fail with `CanisterOutOfCyclesError`,
                                // which is not actionable at this point.
                                let _ignore_error = self.cycles_account_manager.consume_cycles(
                                    &mut canister.system_state,
                                    memory_usage,
                                    message_memory_usage,
                                    induction_cost,
                                    subnet_cycles_config,
                                    false, // we ignore the error anyway => no need to reveal top up balance
                                );
                            }
                        }
                        info!(
                            self.log,
                            "Finished executing update_settings message on canister {:?} after {:?} with result: {:?}",
                            canister_id,
                            since.elapsed().as_secs_f64(),
                            result
                        );
                        result
                    }
                }
            }

            Ok(Ic00Method::CanisterStatus) => {
                let res = CanisterIdRecord::decode(payload).and_then(|args| {
                    let ready_for_migration = state.ready_for_migration(&args.get_canister_id());
                    self.get_canister_status(
                        *msg.sender(),
                        args.get_canister_id(),
                        &state,
                        ready_for_migration,
                    )
                    .map(|res| (res, Some(args.get_canister_id())))
                });
                ExecuteSubnetMessageResult::Finished {
                    response: res,
                    refund: msg.take_cycles(),
                }
            }

            Ok(Ic00Method::ListCanisters) => match &msg {
                CanisterCall::Request(_) => {
                    // Only deduct round instructions for building the response
                    // (i.e. the canister ID range computation) when access
                    // control succeeds; a rejected call must not consume round
                    // instructions.
                    let res =
                        list_canisters(&state, msg.sender(), payload).map(|(res, instructions)| {
                            round_limits.deduct_instructions(as_round_instructions(instructions));
                            (res, None)
                        });
                    ExecuteSubnetMessageResult::Finished {
                        response: res,
                        refund: msg.take_cycles(),
                    }
                }
                CanisterCall::Ingress(_) => {
                    self.reject_unexpected_ingress(Ic00Method::ListCanisters)
                }
            },

            Ok(Ic00Method::CanisterInfo) => match &msg {
                CanisterCall::Request(_) => {
                    let res = CanisterInfoRequest::decode(payload).and_then(|record| {
                        self.get_canister_info(
                            record.canister_id(),
                            record.num_requested_changes(),
                            &state,
                        )
                        .map(|res| (res, Some(record.canister_id())))
                    });
                    ExecuteSubnetMessageResult::Finished {
                        response: res,
                        refund: msg.take_cycles(),
                    }
                }
                CanisterCall::Ingress(_) => {
                    self.reject_unexpected_ingress(Ic00Method::CanisterInfo)
                }
            },

            Ok(Ic00Method::CanisterMetadata) => match &msg {
                CanisterCall::Request(_) => {
                    let res = CanisterMetadataRequest::decode(payload).and_then(|record| {
                        self.get_canister_metadata(
                            *msg.sender(),
                            record.canister_id(),
                            &state,
                            record.name(),
                        )
                        .map(|res| (res, Some(record.canister_id())))
                    });
                    ExecuteSubnetMessageResult::Finished {
                        response: res,
                        refund: msg.take_cycles(),
                    }
                }
                CanisterCall::Ingress(_) => {
                    self.reject_unexpected_ingress(Ic00Method::CanisterMetadata)
                }
            },

            Ok(Ic00Method::StartCanister) => match CanisterIdRecord::decode(payload) {
                Err(err) => ExecuteSubnetMessageResult::Finished {
                    response: Err(err),
                    refund: msg.take_cycles(),
                },
                Ok(args) => self.start_canister(
                    args.get_canister_id(),
                    *msg.sender(),
                    &mut state,
                    &mut msg,
                    round_limits,
                    current_round,
                ),
            },

            Ok(Ic00Method::StopCanister) => match CanisterIdRecord::decode(payload) {
                Err(err) => ExecuteSubnetMessageResult::Finished {
                    response: Err(err),
                    refund: msg.take_cycles(),
                },
                Ok(args) => self.stop_canister(
                    args.get_canister_id(),
                    &mut msg,
                    &mut state,
                    round_limits,
                    current_round,
                ),
            },

            Ok(Ic00Method::DeleteCanister) => {
                let res = CanisterIdRecord::decode(payload).and_then(|args| {
                    // Start logging execution time for `delete_canister`.
                    let since = Instant::now();

                    let result = self
                        .canister_manager
                        .delete_canister(*msg.sender(), args.get_canister_id(), &mut state, round_limits)
                        .map(|()| (EmptyBlob.encode(), Some(args.get_canister_id())))
                        .map_err(|err| err.into());

                    info!(
                        self.log,
                        "Finished executing delete_canister message on canister {:?} after {:?} with result: {:?}",
                        args.get_canister_id(),
                        since.elapsed().as_secs_f64(),
                        result
                    );
                    result
                });
                ExecuteSubnetMessageResult::Finished {
                    response: res,
                    refund: msg.take_cycles(),
                }
            }

            Ok(Ic00Method::RawRand) => match &msg {
                CanisterCall::Ingress(_) => self.reject_unexpected_ingress(Ic00Method::RawRand),
                CanisterCall::Request(_) => {
                    let res = match EmptyBlob::decode(payload) {
                        Err(err) => Err(err),
                        Ok(EmptyBlob) => {
                            let mut buffer = vec![0_u8; 32];
                            rng.fill_bytes(&mut buffer);
                            Ok(Encode!(&buffer).unwrap())
                        }
                    };
                    ExecuteSubnetMessageResult::Finished {
                        response: res.map(|res| (res, None)),
                        refund: msg.take_cycles(),
                    }
                }
            },

            Ok(Ic00Method::DepositCycles) => match CanisterIdRecord::decode(payload) {
                Err(err) => ExecuteSubnetMessageResult::Finished {
                    response: Err(err),
                    refund: msg.take_cycles(),
                },
                Ok(args) => {
                    let canister_id = args.get_canister_id();
                    self.deposit_cycles(canister_id, &mut msg, &mut state, current_round)
                }
            },

            Ok(Ic00Method::FlexibleHttpRequest) => {
                // Flexible HTTP outcalls are priced with the pay-as-you-go
                // pricing model. That model is gated behind the
                // `flexible_http_requests` feature flag and, once enabled,
                // applies to every subnet. Until then, flexible outcalls are
                // still offered on subnets where HTTP outcalls are free (pricing
                // is moot), by falling back to the legacy
                // (charge-everything-up-front) pricing. That covers subnets on a
                // free cost schedule as well as system subnets, which charge
                // zero for HTTP outcalls despite a normal cost schedule. On
                // paying subnets flexible outcalls remain unavailable until the
                // flag is enabled, since legacy pricing would overcharge them
                // (it charges the maximum response size up front).
                let cost_schedule = match self.own_subnet_type {
                    SubnetType::System => CanisterCyclesCostSchedule::Free,
                    SubnetType::Application
                    | SubnetType::VerifiedApplication
                    | SubnetType::CloudEngine => state.get_own_cost_schedule(),
                };
                // And, just like non-flexible outcalls, flexible outcalls are
                // only offered on subnets where the `http_requests` subnet
                // feature is enabled.
                let pricing_version = if state.subnet_features().http_requests {
                    match (self.config.flexible_http_requests, cost_schedule) {
                        (FlagStatus::Enabled, _) => Some(PricingVersion::PayAsYouGo),
                        (FlagStatus::Disabled, CanisterCyclesCostSchedule::Free) => {
                            Some(PricingVersion::Legacy)
                        }
                        (FlagStatus::Disabled, CanisterCyclesCostSchedule::Normal) => None,
                    }
                } else {
                    None
                };
                match pricing_version {
                    None => ExecuteSubnetMessageResult::Finished {
                        response: Err(UserError::new(
                            ErrorCode::CanisterContractViolation,
                            "This API is not enabled on this subnet".to_string(),
                        )),
                        refund: msg.take_cycles(),
                    },
                    Some(pricing_version) => match &msg {
                        CanisterCall::Request(request) => {
                            match FlexibleCanisterHttpRequestArgs::decode(payload) {
                                Err(err) => ExecuteSubnetMessageResult::Finished {
                                    response: Err(err),
                                    refund: msg.take_cycles(),
                                },
                                Ok(args) => {
                                    match CanisterHttpRequestContext::generate_from_flexible_args(
                                        state.time(),
                                        request.as_ref(),
                                        args,
                                        &registry_settings.node_ids,
                                        registry_settings.registry_version,
                                        cost_schedule,
                                        rng,
                                        pricing_version,
                                    ) {
                                        Err(err) => ExecuteSubnetMessageResult::Finished {
                                            response: Err(err.into()),
                                            refund: msg.take_cycles(),
                                        },
                                        Ok(canister_http_request_context) => match self
                                            .try_add_http_context_to_replicated_state(
                                                canister_http_request_context,
                                                &mut state,
                                                request.as_ref(),
                                                since,
                                            ) {
                                            Err(err) => ExecuteSubnetMessageResult::Finished {
                                                response: Err(err),
                                                refund: msg.take_cycles(),
                                            },
                                            Ok(()) => ExecuteSubnetMessageResult::Processing,
                                        },
                                    }
                                }
                            }
                        }
                        CanisterCall::Ingress(_) => {
                            self.reject_unexpected_ingress(Ic00Method::FlexibleHttpRequest)
                        }
                    },
                }
            }

            Ok(
                method @ (Ic00Method::HttpStreamOpen
                | Ic00Method::HttpStreamRead
                | Ic00Method::HttpStreamWrite
                | Ic00Method::HttpStreamClose),
            ) => self.execute_http_stream_method(
                method,
                &mut msg,
                &mut state,
                registry_settings,
                rng,
            ),

            Ok(Ic00Method::HttpRequest) => match state.subnet_features().http_requests {
                true => match &msg {
                    CanisterCall::Request(request) => {
                        match CanisterHttpRequestArgs::decode(payload) {
                            Err(err) => ExecuteSubnetMessageResult::Finished {
                                response: Err(err),
                                refund: msg.take_cycles(),
                            },
                            Ok(args) => {
                                let cost_schedule = match self.own_subnet_type {
                                    SubnetType::System => CanisterCyclesCostSchedule::Free,
                                    SubnetType::Application
                                    | SubnetType::VerifiedApplication
                                    | SubnetType::CloudEngine => state.get_own_cost_schedule(),
                                };
                                // The pay-as-you-go pricing model is gated behind the same
                                // feature flag as flexible outcalls
                                let pay_as_you_go_enabled =
                                    self.config.flexible_http_requests == FlagStatus::Enabled;
                                match CanisterHttpRequestContext::generate_from_args(
                                    state.time(),
                                    request.as_ref(),
                                    args,
                                    &registry_settings.node_ids,
                                    registry_settings.registry_version,
                                    cost_schedule,
                                    rng,
                                    pay_as_you_go_enabled,
                                ) {
                                    Err(err) => ExecuteSubnetMessageResult::Finished {
                                        response: Err(err.into()),
                                        refund: msg.take_cycles(),
                                    },
                                    Ok(canister_http_request_context) => match self
                                        .try_add_http_context_to_replicated_state(
                                            canister_http_request_context,
                                            &mut state,
                                            request.as_ref(),
                                            since,
                                        ) {
                                        Err(err) => ExecuteSubnetMessageResult::Finished {
                                            response: Err(err),
                                            refund: msg.take_cycles(),
                                        },
                                        Ok(()) => ExecuteSubnetMessageResult::Processing,
                                    },
                                }
                            }
                        }
                    }

                    CanisterCall::Ingress(_) => {
                        self.reject_unexpected_ingress(Ic00Method::HttpRequest)
                    }
                },
                false => {
                    let err = Err(UserError::new(
                        ErrorCode::CanisterContractViolation,
                        "This API is not enabled on this subnet".to_string(),
                    ));
                    ExecuteSubnetMessageResult::Finished {
                        response: err,
                        refund: msg.take_cycles(),
                    }
                }
            },

            Ok(Ic00Method::SetupInitialDKG) => match &msg {
                CanisterCall::Request(request) => self
                    .setup_initial_dkg(payload, request, &mut state, rng)
                    .map_or_else(
                        |err| ExecuteSubnetMessageResult::Finished {
                            response: Err(err),
                            refund: msg.take_cycles(),
                        },
                        |()| ExecuteSubnetMessageResult::Processing,
                    ),
                CanisterCall::Ingress(_) => {
                    self.reject_unexpected_ingress(Ic00Method::SetupInitialDKG)
                }
            },

            Ok(Ic00Method::ECDSAPublicKey) => {
                let cycles = msg.take_cycles();
                match &msg {
                    CanisterCall::Request(request) => {
                        let res = match ECDSAPublicKeyArgs::decode(request.method_payload()) {
                            Err(err) => Err(err),
                            Ok(args) => match get_master_public_key(
                                &chain_key_data.master_public_keys,
                                self.own_subnet_id,
                                &MasterPublicKeyId::Ecdsa(args.key_id.clone()),
                            ) {
                                Err(err) => Err(err),
                                Ok(pubkey) => {
                                    let canister_id = match args.canister_id {
                                        Some(id) => id.into(),
                                        None => *msg.sender(),
                                    };
                                    self.get_threshold_public_key(
                                        Ic00Method::ECDSAPublicKey,
                                        pubkey,
                                        canister_id,
                                        args.derivation_path.into_inner(),
                                    )
                                    .map(|res| {
                                        (
                                            ECDSAPublicKeyResponse {
                                                public_key: res.public_key,
                                                chain_code: res.chain_key,
                                            }
                                            .encode(),
                                            None,
                                        )
                                    })
                                }
                            },
                        };
                        ExecuteSubnetMessageResult::Finished {
                            response: res,
                            refund: cycles,
                        }
                    }
                    CanisterCall::Ingress(_) => {
                        self.reject_unexpected_ingress(Ic00Method::ECDSAPublicKey)
                    }
                }
            }

            Ok(Ic00Method::SchnorrPublicKey) => {
                let cycles = msg.take_cycles();
                match &msg {
                    CanisterCall::Request(request) => {
                        let res = match SchnorrPublicKeyArgs::decode(request.method_payload()) {
                            Err(err) => Err(err),
                            Ok(args) => match get_master_public_key(
                                &chain_key_data.master_public_keys,
                                self.own_subnet_id,
                                &MasterPublicKeyId::Schnorr(args.key_id.clone()),
                            ) {
                                Err(err) => Err(err),
                                Ok(pubkey) => {
                                    let canister_id = match args.canister_id {
                                        Some(id) => id.into(),
                                        None => *msg.sender(),
                                    };
                                    self.get_threshold_public_key(
                                        Ic00Method::SchnorrPublicKey,
                                        pubkey,
                                        canister_id,
                                        args.derivation_path.into_inner(),
                                    )
                                    .map(|res| {
                                        (
                                            SchnorrPublicKeyResponse {
                                                public_key: res.public_key,
                                                chain_code: res.chain_key,
                                            }
                                            .encode(),
                                            None,
                                        )
                                    })
                                }
                            },
                        };
                        ExecuteSubnetMessageResult::Finished {
                            response: res,
                            refund: cycles,
                        }
                    }
                    CanisterCall::Ingress(_) => {
                        self.reject_unexpected_ingress(Ic00Method::SchnorrPublicKey)
                    }
                }
            }

            Ok(Ic00Method::SignWithSchnorr) => match &msg {
                CanisterCall::Request(request) => {
                    if payload.is_empty() {
                        use ic_types::messages;
                        state.push_subnet_output_response(
                            Response {
                                originator: request.sender,
                                respondent: CanisterId::from(self.own_subnet_id),
                                originator_reply_callback: request.sender_reply_callback,
                                refund: request.payment,
                                response_payload: messages::Payload::Reject(
                                    messages::RejectContext::new(
                                        ic_error_types::RejectCode::CanisterReject,
                                        "An empty message cannot be signed",
                                    ),
                                ),
                                deadline: request.deadline,
                            }
                            .into(),
                        );
                        return (state, ExecuteSubnetMessageResultType::Finished);
                    }

                    match SignWithSchnorrArgs::decode(payload) {
                        Err(err) => ExecuteSubnetMessageResult::Finished {
                            response: Err(err),
                            refund: msg.take_cycles(),
                        },
                        Ok(args) => {
                            let key_id = MasterPublicKeyId::Schnorr(args.key_id.clone());
                            match get_master_public_key(
                                &chain_key_data.master_public_keys,
                                self.own_subnet_id,
                                &key_id,
                            ) {
                                Err(err) => ExecuteSubnetMessageResult::Finished {
                                    response: Err(err),
                                    refund: msg.take_cycles(),
                                },
                                Ok(_) => {
                                    let derivation_path = args.derivation_path.into_inner();
                                    self.metrics.observe_derivation_path(
                                        Ic00Method::SignWithSchnorr,
                                        &derivation_path,
                                    );
                                    self.metrics
                                        .sign_with_schnorr_message_bytes
                                        .observe(args.message.len() as f64);
                                    match self.sign_with_threshold(
                                        (**request).clone(),
                                        ThresholdArguments::Schnorr(SchnorrArguments {
                                            key_id: args.key_id,
                                            message: Arc::new(args.message),
                                            taproot_tree_root: args.aux.map(|v| match v {
                                                SignWithSchnorrAux::Bip341(v) => {
                                                    Arc::new(v.merkle_root_hash.into_vec())
                                                }
                                            }),
                                            pre_signature: None,
                                        }),
                                        derivation_path,
                                        registry_settings
                                            .chain_key_settings
                                            .get(&key_id)
                                            .map(|setting| setting.max_queue_size)
                                            .unwrap_or_default(),
                                        &mut state,
                                    ) {
                                        Err(err) => ExecuteSubnetMessageResult::Finished {
                                            response: Err(err),
                                            refund: msg.take_cycles(),
                                        },
                                        Ok(()) => {
                                            self.metrics.observe_message_with_label(
                                                &request.method_name,
                                                since.elapsed().as_secs_f64(),
                                                SUBMITTED_OUTCOME_LABEL.into(),
                                                SUCCESS_STATUS_LABEL.into(),
                                            );
                                            ExecuteSubnetMessageResult::Processing
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                CanisterCall::Ingress(_) => {
                    self.reject_unexpected_ingress(Ic00Method::SignWithSchnorr)
                }
            },

            Ok(Ic00Method::VetKdPublicKey) => {
                let cycles = msg.take_cycles();
                match &msg {
                    CanisterCall::Request(request) => {
                        let res = match VetKdPublicKeyArgs::decode(request.method_payload()) {
                            Err(err) => Err(err),
                            Ok(args) => match get_master_public_key(
                                &chain_key_data.master_public_keys,
                                self.own_subnet_id,
                                &MasterPublicKeyId::VetKd(args.key_id.clone()),
                            ) {
                                Err(err) => Err(err),
                                Ok(pubkey) => {
                                    let canister_id = match args.canister_id {
                                        Some(id) => id.into(),
                                        None => *msg.sender(),
                                    };
                                    self.get_vetkd_public_key(pubkey, canister_id, args.context)
                                        .map(|public_key| {
                                            (VetKdPublicKeyResult { public_key }.encode(), None)
                                        })
                                }
                            },
                        };
                        ExecuteSubnetMessageResult::Finished {
                            response: res,
                            refund: cycles,
                        }
                    }
                    CanisterCall::Ingress(_) => {
                        self.reject_unexpected_ingress(Ic00Method::VetKdPublicKey)
                    }
                }
            }
            Ok(Ic00Method::ReshareChainKey) => {
                let cycles = msg.take_cycles();
                match msg {
                    CanisterCall::Request(ref request) => self
                        .reshare_chain_key(&mut state, rng, chain_key_data, request)
                        .map_or_else(
                            |err| ExecuteSubnetMessageResult::Finished {
                                response: Err(err),
                                refund: cycles,
                            },
                            |()| ExecuteSubnetMessageResult::Processing,
                        ),
                    CanisterCall::Ingress(_) => {
                        self.reject_unexpected_ingress(Ic00Method::ReshareChainKey)
                    }
                }
            }
            Ok(Ic00Method::VetKdDeriveKey) => match &msg {
                CanisterCall::Request(request) => {
                    if payload.is_empty() {
                        use ic_types::messages;
                        state.push_subnet_output_response(
                            Response {
                                originator: request.sender,
                                respondent: CanisterId::from(self.own_subnet_id),
                                originator_reply_callback: request.sender_reply_callback,
                                refund: request.payment,
                                response_payload: messages::Payload::Reject(
                                    messages::RejectContext::new(
                                        ic_error_types::RejectCode::CanisterReject,
                                        "Message payload empty",
                                    ),
                                ),
                                deadline: request.deadline,
                            }
                            .into(),
                        );
                        return (state, ExecuteSubnetMessageResultType::Finished);
                    }

                    match self.vetkd_derive_key(
                        request,
                        payload,
                        chain_key_data,
                        &mut state,
                        registry_settings,
                        current_round,
                    ) {
                        Err(err) => ExecuteSubnetMessageResult::Finished {
                            response: Err(err),
                            refund: msg.take_cycles(),
                        },
                        Ok(()) => {
                            self.metrics.observe_message_with_label(
                                &request.method_name,
                                since.elapsed().as_secs_f64(),
                                SUBMITTED_OUTCOME_LABEL.into(),
                                SUCCESS_STATUS_LABEL.into(),
                            );
                            ExecuteSubnetMessageResult::Processing
                        }
                    }
                }
                CanisterCall::Ingress(_) => {
                    self.reject_unexpected_ingress(Ic00Method::VetKdDeriveKey)
                }
            },

            Ok(Ic00Method::ProvisionalCreateCanisterWithCycles) => {
                let res =
                    ProvisionalCreateCanisterWithCyclesArgs::decode(payload).and_then(|args| {
                        let cycles_amount = args.to_u128();
                        let sender_canister_version = args.get_sender_canister_version();
                        match CanisterSettings::try_from(args.settings) {
                            Ok(settings) => {
                                let saturation = self.subnet_memory_saturation(
                                    &round_limits.subnet_available_memory,
                                    state.resource_limits(),
                                );
                                self.canister_manager
                                    .create_canister_with_cycles(
                                        msg.canister_change_origin(sender_canister_version),
                                        cycles_amount,
                                        settings,
                                        args.specified_id,
                                        &mut state,
                                        &registry_settings.provisional_whitelist,
                                        registry_settings.max_number_of_canisters,
                                        round_limits,
                                        saturation,
                                        &self.metrics.canister_creation_error,
                                    )
                                    .map(|canister_id| {
                                        (
                                            CanisterIdRecord::from(canister_id).encode(),
                                            Some(canister_id),
                                        )
                                    })
                                    .map_err(|err| err.into())
                            }
                            Err(err) => Err(err.into()),
                        }
                    });
                ExecuteSubnetMessageResult::Finished {
                    response: res,
                    refund: msg.take_cycles(),
                }
            }

            Ok(Ic00Method::ProvisionalTopUpCanister) => {
                match ProvisionalTopUpCanisterArgs::decode(payload) {
                    Err(err) => ExecuteSubnetMessageResult::Finished {
                        response: Err(err),
                        refund: msg.take_cycles(),
                    },
                    Ok(args) => self.add_cycles(
                        *msg.sender(),
                        args.get_canister_id(),
                        args.to_u128(),
                        &mut state,
                        &mut msg,
                        &registry_settings.provisional_whitelist,
                        round_limits,
                        current_round,
                    ),
                }
            }

            Ok(Ic00Method::BitcoinSendTransactionInternal) => match &msg {
                CanisterCall::Request(request) => {
                    match crate::bitcoin::send_transaction_internal(
                        &self.config.bitcoin.privileged_access,
                        request,
                        &mut state,
                    ) {
                        Ok(()) => ExecuteSubnetMessageResult::Processing,
                        Err(err) => ExecuteSubnetMessageResult::Finished {
                            response: Err(err),
                            refund: msg.take_cycles(),
                        },
                    }
                }
                CanisterCall::Ingress(_) => {
                    self.reject_unexpected_ingress(Ic00Method::BitcoinSendTransactionInternal)
                }
            },

            Ok(Ic00Method::BitcoinGetSuccessors) => match &msg {
                CanisterCall::Request(request) => {
                    match crate::bitcoin::get_successors(
                        &self.config.bitcoin.privileged_access,
                        request,
                        &mut state,
                    ) {
                        Ok(Some(payload)) => ExecuteSubnetMessageResult::Finished {
                            response: Ok((payload, None)),
                            refund: msg.take_cycles(),
                        },
                        Ok(None) => ExecuteSubnetMessageResult::Processing,
                        Err(err) => ExecuteSubnetMessageResult::Finished {
                            response: Err(err),
                            refund: msg.take_cycles(),
                        },
                    }
                }
                CanisterCall::Ingress(_) => {
                    self.reject_unexpected_ingress(Ic00Method::BitcoinGetSuccessors)
                }
            },

            Ok(Ic00Method::BitcoinGetBalance)
            | Ok(Ic00Method::BitcoinGetUtxos)
            | Ok(Ic00Method::BitcoinGetBlockHeaders)
            | Ok(Ic00Method::BitcoinSendTransaction)
            | Ok(Ic00Method::BitcoinGetCurrentFeePercentiles) => {
                // Code path can only be triggered if there are no bitcoin canisters to route
                // the request to.
                ExecuteSubnetMessageResult::Finished {
                    response: Err(UserError::new(
                        ErrorCode::CanisterRejectedMessage,
                        "No bitcoin canisters available.",
                    )),
                    refund: msg.take_cycles(),
                }
            }

            Ok(Ic00Method::UploadChunk) => match UploadChunkArgs::decode(payload) {
                Err(err) => ExecuteSubnetMessageResult::Finished {
                    response: Err(err),
                    refund: msg.take_cycles(),
                },
                Ok(args) => self.upload_chunk(
                    *msg.sender(),
                    &mut state,
                    &mut msg,
                    args,
                    round_limits,
                    current_round,
                ),
            },

            Ok(Ic00Method::ClearChunkStore) => match ClearChunkStoreArgs::decode(payload) {
                Err(err) => ExecuteSubnetMessageResult::Finished {
                    response: Err(err),
                    refund: msg.take_cycles(),
                },
                Ok(args) => self.clear_chunk_store(
                    *msg.sender(),
                    &mut state,
                    &mut msg,
                    args,
                    round_limits,
                    current_round,
                ),
            },

            Ok(Ic00Method::StoredChunks) => {
                let res = StoredChunksArgs::decode(payload).and_then(|args| {
                    let canister_id = args.get_canister_id();
                    self.stored_chunks(*msg.sender(), &state, args)
                        .map(|res| (res, Some(canister_id)))
                });
                ExecuteSubnetMessageResult::Finished {
                    response: res,
                    refund: msg.take_cycles(),
                }
            }

            Ok(Ic00Method::NodeMetricsHistory) => match &msg {
                CanisterCall::Ingress(_) => {
                    self.reject_unexpected_ingress(Ic00Method::NodeMetricsHistory)
                }
                CanisterCall::Request(_) => {
                    let res = NodeMetricsHistoryArgs::decode(payload)
                        .and_then(|args| self.node_metrics_history(&state, args));
                    ExecuteSubnetMessageResult::Finished {
                        response: res.map(|res| (res, None)),
                        refund: msg.take_cycles(),
                    }
                }
            },

            Ok(Ic00Method::SubnetMetrics) => match &msg {
                CanisterCall::Ingress(_) => {
                    self.reject_unexpected_ingress(Ic00Method::SubnetMetrics)
                }
                CanisterCall::Request(_) => {
                    let res = SubnetMetricsArgs::decode(payload)
                        .and_then(|args| self.subnet_metrics(&state, current_round, args));
                    ExecuteSubnetMessageResult::Finished {
                        response: res.map(|res| (res, None)),
                        refund: msg.take_cycles(),
                    }
                }
            },

            Ok(Ic00Method::SubnetInfo) => match &msg {
                CanisterCall::Ingress(_) => self.reject_unexpected_ingress(Ic00Method::SubnetInfo),
                CanisterCall::Request(_) => {
                    let res = SubnetInfoArgs::decode(payload).and_then(|args| {
                        self.subnet_info(replica_version, registry_settings.registry_version, args)
                    });
                    ExecuteSubnetMessageResult::Finished {
                        response: res.map(|res| (res, None)),
                        refund: msg.take_cycles(),
                    }
                }
            },

            Ok(Ic00Method::FetchCanisterLogs) => {
                match self.config.replicated_inter_canister_log_fetch {
                    FlagStatus::Disabled => ExecuteSubnetMessageResult::Finished {
                        response: Err(UserError::new(
                            ErrorCode::CanisterRejectedMessage,
                            format!(
                                "{} API is only accessible to end users in non-replicated mode",
                                Ic00Method::FetchCanisterLogs
                            ),
                        )),
                        refund: msg.take_cycles(),
                    },
                    FlagStatus::Enabled => match &msg {
                        CanisterCall::Ingress(_) => {
                            self.reject_unexpected_ingress(Ic00Method::FetchCanisterLogs)
                        }
                        CanisterCall::Request(_) => {
                            let sender = *msg.sender();
                            match FetchCanisterLogsRequest::decode(payload) {
                                Err(err) => ExecuteSubnetMessageResult::Finished {
                                    response: Err(err),
                                    refund: msg.take_cycles(),
                                },
                                Ok(args) => {
                                    let canister_id = args.get_canister_id();
                                    let network_topology =
                                        Arc::clone(&state.metadata.network_topology);
                                    let own_subnet_id = state.metadata.own_subnet_id;
                                    self.execute_mgmt_operation_on_canister(
                                        canister_id,
                                        |canister, _msg, round_limits, _consumed_cycles| {
                                            fetch_canister_logs(
                                                sender,
                                                canister,
                                                args,
                                                &network_topology,
                                                own_subnet_id,
                                                round_limits,
                                            )
                                        },
                                        &mut state,
                                        &mut msg,
                                        round_limits,
                                        current_round,
                                    )
                                }
                            }
                        }
                    },
                }
            }

            Ok(Ic00Method::TakeCanisterSnapshot) => match TakeCanisterSnapshotArgs::decode(payload)
            {
                Err(err) => ExecuteSubnetMessageResult::Finished {
                    response: Err(err),
                    refund: msg.take_cycles(),
                },
                Ok(args) => self.take_canister_snapshot(
                    msg.canister_change_origin(args.get_sender_canister_version()),
                    &mut state,
                    &mut msg,
                    args,
                    round_limits,
                    current_round,
                ),
            },

            Ok(Ic00Method::LoadCanisterSnapshot) => match LoadCanisterSnapshotArgs::decode(payload)
            {
                Err(err) => ExecuteSubnetMessageResult::Finished {
                    response: Err(err),
                    refund: msg.take_cycles(),
                },
                Ok(args) => {
                    let origin = msg.canister_change_origin(args.get_sender_canister_version());
                    self.load_canister_snapshot(
                        *msg.sender(),
                        &mut state,
                        &mut msg,
                        args,
                        round_limits,
                        instruction_limits,
                        origin,
                        current_round,
                    )
                }
            },

            Ok(Ic00Method::ListCanisterSnapshots) => {
                let res = ListCanisterSnapshotArgs::decode(payload).and_then(|args| {
                    let canister_id = args.get_canister_id();
                    self.list_canister_snapshot(*msg.sender(), &mut state, args)
                        .map(|res| (res, Some(canister_id)))
                });
                ExecuteSubnetMessageResult::Finished {
                    response: res,
                    refund: msg.take_cycles(),
                }
            }

            Ok(Ic00Method::DeleteCanisterSnapshot) => {
                match DeleteCanisterSnapshotArgs::decode(payload) {
                    Err(err) => ExecuteSubnetMessageResult::Finished {
                        response: Err(err),
                        refund: msg.take_cycles(),
                    },
                    Ok(args) => self.delete_canister_snapshot(
                        *msg.sender(),
                        &mut state,
                        &mut msg,
                        args,
                        round_limits,
                        current_round,
                    ),
                }
            }

            Ok(Ic00Method::ReadCanisterSnapshotMetadata) => {
                match ReadCanisterSnapshotMetadataArgs::decode(payload) {
                    Ok(args) => {
                        let canister_id = args.get_canister_id();
                        let result =
                            self.read_canister_snapshot_metadata(*msg.sender(), &state, args);
                        ExecuteSubnetMessageResult::Finished {
                            response: result.map(|x| (x, Some(canister_id))),
                            refund: msg.take_cycles(),
                        }
                    }
                    Err(e) => ExecuteSubnetMessageResult::Finished {
                        response: Err(e),
                        refund: msg.take_cycles(),
                    },
                }
            }

            Ok(Ic00Method::ReadCanisterSnapshotData) => {
                match ReadCanisterSnapshotDataArgs::decode(payload) {
                    Err(e) => ExecuteSubnetMessageResult::Finished {
                        response: Err(e),
                        refund: msg.take_cycles(),
                    },
                    Ok(args) => self.read_snapshot_data(
                        *msg.sender(),
                        &mut state,
                        &mut msg,
                        args,
                        round_limits,
                        current_round,
                    ),
                }
            }

            Ok(Ic00Method::UploadCanisterSnapshotMetadata) => {
                match UploadCanisterSnapshotMetadataArgs::decode(payload) {
                    Err(err) => ExecuteSubnetMessageResult::Finished {
                        response: Err(err),
                        refund: msg.take_cycles(),
                    },
                    Ok(args) => self.create_snapshot_from_metadata(
                        *msg.sender(),
                        &mut state,
                        &mut msg,
                        args,
                        round_limits,
                        current_round,
                    ),
                }
            }

            Ok(Ic00Method::UploadCanisterSnapshotData) => {
                match UploadCanisterSnapshotDataArgs::decode(payload) {
                    Err(err) => ExecuteSubnetMessageResult::Finished {
                        response: Err(err),
                        refund: msg.take_cycles(),
                    },
                    Ok(args) => self.write_snapshot_data(
                        *msg.sender(),
                        &mut state,
                        &mut msg,
                        args,
                        round_limits,
                        current_round,
                    ),
                }
            }

            Ok(Ic00Method::RenameCanister) => {
                let res = RenameCanisterArgs::decode(payload).and_then(|args| {
                    let canister_id = args.get_canister_id();
                    let origin = msg.canister_change_origin(args.get_sender_canister_version());
                    self.rename_canister(*msg.sender(), &mut state, round_limits, args, origin)
                        .map(|res| (res, Some(canister_id)))
                });
                ExecuteSubnetMessageResult::Finished {
                    response: res,
                    refund: msg.take_cycles(),
                }
            }

            Ok(Ic00Method::CanisterMetrics) => {
                let res = CanisterMetricsArgs::decode(payload).and_then(|args| {
                    let canister_id = args.get_canister_id();
                    self.get_canister_metrics(*msg.sender(), canister_id, &state)
                        .map(|res| (res, Some(canister_id)))
                });
                ExecuteSubnetMessageResult::Finished {
                    response: res,
                    refund: msg.take_cycles(),
                }
            }

            Err(ParseError::VariantNotFound) => {
                let res = Err(UserError::new(
                    ErrorCode::CanisterMethodNotFound,
                    format!("Management canister has no method '{}'", msg.method_name()),
                ));
                ExecuteSubnetMessageResult::Finished {
                    response: res,
                    refund: msg.take_cycles(),
                }
            }
        };

        // Note that some branches above have early returns:
        //   - `InstallCode`
        //   - `InstallChunkedCode`
        //   - `SignWithECDSA`
        //   - `SignWithSchnorr`
        //   - `VetKdDeriveKey`
        // If you modify code below, please also update
        // these cases.
        self.finish_subnet_message_execution(state, msg, result, since, current_round)
    }

    /// Applies changes to `ReplicatedState` and constructs `ExecuteSubnetMessageResult`
    /// according to `CanisterManagerResponse` or `CanisterManagerError`.
    fn process_canister_manager_result(
        &self,
        result: Result<CanisterManagerResponse, CanisterManagerError>,
        state: &mut ReplicatedState,
        msg: &mut CanisterCall,
        current_round: ExecutionRound,
    ) -> ExecuteSubnetMessageResult {
        match result {
            Ok(response) => {
                state.metadata.heap_delta_estimate += response.heap_delta_increase;
                if self.config.rate_limiting_of_heap_delta == FlagStatus::Enabled
                    && let Some(canister) = state.canister_state_make_mut(&response.canister_id)
                {
                    canister.scheduler_state.heap_delta_debit = canister
                        .scheduler_state
                        .heap_delta_debit
                        .saturating_add(&response.heap_delta_increase);
                }
                state
                    .metadata
                    .unflushed_checkpoint_ops
                    .extend(response.unflushed_checkpoint_ops);
                if let Some(snapshot_id) = response.snapshot_to_make_immutable
                    && let Some(canister) =
                        state.canister_state_make_mut(&snapshot_id.get_canister_id())
                    && let Some(snapshot) = canister.canister_snapshots.get_mut(snapshot_id)
                {
                    Arc::make_mut(snapshot).set_restored();
                }
                crate::util::process_responses(
                    response.deleted_call_context_responses,
                    state,
                    Arc::clone(&self.ingress_history_writer),
                    self.log.clone(),
                    &self.metrics.canister_not_found_error,
                    current_round,
                );
                self.reject_stop_requests(
                    response.canister_id,
                    response.stop_contexts_to_reject,
                    state,
                    current_round,
                );
                if let Some(call_id) = response.stop_call_id_to_remove {
                    self.remove_stop_canister_call(state, response.canister_id, Some(call_id));
                }
                match response.reply {
                    Some(reply) => ExecuteSubnetMessageResult::Finished {
                        response: Ok((reply, Some(response.canister_id))),
                        refund: msg.take_cycles(),
                    },
                    None => ExecuteSubnetMessageResult::Processing,
                }
            }
            Err(err) => ExecuteSubnetMessageResult::Finished {
                response: Err(err.into()),
                refund: msg.take_cycles(),
            },
        }
    }

    fn try_add_http_context_to_replicated_state(
        &self,
        mut canister_http_request_context: CanisterHttpRequestContext,
        state: &mut ReplicatedState,
        request: &Request,
        since: Instant,
    ) -> Result<(), UserError> {
        let variable_parts_size = canister_http_request_context.variable_parts_size();
        // HTTP outcalls are also free on system subnets, despite their normal cost schedule.
        let cost_schedule = canister_http_request_context.cost_schedule;
        let mut cycles_config = state.get_own_subnet_cycles_config();
        cycles_config.cost_schedule = cost_schedule;

        let legacy_fee = self.cycles_account_manager.http_request_fee(
            variable_parts_size,
            canister_http_request_context.max_response_bytes,
            cycles_config,
        );

        // The base fee is the non-refundable part of the payment under
        // pay-as-you-go pricing; under legacy pricing the full legacy fee is
        // charged instead.
        let base_fee = self.cycles_account_manager.http_request_base_fee(
            variable_parts_size,
            &canister_http_request_context.replication,
            cycles_config,
        );

        // Here we make sure that we do not let upper layers open new
        // http calls while the maximum number of calls is in-flight.
        // Later, in the http adapter we also have a bounded queue of
        // the same size, but this queue alone is not enough as it is
        // used as the interface between DSM and consensus, and the latter
        // consumes requests from this queue upon the request processing
        // start. This means more elements can be added to the queue, while
        // previous requests are still in-flight.
        if state
            .metadata
            .subnet_call_context_manager
            .canister_http_request_contexts
            .values()
            .filter(|context| context.kind == CanisterHttpContextKind::Outcall)
            .count()
            >= self.config.max_canister_http_requests_in_flight
        {
            return Err(UserError::new(
                ErrorCode::CanisterRejectedMessage,
                format!(
                    "max number ({}) of http requests in-flight reached.",
                    self.config.max_canister_http_requests_in_flight
                ),
            ));
        }

        // The cycles charged upfront depend on the pricing version: legacy
        // charges the full request fee, whereas pay-as-you-go charges the base
        // fee and refunds the remainder based on the resources actually
        // consumed.
        let charged_fee = match canister_http_request_context.pricing_version {
            PricingVersion::Legacy => legacy_fee,
            PricingVersion::PayAsYouGo => base_fee,
        };
        if request.payment < charged_fee.real() {
            return Err(UserError::new(
                ErrorCode::CanisterRejectedMessage,
                format!(
                    "{} request sent with {} cycles, but {} cycles are required.",
                    request.method_name,
                    request.payment,
                    charged_fee.real()
                ),
            ));
        }

        let http_outcalls_are_free = cost_schedule == CanisterCyclesCostSchedule::Free;

        // The refundable payment is everything the payment covers beyond the
        // base fee; when the outcall is free nothing is charged, so nothing is
        // refundable. We set the refund status even for legacy pricing in order
        // to enable observability during the dark launch. However, nothing is
        // refunded via the `refund_status` mechanism under legacy pricing; the
        // caller is instead refunded the unspent `request.payment` (the full
        // payment on free/system subnets, where the legacy fee is zero) when the
        // response is delivered.
        let refundable_payment = if http_outcalls_are_free {
            Cycles::new(0)
        } else {
            canister_http_request_context.request.payment - base_fee.real()
        };
        let node_count = canister_http_request_context
            .replication
            .node_count(canister_http_request_context.subnet_size);
        // Whatever the payment covers beyond the worst-case cost of the outcall can
        // never be spent, so withholding it would only lock up the caller's cycles
        // until the request is settled. Only the smaller of the two is split into
        // per-replica allowances.
        let max_usage_fee = self.cycles_account_manager.max_http_request_usage_fee(
            &canister_http_request_context.replication,
            canister_http_request_context.max_response_bytes,
            canister_http_request_context.subnet_size,
        );
        let per_replica_allowance = refundable_payment.min(max_usage_fee) / node_count;
        let refundable_cycles = per_replica_allowance * node_count;
        canister_http_request_context.refund_status = RefundStatus {
            refundable_cycles,
            per_replica_allowance,
            refunded_cycles: Cycles::new(0),
            refunding_nodes: BTreeSet::new(),
        };

        // The payment deduction differs per pricing version.
        match canister_http_request_context.pricing_version {
            PricingVersion::Legacy => {
                // Legacy pricing deducts the full request fee from the payment.
                // The remaining payment is refunded when the response is delivered.
                Arc::make_mut(&mut canister_http_request_context.request).payment -=
                    legacy_fee.real();
            }
            PricingVersion::PayAsYouGo => {
                // Deduct the base fee plus the per-replica allowances.
                // The remaining payment is refunded when the response is delivered.
                // Part of the per-replica allowances may be refunded after the response is delivered.
                if !http_outcalls_are_free {
                    Arc::make_mut(&mut canister_http_request_context.request).payment -=
                        base_fee.real() + refundable_cycles;
                }
            }
        }

        // Observe the nominal cycles charged for this outcall, based on what was
        // actually charged (regardless of whether a real charge happens, e.g. on
        // a free cost schedule).
        let nominal_consumed_cycles = charged_fee.nominal();
        state
            .metadata
            .subnet_metrics
            .observe_consumed_cycles_with_use_case(
                CyclesUseCase::HTTPOutcalls,
                nominal_consumed_cycles,
            );
        state.metadata.subnet_call_context_manager.push_context(
            SubnetCallContext::CanisterHttpRequest(canister_http_request_context),
        );
        if let Some(canister_state) = state.canister_state_make_mut(&request.sender) {
            canister_state
                .system_state
                .observe_consumed_cycles_for_https_outcall(nominal_consumed_cycles);
            canister_state
                .system_state
                .canister_metrics_mut()
                .load_metrics_mut()
                .observe_http_outcall();
        }
        self.metrics.observe_message_with_label(
            &request.method_name,
            since.elapsed().as_secs_f64(),
            SUBMITTED_OUTCOME_LABEL.into(),
            SUCCESS_STATUS_LABEL.into(),
        );
        Ok(())
    }

    /// Observes a subnet message metrics and outputs the given subnet response.
    fn finish_subnet_message_execution(
        &self,
        mut state: ReplicatedState,
        message: CanisterCall,
        result: ExecuteSubnetMessageResult,
        since: Instant,
        current_round: ExecutionRound,
    ) -> (ReplicatedState, ExecuteSubnetMessageResultType) {
        match &result {
            ExecuteSubnetMessageResult::Processing => {}
            ExecuteSubnetMessageResult::Finished { response, .. } => {
                // Request has been executed. Observe metrics and respond.
                let method_name = String::from(message.method_name());

                let res = match response {
                    Ok((res, canister_id)) => {
                        if let Some(canister_id) = canister_id
                            && let Some(canister_state) = state.canister_state_mut_arc(canister_id)
                        {
                            canister_state.update_on_low_wasm_memory_hook_condition();
                        }
                        Ok(res)
                    }
                    Err(err) => Err(err.code()),
                };

                self.metrics.observe_subnet_message(
                    method_name.as_str(),
                    since.elapsed().as_secs_f64(),
                    &res,
                );
            }
        }
        self.output_subnet_response(message, state, result, current_round)
    }

    /// Executes a replicated message sent to a canister or a canister task.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_canister_input(
        &self,
        canister: CanisterState,
        instruction_limits: InstructionLimits,
        max_instructions_per_query_message: NumInstructions,
        input: CanisterMessageOrTask,
        prepaid_execution_cycles: Option<CompoundCycles<Instructions>>,
        time: Time,
        network_topology: Arc<NetworkTopology>,
        round_limits: &mut RoundLimits,
        resource_limits: ResourceLimits,
        subnet_cycles_config: CyclesAccountManagerSubnetConfig,
    ) -> ExecuteMessageResult {
        if canister.has_long_execution_or_install_code() {
            panic!(
                "Replicated execution with a pending DTS task: {:?}",
                canister.system_state.task_queue.paused_or_aborted_task()
            );
        }

        let round_counters = RoundCounters {
            execution_refund_error: &self.metrics.execution_cycles_refund_error,
            state_changes_error: &self.metrics.state_changes_error,
            invalid_system_call_error: &self.metrics.invalid_system_call_error,
            charging_from_balance_error: &self.metrics.charging_from_balance_error,
            unexpected_response_error: &self.metrics.unexpected_response_error,
            response_cycles_refund_error: &self.metrics.response_cycles_refund_error,
            invalid_canister_state_error: &self.metrics.invalid_canister_state_error,
            ingress_with_cycles_error: &self.metrics.ingress_with_cycles_error,
        };

        let round = RoundContext {
            network_topology: network_topology.clone(),
            hypervisor: &self.hypervisor,
            cycles_account_manager: &self.cycles_account_manager,
            counters: round_counters,
            log: &self.log,
            time,
            cost_schedule: subnet_cycles_config.cost_schedule,
        };

        let req = match input {
            CanisterMessageOrTask::Task(task) => {
                return self.execute_canister_task(
                    canister,
                    task,
                    prepaid_execution_cycles,
                    instruction_limits,
                    round,
                    round_limits,
                    resource_limits,
                    subnet_cycles_config,
                );
            }
            CanisterMessageOrTask::Message(CanisterMessage::Response { response, callback }) => {
                return self.execute_canister_response(
                    canister,
                    response,
                    callback,
                    instruction_limits,
                    time,
                    network_topology,
                    round_limits,
                    resource_limits,
                    subnet_cycles_config,
                );
            }
            CanisterMessageOrTask::Message(CanisterMessage::Request(request)) => {
                let min_cycles = canister.system_state.minimum_incoming_canister_call_cycles;
                if request.payment < min_cycles && request.sender != canister.canister_id() {
                    let canister_id = canister.canister_id();
                    let payment = request.payment;
                    let originator = request.sender;
                    let originator_reply_callback = request.sender_reply_callback;
                    let deadline = request.deadline;
                    return ExecuteMessageResult::Finished {
                        canister,
                        response: ExecutionResponse::Request(Response {
                            originator,
                            respondent: canister_id,
                            originator_reply_callback,
                            refund: payment,
                            response_payload: Payload::Reject(RejectContext::new(
                                RejectCode::CanisterError,
                                format!(
                                    "Canister {} requires at least {} transferred cycles for incoming calls from a different canister, but the call only has {} cycles.",
                                    canister_id, min_cycles, payment,
                                ),
                            )),
                            deadline,
                        }),
                        instructions_used: NumInstructions::from(0),
                        heap_delta: NumBytes::from(0),
                        call_duration: None,
                    };
                }
                CanisterCall::Request(request)
            }
            CanisterMessageOrTask::Message(CanisterMessage::Ingress(ingress)) => {
                CanisterCall::Ingress(ingress)
            }
        };

        let method = replicated_call_method(&canister, req.method_name());

        // Fail early, without charging any execution cycles, if the call is
        // invalid (canister not running, non-existent or composite query method).
        // Invalid resumed aborted executions (`prepaid_execution_cycles` is
        // `Some`) will be handled by the regular execution path.
        if prepaid_execution_cycles.is_none()
            && let Err(user_error) = validate_replicated_call(&canister, &method)
        {
            return finish_call_with_error(
                user_error,
                canister,
                CanisterCallOrTask::Update(req),
                NumInstructions::from(0),
                time,
                self.own_subnet_type,
                &self.log,
            );
        }

        match &method {
            WasmMethod::Query(_) | WasmMethod::CompositeQuery(_) => {
                let instruction_limits = InstructionLimits::new(
                    max_instructions_per_query_message,
                    instruction_limits.slice(),
                );
                let execution_parameters = self.execution_parameters(
                    &canister,
                    instruction_limits,
                    ExecutionMode::Replicated,
                    // Effectively disable subnet memory resource reservation for queries.
                    ResourceSaturation::default(),
                );
                let result = execute_call_or_task(
                    canister,
                    CanisterCallOrTask::Query(req),
                    method,
                    prepaid_execution_cycles,
                    execution_parameters,
                    time,
                    round,
                    round_limits,
                    subnet_cycles_config,
                    &self.call_tree_metrics,
                    self.config.dirty_page_logging,
                    self.deallocator_thread.sender(),
                );
                if let ExecuteMessageResult::Finished {
                    canister: _,
                    response: ExecutionResponse::Request(_),
                    instructions_used: _,
                    heap_delta: _,
                    call_duration: Some(duration),
                } = &result
                {
                    self.metrics.call_durations.observe(duration.as_secs_f64());
                }
                result
            }
            WasmMethod::Update(_) => {
                let execution_parameters = self.execution_parameters(
                    &canister,
                    instruction_limits,
                    ExecutionMode::Replicated,
                    self.subnet_memory_saturation(
                        &round_limits.subnet_available_memory,
                        resource_limits,
                    ),
                );
                execute_call_or_task(
                    canister,
                    CanisterCallOrTask::Update(req),
                    method,
                    prepaid_execution_cycles,
                    execution_parameters,
                    time,
                    round,
                    round_limits,
                    subnet_cycles_config,
                    &self.call_tree_metrics,
                    self.config.dirty_page_logging,
                    self.deallocator_thread.sender(),
                )
            }
            WasmMethod::System(_) => {
                unreachable!("Unreachable based on the previous statement");
            }
        }
    }

    /// Executes a canister task of a given canister.
    fn execute_canister_task(
        &self,
        canister: CanisterState,
        task: CanisterTask,
        prepaid_execution_cycles: Option<CompoundCycles<Instructions>>,
        instruction_limits: InstructionLimits,
        round: RoundContext,
        round_limits: &mut RoundLimits,
        resource_limits: ResourceLimits,
        subnet_cycles_config: CyclesAccountManagerSubnetConfig,
    ) -> ExecuteMessageResult {
        let execution_parameters = self.execution_parameters(
            &canister,
            instruction_limits,
            ExecutionMode::Replicated,
            self.subnet_memory_saturation(&round_limits.subnet_available_memory, resource_limits),
        );
        execute_call_or_task(
            canister,
            CanisterCallOrTask::Task(task.clone()),
            WasmMethod::System(SystemMethod::from(task)),
            prepaid_execution_cycles,
            execution_parameters,
            round.time,
            round,
            round_limits,
            subnet_cycles_config,
            &self.call_tree_metrics,
            self.config.dirty_page_logging,
            self.deallocator_thread.sender(),
        )
    }

    /// Returns the subnet memory capacity.
    pub fn subnet_memory_capacity(&self, resource_limits: ResourceLimits) -> NumBytes {
        resource_limits.maximum_state_size_or(self.config.subnet_memory_capacity)
    }

    /// Builds execution parameters for the given canister with the given
    /// instruction limit and available subnet memory counter.
    fn execution_parameters(
        &self,
        canister: &CanisterState,
        instruction_limits: InstructionLimits,
        execution_mode: ExecutionMode,
        subnet_memory_saturation: ResourceSaturation,
    ) -> ExecutionParameters {
        ExecutionParameters {
            instruction_limits,
            wasm_memory_limit: canister.wasm_memory_limit(),
            memory_allocation: canister.memory_allocation(),
            canister_guaranteed_callback_quota: self.config.canister_guaranteed_callback_quota
                as u64,
            compute_allocation: canister.compute_allocation(),
            subnet_type: self.own_subnet_type,
            execution_mode,
            subnet_memory_saturation,
        }
    }

    fn create_canister(
        &self,
        origin: CanisterChangeOrigin,
        cycles: Cycles,
        settings: CanisterSettings,
        registry_settings: &RegistryExecutionSettings,
        state: &mut ReplicatedState,
        round_limits: &mut RoundLimits,
        resource_limits: ResourceLimits,
    ) -> ExecuteSubnetMessageResult {
        let (res, cycles) = self.canister_manager.create_canister(
            origin,
            cycles,
            settings,
            registry_settings.max_number_of_canisters,
            state,
            round_limits,
            self.subnet_memory_saturation(&round_limits.subnet_available_memory, resource_limits),
            &self.metrics.canister_creation_error,
        );
        ExecuteSubnetMessageResult::Finished {
            response: res.map(|new_canister_id| {
                (
                    CanisterIdRecord::from(new_canister_id).encode(),
                    Some(new_canister_id),
                )
            }),
            refund: cycles,
        }
    }

    fn update_settings(
        &self,
        timestamp_nanos: Time,
        origin: CanisterChangeOrigin,
        settings: CanisterSettings,
        canister_id: CanisterId,
        state: &mut ReplicatedState,
        msg: &mut CanisterCall,
        round_limits: &mut RoundLimits,
        current_round: ExecutionRound,
    ) -> ExecuteSubnetMessageResult {
        let subnet_cycles_config = state.get_own_subnet_cycles_config();
        let network_topology = Arc::clone(&state.metadata.network_topology);
        self.execute_mgmt_operation_on_canister(
            canister_id,
            |canister, _msg, round_limits, consumed_cycles| {
                self.canister_manager.update_settings(
                    timestamp_nanos,
                    origin,
                    settings,
                    canister,
                    round_limits,
                    consumed_cycles,
                    subnet_cycles_config,
                    &self.metrics,
                    &network_topology,
                )
            },
            state,
            msg,
            round_limits,
            current_round,
        )
    }

    fn uninstall_code(
        &self,
        origin: CanisterChangeOrigin,
        canister_id: CanisterId,
        state: &mut ReplicatedState,
        msg: &mut CanisterCall,
        round_limits: &mut RoundLimits,
        time: Time,
        current_round: ExecutionRound,
    ) -> ExecuteSubnetMessageResult {
        let network_topology = Arc::clone(&state.metadata.network_topology);
        self.execute_mgmt_operation_on_canister(
            canister_id,
            |canister, _msg, _round_limits, _consumed_cycles| {
                self.canister_manager
                    .uninstall_code(origin, canister, &network_topology, time)
            },
            state,
            msg,
            round_limits,
            current_round,
        )
    }

    fn start_canister(
        &self,
        canister_id: CanisterId,
        sender: PrincipalId,
        state: &mut ReplicatedState,
        msg: &mut CanisterCall,
        round_limits: &mut RoundLimits,
        current_round: ExecutionRound,
    ) -> ExecuteSubnetMessageResult {
        let network_topology = Arc::clone(&state.metadata.network_topology);
        self.execute_mgmt_operation_on_canister(
            canister_id,
            |canister, _msg, _round_limits, _consumed_cycles| {
                self.canister_manager
                    .start_canister(sender, canister, &network_topology)
            },
            state,
            msg,
            round_limits,
            current_round,
        )
    }

    fn deposit_cycles(
        &self,
        canister_id: CanisterId,
        msg: &mut CanisterCall,
        state: &mut ReplicatedState,
        current_round: ExecutionRound,
    ) -> ExecuteSubnetMessageResult {
        match state.canister_state_make_mut(&canister_id) {
            None => {
                let err = UserError::new(
                    ErrorCode::CanisterNotFound,
                    format!("Canister {} not found.", canister_id),
                );
                ExecuteSubnetMessageResult::Finished {
                    response: Err(err),
                    refund: msg.take_cycles(),
                }
            }

            Some(canister_state) => {
                let cycles = msg.take_cycles();
                let sender = *msg.sender();
                let response = self
                    .canister_manager
                    .deposit_cycles(canister_state, cycles, sender);
                self.process_canister_manager_result(Ok(response), state, msg, current_round)
            }
        }
    }

    fn get_canister_status(
        &self,
        sender: PrincipalId,
        canister_id: CanisterId,
        state: &ReplicatedState,
        ready_for_migration: bool,
    ) -> Result<Vec<u8>, UserError> {
        let canister = get_canister(canister_id, state)?;
        self.canister_manager
            .get_canister_status(
                sender,
                canister,
                state.get_own_subnet_cycles_config(),
                ready_for_migration,
                &state.metadata.network_topology,
            )
            .map(|status| status.encode())
            .map_err(|err| err.into())
    }

    fn get_canister_metrics(
        &self,
        sender: PrincipalId,
        canister_id: CanisterId,
        state: &ReplicatedState,
    ) -> Result<Vec<u8>, UserError> {
        let canister = get_canister(canister_id, state)?;
        self.canister_manager
            .get_canister_metrics(sender, canister, &state.metadata.network_topology)
            .map(|canister_metrics_result| canister_metrics_result.encode())
            .map_err(|err| err.into())
    }

    fn get_canister_info(
        &self,
        canister_id: CanisterId,
        num_requested_changes: Option<u64>,
        state: &ReplicatedState,
    ) -> Result<Vec<u8>, UserError> {
        let canister = get_canister(canister_id, state)?;
        Ok(canister_info(canister, num_requested_changes).encode())
    }

    fn get_canister_metadata(
        &self,
        sender: PrincipalId,
        canister_id: CanisterId,
        state: &ReplicatedState,
        name: &str,
    ) -> Result<Vec<u8>, UserError> {
        let canister = get_canister(canister_id, state)?;
        self.canister_manager
            .get_canister_metadata(sender, &state.metadata.network_topology, canister, name)
            .map(|res| res.encode())
            .map_err(|err| err.into())
    }

    fn stop_canister(
        &self,
        canister_id: CanisterId,
        msg: &mut CanisterCall,
        state: &mut ReplicatedState,
        round_limits: &mut RoundLimits,
        current_round: ExecutionRound,
    ) -> ExecuteSubnetMessageResult {
        let call_id = state
            .metadata
            .subnet_call_context_manager
            .push_stop_canister_call(StopCanisterCall {
                call: msg.clone(),
                effective_canister_id: canister_id,
                time: state.time(),
            });
        let network_topology = Arc::clone(&state.metadata.network_topology);
        let result = self.execute_mgmt_operation_on_canister(
            canister_id,
            |canister, msg, _round_limits, _consumed_cycles| {
                self.canister_manager
                    .stop_canister(msg, call_id, canister, &network_topology)
            },
            state,
            msg,
            round_limits,
            current_round,
        );
        if let ExecuteSubnetMessageResult::Finished {
            response: Err(_), ..
        } = &result
        {
            self.remove_stop_canister_call(state, canister_id, Some(call_id));
        }
        result
    }

    fn add_cycles(
        &self,
        sender: PrincipalId,
        canister_id: CanisterId,
        cycles: Option<u128>,
        state: &mut ReplicatedState,
        msg: &mut CanisterCall,
        provisional_whitelist: &ProvisionalWhitelist,
        round_limits: &mut RoundLimits,
        current_round: ExecutionRound,
    ) -> ExecuteSubnetMessageResult {
        self.execute_mgmt_operation_on_canister(
            canister_id,
            |canister, _msg, _round_limits, _consumed_cycles| {
                self.canister_manager
                    .add_cycles(sender, cycles, canister, provisional_whitelist)
            },
            state,
            msg,
            round_limits,
            current_round,
        )
    }

    fn upload_chunk(
        &self,
        sender: PrincipalId,
        state: &mut ReplicatedState,
        msg: &mut CanisterCall,
        args: UploadChunkArgs,
        round_limits: &mut RoundLimits,
        current_round: ExecutionRound,
    ) -> ExecuteSubnetMessageResult {
        let subnet_cycles_config = state.get_own_subnet_cycles_config();
        let canister_id = args.get_canister_id();
        let chunk = args.chunk;
        let network_topology = Arc::clone(&state.metadata.network_topology);
        self.execute_mgmt_operation_on_canister(
            canister_id,
            |canister, _msg, round_limits, consumed_cycles| {
                self.canister_manager.upload_chunk(
                    sender,
                    &network_topology,
                    canister,
                    chunk,
                    round_limits,
                    subnet_cycles_config,
                    consumed_cycles,
                )
            },
            state,
            msg,
            round_limits,
            current_round,
        )
    }

    fn clear_chunk_store(
        &self,
        sender: PrincipalId,
        state: &mut ReplicatedState,
        msg: &mut CanisterCall,
        args: ClearChunkStoreArgs,
        round_limits: &mut RoundLimits,
        current_round: ExecutionRound,
    ) -> ExecuteSubnetMessageResult {
        let canister_id = args.get_canister_id();
        let network_topology = Arc::clone(&state.metadata.network_topology);
        self.execute_mgmt_operation_on_canister(
            canister_id,
            |canister, _msg, _round_limits, _consumed_cycles| {
                self.canister_manager
                    .clear_chunk_store(sender, &network_topology, canister)
            },
            state,
            msg,
            round_limits,
            current_round,
        )
    }

    fn stored_chunks(
        &self,
        sender: PrincipalId,
        state: &ReplicatedState,
        args: StoredChunksArgs,
    ) -> Result<Vec<u8>, UserError> {
        let canister = get_canister(args.get_canister_id(), state)?;
        self.canister_manager
            .stored_chunks(sender, &state.metadata.network_topology, canister)
            .map(|reply| reply.encode())
            .map_err(|err| err.into())
    }

    /// Creates a new canister snapshot and inserts it into `ReplicatedState`.
    fn take_canister_snapshot(
        &self,
        origin: CanisterChangeOrigin,
        state: &mut ReplicatedState,
        msg: &mut CanisterCall,
        args: TakeCanisterSnapshotArgs,
        round_limits: &mut RoundLimits,
        current_round: ExecutionRound,
    ) -> ExecuteSubnetMessageResult {
        let canister_id = args.get_canister_id();
        let time = state.time();
        let replace_snapshot = args.replace_snapshot();
        let uninstall_code = args.uninstall_code().unwrap_or_default();
        let network_topology = Arc::clone(&state.metadata.network_topology);
        self.execute_mgmt_operation_on_canister(
            canister_id,
            |canister, _msg, _round_limits, _consumed_cycles| {
                self.canister_manager.take_canister_snapshot(
                    origin,
                    &network_topology,
                    canister,
                    replace_snapshot,
                    uninstall_code,
                    time,
                )
            },
            state,
            msg,
            round_limits,
            current_round,
        )
    }

    /// Loads a canister snapshot onto an existing canister.
    fn load_canister_snapshot(
        &self,
        sender: PrincipalId,
        state: &mut ReplicatedState,
        msg: &mut CanisterCall,
        args: LoadCanisterSnapshotArgs,
        round_limits: &mut RoundLimits,
        instruction_limits: InstructionLimits,
        origin: CanisterChangeOrigin,
        current_round: ExecutionRound,
    ) -> ExecuteSubnetMessageResult {
        // Check if the canister on which the snapshot is loaded exists.
        // We do this check at the very beginning for the sake of consistency
        // with other mgmt canister endpoints that check for the existence
        // of the "effective" canister ID at the very beginning.
        let canister_id = args.get_canister_id();
        if state.canister_state(&canister_id).is_none() {
            return ExecuteSubnetMessageResult::Finished {
                response: Err(UserError::new(
                    ErrorCode::CanisterNotFound,
                    format!("Canister {} not found.", canister_id),
                )),
                refund: msg.take_cycles(),
            };
        }

        // Get `Arc<CanisterState>` containing the snapshot to be loaded.
        // We do that before calling `execute_mgmt_operation_on_canister`
        // since that might be the same canister (and cloning the Arc upfront
        // ensures the snapshot canister reflects the pre-operation state).
        let snapshot_id = args.snapshot_id();
        let snapshot_canister_id = snapshot_id.get_canister_id();
        let snapshot_canister: Arc<CanisterState> =
            match state.canister_state_arc(&snapshot_canister_id) {
                Some(snapshot_canister) => snapshot_canister,
                None => {
                    let err = CanisterManagerError::CanisterSnapshotNotFound {
                        canister_id: snapshot_canister_id,
                        snapshot_id,
                    };
                    return ExecuteSubnetMessageResult::Finished {
                        response: Err(err.into()),
                        refund: msg.take_cycles(),
                    };
                }
            };

        let subnet_cycles_config = state.get_own_subnet_cycles_config();
        let time = state.time();
        let expected_compiled_wasms = Arc::clone(&state.metadata.expected_compiled_wasms);
        let network_topology = Arc::clone(&state.metadata.network_topology);
        let result = self.execute_mgmt_operation_on_canister(
            canister_id,
            |canister, _msg, round_limits, consumed_cycles| {
                self.canister_manager.load_canister_snapshot(
                    subnet_cycles_config,
                    sender,
                    &network_topology,
                    canister,
                    snapshot_canister,
                    snapshot_id,
                    expected_compiled_wasms,
                    round_limits,
                    instruction_limits,
                    origin,
                    time,
                    &self.metrics,
                    consumed_cycles,
                )
            },
            state,
            msg,
            round_limits,
            current_round,
        );
        // Loading a snapshot rolls back the canister's memory, so its code
        // cannot know the streams it had.
        if let ExecuteSubnetMessageResult::Finished {
            response: Ok(_), ..
        } = &result
        {
            http_streams::close_streams_of(&self.cycles_account_manager, state, canister_id);
        }
        result
    }

    /// Lists the snapshots belonging to the specified canister.
    fn list_canister_snapshot(
        &self,
        sender: PrincipalId,
        state: &mut ReplicatedState,
        args: ListCanisterSnapshotArgs,
    ) -> Result<Vec<u8>, UserError> {
        let canister = get_canister(args.get_canister_id(), state)?;

        self.canister_manager
            .list_canister_snapshot(sender, &state.metadata.network_topology, canister)
            .map(|result| Encode!(&result).unwrap())
    }

    /// Deletes the specified canister snapshot if it exists.
    fn delete_canister_snapshot(
        &self,
        sender: PrincipalId,
        state: &mut ReplicatedState,
        msg: &mut CanisterCall,
        args: DeleteCanisterSnapshotArgs,
        round_limits: &mut RoundLimits,
        current_round: ExecutionRound,
    ) -> ExecuteSubnetMessageResult {
        let canister_id = args.get_canister_id();
        let network_topology = Arc::clone(&state.metadata.network_topology);
        self.execute_mgmt_operation_on_canister(
            canister_id,
            |canister, _msg, _round_limits, _consumed_cycles| {
                self.canister_manager.delete_canister_snapshot(
                    sender,
                    &network_topology,
                    canister,
                    args.get_snapshot_id(),
                )
            },
            state,
            msg,
            round_limits,
            current_round,
        )
    }

    fn read_snapshot_data(
        &self,
        sender: PrincipalId,
        state: &mut ReplicatedState,
        msg: &mut CanisterCall,
        args: ReadCanisterSnapshotDataArgs,
        round_limits: &mut RoundLimits,
        current_round: ExecutionRound,
    ) -> ExecuteSubnetMessageResult {
        let canister_id = args.get_canister_id();
        let subnet_cycles_config = state.get_own_subnet_cycles_config();
        let network_topology = Arc::clone(&state.metadata.network_topology);
        self.execute_mgmt_operation_on_canister(
            canister_id,
            |canister, _msg, round_limits, consumed_cycles| {
                self.canister_manager.read_snapshot_data(
                    sender,
                    &network_topology,
                    canister,
                    args.get_snapshot_id(),
                    args.kind,
                    subnet_cycles_config,
                    round_limits,
                    consumed_cycles,
                )
            },
            state,
            msg,
            round_limits,
            current_round,
        )
    }

    fn rename_canister(
        &self,
        sender: PrincipalId,
        state: &mut ReplicatedState,
        round_limits: &mut RoundLimits,
        args: RenameCanisterArgs,
        origin: CanisterChangeOrigin,
    ) -> Result<Vec<u8>, UserError> {
        let old_id = args.get_canister_id();
        let new_id = args.rename_to.get_canister_id();
        let to_version = args.rename_to.version;
        let to_total_num_changes = args.rename_to.total_num_changes;
        let requested_by = args.requested_by();

        let resource_saturation = self.subnet_memory_saturation(
            &round_limits.subnet_available_memory,
            state.resource_limits(),
        );

        // Take canister out.
        let mut canister = match state.take_canister_state(&old_id) {
            None => {
                return Err(UserError::new(
                    ErrorCode::CanisterNotFound,
                    format!("Canister {old_id} not found."),
                ));
            }
            Some(canister) => canister,
        };

        let result = self
            .canister_manager
            .rename_canister(
                sender,
                Arc::make_mut(&mut canister),
                origin,
                old_id,
                new_id,
                to_version,
                to_total_num_changes,
                requested_by,
                state,
                round_limits,
                &resource_saturation,
            )
            .map(|()| EmptyBlob.encode())
            .map_err(|err| err.into());

        // Put canister back with the new id.
        state.put_canister_state(canister);
        result
    }

    fn read_canister_snapshot_metadata(
        &self,
        sender: PrincipalId,
        state: &ReplicatedState,
        args: ReadCanisterSnapshotMetadataArgs,
    ) -> Result<Vec<u8>, UserError> {
        let canister = get_canister(args.get_canister_id(), state)?;
        let snapshot_id = args.get_snapshot_id();
        self.canister_manager
            .read_snapshot_metadata(
                sender,
                snapshot_id,
                &state.metadata.network_topology,
                canister,
            )
            .map(|response| Encode!(&response).unwrap())
    }

    fn create_snapshot_from_metadata(
        &self,
        sender: PrincipalId,
        state: &mut ReplicatedState,
        msg: &mut CanisterCall,
        args: UploadCanisterSnapshotMetadataArgs,
        round_limits: &mut RoundLimits,
        current_round: ExecutionRound,
    ) -> ExecuteSubnetMessageResult {
        let canister_id = args.get_canister_id();
        let time = state.time();
        let subnet_cycles_config = state.get_own_subnet_cycles_config();
        let network_topology = Arc::clone(&state.metadata.network_topology);
        self.execute_mgmt_operation_on_canister(
            canister_id,
            |canister, _msg, round_limits, consumed_cycles| {
                self.canister_manager.create_snapshot_from_metadata(
                    sender,
                    &network_topology,
                    canister,
                    args,
                    time,
                    round_limits,
                    subnet_cycles_config,
                    consumed_cycles,
                )
            },
            state,
            msg,
            round_limits,
            current_round,
        )
    }

    fn write_snapshot_data(
        &self,
        sender: PrincipalId,
        state: &mut ReplicatedState,
        msg: &mut CanisterCall,
        args: UploadCanisterSnapshotDataArgs,
        round_limits: &mut RoundLimits,
        current_round: ExecutionRound,
    ) -> ExecuteSubnetMessageResult {
        let canister_id = args.get_canister_id();
        let subnet_cycles_config = state.get_own_subnet_cycles_config();
        let network_topology = Arc::clone(&state.metadata.network_topology);
        self.execute_mgmt_operation_on_canister(
            canister_id,
            |canister, _msg, round_limits, consumed_cycles| {
                self.canister_manager.write_snapshot_data(
                    sender,
                    &network_topology,
                    canister,
                    &args,
                    round_limits,
                    subnet_cycles_config,
                    consumed_cycles,
                )
            },
            state,
            msg,
            round_limits,
            current_round,
        )
    }

    fn node_metrics_history(
        &self,
        state: &ReplicatedState,
        args: NodeMetricsHistoryArgs,
    ) -> Result<Vec<u8>, UserError> {
        if args.subnet_id != self.own_subnet_id.get() {
            return Err(UserError::new(
                ErrorCode::CanisterRejectedMessage,
                format!(
                    "Provided target subnet ID {} does not match current subnet ID {}.",
                    args.subnet_id, self.own_subnet_id
                ),
            ));
        }

        let result = state
            .metadata
            .blockmaker_metrics_time_series
            .node_metrics_history(Time::from_nanos_since_unix_epoch(
                args.start_at_timestamp_nanos,
            ));
        Ok(Encode!(&result).unwrap())
    }

    fn subnet_info(
        &self,
        replica_version: &ReplicaVersion,
        registry_version: RegistryVersion,
        args: SubnetInfoArgs,
    ) -> Result<Vec<u8>, UserError> {
        if args.subnet_id != self.own_subnet_id.get() {
            return Err(UserError::new(
                ErrorCode::CanisterRejectedMessage,
                format!(
                    "Provided target subnet ID {} does not match current subnet ID {}.",
                    args.subnet_id, self.own_subnet_id
                ),
            ));
        }
        let res = SubnetInfoResponse {
            replica_version: replica_version.to_string(),
            registry_version: registry_version.get(),
        };
        Ok(Encode!(&res).unwrap())
    }

    /// Computes the response to the `subnet_metrics` management canister method.
    ///
    /// Charges no round instructions: every field comes from adding up a fixed
    /// number of already-aggregated `SubnetMetrics` fields, so there is no work
    /// here to price. See the `counts_toward_round_limit: false` grouping in
    /// `ic00_permissions.rs`.
    fn subnet_metrics(
        &self,
        state: &ReplicatedState,
        current_round: ExecutionRound,
        args: SubnetMetricsArgs,
    ) -> Result<Vec<u8>, UserError> {
        if args.subnet_id != self.own_subnet_id.get() {
            return Err(UserError::new(
                ErrorCode::CanisterRejectedMessage,
                format!(
                    "Provided target subnet ID {} does not match current subnet ID {}.",
                    args.subnet_id, self.own_subnet_id
                ),
            ));
        }
        let metrics = &state.metadata.subnet_metrics;
        // The same stored aggregate the certified state tree at
        // `/subnet/<subnet_id>/metrics` reads from certification version `V30` on,
        // so the two cannot drift. It is refreshed on every `commit_and_certify`
        // (`rs/state_manager/src/lib.rs`), so a call executing in round N reads the
        // end-of-round-(N-1) value -- the same one-round lag as `num_canisters`
        // below. Reading it rather than recomputing the total is also what keeps a
        // canister deleted earlier in this same round from being counted twice.
        let consumed_cycles_total = metrics.consumed_cycles_total_including_canisters_monotonic();
        let res = SubnetMetricsResponse {
            // The height of the block in whose execution this call is processed.
            // `ExecutionRound` is numerically the finalized consensus block
            // height; see `rs/messaging/src/state_machine.rs`.
            block_height: candid::Nat::from(current_round.get()),
            // `num_canisters`, `update_transactions_total` and
            // `million_round_instructions_total` are written at the *end* of a round
            // (`message_routing.rs`, `scheduler.rs`), so a call executing in round N
            // reports the end-of-round-(N-1) values. For the two with `read_state`
            // counterparts that same lag applies there at height N-1, so they agree;
            // it is nonetheless not literally "current".
            num_canisters: candid::Nat::from(metrics.num_canisters),
            // Read from the stored `SubnetMetrics` field rather than recomputed
            // live, so that the value agrees with the certified state tree. Note
            // that message routing only refreshes the stored field every 10
            // rounds by design (`rs/messaging/src/message_routing.rs`), so
            // recomputing it here would make `subnet_metrics` disagree with
            // `read_state` on 9 rounds out of 10.
            canister_state_bytes: candid::Nat::from(metrics.canister_state_bytes.get()),
            consumed_cycles_total: candid::Nat::from(consumed_cycles_total.get()),
            update_transactions_total: candid::Nat::from(metrics.update_transactions_total),
            million_round_instructions_total: candid::Nat::from(
                metrics.round_instructions_total.div_ceil(1_000_000),
            ),
        };
        Ok(Encode!(&res).unwrap())
    }

    // Executes an inter-canister response.
    //
    // Returns a tuple with the result, along with a flag indicating whether or
    // not to refund the remaining cycles to the canister.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_canister_response(
        &self,
        canister: CanisterState,
        response: Arc<Response>,
        callback: Arc<Callback>,
        instruction_limits: InstructionLimits,
        time: Time,
        network_topology: Arc<NetworkTopology>,
        round_limits: &mut RoundLimits,
        resource_limits: ResourceLimits,
        subnet_cycles_config: CyclesAccountManagerSubnetConfig,
    ) -> ExecuteMessageResult {
        let execution_parameters = self.execution_parameters(
            &canister,
            instruction_limits,
            ExecutionMode::Replicated,
            self.subnet_memory_saturation(&round_limits.subnet_available_memory, resource_limits),
        );

        let round_counters = RoundCounters {
            execution_refund_error: &self.metrics.execution_cycles_refund_error,
            state_changes_error: &self.metrics.state_changes_error,
            invalid_system_call_error: &self.metrics.invalid_system_call_error,
            charging_from_balance_error: &self.metrics.charging_from_balance_error,
            unexpected_response_error: &self.metrics.unexpected_response_error,
            response_cycles_refund_error: &self.metrics.response_cycles_refund_error,
            invalid_canister_state_error: &self.metrics.invalid_canister_state_error,
            ingress_with_cycles_error: &self.metrics.ingress_with_cycles_error,
        };

        let round = RoundContext {
            network_topology,
            hypervisor: &self.hypervisor,
            cycles_account_manager: &self.cycles_account_manager,
            counters: round_counters,
            log: &self.log,
            time,
            cost_schedule: subnet_cycles_config.cost_schedule,
        };
        execute_response(
            canister,
            response,
            callback,
            time,
            execution_parameters,
            round,
            round_limits,
            subnet_cycles_config,
            &self.call_tree_metrics,
            self.config.dirty_page_logging,
            self.deallocator_thread.sender(),
        )
    }

    /// Runs the ingress filter checks against the provided ingress message: that
    /// the subnet is accepting ingress messages at all; that the paying canister
    /// can cover the message's induction cost; and that the target canister
    /// accepts the message -- for messages addressed to the subnet by validating
    /// them against the management canister's ingress rules and the provisional
    /// whitelist, for all other messages by asking the canister itself (i.e. by
    /// executing its `canister_inspect_message` hook, if exported) and requiring
    /// that it is running.
    ///
    /// This is executed by the replica that received the message from the user,
    /// before the message enters the ingress pool: on `Ok(())` the message is
    /// admitted into the pool and gossiped to the rest of the subnet; on `Err(_)`
    /// it is immediately rejected with the returned error by this replica and
    /// never enters the pool.
    pub fn should_accept_ingress_message(
        &self,
        state: Arc<ReplicatedState>,
        provisional_whitelist: &ProvisionalWhitelist,
        ingress: &SignedIngress,
        execution_mode: ExecutionMode,
        metrics: &IngressFilterMetrics,
    ) -> Result<(), UserError> {
        // While the subnet is cooling down it accepts no ingress messages at all, so
        // that they don't make it into the ingress pool (and the user gets a
        // meaningful error). This is only an optimization: messages already in the
        // pool when the subnet starts cooling down are not affected. The same check
        // applied during payload building and validation (see
        // `IngressSelector::validate_ingress_payload()`) is what actually guarantees
        // that no such message ever makes it into a block.
        if state.metadata.is_cooling_down() {
            return Err(UserError::new(
                ErrorCode::SubnetCoolingDown,
                format!(
                    "Subnet {} is cooling down and does not accept ingress messages",
                    state.metadata.own_subnet_id
                ),
            ));
        }

        let canister = |canister_id: CanisterId| -> Result<&CanisterState, UserError> {
            match state.canister_state(&canister_id) {
                Some(canister) => Ok(canister),
                None => Err(UserError::new(
                    ErrorCode::CanisterNotFound,
                    format!("Canister {canister_id} not found"),
                )),
            }
        };
        let effective_canister_id = extract_effective_canister_id(ingress.content())
            .map_err(|err| err.into_user_error(ingress.content().method_name()))?;

        // A first-pass check on the canister's balance to prevent needless gossiping
        // if the canister's balance is too low. A more rigorous check happens later
        // in the ingress selector.
        {
            let subnet_cycles_config = state.get_own_subnet_cycles_config();
            let induction_cost = self.cycles_account_manager.ingress_induction_cost(
                ingress,
                effective_canister_id,
                subnet_cycles_config,
            );

            if let IngressInductionCost::Fee { payer, cost } = induction_cost {
                let paying_canister = canister(payer)?;
                let reveal_top_up = paying_canister
                    .controllers()
                    .contains(&ingress.sender().get());
                if let Err(err) = self
                    .cycles_account_manager
                    .can_withdraw_cycles_with_threshold(
                        &paying_canister.system_state,
                        cost,
                        paying_canister.memory_usage(),
                        paying_canister.message_memory_usage(),
                        paying_canister.system_state.reserved_balance(),
                        subnet_cycles_config,
                        reveal_top_up,
                    )
                {
                    return Err(UserError::new(
                        ErrorCode::CanisterOutOfCycles,
                        err.to_string(),
                    ));
                }
            }
        }

        if ingress.content().is_addressed_to_subnet() {
            return self.canister_manager.should_accept_ingress_message(
                state,
                provisional_whitelist,
                ingress.content(),
                effective_canister_id,
            );
        }

        let canister_state = canister(ingress.canister_id())?;

        // Reject calls that would fail anyway when executed (canister not running,
        // non-existent or composite query method) before running inspect message.
        let method = replicated_call_method(canister_state, &ingress.method_name());
        validate_replicated_call(canister_state, &method)?;

        // An inspect message is expected to finish quickly, so DTS is not
        // supported for it.
        let instruction_limits = InstructionLimits::new(
            self.config.max_instructions_for_message_acceptance_calls,
            self.config.max_instructions_for_message_acceptance_calls,
        );

        // Letting the canister grow arbitrarily when executing the
        // query is fine as we do not persist state modifications.
        let subnet_available_memory = full_subnet_memory_capacity(&self.config, &state);
        let execution_parameters = self.execution_parameters(
            canister_state,
            instruction_limits,
            execution_mode,
            // Effectively disable subnet memory resource reservation for queries.
            ResourceSaturation::default(),
        );

        inspect_message::execute_inspect_message(
            state.time(),
            canister_state.clone(),
            ingress.content(),
            execution_parameters,
            subnet_available_memory,
            &self.hypervisor,
            Arc::clone(&state.metadata.network_topology),
            &self.log,
            &self.metrics.state_changes_error,
            metrics,
            state.get_own_subnet_cycles_config(),
        )
        .1
    }

    // Output the response of a subnet message depending on its type.
    //
    // Canister requests are responded to by adding a response to the subnet's
    // output queue. Ingress requests are responded to by writing to ingress
    // history.
    fn output_subnet_response(
        &self,
        msg: CanisterCall,
        mut state: ReplicatedState,
        result: ExecuteSubnetMessageResult,
        current_round: ExecutionRound,
    ) -> (ReplicatedState, ExecuteSubnetMessageResultType) {
        match msg {
            CanisterCall::Request(req) => match result {
                ExecuteSubnetMessageResult::Processing => {
                    (state, ExecuteSubnetMessageResultType::Processing)
                }
                ExecuteSubnetMessageResult::Finished { response, refund } => {
                    let payload = match response {
                        Ok((payload, ..)) => Payload::Data(payload),
                        Err(err) => Payload::Reject(err.into()),
                    };

                    let subnet_id_as_canister_id = CanisterId::from(self.own_subnet_id);
                    let response = Response {
                        originator: req.sender,
                        respondent: subnet_id_as_canister_id,
                        originator_reply_callback: req.sender_reply_callback,
                        refund,
                        response_payload: payload,
                        deadline: req.deadline,
                    };

                    state.push_subnet_output_response(response.into());
                    (state, ExecuteSubnetMessageResultType::Finished)
                }
            },
            CanisterCall::Ingress(ingress) => match result {
                ExecuteSubnetMessageResult::Processing => {
                    let status = IngressStatus::Known {
                        receiver: ingress.receiver.get(),
                        user_id: ingress.source,
                        time: state.time(),
                        state: IngressState::Processing,
                    };
                    self.ingress_history_writer.set_status(
                        &mut state,
                        ingress.message_id.clone(),
                        status,
                        current_round,
                    );
                    (state, ExecuteSubnetMessageResultType::Processing)
                }
                ExecuteSubnetMessageResult::Finished { response, refund } => {
                    debug_assert!(refund.is_zero());
                    if !refund.is_zero() {
                        self.metrics.ingress_with_cycles_error.inc();
                        warn!(
                            self.log,
                            "[EXC-BUG] No funds can be included with an ingress message: user {}, canister_id {}, message_id {}.",
                            ingress.source,
                            ingress.receiver,
                            ingress.message_id
                        );
                    }
                    let status = match response {
                        Ok((payload, ..)) => IngressStatus::Known {
                            receiver: ingress.receiver.get(),
                            user_id: ingress.source,
                            time: state.time(),
                            state: IngressState::Completed(WasmResult::Reply(payload)),
                        },
                        Err(err) => IngressStatus::Known {
                            receiver: ingress.receiver.get(),
                            user_id: ingress.source,
                            time: state.time(),
                            state: IngressState::Failed(err),
                        },
                    };

                    self.ingress_history_writer.set_status(
                        &mut state,
                        ingress.message_id.clone(),
                        status,
                        current_round,
                    );
                    (state, ExecuteSubnetMessageResultType::Finished)
                }
            },
        }
    }

    // Rejects pending stop requests with an error indicating the request has been
    // cancelled.
    fn reject_stop_requests(
        &self,
        canister_id: CanisterId,
        stop_contexts: Vec<StopCanisterContext>,
        state: &mut ReplicatedState,
        current_round: ExecutionRound,
    ) {
        for stop_context in stop_contexts {
            match stop_context {
                StopCanisterContext::Ingress {
                    sender,
                    message_id,
                    call_id,
                } => {
                    let time = state.time();
                    // Rejecting a stop_canister request from a user.
                    self.remove_stop_canister_call(state, canister_id, call_id);
                    self.ingress_history_writer.set_status(
                        state,
                        message_id,
                        IngressStatus::Known {
                            receiver: IC_00.get(),
                            user_id: sender,
                            time,
                            state: IngressState::Failed(UserError::new(
                                ErrorCode::CanisterStoppingCancelled,
                                format!("Canister {canister_id}'s stop request was cancelled."),
                            )),
                        },
                        current_round,
                    );
                }
                StopCanisterContext::Canister {
                    sender,
                    reply_callback,
                    call_id,
                    cycles,
                    deadline,
                } => {
                    // Rejecting a stop_canister request from a canister.
                    let subnet_id_as_canister_id = CanisterId::from(self.own_subnet_id);
                    self.remove_stop_canister_call(state, canister_id, call_id);

                    let response = Response {
                        originator: sender,
                        respondent: subnet_id_as_canister_id,
                        originator_reply_callback: reply_callback,
                        refund: cycles,
                        response_payload: Payload::Reject(RejectContext::new(
                            RejectCode::CanisterError,
                            format!("Canister {canister_id}'s stop request cancelled"),
                        )),
                        deadline,
                    };
                    state.push_subnet_output_response(response.into());
                }
            }
        }
    }

    fn setup_initial_dkg(
        &self,
        payload: &[u8],
        request: &Request,
        state: &mut ReplicatedState,
        rng: &mut dyn Rng,
    ) -> Result<(), UserError> {
        match SetupInitialDKGArgs::decode(payload) {
            Err(err) => Err(err),
            Ok(settings) => match settings.get_set_of_node_ids() {
                Err(err) => Err(err),
                Ok(nodes_in_target_subnet) => {
                    let mut target_id = [0_u8; 32];
                    rng.fill_bytes(&mut target_id);

                    info!(
                        self.log,
                        "Assigned the target_id {:?} to the new DKG setup request for nodes {:?}",
                        target_id,
                        &nodes_in_target_subnet
                    );
                    state.metadata.subnet_call_context_manager.push_context(
                        SubnetCallContext::SetupInitialDKG(SetupInitialDkgContext {
                            request: request.clone(),
                            nodes_in_target_subnet,
                            target_id: NiDkgTargetId::new(target_id),
                            registry_version: settings.get_registry_version(),
                            time: state.time(),
                        }),
                    );
                    Ok(())
                }
            },
        }
    }

    fn get_threshold_public_key(
        &self,
        method: Ic00Method,
        subnet_public_key: &MasterPublicKey,
        caller: PrincipalId,
        derivation_path: Vec<Vec<u8>>,
    ) -> Result<PublicKey, UserError> {
        self.metrics
            .observe_derivation_path(method, &derivation_path);
        derive_threshold_public_key(
            subnet_public_key,
            ExtendedDerivationPath {
                caller,
                derivation_path,
            },
        )
        .map_err(|err| UserError::new(ErrorCode::CanisterRejectedMessage, format!("{err}")))
    }

    fn get_vetkd_public_key(
        &self,
        subnet_public_key: &MasterPublicKey,
        caller: PrincipalId,
        context: Vec<u8>,
    ) -> Result<Vec<u8>, UserError> {
        self.metrics
            .observe_vetkd_context(Ic00Method::VetKdPublicKey, context.len());
        if subnet_public_key.algorithm_id != ic_types::crypto::AlgorithmId::VetKD {
            return Err(UserError::new(
                ErrorCode::CanisterRejectedMessage,
                "Provided subnet master key is not for VetKD".to_string(),
            ));
        }

        let dpk = ic_vetkeys::MasterPublicKey::deserialize(&subnet_public_key.public_key).map_err(
            |err| {
                UserError::new(
                    ErrorCode::CanisterRejectedMessage,
                    format!("Invalid VetKD subnet key: {err:?}"),
                )
            },
        )?;

        Ok(dpk
            .derive_canister_key(caller.as_slice())
            .derive_sub_key(&context)
            .serialize())
    }

    fn vetkd_derive_key(
        &self,
        request: &Request,
        payload: &[u8],
        chain_key_data: &ChainKeyData,
        state: &mut ReplicatedState,
        registry_settings: &RegistryExecutionSettings,
        current_round: ExecutionRound,
    ) -> Result<(), UserError> {
        let args = VetKdDeriveKeyArgs::decode(payload)?;
        let key_id = NiDkgMasterPublicKeyId::VetKd(args.key_id.clone());
        let _master_public_key_exists = get_master_public_key(
            &chain_key_data.master_public_keys,
            self.own_subnet_id,
            &key_id.clone().into(),
        )?;
        let Some(ni_dkg_id) = chain_key_data.nidkg_ids.get(&key_id) else {
            warn!(
                self.log,
                "No NiDkgId delivered to answer vetkd request for key {}.", key_id
            );
            return Err(UserError::new(
                ErrorCode::CanisterRejectedMessage,
                format!(
                    "Subnet {} does not hold NiDkgTranscript for key {}.",
                    self.own_subnet_id, key_id
                ),
            ));
        };
        if !ic_vetkeys::is_valid_transport_public_key_encoding(&args.transport_public_key) {
            return Err(UserError::new(
                ErrorCode::CanisterRejectedMessage,
                "The provided transport public key is invalid.",
            ));
        }
        self.metrics
            .observe_vetkd_context(Ic00Method::VetKdDeriveKey, args.context.len());
        self.metrics
            .vetkd_derive_key_input_bytes
            .observe(args.input.len() as f64);
        self.sign_with_threshold(
            (*request).clone(),
            ThresholdArguments::VetKd(VetKdArguments {
                key_id: args.key_id,
                input: Arc::new(args.input),
                transport_public_key: args.transport_public_key.to_vec(),
                ni_dkg_id: ni_dkg_id.clone(),
                height: Height::new(current_round.get()),
            }),
            vec![args.context],
            registry_settings
                .chain_key_settings
                .get(&key_id.into())
                .map(|setting| setting.max_queue_size)
                .unwrap_or_default(),
            state,
        )
    }

    fn calculate_signature_fee(
        &self,
        args: &ThresholdArguments,
        subnet_cycles_config: CyclesAccountManagerSubnetConfig,
    ) -> ThresholdSignatureCycles {
        let cam = &self.cycles_account_manager;
        match args {
            ThresholdArguments::Ecdsa(_) => {
                ThresholdSignatureCycles::Ecdsa(cam.ecdsa_signature_fee(subnet_cycles_config))
            }
            ThresholdArguments::Schnorr(_) => {
                ThresholdSignatureCycles::Schnorr(cam.schnorr_signature_fee(subnet_cycles_config))
            }
            ThresholdArguments::VetKd(_) => {
                ThresholdSignatureCycles::VetKd(cam.vetkd_fee(subnet_cycles_config))
            }
        }
    }

    fn sign_with_threshold(
        &self,
        mut request: Request,
        args: ThresholdArguments,
        derivation_path: Vec<Vec<u8>>,
        max_queue_size_registry: u32,
        state: &mut ReplicatedState,
    ) -> Result<(), UserError> {
        if let ThresholdArguments::Schnorr(schnorr) = &args {
            let alg = schnorr.key_id.algorithm;
            match (alg, &schnorr.taproot_tree_root) {
                (SchnorrAlgorithm::Bip340Secp256k1, Some(aux)) => {
                    if !aux.is_empty() && aux.len() != 32 {
                        return Err(UserError::new(
                            ErrorCode::CanisterRejectedMessage,
                            format!("Invalid aux field for {alg}"),
                        ));
                    }
                }
                (_, None) => {}
                (_, Some(_)) => {
                    return Err(UserError::new(
                        ErrorCode::CanisterRejectedMessage,
                        format!("Schnorr algorithm {alg} does not support aux input"),
                    ));
                }
            }
        }

        // If the request isn't from the NNS, then we need to charge for it.
        let source_subnet = state.metadata.network_topology.route(request.sender.get());
        let nns_subnet_id = state.metadata.network_topology.nns_subnet_id;
        let signature_fee = if source_subnet != Some(nns_subnet_id) {
            let signature_fee =
                self.calculate_signature_fee(&args, state.get_own_subnet_cycles_config());
            let real_signature_fee = signature_fee.real();
            if request.payment < real_signature_fee {
                return Err(UserError::new(
                    ErrorCode::CanisterRejectedMessage,
                    format!(
                        "{} request sent with {} cycles, but {} cycles are required.",
                        request.method_name, request.payment, real_signature_fee
                    ),
                ));
            }
            Some(signature_fee)
        } else {
            None
        };

        let threshold_key = args.key_id();

        // Check if the key is enabled.
        if !state
            .metadata
            .network_topology
            .chain_key_enabled_subnets(&threshold_key)
            .contains(&state.metadata.own_subnet_id)
        {
            return Err(UserError::new(
                ErrorCode::CanisterRejectedMessage,
                format!(
                    "{} request failed: unknown or disabled threshold key {}.",
                    request.method_name, threshold_key
                ),
            ));
        }

        let dynamic_queue_size = get_dynamic_signature_queue_size(
            state.pre_signature_stashes(),
            max_queue_size_registry,
            &threshold_key,
        );

        // Check if the queue is full.
        if state
            .metadata
            .subnet_call_context_manager
            .sign_with_threshold_contexts_count(&threshold_key)
            >= dynamic_queue_size
        {
            return Err(UserError::new(
                ErrorCode::CanisterRejectedMessage,
                format!(
                    "{} request failed: request queue for key {} is full.",
                    request.method_name, threshold_key
                ),
            ));
        }

        if let Some(signature_fee) = signature_fee {
            request.payment -= signature_fee.real();
            let nominal_fee = signature_fee.nominal();
            let use_case = match args {
                ThresholdArguments::Ecdsa(_) => CyclesUseCase::ECDSAOutcalls,
                ThresholdArguments::Schnorr(_) => CyclesUseCase::SchnorrOutcalls,
                ThresholdArguments::VetKd(_) => CyclesUseCase::VetKd,
            };
            state
                .metadata
                .subnet_metrics
                .observe_consumed_cycles_with_use_case(use_case, nominal_fee);
        }

        state.metadata.subnet_call_context_manager.push_context(
            SubnetCallContext::SignWithThreshold(SignWithThresholdContext {
                request: Arc::new(request),
                args,
                derivation_path: Arc::new(derivation_path),
                batch_time: state.metadata.batch_time,
                nonce: None,
            }),
        );
        Ok(())
    }

    fn reshare_chain_key(
        &self,
        state: &mut ReplicatedState,
        rng: &mut dyn Rng,
        chain_key_data: &ChainKeyData,
        request: &Request,
    ) -> Result<(), UserError> {
        let args = ReshareChainKeyArgs::decode(request.method_payload())?;
        let _key = get_master_public_key(
            &chain_key_data.master_public_keys,
            self.own_subnet_id,
            &args.key_id,
        )?;

        let mut target_id = [0_u8; 32];
        rng.fill_bytes(&mut target_id);

        let nodes = args.get_set_of_nodes()?;
        let registry_version = args.get_registry_version();

        state.metadata.subnet_call_context_manager.push_context(
            SubnetCallContext::ReshareChainKey(ReshareChainKeyContext {
                request: request.clone(),
                key_id: args.key_id,
                nodes,
                registry_version,
                time: state.time(),
                target_id: NiDkgTargetId::new(target_id),
            }),
        );
        Ok(())
    }

    /// A helper function to make error handling more compact using `?`.
    fn decode_input_and_take_canister(
        msg: &CanisterCall,
        state: &mut ReplicatedState,
        config: &ExecutionConfig,
    ) -> Result<(InstallCodeContext, Arc<CanisterState>), UserError> {
        let payload = msg.method_payload();
        let method = Ic00Method::from_str(msg.method_name()).map_err(|_| {
            UserError::new(
                ErrorCode::CanisterMethodNotFound,
                format!("Management canister has no method '{}'", msg.method_name()),
            )
        })?;
        let install_context = match method {
            Ic00Method::InstallCode => {
                let args = InstallCodeArgsV2::decode(payload)?;
                InstallCodeContext::try_from((
                    msg.canister_change_origin(args.get_sender_canister_version()),
                    args,
                ))?
            }
            Ic00Method::InstallChunkedCode => {
                let args = InstallChunkedCodeArgs::decode(payload)?;
                let max_chunks = config.embedders_config.wasm_max_size.get() / CHUNK_SIZE;
                if args.chunk_hashes_list.get().len() as u64 > max_chunks {
                    return Err(UserError::new(
                        ErrorCode::CanisterContractViolation,
                        format!(
                            "InstallChunkedCode Error: chunk_hashes_list length {} exceeds the maximum of {} chunks",
                            args.chunk_hashes_list.get().len(),
                            max_chunks,
                        ),
                    ));
                }
                let origin = msg.canister_change_origin(args.get_sender_canister_version());

                let store_canister_id = args
                    .store_canister_id()
                    .unwrap_or(args.target_canister_id());

                let store_canister = &state
                        .canister_state(&store_canister_id)
                        .ok_or_else(|| {
                            UserError::new(
                                ErrorCode::CanisterNotFound,
                                format!("InstallChunkedCode Error: Store canister {} was not found on subnet {} of target canister {}", store_canister_id, state.metadata.own_subnet_id, args.target_canister_id()),
                            )
                        })?;
                validate_sender_on_subnet(
                    &origin.origin(),
                    CanisterAccess::InstallChunkedCodeStore {
                        target_canister_id: args.target_canister_id(),
                    },
                    store_canister,
                    &state.metadata.network_topology,
                    state.metadata.own_subnet_id,
                )?;
                InstallCodeContext::chunked_install(
                    origin,
                    args,
                    &store_canister.system_state.wasm_chunk_store,
                )?
            }
            other => {
                return Err(UserError::new(
                    ErrorCode::UnknownManagementMessage,
                    format!("Expected an install code message, but found {other}"),
                ));
            }
        };

        let canister = state
            .take_canister_state(&install_context.canister_id)
            .ok_or(CanisterManagerError::CanisterNotFound(
                install_context.canister_id,
            ))?;
        Ok((install_context, canister))
    }

    /// Starts execution of the given `install_code` subnet message.
    /// With deterministic time slicing, the execution may be paused if it
    /// exceeds the given slice limit.
    ///
    /// Precondition:
    /// - The given message is an `install_code` message.
    /// - The canister does not have any paused execution in its task queue.
    /// - A call id will be present for an install code message to ensure that
    ///   potentially long-running messages are exposed to the subnet.
    ///   During a subnet split, the original subnet knows which
    ///   aborted install code message must be rejected if the targeted
    ///   canister has been moved to another subnet.
    ///
    /// Postcondition:
    /// - If the execution is finished, then it outputs the subnet response.
    /// - Otherwise, a new paused `install_code` execution is registered and
    ///   added to the task queue of the canister.
    pub fn execute_install_code(
        &self,
        mut msg: CanisterCall,
        call_id: Option<InstallCodeCallId>,
        prepaid_execution_cycles: Option<CompoundCycles<Instructions>>,
        dts_status: DtsInstallCodeStatus,
        mut state: ReplicatedState,
        instruction_limits: InstructionLimits,
        round_limits: &mut RoundLimits,
        current_round: ExecutionRound,
    ) -> (ReplicatedState, ExecuteSubnetMessageResultType) {
        // Start logging execution time for `install_code`.
        let since = Instant::now();

        let (install_context, old_canister) =
            match Self::decode_input_and_take_canister(&msg, &mut state, &self.config) {
                Ok(result) => result,
                Err(err) => {
                    // If we already have a call ID, then we are re-executing an aborted
                    // install that now failed: drop its call and refund its prepayment.
                    if let Some(call_id) = call_id {
                        let call = state
                            .metadata
                            .subnet_call_context_manager
                            .remove_install_code_call(call_id);
                        if let Some(call) = call
                            && let Some(prepaid_execution_cycles) = prepaid_execution_cycles
                            && let Some(canister) =
                                state.canister_state_make_mut(&call.effective_canister_id)
                        {
                            canister
                                .system_state
                                .refund_cycles(prepaid_execution_cycles, prepaid_execution_cycles);
                        }
                    }
                    let refund = msg.take_cycles();
                    return self.finish_subnet_message_execution(
                        state,
                        msg,
                        ExecuteSubnetMessageResult::Finished {
                            response: Err(err),
                            refund,
                        },
                        since,
                        current_round,
                    );
                }
            };

        let call_id = match call_id {
            None => {
                // Call ID is not provided only if the current
                // DTS execution of install_code is the first execution.
                debug_assert_eq!(
                    dts_status,
                    DtsInstallCodeStatus::StartingFirstExecution,
                    "Dts status mismatch: expected StartingFirstExecution, got {dts_status}"
                );
                // Keep track of all existing long running install code messages.
                // During a subnet split, the requests are rejected if the target canister moved to a new subnet.
                state
                    .metadata
                    .subnet_call_context_manager
                    .push_install_code_call(InstallCodeCall {
                        call: msg.clone(),
                        time: state.time(),
                        effective_canister_id: install_context.canister_id,
                    })
            }
            Some(call_id) => call_id,
        };

        // Check the precondition.
        if old_canister.has_long_execution_or_install_code() {
            panic!(
                "Attempt to start a new `install_code` execution while the previous execution is still in progress."
            );
        }

        let canister_id = old_canister.canister_id();
        let new_wasm_hash = (&install_context.wasm_source).into();
        let compilation_cost_handling = if state
            .metadata
            .expected_compiled_wasms
            .contains(&new_wasm_hash)
        {
            CompilationCostHandling::CountReducedAmount
        } else {
            CompilationCostHandling::CountFullAmount
        };
        info!(
            self.log,
            "Start executing install_code message on canister {:?}", canister_id,
        );

        let execution_parameters = self.execution_parameters(
            &old_canister,
            instruction_limits,
            ExecutionMode::Replicated,
            self.subnet_memory_saturation(
                &round_limits.subnet_available_memory,
                state.resource_limits(),
            ),
        );
        let round_counters = RoundCounters {
            execution_refund_error: &self.metrics.execution_cycles_refund_error,
            state_changes_error: &self.metrics.state_changes_error,
            invalid_system_call_error: &self.metrics.invalid_system_call_error,
            charging_from_balance_error: &self.metrics.charging_from_balance_error,
            unexpected_response_error: &self.metrics.unexpected_response_error,
            response_cycles_refund_error: &self.metrics.response_cycles_refund_error,
            invalid_canister_state_error: &self.metrics.invalid_canister_state_error,
            ingress_with_cycles_error: &self.metrics.ingress_with_cycles_error,
        };

        let old_canister = Arc::unwrap_or_clone(old_canister);
        let dts_result = self.canister_manager.install_code_dts(
            install_context,
            msg,
            call_id,
            prepaid_execution_cycles,
            old_canister,
            state.time(),
            Arc::clone(&state.metadata.network_topology),
            execution_parameters,
            round_limits,
            compilation_cost_handling,
            round_counters,
            state.get_own_subnet_cycles_config(),
            self.config.dirty_page_logging,
        );
        self.process_install_code_result(state, dts_result, dts_status, since, current_round)
    }

    /// Processes the result of install code message that was executed using
    /// deterministic time slicing:
    /// - If the execution is finished, then it outputs the subnet response.
    /// - If the execution is paused, then it enqueues it to the task queue of
    ///   the canister.
    ///
    /// In both cases, the functions gets the canister from the result and adds
    /// it to the replicated state.
    fn process_install_code_result(
        &self,
        mut state: ReplicatedState,
        dts_result: DtsInstallCodeResult,
        dts_status: DtsInstallCodeStatus,
        since: Instant,
        current_round: ExecutionRound,
    ) -> (ReplicatedState, ExecuteSubnetMessageResultType) {
        let execution_duration = since.elapsed().as_secs_f64();
        match dts_result {
            DtsInstallCodeResult::Finished {
                canister,
                mut message,
                call_id,
                instructions_used,
                result,
            } => {
                let canister_id = canister.canister_id();
                let result = match result {
                    Ok(result) => {
                        state.metadata.heap_delta_estimate += result.heap_delta;
                        if let Some(new_wasm_hash) = result.new_wasm_hash {
                            let expected_compiled_wasms =
                                Arc::make_mut(&mut state.metadata.expected_compiled_wasms);
                            expected_compiled_wasms.insert(WasmHash::from(new_wasm_hash));
                        }
                        info!(
                            self.log,
                            "Finished executing install_code message on canister {} after {:?}, old wasm hash {:?}, new wasm hash {:?}, instructions consumed: {}",
                            canister_id,
                            execution_duration,
                            result.old_wasm_hash,
                            result.new_wasm_hash,
                            instructions_used.display()
                        );

                        Ok((EmptyBlob.encode(), Some(canister_id)))
                    }
                    Err(err) => {
                        info!(
                            self.log,
                            "Finished executing install_code message on canister {} after {:?} with error: {:?}, instructions consumed {}",
                            canister_id,
                            execution_duration,
                            err,
                            instructions_used.display()
                        );
                        Err(err.into())
                    }
                };
                // An install or reinstall replaces the canister's memory, so its
                // code cannot know the streams it had.
                let memory_replaced = result.is_ok()
                    && canister
                        .system_state
                        .get_canister_history()
                        .get_changes(1)
                        .any(|change| {
                            matches!(
                                change.details(),
                                CanisterChangeDetails::CanisterCodeDeployment(deployment)
                                    if deployment.mode() != CanisterInstallMode::Upgrade
                            )
                        });
                state.put_canister_state(canister);
                if memory_replaced {
                    http_streams::close_streams_of(
                        &self.cycles_account_manager,
                        &mut state,
                        canister_id,
                    );
                }
                let refund = message.take_cycles();
                // The message can be removed because a response was produced.
                let install_code_call = state
                    .metadata
                    .subnet_call_context_manager
                    .remove_install_code_call(call_id);
                if install_code_call.is_none() {
                    self.metrics
                        .observe_call_id_without_install_code_call_error_counter(
                            &self.log,
                            call_id,
                            canister_id,
                        );
                }
                self.finish_subnet_message_execution(
                    state,
                    message,
                    ExecuteSubnetMessageResult::Finished {
                        response: result,
                        refund,
                    },
                    since,
                    current_round,
                )
            }
            DtsInstallCodeResult::Paused {
                mut canister,
                paused_execution,
                ingress_status,
            } => {
                let id = self.register_paused_install_code(paused_execution);
                canister
                    .system_state
                    .task_queue
                    .enqueue(ExecutionTask::PausedInstallCode(id));

                match (dts_status, ingress_status) {
                    (DtsInstallCodeStatus::StartingFirstExecution, Some((message_id, status))) => {
                        self.ingress_history_writer.set_status(
                            &mut state,
                            message_id,
                            status,
                            current_round,
                        );
                    }
                    (DtsInstallCodeStatus::StartingFirstExecution, None) => {
                        // The original message is not an ingress message.
                    }
                    (DtsInstallCodeStatus::ResumingPausedOrAbortedExecution, _) => {
                        // Resuming a previously aborted execution does not
                        // update the ingress status.
                    }
                };

                state.put_canister_state(canister);
                (state, ExecuteSubnetMessageResultType::Paused)
            }
        }
    }

    /// Resumes a previously paused or aborted `install_code`.
    ///
    /// Precondition:
    /// - The first task in the task queue is paused or aborted `install_code`.
    ///
    /// Postcondition:
    /// - If the execution is finished, then it outputs the subnet response.
    /// - Otherwise, a new paused `install_code` execution is registered and
    ///   added to the task queue of the canister.
    pub fn resume_install_code(
        &self,
        mut state: ReplicatedState,
        canister_id: &CanisterId,
        instruction_limits: InstructionLimits,
        round_limits: &mut RoundLimits,
        current_round: ExecutionRound,
    ) -> (ReplicatedState, ExecuteSubnetMessageResultType) {
        let task = state
            .canister_state_make_mut(canister_id)
            .unwrap()
            .system_state
            .task_queue
            .pop_front()
            .unwrap();
        match task {
            ExecutionTask::Heartbeat
            | ExecutionTask::GlobalTimer
            | ExecutionTask::OnLowWasmMemory
            | ExecutionTask::PausedExecution { .. }
            | ExecutionTask::AbortedExecution { .. } => {
                panic!("Unexpected task {task:?} in `resume_install_code` (broken precondition).");
            }
            ExecutionTask::PausedInstallCode(id) => {
                let since = Instant::now();
                let paused = self.take_paused_install_code(id).unwrap();
                let canister = state.take_canister_state(canister_id).unwrap();
                let canister = Arc::unwrap_or_clone(canister);
                let round_counters = RoundCounters {
                    execution_refund_error: &self.metrics.execution_cycles_refund_error,
                    state_changes_error: &self.metrics.state_changes_error,
                    invalid_system_call_error: &self.metrics.invalid_system_call_error,
                    charging_from_balance_error: &self.metrics.charging_from_balance_error,
                    unexpected_response_error: &self.metrics.unexpected_response_error,
                    response_cycles_refund_error: &self.metrics.response_cycles_refund_error,
                    invalid_canister_state_error: &self.metrics.invalid_canister_state_error,
                    ingress_with_cycles_error: &self.metrics.ingress_with_cycles_error,
                };
                let round = RoundContext {
                    network_topology: Arc::clone(&state.metadata.network_topology),
                    hypervisor: &self.hypervisor,
                    cycles_account_manager: &self.cycles_account_manager,
                    counters: round_counters,
                    log: &self.log,
                    time: state.metadata.time(),
                    cost_schedule: state.get_own_cost_schedule(),
                };
                let subnet_memory_saturation = self.subnet_memory_saturation(
                    &round_limits.subnet_available_memory,
                    state.resource_limits(),
                );
                let dts_result =
                    paused.resume(canister, round, round_limits, subnet_memory_saturation);
                let dts_status = DtsInstallCodeStatus::ResumingPausedOrAbortedExecution;
                self.process_install_code_result(
                    state,
                    dts_result,
                    dts_status,
                    since,
                    current_round,
                )
            }
            ExecutionTask::AbortedInstallCode {
                message,
                call_id,
                prepaid_execution_cycles,
            } => self.execute_install_code(
                message,
                Some(call_id),
                Some(prepaid_execution_cycles),
                DtsInstallCodeStatus::ResumingPausedOrAbortedExecution,
                state,
                instruction_limits,
                round_limits,
                current_round,
            ),
        }
    }

    /// Returns the paused execution by its id.
    fn take_paused_execution(&self, id: PausedExecutionId) -> Option<Box<dyn PausedExecution>> {
        let mut guard = self.paused_execution_registry.lock().unwrap();
        guard.paused_execution.remove(&id)
    }

    /// Returns the paused `install_code` execution by its id.
    fn take_paused_install_code(
        &self,
        id: PausedExecutionId,
    ) -> Option<Box<dyn PausedInstallCodeExecution>> {
        let mut guard = self.paused_execution_registry.lock().unwrap();
        guard.paused_install_code.remove(&id)
    }

    fn abort_paused_execution_and_return_task(
        &self,
        paused_task: &ExecutionTask,
        log: &ReplicaLogger,
    ) -> ExecutionTask {
        match *paused_task {
            ExecutionTask::PausedExecution { id, .. } => {
                let paused = self.take_paused_execution(id).unwrap();
                let (input, prepaid_execution_cycles) = paused.abort(log);

                ExecutionTask::AbortedExecution {
                    input,
                    prepaid_execution_cycles,
                }
            }
            ExecutionTask::PausedInstallCode(id) => {
                let paused = self.take_paused_install_code(id).unwrap();
                let (message, call_id, prepaid_execution_cycles) = paused.abort(log);

                ExecutionTask::AbortedInstallCode {
                    message,
                    call_id,
                    prepaid_execution_cycles,
                }
            }
            ExecutionTask::AbortedExecution { .. }
            | ExecutionTask::AbortedInstallCode { .. }
            | ExecutionTask::Heartbeat
            | ExecutionTask::GlobalTimer
            | ExecutionTask::OnLowWasmMemory => {
                unreachable!(
                    "Function abort_paused_execution_and_return_task is only called after
                    the paused task is returned from TaskQueue, hence no task other than PausedExecution
                    and PausedInstallCode should appear in paused_task except if there is a bug."
                )
            }
        }
    }

    /// Registers the given paused execution and returns its id.
    fn register_paused_execution(&self, paused: Box<dyn PausedExecution>) -> PausedExecutionId {
        let mut guard = self.paused_execution_registry.lock().unwrap();
        let id = PausedExecutionId(guard.next_id);
        guard.next_id += 1;
        guard.paused_execution.insert(id, paused);
        id
    }

    /// Registers the given paused `install_code` execution and returns its id.
    fn register_paused_install_code(
        &self,
        paused: Box<dyn PausedInstallCodeExecution>,
    ) -> PausedExecutionId {
        let mut guard = self.paused_execution_registry.lock().unwrap();
        let id = PausedExecutionId(guard.next_id);
        guard.next_id += 1;
        guard.paused_install_code.insert(id, paused);
        id
    }

    /// Aborts the paused execution, if any, of the given canister.
    ///
    /// Returns true if a paused execution was aborted, false otherwise.
    pub(crate) fn abort_canister(
        &self,
        canister: &mut Arc<CanisterState>,
        log: &ReplicaLogger,
        cost_schedule: CanisterCyclesCostSchedule,
    ) -> bool {
        let mut aborted = false;
        if let Some(paused_task) = canister.system_state.task_queue.get_paused_task() {
            self.metrics.executions_aborted.inc();
            // TODO: EXC-1730 if `PausedExecutionRegistry` becomes local we can abort
            // paused execution on the canister without requesting ID from TaskQueue.
            let aborted_task = self.abort_paused_execution_and_return_task(paused_task, log);
            Arc::make_mut(canister)
                .system_state
                .task_queue
                .replace_paused_with_aborted_task(aborted_task);
            aborted = true;
        }

        if canister.system_state.ingress_induction_cycles_debit() > Cycles::zero() {
            let canister_id = canister.canister_id();
            Arc::make_mut(canister)
                .system_state
                .apply_ingress_induction_cycles_debit(
                    canister_id,
                    cost_schedule,
                    true, // strict
                    log,
                    &self.metrics.charging_from_balance_error,
                );
        }

        aborted
    }

    /// Aborts all paused executions known to the execution environment. This
    /// function is useful in the case when the replica abandons the old
    /// replicated state that has paused execution when it syncs to a more
    /// recent replicated state.
    pub fn abandon_paused_executions(&self) {
        let mut guard = self.paused_execution_registry.lock().unwrap();
        let paused_execution = std::mem::take(&mut guard.paused_execution);
        for p in paused_execution.into_values() {
            p.abort(&self.log);
        }
        let paused_install_code = std::mem::take(&mut guard.paused_install_code);
        for p in paused_install_code.into_values() {
            p.abort(&self.log);
        }
    }

    /// Testing only: Returns the size of the paused execution registry.
    #[doc(hidden)]
    pub fn paused_execution_registry_sizes(&self) -> (usize, usize) {
        let guard = self.paused_execution_registry.lock().unwrap();
        (
            guard.paused_execution.len(),
            guard.paused_install_code.len(),
        )
    }

    /// If the given result corresponds to a finished execution, then it processes
    /// the response and return the ingress status (if any). Otherwise, it registers
    /// the paused execution and adds it to the task queue.
    pub fn process_result(
        &self,
        result: ExecuteMessageResult,
    ) -> (
        CanisterState,
        Option<NumInstructions>,
        NumBytes,
        Option<(MessageId, IngressStatus)>,
    ) {
        match result {
            ExecuteMessageResult::Finished {
                mut canister,
                response,
                instructions_used,
                heap_delta,
                call_duration,
            } => {
                let ingress_status = match response {
                    ExecutionResponse::Ingress(ingress_status) => Some(ingress_status),
                    ExecutionResponse::Request(response) => {
                        debug_assert_eq!(
                            response.respondent,
                            canister.canister_id(),
                            "Respondent mismatch"
                        );
                        canister.push_output_response(response.into());
                        None
                    }
                    ExecutionResponse::Empty => None,
                };
                if let Some(duration) = call_duration {
                    self.metrics.call_durations.observe(duration.as_secs_f64());
                }

                (
                    canister,
                    Some(instructions_used),
                    heap_delta,
                    ingress_status,
                )
            }
            ExecuteMessageResult::Paused {
                mut canister,
                paused_execution,
                ingress_status,
            } => {
                let input = paused_execution.input();
                let id = self.register_paused_execution(paused_execution);
                canister
                    .system_state
                    .task_queue
                    .enqueue(ExecutionTask::PausedExecution { id, input });
                (canister, None, NumBytes::from(0), ingress_status)
            }
        }
    }

    /// Helper function to respond to a stop request based on the provided `StopCanisterReply`.
    fn reply_to_stop_context(
        &self,
        stop_context: &StopCanisterContext,
        state: &mut ReplicatedState,
        canister_id: CanisterId,
        time: Time,
        reply: StopCanisterReply,
        current_round: ExecutionRound,
    ) {
        let call_id = stop_context.call_id();
        self.remove_stop_canister_call(state, canister_id, *call_id);

        match stop_context {
            StopCanisterContext::Ingress {
                sender, message_id, ..
            } => {
                // Responding to stop_canister request from a user.
                let ingress_state = match reply {
                    StopCanisterReply::Completed => {
                        IngressState::Completed(WasmResult::Reply(EmptyBlob.encode()))
                    }
                    StopCanisterReply::Timeout => IngressState::Failed(UserError::new(
                        ErrorCode::StopCanisterRequestTimeout,
                        "Stop canister request timed out".to_string(),
                    )),
                };
                self.ingress_history_writer.set_status(
                    state,
                    message_id.clone(),
                    IngressStatus::Known {
                        receiver: IC_00.get(),
                        user_id: *sender,
                        time,
                        state: ingress_state,
                    },
                    current_round,
                );
            }
            StopCanisterContext::Canister {
                sender,
                reply_callback,
                cycles,
                deadline,
                ..
            } => {
                // Responding to stop_canister request from a canister.
                let subnet_id_as_canister_id = CanisterId::from(self.own_subnet_id);
                let response_payload = match reply {
                    StopCanisterReply::Completed => Payload::Data(EmptyBlob.encode()),
                    StopCanisterReply::Timeout => Payload::Reject(RejectContext::new(
                        RejectCode::SysTransient,
                        "Stop canister request timed out",
                    )),
                };
                let response = ic_types::messages::Response {
                    originator: *sender,
                    respondent: subnet_id_as_canister_id,
                    originator_reply_callback: *reply_callback,
                    refund: *cycles,
                    response_payload,
                    deadline: *deadline,
                };
                state.push_subnet_output_response(response.into());
            }
        }
    }

    /// Helper function to remove stop canister calls
    /// from SubnetCallContextManager based on provided call id.
    fn remove_stop_canister_call(
        &self,
        state: &mut ReplicatedState,
        canister_id: CanisterId,
        call_id: Option<StopCanisterCallId>,
    ) {
        if let Some(call_id) = call_id {
            let stop_canister_call = state
                .metadata
                .subnet_call_context_manager
                .remove_stop_canister_call(call_id);

            match stop_canister_call {
                Some(stop_canister_call) => {
                    let call = stop_canister_call.call;
                    let time_elapsed = state
                        .time()
                        .saturating_duration_since(stop_canister_call.time);
                    if let CanisterCall::Request(request) = call {
                        self.metrics.observe_subnet_message(
                            &request.method_name,
                            time_elapsed.as_secs_f64(),
                            &Ok(()),
                        );
                    }
                }
                None => info!(
                    self.log,
                    "Could not remove stop_canister call for call ID {} and canister {}",
                    call_id,
                    canister_id,
                ),
            }
        }
    }

    /// Checks for stopping canisters and performs the following:
    ///   1. If there are stop contexts that have timed out, respond to them.
    ///   2. If any stopping canisters are ready to stop, transition them to
    ///      be fully stopped and reply to the corresponding stop contexts.
    ///
    /// Responses to the pending stop messages are written to ingress history
    /// or returned to the calling canisters respectively.
    pub fn process_stopping_canisters(
        &self,
        mut state: ReplicatedState,
        current_round: ExecutionRound,
    ) -> ReplicatedState {
        let mut canister_states = state.take_canister_states();
        let time = state.time();

        for canister in canister_states.hot_values_mut() {
            match canister.system_state.get_status() {
                CanisterStatus::Running { .. } | CanisterStatus::Stopped => continue,
                CanisterStatus::Stopping { .. } => {}
            }
            // TODO(DSM-102): Only `make_mut()` if the canister needs to be mutated.
            let canister = Arc::make_mut(canister);
            let (stopped, stop_contexts) =
                canister.system_state.try_stop_canister(|stop_context| {
                    match stop_context.call_id() {
                        Some(call_id) => {
                            let sc_time = state
                                .metadata
                                .subnet_call_context_manager
                                .get_time_for_stop_canister_call(call_id);
                            match sc_time {
                                Some(t) => time >= t + self.config.stop_canister_timeout_duration,
                                // Should never hit this case unless there's a
                                // bug but handle it for robustness.
                                None => false,
                            }
                        }
                        // Only happens for old stop requests that existed before
                        // call ids were added. There is no recorded time to
                        // expire such a request against, but call ids predate
                        // any replica version still in use, so these requests
                        // are all long past the timeout: expire them
                        // unconditionally. Otherwise they could never be timed
                        // out at all.
                        // TODO(EXC-1466): Remove along with the optional call id.
                        None => true,
                    }
                });
            if stopped {
                canister.system_state.bump_canister_version();
            }
            for stop_context in stop_contexts.iter() {
                self.reply_to_stop_context(
                    stop_context,
                    &mut state,
                    canister.canister_id(),
                    time,
                    if stopped {
                        StopCanisterReply::Completed
                    } else {
                        StopCanisterReply::Timeout
                    },
                    current_round,
                );
            }
        }
        state.put_canister_states(canister_states);
        state
    }

    /// Whether HTTP streams are turned on: the feature flag is enabled, and so
    /// are HTTP outcalls on this subnet.
    fn http_streams_enabled(&self, state: &ReplicatedState) -> bool {
        self.config.http_streams == FlagStatus::Enabled && state.subnet_features().http_requests
    }

    /// Executes one of the HTTP stream methods. While streams are turned off,
    /// none can be opened, but the methods work on the streams that exist.
    fn execute_http_stream_method(
        &self,
        method: Ic00Method,
        msg: &mut CanisterCall,
        state: &mut ReplicatedState,
        registry_settings: &RegistryExecutionSettings,
        rng: &mut dyn Rng,
    ) -> ExecuteSubnetMessageResult {
        let enabled = self.http_streams_enabled(state);
        if !enabled && method == Ic00Method::HttpStreamOpen {
            return ExecuteSubnetMessageResult::Finished {
                response: Err(UserError::new(
                    ErrorCode::CanisterContractViolation,
                    "This API is not enabled on this subnet".to_string(),
                )),
                refund: msg.take_cycles(),
            };
        }
        let caller = match msg {
            CanisterCall::Request(request) => request.sender,
            CanisterCall::Ingress(_) => return self.reject_unexpected_ingress(method),
        };
        let env = http_streams::Env {
            cycles_account_manager: &self.cycles_account_manager,
            own_subnet_type: self.own_subnet_type,
            registry_settings,
            enabled,
        };
        // Decodes the arguments, refunding the payment if they are invalid.
        macro_rules! decode {
            ($args:ty) => {
                match <$args>::decode(msg.method_payload()) {
                    Ok(args) => args,
                    Err(err) => {
                        return ExecuteSubnetMessageResult::Finished {
                            response: Err(err),
                            refund: msg.take_cycles(),
                        };
                    }
                }
            };
        }
        let (response, refund) = match method {
            Ic00Method::HttpStreamOpen => {
                let args = decode!(HttpStreamOpenArgs);
                let payment = msg.take_cycles();
                match http_streams::open(&env, state, caller, payment, args, rng) {
                    Ok(response) => (Ok(response), Cycles::zero()),
                    Err(err) => (Err(err), payment),
                }
            }
            Ic00Method::HttpStreamRead => {
                let args = decode!(HttpStreamReadArgs);
                let payment = msg.take_cycles();
                match http_streams::read(&env, state, caller, payment, args) {
                    Ok(response) => (Ok(response), Cycles::zero()),
                    Err(err) => (Err(err), payment),
                }
            }
            Ic00Method::HttpStreamWrite => {
                let args = decode!(HttpStreamWriteArgs);
                let payment = msg.take_cycles();
                match http_streams::write(&env, state, caller, payment, args) {
                    Ok(response) => (Ok(response), Cycles::zero()),
                    Err(err) => (Err(err), payment),
                }
            }
            Ic00Method::HttpStreamClose => {
                let args = decode!(HttpStreamArgs);
                (
                    Ok(http_streams::close(&env, state, caller, args)),
                    msg.take_cycles(),
                )
            }
            _ => unreachable!("only called for the HTTP stream methods"),
        };
        ExecuteSubnetMessageResult::Finished {
            response: response.map(|response| (response, None)),
            refund,
        }
    }

    /// Opens slots for streams that can now fund one, and closes and fails
    /// streams as needed. Called once per round.
    pub fn maintain_http_streams(
        &self,
        state: &mut ReplicatedState,
        registry_settings: &RegistryExecutionSettings,
    ) {
        if state
            .metadata
            .subnet_call_context_manager
            .http_streams()
            .is_empty()
        {
            return;
        }
        let env = http_streams::Env {
            cycles_account_manager: &self.cycles_account_manager,
            own_subnet_type: self.own_subnet_type,
            registry_settings,
            enabled: self.http_streams_enabled(state),
        };
        http_streams::maintain(&env, state);
    }

    fn reject_unexpected_ingress(&self, method: Ic00Method) -> ExecuteSubnetMessageResult {
        self.metrics.unfiltered_ingress_error.inc();
        error!(
            self.log,
            "[EXC-BUG] Ingress messages to {} should've been filtered earlier.", method
        );
        ExecuteSubnetMessageResult::Finished {
            response: Err(UserError::new(
                ErrorCode::CanisterContractViolation,
                format!("{method} cannot be called by a user."),
            )),
            refund: Cycles::zero(),
        }
    }

    // Returns the subnet memory saturation based on the given subnet available memory
    // which is assumed to be scaled with the scaling factor `self.scheduler_cores`.
    // Public for use in tests.
    #[doc(hidden)]
    pub fn subnet_memory_saturation(
        &self,
        subnet_available_memory: &SubnetAvailableMemory,
        resource_limits: ResourceLimits,
    ) -> ResourceSaturation {
        // We apply the scaling factor `self.scheduler_cores`
        // consistently with the scaling factor of `SubnetAvailableMemory`
        // in the function `self.scaled_subnet_available_memory`.
        let scaling_factor = self.scheduler_cores.max(1) as u64;

        // Compute the scaled memory usage as the scaled capacity minus the scaled available memory.
        debug_assert_ne!(scaling_factor, 0);
        let scaled_subnet_memory_capacity: u64 =
            self.subnet_memory_capacity(resource_limits).get() / scaling_factor;
        let scaled_subnet_available_memory =
            subnet_available_memory.get_execution_memory().max(0) as u64;
        let scaled_subnet_memory_usage: u64 =
            scaled_subnet_memory_capacity.saturating_sub(scaled_subnet_available_memory);

        ResourceSaturation::new(
            scaled_subnet_memory_usage,
            self.config.subnet_memory_threshold.get() / scaling_factor,
            scaled_subnet_memory_capacity,
        )
    }

    /// Returns the default value of `wasm_memory_limit` in canister settings.
    pub fn default_wasm_memory_limit(&self) -> NumBytes {
        self.config.default_wasm_memory_limit
    }

    /// For testing purposes only.
    #[doc(hidden)]
    pub fn hypervisor_for_testing(&self) -> &Hypervisor {
        &self.hypervisor
    }

    #[doc(hidden)]
    pub fn clear_compilation_cache_for_testing(&self) {
        (*self.hypervisor).clear_compilation_cache_for_testing()
    }

    /// Used for tests where the test setup needs to be aware of the subnet
    /// type.
    #[doc(hidden)]
    pub fn own_subnet_type(&self) -> SubnetType {
        self.own_subnet_type
    }

    // Insert a compiled module in the compilation cache speed up tests by
    // skipping the Wasmtime compilation step.
    #[doc(hidden)]
    pub fn compilation_cache_insert_for_testing(
        &self,
        bytes: Vec<u8>,
        compiled_module: ic_embedders::SerializedModule,
    ) {
        self.hypervisor
            .compilation_cache_insert_for_testing(bytes, compiled_module);
    }
}

#[cfg(debug_assertions)]
impl Drop for ExecutionEnvironment {
    fn drop(&mut self) {
        // In tests, wait for all states to be dropped before continuing, to avoid any
        // race conditions. This is not an issue in the replica, as it never drops the
        // `ExecutionEnvironment`.
        self.deallocator_thread.flush_deallocation_channel();
    }
}

/// Indicates whether the full time spent compiling this canister or a reduced
/// amount should count against the round instruction limits. Reduced amounts
/// should be counted when the module was deserialized from a previous
/// compilation instead of fully compiled. Canisters should always be charged
/// for compilation costs even when they aren't counted against the round
/// limits. Only public for testing.
#[doc(hidden)]
#[derive(Copy, Clone, Debug)]
pub enum CompilationCostHandling {
    CountReducedAmount,
    CountFullAmount,
}

/// The expected speed up of deserializing a module compared to compiling it.
const DESERIALIZATION_SPEED_UP_FACTOR: u64 = 100;

impl CompilationCostHandling {
    /// Adjusts the compilation cost based on how it should be handled. Only public for use in tests.
    #[doc(hidden)]
    pub fn adjusted_compilation_cost(&self, compilation_cost: NumInstructions) -> NumInstructions {
        match self {
            CompilationCostHandling::CountReducedAmount => {
                compilation_cost / DESERIALIZATION_SPEED_UP_FACTOR
            }
            CompilationCostHandling::CountFullAmount => compilation_cost,
        }
    }
}

/// Returns the subnet's configured memory capacity (ignoring current usage).
pub(crate) fn full_subnet_memory_capacity(
    config: &ExecutionConfig,
    state: &ReplicatedState,
) -> SubnetAvailableMemory {
    SubnetAvailableMemory::new_scaled(
        state
            .resource_limits()
            .maximum_state_size_or(config.subnet_memory_capacity)
            .get() as i64,
        state
            .metadata
            .guaranteed_response_message_memory_capacity()
            .get() as i64,
        config.subnet_wasm_custom_sections_memory_capacity.get() as i64,
        NonZeroU64::new(1).expect("scaling_factor must be non zero"),
    )
}

fn get_canister(
    canister_id: CanisterId,
    state: &ReplicatedState,
) -> Result<&CanisterState, UserError> {
    match state.canister_state(&canister_id) {
        Some(canister) => Ok(canister),
        None => Err(UserError::new(
            ErrorCode::CanisterNotFound,
            format!("Canister {} not found.", canister_id),
        )),
    }
}

/// Makes a mutable reference to the canister state if it exists, cloning it if
/// necessary.
///
/// Make sure to only call this when actually mutating the canister state.
fn canister_make_mut(
    canister_id: CanisterId,
    state: &mut ReplicatedState,
) -> Result<&mut CanisterState, UserError> {
    match state.canister_state_make_mut(&canister_id) {
        Some(canister) => Ok(canister),
        None => Err(UserError::new(
            ErrorCode::CanisterNotFound,
            format!("Canister {} not found.", canister_id),
        )),
    }
}

/// The result of `execute_canister()`.
pub struct ExecuteCanisterResult {
    pub canister: Arc<CanisterState>,
    pub instructions_used: Option<NumInstructions>,
    pub heap_delta: NumBytes,
    pub ingress_status: Option<(MessageId, IngressStatus)>,
    // The description of the executed task or message.
    pub description: Option<String>,
}

/// The next thing a canister is about to execute: a task from its task queue or, when there is
/// none, a message from its input queues.
enum NextInput {
    Task(ExecutionTask),
    Message(CanisterMessage),
}

/// Updates the replicated canister metrics with the next input it is about to execute.
fn observe_input_metrics(
    canister: &mut CanisterState,
    next_input: &NextInput,
    exec_env: &ExecutionEnvironment,
    network_topology: &NetworkTopology,
    time: Time,
) {
    let (load_metrics, connection_metrics) = canister
        .system_state
        .canister_metrics_mut()
        .load_and_connection_metrics_mut();

    match next_input {
        NextInput::Task(ExecutionTask::Heartbeat | ExecutionTask::GlobalTimer) => {
            load_metrics.observe_heartbeat_or_global_timer();
        }
        // Not counted as load.
        NextInput::Task(ExecutionTask::OnLowWasmMemory) => {}
        // Paused and aborted executions resume an input whose metrics were already observed when
        // it was first executed: don't double count it.
        NextInput::Task(
            ExecutionTask::PausedExecution { .. } | ExecutionTask::AbortedExecution { .. },
        ) => {}
        // Install code is executed as a subnet message and never reaches this path.
        NextInput::Task(
            ExecutionTask::PausedInstallCode(..) | ExecutionTask::AbortedInstallCode { .. },
        ) => {}
        NextInput::Message(CanisterMessage::Ingress(_)) => {
            load_metrics.observe_ingress_message();
        }
        NextInput::Message(CanisterMessage::Request(request)) => {
            if request.payload_size_bytes() > MAX_INTER_CANISTER_PAYLOAD_IN_BYTES {
                exec_env.metrics.oversize_intra_subnet_messages.inc();
            }
            if network_topology.route(request.sender.get()) == Some(exec_env.own_subnet_id) {
                load_metrics.observe_local_subnet_message();

                connection_metrics.increment(request.sender, time);
            } else {
                load_metrics.observe_remote_subnet_message();
            }
        }
        NextInput::Message(CanisterMessage::Response {
            response,
            callback: _,
        }) => {
            if network_topology.route(response.respondent.get()) == Some(exec_env.own_subnet_id) {
                load_metrics.observe_local_subnet_message();
            } else {
                load_metrics.observe_remote_subnet_message();
            }
        }
    }
}

/// Executes the given input message or task.
/// This is a helper for `execute_canister()`.
fn execute_canister_input(
    input: CanisterMessageOrTask,
    prepaid_execution_cycles: Option<CompoundCycles<Instructions>>,
    exec_env: &ExecutionEnvironment,
    canister: CanisterState,
    instruction_limits: InstructionLimits,
    max_instructions_per_query_message: NumInstructions,
    network_topology: Arc<NetworkTopology>,
    time: Time,
    round_limits: &mut RoundLimits,
    resource_limits: ResourceLimits,
    subnet_cycles_config: CyclesAccountManagerSubnetConfig,
) -> ExecuteCanisterResult {
    let info = input.to_string();
    let result = exec_env.execute_canister_input(
        canister,
        instruction_limits,
        max_instructions_per_query_message,
        input,
        prepaid_execution_cycles,
        time,
        network_topology,
        round_limits,
        resource_limits,
        subnet_cycles_config,
    );
    let (canister, instructions_used, heap_delta, ingress_status) = exec_env.process_result(result);
    ExecuteCanisterResult {
        canister: canister.into(),
        instructions_used,
        heap_delta,
        ingress_status,
        description: Some(info),
    }
}

/// Executes either a single task from the task queue of the canister or a
/// single input message if there is no task.
pub fn execute_canister(
    exec_env: &ExecutionEnvironment,
    canister: Arc<CanisterState>,
    instruction_limits: InstructionLimits,
    max_instructions_per_query_message: NumInstructions,
    network_topology: Arc<NetworkTopology>,
    time: Time,
    round_limits: &mut RoundLimits,
    resource_limits: ResourceLimits,
    subnet_cycles_config: CyclesAccountManagerSubnetConfig,
) -> ExecuteCanisterResult {
    match canister.next_execution() {
        NextExecution::None | NextExecution::ContinueInstallCode => {
            debug_assert!(false, "execute_canister called with no next execution");
            return ExecuteCanisterResult {
                canister,
                instructions_used: Some(NumInstructions::new(0)),
                heap_delta: NumBytes::from(0),
                ingress_status: None,
                description: None,
            };
        }
        NextExecution::StartNew | NextExecution::ContinueLong => {}
    }

    let mut canister = Arc::unwrap_or_clone(canister);
    let next_input = match canister.system_state.task_queue.pop_front() {
        Some(task) => NextInput::Task(task),
        // If there was no task and no input, the match above would have returned early, so this
        // unwrap is safe.
        None => NextInput::Message(canister.pop_input().unwrap()),
    };
    observe_input_metrics(
        &mut canister,
        &next_input,
        exec_env,
        &network_topology,
        time,
    );

    let (input, prepaid_execution_cycles) = match next_input {
        NextInput::Task(task) => match task {
            ExecutionTask::PausedExecution { id, .. } => {
                let paused = exec_env.take_paused_execution(id).unwrap();
                let round_counters = RoundCounters {
                    execution_refund_error: &exec_env.metrics.execution_cycles_refund_error,
                    state_changes_error: &exec_env.metrics.state_changes_error,
                    invalid_system_call_error: &exec_env.metrics.invalid_system_call_error,
                    charging_from_balance_error: &exec_env.metrics.charging_from_balance_error,
                    unexpected_response_error: &exec_env.metrics.unexpected_response_error,
                    response_cycles_refund_error: &exec_env.metrics.response_cycles_refund_error,
                    invalid_canister_state_error: &exec_env.metrics.invalid_canister_state_error,
                    ingress_with_cycles_error: &exec_env.metrics.ingress_with_cycles_error,
                };
                let round_context = RoundContext {
                    network_topology,
                    hypervisor: &exec_env.hypervisor,
                    cycles_account_manager: &exec_env.cycles_account_manager,
                    counters: round_counters,
                    log: &exec_env.log,
                    time,
                    cost_schedule: subnet_cycles_config.cost_schedule,
                };
                let subnet_memory_saturation = exec_env.subnet_memory_saturation(
                    &round_limits.subnet_available_memory,
                    resource_limits,
                );
                let result = paused.resume(
                    canister,
                    round_context,
                    round_limits,
                    subnet_memory_saturation,
                    subnet_cycles_config.subnet_size,
                    &exec_env.call_tree_metrics,
                    exec_env.deallocator_thread.sender(),
                );
                let (canister, instructions_used, heap_delta, ingress_status) =
                    exec_env.process_result(result);
                return ExecuteCanisterResult {
                    canister: canister.into(),
                    instructions_used,
                    heap_delta,
                    ingress_status,
                    description: Some("paused execution".to_string()),
                };
            }
            ExecutionTask::Heartbeat => {
                let task = CanisterMessageOrTask::Task(CanisterTask::Heartbeat);
                (task, None)
            }
            ExecutionTask::GlobalTimer => {
                let task = CanisterMessageOrTask::Task(CanisterTask::GlobalTimer);
                (task, None)
            }
            ExecutionTask::OnLowWasmMemory => {
                let task = CanisterMessageOrTask::Task(CanisterTask::OnLowWasmMemory);
                (task, None)
            }
            ExecutionTask::AbortedExecution {
                input,
                prepaid_execution_cycles,
            } => (input, Some(prepaid_execution_cycles)),
            ExecutionTask::PausedInstallCode(..) | ExecutionTask::AbortedInstallCode { .. } => {
                unreachable!("The guard at the beginning filters these cases out")
            }
        },
        NextInput::Message(message) => (CanisterMessageOrTask::Message(message), None),
    };
    execute_canister_input(
        input,
        prepaid_execution_cycles,
        exec_env,
        canister,
        instruction_limits,
        max_instructions_per_query_message,
        network_topology,
        time,
        round_limits,
        resource_limits,
        subnet_cycles_config,
    )
}

fn get_master_public_key<'a>(
    chain_key_subnet_public_keys: &'a BTreeMap<MasterPublicKeyId, MasterPublicKey>,
    subnet_id: SubnetId,
    key_id: &MasterPublicKeyId,
) -> Result<&'a MasterPublicKey, UserError> {
    match chain_key_subnet_public_keys.get(key_id) {
        None => Err(UserError::new(
            ErrorCode::CanisterRejectedMessage,
            format!("Subnet {subnet_id} does not hold threshold key {key_id}."),
        )),
        Some(master_key) => Ok(master_key),
    }
}

/// Returns the dynamic signature request queue size for the given key.
/// In case the stash contains many pre-signatures for the requested key, then we increase
/// the queue size dynamically up to the maximum number of paired pre-signatures.
/// This is because a signature is much easier to produce if there is already a pre-signature
/// available.
pub(crate) fn get_dynamic_signature_queue_size(
    stashes: &BTreeMap<IDkgMasterPublicKeyId, PreSignatureStash>,
    max_queue_size_registry: u32,
    key_id: &MasterPublicKeyId,
) -> usize {
    if let Ok(key_id) = IDkgMasterPublicKeyId::try_from(key_id.clone()) {
        // If this key uses pre-signatures, we can accept more requests if there are unpaired
        // pre-signatures available in the stash.
        let stash_size = stashes
            .get(&key_id)
            .map(|stash| stash.pre_signatures.len())
            .unwrap_or_default();
        // We never want to allow more requests than the maximum number of paired pre-signatures.
        let max_queue_size = MAX_PAIRED_PRE_SIGNATURES.min(max_queue_size_registry as usize);
        stash_size.clamp(max_queue_size, MAX_PAIRED_PRE_SIGNATURES)
    } else {
        // If this key doesn't use pre-signatures, we use the registry's max queue size.
        max_queue_size_registry as usize
    }
}
