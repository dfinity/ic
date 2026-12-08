use crate::metrics::{LABEL_CLASS, LABEL_VALUE_BEST_EFFORT, LABEL_VALUE_GUARANTEED_RESPONSE};
use ic_cycles_account_manager::{
    CRITICAL_ERROR_EXECUTION_CYCLES_REFUND, CRITICAL_ERROR_RESPONSE_CYCLES_REFUND,
};
use ic_error_types::ErrorCode;
use ic_logger::{ReplicaLogger, error};
use ic_management_canister_types_private as ic00;
use ic_metrics::MetricsRegistry;
use ic_metrics::buckets::{decimal_buckets, decimal_buckets_with_zero};
use ic_replicated_state::metadata_state::subnet_call_context_manager::InstallCodeCallId;
use ic_types::CanisterId;
use ic_types::canister_http::{
    CanisterHttpRequestContext, MAX_CANISTER_HTTP_RESPONSE_BYTES, PricingVersion, ReplicationKind,
};
use ic_types::messages::Response;
use ic_types_cycles::NominalCycles;
use prometheus::{Histogram, HistogramVec, IntCounter, IntCounterVec};
use std::str::FromStr;
use strum::IntoEnumIterator;

pub const FINISHED_OUTCOME_LABEL: &str = "finished";
pub const SUBMITTED_OUTCOME_LABEL: &str = "submitted";
pub const ERROR_OUTCOME_LABEL: &str = "error";
pub const SUCCESS_STATUS_LABEL: &str = "success";

const HTTP_OUTCALL_PRICING_VERSION_LABEL: &str = "pricing_version";
const HTTP_OUTCALL_REPLICATION_LABEL: &str = "replication";

pub const CRITICAL_ERROR_CALL_ID_WITHOUT_INSTALL_CODE_CALL: &str =
    "execution_environment_call_id_without_install_code_call";

/// Management canister methods whose derivation paths are observed by
/// `ExecutionEnvironmentMetrics::observe_derivation_path`.
const DERIVATION_PATH_METHODS: [ic00::Method; 4] = [
    ic00::Method::ECDSAPublicKey,
    ic00::Method::SchnorrPublicKey,
    ic00::Method::SignWithECDSA,
    ic00::Method::SignWithSchnorr,
];

/// Management canister methods whose vetKD contexts are observed by
/// `ExecutionEnvironmentMetrics::observe_vetkd_context`.
const VETKD_CONTEXT_METHODS: [ic00::Method; 2] =
    [ic00::Method::VetKdPublicKey, ic00::Method::VetKdDeriveKey];

/// Returns the `method_name` label value of a management canister method,
/// e.g., `ic00_ecdsa_public_key`.
fn method_name_label(method: ic00::Method) -> String {
    format!("ic00_{method}")
}

/// Creates a histogram vector with a single `method_name` label and initializes
/// the time series for the given management canister methods.
fn method_name_histogram_vec(
    metrics_registry: &MetricsRegistry,
    name: &str,
    help: &str,
    buckets: Vec<f64>,
    methods: &[ic00::Method],
) -> HistogramVec {
    let histogram = metrics_registry.histogram_vec(name, help, buckets, &["method_name"]);
    for method in methods {
        histogram.with_label_values(&[&method_name_label(*method)]);
    }
    histogram
}

/// Metrics used to monitor the performance of the execution environment.
pub(crate) struct ExecutionEnvironmentMetrics {
    subnet_messages: HistogramVec,
    pub(crate) canister_log_resize_duration: Histogram,
    pub executions_aborted: IntCounter,
    pub(crate) call_durations: Histogram,
    /// Number of elements in the derivation path of threshold ECDSA and Schnorr calls
    /// (see `DERIVATION_PATH_METHODS`), by method name.
    derivation_path_length: HistogramVec,
    /// Total number of bytes in the elements of the derivation path of threshold
    /// ECDSA and Schnorr calls (see `DERIVATION_PATH_METHODS`), by method name.
    derivation_path_bytes: HistogramVec,
    /// Number of bytes in the context of vetKD calls (see `VETKD_CONTEXT_METHODS`),
    /// by method name.
    vetkd_context_bytes: HistogramVec,
    /// Number of bytes in the message of `sign_with_schnorr` calls.
    pub(crate) sign_with_schnorr_message_bytes: Histogram,
    /// Number of bytes in the input of `vetkd_derive_key` calls.
    pub(crate) vetkd_derive_key_input_bytes: Histogram,

    /// Critical error for responses above the maximum allowed size.
    pub(crate) response_cycles_refund_error: IntCounter,
    /// Critical error for executions above the maximum allowed size.
    pub(crate) execution_cycles_refund_error: IntCounter,
    /// Critical error for call ID and no matching install code call.
    pub(crate) call_id_without_install_code_call: IntCounter,
    /// Critical error for encountering an ingress with cycles.
    pub(crate) ingress_with_cycles_error: IntCounter,
    /// Critical error for ingresses that should have been filtered out.
    pub(crate) unfiltered_ingress_error: IntCounter,
    /// Critical error for missing canister state.
    pub(crate) canister_not_found_error: IntCounter,
    /// Critical error for encountering an unexpected error while applying the state changes.
    pub(crate) state_changes_error: IntCounter,
    /// Critical error for illegal system calls.
    pub(crate) invalid_system_call_error: IntCounter,
    /// Critical error for costs exceeding the cycles balance.
    pub(crate) charging_from_balance_error: IntCounter,
    /// Critical error for encountering an unexpected response.
    pub(crate) unexpected_response_error: IntCounter,
    /// Critical error for unexpected invalid canister state.
    pub(crate) invalid_canister_state_error: IntCounter,
    /// Critical error for failed canister creation.
    pub(crate) canister_creation_error: IntCounter,
    /// Intra-subnet messages that would be oversize if they were between
    /// different subnets (not including install_code messages). This metric can
    /// be removed if the limit for intra-subnet messages and inter-subnet
    /// messages are brought back in sync.
    pub(crate) oversize_intra_subnet_messages: IntCounter,
    /// Critical error for attempting to execute new message
    /// while already in progress a long-running message.
    pub(crate) long_execution_already_in_progress: IntCounter,
    /// Critical error cycles for instructions used by
    /// a failed subnet message (management canister operation) cannot be charged.
    pub(crate) failed_subnet_message_charge: IntCounter,

    /// Metrics for HTTP outcalls costs.
    /// This is
    pub(crate) http_outcalls_metrics: HttpOutcallMetrics,
}

pub(crate) struct HttpOutcallMetrics {
    pub(crate) old_price: Histogram,
    pub(crate) new_price: Histogram,
    pub(crate) price_increase: Histogram,
    pub(crate) price_decrease: Histogram,
    pub(crate) price_ratio: Histogram,
    pub(crate) request_size: Histogram,
    pub(crate) max_response_bytes: Histogram,
    pub(crate) payload_size: Histogram,
    pub(crate) delivered: IntCounterVec,
    /// Answers to slots of HTTP streams, which consensus delivers like
    /// outcall responses, by outcome: an update, a reject or a timeout.
    pub(crate) stream_slot_answers: IntCounterVec,
}

impl ExecutionEnvironmentMetrics {
    pub fn new(metrics_registry: &MetricsRegistry) -> Self {
        Self {
            subnet_messages: metrics_registry.histogram_vec(
                "execution_subnet_message_duration_seconds",
                "Duration of a subnet message execution, in seconds.",
                // Instruction limit for `install_code` would allow for about 100s execution, so
                // ensure we include at least until that bucket value.
                // Buckets: 1ms, 2ms, 5ms, ..., 100s, 200s, 500s
                decimal_buckets(-3, 2),
                // The `outcome` label is deprecated and should be replaced by `status` eventually.
                &["method_name", "outcome", "status", "speed"],
            ),
            canister_log_resize_duration: metrics_registry.histogram(
                "canister_log_resize_duration_seconds",
                "Duration of `log_memory_limit` resize operations on the canister log memory store, in seconds.",
                // Buckets: 1ms, 2ms, 5ms, ..., 10s, 20s, 50s.
                decimal_buckets(-3, 1),
            ),
            executions_aborted: metrics_registry
                .int_counter("executions_aborted", "Total number of aborted executions"),
            call_durations: metrics_registry.histogram(
                "execution_call_duration_seconds",
                "Call durations, measured as call context age when completed / dropped.",
                // Buckets: 0s, 0.1s, 0.2s, 0.5s, ..., 5M seconds
                decimal_buckets_with_zero(-1, 6),
            ),
            derivation_path_length: method_name_histogram_vec(
                metrics_registry,
                "execution_threshold_derivation_path_length",
                "Number of elements in the derivation path of threshold ECDSA and Schnorr calls.",
                // Buckets: 0, 1, 2, 5, ..., 100, 200, 500 (at most 254 elements are allowed).
                decimal_buckets_with_zero(0, 2),
                &DERIVATION_PATH_METHODS,
            ),
            derivation_path_bytes: method_name_histogram_vec(
                metrics_registry,
                "execution_threshold_derivation_path_bytes",
                "Total number of bytes in the elements of the derivation path of threshold ECDSA and Schnorr calls.",
                // Buckets: 0B, 1B, 2B, 5B, ..., 10MB, 20MB, 50MB (requests on the same
                // subnet can be up to 10 MiB).
                decimal_buckets_with_zero(0, 7),
                &DERIVATION_PATH_METHODS,
            ),
            vetkd_context_bytes: method_name_histogram_vec(
                metrics_registry,
                "execution_vetkd_context_bytes",
                "Number of bytes in the context of vetKD calls.",
                // Buckets: 0B, 1B, 2B, 5B, ..., 10MB, 20MB, 50MB (requests on the same
                // subnet can be up to 10 MiB).
                decimal_buckets_with_zero(0, 7),
                &VETKD_CONTEXT_METHODS,
            ),
            sign_with_schnorr_message_bytes: metrics_registry.histogram(
                "execution_sign_with_schnorr_message_bytes",
                "Number of bytes in the message of sign_with_schnorr calls.",
                // Buckets: 0B, 1B, 2B, 5B, ..., 10MB, 20MB, 50MB (requests on the same
                // subnet can be up to 10 MiB).
                decimal_buckets_with_zero(0, 7),
            ),
            vetkd_derive_key_input_bytes: metrics_registry.histogram(
                "execution_vetkd_derive_key_input_bytes",
                "Number of bytes in the input of vetkd_derive_key calls.",
                // Buckets: 0B, 1B, 2B, 5B, ..., 10MB, 20MB, 50MB (requests on the same
                // subnet can be up to 10 MiB).
                decimal_buckets_with_zero(0, 7),
            ),
            response_cycles_refund_error: metrics_registry
                .error_counter(CRITICAL_ERROR_RESPONSE_CYCLES_REFUND),
            execution_cycles_refund_error: metrics_registry
                .error_counter(CRITICAL_ERROR_EXECUTION_CYCLES_REFUND),
            call_id_without_install_code_call: metrics_registry
                .error_counter(CRITICAL_ERROR_CALL_ID_WITHOUT_INSTALL_CODE_CALL),
            ingress_with_cycles_error: metrics_registry
                .error_counter("execution_environment_ingress_with_cycles"),
            unfiltered_ingress_error: metrics_registry
                .error_counter("execution_environment_unfiltered_ingress"),
            canister_not_found_error: metrics_registry
                .error_counter("execution_environment_canister_not_found"),
            state_changes_error: metrics_registry
                .error_counter("execution_environment_state_changes"),
            invalid_system_call_error: metrics_registry
                .error_counter("execution_environment_invalid_system_call"),
            charging_from_balance_error: metrics_registry
                .error_counter("execution_environment_charging_from_balance"),
            unexpected_response_error: metrics_registry
                .error_counter("execution_environment_unexpected_response"),
            invalid_canister_state_error: metrics_registry
                .error_counter("execution_environment_invalid_canister_state"),
            canister_creation_error: metrics_registry
                .error_counter("execution_environment_canister_creation_failed"),
            oversize_intra_subnet_messages: metrics_registry.int_counter(
                "execution_environment_oversize_intra_subnet_messages_total",
                "Total number of intra-subnet messages that exceed the 2 MiB limit for inter-subnet messages."
            ),
            long_execution_already_in_progress: metrics_registry.error_counter("execution_environment_long_execution_already_in_progress"),
            failed_subnet_message_charge: metrics_registry.error_counter("execution_environment_failed_subnet_message_charge"),
            // The minimum price of an outcall is ~50 million cycles, while the maximum price is ~30 billion.
            http_outcalls_metrics: HttpOutcallMetrics {
                old_price: metrics_registry.histogram(
                    "execution_http_outcalls_old_price",
                    "Old price of HTTP outcalls, in B cycles.",
                    // Buckets: 10M, 20M, 50M, 100M, 200M, 500M, 1B, 2B, 5B, 10B, 20B, 50B
                    decimal_buckets(-2, 1),
                ),
                new_price: metrics_registry.histogram(
                    "execution_http_outcalls_new_price",
                    "New price of HTTP outcalls, in B cycles.",
                    decimal_buckets(-2, 1),
                ),
                price_increase: metrics_registry.histogram(
                    "execution_http_outcalls_price_increase",
                    "Increase in price of HTTP outcalls, in B cycles.",
                    decimal_buckets(-2, 1),
                ),
                price_decrease: metrics_registry.histogram(
                    "execution_http_outcalls_price_decrease",
                    "Decrease in price of HTTP outcalls, in B cycles.",
                    decimal_buckets(-2, 1),
                ),
                // The ratio can go from 1/1000 to 1000.
                price_ratio: metrics_registry.histogram(
                    "execution_http_outcalls_price_ratio",
                    "Ratio of new to old price of HTTP outcalls.",
                    decimal_buckets(-3, 3),
                ),
                request_size: metrics_registry.histogram(
                    "execution_http_outcalls_request_size",
                    "Size of HTTP outcall requests, in bytes.",
                    // Buckets: 0B, 1B, 2B, 5B, ... 1MB, 2MB, 5MB
                    decimal_buckets_with_zero(0, 6),
                ),
                max_response_bytes: metrics_registry.histogram(
                    "execution_http_outcalls_max_response_bytes",
                    "Maximum size of HTTP outcall responses, in bytes.",
                    decimal_buckets_with_zero(0, 6),
                ),
                payload_size: metrics_registry.histogram(
                    "execution_http_outcalls_payload_size",
                    "Size of HTTP outcall payloads, in bytes.",
                    decimal_buckets_with_zero(0, 6),
                ),
                delivered: {
                    let delivered = metrics_registry.int_counter_vec(
                        "execution_http_outcalls_delivered_total",
                        "HTTP outcalls whose response was delivered to the caller, by the \
                         pricing version, replication kind and call class.",
                        &[
                            HTTP_OUTCALL_PRICING_VERSION_LABEL,
                            HTTP_OUTCALL_REPLICATION_LABEL,
                            LABEL_CLASS,
                        ],
                    );
                    // Initialize all time series to zero.
                    for pricing_version in PricingVersion::iter() {
                        for replication in ReplicationKind::all_as_str() {
                            for class in [LABEL_VALUE_GUARANTEED_RESPONSE, LABEL_VALUE_BEST_EFFORT] {
                                delivered.with_label_values(&[
                                    pricing_version.as_str(),
                                    replication,
                                    class,
                                ]);
                            }
                        }
                    }
                    delivered
                },
                stream_slot_answers: {
                    let answers = metrics_registry.int_counter_vec(
                        "execution_http_stream_slot_answers_total",
                        "Answers to slots of HTTP streams, by outcome. Consensus counts them \
                         among the HTTP outcall responses and timeouts it delivers.",
                        &["outcome"],
                    );
                    for outcome in ["update", "reject", "timeout"] {
                        answers.with_label_values(&[outcome]);
                    }
                    answers
                },
            },
        }
    }

    /// Observe the duration and count of subnet messages.
    ///
    /// The observation is divided by the name of the method as well as by the
    /// "outcome" (i.e. whether or not execution succeeded).
    ///
    /// Example 1: A successful call to ic00::create_canister is observed as:
    /// subnet_message({
    ///     "method_name": "ic00_create_canister",
    ///     "outcome": "success",
    ///     "status": "success",
    ///     "speed": "fast",
    /// })
    ///
    /// Example 2: An unsuccessful call to ic00::install_code is observed as:
    /// subnet_message({
    ///     "method_name": "ic00_install_code",
    ///     "outcome": "error",
    ///     "status": "CanisterContractViolation",
    ///     "speed": "slow",
    /// })
    ///
    /// Example 3: A call to a non-existing method is observed as:
    /// subnet_message({
    ///     "method_name": "unknown_method",
    ///     "outcome": "error",
    ///     "status": "CanisterMethodNotFound",
    ///     "speed": "unknown_speed",
    /// })
    pub fn observe_subnet_message<T>(
        &self,
        method_name: &str,
        duration: f64,
        res: &Result<T, ErrorCode>,
    ) {
        let (outcome_label, status_label) = match res {
            Ok(_) => (FINISHED_OUTCOME_LABEL.into(), SUCCESS_STATUS_LABEL.into()),
            Err(err_code) => (ERROR_OUTCOME_LABEL.into(), format!("{err_code:?}")),
        };

        self.observe_message_with_label(method_name, duration, outcome_label, status_label)
    }

    /// Observes the number of elements and the total number of bytes
    /// in the derivation path of a threshold ECDSA or Schnorr call.
    pub(crate) fn observe_derivation_path(
        &self,
        method: ic00::Method,
        derivation_path: &[Vec<u8>],
    ) {
        debug_assert!(DERIVATION_PATH_METHODS.contains(&method));
        let method_name = method_name_label(method);
        self.derivation_path_length
            .with_label_values(&[&method_name])
            .observe(derivation_path.len() as f64);
        self.derivation_path_bytes
            .with_label_values(&[&method_name])
            .observe(derivation_path.iter().map(Vec::len).sum::<usize>() as f64);
    }

    /// Observes the number of bytes in the context of a vetKD call.
    pub(crate) fn observe_vetkd_context(&self, method: ic00::Method, context_bytes: usize) {
        debug_assert!(VETKD_CONTEXT_METHODS.contains(&method));
        self.vetkd_context_bytes
            .with_label_values(&[&method_name_label(method)])
            .observe(context_bytes as f64);
    }

    pub(crate) fn observe_http_outcall_delivered(
        &self,
        context: &CanisterHttpRequestContext,
        response: &Response,
    ) {
        let class = if context.request.is_best_effort() {
            LABEL_VALUE_BEST_EFFORT
        } else {
            LABEL_VALUE_GUARANTEED_RESPONSE
        };
        self.http_outcalls_metrics
            .delivered
            .with_label_values(&[
                context.pricing_version.as_str(),
                context.replication.kind().as_str(),
                class,
            ])
            .inc();

        self.http_outcalls_metrics
            .request_size
            .observe(context.variable_parts_size().get() as f64);

        let max_response_size = match context.max_response_bytes {
            Some(response_size) => response_size.get(),
            // Defaults to maximum response size.
            None => MAX_CANISTER_HTTP_RESPONSE_BYTES,
        };

        self.http_outcalls_metrics
            .max_response_bytes
            .observe(max_response_size as f64);

        self.http_outcalls_metrics
            .payload_size
            .observe(response.payload_size_bytes().get() as f64);
    }

    pub(crate) fn observe_http_outcall_price_change(
        &self,
        old_price: NominalCycles,
        new_price: NominalCycles,
    ) {
        self.http_outcalls_metrics
            .old_price
            .observe(old_price.get() as f64 / 1_000_000_000.0);
        self.http_outcalls_metrics
            .new_price
            .observe(new_price.get() as f64 / 1_000_000_000.0);
        if new_price > old_price {
            self.http_outcalls_metrics
                .price_increase
                .observe((new_price - old_price).get() as f64 / 1_000_000_000.0);
        } else {
            self.http_outcalls_metrics
                .price_decrease
                .observe((old_price - new_price).get() as f64 / 1_000_000_000.0);
        }
        if old_price.get() > 0 {
            // the price is always > 0; just being extra sure we don't panic.
            self.http_outcalls_metrics
                .price_ratio
                .observe(new_price.get() as f64 / old_price.get() as f64);
        }
    }

    /// Helper function to observe the duration and count of subnet messages.
    pub(crate) fn observe_message_with_label(
        &self,
        method_name: &str,
        duration: f64,
        outcome_label: String,
        status_label: String,
    ) {
        let (method_label, speed_label) = match ic00::Method::from_str(method_name) {
            Ok(method_name) => {
                let speed_label = match method_name {
                    ic00::Method::CanisterStatus
                    | ic00::Method::CanisterInfo
                    | ic00::Method::CanisterMetadata
                    | ic00::Method::ListCanisters
                    | ic00::Method::CreateCanister
                    | ic00::Method::DeleteCanister
                    | ic00::Method::DepositCycles
                    | ic00::Method::RawRand
                    | ic00::Method::SetupInitialDKG
                    | ic00::Method::StartCanister
                    | ic00::Method::UninstallCode
                    | ic00::Method::ECDSAPublicKey
                    | ic00::Method::SchnorrPublicKey
                    | ic00::Method::VetKdPublicKey
                    | ic00::Method::UpdateSettings
                    | ic00::Method::BitcoinGetBalance
                    | ic00::Method::BitcoinGetUtxos
                    | ic00::Method::BitcoinGetBlockHeaders
                    | ic00::Method::BitcoinSendTransaction
                    | ic00::Method::BitcoinGetCurrentFeePercentiles
                    | ic00::Method::NodeMetricsHistory
                    | ic00::Method::SubnetMetrics
                    | ic00::Method::SubnetInfo
                    | ic00::Method::FetchCanisterLogs
                    | ic00::Method::ProvisionalCreateCanisterWithCycles
                    | ic00::Method::ProvisionalTopUpCanister
                    | ic00::Method::UploadChunk
                    | ic00::Method::StoredChunks
                    | ic00::Method::ClearChunkStore
                    | ic00::Method::TakeCanisterSnapshot
                    | ic00::Method::LoadCanisterSnapshot
                    | ic00::Method::ListCanisterSnapshots
                    | ic00::Method::DeleteCanisterSnapshot
                    | ic00::Method::ReadCanisterSnapshotMetadata
                    | ic00::Method::ReadCanisterSnapshotData
                    | ic00::Method::UploadCanisterSnapshotMetadata
                    | ic00::Method::UploadCanisterSnapshotData
                    | ic00::Method::RenameCanister
                    | ic00::Method::HttpStreamOpen
                    | ic00::Method::HttpStreamRead
                    | ic00::Method::HttpStreamWrite
                    | ic00::Method::HttpStreamClose
                    | ic00::Method::CanisterMetrics => String::from("fast"),

                    // "Slow" management methods that might require several execution
                    // rounds to be completed, either due to using DTS or due to
                    // having to wait for consensus to produce a response.
                    // Any method that does not fall into the above category should
                    // be considered "fast".
                    ic00::Method::InstallCode
                    | ic00::Method::InstallChunkedCode
                    | ic00::Method::StopCanister
                    | ic00::Method::HttpRequest
                    | ic00::Method::FlexibleHttpRequest
                    | ic00::Method::SignWithECDSA
                    | ic00::Method::SignWithSchnorr
                    | ic00::Method::VetKdDeriveKey
                    | ic00::Method::ReshareChainKey
                    | ic00::Method::BitcoinSendTransactionInternal
                    | ic00::Method::BitcoinGetSuccessors => String::from("slow"),
                };
                (method_name_label(method_name), speed_label)
            }
            Err(_) => (
                String::from("unknown_method"),
                String::from("unknown_speed"),
            ),
        };

        self.subnet_messages
            .with_label_values(&[&method_label, &outcome_label, &status_label, &speed_label])
            .observe(duration);
    }

    pub fn observe_call_id_without_install_code_call_error_counter(
        &self,
        log: &ReplicaLogger,
        call_id: InstallCodeCallId,
        canister_id: CanisterId,
    ) {
        self.call_id_without_install_code_call.inc();
        error!(
            log,
            "[EXC-BUG] Could not find any install code call for the specified call ID {} for canister {} after the execution of install code",
            call_id,
            canister_id,
        );
    }
}
