//! This module contains the public interface of the migration canister.
//!
//!

use std::fmt::Display;

use candid::{CandidType, Principal, Reserved};
use ic_cdk::{api::msg_caller, init, post_upgrade, println, query, update};
use serde::Deserialize;
use strum::Display;

use crate::{
    RequestState, ValidationError,
    canister_state::{
        ApiCallGuard, CanisterGuard,
        aborted_controller_recoveries::{
            get_aborted_controller_recovery, num_aborted_controller_recoveries,
            remove_aborted_controller_recovery,
        },
        caller_allowed,
        events::{find_last_event, history_len},
        limiter::num_successes_in_past_24_h,
        migrations_disabled, num_validations,
        requests::{find_request, insert_request, num_requests, oldest_request_age_nanos},
        set_allowlist,
    },
    controller_recovery::{ControllerRecoveryState, controller_recovery},
    rate_limited, start_timers,
    validation::validate_request,
};

#[derive(CandidType, Deserialize)]
pub(crate) struct MigrationCanisterInitArgs {
    allowlist: Option<Vec<Principal>>,
}

#[init]
fn init(args: MigrationCanisterInitArgs) {
    start_timers();
    set_allowlist(args.allowlist);
}

#[post_upgrade]
fn post_upgrade(args: MigrationCanisterInitArgs) {
    start_timers();
    set_allowlist(args.allowlist);
}

#[derive(Clone, CandidType, Deserialize)]
pub struct MigrateCanisterArgs {
    /// The canister ID being migrated from a source subnet to a target subnet.
    pub migrated_canister_id: Principal,
    /// The canister ID being replaced on the target subnet by the migrated canister ID.
    pub replaced_canister_id: Principal,
}

impl Display for MigrateCanisterArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "MigrateCanisterArgs {{ migrated_canister_id: {}, replaced_canister_id: {} }}",
            self.migrated_canister_id, self.replaced_canister_id
        )
    }
}

#[update]
async fn migrate_canister(args: MigrateCanisterArgs) -> Result<(), Option<ValidationError>> {
    if migrations_disabled() {
        return Err(Some(ValidationError::MigrationsDisabled(Reserved)));
    }
    let Some(_guard) = ApiCallGuard::for_validation() else {
        return Err(Some(ValidationError::RateLimited(Reserved)));
    };
    if rate_limited() {
        return Err(Some(ValidationError::RateLimited(Reserved)));
    }
    let caller = msg_caller();
    // For soft rollout purposes
    if !caller_allowed(&caller) {
        return Err(Some(ValidationError::MigrationsDisabled(Reserved)));
    }
    match validate_request(args.migrated_canister_id, args.replaced_canister_id, caller).await {
        Err(e) => {
            println!("Failed to validate request {}: {}", args, e);
            return Err(Some(e));
        }
        Ok((request, _guards)) => {
            // Need to check the rate limit again
            if rate_limited() {
                return Err(Some(ValidationError::RateLimited(Reserved)));
            }
            println!("Accepted request {}", request);
            insert_request(RequestState::Accepted { request });
        }
    }
    Ok(())
}

#[derive(Clone, Display, CandidType, Deserialize)]
pub enum MigrationStatus {
    #[strum(to_string = "MigrationStatus::InProgress {{ status: {status} }}")]
    InProgress { status: String },
    #[strum(to_string = "MigrationStatus::Failed {{ reason: {reason}, time: {time} }}")]
    Failed { reason: String, time: u64 },
    #[strum(to_string = "MigrationStatus::Succeeded {{ time: {time} }}")]
    Succeeded { time: u64 },
}

#[query]
fn migration_status(args: MigrateCanisterArgs) -> Option<MigrationStatus> {
    if let Some(request_status) = find_request(args.migrated_canister_id, args.replaced_canister_id)
    {
        let migration_status = MigrationStatus::InProgress {
            status: request_status.name().to_string(),
        };
        Some(migration_status)
    } else if let Some(event) =
        find_last_event(args.migrated_canister_id, args.replaced_canister_id)
    {
        let migration_status = match event.event {
            crate::EventType::Succeeded { .. } => MigrationStatus::Succeeded { time: event.time },
            crate::EventType::Failed { reason, .. } => MigrationStatus::Failed {
                reason,
                time: event.time,
            },
        };
        Some(migration_status)
    } else {
        None
    }
}

#[derive(Clone, CandidType, Deserialize)]
pub struct RetryControllerRecoveryArgs {
    /// The canister whose controller recovery has been aborted.
    pub canister_id: Principal,
}

#[derive(Clone, Display, Debug, CandidType, Deserialize)]
pub enum RetryControllerRecoveryError {
    /// The controller recovery of the given canister has not been aborted
    /// (or a retry has already succeeded).
    NotFound(Reserved),
    /// Only the original controllers of the given canister may retry its controller recovery.
    CallerNotAuthorized(Reserved),
    /// Another retry, automatic recovery, or migration validation holds the canister lock.
    RetryInProgress(Reserved),
    /// The concurrency limit for migration validations and controller recovery retries is reached.
    RateLimited(Reserved),
    /// Restoring the original controllers did not succeed, e.g., because the subnet
    /// of the given canister does not have enough memory or a call to the management canister
    /// failed. The controller recovery can be retried later.
    #[strum(to_string = "RetryControllerRecoveryError::Failed {{ reason: {reason} }}")]
    Failed { reason: String },
}

/// Retries the controller recovery of a canister whose controller recovery has been aborted
/// after its migration request failed (see `ControllerRecoveryState::Failed`), i.e.,
/// restores the original controllers (and memory allocation) of the canister.
#[update]
async fn retry_controller_recovery(
    args: RetryControllerRecoveryArgs,
) -> Result<(), Option<RetryControllerRecoveryError>> {
    let canister_id = args.canister_id;
    let Some(recovery) = get_aborted_controller_recovery(canister_id) else {
        return Err(Some(RetryControllerRecoveryError::NotFound(Reserved)));
    };
    if !recovery.original_controllers.contains(&msg_caller()) {
        return Err(Some(RetryControllerRecoveryError::CallerNotAuthorized(
            Reserved,
        )));
    }
    // Hold the same lock as automatic recovery through removal of the stored record.
    let Ok(_guard) = CanisterGuard::new(canister_id) else {
        return Err(Some(RetryControllerRecoveryError::RetryInProgress(
            Reserved,
        )));
    };
    let Some(_call_guard) = ApiCallGuard::for_recovery_retry() else {
        return Err(Some(RetryControllerRecoveryError::RateLimited(Reserved)));
    };
    // Controller recovery resumes from the number of changes in canister history recorded
    // when it was aborted (see `controller_recovery` for why it must not start over).
    let state = controller_recovery(
        ControllerRecoveryState::TotalNumChangesBefore(recovery.total_num_changes_before),
        canister_id,
        recovery.original_controllers.clone(),
        recovery.original_memory_allocation,
    )
    .await;
    match state {
        ControllerRecoveryState::Done => {
            println!("Retried controller recovery of canister {canister_id} successfully.");
            remove_aborted_controller_recovery(canister_id);
            Ok(())
        }
        ControllerRecoveryState::Failed { reason, .. } => {
            println!("Retrying controller recovery of canister {canister_id} failed: {reason}");
            Err(Some(RetryControllerRecoveryError::Failed { reason }))
        }
        // A call to the management canister failed or its outcome is unknown: the number
        // of changes in canister history reveals during the next retry
        // whether the original controllers have been restored.
        ControllerRecoveryState::NoProgress | ControllerRecoveryState::TotalNumChangesBefore(_) => {
            Err(Some(RetryControllerRecoveryError::Failed {
                reason: "Call to management canister failed. Try again later.".to_string(),
            }))
        }
    }
}

fn encode_metrics(w: &mut ic_metrics_encoder::MetricsEncoder<Vec<u8>>) -> std::io::Result<()> {
    w.encode_gauge(
        "migration_canister_requests_in_flight",
        num_requests() as f64,
        "Number of currently ongoing migration requests.",
    )?;

    // This gauge is 0 if there is no request in flight.
    w.encode_gauge(
        "migration_canister_oldest_request_in_flight_age_seconds",
        oldest_request_age_nanos() as f64 / 1_000_000_000_f64,
        "Age in seconds of the migration request that has been in flight the longest.",
    )?;

    w.encode_gauge(
        "migration_canister_num_successes_in_past_24_h",
        num_successes_in_past_24_h() as f64,
        "Number of successful migrations in the past 24 hours.",
    )?;

    w.encode_gauge(
        "migration_canister_history_len",
        history_len() as f64,
        "Number of entries in the history.",
    )?;

    w.encode_gauge(
        "migration_canister_aborted_controller_recoveries",
        num_aborted_controller_recoveries() as f64,
        "Number of canisters whose controller recovery has been aborted and not successfully retried yet.",
    )?;

    w.encode_gauge(
        "migration_canister_migrations_enabled",
        !migrations_disabled() as u32 as f64,
        "Whether canister migrations are currently enabled.",
    )?;

    w.encode_gauge(
        "migration_canister_validations_in_flight",
        num_validations() as f64,
        "Number of currently ongoing validations.",
    )?;

    let stable_size_pages = ic_cdk::stable::stable_size();
    let stable_size_bytes = stable_size_pages * ic_cdk::stable::WASM_PAGE_SIZE_IN_BYTES;

    w.encode_gauge(
        "migration_canister_stable_memory_size_bytes",
        stable_size_bytes as f64,
        "Size of the stable memory in bytes.",
    )?;

    Ok(())
}

#[unsafe(export_name = "canister_query http_request")]
fn http_request() {
    if ic_cdk::api::in_replicated_execution() {
        ic_cdk::api::trap("Metrics can only be fetched via non-replicated query calls.");
    }

    dfn_http_metrics::serve_metrics(encode_metrics);
}
