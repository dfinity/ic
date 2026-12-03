//! This module contains the request processing methods.
//! They are scheduled every few seconds with a timer.
//! Each method processes a specific type of request, and may
//! process several requests concurrently.

use crate::{
    AbortedControllerRecovery, CYCLES_COST_PER_MIGRATION, EventType, MIN_DURATION_UNTIL_FROZEN,
    ManagedMemoryAllocation, RecoveryState, RequestState, ValidationError,
    canister_state::{
        CanisterGuard, MethodGuard,
        aborted_controller_recoveries::insert_aborted_controller_recovery,
        events::insert_event,
        requests::{insert_request, list_by, remove_request},
    },
    controller_recovery::{ControllerRecoveryState, controller_recovery},
    external_interfaces::{
        management::{
            CanisterStatusResponse, CanisterStatusType, SetControllersError, assert_no_snapshots,
            canister_status, delete_canister, get_canister_info, get_registry_version,
            rename_canister, set_controllers, set_exclusive_controller,
        },
        registry::migrate_canister,
    },
};
use candid::Principal;
use futures::future::join_all;
use ic_cdk::{
    api::{canister_self, time},
    println,
};
use ic_limits::{MAX_INGRESS_TTL, PERMITTED_DRIFT_AT_VALIDATOR};
use std::{future::Future, iter::zip};

/// Given a lock tag, a filter predicate on `RequestState` and a processor function,
/// invokes the processor on all requests in the given state concurrently and
/// transitions the result into either the next state, an error or a retry.
pub async fn process_all_by_predicate<F>(
    tag: &str,
    predicate: impl Fn(&RequestState) -> bool,
    processor: impl Fn(RequestState) -> F,
) where
    F: Future<Output = ProcessingResult<RequestState, RequestState>>,
{
    // Ensures this method runs only once at any given time.
    let Ok(_guard) = MethodGuard::new(tag) else {
        return;
    };
    let mut tasks = vec![];
    let requests = list_by(predicate);
    if requests.is_empty() {
        return;
    }
    println!(
        "Entering `{}` with {} pending requests",
        tag,
        requests.len()
    );
    for request in requests.iter() {
        tasks.push(processor(request.clone()));
    }
    let results = join_all(tasks).await;
    let mut success_counter = 0;
    for (req, res) in zip(requests, results) {
        if res.is_success() {
            success_counter += 1;
        }
        res.transition(req);
    }
    println!(
        "Exiting `{}` with {} successful transitions.",
        tag, success_counter
    );
}

/// Accepts an `Accepted` request, returns `ControllersChanged` on success.
/// This function is an exception in that it tries to make _two_ effectful calls.
pub async fn process_accepted(
    request: RequestState,
) -> ProcessingResult<RequestState, RequestState> {
    let RequestState::Accepted { request } = request else {
        println!("Error: list_by Accepted returned bad variant");
        return ProcessingResult::NoProgress;
    };

    // Set controller and memory allocation of migrated canister: the very same call that makes
    // the migration canister its exclusive controller also reserves memory for its canister
    // history (see `MEMORY_RESERVED_FOR_CANISTER_HISTORY`).
    //
    // If the outcome of the call is unknown, then the call is retried (making the migration
    // canister the exclusive controller of a canister is idempotent). If the request fails,
    // then controller recovery inspects the canister to determine whether it must be restored
    // (see `controller_recovery`).
    //
    // Note that a retry of this function (e.g., because the outcome of the call for the replaced
    // canister below is unknown) repeats the call for the migrated canister even if an earlier
    // attempt succeeded. Every such call records one more canister history entry for the
    // migrated canister (possibly evicting older entries), which is covered by the reservation.
    match set_exclusive_controller(
        request.migrated_canister,
        request
            .migrated_canister_memory_allocation
            .map(|memory_allocation| memory_allocation.reserved),
    )
    .await
    {
        ProcessingResult::Success(()) => {}
        ProcessingResult::NoProgress => return ProcessingResult::NoProgress,
        ProcessingResult::FatalFailure(reason) => {
            return ProcessingResult::FatalFailure(RequestState::Failed {
                request,
                recovery_state: RecoveryState::new(),
                reason,
            });
        }
    }

    // Set controller and memory allocation of replaced canister:
    // see the comment on the migrated canister above (the calls that the migration canister
    // performs on the replaced canister include renaming it).
    set_exclusive_controller(
        request.replaced_canister,
        request
            .replaced_canister_memory_allocation
            .map(|memory_allocation| memory_allocation.reserved),
    )
    .await
    .map_success(|()| RequestState::ControllersChanged {
        request: request.clone(),
    })
    .map_failure(|reason| RequestState::Failed {
        request,
        recovery_state: RecoveryState::new(),
        reason,
    })
}

/// Checks that the memory usage of the given canister excluding its canister history
/// did not grow since the request was validated, i.e., that the memory allocation set by the
/// migration canister still covers the maximum possible size of its canister history
/// (see `MEMORY_RESERVED_FOR_CANISTER_HISTORY`). A decrease is harmless.
///
/// This check is vacuous for a request validated by a version of the migration canister
/// that did not manage the memory allocation of the canister yet.
fn memory_usage_did_not_grow(
    memory_allocation: Option<ManagedMemoryAllocation>,
    canister_status: &CanisterStatusResponse,
) -> bool {
    memory_allocation.is_none_or(|memory_allocation| {
        canister_status.memory_usage_excluding_canister_history()
            <= memory_allocation.usage_excluding_canister_history
    })
}

pub async fn process_controllers_changed(
    request: RequestState,
) -> ProcessingResult<RequestState, RequestState> {
    let RequestState::ControllersChanged { request } = request else {
        println!("Error: list_by ControllersChanged returned bad variant");
        return ProcessingResult::NoProgress;
    };

    // These checks are repeated because the canisters may have changed since validation:
    let migrated_canister_status = match canister_status(request.migrated_canister).await {
        ProcessingResult::Success(s) => s,
        ProcessingResult::FatalFailure(_) => {
            return ProcessingResult::FatalFailure(RequestState::Failed {
                request,
                recovery_state: RecoveryState::new(),
                reason: "Migrated canister not found.".to_string(),
            });
        }
        ProcessingResult::NoProgress => return ProcessingResult::NoProgress,
    };
    if migrated_canister_status.status != CanisterStatusType::Stopped {
        return ProcessingResult::FatalFailure(RequestState::Failed {
            request,
            recovery_state: RecoveryState::new(),
            reason: "Migrated canister is not stopped.".to_string(),
        });
    }
    if !migrated_canister_status.ready_for_migration {
        return ProcessingResult::FatalFailure(RequestState::Failed {
            request,
            recovery_state: RecoveryState::new(),
            reason: "Migrated canister is not ready for migration.".to_string(),
        });
    }
    let canister_version = migrated_canister_status.version;
    if canister_version > u64::MAX / 2 {
        return ProcessingResult::FatalFailure(RequestState::Failed {
            request,
            recovery_state: RecoveryState::new(),
            reason: "Migrated canister version is too large.".to_string(),
        });
    }

    let replaced_canister_status = match canister_status(request.replaced_canister).await {
        ProcessingResult::Success(s) => s,
        ProcessingResult::FatalFailure(_) => {
            return ProcessingResult::FatalFailure(RequestState::Failed {
                request,
                recovery_state: RecoveryState::new(),
                reason: "Replaced canister not found.".to_string(),
            });
        }
        ProcessingResult::NoProgress => return ProcessingResult::NoProgress,
    };
    if replaced_canister_status.status != CanisterStatusType::Stopped {
        return ProcessingResult::FatalFailure(RequestState::Failed {
            request,
            recovery_state: RecoveryState::new(),
            reason: "Replaced canister is not stopped.".to_string(),
        });
    }
    match assert_no_snapshots(request.replaced_canister).await {
        ProcessingResult::Success(_) => {}
        ProcessingResult::NoProgress => return ProcessingResult::NoProgress,
        ProcessingResult::FatalFailure(_) => {
            return ProcessingResult::FatalFailure(RequestState::Failed {
                request,
                recovery_state: RecoveryState::new(),
                reason: "Replaced canister has snapshots.".to_string(),
            });
        }
    }

    let required_cycles = migrated_canister_status
        .required_cycles(CYCLES_COST_PER_MIGRATION, MIN_DURATION_UNTIL_FROZEN);
    if migrated_canister_status.cycles < required_cycles {
        return ProcessingResult::FatalFailure(RequestState::Failed {
            request,
            recovery_state: RecoveryState::new(),
            reason: format!(
                "Migrated canister does not have sufficient cycles for the migration ({}) and to not become frozen within {} seconds: {} < {}.",
                CYCLES_COST_PER_MIGRATION,
                MIN_DURATION_UNTIL_FROZEN.as_secs(),
                migrated_canister_status.cycles,
                required_cycles
            ),
        });
    }
    let required_cycles = replaced_canister_status.required_cycles(0, MIN_DURATION_UNTIL_FROZEN);
    if replaced_canister_status.cycles < required_cycles {
        return ProcessingResult::FatalFailure(RequestState::Failed {
            request,
            recovery_state: RecoveryState::new(),
            reason: format!(
                "Replaced canister does not have sufficient cycles to not become frozen within {} seconds: {} < {}.",
                MIN_DURATION_UNTIL_FROZEN.as_secs(),
                replaced_canister_status.cycles,
                required_cycles
            ),
        });
    }

    // The migration canister is the exclusive controller of the migrated and replaced canisters
    // at this point and both of them are stopped. Hence, only the migration canister can change
    // their memory usage from now on (by recording canister history entries for them) and thus
    // it suffices to check here that their memory usage did not grow since validation.
    if !memory_usage_did_not_grow(
        request.migrated_canister_memory_allocation,
        &migrated_canister_status,
    ) {
        return ProcessingResult::FatalFailure(RequestState::Failed {
            request,
            recovery_state: RecoveryState::new(),
            reason: "Migrated canister memory usage grew.".to_string(),
        });
    }
    if !memory_usage_did_not_grow(
        request.replaced_canister_memory_allocation,
        &replaced_canister_status,
    ) {
        return ProcessingResult::FatalFailure(RequestState::Failed {
            request,
            recovery_state: RecoveryState::new(),
            reason: "Replaced canister memory usage grew.".to_string(),
        });
    }

    // Determine history length of migrated canister
    get_canister_info(request.migrated_canister)
        .await
        .map_success(|canister_info_result| RequestState::StoppedAndReady {
            request: request.clone(),
            stopped_since: time(),
            canister_version,
            canister_history_total_num: canister_info_result.total_num_changes,
        })
        .map_failure(|()| RequestState::Failed {
            request,
            recovery_state: RecoveryState::new(),
            reason: "Migrated canister has been deleted".to_string(),
        })
}

pub async fn process_stopped(
    request: RequestState,
) -> ProcessingResult<
    RequestState,
    RequestState, /* Should be `Infallible` but we want `transition` to be available */
> {
    let RequestState::StoppedAndReady {
        request,
        stopped_since,
        canister_version,
        canister_history_total_num,
    } = request
    else {
        println!("Error: list_by StoppedAndReady returned bad variant");
        return ProcessingResult::NoProgress;
    };
    rename_canister(
        request.migrated_canister,
        canister_version,
        request.replaced_canister,
        request.replaced_canister_subnet,
        canister_history_total_num,
        request.caller,
    )
    .await
    .map_success(|_| RequestState::RenamedReplacedCanister {
        request,
        stopped_since,
    })
    .or_retry()
}

pub async fn process_renamed(
    request: RequestState,
) -> ProcessingResult<RequestState, RequestState> {
    let RequestState::RenamedReplacedCanister {
        request,
        stopped_since,
    } = request
    else {
        println!("Error: list_by RenamedReplacedCanister returned bad variant");
        return ProcessingResult::NoProgress;
    };

    migrate_canister(request.migrated_canister, request.replaced_canister_subnet)
        .await
        .map_success(|registry_version| RequestState::UpdatedRoutingTable {
            request,
            stopped_since,
            registry_version,
        })
        .or_retry()
}

pub async fn process_updated(
    request: RequestState,
) -> ProcessingResult<RequestState, RequestState> {
    let RequestState::UpdatedRoutingTable {
        request,
        stopped_since,
        registry_version,
    } = request
    else {
        println!("Error: list_by UpdatedRoutingTable returned bad variant");
        return ProcessingResult::NoProgress;
    };
    // call both subnets
    let ProcessingResult::Success(migrated_canister_subnet_version) =
        get_registry_version(request.migrated_canister_subnet).await
    else {
        return ProcessingResult::NoProgress;
    };
    let ProcessingResult::Success(replaced_canister_subnet_version) =
        get_registry_version(request.replaced_canister_subnet).await
    else {
        return ProcessingResult::NoProgress;
    };
    if migrated_canister_subnet_version.is_some_and(|v| v < registry_version)
        || replaced_canister_subnet_version.is_some_and(|v| v < registry_version)
    {
        return ProcessingResult::NoProgress;
    }
    ProcessingResult::Success(RequestState::RoutingTableChangeAccepted {
        request,
        stopped_since,
    })
}

pub async fn process_routing_table(
    request: RequestState,
) -> ProcessingResult<RequestState, RequestState> {
    let RequestState::RoutingTableChangeAccepted {
        request,
        stopped_since,
    } = request
    else {
        println!("Error: list_by RoutingTableChangeAccepted returned bad variant");
        return ProcessingResult::NoProgress;
    };
    let ProcessingResult::Success(()) =
        delete_canister(request.migrated_canister, request.migrated_canister_subnet).await
    else {
        return ProcessingResult::NoProgress;
    };
    ProcessingResult::Success(RequestState::MigratedCanisterDeleted {
        request,
        stopped_since,
    })
}

pub async fn process_migrated_canister_deleted(
    request: RequestState,
) -> ProcessingResult<RequestState, RequestState> {
    let RequestState::MigratedCanisterDeleted {
        request,
        stopped_since,
    } = request
    else {
        println!("Error: list_by MigratedCanisterDeleted returned bad variant");
        return ProcessingResult::NoProgress;
    };
    // The protocol ensures the following:
    // "The ingress expiry of an ingress message that is actually executed
    // is never more than `MAX_INGRESS_TTL + PERMITTED_DRIFT_AT_VALIDATOR` into the future
    // w.r.t. the subnet time that executed the ingress message.
    // Hence, we must wait for at least `MAX_INGRESS_TTL + PERMITTED_DRIFT_AT_VALIDATOR`
    // and also additionally account for a clock drift between the migrated canister
    // and replaced canister subnet that we bound by 30 seconds.
    let max_subnet_clock_drift_nanos = 30 * 1_000_000_000;
    if time().saturating_sub(stopped_since)
        < MAX_INGRESS_TTL.as_nanos() as u64
            + PERMITTED_DRIFT_AT_VALIDATOR.as_nanos() as u64
            + max_subnet_clock_drift_nanos
    {
        return ProcessingResult::NoProgress;
    }
    // restore controllers and the original memory allocation
    let controllers = request
        .migrated_canister_original_controllers
        .iter()
        .filter(|x| **x != canister_self())
        .cloned()
        .collect::<Vec<Principal>>();
    // The migration canister is the exclusive controller of `request.migrated_canister`
    // and thus the following call cannot fail because of the caller
    // not being a controller.
    // Note that `request.migrated_canister` is the renamed replaced canister at this point
    // and thus we restore the original memory allocation of the replaced canister.
    match set_controllers(
        request.migrated_canister,
        controllers,
        request
            .replaced_canister_memory_allocation
            .map(|memory_allocation| memory_allocation.original),
        request.replaced_canister_subnet,
    )
    .await
    {
        ProcessingResult::Success(())
        | ProcessingResult::FatalFailure(SetControllersError::CanisterNotFound) => {}
        ProcessingResult::NoProgress
        | ProcessingResult::FatalFailure(SetControllersError::Rejected(_)) => {
            return ProcessingResult::NoProgress;
        }
    }
    ProcessingResult::Success(RequestState::RestoredControllers { request })
}

// ----------------------------------------------------------------------------
pub async fn process_all_failed() {
    let Ok(_guard) = MethodGuard::new("failed") else {
        return;
    };
    let requests = list_by(|r| matches!(r, RequestState::Failed { .. }));
    if requests.is_empty() {
        return;
    }
    println!("Entering `failed` with {} pending requests", requests.len());
    let tasks = requests.into_iter().map(|state| async move {
        // A manual retry may still be using an earlier recovery record for either
        // canister. Skip this request until the next tick if either lock is held.
        let migrated = CanisterGuard::new(state.request().migrated_canister).ok()?;
        let replaced = CanisterGuard::new(state.request().replaced_canister).ok()?;
        let result = process_failed(state.clone()).await;
        // Keep both guards until transition has written the new recovery records.
        Some((state, result, [migrated, replaced]))
    });
    let results = join_all(tasks).await;
    let mut success_counter = 0;
    for (req, res, _guards) in results.into_iter().flatten() {
        if res.is_success() {
            success_counter += 1;
        }
        res.transition(req);
    }
    println!(
        "Exiting `failed` with {} successful transitions.",
        success_counter
    );
}

/// Accepts a `Failed` request, returns `EventType::Failed` (together with the canisters
/// whose controller recovery has been aborted) or `RequestState::Failed` with updated
/// recovery state.
async fn process_failed(request: RequestState) -> RecoveryResult {
    let RequestState::Failed {
        request,
        mut recovery_state,
        reason,
    } = request
    else {
        println!("Error: list_failed returned bad variant");
        return RecoveryResult::Unreachable;
    };

    recovery_state.restore_migrated_canister_controllers = controller_recovery(
        recovery_state.restore_migrated_canister_controllers,
        request.migrated_canister,
        request.migrated_canister_original_controllers.clone(),
        // The original memory allocation is restored together with the original controllers
        // (see `controller_recovery`).
        request
            .migrated_canister_memory_allocation
            .map(|memory_allocation| memory_allocation.original),
    )
    .await;
    recovery_state.restore_replaced_canister_controllers = controller_recovery(
        recovery_state.restore_replaced_canister_controllers,
        request.replaced_canister,
        request.replaced_canister_original_controllers.clone(),
        request
            .replaced_canister_memory_allocation
            .map(|memory_allocation| memory_allocation.original),
    )
    .await;

    if recovery_state.is_finished() {
        let mut reason = reason;
        let mut aborted_recoveries = vec![];
        for (canister_id, state, original_controllers, memory_allocation) in [
            (
                request.migrated_canister,
                &recovery_state.restore_migrated_canister_controllers,
                &request.migrated_canister_original_controllers,
                request.migrated_canister_memory_allocation,
            ),
            (
                request.replaced_canister,
                &recovery_state.restore_replaced_canister_controllers,
                &request.replaced_canister_original_controllers,
                request.replaced_canister_memory_allocation,
            ),
        ] {
            if let ControllerRecoveryState::Failed {
                total_num_changes_before,
                reason: recovery_failure,
            } = state
            {
                reason.push_str(&format!(
                    " Restoring the original controllers of canister {canister_id} failed: {recovery_failure} Call `retry_controller_recovery` to retry."
                ));
                aborted_recoveries.push((
                    canister_id,
                    AbortedControllerRecovery {
                        original_controllers: original_controllers.clone(),
                        original_memory_allocation: memory_allocation
                            .map(|memory_allocation| memory_allocation.original),
                        total_num_changes_before: *total_num_changes_before,
                    },
                ));
            }
        }
        RecoveryResult::Success {
            event: EventType::Failed { request, reason },
            aborted_recoveries,
        }
    } else {
        RecoveryResult::InProgress(RequestState::Failed {
            request,
            recovery_state,
            reason,
        })
    }
}

pub async fn process_all_succeeded() {
    let Ok(_guard) = MethodGuard::new("succeeded") else {
        return;
    };
    let requests = list_by(|r| matches!(r, RequestState::RestoredControllers { .. }));
    for request in requests.into_iter() {
        remove_request(&request);
        if let RequestState::RestoredControllers { request } = request {
            let event = EventType::Succeeded { request };
            insert_event(event);
        }
    }
}

#[must_use]
pub enum ProcessingResult<S, F> {
    Success(S),
    NoProgress,
    FatalFailure(F),
}

#[allow(dead_code)]
impl<S, F> ProcessingResult<S, F> {
    pub fn map_success<T>(self, f: impl FnOnce(S) -> T) -> ProcessingResult<T, F> {
        match self {
            ProcessingResult::Success(x) => ProcessingResult::Success(f(x)),
            ProcessingResult::NoProgress => ProcessingResult::NoProgress,
            ProcessingResult::FatalFailure(x) => ProcessingResult::FatalFailure(x),
        }
    }

    pub fn map_failure<T>(self, f: impl FnOnce(F) -> T) -> ProcessingResult<S, T> {
        match self {
            ProcessingResult::Success(x) => ProcessingResult::Success(x),
            ProcessingResult::NoProgress => ProcessingResult::NoProgress,
            ProcessingResult::FatalFailure(x) => ProcessingResult::FatalFailure(f(x)),
        }
    }

    pub fn is_success(&self) -> bool {
        matches!(self, ProcessingResult::Success(_))
    }
    pub fn is_no_progress(&self) -> bool {
        matches!(self, ProcessingResult::NoProgress)
    }
    pub fn is_fatal_failure(&self) -> bool {
        matches!(self, ProcessingResult::FatalFailure(_))
    }
}

impl<S, F> ProcessingResult<S, F>
where
    F: std::fmt::Display,
{
    /// Turns any `FatalFailure` into a `NoProgress`.
    ///
    /// Use for results of infallible calls to ensure retrying in the presence of bugs.
    pub fn or_retry<T>(self) -> ProcessingResult<S, T> {
        match self {
            ProcessingResult::Success(x) => ProcessingResult::Success(x),
            ProcessingResult::NoProgress => ProcessingResult::NoProgress,
            ProcessingResult::FatalFailure(f) => {
                println!("Unreachable: Ignore failure {} and retry.", f);
                ProcessingResult::NoProgress
            }
        }
    }
}

impl<S> ProcessingResult<S, ValidationError> {
    /// Use during validation only, where `NoProgress` should lead to an error.
    pub fn into_result(self, reason: &str) -> Result<S, ValidationError> {
        match self {
            ProcessingResult::Success(s) => Ok(s),
            ProcessingResult::NoProgress => Err(ValidationError::CallFailed {
                reason: reason.to_string(),
            }),
            ProcessingResult::FatalFailure(e) => Err(e),
        }
    }
}

/// Removes the old state from REQUESTS and inserts the new state in the correct
/// collection.
impl ProcessingResult<RequestState, RequestState> {
    fn transition(self, old_state: RequestState) {
        match self {
            ProcessingResult::Success(new_state) => {
                remove_request(&old_state);
                insert_request(new_state);
            }
            ProcessingResult::NoProgress => {}
            // If the transition failed fatally with a RequestState::Failure, we have to process it.
            ProcessingResult::FatalFailure(fail_state) => {
                remove_request(&old_state);
                insert_request(fail_state);
            }
        }
    }
}

enum RecoveryResult {
    /// Controller recovery has completed or been aborted for both the migrated
    /// and replaced canisters: the latter are recorded in `aborted_recoveries`.
    Success {
        event: EventType,
        aborted_recoveries: Vec<(Principal, AbortedControllerRecovery)>,
    },
    InProgress(RequestState),
    Unreachable,
}

// Processing (recovering) a `RequestState::Failure` successfully results in an `Event::Failed`;
// otherwise, the recovery status stored in `RequestState::Failure` is updated.
impl RecoveryResult {
    fn is_success(&self) -> bool {
        match self {
            RecoveryResult::Success { .. } => true,
            RecoveryResult::InProgress(_) => false,
            RecoveryResult::Unreachable => false,
        }
    }

    fn transition(self, old_state: RequestState) {
        match self {
            RecoveryResult::Success {
                event,
                aborted_recoveries,
            } => {
                // Recovery completed or aborted.
                remove_request(&old_state);
                for (canister_id, recovery) in aborted_recoveries {
                    println!(
                        "Aborted controller recovery of canister {} for request {}.",
                        canister_id, old_state
                    );
                    insert_aborted_controller_recovery(canister_id, recovery);
                }
                insert_event(event);
            }
            RecoveryResult::InProgress(new_state) => {
                remove_request(&old_state);
                insert_request(new_state);
            }
            // This arm should be unreachable, but we do not want
            // to trap at runtime.
            RecoveryResult::Unreachable => {
                println!(
                    "We encountered `RecoveryResult::Unreachable` for request {old_state}. This is a bug!"
                );
            }
        }
    }
}
