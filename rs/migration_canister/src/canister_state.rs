//! This module contains the global, stable canister state.
//!
//!

use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    thread::LocalKey,
};

use candid::Principal;
use ic_stable_structures::{
    BTreeMap, Cell as StableCell, DefaultMemoryImpl,
    memory_manager::{MemoryId, MemoryManager, VirtualMemory},
};

use crate::{
    AbortedControllerRecovery, CanisterMigrationArgs, Event, MAX_CONCURRENT_API_CALLS, RequestState,
};

type Memory = VirtualMemory<DefaultMemoryImpl>;

thread_local! {
    static ALLOWLIST: RefCell<Option<Vec<Principal>>> = const { RefCell::new(None) };

    static LOCKS: RefCell<BTreeSet<Lock>> = const {RefCell::new(BTreeSet::new()) };

    static ONGOING_VALIDATIONS: Cell<u64> = const { Cell::new(0) };
    static ONGOING_RECOVERY_RETRIES: Cell<u64> = const { Cell::new(0) };

    static MEMORY_MANAGER: RefCell<MemoryManager<DefaultMemoryImpl>> =
        RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));

    static DISABLED: RefCell<StableCell<bool, Memory>> =
        RefCell::new(StableCell::init(MEMORY_MANAGER.with(|m| m.borrow().get(MemoryId::new(0))), false));

    static REQUESTS: RefCell<BTreeMap<RequestState, (), Memory>> =
        RefCell::new(BTreeMap::init(MEMORY_MANAGER.with(|m| m.borrow().get(MemoryId::new(1)))));

    /// Records for every request in `REQUESTS` the time (IC time in nanos since epoch)
    /// at which it entered `REQUESTS`, i.e., when it was accepted.
    /// An entry is added when a request is first inserted into `REQUESTS` and is
    /// retained across state transitions (which remove and re-insert the request).
    /// It is removed once the request leaves `REQUESTS` for good, i.e., when the
    /// corresponding event is recorded in `HISTORY`.
    static ACCEPTED_TIME: RefCell<BTreeMap<CanisterMigrationArgs, u64, Memory>> =
        RefCell::new(BTreeMap::init(MEMORY_MANAGER.with(|m| m.borrow().get(MemoryId::new(5)))));

    /// Stores timestamps of all successful events in `HISTORY`
    /// that are within the last 24 hours.
    /// It can also store timestamps beyond the last 24 hours
    /// until they are pruned.
    /// The timestamps are represented as a key-value store
    /// with timestamps as keys and their counts as values.
    static LIMITER: RefCell<BTreeMap<u64, u64, Memory>> = RefCell::new(BTreeMap::init(MEMORY_MANAGER.with(|m| m.borrow().get(MemoryId::new(2)))));

    /// Stores all events indexed by their sequence numbers
    /// in the order of creation.
    static HISTORY: RefCell<BTreeMap<u64, Event, Memory>> =
        RefCell::new(BTreeMap::init(MEMORY_MANAGER.with(|m| m.borrow().get(MemoryId::new(3)))));

    /// Caches the index of the last event for a given pair of migrated and replaced canisters.
    static LAST_EVENT: RefCell<BTreeMap<CanisterMigrationArgs, u64, Memory>> =
        RefCell::new(BTreeMap::init(MEMORY_MANAGER.with(|m| m.borrow().get(MemoryId::new(4)))));

    /// Stores, for every canister whose controller recovery has been aborted
    /// (see `ControllerRecoveryState::Failed`), the data needed to retry it
    /// via `retry_controller_recovery`. An entry is removed once a retry succeeds.
    static ABORTED_CONTROLLER_RECOVERIES: RefCell<BTreeMap<Principal, AbortedControllerRecovery, Memory>> =
        RefCell::new(BTreeMap::init(MEMORY_MANAGER.with(|m| m.borrow().get(MemoryId::new(6)))));

    // TODO: consider a fail counter for active requests.
    // This way we see if a request never makes progress which would
    // indicate a bug in this canister or a problem with a subnet.
    // BTreeMap<(Request, Reqstate: String), (Counter: u64, FirstTs: Time, LastTs: Time)>
}

/// Returns the current IC time in nanos since epoch.
///
/// Unit tests do not run inside a canister, where `ic_cdk::api::time` traps,
/// so we fall back to zero there.
#[cfg(not(test))]
fn now() -> u64 {
    ic_cdk::api::time()
}

#[cfg(test)]
fn now() -> u64 {
    0
}

pub fn migrations_disabled() -> bool {
    DISABLED.with_borrow(|x| *x.get())
}

pub fn set_allowlist(arg: Option<Vec<Principal>>) {
    ALLOWLIST.set(arg);
}

pub fn caller_allowed(id: &Principal) -> bool {
    ALLOWLIST.with_borrow(|allowlist| match allowlist {
        Some(allowlist) => allowlist.contains(id),
        None => true,
    })
}

pub fn num_validations() -> u64 {
    ONGOING_VALIDATIONS.get()
}

// ============================== Privileged API ============================== //
pub mod privileged {
    //! This API is only for controllers.
    use crate::canister_state::DISABLED;

    pub fn set_disabled_flag(flag: bool) {
        DISABLED.with_borrow_mut(|x| x.set(flag));
    }
}

// ============================== Request API ============================== //
pub mod requests {
    use candid::Principal;

    use crate::{
        CanisterMigrationArgs, RequestState,
        canister_state::{ACCEPTED_TIME, REQUESTS, now},
    };

    pub fn num_requests() -> u64 {
        REQUESTS.with_borrow(|req| req.len())
    }

    pub fn insert_request(request: RequestState) {
        let args = CanisterMigrationArgs::from(request.request());
        // State transitions remove and re-insert a request, so we must only
        // record the time at which the request was accepted, i.e., first inserted.
        // Requests that were already in flight before this bookkeeping was
        // introduced are backfilled upon their next state transition.
        ACCEPTED_TIME.with_borrow_mut(|a| {
            if !a.contains_key(&args) {
                a.insert(args, now());
            }
        });
        REQUESTS.with_borrow_mut(|r| r.insert(request, ()));
    }

    /// Returns the age in nanos of the request that has been in flight the longest,
    /// or 0 if there is no request in flight.
    pub fn oldest_request_age_nanos() -> u64 {
        let now = now();
        ACCEPTED_TIME
            .with_borrow(|a| a.values().map(|time| now.saturating_sub(time)).max())
            .unwrap_or_default()
    }

    pub fn remove_request(request: &RequestState) {
        let _ = REQUESTS.with_borrow_mut(|r| r.remove(request));
    }

    /// Retrieves all requests of a given variant.
    /// We return vectors rather than iterators because we have to
    /// borrow REQUESTS mutably while iterating over the result.
    pub fn list_by(predicate: impl FnMut(&RequestState) -> bool) -> Vec<RequestState> {
        REQUESTS.with_borrow(|req| req.keys().filter(predicate).collect())
    }

    pub fn find_request(
        migrated_canister: Principal,
        replaced_canister: Principal,
    ) -> Option<RequestState> {
        // We perform a linear scan here which is fine since
        // there can only be at most `RATE_LIMIT` (50) requests
        // at any time.
        let requests: Vec<_> = REQUESTS.with_borrow(|r| {
            r.keys()
                .filter(|x| {
                    x.request().migrated_canister == migrated_canister
                        && x.request().replaced_canister == replaced_canister
                })
                .collect()
        });
        assert!(
            requests.len() <= 1,
            "There should only be a single request for a given pair of migrated and replaced canisters."
        );
        requests.first().cloned()
    }
}

// ============================== Events API ============================== //
pub mod events {
    use crate::{
        CanisterMigrationArgs, Event, EventType,
        canister_state::{ACCEPTED_TIME, HISTORY, LAST_EVENT, LIMITER, now},
    };
    use candid::Principal;

    pub fn insert_event(event: EventType) {
        // Recording an event is the terminal step of a request, i.e., the request
        // has just left `REQUESTS` and thus is not in flight anymore.
        ACCEPTED_TIME.with_borrow_mut(|a| a.remove(&CanisterMigrationArgs::from(event.request())));
        let time = now();
        if let EventType::Succeeded { .. } = event {
            LIMITER.with_borrow_mut(|l| {
                if let Some(count) = l.remove(&time) {
                    l.insert(time, count + 1);
                } else {
                    l.insert(time, 1);
                }
            });
        }
        let event = Event { time, event };
        let args = CanisterMigrationArgs::from(&event);
        let idx = HISTORY.with_borrow_mut(|h| {
            let idx = h.len();
            h.insert(idx, event);
            idx
        });
        LAST_EVENT.with_borrow_mut(|l| {
            l.insert(args, idx);
        });
    }

    pub fn history_len() -> u64 {
        HISTORY.with_borrow(|h| h.len())
    }

    pub fn find_last_event(
        migrated_canister: Principal,
        replaced_canister: Principal,
    ) -> Option<Event> {
        let idx = LAST_EVENT.with_borrow(|l| {
            let args = CanisterMigrationArgs {
                migrated_canister,
                replaced_canister,
            };
            l.get(&args)
        });
        if let Some(idx) = idx {
            HISTORY.with_borrow(|h| {
                let event = h.get(&idx);
                if event.is_none() {
                    println!("Missing event for migrated_canister={} and replaced_canister={} with idx={} in history! This is a bug!", migrated_canister, replaced_canister, idx);
                }
                event
            })
        } else {
            None
        }
    }
}

// ============================== Aborted controller recoveries API ============================== //
pub mod aborted_controller_recoveries {
    use candid::Principal;

    use crate::{AbortedControllerRecovery, canister_state::ABORTED_CONTROLLER_RECOVERIES};

    pub fn insert_aborted_controller_recovery(
        canister_id: Principal,
        recovery: AbortedControllerRecovery,
    ) {
        ABORTED_CONTROLLER_RECOVERIES.with_borrow_mut(|r| r.insert(canister_id, recovery));
    }

    pub fn get_aborted_controller_recovery(
        canister_id: Principal,
    ) -> Option<AbortedControllerRecovery> {
        ABORTED_CONTROLLER_RECOVERIES.with_borrow(|r| r.get(&canister_id))
    }

    pub fn remove_aborted_controller_recovery(canister_id: Principal) {
        ABORTED_CONTROLLER_RECOVERIES.with_borrow_mut(|r| r.remove(&canister_id));
    }

    pub fn num_aborted_controller_recoveries() -> u64 {
        ABORTED_CONTROLLER_RECOVERIES.with_borrow(|r| r.len())
    }
}

// ============================== Limiter ============================== //
pub mod limiter {
    use crate::canister_state::LIMITER;
    use ic_cdk::api::time;

    fn past_24_h_cutoff() -> u64 {
        let now = time();
        let nanos_in_24_h = 24 * 60 * 60 * 1_000_000_000;
        now.saturating_sub(nanos_in_24_h)
    }

    fn prune_limiter() {
        let cutoff = past_24_h_cutoff();
        LIMITER.with_borrow_mut(|l| {
            while let Some((time, _)) = l.first_key_value() {
                if time < cutoff {
                    l.pop_first();
                } else {
                    break;
                }
            }
        });
    }

    pub fn num_successes_in_past_24_h() -> u64 {
        prune_limiter();
        LIMITER.with_borrow(|l| {
            let mut total = 0;
            for entry in l.iter() {
                total += entry.value();
            }
            total
        })
    }
}

// ============================== Locks ============================== //

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Lock {
    Canister(Principal),
    Method(String),
}

/// A way to acquire locks before performing async calls referring to a canister.
pub struct CanisterGuard {
    canister_id: Principal,
}

impl CanisterGuard {
    pub fn new(canister_id: Principal) -> Result<Self, String> {
        let lock = Lock::Canister(canister_id);
        LOCKS.with_borrow_mut(|locks| {
            if locks.contains(&lock) {
                return Err("Failed to acquire lock".to_string());
            }
            locks.insert(lock);
            Ok(Self { canister_id })
        })
    }
}

impl Drop for CanisterGuard {
    fn drop(&mut self) {
        let lock = Lock::Canister(self.canister_id);
        LOCKS.with_borrow_mut(|locks| locks.remove(&lock));
    }
}

/// A way to acquire locks before entering a critical section which may only
/// run once at any given time.
pub struct MethodGuard {
    id: String,
}

impl MethodGuard {
    pub fn new(tag: &str) -> Result<Self, String> {
        let id = String::from(tag);
        let lock = Lock::Method(id.clone());
        LOCKS.with_borrow_mut(|locks| {
            if locks.contains(&lock) {
                return Err("Failed to acquire lock".to_string());
            }
            locks.insert(lock);
            Ok(Self { id })
        })
    }
}

impl Drop for MethodGuard {
    fn drop(&mut self) {
        let lock = Lock::Method(self.id.clone());
        LOCKS.with_borrow_mut(|locks| locks.remove(&lock));
    }
}

pub struct ApiCallGuard(&'static LocalKey<Cell<u64>>);

impl ApiCallGuard {
    pub fn for_validation() -> Option<Self> {
        Self::acquire(&ONGOING_VALIDATIONS)
    }

    pub fn for_recovery_retry() -> Option<Self> {
        Self::acquire(&ONGOING_RECOVERY_RETRIES)
    }

    fn acquire(counter: &'static LocalKey<Cell<u64>>) -> Option<Self> {
        if ONGOING_VALIDATIONS.get() + ONGOING_RECOVERY_RETRIES.get() >= MAX_CONCURRENT_API_CALLS {
            return None;
        }
        counter.set(counter.get() + 1);
        Some(Self(counter))
    }
}

impl Drop for ApiCallGuard {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}
