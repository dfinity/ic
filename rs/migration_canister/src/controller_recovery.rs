use crate::external_interfaces::management::{
    SetControllersError, get_canister_info, set_controllers,
};
use crate::processing::ProcessingResult;
use async_trait::async_trait;
use candid::Principal;
use ic_cdk::api::canister_self;
use ic_cdk_management_canister::CanisterInfoResult;
use serde::{Deserialize, Serialize};

#[async_trait]
trait InternetComputer: Send + Sync {
    fn canister_self(&self) -> Principal;

    async fn get_canister_info(
        &mut self,
        canister_id: Principal,
    ) -> ProcessingResult<CanisterInfoResult, ()>;

    async fn set_controllers(
        &mut self,
        canister_id: Principal,
        controllers: Vec<Principal>,
        memory_allocation: Option<u64>,
    ) -> ProcessingResult<(), SetControllersError>;
}

struct ProductionInternetComputer;

#[async_trait]
impl InternetComputer for ProductionInternetComputer {
    fn canister_self(&self) -> Principal {
        canister_self()
    }

    async fn get_canister_info(
        &mut self,
        canister_id: Principal,
    ) -> ProcessingResult<CanisterInfoResult, ()> {
        get_canister_info(canister_id).await
    }

    async fn set_controllers(
        &mut self,
        canister_id: Principal,
        controllers: Vec<Principal>,
        memory_allocation: Option<u64>,
    ) -> ProcessingResult<(), SetControllersError> {
        set_controllers(
            canister_id,
            controllers,
            memory_allocation,
            Principal::management_canister(),
        )
        .await
    }
}

/// Represents the recovery state for controllers of either migrated or replaced canisters.
/// Such a recovery is needed for a failed request in order to restore
/// the original controllers of migrated or replaced canisters, respectively.
#[derive(Debug, Clone, PartialOrd, Ord, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControllerRecoveryState {
    /// Controller recovery is pending and no progress has been made so far.
    NoProgress,
    /// Controller recovery has been confirmed to be necessary (the migration canister
    /// is the only controller) and the canister history has the specified
    /// number of changes in total (used to derive if controller recovery
    /// succeeded).
    TotalNumChangesBefore(u64),
    /// Controller recovery has completed (or it was not needed to be performed at all).
    Done,
    /// Controller recovery has been aborted because restoring the controllers definitely
    /// failed for the given reason, e.g., because the subnet of the canister could not
    /// accommodate the canister history entry recorded by restoring the controllers.
    /// The migration canister remains the exclusive controller of the canister until
    /// a user retries controller recovery successfully (see `retry_controller_recovery`).
    /// A retry resumes from `TotalNumChangesBefore(total_num_changes_before)`.
    Failed {
        total_num_changes_before: u64,
        reason: String,
    },
}

/// Restores the given controllers of the given canister and, if `memory_allocation`
/// is not `None`, also its memory allocation (in the same call).
///
/// The recovery is only performed if the migration canister is the exclusive controller
/// of the given canister. The migration canister makes itself the exclusive controller
/// and bumps the memory allocation of a canister in one and the same call and thus
/// being the exclusive controller also reveals that the memory allocation must be restored.
/// Whether the migration canister made itself the exclusive controller is determined by
/// inspecting the canister (rather than by tracking the outcome of the corresponding calls)
/// because the outcome of such a call might be unknown: then a later attempt that definitely
/// had no effect does not imply that no earlier attempt took effect. Restoring the original
/// controllers and memory allocation of a canister that the migration canister did not change
/// would overwrite changes that its controllers made after validation.
///
/// If restoring the controllers definitely fails (see `SetControllersError::Rejected`),
/// then controller recovery is aborted, i.e., it transitions to `ControllerRecoveryState::Failed`.
/// An aborted controller recovery must be retried by resuming from
/// `ControllerRecoveryState::TotalNumChangesBefore` with the number of changes recorded
/// in `ControllerRecoveryState::Failed`, and never by starting over from
/// `ControllerRecoveryState::NoProgress`: the outcome of a retry might be unknown, i.e.,
/// the original controllers might have been restored and might have transferred the canister
/// to new controllers since then, who might have started a new migration making the migration
/// canister the exclusive controller of the canister again. Only the number of changes in its
/// canister history reveals that the original controllers have been restored in this case.
pub async fn controller_recovery(
    state: ControllerRecoveryState,
    canister_id: Principal,
    controllers: Vec<Principal>,
    memory_allocation: Option<u64>,
) -> ControllerRecoveryState {
    controller_recovery_internal(
        &mut ProductionInternetComputer,
        state,
        canister_id,
        controllers,
        memory_allocation,
    )
    .await
}

async fn controller_recovery_internal<IC: InternetComputer>(
    ic00: &mut IC,
    state: ControllerRecoveryState,
    canister_id: Principal,
    controllers: Vec<Principal>,
    memory_allocation: Option<u64>,
) -> ControllerRecoveryState {
    match state {
        ControllerRecoveryState::NoProgress => match ic00.get_canister_info(canister_id).await {
            ProcessingResult::Success(canister_info) => {
                if canister_info.controllers == vec![ic00.canister_self()] {
                    ControllerRecoveryState::TotalNumChangesBefore(canister_info.total_num_changes)
                } else {
                    // We only recover controllers if the migration canister is the exclusive controller.
                    ControllerRecoveryState::Done
                }
            }
            ProcessingResult::NoProgress => state,
            // `ProcessingResult::FatalFailure` means that the canister does not exist, and thus
            // we are (trivially) done because there is nothing to recover at this point.
            ProcessingResult::FatalFailure(()) => ControllerRecoveryState::Done,
        },
        ControllerRecoveryState::TotalNumChangesBefore(total_num_changes) => {
            match ic00.get_canister_info(canister_id).await {
                ProcessingResult::Success(canister_info) => {
                    if canister_info.total_num_changes > total_num_changes {
                        // Because the migration canister is the exclusive controller and
                        // the number of changes in canister history increased since last time,
                        // a past update call to restore controllers must have succeeded.
                        ControllerRecoveryState::Done
                    } else {
                        let res = ic00
                            .set_controllers(canister_id, controllers.clone(), memory_allocation)
                            .await;
                        match res {
                            ProcessingResult::Success(_) => ControllerRecoveryState::Done,
                            ProcessingResult::NoProgress => state,
                            // The canister does not exist, and thus we are (trivially) done
                            // because there is nothing to recover at this point.
                            ProcessingResult::FatalFailure(
                                SetControllersError::CanisterNotFound,
                            ) => ControllerRecoveryState::Done,
                            ProcessingResult::FatalFailure(SetControllersError::Rejected(
                                reason,
                            )) => ControllerRecoveryState::Failed {
                                total_num_changes_before: total_num_changes,
                                reason,
                            },
                        }
                    }
                }
                ProcessingResult::NoProgress => state,
                // `ProcessingResult::FatalFailure` means that the canister does not exist, and thus
                // we are (trivially) done because there is nothing to recover at this point.
                ProcessingResult::FatalFailure(()) => ControllerRecoveryState::Done,
            }
        }
        ControllerRecoveryState::Done | ControllerRecoveryState::Failed { .. } => state,
    }
}

#[cfg(test)]
mod test {
    use crate::ControllerRecoveryState;
    use crate::controller_recovery::{
        InternetComputer, ProcessingResult, SetControllersError, controller_recovery_internal,
    };
    use async_trait::async_trait;
    use candid::Principal;
    use ic_cdk_management_canister::CanisterInfoResult;
    use ic_nns_constants::MIGRATION_CANISTER_ID;
    use rand::rngs::StdRng;
    use rand::{RngExt, SeedableRng};
    use std::collections::BTreeMap;

    /// The canister ID to test recovery of.
    const CANISTER_ID: Principal =
        Principal::from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x01]);
    /// The memory allocation of `CANISTER_ID` before recovery.
    const INITIAL_MEMORY_ALLOCATION: u64 = 42;
    /// The memory allocation of `CANISTER_ID` to be restored by recovery.
    const RESTORED_MEMORY_ALLOCATION: u64 = 23;

    struct MockInternetComputer {
        rng: StdRng,
        controllers: BTreeMap<Principal, Vec<Principal>>,
        memory_allocation: BTreeMap<Principal, u64>,
        total_num_changes: BTreeMap<Principal, u64>,
        /// Whether calls to `set_controllers` may be rejected (without taking effect)
        /// with a non-transient reject code.
        reject_set_controllers: bool,
    }

    impl MockInternetComputer {
        /// If some controllers are provided, then
        /// this function creates a mock with a single `CANISTER_ID`
        /// and the given (initial) controllers.
        /// Otherwise, this function creates a mock
        /// with no canisters.
        fn new(seed: u64, controllers: Option<Vec<Principal>>) -> Self {
            let rng = StdRng::seed_from_u64(seed);
            let canister_id = CANISTER_ID;
            match controllers {
                Some(initial_controllers) => {
                    let mut controllers = BTreeMap::new();
                    controllers.insert(canister_id, initial_controllers);
                    let mut memory_allocation = BTreeMap::new();
                    memory_allocation.insert(canister_id, INITIAL_MEMORY_ALLOCATION);
                    let mut total_num_changes = BTreeMap::new();
                    total_num_changes.insert(canister_id, 0);
                    Self {
                        rng,
                        controllers,
                        memory_allocation,
                        total_num_changes,
                        reject_set_controllers: false,
                    }
                }
                None => Self {
                    rng,
                    controllers: BTreeMap::new(),
                    memory_allocation: BTreeMap::new(),
                    total_num_changes: BTreeMap::new(),
                    reject_set_controllers: false,
                },
            }
        }
    }

    #[async_trait]
    impl InternetComputer for MockInternetComputer {
        fn canister_self(&self) -> Principal {
            MIGRATION_CANISTER_ID.get().0
        }

        async fn get_canister_info(
            &mut self,
            canister_id: Principal,
        ) -> ProcessingResult<CanisterInfoResult, ()> {
            if self.rng.random() {
                return ProcessingResult::NoProgress;
            }
            match self.controllers.get(&canister_id) {
                Some(controllers) => {
                    let canister_info = CanisterInfoResult {
                        total_num_changes: *self.total_num_changes.get(&canister_id).unwrap(),
                        recent_changes: vec![],
                        module_hash: None,
                        controllers: controllers.clone(),
                    };
                    ProcessingResult::Success(canister_info)
                }
                None => ProcessingResult::FatalFailure(()),
            }
        }

        async fn set_controllers(
            &mut self,
            canister_id: Principal,
            new_controllers: Vec<Principal>,
            new_memory_allocation: Option<u64>,
        ) -> ProcessingResult<(), SetControllersError> {
            if self.rng.random() {
                return ProcessingResult::NoProgress;
            }
            if self.reject_set_controllers && self.rng.random() {
                return ProcessingResult::FatalFailure(SetControllersError::Rejected(
                    "rejected".to_string(),
                ));
            }
            match self.controllers.get_mut(&canister_id) {
                Some(controllers) => {
                    *controllers = new_controllers;
                    if let Some(new_memory_allocation) = new_memory_allocation {
                        self.memory_allocation
                            .insert(canister_id, new_memory_allocation);
                    }
                    *self.total_num_changes.get_mut(&canister_id).unwrap() += 1;
                    if self.rng.random() {
                        return ProcessingResult::NoProgress;
                    }
                    ProcessingResult::Success(())
                }
                None => ProcessingResult::FatalFailure(SetControllersError::CanisterNotFound),
            }
        }
    }

    #[tokio::test]
    async fn controller_recovery_happy_path() {
        for seed in 0..1_000_000 {
            let mut state = ControllerRecoveryState::NoProgress;
            let canister_id = CANISTER_ID;
            let new_controllers = vec![Principal::anonymous()];

            let mut ic00 =
                MockInternetComputer::new(seed, Some(vec![MIGRATION_CANISTER_ID.get().0]));

            while state != ControllerRecoveryState::Done {
                state = controller_recovery_internal(
                    &mut ic00,
                    state,
                    canister_id,
                    new_controllers.clone(),
                    Some(RESTORED_MEMORY_ALLOCATION),
                )
                .await;
            }

            assert_eq!(
                *ic00.controllers.get(&canister_id).unwrap(),
                new_controllers
            );
            assert_eq!(
                *ic00.memory_allocation.get(&canister_id).unwrap(),
                RESTORED_MEMORY_ALLOCATION
            );
        }
    }

    #[tokio::test]
    async fn controller_recovery_not_controller() {
        for seed in 0..1_000_000 {
            let mut state = ControllerRecoveryState::NoProgress;
            let canister_id = CANISTER_ID;
            let new_controllers = vec![Principal::anonymous()];

            let mut ic00 = MockInternetComputer::new(seed, Some(vec![CANISTER_ID]));

            while state != ControllerRecoveryState::Done {
                state = controller_recovery_internal(
                    &mut ic00,
                    state,
                    canister_id,
                    new_controllers.clone(),
                    Some(RESTORED_MEMORY_ALLOCATION),
                )
                .await;
            }

            // Neither the controllers nor the memory allocation are restored
            // if the migration canister is not the exclusive controller.
            assert_eq!(
                *ic00.controllers.get(&canister_id).unwrap(),
                vec![CANISTER_ID]
            );
            assert_eq!(
                *ic00.memory_allocation.get(&canister_id).unwrap(),
                INITIAL_MEMORY_ALLOCATION
            );
        }
    }

    #[tokio::test]
    async fn controller_recovery_canister_deleted() {
        for seed in 0..1_000_000 {
            let mut state = ControllerRecoveryState::NoProgress;
            let canister_id = CANISTER_ID;
            let new_controllers = vec![Principal::anonymous()];

            let mut ic00 = MockInternetComputer::new(seed, None);

            while state != ControllerRecoveryState::Done {
                state = controller_recovery_internal(
                    &mut ic00,
                    state,
                    canister_id,
                    new_controllers.clone(),
                    Some(RESTORED_MEMORY_ALLOCATION),
                )
                .await;
            }
        }
    }

    #[tokio::test]
    async fn controller_recovery_rejected_and_retried() {
        let mut num_failed = 0;
        for seed in 0..1_000_000 {
            let mut state = ControllerRecoveryState::NoProgress;
            let canister_id = CANISTER_ID;
            let new_controllers = vec![Principal::anonymous()];

            let mut ic00 =
                MockInternetComputer::new(seed, Some(vec![MIGRATION_CANISTER_ID.get().0]));
            ic00.reject_set_controllers = true;

            while !matches!(
                state,
                ControllerRecoveryState::Done | ControllerRecoveryState::Failed { .. }
            ) {
                state = controller_recovery_internal(
                    &mut ic00,
                    state,
                    canister_id,
                    new_controllers.clone(),
                    Some(RESTORED_MEMORY_ALLOCATION),
                )
                .await;
            }

            if let ControllerRecoveryState::Failed {
                total_num_changes_before,
                ..
            } = state
            {
                num_failed += 1;
                // Neither the controllers nor the memory allocation are restored
                // if controller recovery is aborted.
                assert_eq!(
                    *ic00.controllers.get(&canister_id).unwrap(),
                    vec![MIGRATION_CANISTER_ID.get().0]
                );
                assert_eq!(
                    *ic00.memory_allocation.get(&canister_id).unwrap(),
                    INITIAL_MEMORY_ALLOCATION
                );

                // Retrying an aborted controller recovery resumes from the recorded number
                // of changes in canister history.
                ic00.reject_set_controllers = false;
                state = ControllerRecoveryState::TotalNumChangesBefore(total_num_changes_before);
                while state != ControllerRecoveryState::Done {
                    state = controller_recovery_internal(
                        &mut ic00,
                        state,
                        canister_id,
                        new_controllers.clone(),
                        Some(RESTORED_MEMORY_ALLOCATION),
                    )
                    .await;
                    assert!(!matches!(state, ControllerRecoveryState::Failed { .. }));
                }
            }

            assert_eq!(
                *ic00.controllers.get(&canister_id).unwrap(),
                new_controllers
            );
            assert_eq!(
                *ic00.memory_allocation.get(&canister_id).unwrap(),
                RESTORED_MEMORY_ALLOCATION
            );
        }
        // Controller recovery is aborted for a fraction of seeds.
        assert!(num_failed > 0);
    }

    /// The original controllers have been restored by a retry whose outcome was unknown
    /// (and thus the retry has not been recorded as successful). Since then, the canister
    /// has been transferred to new controllers who started a new migration making
    /// the migration canister the exclusive controller of the canister again.
    /// Another retry must not restore the original controllers.
    #[tokio::test]
    async fn controller_recovery_retry_after_canister_transferred() {
        for seed in 0..1_000_000 {
            let canister_id = CANISTER_ID;
            let original_controllers = vec![Principal::anonymous()];

            // The aborted controller recovery recorded zero changes in canister history.
            let mut ic00 =
                MockInternetComputer::new(seed, Some(vec![MIGRATION_CANISTER_ID.get().0]));
            let mut state = ControllerRecoveryState::TotalNumChangesBefore(0);

            // A retry restored the original controllers (one change in canister history),
            // then the original controllers transferred the canister to new controllers
            // (another change) and the new controllers started a migration which made
            // the migration canister the exclusive controller again (another change).
            *ic00.controllers.get_mut(&canister_id).unwrap() = vec![MIGRATION_CANISTER_ID.get().0];
            *ic00.total_num_changes.get_mut(&canister_id).unwrap() = 3;

            while state != ControllerRecoveryState::Done {
                state = controller_recovery_internal(
                    &mut ic00,
                    state,
                    canister_id,
                    original_controllers.clone(),
                    Some(RESTORED_MEMORY_ALLOCATION),
                )
                .await;
            }

            // The canister has not been changed.
            assert_eq!(
                *ic00.controllers.get(&canister_id).unwrap(),
                vec![MIGRATION_CANISTER_ID.get().0]
            );
            assert_eq!(
                *ic00.memory_allocation.get(&canister_id).unwrap(),
                INITIAL_MEMORY_ALLOCATION
            );
            assert_eq!(*ic00.total_num_changes.get(&canister_id).unwrap(), 3);
        }
    }
}
