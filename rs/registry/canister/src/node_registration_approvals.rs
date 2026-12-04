//! Node operator approvals that let a node send `add_node` itself; see
//! `AddNodePayload::node_operator_id`.
//!
//! Approvals live in heap memory, not in the registry: they last at most a
//! day and only this canister reads them, so storing them in the registry
//! would only create registry versions that every node replicates. They are
//! lost on upgrade, which is fine, because node operators can simply approve
//! again.

use ic_base_types::{NodeId, PrincipalId};
use ic_nervous_system_common::ONE_DAY_SECONDS;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    time::{Duration, SystemTime},
};

/// How long an approval is valid.
pub(crate) const APPROVAL_LIFETIME: Duration = Duration::from_secs(ONE_DAY_SECONDS);

/// Bounds memory. When full, the oldest approval is dropped. Above the largest
/// `add_node` burst the rate limiter allows (140).
pub(crate) const MAX_OPEN_APPROVALS_PER_NODE_OPERATOR: usize = 200;

thread_local! {
    /// Node operator -> approved node -> expiration.
    static APPROVALS: RefCell<BTreeMap<PrincipalId, BTreeMap<NodeId, SystemTime>>> =
        const { RefCell::new(BTreeMap::new()) };
}

/// Approves `node_id` until `now + APPROVAL_LIFETIME`. Drops expired approvals
/// and, if the node operator is full, its oldest one.
pub(crate) fn approve_node_registration(
    node_operator_id: PrincipalId,
    node_id: NodeId,
    now: SystemTime,
) {
    APPROVALS.with_borrow_mut(|approvals| {
        let approvals_of_node_operator = approvals.entry(node_operator_id).or_default();

        // Delete expired approvals, so that the limit below counts only
        // unexpired ones.
        approvals_of_node_operator.retain(|_node_id, expiration| *expiration > now);

        let is_renewal = approvals_of_node_operator.contains_key(&node_id);
        let is_full = approvals_of_node_operator.len() >= MAX_OPEN_APPROVALS_PER_NODE_OPERATOR;
        if !is_renewal && is_full {
            remove_earliest_expiring_approval(approvals_of_node_operator);
        }

        let _previous_expiration =
            approvals_of_node_operator.insert(node_id, now + APPROVAL_LIFETIME);
    });
}

/// The result may lie in the past.
pub(crate) fn get_node_registration_approval_expiration_time(
    node_operator_id: PrincipalId,
    node_id: NodeId,
) -> Option<SystemTime> {
    APPROVALS.with_borrow(|approvals| approvals.get(&node_operator_id)?.get(&node_id).copied())
}

/// Does nothing if there is no such approval.
pub(crate) fn remove_node_registration_approval(node_operator_id: PrincipalId, node_id: NodeId) {
    APPROVALS.with_borrow_mut(|approvals| {
        let Some(approvals_of_node_operator) = approvals.get_mut(&node_operator_id) else {
            return;
        };

        let _removed_expiration = approvals_of_node_operator.remove(&node_id);

        // Drop the node operator's entry once it has no approvals left.
        if approvals_of_node_operator.is_empty() {
            let _removed_approvals = approvals.remove(&node_operator_id);
        }
    });
}

/// All approvals last equally long, so this removes the oldest one.
fn remove_earliest_expiring_approval(
    approvals_of_node_operator: &mut BTreeMap<NodeId, SystemTime>,
) {
    let oldest_node_id = approvals_of_node_operator
        // A linear scan is fine: there are at most
        // MAX_OPEN_APPROVALS_PER_NODE_OPERATOR entries.
        .iter()
        .min_by_key(|(_node_id, expiration)| **expiration)
        .map(|(node_id, _expiration)| *node_id);

    if let Some(oldest_node_id) = oldest_node_id {
        let removed_expiration = approvals_of_node_operator.remove(&oldest_node_id);
        debug_assert!(removed_expiration.is_some(), "{oldest_node_id}");
    }
}

#[cfg(test)]
#[path = "node_registration_approvals_tests.rs"]
mod tests;
