//! Node operator approvals that let a node send `add_node` itself; see
//! `AddNodePayload::node_operator_id`.
//!
//! Approvals are transient state of the registration flow: the node operator
//! approves a node while installing it, and the node registers moments later.
//! If anything goes wrong, the node operator simply approves again. So
//! approvals live in heap memory, not in the registry, and are lost on upgrade.

use crate::rate_limits::NODE_OPERATOR_MAX_SPIKE;
use ic_base_types::{NodeId, PrincipalId};
use ic_nervous_system_common::ONE_HOUR_SECONDS;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    time::{Duration, SystemTime},
};

/// How long an approval is valid. The node registers moments after it is
/// approved; an hour leaves room for retries, e.g. after a restart.
pub(crate) const APPROVAL_LIFETIME: Duration = Duration::from_secs(ONE_HOUR_SECONDS);

/// The most unexpired approvals a node operator can have. When full, approving
/// another node drops the oldest approval. This bounds memory. Equal to the
/// largest `add_node` burst the node operator rate limiter allows, so it does
/// not get in the way of bulk installation.
pub(crate) const MAX_OPEN_APPROVALS_PER_NODE_OPERATOR: usize = NODE_OPERATOR_MAX_SPIKE as usize;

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

        let _previous_expiration =
            approvals_of_node_operator.insert(node_id, now + APPROVAL_LIFETIME);

        // Drop excess.
        let drop_count = approvals_of_node_operator
            .len()
            .saturating_sub(MAX_OPEN_APPROVALS_PER_NODE_OPERATOR);
        debug_assert!(drop_count <= 1, "{node_operator_id}: {drop_count}");
        for _ in 0..drop_count {
            remove_earliest_expiring_approval(approvals_of_node_operator, node_id);
        }
        debug_assert!(
            approvals_of_node_operator.len() <= MAX_OPEN_APPROVALS_PER_NODE_OPERATOR,
            "{node_operator_id}",
        );
    });
}

/// Whether `node_operator_id` approved `node_id` and that approval is still
/// valid at `now`.
pub(crate) fn is_node_registration_approved(
    node_operator_id: PrincipalId,
    node_id: NodeId,
    now: SystemTime,
) -> bool {
    get_node_registration_approval_expiration_time(node_operator_id, node_id)
        .is_some_and(|expiration_time| now < expiration_time)
}

/// Returns when `node_operator_id`'s approval of `node_id` expires, or `None` if
/// there is no such approval. The result may lie in the past.
pub(crate) fn get_node_registration_approval_expiration_time(
    node_operator_id: PrincipalId,
    node_id: NodeId,
) -> Option<SystemTime> {
    APPROVALS.with_borrow(|approvals| approvals.get(&node_operator_id)?.get(&node_id).copied())
}

/// Removes `node_operator_id`'s approval of `node_id`, if there is one.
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

/// Removes the oldest approval, other than `node_id_to_keep`'s. All approvals
/// last equally long, so the oldest expires first. Approvals made in the same
/// round expire at the same time, so `node_id_to_keep` protects the one just
/// made.
fn remove_earliest_expiring_approval(
    approvals_of_node_operator: &mut BTreeMap<NodeId, SystemTime>,
    node_id_to_keep: NodeId,
) {
    let oldest_node_id = approvals_of_node_operator
        // A linear scan is fine: there are at most
        // MAX_OPEN_APPROVALS_PER_NODE_OPERATOR entries.
        .iter()
        .filter(|(node_id, _expiration)| **node_id != node_id_to_keep)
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
