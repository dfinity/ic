//! Approvals that let a node register itself.
//!
//! Usually, the node operator sends `add_node`. Alternatively, the node itself
//! can send `add_node`, signed with its own node signing key, and name its node
//! operator in `AddNodePayload::node_operator`. That only succeeds if the named
//! node operator approved the node's ID beforehand, using `approve_add_node`.
//!
//! An approval reserves nothing. The node operator's quotas and rate limits are
//! charged when `add_node` succeeds, which also uses up the approval. An
//! approval that is never used expires after `APPROVAL_LIFETIME`.
//!
//! Approvals are kept in this canister's heap memory, not in the registry,
//! because they are short-lived and nothing outside this canister reads them.
//! They are lost when the canister is upgraded; node operators then approve
//! again.

use ic_base_types::{NodeId, PrincipalId};
use ic_nervous_system_common::ONE_DAY_SECONDS;
use std::{
    cell::RefCell,
    collections::BTreeMap,
    time::{Duration, SystemTime},
};

/// How long an approval stays valid. Approving the same node again renews it.
///
/// This is long enough for a node operator to approve a node by hand after the
/// node has displayed its ID, and for the node to retry `add_node` until that
/// approval arrives.
pub(crate) const APPROVAL_LIFETIME: Duration = Duration::from_secs(ONE_DAY_SECONDS);

/// The number of unexpired approvals a node operator may have at any time.
/// When a node operator approves one more node, its oldest approval is dropped.
/// This bounds the memory that approvals can take up.
///
/// It is above the largest burst of `add_node` calls that the regular node
/// operator rate limiter allows (140), so it does not get in the way of normal
/// onboarding.
pub(crate) const MAX_OPEN_APPROVALS_PER_NODE_OPERATOR: usize = 200;

thread_local! {
    /// For each node operator, maps the IDs of the nodes it approved to when
    /// each approval expires.
    ///
    /// `add_node` finds an approval directly, because the node names its node
    /// operator.
    static APPROVALS: RefCell<BTreeMap<PrincipalId, BTreeMap<NodeId, SystemTime>>> =
        const { RefCell::new(BTreeMap::new()) };
}

/// Records that `node_operator_id` allows the node `node_id` to register
/// itself, until `now + APPROVAL_LIFETIME`.
///
/// Approving a node that is already approved renews the approval. Approvals of
/// the same node by different node operators do not affect one another.
///
/// If the node operator already has `MAX_OPEN_APPROVALS_PER_NODE_OPERATOR`
/// unexpired approvals for other nodes, the one that expires first is dropped.
pub(crate) fn approve_node_registration(
    now: SystemTime,
    node_operator_id: PrincipalId,
    node_id: NodeId,
) {
    APPROVALS.with_borrow_mut(|approvals| {
        let approvals_of_node_operator = approvals.entry(node_operator_id).or_default();
        approvals_of_node_operator.retain(|_node_id, expiration| *expiration > now);

        let is_renewal = approvals_of_node_operator.contains_key(&node_id);
        let is_full = approvals_of_node_operator.len() >= MAX_OPEN_APPROVALS_PER_NODE_OPERATOR;
        if !is_renewal && is_full {
            remove_oldest_approval(approvals_of_node_operator);
        }

        let _previous_expiration =
            approvals_of_node_operator.insert(node_id, now + APPROVAL_LIFETIME);
    });
}

/// Returns when the approval of `node_id` by `node_operator_id` expires, or
/// `None` if there is no such approval. The result may lie in the past.
pub(crate) fn get_node_registration_approval_expiration(
    node_operator_id: PrincipalId,
    node_id: NodeId,
) -> Option<SystemTime> {
    APPROVALS.with_borrow(|approvals| approvals.get(&node_operator_id)?.get(&node_id).copied())
}

/// Removes the approval of `node_id` by `node_operator_id`, if there is one.
/// Called once the node has registered.
pub(crate) fn remove_node_registration_approval(node_operator_id: PrincipalId, node_id: NodeId) {
    APPROVALS.with_borrow_mut(|approvals| {
        let Some(approvals_of_node_operator) = approvals.get_mut(&node_operator_id) else {
            return;
        };

        let _removed_expiration = approvals_of_node_operator.remove(&node_id);
        if approvals_of_node_operator.is_empty() {
            let _removed_approvals = approvals.remove(&node_operator_id);
        }
    });
}

/// Removes the approval that expires first. All approvals last equally long, so
/// that is the one given (or renewed) longest ago.
fn remove_oldest_approval(approvals_of_node_operator: &mut BTreeMap<NodeId, SystemTime>) {
    let oldest_node_id = approvals_of_node_operator
        .iter()
        .min_by_key(|(_node_id, expiration)| **expiration)
        .map(|(node_id, _expiration)| *node_id);

    if let Some(oldest_node_id) = oldest_node_id {
        let _removed_expiration = approvals_of_node_operator.remove(&oldest_node_id);
    }
}

#[cfg(test)]
#[path = "node_registration_approvals_tests.rs"]
mod tests;
