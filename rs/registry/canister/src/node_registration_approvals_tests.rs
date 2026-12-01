use super::*;
use std::time::UNIX_EPOCH;

fn node_operator(id: u64) -> PrincipalId {
    PrincipalId::new_user_test_id(id)
}

fn node(id: u64) -> NodeId {
    NodeId::from(PrincipalId::new_node_test_id(id))
}

fn some_time() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_700_000_000)
}

#[test]
fn test_approval_expires_after_lifetime() {
    // Step 1: Prepare the world.
    let now = some_time();

    // Step 2: Run the code under test.
    approve_node_registration(now, node_operator(1), node(1));

    // Step 3: Verify results.
    assert_eq!(
        get_node_registration_approval_expiration(node_operator(1), node(1)),
        Some(now + APPROVAL_LIFETIME),
    );
    assert_eq!(
        get_node_registration_approval_expiration(node_operator(1), node(2)),
        None,
    );
}

#[test]
fn test_approving_again_renews_approval() {
    // Step 1: Prepare the world.
    let first_approval_time = some_time();
    let second_approval_time = first_approval_time + Duration::from_secs(60 * 60);
    approve_node_registration(first_approval_time, node_operator(1), node(1));

    // Step 2: Run the code under test.
    approve_node_registration(second_approval_time, node_operator(1), node(1));

    // Step 3: Verify results.
    assert_eq!(
        get_node_registration_approval_expiration(node_operator(1), node(1)),
        Some(second_approval_time + APPROVAL_LIFETIME),
    );
}

#[test]
fn test_approvals_of_different_node_operators_are_independent() {
    // Step 1: Prepare the world.
    let now = some_time();
    let later = now + Duration::from_secs(60);
    approve_node_registration(now, node_operator(1), node(1));

    // Step 2: Run the code under test. Another node operator approves the same
    // node, and then removes its approval.
    approve_node_registration(later, node_operator(2), node(1));
    remove_node_registration_approval(node_operator(2), node(1));

    // Step 3: Verify results. The first node operator's approval is untouched.
    assert_eq!(
        get_node_registration_approval_expiration(node_operator(1), node(1)),
        Some(now + APPROVAL_LIFETIME),
    );
    assert_eq!(
        get_node_registration_approval_expiration(node_operator(2), node(1)),
        None,
    );
}

#[test]
fn test_remove_approval() {
    // Step 1: Prepare the world.
    let now = some_time();
    approve_node_registration(now, node_operator(1), node(1));
    approve_node_registration(now, node_operator(1), node(2));

    // Step 2: Run the code under test.
    remove_node_registration_approval(node_operator(1), node(1));

    // Step 3: Verify results.
    assert_eq!(
        get_node_registration_approval_expiration(node_operator(1), node(1)),
        None,
    );
    assert_eq!(
        get_node_registration_approval_expiration(node_operator(1), node(2)),
        Some(now + APPROVAL_LIFETIME),
    );
}

/// Node operator 1 approves nodes 0, 1, ... one second apart, until it has
/// the maximum number of approvals. Returns when the last one was approved.
fn fill_up_approvals_of_node_operator_1(start: SystemTime) -> SystemTime {
    let mut now = start;
    for i in 0..MAX_OPEN_APPROVALS_PER_NODE_OPERATOR as u64 {
        now = start + Duration::from_secs(i);
        approve_node_registration(now, node_operator(1), node(i));
    }
    now
}

#[test]
fn test_approving_one_too_many_drops_oldest_approval() {
    // Step 1: Prepare the world.
    let start = some_time();
    let last_approval_time = fill_up_approvals_of_node_operator_1(start);
    let new_node = node(MAX_OPEN_APPROVALS_PER_NODE_OPERATOR as u64);
    let now = last_approval_time + Duration::from_secs(1);

    // Step 2: Run the code under test.
    approve_node_registration(now, node_operator(1), new_node);

    // Step 3: Verify results. Node 0 was approved first, so its approval is
    // gone. The others, and the new one, remain.
    assert_eq!(
        get_node_registration_approval_expiration(node_operator(1), node(0)),
        None,
    );
    assert_eq!(
        get_node_registration_approval_expiration(node_operator(1), node(1)),
        Some(start + Duration::from_secs(1) + APPROVAL_LIFETIME),
    );
    assert_eq!(
        get_node_registration_approval_expiration(node_operator(1), new_node),
        Some(now + APPROVAL_LIFETIME),
    );
}

#[test]
fn test_renewing_when_full_drops_nothing() {
    // Step 1: Prepare the world.
    let start = some_time();
    let last_approval_time = fill_up_approvals_of_node_operator_1(start);
    let now = last_approval_time + Duration::from_secs(1);

    // Step 2: Run the code under test. Renew the oldest approval.
    approve_node_registration(now, node_operator(1), node(0));

    // Step 3: Verify results. All approvals remain; node 0's is renewed.
    for i in 0..MAX_OPEN_APPROVALS_PER_NODE_OPERATOR as u64 {
        assert!(
            get_node_registration_approval_expiration(node_operator(1), node(i)).is_some(),
            "approval of node {i} is missing"
        );
    }
    assert_eq!(
        get_node_registration_approval_expiration(node_operator(1), node(0)),
        Some(now + APPROVAL_LIFETIME),
    );
}

#[test]
fn test_full_node_operator_does_not_affect_others() {
    // Step 1: Prepare the world.
    let start = some_time();
    let last_approval_time = fill_up_approvals_of_node_operator_1(start);
    let now = last_approval_time + Duration::from_secs(1);

    // Step 2: Run the code under test.
    approve_node_registration(now, node_operator(2), node(0));

    // Step 3: Verify results. Nothing of node operator 1 was dropped.
    assert_eq!(
        get_node_registration_approval_expiration(node_operator(1), node(0)),
        Some(start + APPROVAL_LIFETIME),
    );
    assert_eq!(
        get_node_registration_approval_expiration(node_operator(2), node(0)),
        Some(now + APPROVAL_LIFETIME),
    );
}

#[test]
fn test_expired_approvals_are_removed_on_next_approval() {
    // Step 1: Prepare the world.
    let now = some_time();
    approve_node_registration(now, node_operator(1), node(1));
    let after_expiration = now + APPROVAL_LIFETIME;

    // Step 2: Run the code under test.
    approve_node_registration(after_expiration, node_operator(1), node(2));

    // Step 3: Verify results.
    assert_eq!(
        get_node_registration_approval_expiration(node_operator(1), node(1)),
        None,
    );
    assert_eq!(
        get_node_registration_approval_expiration(node_operator(1), node(2)),
        Some(after_expiration + APPROVAL_LIFETIME),
    );
}
