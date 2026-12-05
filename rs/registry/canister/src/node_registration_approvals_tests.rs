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
    approve_node_registration(node_operator(1), node(42), now);

    // Step 3: Verify results.
    assert_eq!(
        get_node_registration_approval_expiration_time(node_operator(1), node(42)),
        Some(now + APPROVAL_LIFETIME),
    );
    assert_eq!(
        get_node_registration_approval_expiration_time(node_operator(1), node(43)),
        None,
    );
}

#[test]
fn test_approving_again_renews_approval() {
    // Step 1: Prepare the world.
    let first_approval_time = some_time();
    let second_approval_time = first_approval_time + APPROVAL_LIFETIME / 2;
    approve_node_registration(node_operator(1), node(42), first_approval_time);

    // Step 2: Run the code under test.
    approve_node_registration(node_operator(1), node(42), second_approval_time);

    // Step 3: Verify results.
    assert_eq!(
        get_node_registration_approval_expiration_time(node_operator(1), node(42)),
        Some(second_approval_time + APPROVAL_LIFETIME),
    );
}

#[test]
fn test_approvals_of_different_node_operators_are_independent() {
    // Step 1: Prepare the world.
    let now = some_time();
    let later = now + Duration::from_secs(60);
    approve_node_registration(node_operator(1), node(42), now);

    // Step 2: Run the code under test. Node operator 2 approves and removes.
    approve_node_registration(node_operator(2), node(42), later);
    remove_node_registration_approval(node_operator(2), node(42));

    // Step 3: Verify results. Node operator 1 is unaffected.
    assert_eq!(
        get_node_registration_approval_expiration_time(node_operator(1), node(42)),
        Some(now + APPROVAL_LIFETIME),
    );
    assert_eq!(
        get_node_registration_approval_expiration_time(node_operator(2), node(42)),
        None,
    );
}

#[test]
/// The oldest approval gets dropped when things get full.
fn test_overflow() {
    // Step 1: Prepare the world. Fill up node operator 1's approvals, one
    // second apart, so node 0 is the oldest.
    let start = some_time();
    let approval_count = MAX_OPEN_APPROVALS_PER_NODE_OPERATOR as u64;
    for i in 0..approval_count {
        approve_node_registration(node_operator(1), node(i), start + Duration::from_secs(i));
    }
    let new_node = node(approval_count);
    let now = start + Duration::from_secs(approval_count);

    // Step 2: Run the code under test.
    // This approval is doomed, but it's still alive.
    assert_eq!(
        get_node_registration_approval_expiration_time(node_operator(1), node(0)),
        Some(start + APPROVAL_LIFETIME),
    );

    // This is the "straw that broke the camel's back". As a result, node(0)'s approval
    // gets thrown under a bus. (Sorry for the mixed metaphors.)
    approve_node_registration(node_operator(1), new_node, now);

    // Step 3: Verify results. Node 0, the oldest, is dropped.
    // Doh! The oldest approval got dropped.
    assert_eq!(
        get_node_registration_approval_expiration_time(node_operator(1), node(0)),
        None,
    );

    // Other approvals are intact.
    assert_eq!(
        get_node_registration_approval_expiration_time(node_operator(1), node(1)),
        Some(start + Duration::from_secs(1) + APPROVAL_LIFETIME),
    );
    // Especially the newest one.
    assert_eq!(
        get_node_registration_approval_expiration_time(node_operator(1), new_node),
        Some(now + APPROVAL_LIFETIME),
    );
}

#[test]
/// Approvals in the same round share a timestamp. A new approval must not be
/// the one dropped, even if it would win the tie.
fn test_overflow_with_equal_approval_times() {
    // Step 1: Prepare the world. Fill up node operator 1's approvals, all at
    // the same time.
    let now = some_time();
    let approval_count = MAX_OPEN_APPROVALS_PER_NODE_OPERATOR as u64;
    for i in 1..=approval_count {
        approve_node_registration(node_operator(1), node(i), now);
    }
    // Sorts before all the others.
    let new_node = node(0);

    // Step 2: Run the code under test.
    approve_node_registration(node_operator(1), new_node, now);

    // Step 3: Verify results. The new approval is kept, and an old one is
    // dropped instead.
    assert_eq!(
        get_node_registration_approval_expiration_time(node_operator(1), new_node),
        Some(now + APPROVAL_LIFETIME),
    );
    let remaining_old_approval_count = (1..=approval_count)
        .filter(|i| {
            get_node_registration_approval_expiration_time(node_operator(1), node(*i)).is_some()
        })
        .count();
    assert_eq!(
        remaining_old_approval_count,
        MAX_OPEN_APPROVALS_PER_NODE_OPERATOR - 1
    );
}
