use super::*;
use ic_base_types::SubnetId;
use ic_registry_routing_table::CanisterIdRange;
use ic_test_utilities_types::ids::subnet_test_id;
use maplit::btreemap;
use std::collections::BTreeMap;

lazy_static! {
    static ref MOTHER_SUBNET_ID: SubnetId = {
        let (_, subnet_id) = *MAINNET_PREVIOUS_SHARD_LAST_ENTRY;
        subnet_id
    };
    static ref NEIGHBOUR_SUBNET_ID: SubnetId = subnet_test_id(2);
}

fn new_canister_id_range(start: u64, end: u64) -> CanisterIdRange {
    CanisterIdRange {
        start: CanisterId::from_u64(start),
        end: CanisterId::from_u64(end),
    }
}

/// Returns a registry that only contains routing table shards, one per element of `shards`
/// (start, entries).
fn new_registry_with_shards(shards: Vec<(u64, BTreeMap<CanisterIdRange, SubnetId>)>) -> Registry {
    let mutations = shards
        .into_iter()
        .map(|(start, entries)| {
            let shard = RoutingTable::try_from(entries).unwrap();
            insert(
                make_canister_ranges_key(CanisterId::from_u64(start)),
                PbRoutingTable::from(shard).encode_to_vec(),
            )
        })
        .collect::<Vec<RegistryMutation>>();

    let mut registry = Registry::new();
    registry.apply_mutations_for_test(mutations);
    registry
}

/// The relevant part of the mainnet routing table shards, as described in the module docs.
fn new_registry_with_mainnet_misplaced_shard() -> Registry {
    new_registry_with_shards(vec![
        (
            0,
            btreemap! { new_canister_id_range(0x30_0000, 0x3f_ffff) => *MOTHER_SUBNET_ID },
        ),
        (
            0x30_399c,
            btreemap! { new_canister_id_range(0x40_0000, 0x4f_ffff) => *NEIGHBOUR_SUBNET_ID },
        ),
    ])
}

fn subnet_of_canister(registry: &Registry, canister_index: u64) -> Option<SubnetId> {
    let canister_id = CanisterId::from_u64(canister_index);
    registry
        .get_subnet_for_canister(&canister_id.get())
        .ok()
        .and_then(|response| response.subnet_id)
        .map(SubnetId::from)
}

#[test]
fn test_move_mainnet_misplaced_routing_table_shard() {
    // Step 1: Prepare the world.
    let mut registry = new_registry_with_mainnet_misplaced_shard();
    let misplaced_shard_key = make_canister_ranges_key(CanisterId::from_u64(0x30_399c));
    let corrected_shard_key = make_canister_ranges_key(CanisterId::from_u64(0x40_0000));
    let misplaced_shard_value = registry
        .get(misplaced_shard_key.as_bytes(), registry.latest_version())
        .unwrap()
        .value;
    // This is the defect being fixed.
    assert_eq!(subnet_of_canister(&registry, 0x30_399c), None);

    // Step 2: Call the code under test.
    let mutations = fix_broken_routing_table_shard_key(&registry);

    // Step 3: Verify results.

    // Step 3.1: Inspect the mutations.
    assert_eq!(
        mutations,
        vec![
            insert(&corrected_shard_key, &misplaced_shard_value),
            delete(&misplaced_shard_key),
        ]
    );

    // Step 3.2: Apply them, and inspect the registry.
    // (This registry is not invariant compliant in other respects, so the mutations are applied
    // without checking the invariants. `post_upgrade_moves_mainnet_misplaced_routing_table_shard`
    // covers the invariant checks.)
    let version_before = registry.latest_version();
    registry.apply_mutations_for_test(mutations);
    assert_eq!(registry.latest_version(), version_before + 1);

    let version = registry.latest_version();

    // Inspect routing table shard starts.
    assert_eq!(
        try_list_shard_starts(&registry, version).unwrap(),
        vec![CanisterId::from_u64(0), CanisterId::from_u64(0x40_0000)],
    );

    // The original shard is at the new key now.
    assert_eq!(
        registry
            .get(corrected_shard_key.as_bytes(), version)
            .unwrap()
            .value,
        misplaced_shard_value,
    );

    for (canister_index, expected_subnet_id) in [
        (0x2f_ffff, None),
        (0x30_0000, Some(*MOTHER_SUBNET_ID)),
        (0x30_399b, Some(*MOTHER_SUBNET_ID)),
        (0x30_399c, Some(*MOTHER_SUBNET_ID)),
        (0x3f_ffff, Some(*MOTHER_SUBNET_ID)),
        (0x40_0000, Some(*NEIGHBOUR_SUBNET_ID)),
        (0x4f_ffff, Some(*NEIGHBOUR_SUBNET_ID)),
        (0x50_0000, None),
    ] {
        assert_eq!(
            subnet_of_canister(&registry, canister_index),
            expected_subnet_id,
            "canister index {canister_index:#x}",
        );
    }

    // Step 3.3: A second run (e.g., on the next upgrade) does nothing.
    assert_eq!(fix_broken_routing_table_shard_key(&registry), vec![]);
}

#[test]
fn test_no_mutations_without_misplaced_shard() {
    // This is what any registry other than mainnet's looks like, e.g., in tests and on testnets.
    let registry = new_registry_with_shards(vec![(
        0,
        btreemap! { new_canister_id_range(0x30_0000, 0x4f_ffff) => *MOTHER_SUBNET_ID },
    )]);

    assert_eq!(fix_broken_routing_table_shard_key(&registry), vec![]);

    let error = try_move_routing_table_shard(
        &registry,
        MAINNET_MISPLACED_SHARD_START,
        MAINNET_CORRECTED_SHARD_START,
        *MAINNET_PREVIOUS_SHARD_LAST_ENTRY,
    )
    .unwrap_err();
    assert!(error.contains("there is no shard"), "{error}");
}

#[test]
fn test_no_mutations_when_first_entry_does_not_start_at_corrected_shard_start() {
    let registry = new_registry_with_shards(vec![
        (
            0,
            btreemap! { new_canister_id_range(0x30_0000, 0x3f_ffff) => *MOTHER_SUBNET_ID },
        ),
        (
            0x30_399c,
            btreemap! {
                new_canister_id_range(
                    0x40_0001, // This is NOT what we expected to see. Abort!
                    0x4f_ffff,
                ) => *NEIGHBOUR_SUBNET_ID
            },
        ),
    ]);

    let error = try_move_routing_table_shard(
        &registry,
        MAINNET_MISPLACED_SHARD_START,
        MAINNET_CORRECTED_SHARD_START,
        *MAINNET_PREVIOUS_SHARD_LAST_ENTRY,
    )
    .unwrap_err();

    assert!(error.contains("first entry"), "{error}");
    assert_eq!(fix_broken_routing_table_shard_key(&registry), vec![]);
}

#[test]
fn test_no_mutations_when_corrected_shard_key_already_exists() {
    let registry = new_registry_with_shards(vec![
        (
            0,
            btreemap! { new_canister_id_range(0x30_0000, 0x3f_ffff) => *MOTHER_SUBNET_ID },
        ),
        (
            0x30_399c,
            btreemap! { new_canister_id_range(0x40_0000, 0x40_0000) => *NEIGHBOUR_SUBNET_ID },
        ),
        // This blocks the previous shard from being re-keyed, because it would
        // land exactly on this key.
        (
            0x40_0000,
            btreemap! { new_canister_id_range(0x48_0000, 0x4f_ffff) => *NEIGHBOUR_SUBNET_ID },
        ),
    ]);

    let error = try_move_routing_table_shard(
        &registry,
        MAINNET_MISPLACED_SHARD_START,
        MAINNET_CORRECTED_SHARD_START,
        *MAINNET_PREVIOUS_SHARD_LAST_ENTRY,
    )
    .unwrap_err();

    assert!(error.contains("other shards starting"), "{error}");
    assert_eq!(fix_broken_routing_table_shard_key(&registry), vec![]);
}

#[test]
fn test_no_mutations_without_previous_shard() {
    let registry = new_registry_with_shards(vec![(
        0x30_399c,
        btreemap! { new_canister_id_range(0x40_0000, 0x4f_ffff) => *NEIGHBOUR_SUBNET_ID },
    )]);

    let error = try_move_routing_table_shard(
        &registry,
        MAINNET_MISPLACED_SHARD_START,
        MAINNET_CORRECTED_SHARD_START,
        *MAINNET_PREVIOUS_SHARD_LAST_ENTRY,
    )
    .unwrap_err();

    assert!(error.contains("no shard before"), "{error}");
    assert_eq!(fix_broken_routing_table_shard_key(&registry), vec![]);
}

#[test]
fn test_no_mutations_when_previous_shard_last_entry_not_for_mother_subnet() {
    let registry = new_registry_with_shards(vec![
        (
            0,
            btreemap! { new_canister_id_range(0x30_0000, 0x3f_ffff) => *NEIGHBOUR_SUBNET_ID },
        ),
        (
            0x30_399c,
            btreemap! { new_canister_id_range(0x40_0000, 0x4f_ffff) => *NEIGHBOUR_SUBNET_ID },
        ),
    ]);

    let error = try_move_routing_table_shard(
        &registry,
        MAINNET_MISPLACED_SHARD_START,
        MAINNET_CORRECTED_SHARD_START,
        *MAINNET_PREVIOUS_SHARD_LAST_ENTRY,
    )
    .unwrap_err();

    assert!(
        error.contains("last entry of the previous shard"),
        "{error}"
    );
    assert_eq!(fix_broken_routing_table_shard_key(&registry), vec![]);
}
