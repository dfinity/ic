use crate::invariants::common::{InvariantCheckError, RegistrySnapshot};

use std::collections::BTreeMap;
use std::convert::TryFrom;

use ic_base_types::{CanisterId, PrincipalId, SubnetId};
use ic_protobuf::registry::routing_table::v1::{
    CanisterIdAllocation as pbCanisterIdAllocation, CanisterMigrations as pbCanisterMigrations,
    RoutingTable as pbRoutingTable,
};
use ic_registry_keys::{
    CANISTER_RANGES_PREFIX, make_canister_id_allocation_key, make_canister_migrations_record_key,
    make_canister_ranges_key,
};
use ic_registry_routing_table::{
    CanisterIdRange, CanisterMigrations, RoutingTable, canister_id_into_u64,
};
use prost::Message;

/// Checks that the routing table shards (the `canister_ranges_*` keys) are consistent:
///
/// * The canister ID ranges of each shard do not overlap, i.e., each shard is a valid routing
///   table.
/// * The canister ID ranges of each shard lie within the shard's bounds, i.e., they start at or
///   after the shard's start (the canister ID encoded in the shard's key) and end before the next
///   shard's start. This is what makes a canister findable: `get_subnet_for_canister` only looks
///   in the shard with the largest start that is not larger than the canister ID.
///
/// Together, these imply that all shards concatenated form a valid routing table: the shards'
/// bounds do not overlap, so neither do the ranges of different shards.
///
/// Besides, the shard values must be decodable, each shard key must be exactly
/// `make_canister_ranges_key` of a canister ID (that is the key under which routing table updates
/// rewrite or delete the shard), and the shards' starts must be strictly increasing.
///
/// Returns that routing table, so that other checks that need it (e.g.,
/// `check_canister_migrations_invariants`) do not have to decode it again.
pub(crate) fn check_routing_table_invariants(
    snapshot: &RegistrySnapshot,
) -> Result<RoutingTable, InvariantCheckError> {
    let mut shards = try_decode_routing_table_shards(snapshot)?
        .into_iter()
        .peekable();

    let mut entries = Vec::<(CanisterIdRange, SubnetId)>::new();
    while let Some((shard_start, shard)) = shards.next() {
        let next_shard_start: Option<CanisterId> =
            shards.peek().map(|(next_shard_start, _)| *next_shard_start);

        // The shards come in the order of their keys. Since each key is exactly
        // `make_canister_ranges_key(shard_start)` (checked when decoding the shards), this can only
        // fail if `make_canister_ranges_key` does not preserve the order of canister IDs.
        if let Some(next_shard_start) = next_shard_start
            && next_shard_start <= shard_start
        {
            return Err(InvariantCheckError {
                msg: format!(
                    "Routing table shard starting at {shard_start} is followed by a shard \
                     starting at {next_shard_start}, which is not larger"
                ),
                source: None,
            });
        }

        let routing_table = RoutingTable::try_from(shard).map_err(|err| InvariantCheckError {
            msg: format!("Invalid routing table shard starting at {shard_start}: {err}"),
            source: None,
        })?;

        if let Some((first_range, _)) = routing_table.iter().next()
            && first_range.start < shard_start
        {
            return Err(InvariantCheckError {
                msg: format!(
                    "Routing table shard starting at {shard_start} contains an entry starting \
                     at {}",
                    first_range.start
                ),
                source: None,
            });
        }

        if let (Some((last_range, _)), Some(next_shard_start)) =
            (routing_table.iter().last(), next_shard_start)
            && last_range.end >= next_shard_start
        {
            return Err(InvariantCheckError {
                msg: format!(
                    "Routing table shard starting at {shard_start} contains an entry ending at \
                     {}, which reaches the start of the next shard {next_shard_start}",
                    last_range.end
                ),
                source: None,
            });
        }

        entries.extend(
            routing_table
                .iter()
                .map(|(range, subnet_id)| (*range, *subnet_id)),
        );
    }

    // This builds the routing table from the already decoded entries (rather than from the
    // shards' protobufs), and merges adjacent ranges of the same subnet across shard boundaries.
    // Given the checks above, `entries` is sorted (so collecting it into a `BTreeMap` is cheap)
    // and this cannot fail.
    let entries = entries
        .into_iter()
        .collect::<BTreeMap<CanisterIdRange, SubnetId>>();
    RoutingTable::try_from(entries).map_err(|err| InvariantCheckError {
        msg: format!("The routing table shards do not form a valid routing table: {err:?}"),
        source: None,
    })
}

/// Returns the routing table shards in `snapshot`, each with its start (the canister ID encoded in
/// the shard's key), in increasing order of the shard's key.
fn try_decode_routing_table_shards(
    snapshot: &RegistrySnapshot,
) -> Result<Vec<(CanisterId, pbRoutingTable)>, InvariantCheckError> {
    let start = make_canister_ranges_key(CanisterId::from_u64(0)).into_bytes();
    let end = make_canister_ranges_key(CanisterId::from_u64(u64::MAX)).into_bytes();

    let mut shards = vec![];
    for (key, value) in snapshot.range(start..=end) {
        let Some(shard_start) = key
            .strip_prefix(CANISTER_RANGES_PREFIX.as_bytes())
            .and_then(|key| hex::decode(key).ok())
            .and_then(|key| PrincipalId::try_from(key).ok())
            // Unlike `CanisterId::try_from`, this rejects principals that are not canister IDs,
            // for which `make_canister_ranges_key` panics.
            .and_then(|principal_id| CanisterId::try_from_principal_id(principal_id).ok())
        else {
            return Err(InvariantCheckError {
                msg: format!(
                    "Unable to decode the canister ID in the routing table shard key {}.",
                    String::from_utf8_lossy(key)
                ),
                source: None,
            });
        };

        // Rejects, e.g., uppercase hex: routing table updates would look for the shard under the
        // canonical key, and thus fail to rewrite or delete it.
        let canonical_key = make_canister_ranges_key(shard_start);
        if key.as_slice() != canonical_key.as_bytes() {
            return Err(InvariantCheckError {
                msg: format!(
                    "Routing table shard key {} is not canonical: expected {canonical_key}.",
                    String::from_utf8_lossy(key)
                ),
                source: None,
            });
        }

        let shard =
            pbRoutingTable::decode(value.as_slice()).map_err(|err| InvariantCheckError {
                msg: format!(
                    "Unable to decode the routing table shard {}.",
                    String::from_utf8_lossy(key)
                ),
                source: Some(Box::new(err)),
            })?;
        shards.push((shard_start, shard));
    }

    Ok(shards)
}

/// Iff `canister_migrations` is present, check that its invariants hold if reading and conversion succeed.
pub(crate) fn check_canister_migrations_invariants(
    snapshot: &RegistrySnapshot,
    routing_table: &RoutingTable,
) -> Result<(), InvariantCheckError> {
    if let Some(canister_migrations_bytes) =
        snapshot.get(make_canister_migrations_record_key().as_bytes())
    {
        // Check if canister migrations are well formed.
        let canister_migrations_proto =
            pbCanisterMigrations::decode(canister_migrations_bytes.as_slice()).unwrap();
        let canister_migrations = CanisterMigrations::try_from(canister_migrations_proto).unwrap();

        // Check if each canister range is assigned to one of the subnets on the migration trace.
        // The subnet could be either the source before the migration or the destination after migration.
        for (canister_migrations_range, trace) in canister_migrations.iter() {
            match routing_table.lookup_entry(canister_migrations_range.start) {
                Some((routing_table_range, subnet_id)) => {
                    // The assertion should always hold otherwise `lookup_entry` won't return such an entry.
                    assert!(canister_migrations_range.start >= routing_table_range.start);
                    // The assigned subnet should be on the trace.
                    // The `canister_migrations_range` should be fully contained within the `routing_table_range`.
                    if !trace.contains(&subnet_id)
                        || canister_migrations_range.end > routing_table_range.end
                    {
                        return Err(InvariantCheckError {
                            msg: format!(
                                "canister ID range {canister_migrations_range:?} in `canister_migrations` is not hosted by any subnet in trace {trace:?}."
                            ),
                            source: None,
                        });
                    }
                }
                None => {
                    return Err(InvariantCheckError {
                        msg: format!(
                            "canister ID range {canister_migrations_range:?} in `canister_migrations` is not hosted by any subnet in trace {trace:?}."
                        ),
                        source: None,
                    });
                }
            };
        }
    }
    Ok(())
}

/// Checks the invariants of the `CanisterIdAllocation`.
///
/// The `CanisterIdAllocation` is meant to guarantee that no canister index at or above its
/// `next_unallocated_canister_index` has ever been allocated to a subnet. This function cannot
/// check that, since it only sees the current snapshot and the previous value, not the history.
/// What it does check is the following:
///
/// * Once present, it is never deleted.
/// * It never decreases. `previous_next_unallocated_canister_index` is its value before the
///   mutations being checked, if it was present.
/// * If present, every range in `routing_table` (the routing table in `snapshot`) ends below it,
///   i.e., every canister ID hosted by a subnet has been accounted for as allocated.
pub(crate) fn check_canister_id_allocation_invariants(
    snapshot: &RegistrySnapshot,
    routing_table: &RoutingTable,
    previous_next_unallocated_canister_index: Option<u64>,
) -> Result<(), InvariantCheckError> {
    // Enforce no deleting.
    let Some(bytes) = snapshot.get(make_canister_id_allocation_key().as_bytes()) else {
        if previous_next_unallocated_canister_index.is_some() {
            return Err(InvariantCheckError {
                msg: "The CanisterIdAllocation must not be deleted.".to_string(),
                source: None,
            });
        }
        return Ok(());
    };
    let next_unallocated_canister_index = pbCanisterIdAllocation::decode(bytes.as_slice())
        .map_err(|err| InvariantCheckError {
            msg: "Unable to decode the CanisterIdAllocation.".to_string(),
            source: Some(Box::new(err)),
        })?
        .next_unallocated_canister_index;

    // Enforce monotonic.
    if let Some(previous) = previous_next_unallocated_canister_index
        && next_unallocated_canister_index < previous
    {
        return Err(InvariantCheckError {
            msg: format!(
                "next_unallocated_canister_index of the CanisterIdAllocation must never \
                 decrease, but it would go from {previous} to {next_unallocated_canister_index}."
            ),
            source: None,
        });
    }

    // Enforce that the routing table only hosts allocated canister IDs. It suffices to check the
    // last range, since the ranges of a `RoutingTable` are sorted.
    if let Some((last_range, last_subnet_id)) = routing_table.iter().next_back()
        && canister_id_into_u64(last_range.end) >= next_unallocated_canister_index
    {
        return Err(InvariantCheckError {
            msg: format!(
                "The routing table hosts canister IDs at or above the \
                 next_unallocated_canister_index {next_unallocated_canister_index} of the \
                 CanisterIdAllocation: its last range is {last_range:?} (subnet {last_subnet_id})."
            ),
            source: None,
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::invariants::routing_table::{
        check_canister_migrations_invariants, check_routing_table_invariants,
    };
    use ic_base_types::CanisterId;
    use ic_protobuf::registry::routing_table::v1::{
        CanisterMigrations as PbCanisterMigrations, RoutingTable as PbRoutingTable,
    };
    use ic_registry_keys::make_canister_migrations_record_key;
    use ic_registry_routing_table::{CanisterIdRange, CanisterMigrations, RoutingTable};
    use ic_test_utilities_types::ids::subnet_test_id;
    use maplit::btreemap;
    use prost::Message;
    use std::convert::TryFrom;

    fn get_routing_table(snapshot: &RegistrySnapshot) -> RoutingTable {
        check_routing_table_invariants(snapshot).unwrap()
    }

    fn insert_routing_table_to_snapshot(
        routing_table: RoutingTable,
        snapshot: &mut RegistrySnapshot,
    ) {
        let routing_table = PbRoutingTable::from(routing_table);
        snapshot.insert(
            make_canister_ranges_key(CanisterId::from(0)).into_bytes(),
            routing_table.encode_to_vec(),
        );
    }

    #[test]
    fn nonexistent_canister_migrations_can_pass_invariants_check() {
        let mut snapshot = RegistrySnapshot::new();

        let routing_table = RoutingTable::try_from(btreemap! {
            CanisterIdRange{ start: CanisterId::from(0x0), end: CanisterId::from(0xff) } => subnet_test_id(1),
            CanisterIdRange{ start: CanisterId::from(0x100), end: CanisterId::from(0x1ff) } => subnet_test_id(2),
        }).unwrap();
        insert_routing_table_to_snapshot(routing_table, &mut snapshot);

        assert!(check_routing_table_invariants(&snapshot).is_ok());
        assert!(
            check_canister_migrations_invariants(&snapshot, &get_routing_table(&snapshot)).is_ok()
        );
    }

    #[test]
    fn routing_table_range_must_not_span_shard_key() {
        let mut snapshot = RegistrySnapshot::new();
        let subnet_1 = subnet_test_id(1);
        let subnet_2 = subnet_test_id(2);

        let first_shard = RoutingTable::try_from(btreemap! {
            CanisterIdRange { start: CanisterId::from(0), end: CanisterId::from(199) } => subnet_1,
        })
        .unwrap();
        let second_shard = RoutingTable::try_from(btreemap! {
            CanisterIdRange { start: CanisterId::from(200), end: CanisterId::from(299) } => subnet_2,
        })
        .unwrap();

        snapshot.insert(
            make_canister_ranges_key(CanisterId::from(0)).into_bytes(),
            PbRoutingTable::from(first_shard).encode_to_vec(),
        );
        snapshot.insert(
            make_canister_ranges_key(CanisterId::from(100)).into_bytes(),
            PbRoutingTable::from(second_shard).encode_to_vec(),
        );

        let err = check_routing_table_invariants(&snapshot).unwrap_err();
        assert!(
            err.msg.contains("reaches the start of the next shard"),
            "{err}"
        );
    }

    #[test]
    fn routing_table_entry_must_not_start_before_its_shard_key() {
        let mut snapshot = RegistrySnapshot::new();
        let routing_table = RoutingTable::try_from(btreemap! {
            CanisterIdRange { start: CanisterId::from(99), end: CanisterId::from(199) } => subnet_test_id(1),
        })
        .unwrap();

        snapshot.insert(
            make_canister_ranges_key(CanisterId::from(100)).into_bytes(),
            PbRoutingTable::from(routing_table).encode_to_vec(),
        );

        let err = check_routing_table_invariants(&snapshot).unwrap_err();
        assert!(err.msg.contains("contains an entry starting"), "{err}");
    }

    #[test]
    fn empty_canister_migrations_can_pass_invariants_check() {
        let mut snapshot = RegistrySnapshot::new();

        let routing_table = RoutingTable::try_from(btreemap! {
            CanisterIdRange{ start: CanisterId::from(0x0), end: CanisterId::from(0xff) } => subnet_test_id(1),
            CanisterIdRange{ start: CanisterId::from(0x100), end: CanisterId::from(0x1ff) } => subnet_test_id(2),
        }).unwrap();
        insert_routing_table_to_snapshot(routing_table, &mut snapshot);
        snapshot.insert(
            make_canister_migrations_record_key().into_bytes(),
            PbCanisterMigrations { entries: vec![] }.encode_to_vec(),
        );

        assert!(check_routing_table_invariants(&snapshot).is_ok());
        assert!(
            check_canister_migrations_invariants(&snapshot, &get_routing_table(&snapshot)).is_ok()
        );
    }

    #[test]
    fn valid_canister_migrations_can_pass_invariants_check() {
        let mut snapshot = RegistrySnapshot::new();

        // The routing table before canister migration.
        let routing_table = RoutingTable::try_from(btreemap! {
            CanisterIdRange{ start: CanisterId::from(0x0), end: CanisterId::from(0xff) } => subnet_test_id(1),
            CanisterIdRange{ start: CanisterId::from(0x100), end: CanisterId::from(0x1ff) } => subnet_test_id(2),
        }).unwrap();
        insert_routing_table_to_snapshot(routing_table, &mut snapshot);
        assert!(check_routing_table_invariants(&snapshot).is_ok());
        assert!(
            check_canister_migrations_invariants(&snapshot, &get_routing_table(&snapshot)).is_ok()
        );

        // Prepare canister migrations by adding entries.
        let canister_migrations = CanisterMigrations::try_from(btreemap! {
        CanisterIdRange{ start: CanisterId::from(0x10), end: CanisterId::from(0xff) } => vec![subnet_test_id(1), subnet_test_id(2)],
    }).unwrap();

        let canister_migrations = PbCanisterMigrations::from(canister_migrations);
        snapshot.insert(
            make_canister_migrations_record_key().into_bytes(),
            canister_migrations.encode_to_vec(),
        );
        assert!(check_routing_table_invariants(&snapshot).is_ok());
        assert!(
            check_canister_migrations_invariants(&snapshot, &get_routing_table(&snapshot)).is_ok()
        );

        // Reassign ranges in routing table.
        let routing_table = RoutingTable::try_from(btreemap! {
            CanisterIdRange{ start: CanisterId::from(0x0), end: CanisterId::from(0xf) } => subnet_test_id(1),
            CanisterIdRange{ start: CanisterId::from(0x10), end: CanisterId::from(0x1ff) } => subnet_test_id(2),
        }).unwrap();

        insert_routing_table_to_snapshot(routing_table, &mut snapshot);
        assert!(check_routing_table_invariants(&snapshot).is_ok());
        assert!(
            check_canister_migrations_invariants(&snapshot, &get_routing_table(&snapshot)).is_ok()
        );

        // Complete canister migrations by removing entries.
        snapshot.insert(
            make_canister_migrations_record_key().into_bytes(),
            PbCanisterMigrations { entries: vec![] }.encode_to_vec(),
        );
        assert!(check_routing_table_invariants(&snapshot).is_ok());
        assert!(
            check_canister_migrations_invariants(&snapshot, &get_routing_table(&snapshot)).is_ok()
        );
    }

    #[test]
    fn invalid_canister_migrations_preparation_invariants_check_error() {
        let mut snapshot = RegistrySnapshot::new();

        // The routing table before canister migration.
        let routing_table = RoutingTable::try_from(btreemap! {
            CanisterIdRange{ start: CanisterId::from(0x0), end: CanisterId::from(0xff) } => subnet_test_id(1),
            CanisterIdRange{ start: CanisterId::from(0x100), end: CanisterId::from(0x1ff) } => subnet_test_id(2),
            CanisterIdRange{ start: CanisterId::from(0x200), end: CanisterId::from(0x2ff) } => subnet_test_id(3),
        }).unwrap();

        insert_routing_table_to_snapshot(routing_table, &mut snapshot);
        assert!(check_routing_table_invariants(&snapshot).is_ok());
        assert!(
            check_canister_migrations_invariants(&snapshot, &get_routing_table(&snapshot)).is_ok()
        );

        // Prepare canister migrations by adding entries.
        // The canister ID range {0x200:0x2ff} in `canister_migrations` is hosted by subnet_3.
        // However subnet_3 is not on the trace thus the trace is invalid.
        let canister_migrations = CanisterMigrations::try_from(btreemap! {
        CanisterIdRange{ start: CanisterId::from(0x200), end: CanisterId::from(0x2ff) } => vec![subnet_test_id(1), subnet_test_id(2)],
    }).unwrap();

        let canister_migrations = PbCanisterMigrations::from(canister_migrations);
        snapshot.insert(
            make_canister_migrations_record_key().into_bytes(),
            canister_migrations.encode_to_vec(),
        );

        assert!(check_routing_table_invariants(&snapshot).is_ok());
        assert!(
            check_canister_migrations_invariants(&snapshot, &get_routing_table(&snapshot)).is_err()
        );
    }

    #[test]
    fn invalid_rerouting_canister_ranges_invariants_check_error() {
        let mut snapshot = RegistrySnapshot::new();

        // The routing table before canister migration.
        let routing_table = RoutingTable::try_from(btreemap! {
        CanisterIdRange{ start: CanisterId::from(0x0), end: CanisterId::from(0xff) } => subnet_test_id(1),
        CanisterIdRange{ start: CanisterId::from(0x100), end: CanisterId::from(0x1ff) } => subnet_test_id(2),
        CanisterIdRange{ start: CanisterId::from(0x200), end: CanisterId::from(0x2ff) } => subnet_test_id(3),
    }).unwrap();

        // The canister migrations after preparation.
        let canister_migrations = CanisterMigrations::try_from(btreemap! {
        CanisterIdRange{ start: CanisterId::from(0x0), end: CanisterId::from(0xff) } => vec![subnet_test_id(1), subnet_test_id(2)],
    }).unwrap();

        let canister_migrations = PbCanisterMigrations::from(canister_migrations);

        insert_routing_table_to_snapshot(routing_table, &mut snapshot);
        snapshot.insert(
            make_canister_migrations_record_key().into_bytes(),
            canister_migrations.encode_to_vec(),
        );
        assert!(check_routing_table_invariants(&snapshot).is_ok());
        assert!(
            check_canister_migrations_invariants(&snapshot, &get_routing_table(&snapshot)).is_ok()
        );

        // The new routing table after reassigning ranges.

        // Case 1: cannot find the entry containing `range.start` of canister migrations when looking up entries in the routing table,
        let new_routing_table_1 = RoutingTable::try_from(btreemap! {
        CanisterIdRange{ start: CanisterId::from(0x1), end: CanisterId::from(0xff) } => subnet_test_id(1),
        CanisterIdRange{ start: CanisterId::from(0x100), end: CanisterId::from(0x1ff) } => subnet_test_id(2),
        CanisterIdRange{ start: CanisterId::from(0x200), end: CanisterId::from(0x2ff) } => subnet_test_id(3),
    }).unwrap();

        insert_routing_table_to_snapshot(new_routing_table_1, &mut snapshot);

        assert!(check_routing_table_invariants(&snapshot).is_ok());
        assert!(
            check_canister_migrations_invariants(&snapshot, &get_routing_table(&snapshot)).is_err()
        );

        // Case 2: find the entry containing `range.start` but the entry cannot fully cover the canister migration range {0x0:0xff}.
        let new_routing_table_2 = RoutingTable::try_from(btreemap! {
            CanisterIdRange{ start: CanisterId::from(0x0), end: CanisterId::from(0x1) } => subnet_test_id(1),
            CanisterIdRange{ start: CanisterId::from(0x100), end: CanisterId::from(0x1ff) } => subnet_test_id(2),
            CanisterIdRange{ start: CanisterId::from(0x200), end: CanisterId::from(0x2ff) } => subnet_test_id(3),
        }).unwrap();

        insert_routing_table_to_snapshot(new_routing_table_2, &mut snapshot);

        assert!(check_routing_table_invariants(&snapshot).is_ok());
        assert!(
            check_canister_migrations_invariants(&snapshot, &get_routing_table(&snapshot)).is_err()
        );
    }

    #[test]
    fn test_overlapping_routing_table_shards_fail_invariants_check() {
        // Step 1: Prepare the world: two shards whose ranges overlap. The first shard's range,
        // 0x000..=0x1ff, also does not lie within the first shard's bounds: it reaches past the
        // next shard's start 0x100.
        let mut snapshot = RegistrySnapshot::new();
        for (shard_start, start, end, subnet_id) in [
            (0x000, 0x000, 0x1ff, subnet_test_id(1)),
            (0x100, 0x100, 0x2ff, subnet_test_id(2)),
        ] {
            let range = CanisterIdRange {
                start: CanisterId::from(start),
                end: CanisterId::from(end),
            };
            let shard = RoutingTable::try_from(btreemap! { range => subnet_id }).unwrap();
            snapshot.insert(
                make_canister_ranges_key(CanisterId::from(shard_start)).into_bytes(),
                PbRoutingTable::from(shard).encode_to_vec(),
            );
        }

        // Step 2: Run the code under test.
        let result = check_routing_table_invariants(&snapshot);

        // Step 3: Verify result: an error, not a panic. The overlap is detected because the first
        // shard's range reaches the next shard's start.
        let error = result.unwrap_err();
        assert!(
            error.msg.contains("reaches the start of the next shard"),
            "{}",
            error.msg
        );
        assert!(
            error.msg.contains(&CanisterId::from(0x100).to_string()),
            "{}",
            error.msg
        );
    }

    #[test]
    fn test_undecodable_routing_table_shard_fails_invariants_check() {
        // Step 1: Prepare the world.
        let mut snapshot = RegistrySnapshot::new();
        let shard_key = make_canister_ranges_key(CanisterId::from(0));
        snapshot.insert(shard_key.clone().into_bytes(), b"not a protobuf".to_vec());

        // Step 2: Run the code under test.
        let result = check_routing_table_invariants(&snapshot);

        // Step 3: Verify result: an error naming the shard, not a panic.
        let error = result.unwrap_err();
        assert!(error.msg.contains("Unable to decode"), "{}", error.msg);
        assert!(error.msg.contains(&shard_key), "{}", error.msg);
        assert!(error.source.is_some());
    }

    #[test]
    fn test_non_canister_id_routing_table_shard_key_fails_invariants_check() {
        // Step 1: Prepare the world: an empty shard whose key decodes to a principal (0x0101)
        // that is not a canister ID. The key lies within the range of shard keys that
        // `make_canister_ranges_key` produces, so the invariant check sees it.
        let mut snapshot = RegistrySnapshot::new();
        let shard_key = format!("{CANISTER_RANGES_PREFIX}0101");
        snapshot.insert(
            shard_key.clone().into_bytes(),
            PbRoutingTable { entries: vec![] }.encode_to_vec(),
        );

        // Step 2: Run the code under test.
        let result = check_routing_table_invariants(&snapshot);

        // Step 3: Verify result: an error naming the shard key.
        let error = result.unwrap_err();
        assert!(
            error.msg.contains("Unable to decode the canister ID"),
            "{}",
            error.msg
        );
        assert!(error.msg.contains(&shard_key), "{}", error.msg);
    }

    #[test]
    fn test_non_canonical_routing_table_shard_key_fails_invariants_check() {
        // Step 1: Prepare the world: an empty shard whose key encodes the canister ID 10 in
        // uppercase hex, while `make_canister_ranges_key` produces lowercase hex.
        let mut snapshot = RegistrySnapshot::new();
        let shard_key = format!("{CANISTER_RANGES_PREFIX}000000000000000A0101");
        snapshot.insert(
            shard_key.clone().into_bytes(),
            PbRoutingTable { entries: vec![] }.encode_to_vec(),
        );

        // Step 2: Run the code under test.
        let result = check_routing_table_invariants(&snapshot);

        // Step 3: Verify result: an error naming both the stored and the canonical key.
        let error = result.unwrap_err();
        assert!(error.msg.contains("not canonical"), "{}", error.msg);
        assert!(error.msg.contains(&shard_key), "{}", error.msg);
        assert!(
            error
                .msg
                .contains(&make_canister_ranges_key(CanisterId::from(10))),
            "{}",
            error.msg
        );
    }

    fn insert_canister_id_allocation_to_snapshot(
        next_unallocated_canister_index: u64,
        snapshot: &mut RegistrySnapshot,
    ) {
        let canister_id_allocation = pbCanisterIdAllocation {
            next_unallocated_canister_index,
        };
        snapshot.insert(
            make_canister_id_allocation_key().into_bytes(),
            canister_id_allocation.encode_to_vec(),
        );
    }

    fn new_snapshot_with_routing_table_up_to_0x1ff() -> RegistrySnapshot {
        let mut snapshot = RegistrySnapshot::new();
        let routing_table = RoutingTable::try_from(btreemap! {
            CanisterIdRange{ start: CanisterId::from(0x0), end: CanisterId::from(0xff) } => subnet_test_id(1),
            CanisterIdRange{ start: CanisterId::from(0x100), end: CanisterId::from(0x1ff) } => subnet_test_id(2),
        })
        .unwrap();
        insert_routing_table_to_snapshot(routing_table, &mut snapshot);
        snapshot
    }

    #[test]
    fn test_absent_canister_id_allocation_passes_invariants_check() {
        let snapshot = new_snapshot_with_routing_table_up_to_0x1ff();

        assert!(
            check_canister_id_allocation_invariants(
                &snapshot,
                &get_routing_table(&snapshot),
                /* previous_next_unallocated_canister_index = */ None
            )
            .is_ok()
        );
    }

    #[test]
    fn test_canister_id_allocation_covering_routing_table_passes_invariants_check() {
        let mut snapshot = new_snapshot_with_routing_table_up_to_0x1ff();
        // Above the routing table, e.g., because the subnet that held 0x200..=0x2ff was deleted.
        insert_canister_id_allocation_to_snapshot(0x300, &mut snapshot);

        assert!(
            check_canister_id_allocation_invariants(
                &snapshot,
                &get_routing_table(&snapshot),
                /* previous_next_unallocated_canister_index = */ None
            )
            .is_ok()
        );
        assert!(
            check_canister_id_allocation_invariants(
                &snapshot,
                &get_routing_table(&snapshot),
                /* previous_next_unallocated_canister_index = */ Some(0x200)
            )
            .is_ok()
        );
        assert!(
            check_canister_id_allocation_invariants(
                &snapshot,
                &get_routing_table(&snapshot),
                /* previous_next_unallocated_canister_index = */ Some(0x300)
            )
            .is_ok()
        );
    }

    #[test]
    fn test_routing_table_beyond_canister_id_allocation_fails_invariants_check() {
        // The routing table ends at 0x1ff, so every value up to (and including) 0x1ff is too low.
        for next_unallocated_canister_index in [0, 1, 2, 0xff, 0x100, 0x101, 0x1fe, 0x1ff] {
            let mut snapshot = new_snapshot_with_routing_table_up_to_0x1ff();
            insert_canister_id_allocation_to_snapshot(
                next_unallocated_canister_index,
                &mut snapshot,
            );

            let error = check_canister_id_allocation_invariants(
                &snapshot,
                &get_routing_table(&snapshot),
                /* previous_next_unallocated_canister_index = */ None,
            )
            .unwrap_err();

            assert!(error.msg.contains("at or above"), "{}", error.msg);
            assert!(
                error.msg.contains(&subnet_test_id(2).to_string()),
                "{}",
                error.msg
            );
        }
    }

    #[test]
    fn test_routing_table_beyond_canister_id_allocation_in_earlier_shard_fails_invariants_check() {
        // Step 1: Prepare the world. The last shard (starting at 0x300) is empty, so the highest
        // range, 0x100..=0x2ff, is in an earlier shard (starting at 0x100). This layout satisfies the routing
        // table invariants.
        let mut snapshot = RegistrySnapshot::new();
        let shards = [
            (0x000, Some((0x000, 0x0ff, subnet_test_id(2)))),
            (0x100, Some((0x100, 0x2ff, subnet_test_id(1)))),
            (0x300, None),
        ];
        for (shard_start, entry) in shards {
            let shard = match entry {
                Some((start, end, subnet_id)) => {
                    let range = CanisterIdRange {
                        start: CanisterId::from(start),
                        end: CanisterId::from(end),
                    };
                    PbRoutingTable::from(
                        RoutingTable::try_from(btreemap! { range => subnet_id }).unwrap(),
                    )
                }
                None => PbRoutingTable { entries: vec![] },
            };
            snapshot.insert(
                make_canister_ranges_key(CanisterId::from(shard_start)).into_bytes(),
                shard.encode_to_vec(),
            );
        }
        // The bomb lies here: the table maxes out at 0x2ff,
        // so this needs to be at least 0x300.
        insert_canister_id_allocation_to_snapshot(0x200, &mut snapshot);

        // Step 2: Run the code under test.
        let result = check_canister_id_allocation_invariants(
            &snapshot,
            &get_routing_table(&snapshot),
            /* previous_next_unallocated_canister_index = */ None,
        );

        // Step 3: Verify result. The range 0x100..=0x2ff of subnet 1 must be detected.
        let error = result.unwrap_err();
        assert!(error.msg.contains("at or above"), "{}", error.msg);
        assert!(
            error.msg.contains(&subnet_test_id(1).to_string()),
            "{}",
            error.msg
        );
    }

    #[test]
    fn test_decreasing_canister_id_allocation_fails_invariants_check() {
        let mut snapshot = new_snapshot_with_routing_table_up_to_0x1ff();
        // On its own, 0x200 is valid: the routing table ends at 0x1ff. The check should fail only
        // because the previous value (0x300, passed below) is higher, i.e., this is a decrease.
        insert_canister_id_allocation_to_snapshot(0x200, &mut snapshot);

        let error = check_canister_id_allocation_invariants(
            &snapshot,
            &get_routing_table(&snapshot),
            /* previous_next_unallocated_canister_index = */ Some(0x300),
        )
        .unwrap_err();

        assert!(error.msg.contains("never decrease"), "{}", error.msg);
    }

    #[test]
    fn test_undecodable_canister_id_allocation_fails_invariants_check() {
        let mut snapshot = new_snapshot_with_routing_table_up_to_0x1ff();
        snapshot.insert(
            make_canister_id_allocation_key().into_bytes(),
            b"not a protobuf".to_vec(),
        );

        let error = check_canister_id_allocation_invariants(
            &snapshot,
            &get_routing_table(&snapshot),
            /* previous_next_unallocated_canister_index = */ None,
        )
        .unwrap_err();

        assert!(error.msg.contains("Unable to decode"), "{}", error.msg);
        assert!(error.source.is_some());
    }

    #[test]
    fn test_deleting_canister_id_allocation_fails_invariants_check() {
        let snapshot = new_snapshot_with_routing_table_up_to_0x1ff();

        let error = check_canister_id_allocation_invariants(
            &snapshot,
            &get_routing_table(&snapshot),
            /* previous_next_unallocated_canister_index = */ Some(0x200),
        )
        .unwrap_err();

        assert!(error.msg.contains("must not be deleted"), "{}", error.msg);
    }
}
