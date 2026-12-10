use super::*;
use assert_matches::assert_matches;
use ic_test_utilities_types::ids::subnet_test_id;

fn new_canister_id_range(start: u64, end: u64) -> CanisterIdRange {
    CanisterIdRange {
        start: CanisterId::from(start),
        end: CanisterId::from(end),
    }
}

fn new_canister_id_ranges(ranges: Vec<(u64, u64)>) -> CanisterIdRanges {
    let ranges = ranges
        .into_iter()
        .map(|(start, end)| new_canister_id_range(start, end))
        .collect();
    CanisterIdRanges(ranges)
}

fn new_routing_table(ranges: Vec<((u64, u64), u64)>) -> RoutingTable {
    let mut map = BTreeMap::new();
    for ((start, end), subnet_id) in ranges {
        let range = new_canister_id_range(start, end);
        map.insert(range, subnet_test_id(subnet_id));
    }
    RoutingTable(map)
}

fn new_canister_migrations(migrations: Vec<((u64, u64), Vec<u64>)>) -> CanisterMigrations {
    let mut map = BTreeMap::new();
    for ((start, end), subnet_ids) in migrations {
        let range = new_canister_id_range(start, end);
        map.insert(range, subnet_ids.into_iter().map(subnet_test_id).collect());
    }
    CanisterMigrations(map)
}

#[test]
fn try_convert_string_into_canister_id_range() {
    use std::str::FromStr;
    let str_1 = "rrkah-fqaaa-aaaaa-aaaaq-cai:qaa6y-5yaaa-aaaaa-aaafa-cai";
    let str_2 = "qaa6y-5yaaa-aaaaa-aaafa-cai:rrkah-fqaaa-aaaaa-aaaaq-cai";
    let str_3 = "qaa6y-5yaaa-aaaaa-aaafa:rrkah-fqaaa-aaaaa-aaaaq";
    let str_4 = "rrkah-fqaaa-aaaaa-aaaaq-cai";

    assert_eq!(
        CanisterIdRange::from_str(str_1),
        Ok(CanisterIdRange {
            start: CanisterId::from(1),
            end: CanisterId::from(10)
        })
    );

    assert_matches!(
        CanisterIdRange::from_str(str_2),
        Err(CanisterIdRangeError::CanisterIdRangeEmpty(_))
    );

    assert_matches!(
        CanisterIdRange::from_str(str_3),
        Err(CanisterIdRangeError::CanisterIdParseError(_))
    );

    assert_matches!(
        CanisterIdRange::from_str(str_4),
        Err(CanisterIdRangeError::CanisterIdsNotPair(_))
    );
}

#[test]
fn canister_id_range_next_canister_id() {
    let range = CanisterIdRange {
        start: 5.into(),
        end: 10.into(),
    };

    // `previous_canister_id` is `None`: `range.start`.
    assert_eq!(Some(5.into()), range.next_canister_id(None));

    // `previous_canister_id < range.start`: `range.start`.
    assert_eq!(Some(5.into()), range.next_canister_id(Some(0.into())));

    // In-range `previous_canister_id`: next canister ID.
    assert_eq!(Some(6.into()), range.next_canister_id(Some(5.into())));
    assert_eq!(Some(10.into()), range.next_canister_id(Some(9.into())));

    // `previous_canister_id >= range.end`: `None`.
    assert_eq!(None, range.next_canister_id(Some(10.into())));
    assert_eq!(None, range.next_canister_id(Some(11.into())));
}

#[test]
fn invalid_canister_id_ranges() {
    let ranges = CanisterIdRanges(vec![CanisterIdRange {
        start: CanisterId::from(1),
        end: CanisterId::from(0),
    }]);
    assert_matches!(
        ranges.well_formed(),
        Err(WellFormedError::CanisterIdRangeEmptyRange(_))
    );

    let ranges = CanisterIdRanges(vec![
        CanisterIdRange {
            start: CanisterId::from(0),
            end: CanisterId::from(0xff),
        },
        CanisterIdRange {
            start: CanisterId::from(0),
            end: CanisterId::from(0xff),
        },
    ]);
    assert_matches!(
        ranges.well_formed(),
        Err(WellFormedError::CanisterIdRangeNotSortedOrNotDisjoint(_))
    );
}

#[test]
fn canister_id_ranges_is_subset_of() {
    let ranges_a = new_canister_id_ranges(vec![(3, 15), (18, 20)]);
    let ranges_b = new_canister_id_ranges(vec![(0, 30)]);
    let ranges_c = new_canister_id_ranges(vec![(0, 20), (30, 30)]);
    assert!(is_subset_of(ranges_a.iter(), ranges_b.iter()));
    assert!(is_subset_of(ranges_a.iter(), ranges_c.iter()));
}

#[test]
fn canister_id_ranges_is_not_subset_of() {
    let ranges_a = new_canister_id_ranges(vec![(3, 15), (18, 20)]);
    let ranges_b = new_canister_id_ranges(vec![(0, 19)]);
    let ranges_c = new_canister_id_ranges(vec![(0, 15), (19, 19), (20, 30)]);
    // `is_subset_of()` will return false it any range is not contained by exactly one range.
    let ranges_d = new_canister_id_ranges(vec![
        (0, 5),
        (6, 10),
        (11, 16),
        (18, 19),
        (20, 21),
        (30, 30),
    ]);
    assert!(!is_subset_of(ranges_a.iter(), ranges_b.iter()));
    assert!(!is_subset_of(ranges_a.iter(), ranges_c.iter()));
    assert!(!is_subset_of(ranges_a.iter(), ranges_d.iter()));
}

#[test]
fn canister_id_ranges_are_disjoint() {
    let range_a = new_canister_id_ranges(vec![(3, 15), (18, 20)]);
    let ranges_b = new_canister_id_ranges(vec![(100, 0x200ff)]);
    let ranges_c = new_canister_id_ranges(vec![(0, 2), (16, 17), (21, 30)]);

    assert!(are_disjoint(range_a.iter(), ranges_b.iter()));
    assert!(are_disjoint(range_a.iter(), ranges_c.iter()));

    let canister_migrations =
        new_canister_migrations(vec![((3, 15), vec![0, 1]), ((18, 20), vec![0, 1])]);
    assert!(are_disjoint(canister_migrations.ranges(), ranges_b.iter()));
    assert!(are_disjoint(canister_migrations.ranges(), ranges_c.iter()));
}

#[test]
fn canister_id_ranges_are_not_disjoint() {
    let range_a = new_canister_id_ranges(vec![(3, 15), (18, 20)]);
    let ranges_b = new_canister_id_ranges(vec![(10, 10)]);
    let ranges_c = new_canister_id_ranges(vec![(15, 18)]);

    assert!(!are_disjoint(range_a.iter(), ranges_b.iter()));
    assert!(!are_disjoint(range_a.iter(), ranges_c.iter()));

    let canister_migrations =
        new_canister_migrations(vec![((3, 15), vec![0, 1]), ((18, 20), vec![0, 1])]);
    assert!(!are_disjoint(canister_migrations.ranges(), ranges_b.iter()));
    assert!(!are_disjoint(canister_migrations.ranges(), ranges_c.iter()));
}

#[test]
fn canister_id_ranges_next_canister_id() {
    let empty_ranges = new_canister_id_ranges(vec![]);

    // Empty ranges: `None`.
    assert_eq!(None, empty_ranges.next_canister_id(Some(1.into())));
    assert_eq!(None, empty_ranges.next_canister_id(None));

    let ranges = new_canister_id_ranges(vec![(10, 19), (30, 39)]);

    // `previous_canister_id` is `None`: `self.start`.
    assert_eq!(Some(10.into()), ranges.next_canister_id(None));

    // `previous_canister_id < self.start`: `self.start`.
    assert_eq!(Some(10.into()), ranges.next_canister_id(Some(9.into())));

    // `previous_canister_id < ranges.end()`: next canister ID.
    assert_eq!(Some(11.into()), ranges.next_canister_id(Some(10.into())));
    assert_eq!(Some(19.into()), ranges.next_canister_id(Some(18.into())));
    assert_eq!(Some(30.into()), ranges.next_canister_id(Some(19.into())));
    assert_eq!(Some(30.into()), ranges.next_canister_id(Some(25.into())));
    assert_eq!(Some(31.into()), ranges.next_canister_id(Some(30.into())));
    assert_eq!(Some(39.into()), ranges.next_canister_id(Some(38.into())));

    // `previous_canister_id == self.end`: `None`.
    assert_eq!(None, ranges.next_canister_id(Some(39.into())));
}

#[test]
fn canister_id_ranges_is_empty_start_end() {
    let empty_ranges = new_canister_id_ranges(vec![]);

    assert_eq!(0, empty_ranges.len());
    assert_eq!(None, empty_ranges.start());
    assert_eq!(None, empty_ranges.end());

    let ranges = new_canister_id_ranges(vec![(10, 19), (30, 39)]);

    assert_eq!(2, ranges.len());
    assert_eq!(Some(10.into()), ranges.start());
    assert_eq!(Some(39.into()), ranges.end());
}

#[test]
fn test_intersection() {
    let left = new_canister_id_ranges(vec![(10, 19), (30, 39), (50, 59), (70, 79), (90, 99)]);
    let right = new_canister_id_ranges(vec![
        (2, 3),
        (25, 31),
        (33, 35),
        (38, 42),
        (45, 59),
        (65, 85),
    ]);
    let expected = new_canister_id_ranges(vec![(30, 31), (33, 35), (38, 39), (50, 59), (70, 79)]);

    assert_eq!(Ok(expected), intersection(left.iter(), right.iter()))
}

#[test]
fn test_difference() {
    let left = new_canister_id_ranges(vec![(10, 19), (30, 39), (50, 59), (70, 79), (90, 99)]);
    let right = new_canister_id_ranges(vec![
        (2, 3),
        (25, 31),
        (33, 35),
        (38, 42),
        (45, 59),
        (65, 85),
    ]);
    let expected = new_canister_id_ranges(vec![(10, 19), (32, 32), (36, 37), (90, 99)]);

    assert_eq!(Ok(expected), difference(left.iter(), right.iter()))
}

#[test]
fn invalid_routing_table() {
    // Empty range.
    let rt = new_routing_table([((0x1000, 0x1ff), 0)].to_vec());
    assert_matches!(
        rt.well_formed(),
        Err(WellFormedError::RoutingTableEmptyRange(_))
    );

    // Overlapping ranges.
    let rt = new_routing_table([((0, 0x100ff), 123), ((0x10000, 0x200ff), 7)].to_vec());
    assert_matches!(
        rt.well_formed(),
        Err(WellFormedError::RoutingTableNotDisjoint(_))
    );
}

#[test]
fn valid_routing_table() {
    // Valid example
    let rt = new_routing_table(
        [
            ((0x100, 0x100ff), 1),
            ((0x20000, 0x2ffff), 2),
            ((0x50000, 0x50fff), 1),
            ((0x80000, 0x8ffff), 8),
            ((0x90000, 0xfffff), 9),
            ((0x1000000000000000, 0xffffffffffffffff), 0xf),
        ]
        .to_vec(),
    );

    assert_eq!(rt.well_formed(), Ok(()));

    let range1 = new_canister_id_range(0x100, 0x100ff);
    let range2 = new_canister_id_range(0x20000, 0x2ffff);
    let range3 = new_canister_id_range(0x50000, 0x50fff);
    let range4 = new_canister_id_range(0x80000, 0x8ffff);
    let range5 = new_canister_id_range(0x90000, 0xfffff);
    let range6 = new_canister_id_range(0x1000000000000000, 0xffffffffffffffff);

    assert!(rt.lookup_entry(CanisterId::from(0)).is_none());
    assert!(rt.lookup_entry(CanisterId::from(0x99)).is_none());
    assert_eq!(
        rt.lookup_entry(CanisterId::from(0x100)),
        Some((range1, subnet_test_id(1)))
    );
    assert_eq!(
        rt.lookup_entry(CanisterId::from(0x10000)),
        Some((range1, subnet_test_id(1)))
    );
    assert_eq!(
        rt.lookup_entry(CanisterId::from(0x100ff)),
        Some((range1, subnet_test_id(1)))
    );
    assert!(rt.lookup_entry(CanisterId::from(0x10100)).is_none());
    assert_eq!(
        rt.lookup_entry(CanisterId::from(0x20500)),
        Some((range2, subnet_test_id(2)))
    );
    assert_eq!(
        rt.lookup_entry(CanisterId::from(0x50050)),
        Some((range3, subnet_test_id(1)))
    );
    assert!(rt.lookup_entry(CanisterId::from(0x100000)).is_none());
    assert_eq!(
        rt.lookup_entry(CanisterId::from(0x80500)),
        Some((range4, subnet_test_id(8)))
    );
    assert_eq!(
        rt.lookup_entry(CanisterId::from(0x8ffff)),
        Some((range4, subnet_test_id(8)))
    );
    assert_eq!(
        rt.lookup_entry(CanisterId::from(0x90000)),
        Some((range5, subnet_test_id(9)))
    );
    assert_eq!(
        rt.lookup_entry(CanisterId::from(0xffffffffffffffff)),
        Some((range6, subnet_test_id(0xf)))
    );
}

#[test]
fn can_insert_valid_route() {
    let mut rt = new_routing_table(vec![((1, 1000), 1)]);
    assert_eq!(rt.well_formed(), Ok(()));
    let new_range = CanisterIdRange {
        start: CanisterId::from(1001_u64),
        end: CanisterId::from(2000_u64),
    };
    let new_subnet_id = subnet_test_id(2);
    assert_eq!(rt.insert(new_range, new_subnet_id), Ok(()));
    assert_eq!(rt.well_formed(), Ok(()));
    assert_eq!(
        rt.lookup_entry(CanisterId::from(1001_u64)),
        Some((new_range, new_subnet_id))
    );
}

#[test]
fn cannot_insert_invalid_route() {
    let mut rt = new_routing_table(vec![((1, 1000), 1)]);
    assert_eq!(rt.well_formed(), Ok(()));
    let invalid_range = CanisterIdRange {
        start: CanisterId::from(100_u64),
        end: CanisterId::from(2000_u64),
    };
    assert_matches!(
        rt.insert(invalid_range, subnet_test_id(2)),
        Err(WellFormedError::RoutingTableNotDisjoint(_))
    );
    let original_range = CanisterIdRange {
        start: CanisterId::from(1_u64),
        end: CanisterId::from(1000_u64),
    };
    assert_eq!(
        rt.lookup_entry(CanisterId::from(101_u64)),
        Some((original_range, subnet_test_id(1)))
    );
    assert_eq!(rt.well_formed(), Ok(()));
}

#[test]
fn split_subnet_assigns_fresh_ranges_to_both_subnets() {
    // Step 1: Prepare the world.
    const SOURCE: u64 = 1;
    const OTHER: u64 = 2;
    const DESTINATION: u64 = 3;
    const N: u64 = CANISTER_IDS_PER_SUBNET;
    let mut routing_table = new_routing_table(vec![((0, N - 1), SOURCE), ((N, 2 * N - 1), OTHER)]);

    // Step 2: Run the code under test.
    let next_unallocated_canister_index = routing_table_split_subnet_or_panic(
        &mut routing_table,
        subnet_test_id(SOURCE),
        subnet_test_id(DESTINATION),
        new_canister_id_ranges(vec![(N / 2, N - 1)]),
        /* next_unallocated_canister_index = */ 2 * N,
    );

    // Step 3: Verify result(s).
    assert_eq!(next_unallocated_canister_index, 4 * N);
    assert_eq!(
        routing_table,
        new_routing_table(vec![
            ((0, N / 2 - 1), SOURCE),
            ((N / 2, N - 1), DESTINATION),
            ((N, 2 * N - 1), OTHER),
            ((2 * N, 3 * N - 1), DESTINATION),
            ((3 * N, 4 * N - 1), SOURCE),
        ])
    );
    assert_eq!(routing_table.well_formed(), Ok(()));
}

/// Whichever of the two subnets hosts the last range of the routing table once the migrated ranges
/// have been rerouted, both fresh ranges must end up as routing table entries of their own, rather
/// than being merged with that last range.
#[test]
fn split_subnet_does_not_merge_fresh_ranges_with_last_range() {
    const SOURCE: u64 = 1;
    const DESTINATION: u64 = 3;
    const N: u64 = CANISTER_IDS_PER_SUBNET;

    // Each case consists of the migrated range and the expected routing table.
    let cases = [
        // The source subnet keeps the last range.
        (
            vec![(0, N / 2 - 1)],
            vec![
                ((0, N / 2 - 1), DESTINATION),
                ((N / 2, N - 1), SOURCE),
                ((N, 2 * N - 1), DESTINATION),
                ((2 * N, 3 * N - 1), SOURCE),
            ],
        ),
        // The last range is migrated to the destination subnet.
        (
            vec![(N / 2, N - 1)],
            vec![
                ((0, N / 2 - 1), SOURCE),
                ((N / 2, N - 1), DESTINATION),
                ((N, 2 * N - 1), SOURCE),
                ((2 * N, 3 * N - 1), DESTINATION),
            ],
        ),
    ];

    for (migrated_ranges, expected_routing_table) in cases {
        // Step 1: Prepare the world.
        let mut routing_table = new_routing_table(vec![((0, N - 1), SOURCE)]);

        // Step 2: Run the code under test.
        let next_unallocated_canister_index = routing_table_split_subnet_or_panic(
            &mut routing_table,
            subnet_test_id(SOURCE),
            subnet_test_id(DESTINATION),
            new_canister_id_ranges(migrated_ranges.clone()),
            /* next_unallocated_canister_index = */ 0,
        );

        // Step 3: Verify result(s).
        assert_eq!(
            next_unallocated_canister_index,
            3 * N,
            "migrated range: {migrated_ranges:?}"
        );
        assert_eq!(
            routing_table,
            new_routing_table(expected_routing_table),
            "migrated range: {migrated_ranges:?}"
        );
        assert_eq!(routing_table.well_formed(), Ok(()));
    }
}

#[test]
fn can_remove_subnet() {
    let mut rt = new_routing_table(vec![((1, 1000), 1), ((2000, 3000), 2)]);
    assert_eq!(rt.well_formed(), Ok(()));
    assert_eq!(
        rt.lookup_entry(CanisterId::from(100_u64)),
        Some((
            CanisterIdRange {
                start: CanisterId::from(1_u64),
                end: CanisterId::from(1000_u64),
            },
            subnet_test_id(1)
        ))
    );
    rt.remove_subnet(subnet_test_id(1));
    assert_eq!(rt.well_formed(), Ok(()));
    assert_eq!(rt.lookup_entry(CanisterId::from(100_u64)), None);
}

#[test]
fn can_reassign_ranges() {
    let rt = new_routing_table(vec![
        ((0, 5), 1),
        ((6, 10), 2),
        ((21, 25), 3),
        ((30, 30), 4),
    ]);
    let dst = subnet_test_id(10);
    for start in 0..=30_u64 {
        for end in start..=30_u64 {
            let mut rt_copy = rt.clone();

            let res = rt_copy.assign_ranges(
                CanisterIdRanges(vec![CanisterIdRange {
                    start: CanisterId::from(start),
                    end: CanisterId::from(end),
                }]),
                dst,
            );
            assert_eq!(res, Ok(()));

            for i in 0_u64..start {
                assert_eq!(
                    rt.lookup_entry(CanisterId::from(i)).map(|(_, s)| s),
                    rt_copy.lookup_entry(CanisterId::from(i)).map(|(_, s)| s)
                );
            }
            for i in start..=end {
                assert_eq!(
                    rt_copy.lookup_entry(CanisterId::from(i)).map(|(_, s)| s),
                    Some(dst)
                );
            }
            for i in (end + 1)..=30_u64 {
                assert_eq!(
                    rt.lookup_entry(CanisterId::from(i)).map(|(_, s)| s),
                    rt_copy.lookup_entry(CanisterId::from(i)).map(|(_, s)| s)
                );
            }
        }
    }
}

#[test]
fn can_optimize_routing_table() {
    let rt = new_routing_table(vec![
        ((0, 5), 1),
        ((6, 10), 1),
        ((11, 20), 2),
        ((21, 25), 1),
        ((26, 27), 1),
        ((30, 30), 1),
    ]);
    assert!(!rt.is_optimized());

    let rt_optimized = {
        let mut rt = rt.clone();
        rt.optimize();
        rt
    };
    assert!(rt_optimized.is_optimized());

    assert_eq!(rt.ranges(subnet_test_id(1)).0.len(), 5);
    assert_eq!(rt_optimized.ranges(subnet_test_id(1)).0.len(), 3);
    for i in 0..=30 {
        assert_eq!(
            rt_optimized
                .lookup_entry(CanisterId::from(i))
                .map(|(_, s)| s),
            rt.lookup_entry(CanisterId::from(i)).map(|(_, s)| s)
        );
    }
}

#[test]
fn canister_migrations_empty_range() {
    let canister_migrations = new_canister_migrations(vec![((0x1000, 0x1ff), vec![0, 1])]);
    assert_matches!(
        canister_migrations.well_formed(),
        Err(WellFormedError::CanisterMigrationsEmptyRange(_))
    );
}

#[test]
fn canister_migrations_overlapping_ranges() {
    let canister_migrations = new_canister_migrations(vec![
        ((0, 0x100ff), vec![0, 1]),
        ((0x10000, 0x200ff), vec![0, 1]),
    ]);
    assert_matches!(
        canister_migrations.well_formed(),
        Err(WellFormedError::CanisterMigrationsNotDisjoint(_))
    );
}

#[test]
fn canister_migrations_single_subnet_trace() {
    let canister_migrations = new_canister_migrations(vec![((0, 0x1000), vec![0])]);
    assert_matches!(
        canister_migrations.well_formed(),
        Err(WellFormedError::CanisterMigrationsInvalidTrace(_))
    );
}

#[test]
fn canister_migrations_repeated_subnet_in_trace() {
    let canister_migrations = new_canister_migrations(vec![((0, 0x1000), vec![0, 1, 1])]);
    assert_matches!(
        canister_migrations.well_formed(),
        Err(WellFormedError::CanisterMigrationsInvalidTrace(_))
    );
}

#[test]
fn canister_migrations_try_from_success() {
    let mut map = BTreeMap::new();
    map.insert(
        CanisterIdRange {
            start: CanisterId::from(0),
            end: CanisterId::from(1),
        },
        vec![subnet_test_id(13), subnet_test_id(14)],
    );
    assert_matches!(CanisterMigrations::try_from(map), Ok(_));
}

#[test]
fn canister_migrations_try_from_invalid() {
    let mut map = BTreeMap::new();
    map.insert(
        CanisterIdRange {
            start: CanisterId::from(0),
            end: CanisterId::from(1),
        },
        vec![],
    );
    assert_matches!(
        CanisterMigrations::try_from(map),
        Err(WellFormedError::CanisterMigrationsInvalidTrace(_))
    );
}

#[test]
fn valid_canister_migrations() {
    fn trace(trace: &[u64]) -> Option<Vec<SubnetId>> {
        Some(trace.iter().map(|&subnet| subnet_test_id(subnet)).collect())
    }

    let t1 = vec![1, 2];
    let t2 = vec![2, 3];
    let t3 = vec![1, 3];
    let t4 = vec![8, 9, 8]; // Same subnet twice.
    let t5 = vec![9, 8];

    let canister_migrations = new_canister_migrations(vec![
        ((0x100, 0x100ff), t1.clone()),
        ((0x20000, 0x2ffff), t2.clone()),
        ((0x50000, 0x50fff), t3.clone()),
        ((0x80000, 0x8ffff), t4.clone()),
        ((0x90000, 0xfffff), t5.clone()),
    ]);

    assert_eq!(canister_migrations.well_formed(), Ok(()));

    assert_eq!(None, canister_migrations.lookup(CanisterId::from(0)));
    assert_eq!(None, canister_migrations.lookup(CanisterId::from(0x99)));
    assert_eq!(
        trace(&t1),
        canister_migrations.lookup(CanisterId::from(0x100))
    );
    assert_eq!(None, canister_migrations.lookup(CanisterId::from(0x10100)));
    assert_eq!(
        trace(&t2),
        canister_migrations.lookup(CanisterId::from(0x20500))
    );
    assert_eq!(
        trace(&t3),
        canister_migrations.lookup(CanisterId::from(0x50050))
    );
    assert_eq!(None, canister_migrations.lookup(CanisterId::from(0x100000)));
    assert_eq!(
        trace(&t4),
        canister_migrations.lookup(CanisterId::from(0x8ffff))
    );
    assert_eq!(
        trace(&t5),
        canister_migrations.lookup(CanisterId::from(0x90000))
    );
    assert_eq!(
        None,
        canister_migrations.lookup(CanisterId::from(0xffffffffffffffff))
    );
}

#[test]
fn canister_migrations_can_insert_ranges() {
    let mut canister_migrations =
        new_canister_migrations(vec![((3, 15), vec![0, 1]), ((18, 20), vec![0, 1])]);
    let ranges = new_canister_id_ranges(vec![(0, 2), (16, 17), (21, 30)]);
    let res = canister_migrations.insert_ranges(ranges, subnet_test_id(0), subnet_test_id(2));
    assert_eq!(res, Ok(()));
    let expected_canister_migrations = new_canister_migrations(vec![
        ((3, 15), vec![0, 1]),
        ((18, 20), vec![0, 1]),
        ((0, 2), vec![0, 2]),
        ((16, 17), vec![0, 2]),
        ((21, 30), vec![0, 2]),
    ]);
    assert_eq!(canister_migrations, expected_canister_migrations);
}

#[test]
fn canister_migrations_insert_invalid_ranges_panic() {
    let mut canister_migrations =
        new_canister_migrations(vec![((3, 15), vec![0, 1]), ((18, 20), vec![0, 1])]);
    let ranges = new_canister_id_ranges(vec![(10, 10)]);
    let res = canister_migrations.insert_ranges(ranges, subnet_test_id(0), subnet_test_id(2));
    assert_eq!(
        res,
        Err(WellFormedError::CanisterMigrationsNotDisjoint(
            "Canister migrations cannot insert overlapping entries".to_string(),
        ))
    );
}

#[test]
fn canister_migrations_can_remove_ranges() {
    let canister_migrations = new_canister_migrations(vec![
        ((0, 5), vec![0, 1]),
        ((6, 10), vec![0, 1]),
        ((21, 25), vec![2, 3]),
        ((30, 30), vec![2, 3]),
    ]);

    let mut canister_migrations_copy = canister_migrations.clone();

    // does nothing if any of the ranges does not match the trace.
    let res = canister_migrations_copy.remove_ranges(
        new_canister_id_ranges(vec![(0, 5), (6, 10), (40, 50)]),
        vec![subnet_test_id(0), subnet_test_id(1)],
    );
    assert!(res.is_err());
    assert_eq!(canister_migrations_copy, canister_migrations);

    // does nothing as the range does not exist in the map
    // although it is contained by a range in the map.
    let res = canister_migrations_copy.remove_ranges(
        new_canister_id_ranges(vec![(0, 2)]),
        vec![subnet_test_id(0), subnet_test_id(1)],
    );
    assert!(res.is_err());
    assert_eq!(canister_migrations_copy, canister_migrations);

    // does nothing as the given trace does not match the value in the map.
    let res = canister_migrations_copy.remove_ranges(
        new_canister_id_ranges(vec![(0, 5)]),
        vec![subnet_test_id(2), subnet_test_id(3)],
    );
    assert!(res.is_err());
    assert_eq!(canister_migrations_copy, canister_migrations);

    // `remove_ranges()` can remove one matching range.
    let res = canister_migrations_copy.remove_ranges(
        new_canister_id_ranges(vec![(0, 5)]),
        vec![subnet_test_id(0), subnet_test_id(1)],
    );
    assert!(res.is_ok());
    assert_eq!(
        canister_migrations_copy,
        new_canister_migrations(vec![
            ((6, 10), vec![0, 1]),
            ((21, 25), vec![2, 3]),
            ((30, 30), vec![2, 3])
        ])
    );

    // `remove_ranges()` can remove multiple matching ranges.
    let res = canister_migrations_copy.remove_ranges(
        new_canister_id_ranges(vec![(21, 25), (30, 30)]),
        vec![subnet_test_id(2), subnet_test_id(3)],
    );
    assert!(res.is_ok());
    assert_eq!(
        canister_migrations_copy,
        new_canister_migrations(vec![((6, 10), vec![0, 1])])
    );
}

#[test]
fn test_routing_table_insert_subnet_skips_deleted_subnet() {
    // Step 1: Prepare the world: subnet 2 held the last range and was deleted,
    // so canister IDs up to 2 * N - 1 have been allocated.
    const N: u64 = CANISTER_IDS_PER_SUBNET;
    let mut routing_table = new_routing_table(vec![((0, N - 1), 1), ((N, 2 * N - 1), 2)]);
    routing_table.remove_subnet(subnet_test_id(2));

    // Step 2: Run the code under test.
    let result = routing_table_insert_subnet(
        &mut routing_table,
        subnet_test_id(3),
        /* next_unallocated_canister_index = */ 2 * N,
    );

    // Step 3: Verify results: subnet 3 got fresh canister IDs.
    assert_eq!(result, Ok(3 * N));
    assert_eq!(
        routing_table,
        new_routing_table(vec![((0, N - 1), 1), ((2 * N, 3 * N - 1), 3)])
    );
}

#[test]
fn test_routing_table_insert_subnet_never_overlaps_last_range() {
    // Step 1: Prepare the world: the passed-in index lags behind the routing table.
    const N: u64 = CANISTER_IDS_PER_SUBNET;
    let mut routing_table = new_routing_table(vec![((0, N - 1), 1), ((N, 2 * N - 1), 2)]);

    // Step 2: Run the code under test.
    let result = routing_table_insert_subnet(
        &mut routing_table,
        subnet_test_id(3),
        /* next_unallocated_canister_index = */ N,
    );

    // Step 3: Verify results: subnet 3 starts after the last range anyway.
    assert_eq!(result, Ok(3 * N));
    assert_eq!(
        routing_table,
        new_routing_table(vec![
            ((0, N - 1), 1),
            ((N, 2 * N - 1), 2),
            ((2 * N, 3 * N - 1), 3)
        ])
    );
}

#[test]
fn test_routing_table_insert_subnet_aligns_new_range() {
    // Step 1: Prepare the world: neither the last range nor the passed-in index is
    // aligned to `CANISTER_IDS_PER_SUBNET`.
    const N: u64 = CANISTER_IDS_PER_SUBNET;
    let mut routing_table = new_routing_table(vec![((0, N + 41), 1)]);

    // Step 2: Run the code under test.
    let result = routing_table_insert_subnet(
        &mut routing_table,
        subnet_test_id(2),
        /* next_unallocated_canister_index = */ N + 7,
    );

    // Step 3: Verify results: subnet 2 starts at the next multiple of N.
    assert_eq!(result, Ok(3 * N));
    assert_eq!(
        routing_table,
        new_routing_table(vec![((0, N + 41), 1), ((2 * N, 3 * N - 1), 2)])
    );
}

#[test]
fn test_routing_table_insert_subnet_aligns_unaligned_index() {
    // Step 1: Prepare the world: the passed-in index is above the routing table,
    // but not aligned to `CANISTER_IDS_PER_SUBNET`.
    const N: u64 = CANISTER_IDS_PER_SUBNET;
    let mut routing_table = new_routing_table(vec![((0, N - 1), 1)]);

    // Step 2: Run the code under test.
    let result = routing_table_insert_subnet(
        &mut routing_table,
        subnet_test_id(2),
        /* next_unallocated_canister_index = */ 2 * N + 1,
    );

    // Step 3: Verify results: subnet 2 starts at the next multiple of N.
    assert_eq!(result, Ok(4 * N));
    assert_eq!(
        routing_table,
        new_routing_table(vec![((0, N - 1), 1), ((3 * N, 4 * N - 1), 2)])
    );
}
