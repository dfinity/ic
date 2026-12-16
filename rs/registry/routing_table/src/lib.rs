mod proto;

use candid::CandidType;
use ic_base_types::{CanisterId, CanisterIdError, SubnetId};
use ic_protobuf::proxy::ProxyDecodeError;
use serde::{Deserialize, Serialize};
use std::convert::TryInto;
use std::fmt::{Display, Formatter};
use std::{collections::BTreeMap, convert::TryFrom};

/// Every subnet starts off with an allocation of roughly 1M canister IDs.
pub const CANISTER_IDS_PER_SUBNET: u64 = 1 << 20;

pub fn canister_id_into_u64(canister_id: CanisterId) -> u64 {
    canister_id
        .as_u64()
        .unwrap_or_else(|| panic!("canister_id: {canister_id}; raw {canister_id:?}"))
}

fn canister_id_into_u128(canister_id: CanisterId) -> u128 {
    canister_id_into_u64(canister_id) as u128
}

#[derive(
    Copy, Clone, Eq, PartialEq, Ord, PartialOrd, Debug, CandidType, Deserialize, Serialize,
)]
/// A range of canister IDs between `start` and `end`, both inclusive.
pub struct CanisterIdRange {
    pub start: CanisterId,
    pub end: CanisterId,
}

impl CanisterIdRange {
    /// Returns `true` if `canister_id` is contained in the range.
    pub fn contains(&self, canister_id: &CanisterId) -> bool {
        &self.start <= canister_id && canister_id <= &self.end
    }

    /// Returns the next canister ID after `previous_canister_id`, if one is
    /// available.
    ///
    /// Returns:
    /// * `self.start` if `previous_canister_id` is `None`.
    /// * `self.start` if `previous_canister_id < self.start`.
    /// * `None` if `previous_canister_id >= self.end`
    ///   or the entire range of 64 bit integers is exhausted.
    /// * `previous_canister_id + 1` otherwise.
    pub fn next_canister_id(&self, previous_canister_id: Option<CanisterId>) -> Option<CanisterId> {
        let previous_canister_id = match previous_canister_id {
            Some(previous_canister_id) => previous_canister_id,

            // If no previous canister ID was generated, return `self.start`.
            None => return Some(self.start),
        };

        if previous_canister_id < self.start {
            // No more canister IDs left.
            return Some(self.start);
        }

        if previous_canister_id >= self.end {
            // No more canister IDs left.
            return None;
        }

        canister_id_into_u64(previous_canister_id)
            .checked_add(1)
            .map(CanisterId::from)
    }
}

/// Errors encountered while parsing `CanisterIdRange` from string representations.
#[derive(Eq, PartialEq, Debug)]
pub enum CanisterIdRangeError {
    CanisterIdRangeEmpty(String),
    CanisterIdParseError(CanisterIdError),
    CanisterIdsNotPair(String),
}

impl Display for CanisterIdRangeError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CanisterIdRangeError {}

impl From<CanisterIdError> for CanisterIdRangeError {
    fn from(v: CanisterIdError) -> CanisterIdRangeError {
        CanisterIdRangeError::CanisterIdParseError(v)
    }
}

/// `CanisterIdRange` can be converted from a string containing two canister IDs separated by ':',
/// e.g. `rrkah-fqaaa-aaaaa-aaaaq-cai:qaa6y-5yaaa-aaaaa-aaafa-cai` represents `CanisterIdRange{1:10}`.
impl std::str::FromStr for CanisterIdRange {
    type Err = CanisterIdRangeError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let id_pair: Vec<&str> = input.split(':').collect();
        if id_pair.len() != 2 {
            return Err(CanisterIdRangeError::CanisterIdsNotPair(format!(
                "The input string should contain 2 canister IDs separated by ':', got {}",
                id_pair.len(),
            )));
        }
        let start: CanisterId = CanisterId::from_str(id_pair[0])?;
        let end: CanisterId = CanisterId::from_str(id_pair[1])?;
        if start > end {
            return Err(CanisterIdRangeError::CanisterIdRangeEmpty(format!(
                "start {start} is greater than end {end}",
            )));
        }
        Ok(CanisterIdRange { start, end })
    }
}

// EXE-96: Currently the `String`s just offer informative messages about the
// error.  This could be further improved.
#[derive(Eq, PartialEq, Debug)]
pub enum WellFormedError {
    CanisterIdRangeEmptyRange(String),
    CanisterIdRangeNotSortedOrNotDisjoint(String),
    RoutingTableEmptyRange(String),
    RoutingTableNotDisjoint(String),
    RoutingTableNotOptimized,
    CanisterMigrationsEmptyRange(String),
    CanisterMigrationsNotDisjoint(String),
    CanisterMigrationsInvalidTrace(String),
}

impl From<WellFormedError> for ProxyDecodeError {
    fn from(err: WellFormedError) -> Self {
        Self::Other(format!("{err:?}"))
    }
}

/// A list of closed `CanisterId` ranges that are present in the `RoutingTable`
#[derive(Clone, Eq, PartialEq, Debug, Default, Deserialize, Serialize)]
pub struct CanisterIdRanges(Vec<CanisterIdRange>);

impl TryFrom<Vec<CanisterIdRange>> for CanisterIdRanges {
    type Error = WellFormedError;

    fn try_from(mut ranges: Vec<CanisterIdRange>) -> Result<Self, WellFormedError> {
        ranges.sort();
        let r = Self(ranges);
        r.well_formed()?;
        Ok(r)
    }
}

impl CanisterIdRanges {
    /// Returns Ok if this collection of canister ID ranges is well-formed
    /// (non-empty, sorted and disjoint).
    fn well_formed(&self) -> Result<(), WellFormedError> {
        well_formed(self.0.iter())
    }

    /// Returns an iterator over canister ID ranges.
    /// The canister ranges are guaranteed to be sorted.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &CanisterIdRange> {
        self.0.iter()
    }

    /// Total sum of the lengths of all ranges, i.e., the total number of
    /// canister IDs that are included in the ranges.  Note that the entire
    /// valid space of canister IDs is exactly (1<<64) which cannot be
    /// represented in a u64, therefore this function returns a u128.
    pub fn total_count(&self) -> u128 {
        let mut sum = 0;
        for range in self.0.iter() {
            sum += 1_u128 + canister_id_into_u128(range.end) - canister_id_into_u128(range.start);
        }
        sum
    }

    /// Returns the number of `CanisterIdRange` entries.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the `CanisterIdRanges` contains no ranges.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Drops the first range, shifting all elements after it to the left.
    ///
    /// Panics if there is no range to drop.
    pub fn drop_first(&mut self) -> CanisterIdRange {
        self.0.remove(0)
    }

    /// Returns the start of the first `CanisterIdRange`, if any.
    pub fn start(&self) -> Option<CanisterId> {
        self.0.first().map(|range| range.start)
    }

    /// Returns the end of the last `CanisterIdRange`, if any.
    pub fn end(&self) -> Option<CanisterId> {
        self.0.last().map(|range| range.end)
    }

    /// Returns the next canister ID after `previous_canister_id`, if any is
    /// available.
    ///
    /// Returns `None` if no more canister IDs can be generated.
    pub fn next_canister_id(&self, previous_canister_id: Option<CanisterId>) -> Option<CanisterId> {
        self.0
            .iter()
            .flat_map(|range| range.next_canister_id(previous_canister_id))
            .next()
    }

    /// Returns `true` if this `CanisterIdRanges` contains the given `canister_id`.
    pub fn contains(&self, canister_id: &CanisterId) -> bool {
        self.0.iter().any(|range| range.contains(canister_id))
    }
}

/// Allocates `CANISTER_IDS_PER_SUBNET` fresh canister IDs (a contiguous range)
/// to a new subnet, and records that allocation in `routing_table`.
///
/// Since subnets can be deleted, `routing_table` alone does not tell which
/// canister IDs are fresh: the ranges of deleted subnets are no longer in it,
/// but their canister IDs must never be allocated again. Hence, the caller must
/// pass `next_unallocated_canister_index`: no canister index at or above it has
/// ever been allocated to any subnet (including deleted ones). The new range
/// starts at that index, or directly after the last range in `routing_table`
/// if that is higher, rounded up to the next multiple of
/// `CANISTER_IDS_PER_SUBNET`. Hence, the new range is aligned to (and of size)
/// `CANISTER_IDS_PER_SUBNET`, even if the existing ranges are not.
///
/// When building a routing table from scratch (e.g., in tests or at genesis),
/// no subnet has been deleted, so passing `0` (or the value returned by the
/// previous call) is correct.
///
/// Returns the new `next_unallocated_canister_index`, i.e., one past the end of
/// the newly allocated range.
pub fn routing_table_insert_subnet(
    routing_table: &mut RoutingTable,
    subnet_id: SubnetId,
    next_unallocated_canister_index: u64,
) -> Result<u64, WellFormedError> {
    let after_last_range = match routing_table.iter().next_back() {
        Some((last_canister_id_range, _)) => canister_id_into_u64(last_canister_id_range.end) + 1,
        None => 0,
    };
    let start = after_last_range
        .max(next_unallocated_canister_index)
        .next_multiple_of(CANISTER_IDS_PER_SUBNET);
    // The -1 because the ranges are stored as closed intervals.
    let end = start + CANISTER_IDS_PER_SUBNET - 1;
    let canister_id_range = CanisterIdRange {
        start: CanisterId::from(start),
        end: CanisterId::from(end),
    };
    routing_table.insert(canister_id_range, subnet_id)?;
    Ok(end + 1)
}

/// Updates the routing table to reflect `source_subnet_id` being split into `source_subnet_id` and
/// the new `destination_subnet_id`:
///  * the given ranges are rerouted from source to destination
///  * each of the two subnets is assigned a fresh range to allocate new canister IDs from
///
/// As the registry canister, we cannot know what canister IDs the subnet has allocated so far, and
/// the range that it allocated them from may have been migrated, partially or entirely, to the
/// destination subnet. The source subnet thus gets a fresh range too to allocate new canisters
/// from.
///
/// Replicas only allocate canister IDs from a fresh range of the fixed size 2^20, so this function
/// ensures that neither of them merges with the routing table's last range.
///
/// Returns the new `next_unallocated_canister_index` according to [`routing_table_insert_subnet`].
pub fn routing_table_split_subnet_or_panic(
    routing_table: &mut RoutingTable,
    source_subnet_id: SubnetId,
    destination_subnet_id: SubnetId,
    migrated_canister_id_ranges: CanisterIdRanges,
    mut next_unallocated_canister_index: u64,
) -> u64 {
    // Crash early in the unexpected case that the source and destination are the same
    if source_subnet_id == destination_subnet_id {
        panic!("Cannot split a subnet into itself: {source_subnet_id}");
    }

    routing_table
        .assign_ranges(migrated_canister_id_ranges, destination_subnet_id)
        .expect("Failed to reroute canisters in the routing table");

    // Decide who should get the next chunk of canister IDs (either source, or destination subnet)
    // by avoiding the current last canister range from being merged with the first new one.
    let last_entry_subnet_id = routing_table
        .iter()
        .next_back()
        .map(|(_range, subnet_id)| *subnet_id);
    let subnet_ids_in_fresh_range_order = if last_entry_subnet_id == Some(destination_subnet_id) {
        // If the destination now owns the last range, we first allocate for the source
        [source_subnet_id, destination_subnet_id]
    } else {
        // Otherwise, it is safe to allocate for the destination first
        [destination_subnet_id, source_subnet_id]
    };

    for subnet_id in subnet_ids_in_fresh_range_order {
        next_unallocated_canister_index =
            routing_table_insert_subnet(routing_table, subnet_id, next_unallocated_canister_index)
                .unwrap_or_else(|err| {
                    panic!(
                        "Failed to add a new canister range for subnet {subnet_id} into the \
                        routing table: {err:?}"
                    )
                });
    }

    routing_table.optimize();
    next_unallocated_canister_index
}

/// Stores an ordered map mapping `CanisterId` ranges to `SubnetIds`. The ranges
/// tracked are inclusive of start and end, i.e. can be denoted as `[a, b]`.
///
/// INVARIANT: `self.well_formed() == Ok(())`
#[derive(Clone, Eq, PartialEq, Debug, Default, Deserialize, Serialize)]
pub struct RoutingTable(BTreeMap<CanisterIdRange, SubnetId>);

impl TryFrom<BTreeMap<CanisterIdRange, SubnetId>> for RoutingTable {
    type Error = WellFormedError;

    fn try_from(map: BTreeMap<CanisterIdRange, SubnetId>) -> Result<Self, WellFormedError> {
        let mut t: RoutingTable = Self(map);
        t.validate()?;
        t.optimize();
        Ok(t)
    }
}

impl RoutingTable {
    /// Constructs an empty routing table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a mapping from the corresponding canister_id_range to the subnet
    /// into the routing table.
    ///
    /// Returns an error if adding a new entry makes the routing table invalid.
    /// If this function returns an error, the routing table is not modified.
    ///
    /// NOTE: consider using [routing_table_insert_subnet] instead.
    pub fn insert(
        &mut self,
        canister_id_range: CanisterIdRange,
        subnet_id: SubnetId,
    ) -> Result<(), WellFormedError> {
        if canister_id_range.start > canister_id_range.end {
            return Err(WellFormedError::RoutingTableEmptyRange(format!(
                "start {} is greater than end {}",
                canister_id_range.start, canister_id_range.end
            )));
        }

        if !are_disjoint(std::iter::once(&canister_id_range), self.0.keys()) {
            return Err(WellFormedError::RoutingTableNotDisjoint(format!(
                "Routing table cannot insert an overlapping range: {canister_id_range:?}"
            )));
        }

        self.0.insert(canister_id_range, subnet_id);

        self.optimize();
        debug_assert_eq!(self.well_formed(), Ok(()));

        Ok(())
    }

    pub fn assign_canister(&mut self, canister_id: CanisterId, destination: SubnetId) {
        self.unassign_canister(canister_id);
        self.0.insert(
            CanisterIdRange {
                start: canister_id,
                end: canister_id,
            },
            destination,
        );
    }

    /// Removes the assignment of `canister_id` to any subnet, splitting the
    /// enclosing range if necessary.
    ///
    /// Complexity: O(log N)
    pub fn unassign_canister(&mut self, canister_id: CanisterId) {
        self.unassign_range(CanisterIdRange {
            start: canister_id,
            end: canister_id,
        });
    }

    /// Assigns a canister ID range to the destination subnet.
    ///
    /// Notes:
    ///   * If the canister ID range is not assigned yet, a new mapping is
    ///     created.
    ///   * If canisters in the ID range are assigned to other subnets, this
    ///     function removes the previous mappings, splitting them if necessary.
    ///
    /// Complexity: O(log N)
    fn assign_range(&mut self, range: CanisterIdRange, destination: SubnetId) {
        self.unassign_range(range);
        self.0.insert(range, destination);
    }

    /// Removes the assignment of a canister ID range from any subnet, splitting
    /// ranges at the boundaries if necessary.
    ///
    /// Complexity: O(log N)
    fn unassign_range(&mut self, range: CanisterIdRange) {
        fn make_range(start: u64, end: u64) -> CanisterIdRange {
            CanisterIdRange {
                start: CanisterId::from(start),
                end: CanisterId::from(end),
            }
        }

        let r_start = canister_id_into_u64(range.start);
        let r_end = canister_id_into_u64(range.end);

        let left_bound = match self.0.range(..=range).next_back() {
            Some((k, _)) => *k,
            None => range,
        };
        let right_bound = make_range(r_end, u64::MAX);

        let mut to_remove: Vec<CanisterIdRange> = vec![];
        let mut to_add: Vec<(CanisterIdRange, SubnetId)> = vec![];

        for (k, v) in self.0.range(left_bound..=right_bound) {
            let k_start = canister_id_into_u64(k.start);
            let k_end = canister_id_into_u64(k.end);

            //           k
            // <------------------->
            // |        |          |           |
            //          <---------------------->
            //                     range
            if k_start < r_start && r_start <= k_end && k_end <= r_end {
                to_remove.push(*k);
                to_add.push((make_range(k_start, r_start - 1), *v));
                continue;
            }
            //               k
            //          <---------->
            // |        |          |           |
            // <------------------------------->
            //             range
            if r_start <= k_start && k_end <= r_end {
                to_remove.push(*k);
                continue;
            }
            //               k
            // <------------------------------->
            // |        |          |           |
            //          <---------->
            //             range
            if k_start < r_start && r_end < k_end {
                to_remove.push(*k);
                to_add.push((make_range(k_start, r_start - 1), *v));
                to_add.push((make_range(r_end + 1, k_end), *v));
                break;
            }
            //                     k
            //          <---------------------->
            // |        |          |           |
            // <------------------->
            //        range
            if r_start <= k_start && k_start <= r_end && r_end < k_end {
                to_remove.push(*k);
                to_add.push((make_range(r_end + 1, k_end), *v));
                break;
            }

            assert!(
                k_end < r_start || r_end < k_start,
                "did not handle case k = ({k_start}, {k_end}), r = ({r_start}, {r_end})"
            );
        }
        debug_assert!(to_add.len() <= 2);

        for k in to_remove.iter() {
            self.0.remove(k);
        }
        for (k, v) in to_add {
            self.0.insert(k, v);
        }
    }

    /// Assigns canister ID ranges to the destination subnet.
    pub fn assign_ranges(
        &mut self,
        ranges: CanisterIdRanges,
        destination: SubnetId,
    ) -> Result<(), WellFormedError> {
        ranges.well_formed()?;
        for range in ranges.iter() {
            self.assign_range(*range, destination);
        }
        self.optimize();
        debug_assert_eq!(self.well_formed(), Ok(()));
        Ok(())
    }

    /// Optimizes the internal structure of the routing table by merging
    /// neighboring ranges with the same destination.
    ///
    /// Complexity: O(N)
    pub fn optimize(&mut self) {
        let mut entries: Vec<(CanisterIdRange, SubnetId)> = Vec::with_capacity(self.0.len());
        for (range, subnet) in std::mem::take(&mut self.0).into_iter() {
            if let Some((last_range, last_subnet)) = entries.last_mut() {
                let last_range_end = canister_id_into_u64(last_range.end);
                let range_start = canister_id_into_u64(range.start);

                if *last_subnet == subnet && last_range_end + 1 == range_start {
                    last_range.end = range.end;
                    continue;
                }
            }
            entries.push((range, subnet));
        }
        self.0 = entries.into_iter().collect();
        debug_assert_eq!(self.well_formed(), Ok(()));
    }

    fn is_optimized(&self) -> bool {
        self.iter()
            .zip(self.iter().skip(1))
            .all(|((range_1, subnet_1), (range_2, subnet_2))| {
                let range_1_end = canister_id_into_u64(range_1.end);
                let range_2_start = canister_id_into_u64(range_2.start);
                subnet_1 != subnet_2 || range_1_end + 1 != range_2_start
            })
    }

    /// Removes all canister ID ranges mapped to the specified subnet.
    pub fn remove_subnet(&mut self, subnet_id_to_remove: SubnetId) {
        self.0
            .retain(|_range, subnet_id| *subnet_id != subnet_id_to_remove);
        debug_assert_eq!(self.well_formed(), Ok(()));
    }

    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&CanisterIdRange, &SubnetId)> {
        self.0.iter()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns Ok if the routing table is valid (ranges are non-empty, disjoint
    /// but not necessarily optimized).
    fn validate(&self) -> Result<(), WellFormedError> {
        use WellFormedError::*;

        // Used to track the end of the previous end used to check that the
        // ranges are disjoint.
        let mut previous_end: Option<CanisterId> = None;
        for range in self.0.keys() {
            // Check that ranges are non-empty (ranges are closed).
            if range.start > range.end {
                return Err(RoutingTableEmptyRange(format!(
                    "start {} is greater than end {}",
                    range.start, range.end
                )));
            }

            // Check that this range starts strictly after the
            // previous range (remember that the endpoints of ranges
            // are inclusive).
            if previous_end >= Some(range.start) {
                return Err(RoutingTableNotDisjoint(format!(
                    "Previous end {:?} >= current start {}",
                    previous_end, range.start
                )));
            }
            previous_end = Some(range.end);
        }

        Ok(())
    }

    /// Returns Ok if the routing table is well-formed (ranges are non-empty, disjoint
    /// and optimized).
    fn well_formed(&self) -> Result<(), WellFormedError> {
        use WellFormedError::*;

        self.validate()?;

        // This check should always be performed in the final step
        // because the definition of being optimized is only meaningful
        // when ranges are not empty and are disjoint.
        if !self.is_optimized() {
            return Err(RoutingTableNotOptimized);
        }

        Ok(())
    }

    /// Returns the corresponding `CanisterIdRange` and `SubnetId` that the given `canister_id` is assigned to
    /// or `None` if an assignment cannot be found.
    pub fn lookup_entry(&self, canister_id: CanisterId) -> Option<(CanisterIdRange, SubnetId)> {
        lookup_in_ranges(&self.0, canister_id)
    }

    /// Find all canister ranges that are assigned to subnet_id.
    pub fn ranges(&self, subnet_id: SubnetId) -> CanisterIdRanges {
        let ranges = CanisterIdRanges(
            self.iter()
                .filter_map(|(range, sid)| (*sid == subnet_id).then_some(*range))
                .collect(),
        );
        debug_assert_eq!(ranges.well_formed(), Ok(()));
        ranges
    }
}

impl IntoIterator for RoutingTable {
    type Item = (CanisterIdRange, SubnetId);
    type IntoIter = std::collections::btree_map::IntoIter<CanisterIdRange, SubnetId>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// An ordered map of `CanisterIdRanges` to migration traces (lists of
/// `SubnetIds`) representing canisters that are currently migrating between
/// said subnets.
#[derive(Clone, Eq, PartialEq, Debug, Default, Deserialize, Serialize)]
pub struct CanisterMigrations(BTreeMap<CanisterIdRange, Vec<SubnetId>>);

impl TryFrom<BTreeMap<CanisterIdRange, Vec<SubnetId>>> for CanisterMigrations {
    type Error = WellFormedError;

    fn try_from(map: BTreeMap<CanisterIdRange, Vec<SubnetId>>) -> Result<Self, WellFormedError> {
        let t = Self(map);
        t.well_formed()?;
        Ok(t)
    }
}

impl CanisterMigrations {
    /// Constructs an empty migration trace.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns an iterator over the ordered entries.
    pub fn iter(&self) -> impl std::iter::Iterator<Item = (&CanisterIdRange, &Vec<SubnetId>)> {
        self.0.iter()
    }

    /// Returns a reference to the trace corresponding to the range.
    pub fn get(&self, range: &CanisterIdRange) -> Option<&Vec<SubnetId>> {
        self.0.get(range)
    }

    /// Returns an iterator over all canister ID ranges in order.
    pub fn ranges(&self) -> impl std::iter::Iterator<Item = &CanisterIdRange> {
        self.0.keys()
    }

    /// Returns `true` if there are no in-progress canister migrations.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Returns Ok if the canister migrations are well-formed (ranges are
    /// non-empty and disjoint; migration traces consist of at least 2
    /// subnets, with no two successive subnets being the same).
    pub fn well_formed(&self) -> Result<(), WellFormedError> {
        use WellFormedError::*;

        // Used to track the end of the previous end used to check that the
        // ranges are disjoint.
        let mut previous_end: Option<CanisterId> = None;
        for (range, trace) in self.0.iter() {
            // Check that ranges are non-empty (ranges are closed).
            if range.start > range.end {
                return Err(CanisterMigrationsEmptyRange(format!(
                    "start {} is greater than end {}",
                    range.start, range.end
                )));
            }

            // Check that this range starts strictly after the
            // previous range (remember that the endpoints of ranges
            // are inclusive).
            if previous_end >= Some(range.start) {
                return Err(CanisterMigrationsNotDisjoint(format!(
                    "Previous end {:?} >= current start {}",
                    previous_end, range.start
                )));
            }
            previous_end = Some(range.end);

            // Check that the migration trace lists at least 2 subnets and no two successive
            // subnets are the same.
            if trace.len() < 2 {
                return Err(CanisterMigrationsInvalidTrace(format!(
                    "Trace length {} < 2",
                    trace.len()
                )));
            }
            for (from, to) in trace.iter().zip(trace.iter().skip(1)) {
                if from == to {
                    return Err(CanisterMigrationsInvalidTrace(format!(
                        "Repeated subnet in canister migration trace: {from}"
                    )));
                }
            }
        }

        Ok(())
    }

    pub fn lookup(&self, canister_id: CanisterId) -> Option<Vec<SubnetId>> {
        lookup_in_ranges(&self.0, canister_id).map(|(_range, trace)| trace)
    }

    /// For each range in the canister ID ranges, inserts a mapping from the
    /// range to the migration trace into the `canister_migrations`.
    ///
    /// This method returns an error if any of the provided canister ranges
    /// overlap existing canister migrations.
    pub fn insert_ranges(
        &mut self,
        canister_id_ranges: CanisterIdRanges,
        source: SubnetId,
        destination: SubnetId,
    ) -> Result<(), WellFormedError> {
        canister_id_ranges.well_formed()?;
        // Currently, this method only supports inserting canister ID ranges which do
        // not overlap with the existing ones in canister migrations.
        if !are_disjoint(self.0.keys(), canister_id_ranges.iter()) {
            return Err(WellFormedError::CanisterMigrationsNotDisjoint(
                "Canister migrations cannot insert overlapping entries".to_string(),
            ));
        }
        for canister_id_range in canister_id_ranges.iter() {
            self.0.insert(*canister_id_range, vec![source, destination]);
        }
        debug_assert_eq!(self.well_formed(), Ok(()));
        Ok(())
    }

    /// Removes the ranges if all of them exactly match existing entries with the exact same trace.
    /// Otherwise, does nothing and returns an error.
    pub fn remove_ranges(
        &mut self,
        ranges_to_remove: CanisterIdRanges,
        trace: Vec<SubnetId>,
    ) -> Result<(), String> {
        let all_matching = ranges_to_remove
            .iter()
            .all(|range| self.0.get(range) == Some(&trace));

        if !all_matching {
            return Err(format!(
                "Some ranges do not match the provided trace: {trace:?} in canister migrations."
            ));
        }
        for range in ranges_to_remove.iter() {
            self.0.remove(range);
        }
        Ok(())
    }
}

fn lookup_in_ranges<V: Clone>(
    canister_id_range_to_value: &BTreeMap<CanisterIdRange, V>,
    canister_id: CanisterId,
) -> Option<(CanisterIdRange, V)> {
    // In simple terms, we need to do a binary search of all the interval
    // ranges tracked in self to see if `canister_id` in included in any of
    // them.  BTreeMap offers this functionality in the form of the
    // `range()` function.  In particular, assume self is [a1, b1] ... [an,
    // bn].  Pretend to insert [canister_id, u64::MAX] into this sequence.
    // We look for the interval [i1, i2] that is before (or equal to) the
    // position where [canister_id, u64::MAX] would be inserted.
    let before = canister_id_range_to_value
        .range(
            ..=(CanisterIdRange {
                start: canister_id,
                end: CanisterId::from(u64::MAX),
            }),
        )
        .next_back();

    if let Some((interval, value)) = before {
        // We found an interval [star, end], it must be the case that
        // [start, end]<=[canister_id, u64::MAX] lexicographically, whence
        // start <= canister_id.
        assert!(interval.start <= canister_id);
        // If canister_id is in the interval then we found our answer.
        if canister_id <= interval.end {
            Some((*interval, value.clone()))
        } else {
            // In this case, either [start, end] is the last interval in the
            // map and c comes after end, or there is an interval [a, b] in
            // the map such that lexicographically [start, end] <= [c,
            // u64::MAX] < [a, b]. This means that canister_id < a so
            // canister_id is not assigned to any subnetwork. Because if
            // canister_id == a, then u64::MAX < b which is impossible.
            None
        }
    } else {
        // All intervals [a, b] of the map are lexicographically > than
        // [canister_id, u64::MAX]. But if [a, b] > [canister_id, u64::MAX]
        // then a > canister_id, which means that canister_id is unassigned
        // (or a == b and b > u64::MAX which is impossible).
        None
    }
}

/// Returns true if two lists of `CanisterIdRange` are disjoint.
///
/// Note: this method only works when both lists of `CanisterIdRange` are
/// well-formed `CanisterIdRanges`, i.e. non-empty, sorted and disjoint ranges.
pub fn are_disjoint<'a, T1, T2>(mut left_ranges: T1, mut right_ranges: T2) -> bool
where
    T1: Iterator<Item = &'a CanisterIdRange>,
    T2: Iterator<Item = &'a CanisterIdRange>,
{
    // Use two pointers to record the current two ranges to be compared to each
    // other.
    let mut left_next = left_ranges.next();
    let mut right_next = right_ranges.next();
    // If the two ranges are disjoint, move the smaller one to the next range.
    while let (Some(left_range), Some(right_range)) = (left_next, right_next) {
        if left_range.end < right_range.start {
            left_next = left_ranges.next();
        } else if right_range.end < left_range.start {
            right_next = right_ranges.next();
        } else {
            return false;
        }
    }
    true
}

/// Returns true if a list of canister ID ranges is a subset of the other one.
///
/// Note: To be considered a subset, every range in `subset_ranges` must be
/// contained by exactly one range in `superset_ranges`.
///
/// This method only works when both lists of `CanisterIdRange` are
/// well-formed `CanisterIdRanges`, i.e. non-empty, sorted and disjoint ranges.
pub fn is_subset_of<'a, T1, T2>(subset_ranges: T1, mut superset_ranges: T2) -> bool
where
    T1: Iterator<Item = &'a CanisterIdRange>,
    T2: Iterator<Item = &'a CanisterIdRange>,
{
    let mut right_next = superset_ranges.next();
    for left_range in subset_ranges {
        let mut is_contained = false;
        while let Some(right_range) = right_next {
            // Check if `right_range` can cover `left_range`.
            if left_range.start >= right_range.start && left_range.end <= right_range.end {
                is_contained = true;
                break;
            }
            // If not, try the next one.
            right_next = superset_ranges.next();
        }
        if !is_contained {
            return false;
        }
    }
    true
}

/// Computes the intersection of two canister ID range collections.
///
/// Only works if both `CanisterIdRange` collections are well-formed
/// `CanisterIdRanges`, i.e. non-empty, sorted and disjoint.
pub fn intersection<'a, T1, T2>(
    mut lhs: T1,
    mut rhs: T2,
) -> Result<CanisterIdRanges, WellFormedError>
where
    T1: Iterator<Item = &'a CanisterIdRange>,
    T2: Iterator<Item = &'a CanisterIdRange>,
{
    let mut res = Vec::new();

    let mut left_next = lhs.next();
    let mut right_next = rhs.next();
    while let (Some(left_range), Some(right_range)) = (left_next, right_next) {
        // If the two ranges intersect, add the intersection to the result.
        let start = left_range.start.max(right_range.start);
        let end = left_range.end.min(right_range.end);
        if start <= end {
            res.push(CanisterIdRange { start, end });
        }

        // Advance the side that ends first.
        if left_range.end < right_range.end {
            left_next = lhs.next();
        } else {
            right_next = rhs.next();
        }
    }
    res.try_into()
}

/// Computes the difference of two canister ID range collections.
///
/// Only works if both `CanisterIdRange` collections are well-formed
/// `CanisterIdRanges`, i.e. non-empty, sorted and disjoint.
pub fn difference<'a, T1, T2>(lhs: T1, mut rhs: T2) -> Result<CanisterIdRanges, WellFormedError>
where
    T1: Iterator<Item = &'a CanisterIdRange>,
    T2: Iterator<Item = &'a CanisterIdRange>,
{
    fn inc(canister_id: CanisterId) -> CanisterId {
        (canister_id_into_u64(canister_id) + 1).into()
    }
    fn dec(canister_id: CanisterId) -> CanisterId {
        (canister_id_into_u64(canister_id) - 1).into()
    }

    let mut res = Vec::new();
    let mut right_next = rhs.next();

    'left: for &CanisterIdRange { mut start, end } in lhs {
        'right: while let Some(right_range) = right_next {
            // `right_range` fully before `left_range`.
            if right_range.end < start {
                right_next = rhs.next();
                continue 'right;
            }

            // `left_range` fully before `right_range`.
            if end < right_range.start {
                res.push(CanisterIdRange { start, end });
                continue 'left;
            }

            // `left_range` starts before `right_range`, but there is overlap.
            if start < right_range.start {
                // Push left_range's prefix.
                res.push(CanisterIdRange {
                    start,
                    end: dec(right_range.start),
                });
            }

            // `left_range` entirely consumed, move on.
            if end <= right_range.end {
                continue 'left;
            }

            // Advance the start of `left_range` and move on to the next `right_range`.
            start = inc(right_range.end);
            right_next = rhs.next();
        }

        res.push(CanisterIdRange { start, end });
    }

    res.try_into()
}

/// Returns Ok if the provided collection of canister ID ranges is well-formed
/// (non-empty, sorted and disjoint).
fn well_formed<'a, T>(ranges: T) -> Result<(), WellFormedError>
where
    T: Iterator<Item = &'a CanisterIdRange>,
{
    use WellFormedError::*;

    let mut previous_range: Option<&CanisterIdRange> = None;
    for range in ranges {
        // Ranges are non-empty (ranges are closed).
        if range.start > range.end {
            return Err(CanisterIdRangeEmptyRange(format!(
                "start {} is greater than end {}",
                range.start, range.end,
            )));
        }

        // Ranges are sorted and disjoint.
        if let Some(previous_range) = previous_range
            && previous_range.end >= range.start
        {
            return Err(CanisterIdRangeNotSortedOrNotDisjoint(format!(
                "previous_end {} >= current_start {}",
                previous_range.end, range.start
            )));
        }
        previous_range = Some(range)
    }

    Ok(())
}

#[cfg(test)]
mod tests;
