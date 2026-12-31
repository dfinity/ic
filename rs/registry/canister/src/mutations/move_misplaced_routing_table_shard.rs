//! "Re-key" a broken routing table shard Registry entry. That is,
//!
//! 1. Insert the same value at new key.
//! 2. Delete the old one.
//!
//! Defect: The previous shard has a canister ID range that "bleeds" into the
//! broken one.
//!
//! Impact: get_subnet_for_canister would say that a canister is not in any
//! subnet if the ID of that canister lies in the "bad" canister ID range, the
//! part that bleeds over into the shard that we are fixing.
//!
//! Cause: Merging canister ID ranges in different shards, which occurred as
//! part of subnet merging. The fix (PR 12098) for this is already in master.
//! This just fixes data that was written without that code fix.
use crate::{
    common::{LOG_PREFIX, key_family::get_key_family_raw_iter_at_version},
    registry::Registry,
};
use ic_base_types::{PrincipalId, SubnetId};
use ic_protobuf::registry::routing_table::v1::RoutingTable as PbRoutingTable;
use ic_registry_keys::{CANISTER_RANGES_PREFIX, make_canister_ranges_key};
use ic_registry_routing_table::{CanisterIdRange, RoutingTable};
use ic_registry_transport::{delete, insert, pb::v1::RegistryMutation};
use ic_types::CanisterId;
use lazy_static::lazy_static;
use prost::Message;
use std::str::FromStr;

#[cfg(target_arch = "wasm32")]
use dfn_core::println;

/// The start of the defective routing table shard.
const MAINNET_MISPLACED_SHARD_START: CanisterId = CanisterId::from_u64(0x30399c);

/// The fix thereof.
const MAINNET_CORRECTED_SHARD_START: CanisterId = CanisterId::from_u64(0x400000);

lazy_static! {
    /// This entry in the previous shard "bleeds over into" the shard with too small start.
    static ref MAINNET_PREVIOUS_SHARD_LAST_ENTRY: (CanisterIdRange, SubnetId) = (
        CanisterIdRange {
            start: CanisterId::from_u64(0x300000),
            end: CanisterId::from_u64(0x3fffff),
        },
        SubnetId::from(
            PrincipalId::from_str("pae4o-o6dxf-xki7q-ezclx-znyd6-fnk6w-vkv5z-5lfwh-xym2i-otrrw-fqe")
                .unwrap(),
        ),
    );
}

/// Returns mutations that fix the broken routing table shard.
///
/// (Must be applied in a single transaction.)
///
/// Returns no mutations (and logs why) if the registry does not look exactly as
/// expected, e.g., because the mutations were already applied during an earlier
/// upgrade. Therefore, this is idempotent.
pub(crate) fn fix_broken_routing_table_shard_key(registry: &Registry) -> Vec<RegistryMutation> {
    let result = try_move_routing_table_shard(
        registry,
        MAINNET_MISPLACED_SHARD_START,
        MAINNET_CORRECTED_SHARD_START,
        *MAINNET_PREVIOUS_SHARD_LAST_ENTRY,
    );

    match result {
        Ok(mutations) => {
            println!(
                "{LOG_PREFIX}fix_broken_routing_table_shard_key: moving the broken routing \
                 table shard from {} to {}.",
                MAINNET_MISPLACED_SHARD_START, MAINNET_CORRECTED_SHARD_START,
            );
            mutations
        }
        Err(reason) => {
            println!(
                "{LOG_PREFIX}fix_broken_routing_table_shard_key: not moving any routing \
                 table shard: {reason}"
            );
            vec![]
        }
    }
}

/// Returns insert and delete mutations that change the shard's key.
///
/// The following conditions are enforced:
///
/// * There is a shard starting at `old_shard_start`.
/// * Its first entry starts exactly at `new_shard_start`.
/// * No other shard starts in `(old_shard_start, new_shard_start]`.
/// * The last entry in the previous shard is
///   `expected_previous_shard_last_entry`. (For the result to be consistent,
///   that entry's range must end right before `new_shard_start`.)
fn try_move_routing_table_shard(
    registry: &Registry,
    old_shard_start: CanisterId,
    new_shard_start: CanisterId,
    expected_previous_shard_last_entry: (CanisterIdRange, SubnetId),
) -> Result<Vec<RegistryMutation>, String> {
    let version = registry.latest_version();
    let old_shard_key = make_canister_ranges_key(old_shard_start);
    let new_shard_key = make_canister_ranges_key(new_shard_start);

    // Get the current value.
    let encoded_shard: Vec<u8> = match registry.get(old_shard_key.as_bytes(), version) {
        Some(registry_value) => registry_value.value,
        None => return Err(format!("there is no shard under {old_shard_key}.")),
    };

    // This will be returned, assuming all checks pass.
    let final_result = Ok(vec![
        insert(&new_shard_key, &encoded_shard), // Insert replacement.
        delete(&old_shard_key),                 // Delete old entry.
    ]);

    // Check that the new key is going to exactly hit the first canister ID in
    // the shard.
    //
    // (All we really need is for new_shard_start to be <= the first canister
    // ID, but this is stricter, and therefore, more strongly enforces that this
    // surgery is "minimally invasive".)
    let main_shard = try_decode_routing_table_shard(&encoded_shard).map_err(|err| {
        format!(
            "the shard under {old_shard_key} is not a valid routing table \
             shard: {err}"
        )
    })?;
    let first_canister_id = main_shard
        .iter()
        .next()
        .map(|(canister_id_range, _)| canister_id_range.start);
    if first_canister_id != Some(new_shard_start) {
        return Err(format!(
            "the first entry of the shard under {old_shard_key} starts at \
             {first_canister_id:?}, not at {new_shard_start}."
        ));
    }

    // Check that by changing the key from old to new, we are not "jumping over
    // (or on)" the start of another shard.
    let shard_starts = try_list_shard_starts(registry, version)?;
    let spanned_shard_starts = shard_starts
        .iter()
        .filter(|start| old_shard_start < **start && **start <= new_shard_start)
        .collect::<Vec<&CanisterId>>();
    if !spanned_shard_starts.is_empty() {
        return Err(format!(
            "there are other shards starting in ({old_shard_start}, \
             {new_shard_start}]: {spanned_shard_starts:?}."
        ));
    }

    // Look up the previous shard, because we want to check its last entry.
    let previous_shard_start = shard_starts
        .iter()
        .filter(|start| **start < old_shard_start)
        .max();
    let Some(previous_shard_start) = previous_shard_start else {
        return Err(format!(
            "there is no shard before the one under {old_shard_key}."
        ));
    };
    let previous_shard_key = make_canister_ranges_key(*previous_shard_start);
    let previous_shard_value: Vec<u8> = match registry.get(previous_shard_key.as_bytes(), version) {
        Some(registry_value) => registry_value.value,
        None => return Err(format!("there is no shard under {previous_shard_key}.")),
    };
    let previous_shard = try_decode_routing_table_shard(&previous_shard_value).map_err(|err| {
        format!(
            "the shard under {previous_shard_key} is not a valid routing table \
             shard: {err}"
        )
    })?;

    // Check that the last entry in the previous shard is what we expected.
    let last_entry: Option<(&CanisterIdRange, &SubnetId)> = previous_shard.iter().last();
    let (expected_last_range, expected_last_subnet_id) = &expected_previous_shard_last_entry;
    if last_entry != Some((expected_last_range, expected_last_subnet_id)) {
        return Err(format!(
            "the last entry of the previous shard (under {previous_shard_key}) is \
             {last_entry:?}, not {expected_previous_shard_last_entry:?}."
        ));
    }

    final_result
}

fn try_decode_routing_table_shard(value: &[u8]) -> Result<RoutingTable, String> {
    let shard = PbRoutingTable::decode(value).map_err(|err| err.to_string())?;
    RoutingTable::try_from(shard).map_err(|err| err.to_string())
}

/// Returns the starts of all routing table shards (i.e., the canister IDs encoded in their keys)
/// as of `version`, in increasing order.
fn try_list_shard_starts(registry: &Registry, version: u64) -> Result<Vec<CanisterId>, String> {
    let mut shard_starts =
        get_key_family_raw_iter_at_version(registry, CANISTER_RANGES_PREFIX, version)
            .map(|(encoded_shard_start, _)| try_decode_shard_start(&encoded_shard_start))
            .collect::<Result<Vec<CanisterId>, String>>()?;
    shard_starts.sort();
    Ok(shard_starts)
}

/// Decodes the part of a routing table shard key after `CANISTER_RANGES_PREFIX`.
fn try_decode_shard_start(encoded_shard_start: &str) -> Result<CanisterId, String> {
    hex::decode(encoded_shard_start)
        .ok()
        .and_then(|bytes| PrincipalId::try_from(bytes).ok())
        .and_then(|principal_id| CanisterId::try_from_principal_id(principal_id).ok())
        .ok_or_else(|| {
            format!("unable to decode the routing table shard key suffix {encoded_shard_start}.")
        })
}

#[cfg(test)]
#[path = "move_misplaced_routing_table_shard_tests.rs"]
mod tests;
