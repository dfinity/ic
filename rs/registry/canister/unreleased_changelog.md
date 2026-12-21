# How This File Is Used

In general, upcoming/unreleased behavior changes are described here. For details
on the process that this file is part of, see
`rs/nervous_system/changelog_process.md`.


# Next Upgrade Proposal

## Added

* The optional `node_operator_id` field of `add_node`. With it, the node can send `add_node` itself,
  signed with its own node signing key, if the named node operator approved it with
  `approve_add_node`. The approval is used up when the node is added. `add_node` calls without
  `node_operator_id` work as before.

## Changed

* `recover_subnet` now only accepts a `state_hash` that is exactly 32 bytes long (length of every state
  hash a replica computes).

## Deprecated

## Removed

## Fixed

* Routing table shards (the `canister_ranges_*` keys) now stay consistent when a routing table
  update produces a canister ID range that spans an existing shard key, e.g. when a canister is
  migrated back to its original subnet and its range is merged with the neighbouring ranges, or
  when canister ID ranges are rerouted. Previously, such a range was stored in one shard while the
  spanned shard key was kept, so `get_subnet_for_canister` could report that no subnet is assigned
  for canister IDs in that range. The spanned shard key is now dropped, and the registry invariants
  check that the entries of every shard lie between its own shard key and the next one.

* Repaired the mainnet routing table shard that was left under the wrong key (the
  `canister_ranges_*` key for canister ID `kwosp-gaaaa-aaaab-qhgoa-cai`) when subnet
  `pae4o-o6dxf-xki7q-ezclx-znyd6-fnk6w-vkv5z-5lfwh-xym2i-otrrw-fqe` was split and later merged
  again. Because of that key, `get_subnet_for_canister` reported that no subnet is assigned for the
  canister IDs from `kwosp-gaaaa-aaaab-qhgoa-cai` to `zz5hj-2qaaa-aaaab-7777q-cai`, even though
  they belong to that subnet. Among other things, this prevented migrating these canisters to
  another subnet. During the upgrade, the registry moves the shard to the correct key (the one for
  canister ID `2vstd-2aaaa-aaaac-aaaaa-cai`) by inserting the same value under the new key and
  deleting the old key. No canister ID is assigned to a different subnet. If the routing table does
  not match the expected layout, the migration skips this repair. The upgrade still aborts if the
  routing table violates the shard invariants.

## Security
