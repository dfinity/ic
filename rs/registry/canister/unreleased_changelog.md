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

## Security
