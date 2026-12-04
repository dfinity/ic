# How This File Is Used

In general, upcoming/unreleased behavior changes are described here. For details
on the process that this file is part of, see
`rs/nervous_system/changelog_process.md`.


# Next Upgrade Proposal

## Added

## Changed

* `add_node` accepts SEV-SNP attestation reports from AMD EPYC Turin CPUs with models 0x12 to 0x1F, as
  it already did for models 0x00 to 0x11.

## Deprecated

## Removed

* The `update_node_operator_config_directly` method. It let a node provider reassign one of its
  node operators to another node provider without an NNS proposal. It has never been used on
  mainnet. Changing a node operator's node
  provider now always requires an `UpdateNodeOperatorConfig` proposal.

## Fixed

* Routing table shards (the `canister_ranges_*` keys) now stay consistent when a routing table
  update produces a canister ID range that spans an existing shard key, e.g. when a canister is
  migrated back to its original subnet and its range is merged with the neighbouring ranges, or
  when canister ID ranges are rerouted. Previously, such a range was stored in one shard while the
  spanned shard key was kept, so `get_subnet_for_canister` could report that no subnet is assigned
  for canister IDs in that range. The spanned shard key is now dropped, and the registry invariants
  check that the entries of every shard lie between its own shard key and the next one.

## Security
