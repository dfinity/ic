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
  hash a replica computes) and a `height` that is a multiple of the subnet's DKG interval length (as
  expected for CUPs).

## Deprecated

## Removed

## Fixed

## Security
