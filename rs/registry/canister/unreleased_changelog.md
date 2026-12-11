# How This File Is Used

In general, upcoming/unreleased behavior changes are described here. For details
on the process that this file is part of, see
`rs/nervous_system/changelog_process.md`.


# Next Upgrade Proposal

## Added

* The `approve_add_node` method. A node operator can approve a node ID with it. Approvals are kept
  for one hour. They have no effect yet.

## Changed

* When a subnet is split, the subnet being split (the source subnet) is now assigned a fresh range of
  canister IDs, just like the newly created subnet. This does not change externally visible behaviour.

## Deprecated

## Removed

## Fixed

## Security
