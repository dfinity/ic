# How This File Is Used

In general, upcoming/unreleased behavior changes are described here. For details
on the process that this file is part of, see
`rs/nervous_system/changelog_process.md`.


# Next Upgrade Proposal

## Added

* The `approve_add_node` method. A node operator can approve a node ID with it. Approvals are kept
  for one hour.
* The optional `node_operator_id` field of `add_node`. With it, the node can send `add_node` itself,
  signed with its own node signing key, if the named node operator approved it with
  `approve_add_node`. The approval is used up when the node is added. `add_node` calls without
  `node_operator_id` work as before.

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

## Security
