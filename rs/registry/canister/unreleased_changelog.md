# How This File Is Used

In general, upcoming/unreleased behavior changes are described here. For details
on the process that this file is part of, see
`rs/nervous_system/changelog_process.md`.


# Next Upgrade Proposal

## Added

## Changed

* `add_node` accepts SEV-SNP attestation reports from AMD EPYC Turin CPUs with models 0x12 to 0x1F, as
  it already did for models 0x00 to 0x11.
* When a subnet is split, the subnet being split (the source subnet) is now assigned a fresh range of
  canister IDs, just like the newly created subnet.

## Deprecated

## Removed

* The `update_node_operator_config_directly` method. It let a node provider reassign one of its
  node operators to another node provider without an NNS proposal. It has never been used on
  mainnet. Changing a node operator's node
  provider now always requires an `UpdateNodeOperatorConfig` proposal.

## Fixed

## Security
