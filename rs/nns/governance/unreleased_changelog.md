# How This File Is Used

In general, upcoming/unreleased behavior changes are described here. For details
on the process that this file is part of, see
`rs/nervous_system/changelog_process.md`.


# Next Upgrade Proposal

## Added

## Changed

* When a neuron is refreshed by someone other than its controller, an increase
  in its account's balance is only added to the neuron's stake once the
  increase is at least the minimum stake (1 ICP). Smaller increases are kept in
  the account, and added once they add up to the minimum stake, or when the
  controller refreshes the neuron.

## Deprecated

## Removed

## Fixed

* Reduced contention when refreshing a neuron.

## Security
