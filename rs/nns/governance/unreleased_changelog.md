# How This File Is Used

In general, upcoming/unreleased behavior changes are described here. For details
on the process that this file is part of, see
`rs/nervous_system/changelog_process.md`.


# Next Upgrade Proposal

## Added

## Changed

* Refreshing a neuron only adds an increase in its account's balance to the
  neuron's stake once the increase is at least the minimum stake (1 ICP).
  Smaller increases are kept in the account, and added once they add up to the
  minimum stake.

## Deprecated

## Removed

## Fixed

* Reduced contention when refreshing a neuron.

## Security
