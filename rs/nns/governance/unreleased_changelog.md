# How This File Is Used

In general, upcoming/unreleased behavior changes are described here. For details
on the process that this file is part of, see
`rs/nervous_system/changelog_process.md`.


# Next Upgrade Proposal

## Added

## Changed

* A refresh of a neuron by someone other than its controller fails, unless the
  neuron's account balance is below its stake or exceeds it by at least the
  minimum stake (1 ICP).

## Deprecated

## Removed

## Fixed

* Reduced contention when refreshing a neuron.
* `DisburseMaturity` now checks that the caller controls the neuron before any
  other check that depends on the neuron's state.

## Security
