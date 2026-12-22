# How This File Is Used

In general, upcoming/unreleased behavior changes are described here. For details
on the process that this file is part of, see
`rs/nervous_system/changelog_process.md`.


# Next Upgrade Proposal

## Added

## Changed

## Deprecated

## Removed

## Fixed

* `DisburseMaturity` now checks that the caller controls the neuron before any
  other check that depends on the neuron's state.
* A neuron can no longer make a proposal while another operation on it (e.g.
  disburse or merge) is waiting on the ledger.

## Security
