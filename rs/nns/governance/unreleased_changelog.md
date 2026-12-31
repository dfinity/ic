# How This File Is Used

In general, upcoming/unreleased behavior changes are described here. For details
on the process that this file is part of, see
`rs/nervous_system/changelog_process.md`.


# Next Upgrade Proposal

## Added

* A `register_vote` method, which casts the vote of a neuron on a proposal. It
  is equivalent to `manage_neuron` with a `RegisterVote` command, but takes a
  dedicated request and returns a `Result`.

## Changed

## Deprecated

## Removed

## Fixed

* `DisburseMaturity` now checks that the caller controls the neuron before any
  other check that depends on the neuron's state.

## Security
