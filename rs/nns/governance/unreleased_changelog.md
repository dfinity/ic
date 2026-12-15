# How This File Is Used

In general, upcoming/unreleased behavior changes are described here. For details
on the process that this file is part of, see
`rs/nervous_system/changelog_process.md`.


# Next Upgrade Proposal

## Added

## Changed

* `create_neuron` rejects a `controller` other than the caller.

## Deprecated

## Removed

## Fixed

* `DisburseMaturity` now checks that the caller controls the neuron before any
  other check that depends on the neuron's state.
* `create_neuron` now applies the same rules on which neurons can be followed
  as `follow` and `set_following`.

## Security
