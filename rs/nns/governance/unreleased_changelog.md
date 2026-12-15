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
* `create_neuron` now only accepts followees that both the caller and the new
  neuron's controller are allowed to follow, under the same rules as `follow`
  and `set_following`.

## Security
