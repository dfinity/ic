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
* The execution of a ManageNeuron proposal with the `Merge` command now fails if
  the managers of the target neuron (i.e. its followees on the NeuronManagement
  topic) have changed since the proposal was made.

## Security
