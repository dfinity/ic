# How This File Is Used

In general, upcoming/unreleased behavior changes are described here. For details
on the process that this file is part of, see
`rs/nervous_system/changelog_process.md`.


# Next Upgrade Proposal

## Added

## Changed

* SNS-W must be a controller of each dapp canister when a
  `CreateServiceNervousSystem` proposal is executed, in addition to NNS Root.
  Otherwise, the deployment fails without changing any dapp canister.
* When deploying a new SNS, SNS-W changes the controllers of the dapp canisters
  itself, rather than via NNS Root. The deployment fails if SNS-W is the only
  controller of a dapp canister. Developers should continue to add NNS Root as well.

## Deprecated

## Removed

## Fixed

## Security
