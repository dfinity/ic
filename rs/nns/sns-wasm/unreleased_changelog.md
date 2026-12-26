# How This File Is Used

In general, upcoming/unreleased behavior changes are described here. For details
on the process that this file is part of, see
`rs/nervous_system/changelog_process.md`.


# Next Upgrade Proposal

## Added

## Changed

* When deploying a new SNS, SNS-W changes the controllers of the dapp canisters
  itself, rather than via NNS Root. Therefore, SNS-W must be a controller of each
  dapp canister when the `CreateServiceNervousSystem` proposal is executed, and it
  must not be the only one. Otherwise, the deployment fails without changing any
  dapp canister. Developers should continue to add NNS Root as well.

## Deprecated

## Removed

## Fixed

## Security
