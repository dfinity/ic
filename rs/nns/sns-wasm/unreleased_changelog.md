# How This File Is Used

In general, upcoming/unreleased behavior changes are described here. For details
on the process that this file is part of, see
`rs/nervous_system/changelog_process.md`.


# Next Upgrade Proposal

## Added

## Changed

* The initialization parameters that SNS-W stores in the governance canister of
  each new SNS (returned by its `get_sns_initialization_parameters` method) are
  written by a different YAML library. The parameters are the same, but their
  text is formatted slightly differently: most text that needs quotes is put in
  double quotes instead of single quotes, the initial token distribution is
  written as a nested `FractionalDeveloperVotingPower:` entry instead of with a
  `!FractionalDeveloperVotingPower` tag, and multi-line text that contains tab
  characters is written as an indented block instead of in quotes. SNSes that
  already exist keep their stored text.

## Deprecated

## Removed

## Fixed

## Security
