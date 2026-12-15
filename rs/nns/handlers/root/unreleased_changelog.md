# How This File Is Used

In general, upcoming/unreleased behavior changes are described here. For details
on the process that this file is part of, see
`rs/nervous_system/changelog_process.md`.


# Next Upgrade Proposal

## Added

## Changed

* The `canister_status` method now calls the management canister using
  best-effort (bounded-wait) calls, so that such calls can no longer prevent
  Root from stopping (and thus, from being upgraded). If the call's deadline
  passes before a response arrives, `canister_status` fails with an error
  containing `SYS_UNKNOWN` (reject code 6); since `canister_status` is
  read-only, callers can simply retry.

## Deprecated

## Removed

## Fixed

## Security
