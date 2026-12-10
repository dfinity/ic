# Changelog
All notable changes to the ICRC-Rosetta project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased
### Fixed
- Rotate the log file (`--log-file`) once it holds 100 MB, keeping the 10 newest rotated files, with the suffixes `.1` (the newest) to `.10`. Previously the first rotation never finished: no further lines were written to the log file, and the thread writing it kept a CPU core busy. Rotated files can be deleted while Rosetta runs, and if the log file is deleted or moved, the next line starts a new one. A log file that is not a regular file, such as `/dev/null`, is only appended to, and so is `/dev/stdout` redirected to a file ([#12433](https://github.com/dfinity/ic/pull/12433))

## [1.2.11] - 2026-12-02
### Changed
- `/network/options` reports the version of the Rosetta API specification the implementation adheres to, 1.4.13, as `rosetta_version`. It previously reported the release of ICRC Rosetta there, which is still reported as `node_version` ([#12392](https://github.com/dfinity/ic/pull/12392))

### Fixed
- Reject transactions that call a canister other than the ledger of the requested network, or a method that `/construction/payloads` does not produce, or that do not set `created_at_time`, in `/construction/parse`, `/construction/hash`, `/construction/combine` and `/construction/submit`. Previously, parse, hash and combine accepted a call to any canister and parse described it in the token of the requested network. Without `created_at_time`, the ledger does not deduplicate the envelopes of a transaction, so it could be executed once per envelope ([#12362](https://github.com/dfinity/ic/pull/12362))
- Reject transactions whose envelopes carry different calls in `/construction/parse`, `/construction/hash`, `/construction/combine` and `/construction/submit`. Previously, parse described only the first envelope while submit sent the currently valid envelope that expires last, so the call that was sent need not be the one that was described ([#12361](https://github.com/dfinity/ic/pull/12361))
- Bound the cardinality of HTTP metric labels: requests are labelled with their route template, requests to unknown paths are recorded under a single `UNMATCHED` endpoint label and non-standard HTTP methods under a single `OTHER` method label ([#12084](https://github.com/dfinity/ic/pull/12084))
- Record HTTP metrics for requests whose network identifier does not match a configured token under the default token label instead of the raw network identifier ([#12084](https://github.com/dfinity/ic/pull/12084))
- Reject request bodies larger than 2 MiB with `413 Payload Too Large` before buffering them in full for the HTTP metrics. Such a request is recorded under the default token label, and the recorded request duration now includes reading the request body ([#12352](https://github.com/dfinity/ic/pull/12352))
- `/account/balance` no longer answers above the highest block for which account balances have been
  computed. Previously the response was labelled with the highest *stored* block while the balance
  itself was the one computed at the highest *processed* block, so while the balance
  synchronization lagged the block synchronization the endpoint reported a balance at a block
  height at which it was never true. Queries without a block identifier are now answered at the
  highest processed block, which is the same height that `/network/status` reports, and queries for
  an explicit block above that height now fail with the new retriable error 14 instead of being
  answered from a lower height. Note that this means that `/account/balance` may report a block
  height lower than the one `/block` serves, and may reject a block identifier that `/block`
  accepts, until the balance synchronization catches up. ([#11627](https://github.com/dfinity/ic/pull/11627))
- Limit the number of envelopes in `/construction/combine` to 720 and the size of signatures and public keys, and reject repeated envelopes ([#12251](https://github.com/dfinity/ic/pull/12251))
- Limit the memo length in `/construction/payloads` to 1024 bytes ([#11886](https://github.com/dfinity/ic/pull/11886))
- Limit the length of amounts to 78 digits and the size of the ledger method arguments in `/construction/payloads` to 4 KiB ([#12095](https://github.com/dfinity/ic/pull/12095))
- Bound the Candid decoding of ledger method arguments in `/construction/parse`, `/construction/hash` and `/construction/submit` ([#12106](https://github.com/dfinity/ic/pull/12106))
- Cap the `limit` of `/search/transactions` requests to the maximum of 10,000 transactions per request ([#11892](https://github.com/dfinity/ic/pull/11892))

## [1.2.10] - 2026-07-02
### Added
- Add ICRC-122/152 support ([#9586](https://github.com/dfinity/ic/pull/9586))

### Fixed
- Enforce a 24h ingress window in `/construction/payloads` ([#10547](https://github.com/dfinity/ic/pull/10547))

## [1.2.9] - 2026-02-02
### Added
- Add ICRC-107 fee collector block handling ([#7697](https://github.com/dfinity/ic/pull/7697))

### Changed
- Bumped database schema version from 1 to 2

## [1.2.8] - 2026-01-12
### Added
- Add database schema versioning ([#8041](https://github.com/dfinity/ic/pull/8041))

### Changed
- Use `tokio-rusqlite` for database operations ([#8109](https://github.com/dfinity/ic/pull/8109))
- Make balance sync batch size configurable ([#7694](https://github.com/dfinity/ic/pull/7694))
- Add configurable SQLite cache size limit and flushing ([#7690](https://github.com/dfinity/ic/pull/7690))

## [1.2.7] - 2025-10-29
### Added
- Metrics for `rosetta_synched_block_height` and `rosetta_target_block_height` ([#6896](https://github.com/dfinity/ic/pull/6896))

### Changed
- Burn and mint transaction fees are taken into account ([#6620](https://github.com/dfinity/ic/pull/6620))

### Fixed
- Fix exponential backoff in case of an error ([#6734](https://github.com/dfinity/ic/pull/6734))

## [1.2.6] - 2025-08-11
### Changed
- Deprecate `network_type` parameter ([#6434](https://github.com/dfinity/ic/pull/6434))

## [1.2.5] - 2025-08-11
### Fixed
- Handle startup ledger errors gracefully ([#5884](https://github.com/dfinity/ic/pull/5884))

## [1.2.4] - 2025-07-07
### Added
- Allow retrieving the aggregate balance of a ICRC1 token account ([#5773](https://github.com/dfinity/ic/pull/5773))

## [1.2.3] - 2025-05-27
### Fixed
- Fixed fee collector balance calculation for transfers using fee_collector_block_index ([#5304](https://github.com/dfinity/ic/pull/5304))

## [1.2.2] - 2025-06-15
### Fixed
- Fixed timestamp overflow in blocks table for values exceeding i64::MAX ([#5249](https://github.com/dfinity/ic/pull/5249))
- Fixed watchdog for initial sync to avoid killing the synchronization process ([#5250](https://github.com/dfinity/ic/pull/5250))
- Improved synchronization progress logs to show progress in relation to the full chain size ([#5250](https://github.com/dfinity/ic/pull/5250))
- Fixed flaky test_deriving_gaps_from_storage test ([#5024](https://github.com/dfinity/ic/pull/5024))
- Increased transaction search timeout from 10s to 30s for system tests ([#4446](https://github.com/dfinity/ic/pull/4446))

## [1.2.1] - 2025-05-10
### Added
- Token-specific metrics for multi-token instances - metrics now include token labels to help distinguish between different tokens ([#4790](https://github.com/dfinity/ic/pull/4790)).

### Changed
- Increased the sync thread watchdog timeout from 10 to 60 seconds to better handle IC instability cases ([#4863](https://github.com/dfinity/ic/pull/4863)).
- Added more resources for icrc_multitoken_rosetta_system tests to address flakiness ([#4741](https://github.com/dfinity/ic/pull/4741)).
- Always return ICRC-3 compliant certificate for consistency ([#4504](https://github.com/dfinity/ic/pull/4504)).

## [1.2.0] - 2025-04-04
### Added
- Support for multiple tokens within a single instance.

## Fixed
- Removed unnecessary recurrent block table scans to identify gaps -> sharp drop in I/O operations.


## [1.1.2] - 2024-11-21
### Fixed
- Support for icrc3 certificates

## [1.1.1] - 2024-07-09
### Added
- Added /ready endpoint which indicates whether Rosetta is finished with its initial block synch
- /call endpoint with the method 'query_block_range' to fetch multiple blocks at once
### Fixes
- Changed default database path to match /data/db.sqlite

## [1.1.0] - 2024-06-13
### Fixes
- Make search/transactions a custom SQL query for latency improvement
- Remove block count for faster /block response
### Added
- Tx hash indexer on blocks table
- Block hash indexer on blocks table
- Use spawn_blocking for blocking threads in a tokio environment
- Enable store-file option to be set by a user
### Added
- Tx hash indexer on blocks table
### Changed
- Add log to console output
- Separate read and write access between rosetta server and block synchronizer

## [1.0.2] - 2024-05-08
### Fixes
- Replacing internal crypto library `ic_canister_client_sender` with `ic_crypto_ed25519`
  and `ic_crypto_ecdsa_secp256k1`.
### Changed
- `/block` endpoint is changed to return the latest block if no index or hash is provided.

## [1.0.0] - 2024-03-26
### Added
- Original release.
