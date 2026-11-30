# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- Doc: `HttpRequestArgs::max_response_bytes` and `FlexibleHttpRequestArgs::max_response_bytes` may be up to 4MB for an outcall made by a bounded-wait call from a canister on the same subnet.

### Added

- Added the `args_hash` field to `CodeDeploymentRecord`, the SHA-256 hash of the init/post-upgrade argument of `install_code`. It is `None` for entries recorded before `args_hash` started being recorded in canister history.

## [0.11.0] - 2026-10-02

### Added

- Added the `million_round_instructions_total` field to `SubnetMetricsResult`, reporting the instructions the subnet accounted for across the execution phases of all rounds, in millions rounded up.
- Added the `Secp256r1` variant to the `EcdsaCurve` enum, selecting threshold ECDSA on the NIST P-256 curve. It maps to `1` in the `u32` conversion used by the `ic0.cost_sign_with_ecdsa` system API. No key of this curve is available yet; enabling one is a separate registry and governance step.

### Changed

- Doc: the `CyclesConsumed` amounts cover everything a canister consumed since April 2023, except `http_outcalls`, which covers only the outcalls made since May 2026.

## [0.10.0] - 2026-09-10

### Added

- Types for `subnet_metrics`:
  - Added the types `SubnetMetricsArgs` and `SubnetMetricsResult`.
- Added the `pricing_version` field to `HttpRequestArgs`, selecting the pricing mechanism for a canister HTTPS outcall: `1` ("legacy", the default, deprecated) or `2` ("pay-as-you-go").
- Types for `flexible_http_request`, a variant of `http_request` in which a committee of nodes return their individual HTTP responses instead of the subnet reaching consensus on one:
  - Added the types `FlexibleHttpRequestArgs`, `ReplicationCounts`, `FlexibleHttpRequestResult`, `FlexibleHttpRequestErr`, `FlexibleHttpGlobalError`, `FlexibleHttpNodeDetail`, `HttpRequestResourceReport`, `ResourceUsage` and `FlexibleHttpNodeError`.

## [0.9.0] - 2026-08-13

### Added

- Added the `PATCH` variant to the `HttpMethod` enum used by canister HTTPS outcalls (`http_request`). The variant is plumbed through the type but not yet enabled on replicated subnets.
- Added `minimum_incoming_canister_call_cycles` field to `CanisterSettings` and `DefiniteCanisterSettings`.
- Added `status_visibility` field to `CanisterSettings` and `DefiniteCanisterSettings`.
  - Added the type `StatusVisibility`.

### Changed

- Doc: `CanisterSettings::wasm_memory_threshold` is capped at 2<sup>48</sup> (i.e., 256TB), not 2<sup>64</sup>-1.
- Doc: the `CanisterLogFilter` variants filter on the half-open range `[start, end)`; `end` is exclusive, not inclusive.

## [0.8.0] - 2026-05-13

### Added

- Support for canister snapshot visibility settings:
  - Added `snapshot_visibility` field to `CanisterSettings` and `DefiniteCanisterSettings`.
  - Added the type `SnapshotVisibility`.
- Types for `list_canisters`:
  - Added the types `CanisterIdRange` and `ListCanistersResult`.
- Types for `canister_metrics`:
  - Added the types `CyclesConsumed`, `CanisterMetricsArgs`, and `CanisterMetricsResult`.
- Added `PUT` and `DELETE` variants to `HttpMethod`.

## [0.7.1] - 2026-03-03

This release supersedes 0.7.0, which has been yanked because it was missing the `log_memory_store_size` field in `MemoryMetrics`.

### Changed

- Added `log_memory_limit` field to `CanisterSettings` and `DefiniteCanisterSettings`.
- Added `filter` field to `FetchCanisterLogsArgs`.
  - `FetchCanisterLogsArgs` is now a struct instead of a type alias for `CanisterIdRecord`.
  - Added the type `CanisterLogFilter`.
- Added `log_memory_store_size` field to `MemoryMetrics`.

## [0.7.0] - 2026-03-02 [YANKED]

## [0.6.0] - 2026-01-09

### Changed

- Added `uninstall_code` and `sender_canister_version` fields to `TakeCanisterSnapshotArgs`.
- Added `rename_canister` variant to `ChangeDetails`.
  - Added the types `RenameCanisterRecord` and `RenameToRecord`.

## [0.5.0] - 2025-11-13

### Changed

- Removed `SettingsChange` variant from `ChangeDetails`.
- Added `from_cansiter_id` field to `LoadSnapshotRecord`.
- Added `ready_for_migration` and `version` fields to `CanisterStatusResult`.
- Added `registry_version` field to `SubnetInfoResult`.

Following changes are for the Candid interface changes proposed in this [forum post](https://forum.dfinity.org/t/proposal-making-variant-fields-optional-for-schema-evolution/57898#p-203913-proposed-solution-2).
- The `details` field in `Change` is optional.
- The `source` and `globals` fields in `ReadCanisterSnapshotMetadataResult` are optional.

### Added

- `CanisterMetadataArgs` and `CanisterMetadataResult` for the new method `canister_metadata`.

## [0.4.1] - 2025-09-04

### Fixed

- Used `candid:Reserved` inside `TakenFromCanister` and `MetadataUpload` variants in `SnapshotSource`.
- Renamed `MainMemory` to `WasmMemory` in `SnapshotDataKind` and `SnapshotDataOffset`.
- Added `source` field to `LoadSnapshotRecord`.

While this is technically a breaking change in the Rust type system, we are treating it as a patch fix.
This is because the affected types and methods are for new, unreleased features (snapshot download/upload).
Therefore, no existing services or canisters should be impacted by this change.

## [0.4.0] - 2025-08-25

### Changed

- Added `environment_variable` field to `CanisterSettings` and `DefiniteCanisterSettings`.
  - Added the type `EnvironmentVariable`.
- Added `settings_change` variant to `ChangeDetails`.
- Added `environment_variables_hash` field to `CreationRecord`.
- Added `is_replicated` field to `HttpRequestArgs`.

## [0.3.3] - 2025-08-20

### Fixed

- The `exported_globals` field in the `ReadCanisterSnapshotMetadataResult` and `UploadCanisterSnapshotMetadataArgs` structs has been renamed to `globals`.
- The associated type `ExportedGlobal` has been renamed to `SnapshotMetadataGlobal`.

While this is technically a breaking change in the Rust type system, we are treating it as a patch fix.
This is because the affected types and methods are for new, unreleased features (snapshot download/upload).
Therefore, no existing services or canisters should be impacted by this change.

## [0.3.2] - 2025-07-25

### Added

- Types for canister snapshot download/upload.

## [0.3.1] - 2025-05-09

### Added

- Types for `vetkd_public_key` and `vetkd_derive_key`.

## [0.3.0] - 2025-03-17

### Changed

- Added `wasm_memory_threshold` field to `CanisterSettings` and `DefiniteCanisterSettings`.
- Added the `memory_metrics` field to `CanisterStatusResult`.
  - Added the type `MemoryMetrics`.

### Added

- Implemented trait that convert from `EcdsaCurve` and `SchnorrAlgorithm` into `u32`.

## [0.2.1] - 2025-02-28

### Added

- Types for `fetch_canister_logs`.
- `CanisterIdRecord`, an alias for various argument and result types to enhance inter-operability.

### Fixed

- Doc: `HttpRequestArgs::max_response_bytes` is capped at 2MB, not 2MiB.

## [0.2.0] - 2025-02-18

### Changed

- Added `aux` field in `SignWithSchnorrArgs`, introducing `SchnorrAux` and `Bip341` types.
- Fixed `NodeMetrics` which should have a field `num_block_failures_total`, not `num_blocks_failures_total`.

## [0.1.0] - 2023-01-22

### Added

- Initial release of the `ic-management-canister-types` library.
