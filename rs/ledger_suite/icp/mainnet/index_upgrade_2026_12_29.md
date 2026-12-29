# Proposal to upgrade the ICP index canister

Repository: `https://github.com/dfinity/ic.git`

Git hash: `d068ce09863ba096a10d2adde01d6205cb68e13d`

New compressed Wasm hash: `3463e8f49704ae381df365f9723919d6f1f77b8b8f659c2c6f2402cee3b64fc2`

Upgrade args hash: `0fee102bd16b053022b69f2c65fd5e2f41d150ce9c214ac8731cfaf496ebda4e`

Target canister: `qhbym-qaaaa-aaaaa-aaafq-cai`

Previous ICP index proposal: https://dashboard.internetcomputer.org/proposal/138270

Forum discussion: https://forum.dfinity.org/t/nns-updates-aggregation-thread/23551

---

## Motivation

- Retrieve blocks from the ledger at a fixed, configurable interval (1 second by default), instead of an adaptive one
- Change the init and upgrade argument to `opt IndexArg`, consistent with the ICRC index
- Update `candid` to `v0.10.41`, `ic-cdk` to `v0.20.3` and `rustc` to `1.100.1`


## Release Notes

```
git log --format='%C(auto) %h %s' bf7f9e265989f834d3cdb75ec3c98a0239f87d06..d068ce09863ba096a10d2adde01d6205cb68e13d -- packages/icrc-ledger-types packages/ic-http-types rs/ledger_suite/icp/index rs/ledger_suite/icp/src rs/ledger_suite/common/ledger_canister_core/src rs/ledger_suite/common/ledger_core rs/rust_canisters/canister_log
908622c31f chore(deps): replace serde_cbor with serde_cbor_2 (#12386)
3aad6b7fb6 chore: Release icrc-ledger-types 0.3.0 and dependents (#12456)
8499b33ff7 feat(icrc-ledger-types): put the CBOR encoding of Account behind a cbor feature (#12457)
0b6f5100e6 chore(deps): bump strum and strum_macros to 0.28.0 (#12223)
e46708a2f0 fix(ledgers): show unsafe ICRC-21 memos as hex in GenericDisplay consent messages (#12220)
6a56f7998b fix(ledgers): DEFI-3048: bound Candid decoding of the ICRC-21 consent message argument (#12078)
434e6b0db3 chore: simplify dependency graph (#11669)
49c56cdbc3 fix: scope the bazel cpu reservation to the test action (#11567)
7860f75524 chore: cargo clippy fixes to prepare for the rustc upgrade: 1.97.1 -> 1.98.1 (#11533)
e9c4cd0cbb chore: move all crate definitions into workspace (#10812)
f7a8de400d chore: use workspace crates everywhere (#10809)
2a1c344479 chore: set bazel cpu reservation via exec_properties instead of via the cpu:n tag (#10786)
70e3a7c04f feat: bump prost-related crates (tonic, etc) from 0.13 to 0.14 (#10711)
69524e4342 chore: prepare for rustc version bump to v1.95.0 (#10637)
59c44791a4 chore: remove deprecated ic-cdk imports in ic-ledger-canister-core (#10317)
9326916ca7 chore: DEFI-2304 remove deprecated ic-cdk imports in ic-icp-index (#10319)
64f135de23 chore: inline DeFi bazel crate dependencies (#10193)
b585a95c53 chore: Inline DeFi Bazel dependencies (#10117)
06d71838fb chore(Ledgers): DEFI-2803: Update ICRC-21 URLs (#10105)
d53c816202 chore(icrc-ledger-types): DEFI-1894: Switch icrc-ledger-types bazel variants (#9900)
81a9374d12 feat(icrc1): implement ICRC-122/152 with ledger endpoints, index-ng, and Rosetta support (#9586)
4dd1235bc0 chore: Release icrc-ledger-types 0.2.0 and dependents (#9898)
b9d44c5446 feat(icrc-ledger-types): FI-1894: Gate ic-stable-structures dependency behind storable feature flag (#7520)
e91980a40c chore: 42u64 -> 42_u64 (#9523)
7b3bffc7ce chore(de-fi): Add separator before type suffix in integer literals. (#9433)
058ef429fb chore: Release icrc-ledger-types 0.1.13 (#9392)
a6da22ee58 feat(ICP_Ledger): DEFI-2593: Add ChangeArchiveOptions to upgrade arguments (#8373)
f49865c6fe fix: deflake //rs/ledger_suite/icp/index:retrieve_blocks_from_ledger_interval_test (#9306)
7b3934c1cf chore: tag retrieve_blocks_from_ledger_interval_test as long_test (#8893)
03eeaef78f feat(ICP_Index): unify init and update args (#8601)
a6e7693ba7 chore(ICRC-Ledger): DEFI-2625: remove stable structures migration code (#8492)
37166ba535 fix(ICP_Index): DEFI-1144: ICP Index compatibility fixes (#8539)
18d3980c99 test(ICP_Ledger): DEFI-2620: Add ICP test ledger (#8490)
33e2301ba6 feat(ICP_Index): add fixed timer interval for retrieving blocks from ledger (#8381)
bc0b68b091 chore: Drop unused dependencies (#8470)
4cd28fd61d feat(icrc-ledger-types): add MetadataKey type (#8216)
0e2ba148a2 feat(icrc-ledger-types): DEFI-1901: add ICRC-107 schema (#8068)
838fa88c17 chore: rust: 1.90.0 -> 1.92.0  (#8124)
5cc5e14db5 chore(ICRC-Ledger): DEFI-2590: change fee collector tx field name from op to mthd (#8230)
61283d2e7a feat(ICRC_Ledger): DEFI-2541: Make tx.op string optional, but still require Operation in Transaction (#7848)
026d1ab47a chore: ic-cdk v0.19 & ic-cdk-timers v1.0.0 (#7494)
62425bf854 feat(ICRC-Index): add and handle ICRC-107 fee collector blocks (#7411)
9a43d818fd fix(icrc-ledger-types): remove unnecessary fee from the schema (#7475)
d1c0892af9 feat(Ledgers): FI-1881: Check ledger liquid cycles balance before spawning archive (#7363)
24e316ffe9 chore(icrc-ledger-types): release version 0.1.12 of icrc-ledger-types (#7291)
74bb52b35e feat(ICRC-Index): FI-1759: stop indexing and report error in case of unknown block (#6996)
a181214e20 chore(Ledger_suite): FI-1888: Remove ledger_suite dependency on ic-nns-constants (#7267)
70874d37ff fix(icrc-ledger-types): FI-1866: Add try_from_subaccount_to_principal (#6911)
0280664731 chore(Ledgers): Remove unused dependencies (#7012)
42031b0f02 chore(ICP_Ledger): FI-1845: Remove ICP ledger notify-method feature (#6717)
9607d1d141 chore: bump rust to 1.89 (#6758)
2efd4b6be7 chore(Ledgers): FI-1865: Simplify canister ID conversion (#6858)
40379a1aee chore(icrc-ledger-types): bump version with recent icrc21 types changes, update changelog (#6860)
2145a26749 fix(ICP-Index): remove incorrect account id data type comment, add separate type (#6764)
4d98830f85 refactor(Ledger_suite): FI-1814: Move test_http_request_decoding_quota (#6729)
08b1e7ffc3 chore: bumping edition to 2024 (#6715)
242f6e16a6 feat: migrate to edition 2024 (#6667)
```

The history of `master` was rewritten on 2026-12-06. `bf7f9e2659` is the rewritten counterpart of `69b755062f`, the commit installed by the previous proposal, with identical contents in the paths listed above and the same `Cargo.lock`.

## Upgrade args

```
git fetch
git checkout d068ce09863ba096a10d2adde01d6205cb68e13d
didc encode '()' | xxd -r -p | sha256sum
```

## Wasm Verification

Verify that the hash of the gzipped WASM matches the proposed hash.

```
git fetch
git checkout d068ce09863ba096a10d2adde01d6205cb68e13d
"./ci/container/build-ic.sh" "--canisters"
sha256sum ./artifacts/canisters/ic-icp-index-canister.wasm.gz
```