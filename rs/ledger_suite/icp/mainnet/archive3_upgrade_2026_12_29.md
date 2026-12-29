# Proposal to upgrade the ICP archive3 canister

Repository: `https://github.com/dfinity/ic.git`

Git hash: `d068ce09863ba096a10d2adde01d6205cb68e13d`

New compressed Wasm hash: `ae67f20c62e1355afbd32123e5bf8c4cb1a29f9b6d2e5e6353d456162fca1420`

Upgrade args hash: `0fee102bd16b053022b69f2c65fd5e2f41d150ce9c214ac8731cfaf496ebda4e`

Target canister: `q4eej-kyaaa-aaaaa-aaaha-cai`

Previous ICP archive3 proposal: https://dashboard.internetcomputer.org/proposal/138276

Forum discussion: https://forum.dfinity.org/t/nns-updates-aggregation-thread/23551

---

## Motivation

- Bound the Candid decoding in the archive endpoints
- Update `candid` to `v0.10.41`, `ic-cdk` to `v0.20.3` and `rustc` to `1.100.1`


## Release Notes

```
git log --format='%C(auto) %h %s' bf7f9e265989f834d3cdb75ec3c98a0239f87d06..d068ce09863ba096a10d2adde01d6205cb68e13d -- packages/icrc-ledger-types rs/ledger_suite/icp/archive rs/ledger_suite/icp/src rs/ledger_suite/common/ledger_canister_core rs/ledger_suite/common/ledger_core
908622c31f chore(deps): replace serde_cbor with serde_cbor_2 (#12386)
3aad6b7fb6 chore: Release icrc-ledger-types 0.3.0 and dependents (#12456)
8499b33ff7 feat(icrc-ledger-types): put the CBOR encoding of Account behind a cbor feature (#12457)
0b6f5100e6 chore(deps): bump strum and strum_macros to 0.28.0 (#12223)
e46708a2f0 fix(ledgers): show unsafe ICRC-21 memos as hex in GenericDisplay consent messages (#12220)
eb720e51a4 fix(ICP_Ledger): DEFI-3059: bound Candid decoding in the ICP archive endpoints (#12107)
6a56f7998b fix(ledgers): DEFI-3048: bound Candid decoding of the ICRC-21 consent message argument (#12078)
434e6b0db3 chore: simplify dependency graph (#11669)
e9c4cd0cbb chore: move all crate definitions into workspace (#10812)
70e3a7c04f feat: bump prost-related crates (tonic, etc) from 0.13 to 0.14 (#10711)
d29ae66b58 chore: remove deprecated ic-cdk imports in ic-icp-archive (#10318)
59c44791a4 chore: remove deprecated ic-cdk imports in ic-ledger-canister-core (#10317)
06d71838fb chore(Ledgers): DEFI-2803: Update ICRC-21 URLs (#10105)
d53c816202 chore(icrc-ledger-types): DEFI-1894: Switch icrc-ledger-types bazel variants (#9900)
81a9374d12 feat(icrc1): implement ICRC-122/152 with ledger endpoints, index-ng, and Rosetta support (#9586)
4dd1235bc0 chore: Release icrc-ledger-types 0.2.0 and dependents (#9898)
b9d44c5446 feat(icrc-ledger-types): FI-1894: Gate ic-stable-structures dependency behind storable feature flag (#7520)
e91980a40c chore: 42u64 -> 42_u64 (#9523)
7b3bffc7ce chore(de-fi): Add separator before type suffix in integer literals. (#9433)
058ef429fb chore: Release icrc-ledger-types 0.1.13 (#9392)
a6da22ee58 feat(ICP_Ledger): DEFI-2593: Add ChangeArchiveOptions to upgrade arguments (#8373)
a6e7693ba7 chore(ICRC-Ledger): DEFI-2625: remove stable structures migration code (#8492)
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
9607d1d141 chore: bump rust to 1.89 (#6758)
2efd4b6be7 chore(Ledgers): FI-1865: Simplify canister ID conversion (#6858)
40379a1aee chore(icrc-ledger-types): bump version with recent icrc21 types changes, update changelog (#6860)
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
sha256sum ./artifacts/canisters/ledger-archive-node-canister.wasm.gz
```