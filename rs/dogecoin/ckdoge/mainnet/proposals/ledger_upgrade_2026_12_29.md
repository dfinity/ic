# Proposal to upgrade the ckDOGE ledger canister

Repository: `https://github.com/dfinity/ic.git`

Git hash: `d068ce09863ba096a10d2adde01d6205cb68e13d`

New compressed Wasm hash: `ab503126850b72fc428a258f4c72499924d44434368cd276706568d2717caff6`

Upgrade args hash: `0fee102bd16b053022b69f2c65fd5e2f41d150ce9c214ac8731cfaf496ebda4e`

Target canister: `efmc5-wyaaa-aaaar-qb3wa-cai`

Previous ckDOGE ledger proposal: https://dashboard.internetcomputer.org/proposal/143775

---

## Motivation

Upgrade the ckDOGE ledger canister to the latest version [ledger-suite-icrc-2026-12-29](https://github.com/dfinity/ic/releases/tag/ledger-suite-icrc-2026-12-29):
- Bound the Candid decoding of the ICRC-21 consent message argument
- Show memos that could alter how an ICRC-21 consent message is displayed as hex
- Fix the approval expiration in ICRC-21 consent messages for UTC offsets beyond ±9:06
- Add support for the ICRC-122 block types and the ICRC-152 `icrc152_mint` and `icrc152_burn` endpoints, disabled by default
- Update `candid` to `v0.10.41`, `ic-cdk` to `v0.20.3` and `rustc` to `1.100.1`


## Release Notes

```
git log --format='%C(auto) %h %s' 279fea70633b1582e1252f65310895c6d3e2a29c..d068ce09863ba096a10d2adde01d6205cb68e13d -- packages/icrc-ledger-types rs/ledger_suite/icrc1/ledger
3aad6b7fb6 chore: Release icrc-ledger-types 0.3.0 and dependents (#12456)
8499b33ff7 feat(icrc-ledger-types): put the CBOR encoding of Account behind a cbor feature (#12457)
97110dd510 chore(deps): refresh Cargo and Bazel lockfiles (hickory 0.26.4, zstd 1.6.0 security fixes) (#12374)
7902b29d17 chore(deps): bump rand to 0.10, rand_chacha to 0.10 and rand_distr to 0.6 (#12325)
0b6f5100e6 chore(deps): bump strum and strum_macros to 0.28.0 (#12223)
e46708a2f0 fix(ledgers): show unsafe ICRC-21 memos as hex in GenericDisplay consent messages (#12220)
e19448c378 chore(deps): refresh canister-runtime crates (candid, ic-cdk, num-bigint, serde_json, time, ...) (#12178)
46f5acc31b chore: rustc: 1.99.1 -> 1.100.0 (#12143)
e076492960 chore: cargo clippy fixes to prepare for the rustc upgrade: 1.99.1 -> 1.100.0 (#12142)
6a56f7998b fix(ledgers): DEFI-3048: bound Candid decoding of the ICRC-21 consent message argument (#12078)
bbbd7d0b0e chore: rustc: 1.98.1 -> 1.99.0 (#11735)
434e6b0db3 chore: simplify dependency graph (#11669)
1df984f325 test(Ledgers): DEFI-2967: Retrieve all ledger blocks using multiple get_blocks calls (#11427)
203c0a7f74 test(ledger): DEFI-2987: Change archive options before an archive is spawned (#11405)
d8149f6206 test(ledger): cover a subaccount-qualified ICRC-2 self-spend (#11139)
e9c4cd0cbb chore: move all crate definitions into workspace (#10812)
578242f328 test(Ledger_suite): DEFI-2949: Replace cddl crate in the block-schema test (#10799)
1c902b68bd chore: rustc: 1.95.0 -> 1.97.0 (#10762)
e2955603cc chore: cargo clippy fixes to prepare for the rustc upgrade: 1.95.0 -> 1.97.0 (#10732)
66ff9f9066 chore: bump rustc to v1.95.0 (#10698)
27f16acb3d fix: revert "chore: bump rustc to v1.95.0 (#10390)" (#10697)
22025d6155 chore: bump rustc to v1.95.0 (#10390)
69524e4342 chore: prepare for rustc version bump to v1.95.0 (#10637)
c6742f32ae chore: bump ic-agent to v0.47.3 (#10254)
712fe91313 test(ICRC_Ledger): DEFI-2646: Add canbench for get_blocks in ICRC ledger (#8653)
d93beafbcf chore: remove deprecated ic-cdk imports in ic-icrc1-ledger (#10321)
59c44791a4 chore: remove deprecated ic-cdk imports in ic-ledger-canister-core (#10317)
488d388b42 chore: remove unused DeFi rust dependencies (#10281)
0628b90320 ci(defi): check endpoints exported in a canister's WASM against its Candid specification (#10147)
06d71838fb chore(Ledgers): DEFI-2803: Update ICRC-21 URLs (#10105)
d53c816202 chore(icrc-ledger-types): DEFI-1894: Switch icrc-ledger-types bazel variants (#9900)
81a9374d12 feat(icrc1): implement ICRC-122/152 with ledger endpoints, index-ng, and Rosetta support (#9586)
4dd1235bc0 chore: Release icrc-ledger-types 0.2.0 and dependents (#9898)
b9d44c5446 feat(icrc-ledger-types): FI-1894: Gate ic-stable-structures dependency behind storable feature flag (#7520)
e91980a40c chore: 42u64 -> 42_u64 (#9523)
7b3bffc7ce chore(de-fi): Add separator before type suffix in integer literals. (#9433)
058ef429fb chore: Release icrc-ledger-types 0.1.13 (#9392)
```

The history of `master` was rewritten on 2026-12-06. `279fea7063` is the rewritten counterpart of `cf41372e3d`, the commit the canister currently runs, with the same `rs/ledger_suite` and `packages/icrc-ledger-types` trees and `Cargo.lock`.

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
sha256sum ./artifacts/canisters/ic-icrc1-ledger-u256.wasm.gz
```