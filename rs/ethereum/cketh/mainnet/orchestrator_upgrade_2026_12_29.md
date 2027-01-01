# Proposal to upgrade the ledger suite orchestrator canister

Repository: `https://github.com/dfinity/ic.git`

Git hash: `d068ce09863ba096a10d2adde01d6205cb68e13d`

New compressed Wasm hash: `a2710a58ae4f33a99a1862ec7fe4ab9d6988313b3b59e03bfddff4143226faa1`

Upgrade args hash: `7e58e587472ffe742591172a29145e7d1905ade6cbf54fc807c2ad734b0bb510`

Target canister: `vxkom-oyaaa-aaaar-qafda-cai`

Previous ledger suite orchestrator proposal: https://dashboard.internetcomputer.org/proposal/143807

---

## Motivation

Upgrade all ledger suites managed by the orchestrator (ckETH and all ckERC20 tokens) to the latest version [ledger-suite-icrc-2026-12-29](https://github.com/dfinity/ic/releases/tag/ledger-suite-icrc-2026-12-29).

Ledgers:
- Bound the Candid decoding of the ICRC-21 consent message argument
- Show memos that could alter how an ICRC-21 consent message is displayed as hex
- Fix the approval expiration in ICRC-21 consent messages for UTC offsets beyond ±9:06
- Add support for the ICRC-122 block types and the ICRC-152 `icrc152_mint` and `icrc152_burn` endpoints, disabled by default

Indexes and archives:
- Add support for ICRC-122 authorized mint and burn transactions

Orchestrator:
- Disable block archiving for newly installed ledger suites, by raising the default archiving trigger threshold to `4_200_000_000` blocks

All canisters:
- Update `candid` to `v0.10.41`, `ic-cdk` to `v0.20.3` and `rustc` to `1.100.1`


## Release Notes

### Orchestrator

```
git log --format='%C(auto) %h %s' 202497b97bafe791e952dbd10d68e1ea849192b7..d068ce09863ba096a10d2adde01d6205cb68e13d -- rs/ethereum/ledger-suite-orchestrator
c09e3205ed chore(deps): replace paste with pastey (#12381)
7902b29d17 chore(deps): bump rand to 0.10, rand_chacha to 0.10 and rand_distr to 0.6 (#12325)
224b17e472 chore(deps): bump proptest from 1.6.0 to 1.12.0 (#12224)
e19448c378 chore(deps): refresh canister-runtime crates (candid, ic-cdk, num-bigint, serde_json, time, ...) (#12178)
ca6e0fa7eb chore: remove redundant lifetime annotations (#11903)
7860f75524 chore: cargo clippy fixes to prepare for the rustc upgrade: 1.97.1 -> 1.98.1 (#11533)
9c0fe66f65 feat(ledger-suite-orchestrator): disable archiving for newly installed ledger suites (#11417)
```

### Ledger Suite

The commit used `d068ce09863ba096a10d2adde01d6205cb68e13d` corresponds to the ICRC ledger suite release [ledger-suite-icrc-2026-12-29](https://github.com/dfinity/ic/releases/tag/ledger-suite-icrc-2026-12-29).

#### Ledger

```
git log --format='%C(auto) %h %s' 279fea70633b1582e1252f65310895c6d3e2a29c..d068ce09863ba096a10d2adde01d6205cb68e13d -- rs/ledger_suite/common rs/ledger_suite/icrc1/ledger rs/ledger_suite/icrc1/src rs/ledger_suite/icrc1/tokens_u256 packages/icrc-ledger-types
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
64f135de23 chore: inline DeFi bazel crate dependencies (#10193)
06d71838fb chore(Ledgers): DEFI-2803: Update ICRC-21 URLs (#10105)
d53c816202 chore(icrc-ledger-types): DEFI-1894: Switch icrc-ledger-types bazel variants (#9900)
81a9374d12 feat(icrc1): implement ICRC-122/152 with ledger endpoints, index-ng, and Rosetta support (#9586)
4dd1235bc0 chore: Release icrc-ledger-types 0.2.0 and dependents (#9898)
b9d44c5446 feat(icrc-ledger-types): FI-1894: Gate ic-stable-structures dependency behind storable feature flag (#7520)
c3533f3813 chore(ICRC_Ledger): DEFI-2747: Remove catch-all match arms in ICRC ledger (#9699)
e91980a40c chore: 42u64 -> 42_u64 (#9523)
7b3bffc7ce chore(de-fi): Add separator before type suffix in integer literals. (#9433)
058ef429fb chore: Release icrc-ledger-types 0.1.13 (#9392)
```

#### Index

```
git log --format='%C(auto) %h %s' 279fea70633b1582e1252f65310895c6d3e2a29c..d068ce09863ba096a10d2adde01d6205cb68e13d -- rs/ledger_suite/icrc1/index-ng
434e6b0db3 chore: simplify dependency graph (#11669)
49c56cdbc3 fix: scope the bazel cpu reservation to the test action (#11567)
e9c4cd0cbb chore: move all crate definitions into workspace (#10812)
f7a8de400d chore: use workspace crates everywhere (#10809)
73e0134b90 fix: correct block IDs returned by get_blocks when start is non-zero (#10738)
2a1c344479 chore: set bazel cpu reservation via exec_properties instead of via the cpu:n tag (#10786)
69524e4342 chore: prepare for rustc version bump to v1.95.0 (#10637)
0aadaf96e3 chore: remove deprecated ic-cdk imports in ic-icrc1-index-ng (#10324)
64f135de23 chore: inline DeFi bazel crate dependencies (#10193)
d53c816202 chore(icrc-ledger-types): DEFI-1894: Switch icrc-ledger-types bazel variants (#9900)
81a9374d12 feat(icrc1): implement ICRC-122/152 with ledger endpoints, index-ng, and Rosetta support (#9586)
1a2dda06ef ci: Enforce 42_u64, not 42u64. (#9452)
e91980a40c chore: 42u64 -> 42_u64 (#9523)
7b3bffc7ce chore(de-fi): Add separator before type suffix in integer literals. (#9433)
c1c3eb6813 refactor: Group cycles related types in new ic-types-cycles crate (#9341)
```

#### Archive

```
git log --format='%C(auto) %h %s' 279fea70633b1582e1252f65310895c6d3e2a29c..d068ce09863ba096a10d2adde01d6205cb68e13d -- rs/ledger_suite/icrc1/archive
e9c4cd0cbb chore: move all crate definitions into workspace (#10812)
69524e4342 chore: prepare for rustc version bump to v1.95.0 (#10637)
d53c816202 chore(icrc-ledger-types): DEFI-1894: Switch icrc-ledger-types bazel variants (#9900)
81a9374d12 feat(icrc1): implement ICRC-122/152 with ledger endpoints, index-ng, and Rosetta support (#9586)
e91980a40c chore: 42u64 -> 42_u64 (#9523)
7b3bffc7ce chore(de-fi): Add separator before type suffix in integer literals. (#9433)
```

The history of `master` was rewritten on 2026-12-06. `202497b97b` is the rewritten counterpart of `7360f8f35b`, the commit installed by the previous orchestrator proposal, and `279fea7063` is the rewritten counterpart of `cf41372e3d`, the commit the managed ledger suites currently run. In both cases, the `rs/ethereum` and `rs/ledger_suite` trees and `Cargo.lock` are the same.

## Upgrade args

```
git fetch
git checkout d068ce09863ba096a10d2adde01d6205cb68e13d
didc encode -d rs/ethereum/ledger-suite-orchestrator/ledger_suite_orchestrator.did -t '(OrchestratorArg)' '(
  variant {
    UpgradeArg = record {
      git_commit_hash = opt "d068ce09863ba096a10d2adde01d6205cb68e13d";
      ledger_compressed_wasm_hash = opt "ab503126850b72fc428a258f4c72499924d44434368cd276706568d2717caff6";
      index_compressed_wasm_hash = opt "8d93585bb37f95f5b3a32fa2938226c6112e9645411ca0fe5c1734423ca5eb54";
      archive_compressed_wasm_hash = opt "5b83c21bb24228094a582378164d3d8e05afe602b57974786c7c1139675ddf83";
    }
  },
)' | xxd -r -p | sha256sum
```

## Wasm Verification

Verify that the hash of the gzipped WASM matches the proposed hash.

```
git fetch
git checkout d068ce09863ba096a10d2adde01d6205cb68e13d
"./ci/container/build-ic.sh" "--canisters"
sha256sum ./artifacts/canisters/ic-ledger-suite-orchestrator-canister.wasm.gz
```

Verify that the hashes of the gzipped WASMs for the ledger, index and archive match the proposed hashes in the upgrade arguments.

```
git fetch
git checkout d068ce09863ba096a10d2adde01d6205cb68e13d
"./ci/container/build-ic.sh" "--canisters"
sha256sum ./artifacts/canisters/ic-icrc1-ledger-u256.wasm.gz
sha256sum ./artifacts/canisters/ic-icrc1-index-ng-u256.wasm.gz
sha256sum ./artifacts/canisters/ic-icrc1-archive-u256.wasm.gz
```
