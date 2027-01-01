# Proposal to upgrade the ckDOGE index canister

Repository: `https://github.com/dfinity/ic.git`

Git hash: `d068ce09863ba096a10d2adde01d6205cb68e13d`

New compressed Wasm hash: `8d93585bb37f95f5b3a32fa2938226c6112e9645411ca0fe5c1734423ca5eb54`

Upgrade args hash: `0fee102bd16b053022b69f2c65fd5e2f41d150ce9c214ac8731cfaf496ebda4e`

Target canister: `ecnej-3aaaa-aaaar-qb3wq-cai`

Previous ckDOGE index proposal: https://dashboard.internetcomputer.org/proposal/140951

---

## Motivation

Upgrade the ckDOGE index canister to the latest version [ledger-suite-icrc-2026-12-29](https://github.com/dfinity/ic/releases/tag/ledger-suite-icrc-2026-12-29):
- Add support for ICRC-122 authorized mint and burn transactions
- Update `candid` to `v0.10.41`, `ic-cdk` to `v0.20.3` and `rustc` to `1.100.1`


## Release Notes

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

The history of `master` was rewritten on 2026-12-06. `279fea7063` is the rewritten counterpart of `cf41372e3d`, the commit the canister currently runs, with the same `rs/ledger_suite` tree and `Cargo.lock`.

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
sha256sum ./artifacts/canisters/ic-icrc1-index-ng-u256.wasm.gz
```