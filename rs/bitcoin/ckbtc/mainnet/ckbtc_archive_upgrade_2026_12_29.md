# Proposal to upgrade the ckBTC archive canister

Repository: `https://github.com/dfinity/ic.git`

Git hash: `d068ce09863ba096a10d2adde01d6205cb68e13d`

New compressed Wasm hash: `64cb71381979cdfa699a17c1201b283a798c61be947592663a051856cec49f0f`

Upgrade args hash: `0fee102bd16b053022b69f2c65fd5e2f41d150ce9c214ac8731cfaf496ebda4e`

Target canister: `nbsys-saaaa-aaaar-qaaga-cai`

Previous ckBTC archive proposal: https://dashboard.internetcomputer.org/proposal/140950

---

## Motivation

Upgrade the ckBTC archive canister to the latest version [ledger-suite-icrc-2026-12-29](https://github.com/dfinity/ic/releases/tag/ledger-suite-icrc-2026-12-29):
- Add support for ICRC-122 authorized mint and burn transactions
- Update `candid` to `v0.10.41`, `ic-cdk` to `v0.20.3` and `rustc` to `1.100.1`


## Release Notes

```
git log --format='%C(auto) %h %s' 279fea70633b1582e1252f65310895c6d3e2a29c..d068ce09863ba096a10d2adde01d6205cb68e13d -- rs/ledger_suite/icrc1/archive
e9c4cd0cbb chore: move all crate definitions into workspace (#10812)
69524e4342 chore: prepare for rustc version bump to v1.95.0 (#10637)
d53c816202 chore(icrc-ledger-types): DEFI-1894: Switch icrc-ledger-types bazel variants (#9900)
81a9374d12 feat(icrc1): implement ICRC-122/152 with ledger endpoints, index-ng, and Rosetta support (#9586)
e91980a40c chore: 42u64 -> 42_u64 (#9523)
7b3bffc7ce chore(de-fi): Add separator before type suffix in integer literals. (#9433)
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
sha256sum ./artifacts/canisters/ic-icrc1-archive.wasm.gz
```