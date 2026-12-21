# Proposal to upgrade the ckBTC minter canister

Repository: `https://github.com/dfinity/ic.git`

Git hash: `1c1731ae61f4709ad364622afb882a6b27181148`

New compressed Wasm hash: `70d44c5de6942e77f35c9af22a7a4388e89490282311e8fe8ff9e79e219c67c7`

Upgrade args hash: `abf6b9f54bb94025c0aff10c4eb05e182118052d6c7a490c2aa50ea651ed7d23`

Target canister: `mqygn-kiaaa-aaaar-qaadq-cai`

Previous ckBTC minter proposal: https://dashboard.internetcomputer.org/proposal/141772

---

## Motivation

* Match UTXOs by outpoint instead of by the full UTXO record. After a Bitcoin reorganization, the Bitcoin canister may report a UTXO the minter already knows at a different block height. Such a UTXO is now recognized as known, both for deposits and for the minter's main address, instead of being treated as new. UTXOs reported at a different height are counted in a new metric.
* When `update_balance` checks several new deposit UTXOs, a failed check of one UTXO no longer prevents the remaining UTXOs from being processed.
* Bound Candid decoding in the ICRC-21 consent message endpoint.
* Dependency updates (in particular `ic-cdk` 0.20) and Rust toolchain upgrades.


## Release Notes

```
git log --format='%C(auto) %h %s' 50ba5020d6d654d70a48d964969fef8443fb42ae..1c1731ae61f4709ad364622afb882a6b27181148 -- rs/bitcoin/ckbtc/minter
1c1731ae61 feat(ckbtc): count main-address UTXOs reported at a different height (#12397)
c72c7a9776 fix(ckbtc): match deposit UTXOs by outpoint in update_balance (#12365)
f2203a3a72 fix(ckbtc): deduplicate main-account UTXOs by outpoint (#12336)
ad647fe608 chore(deps): bump rand to 0.10, rand_chacha to 0.10 and rand_distr to 0.6 (#12325)
038ddfcc0c fix(ckbtc): DEFI-3054: process remaining UTXOs when one check fails in update_balance (#12088)
9a9f454727 chore(ckbtc): update bech32 to 0.12.0, which rewords invalid-address errors (#12268)
756b55dc58 chore(ci): fail cargo lint on Cargo's own warnings (#12213)
2a6374755c chore(deps): bump crates across majors that need no code changes (#12181)
c712eb2eeb chore: rustc: 1.99.1 -> 1.100.0 (#12143)
a4162b7644 chore(ckbtc/ckdoge): DEFI-3048: use the shared ICRC-21 consent message argument helpers (#12103)
7cc985d639 fix(ckbtc/ckdoge): bound Candid decoding in the ICRC-21 consent endpoints (#12072)
020946cb55 chore(ci): tag four more slow PR tests with long_test (#11971)
32cfd05067 chore: remove redundant lifetime annotations (#11903)
905560f5c8 chore: rustc: 1.98.1 -> 1.99.0 (#11735)
7b8819b0a2 chore: simplify dependency graph (#11669)
4084f0d72a chore: Bump candid to v0.10.36 (#11653)
df047c0558 chore: rustc: 1.97.1 -> 1.98.1 (#11534)
4847095845 refactor: drop the legacy canister_log store from SystemState (#10821)
6ca30003de feat: migrate to ic-cdk 0.20 (#11069)
b3a371e804 feat: migrate non-governance canisters to new ic_cdk call interface (#10995)
efe5ded054 chore: migrate ic-cdk usage to new management canister API (#10930)
6ed0116324 chore: move all crate definitions into workspace (#10812)
f245d740fb chore: use workspace crates everywhere (#10809)
194c6da295 chore: cargo clippy fixes to prepare for the rustc upgrade: 1.95.0 -> 1.97.0 (#10732)
00f0a736dd fix: Revert "refactor: remove legacy canister_log and drop log memory store feature flag (#10714)" (#10749)
5b0f6ee8e3 refactor: remove legacy canister_log and drop log memory store feature flag (#10714)
5ee93a4131 chore: bump rustc to v1.95.0 (#10698)
688cdad36a perf: Compare proper `CanisterIds` as `u64` values (#10664)
d202c1f06f fix: revert "chore: bump rustc to v1.95.0 (#10390)" (#10697)
17c50a475b chore: bump rustc to v1.95.0 (#10390)
5297f59ed2 chore: prepare for rustc version bump to v1.95.0 (#10637)
937e3a6139 chore: bump ic-agent to v0.47.3 (#10254)
63b841f4fa chore: remove unused DeFi rust dependencies (#10281)
7fb12c2e43 ci(defi): check endpoints exported in a canister's WASM against its Candid specification (#10147)
a4c946ed6e feat(PocketIC): canister creation with cycles (#10206)
488cf30c14 chore: inline DeFi bazel crate dependencies (#10193)
 ```

## Upgrade args

```
git fetch
git checkout 1c1731ae61f4709ad364622afb882a6b27181148
didc encode -d rs/bitcoin/ckbtc/minter/ckbtc_minter.did -t '(MinterArg)' '(variant { Upgrade = null })' | xxd -r -p | sha256sum
```

## Wasm Verification

Verify that the hash of the gzipped WASM matches the proposed hash.

```
git fetch
git checkout 1c1731ae61f4709ad364622afb882a6b27181148
"./ci/container/build-ic.sh" "--canisters"
sha256sum ./artifacts/canisters/ic-ckbtc-minter.wasm.gz
```