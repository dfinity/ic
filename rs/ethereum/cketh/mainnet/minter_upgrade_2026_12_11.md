# Proposal to upgrade the ckETH minter canister

Repository: `https://github.com/dfinity/ic.git`

Git hash: `ed6e2ecb36f500e650adb910ea1b5c38ae595487`

New compressed Wasm hash: `499c18945ac8ab22f46bfd354ab362c295fbbbf964df8ec7c6bcdb66e8de5eb0`

Upgrade args hash: `0fee102bd16b053022b69f2c65fd5e2f41d150ce9c214ac8731cfaf496ebda4e`

Target canister: `sv3dd-oaaaa-aaaar-qacoa-cai`

Previous ckETH minter proposal: https://dashboard.internetcomputer.org/proposal/144213

---

## Motivation

Upgrade the ckETH minter to support [ICRC-21](https://github.com/dfinity/ICRC/blob/main/ICRCs/ICRC-21/ICRC-21.md) canister call consent messages, so that ICRC-21-aware wallets, such as OISY via [ICRC-49](https://github.com/dfinity/wg-identity-authentication/blob/main/topics/icrc_49_call_canister.md), can show users a human-readable description of a `withdraw_eth` or `withdraw_erc20` call before they sign it.

With this upgrade:
* The new endpoint `icrc21_canister_call_consent_message` describes `withdraw_eth` and `withdraw_erc20` requests: the amount to convert, the Ethereum destination address, how the Ethereum transaction fee is paid, and the source subaccounts, if any. Both the generic (Markdown) and the fields display are supported. Requests that the minter would reject, for example to a blocked address or below the minimum withdrawal amount, get an error instead of a consent message. Other methods are not supported.
* For `withdraw_erc20`, the number of decimals of the ckERC20 token is retrieved from its ledger with a bounded-wait call and cached.
* The new query endpoint `icrc10_supported_standards` lists ICRC-10 and ICRC-21.
* The new metric `cketh_minter_deposit_registrations_total` counts the requests to `deposit_eth` and `deposit_erc20` by asset kind and outcome: a new registration, an already registered address, or the reason the request was refused.
* The blocklist is updated from the current OFAC SDN list (36 addresses added).
* Dependencies and the Rust toolchain are updated.

The withdrawal endpoints themselves are not changed. This version has been running on the ckSepoliaETH minter (`jzenf-aiaaa-aaaar-qaa7q-cai`) since 2026-12-11. The ICRC-21 consent messages have been running there since 2026-12-09 and were also checked in OISY.


## Release Notes

```
git log --format='%C(auto) %h %s' ba1608de669c5063648a5cc372d6237bc0887c1f..ed6e2ecb36f500e650adb910ea1b5c38ae595487 -- rs/ethereum/cketh/minter
ed6e2ecb36 feat(cketh-minter): count deposit registration requests (#12492)
8499b33ff7 feat(icrc-ledger-types): put the CBOR encoding of Account behind a cbor feature (#12457)
3d0e90e138 feat(cketh-minter): support ICRC-21 consent messages (#12071)
f600da56fd chore(deps): build alloy without k256 (#12380)
7902b29d17 chore(deps): bump rand to 0.10, rand_chacha to 0.10 and rand_distr to 0.6 (#12325)
daf6fd0059 chore(cketh): DEFI-3070: update the ckETH minter blocklist from the current OFAC SDN list (#12246)
b8a2d1d161 chore(deps): bump crates across majors that need no code changes (#12181)
e19448c378 chore(deps): refresh canister-runtime crates (candid, ic-cdk, num-bigint, serde_json, time, ...) (#12178)
46f5acc31b chore: rustc: 1.99.1 -> 1.100.0 (#12143)
32128f6799 chore(ci): tag four more slow PR tests with long_test (#11971)
ca6e0fa7eb chore: remove redundant lifetime annotations (#11903)
5b63626275 fix: deflake //rs/ethereum/cketh/minter:deposit_from_cex (#11807)
 ```

The history of `master` was rewritten on 2026-12-06. `ba1608de66` is the rewritten counterpart of `3ce0386243`, the commit installed by the previous proposal, with the same `rs/ethereum` tree and `Cargo.lock`.

## Upgrade args

```
git fetch
git checkout ed6e2ecb36f500e650adb910ea1b5c38ae595487
didc encode '()' | xxd -r -p | sha256sum
```

## Wasm Verification

Verify that the hash of the gzipped WASM matches the proposed hash.

```
git fetch
git checkout ed6e2ecb36f500e650adb910ea1b5c38ae595487
"./ci/container/build-ic.sh" "--canisters"
sha256sum ./artifacts/canisters/ic-cketh-minter.wasm.gz
```