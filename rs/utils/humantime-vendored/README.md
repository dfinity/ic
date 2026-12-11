# `humantime-vendored`

The duration parser and formatter of the [`humantime`](https://crates.io/crates/humantime) crate,
version 2.4.0, kept in-tree because `humantime` is unmaintained
([RUSTSEC-2026-0542](https://rustsec.org/advisories/RUSTSEC-2026-0542.html)) and its repository is
archived. Rate-limit rules, NNS and SNS durations and the duration flags of `ic-boundary` are
written in humantime's format, which this crate keeps.

The header of [`src/lib.rs`](src/lib.rs) lists how the code differs from upstream.
