# ICRC Ledger Types

This package defines types for interacting with the [DFINITY](https://dfinity.org/) implementation of the
[ICRC-1](https://github.com/dfinity/ICRC-1/tree/2e693e153dfa2afd9242cdbd82a8cd688fcfc4e5/standards/ICRC-1),
[ICRC-2](https://github.com/dfinity/ICRC-1/tree/2e693e153dfa2afd9242cdbd82a8cd688fcfc4e5/standards/ICRC-2), and
[ICRC-3](https://github.com/dfinity/ICRC-1/tree/2e693e153dfa2afd9242cdbd82a8cd688fcfc4e5/standards/ICRC-3) fungible
token standards.

## Features

By default, the library does not include `impl Storable for Account` and has no dependency on
`ic-stable-structures`. Enable the `storable` feature to opt in to both. This allows users of this
library to independently choose the version of `ic-stable-structures` to depend on (if any).

Similarly, `Account` implements the `Encode` and `Decode` traits of `minicbor` only with the `cbor`
feature, which adds the dependencies on `minicbor` and `icrc-cbor`. The `storable` feature enables
the `cbor` feature, since `impl Storable for Account` uses this CBOR encoding.
