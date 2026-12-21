//! The subnet merging canister records subnet merges, after checking their
//! artifacts against each other and against the registry: for each merge, the
//! CUPs at which the source and destination subnets halted and the manifests
//! of the states they halted at.
//!
//! It records a merge only if the two subnets halted at their CUPs, the source
//! subnet was not recovered until it was deleted, and the destination subnet was
//! recovered from the merge of the states the two subnets halted at, and from
//! no other CUP after halting, at a time more than 6 minutes after the CUP the
//! source subnet halted at, so that no ingress message to the source subnet
//! can be executed again. Everyone can then look up parts of the CUPs of a
//! recorded merge (see the README).

pub use crate::subnet_merging_canister::{
    AppendChunkArgs, Artifact, CupInfo, InitArgs, Merge, SubmitMergeArgs,
};
mod canister_state;
mod registry;
mod subnet_merging_canister;
#[cfg(test)]
mod tests;
mod validation;

// Required by `rust_canister`, which builds the canister as a binary from this
// crate root.
#[allow(dead_code)]
fn main() {}
