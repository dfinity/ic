//! The subnet merging canister records the artifacts of subnet merges, after
//! checking them against each other and against the registry: for each merge,
//! the CUPs at which the source and destination subnets halted and the
//! manifests of the states they halted at, as well as the manifest of the
//! merged state, which the CUP the destination subnet is recovered from refers
//! to.
//!
//! It records a merge only if the two subnets halted at their CUPs, the source
//! subnet was not recovered until it was deleted, and the destination subnet was
//! recovered from the merge of the states the two subnets halted at, and from
//! no other CUP after halting. Everyone can then look up the CUPs of a recorded
//! merge (see the README).

use candid::{CandidType, Deserialize};

pub use crate::subnet_merging_canister::{
    AppendChunkArgs, Artifact, CupInfo, InitArgs, Merge, SubmitMergeArgs,
};
mod canister_state;
mod registry;
mod subnet_merging_canister;
#[cfg(test)]
mod tests;
mod validation;

/// The artifacts of a subnet merge, as uploaded.
#[derive(Clone, CandidType, Deserialize)]
struct MergeArtifacts {
    /// The CUP the source subnet halted at, as a protobuf encoded
    /// `types.v1.CatchUpPackage`.
    #[serde(with = "serde_bytes")]
    source_cup: Vec<u8>,
    /// The manifest of the state the source subnet halted at, as a protobuf
    /// encoded `state.sync.v1.Manifest`.
    #[serde(with = "serde_bytes")]
    source_manifest: Vec<u8>,
    /// Like `source_cup`, for the destination subnet.
    #[serde(with = "serde_bytes")]
    destination_cup: Vec<u8>,
    /// Like `source_manifest`, for the destination subnet.
    #[serde(with = "serde_bytes")]
    destination_manifest: Vec<u8>,
    /// The manifest of the merged state.
    #[serde(with = "serde_bytes")]
    merged_manifest: Vec<u8>,
}

// Required by `rust_canister`, which builds the canister as a binary from this
// crate root.
#[allow(dead_code)]
fn main() {}
