//! The subnet merging canister records the artifacts of subnet merges, after
//! checking that they are consistent: for each merge, the CUPs at which the
//! source and destination subnets halted and the manifests of the states they
//! halted at, as well as the CUP the destination subnet is recovered from and the
//! manifest of the merged state that CUP refers to.
//!
//! Everyone can then look up the three CUPs of a recorded merge, to check them
//! against the registry: that the two subnets halted at their CUPs and were not
//! recovered since, and that the destination subnet was recovered from the
//! merged CUP (see the README).

use candid::{CandidType, Deserialize};

pub use crate::subnet_merging_canister::{
    AppendChunkArgs, Artifact, CupInfo, InitArgs, Merge, SubmitMergeArgs,
};
pub use crate::validation::MAINNET_ROOT_KEY_DER;

mod canister_state;
mod subnet_merging_canister;
#[cfg(test)]
mod tests;
mod validation;

/// The artifacts of a subnet merge, as uploaded.
#[derive(Clone, CandidType, Deserialize)]
struct MergeArtifacts {
    /// A certificate for the public key of the source subnet, i.e. a CBOR
    /// encoded `Certificate` whose tree contains
    /// `/subnet/<source subnet ID>/public_key`.
    #[serde(with = "serde_bytes")]
    source_certificate: Vec<u8>,
    /// The CUP the source subnet halted at, as a protobuf encoded
    /// `types.v1.CatchUpPackage`.
    #[serde(with = "serde_bytes")]
    source_cup: Vec<u8>,
    /// The manifest of the state the source subnet halted at, as a protobuf
    /// encoded `state.sync.v1.Manifest`.
    #[serde(with = "serde_bytes")]
    source_manifest: Vec<u8>,
    /// Like `source_certificate`, for the destination subnet.
    #[serde(with = "serde_bytes")]
    destination_certificate: Vec<u8>,
    /// Like `source_cup`, for the destination subnet.
    #[serde(with = "serde_bytes")]
    destination_cup: Vec<u8>,
    /// Like `source_manifest`, for the destination subnet.
    #[serde(with = "serde_bytes")]
    destination_manifest: Vec<u8>,
    /// The CUP the destination subnet is recovered from, which refers to the
    /// merged state.
    #[serde(with = "serde_bytes")]
    merged_cup: Vec<u8>,
    /// The manifest of the merged state.
    #[serde(with = "serde_bytes")]
    merged_manifest: Vec<u8>,
}

// Required by `rust_canister`, which builds the canister as a binary from this
// crate root.
#[allow(dead_code)]
fn main() {}
