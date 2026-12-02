//! The manifest of a checkpoint: its types and encoding, the computation of its
//! root hash, its validation, and the derivation of the manifest of a merged
//! state from the manifests of the two states being merged.
//!
//! This crate only operates on manifests, never on the checkpoints they
//! describe, so it does not depend on a file system and also builds for
//! canisters (`wasm32-unknown-unknown`).

pub mod builder;
pub mod hash;
pub mod merge;
mod proto;
mod types;
mod validation;

pub use types::*;
pub use validation::*;
