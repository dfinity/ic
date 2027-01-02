//! Validation error types for the Phase-2 upgrade payload section.

use ic_types::{NodeId, NumberOfNodes, state_manager::StateManagerError};

/// The reason why an upgrade payload was determined to be invalid. These are
/// reproducible: the same block will always be rejected.
#[derive(Debug, Eq, PartialEq)]
pub enum InvalidUpgradePayloadReason {
    /// A `Request` was issued for a node other than the block maker.
    RequestNodeMismatch { node: NodeId, proposer: NodeId },
    /// A `Return` was issued for a node other than the block maker.
    ReturnNodeMismatch { node: NodeId, proposer: NodeId },
    /// A `Request` was issued by a node that already holds a permit.
    RequestWhileRebooting { node: NodeId },
    /// A `Return` was issued by a node that holds no permit.
    ReturnWithoutPermit { node: NodeId },
    /// The number of outstanding permits (requested or authorized) meets
    /// the subnet's maximum number of rebooting nodes.
    SlotsExhausted {
        slots_in_use: NumberOfNodes,
        permits: NumberOfNodes,
    },
    /// An `Authorize` was issued for a node with no outstanding request.
    AuthorizeNoOutstandingRequest { node: NodeId },
    /// An `Authorize` contains an invalid signature.
    AuthorizeInvalidSignature,
    /// An `Authorize` contains an invalid share (content
    /// mismatch, or signer is not a member).
    AuthorizeInvalidShare { signer: NodeId },
    /// An `Authorize` was issued from a node that is leaving.
    AuthorizeFromLeavingNode { signer: NodeId },
    /// An `Authorize` was issued from a node that is upgrading, or about to.
    AuthorizeFromUpgradingNode { signer: NodeId },
    /// An `Authorize` does not carry enough valid shares (≥ the active
    /// staying nodes).
    AuthorizeInsufficientShares {
        collected: usize,
        threshold: NumberOfNodes,
    },
    /// An `Authorize` was issued for a node that is leaving.
    AuthorizeLeavingNode { node: NodeId },
    /// Failed to decode the upgrade payload from protobuf.
    DecodeFailed(String),
    /// The node request being expired is still a member of the subnet, or has
    /// no open requests.
    InvalidExpire { node: NodeId },
    /// An upgrade payload was created, but the rollout of this feature has not
    /// yet begun.
    Unimplemented,
}

#[derive(Debug)]
pub enum UpgradePayloadValidationFailure {
    /// The state was not available for a height
    StateUnavailable(StateManagerError),
    /// The subnet membership (DKG summary or registry version) was not
    /// available locally.
    MembershipUnavailable(String),
}
