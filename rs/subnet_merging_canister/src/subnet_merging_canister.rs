//! The public interface of the subnet merging canister.

use crate::MAINNET_ROOT_KEY_DER;
use crate::canister_state;
use crate::validation::{parse_der_public_key, validate_merge};
use candid::{CandidType, Deserialize, Principal};
use ic_cdk::{api::msg_caller, init, post_upgrade, query, trap, update};

#[derive(Clone, CandidType, Deserialize)]
pub struct InitArgs {
    /// The principals allowed to upload and submit the artifacts of merges.
    pub whitelist: Vec<Principal>,
    /// The DER encoded root key that certificates are verified against.
    /// Defaults to the root key of the ICP mainnet.
    pub root_key: Option<Vec<u8>>,
}

/// An artifact of a subnet merge, see `MergeArtifacts` for its encoding.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, CandidType, Deserialize)]
pub enum Artifact {
    SourceCertificate,
    SourceCup,
    SourceManifest,
    DestinationCertificate,
    DestinationCup,
    DestinationManifest,
    MergedCup,
    MergedManifest,
}

#[derive(Clone, CandidType, Deserialize)]
pub struct AppendChunkArgs {
    pub artifact: Artifact,
    /// The number of bytes of `artifact` the caller has staged so far, i.e. the
    /// offset of `chunk` within `artifact`. Makes retrying a call safe.
    pub offset: u64,
    #[serde(with = "serde_bytes")]
    pub chunk: Vec<u8>,
}

#[derive(Clone, CandidType, Deserialize)]
pub struct SubmitMergeArgs {
    pub source_subnet_id: Principal,
    pub destination_subnet_id: Principal,
}

/// A CUP of a recorded merge, as read from its content.
#[derive(Clone, Debug, Eq, PartialEq, CandidType, Deserialize)]
pub struct CupInfo {
    /// The subnet of the CUP.
    pub subnet_id: Principal,
    pub height: u64,
    /// The batch time of the state the CUP refers to, in nanoseconds since the
    /// Unix epoch.
    pub time_nanos: u64,
    /// The registry version of the DKG summary of the CUP: the version whose
    /// subnet record decides whether the subnet halts at the CUP or, for a CUP
    /// created from the registry, the version at which the registry got the
    /// contents of the CUP.
    pub registry_version: u64,
    #[serde(with = "serde_bytes")]
    pub state_hash: Vec<u8>,
}

/// The CUPs of a recorded merge.
#[derive(Clone, Debug, Eq, PartialEq, CandidType, Deserialize)]
pub struct Merge {
    /// The CUP the source subnet halted at.
    pub source_cup: CupInfo,
    /// The CUP the destination subnet halted at.
    pub destination_cup: CupInfo,
    /// The CUP the destination subnet is recovered from, which refers to the
    /// merged state.
    pub merged_cup: CupInfo,
}

#[init]
fn init(args: InitArgs) {
    configure(args);
}

#[post_upgrade]
fn post_upgrade(args: InitArgs) {
    configure(args);
}

fn configure(
    InitArgs {
        whitelist,
        root_key,
    }: InitArgs,
) {
    let root_key = parse_der_public_key(root_key.as_deref().unwrap_or(MAINNET_ROOT_KEY_DER))
        .unwrap_or_else(|err| trap(format!("Invalid root key: {err}")));
    canister_state::set_config(whitelist, root_key);
}

/// Traps unless the caller is whitelisted, and returns the caller otherwise.
fn whitelisted_caller() -> Principal {
    let caller = msg_caller();
    if !canister_state::is_whitelisted(&caller) {
        trap(format!("Caller {caller} is not whitelisted."));
    }
    caller
}

/// Appends `chunk` to the bytes of `artifact` the caller has staged.
#[update]
fn append_chunk(
    AppendChunkArgs {
        artifact,
        offset,
        chunk,
    }: AppendChunkArgs,
) {
    let caller = whitelisted_caller();
    canister_state::append_chunk(caller, artifact, offset, chunk).unwrap_or_else(|err| trap(err));
}

/// Discards everything the caller has staged.
#[update]
fn clear_staged() {
    let caller = whitelisted_caller();
    canister_state::clear_staged(caller);
}

/// The number of bytes the caller has staged per artifact.
#[query]
fn get_staged_sizes() -> Vec<(Artifact, u64)> {
    let caller = whitelisted_caller();
    canister_state::staged_sizes(caller)
}

/// Validates the artifacts the caller has staged as the artifacts of the
/// merge of `source_subnet_id` into `destination_subnet_id`, and records them,
/// keyed by `source_subnet_id`, if they are valid. Traps (recording nothing and
/// keeping everything staged) otherwise.
#[update]
fn submit_merge(
    SubmitMergeArgs {
        source_subnet_id,
        destination_subnet_id,
    }: SubmitMergeArgs,
) {
    let caller = whitelisted_caller();
    if canister_state::get_merge(&source_subnet_id).is_some() {
        trap(format!(
            "A merge of source subnet {source_subnet_id} is already recorded."
        ));
    }
    let artifacts = canister_state::take_staged(caller).unwrap_or_else(|err| trap(err));
    let merge = validate_merge(
        &canister_state::root_key(),
        source_subnet_id,
        destination_subnet_id,
        &artifacts,
    )
    .unwrap_or_else(|err| trap(format!("Invalid merge: {err}")));
    canister_state::record_merge(source_subnet_id, merge, artifacts);
}

/// The CUPs of the merge of `source_subnet_id`, if that merge is recorded.
#[query]
fn get_merge(source_subnet_id: Principal) -> Option<Merge> {
    canister_state::get_merge(&source_subnet_id)
}
