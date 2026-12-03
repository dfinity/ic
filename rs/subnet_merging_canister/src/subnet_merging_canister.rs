//! The public interface of the subnet merging canister.

use crate::canister_state;
use crate::registry;
use crate::validation::{
    Cup, check_distinct_subnets, check_halts, check_merged, check_root_hash, check_source_deleted,
    cup_registry_version, decode_manifest_of, merge, merged_cup_from_registry, verify_cup,
};
use candid::{CandidType, Deserialize, Principal};
use ic_cdk::{
    api::{call_context_instruction_counter, canister_self, msg_caller},
    call::Call,
    init, post_upgrade, println, query, trap, update,
};
use ic_state_manifest::{Manifest, MetaManifest, encode_manifest};
use ic_types::state_sync::StateSyncVersion;

#[derive(Clone, CandidType, Deserialize)]
pub struct InitArgs {
    /// The principals allowed to upload and submit the artifacts of merges.
    pub whitelist: Vec<Principal>,
}

/// An artifact of a subnet merge.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, CandidType, Deserialize)]
pub enum Artifact {
    /// The CUP the source subnet halted at, as a protobuf encoded
    /// `types.v1.CatchUpPackage`.
    SourceCup,
    /// The manifest of the state the source subnet halted at, as a protobuf
    /// encoded `state.sync.v1.Manifest`.
    SourceManifest,
    /// Like `SourceCup`, for the destination subnet.
    DestinationCup,
    /// Like `SourceManifest`, for the destination subnet.
    DestinationManifest,
    /// The manifest of the merged state, encoded like `SourceManifest`.
    MergedManifest,
}

#[derive(Clone, CandidType, Deserialize)]
pub struct AppendChunkArgs {
    pub artifact: Artifact,
    /// The number of bytes of `artifact` staged so far, i.e. the offset of
    /// `chunk` within `artifact`. Makes retrying a call safe.
    pub offset: u64,
    #[serde(with = "serde_bytes")]
    pub chunk: Vec<u8>,
}

#[derive(Clone, CandidType, Deserialize)]
pub struct SubmitMergeArgs {
    pub source_subnet_id: Principal,
    pub destination_subnet_id: Principal,
    /// The registry version at which the destination subnet was recovered from
    /// the merged state, i.e. at which its CUP contents were changed for the
    /// recovery. The CUP it was recovered from is the merged CUP.
    pub merged_registry_version: u64,
    /// The registry version at which the source subnet was deleted.
    pub source_deletion_registry_version: u64,
}

/// Parts of a CUP of a recorded merge (not the full CUP): for the CUPs the
/// source and destination subnets halted at, as read from their signed
/// contents; for the merged CUP, as read from the CUP contents of the
/// destination subnet in the registry.
#[derive(Clone, Debug, Eq, PartialEq, CandidType, Deserialize)]
pub struct CupInfo {
    /// The subnet of the CUP.
    pub subnet_id: Principal,
    pub height: u64,
    /// The batch time of the state the CUP refers to, in nanoseconds since the
    /// Unix epoch.
    pub time_nanos: u64,
    /// For a CUP a subnet halted at, the registry version of the DKG summary of
    /// the CUP, i.e. the version whose subnet record decides whether the subnet
    /// halts at the CUP. For the merged CUP, the version at which the registry
    /// got the contents of the CUP.
    pub registry_version: u64,
    #[serde(with = "serde_bytes")]
    pub state_hash: Vec<u8>,
}

/// Parts of the CUPs of a recorded merge.
#[derive(Clone, Debug, Eq, PartialEq, CandidType, Deserialize)]
pub struct Merge {
    /// The CUP the source subnet halted at.
    pub source_cup: CupInfo,
    /// The CUP the destination subnet halted at.
    pub destination_cup: CupInfo,
    /// The CUP the destination subnet is recovered from, which refers to the
    /// merged state.
    pub merged_cup: CupInfo,
    /// The registry version at which the source subnet was deleted.
    pub source_deletion_registry_version: u64,
}

#[init]
fn init(args: InitArgs) {
    configure(args);
}

#[post_upgrade]
fn post_upgrade(args: InitArgs) {
    configure(args);
}

fn configure(InitArgs { whitelist }: InitArgs) {
    canister_state::set_config(whitelist);
}

/// Traps unless the caller is whitelisted.
fn check_whitelisted() {
    let caller = msg_caller();
    if !canister_state::is_whitelisted(&caller) {
        trap(format!("Caller {caller} is not whitelisted."));
    }
}

/// Appends `chunk` to the staged bytes of `artifact`. All whitelisted
/// principals stage into the same artifacts.
#[update]
fn append_chunk(
    AppendChunkArgs {
        artifact,
        offset,
        chunk,
    }: AppendChunkArgs,
) {
    check_whitelisted();
    let _lock = acquire_submission_lock();
    canister_state::append_chunk(artifact, offset, chunk).unwrap_or_else(|err| trap(err));
}

/// Discards all staged artifacts.
#[update]
fn clear_staged() {
    check_whitelisted();
    let _lock = acquire_submission_lock();
    canister_state::clear_staged();
}

/// The number of staged bytes per artifact.
#[query]
fn get_staged_sizes() -> Vec<(Artifact, u64)> {
    check_whitelisted();
    canister_state::staged_sizes()
}

/// Validates the staged artifacts as the artifacts of the merge of
/// `source_subnet_id` into `destination_subnet_id`, and records the merge
/// (parts of its CUPs, not the artifacts), keyed by `source_subnet_id`, if they
/// are valid. Traps (recording nothing and keeping everything staged)
/// otherwise.
///
/// Holds a `SubmissionLock` until it completes, so that the staged artifacts
/// do not change during the validation, and no other merge is submitted.
///
/// For large states, validation can exceed the instruction limit of a single
/// message. The registry checks span several messages. The canister calls
/// itself (`noop`) before each manifest step to give it a fresh instruction
/// budget. Each message persists the canister state, even if a later step
/// traps. Hence, apart from the `SubmissionLock`, only the last step changes
/// the state, by recording the merge and discarding the staged artifacts.
#[update]
async fn submit_merge(
    SubmitMergeArgs {
        source_subnet_id,
        destination_subnet_id,
        merged_registry_version,
        source_deletion_registry_version,
    }: SubmitMergeArgs,
) {
    check_whitelisted();
    check_not_recorded(source_subnet_id);
    let _lock = acquire_submission_lock();
    let source = |err: String| format!("source subnet {source_subnet_id}: {err}");
    let destination = |err: String| format!("destination subnet {destination_subnet_id}: {err}");
    let merged = |err: String| format!("merged CUP of subnet {destination_subnet_id}: {err}");

    check_distinct_subnets(source_subnet_id, destination_subnet_id).unwrap_or_else(invalid);
    let source_cup = verified_halting_cup(Artifact::SourceCup, source_subnet_id)
        .await
        .map_err(source)
        .unwrap_or_else(invalid);
    let destination_cup = verified_halting_cup(Artifact::DestinationCup, destination_subnet_id)
        .await
        .map_err(destination)
        .unwrap_or_else(invalid);
    let merged_cup = recovery_cup(
        destination_subnet_id,
        merged_registry_version,
        &destination_cup,
    )
    .await
    .map_err(destination)
    .unwrap_or_else(invalid);
    check_not_recovered_until_deleted(
        source_subnet_id,
        source_deletion_registry_version,
        &source_cup,
    )
    .await
    .map_err(source)
    .unwrap_or_else(invalid);
    end_step("checking the CUPs against the registry").await;

    let source_manifest = validated_manifest(Artifact::SourceManifest, &source_cup)
        .map_err(source)
        .unwrap_or_else(invalid);
    end_step("validating the manifest of the source subnet").await;

    let destination_manifest = validated_manifest(Artifact::DestinationManifest, &destination_cup)
        .map_err(destination)
        .unwrap_or_else(invalid);
    end_step("validating the manifest of the destination subnet").await;

    let expected_merged_manifest =
        merge(&destination_manifest, &source_manifest).unwrap_or_else(invalid);
    // Frees their memory, which the future of `submit_merge` would otherwise
    // hold until it completes.
    drop((source_manifest, destination_manifest));
    end_step("merging the manifests").await;

    let expected_bytes = encode_manifest(&expected_merged_manifest);
    with_staged(Artifact::MergedManifest, |merged_manifest| {
        check_merged(
            merged_manifest,
            &expected_bytes,
            &merged_cup,
            &source_cup,
            &destination_cup,
        )
    });
    // The merged manifest is the expected one, so it has its version.
    let merged_meta_manifest =
        staged_meta_manifest(Artifact::MergedManifest, expected_merged_manifest.version);
    check_root_hash(&merged_meta_manifest, &merged_cup)
        .map_err(merged)
        .unwrap_or_else(invalid);

    let merge = Merge {
        source_cup: source_cup.into_info(source_subnet_id),
        destination_cup: destination_cup.into_info(destination_subnet_id),
        merged_cup: merged_cup.into_info(destination_subnet_id),
        source_deletion_registry_version,
    };
    canister_state::record_merge(source_subnet_id, merge);
    println!(
        "Recorded the merge of subnet {source_subnet_id} into subnet {destination_subnet_id}."
    );
    // Drop explicitly to include freeing the merged file table in the final
    // instruction count.
    drop((expected_merged_manifest, expected_bytes));
    log_step("checking the merged manifest and recording the merge");
}

/// Acquires the `SubmissionLock`, trapping if a merge is being submitted.
fn acquire_submission_lock() -> canister_state::SubmissionLock {
    canister_state::SubmissionLock::acquire().unwrap_or_else(|err| trap(err))
}

/// Traps if a merge of `source_subnet_id` is recorded.
fn check_not_recorded(source_subnet_id: Principal) {
    if canister_state::get_merge(&source_subnet_id).is_some() {
        trap(format!(
            "A merge of source subnet {source_subnet_id} is already recorded."
        ));
    }
}

/// Verifies `cup`, the staged CUP artifact of `subnet_id`, against the public
/// key that the registry holds for `subnet_id` at the registry version of
/// `cup`, and checks that `subnet_id` halts at `cup`.
async fn verified_halting_cup(cup: Artifact, subnet_id: Principal) -> Result<Cup, String> {
    let registry_version = with_staged(cup, |bytes| Ok(cup_registry_version(bytes)))?;
    let subnet_public_key = registry::subnet_public_key(subnet_id, registry_version).await?;
    let verified_cup = with_staged(cup, |bytes| Ok(verify_cup(bytes, &subnet_public_key)))?;
    let subnet_record = registry::subnet_record(subnet_id, registry_version).await?;
    check_halts(&subnet_record, &verified_cup)?;
    Ok(verified_cup)
}

/// The CUP that `destination_subnet_id` was recovered from at registry version
/// `merged_registry_version`, checking that it was recovered from no other CUP
/// after halting at `destination_cup` (see `merged_cup_from_registry`).
async fn recovery_cup(
    destination_subnet_id: Principal,
    merged_registry_version: u64,
    destination_cup: &Cup,
) -> Result<Cup, String> {
    let recovery = registry::cup_contents(destination_subnet_id, merged_registry_version).await?;
    let previous_version = registry::cup_contents(
        destination_subnet_id,
        merged_registry_version.saturating_sub(1),
    )
    .await?
    .map(|previous| previous.version);
    merged_cup_from_registry(
        merged_registry_version,
        recovery,
        previous_version,
        destination_cup,
    )
}

/// Checks that `source_subnet_id` was deleted at registry version
/// `deletion_registry_version` and not recovered after halting at `source_cup`
/// (see `check_source_deleted`).
async fn check_not_recovered_until_deleted(
    source_subnet_id: Principal,
    deletion_registry_version: u64,
    source_cup: &Cup,
) -> Result<(), String> {
    let at_deletion = registry::cup_contents(source_subnet_id, deletion_registry_version).await?;
    let before_deletion_version = registry::cup_contents(
        source_subnet_id,
        deletion_registry_version.saturating_sub(1),
    )
    .await?
    .map(|before_deletion| before_deletion.version);
    check_source_deleted(
        deletion_registry_version,
        at_deletion,
        before_deletion_version,
        source_cup,
    )
}

/// Decodes the staged manifest artifact `manifest` and checks that its root
/// hash is the state hash of `cup`.
fn validated_manifest(manifest: Artifact, cup: &Cup) -> Result<Manifest, String> {
    let decoded = with_staged(manifest, |bytes| Ok(decode_manifest_of(bytes)))?;
    let meta_manifest = staged_meta_manifest(manifest, decoded.version);
    check_root_hash(&meta_manifest, cup)?;
    Ok(decoded)
}

/// The meta-manifest of the staged manifest artifact `manifest`, assuming that
/// it is of `version`.
fn staged_meta_manifest(manifest: Artifact, version: StateSyncVersion) -> MetaManifest {
    canister_state::staged_meta_manifest(manifest, version).unwrap_or_else(invalid)
}

fn invalid<T>(err: String) -> T {
    trap(format!("Invalid merge: {err}"))
}

/// Applies `check` to the staged bytes of `artifact`, trapping if `artifact` is
/// not staged or `check` fails.
fn with_staged<T>(artifact: Artifact, check: impl FnOnce(&[u8]) -> Result<T, String>) -> T {
    canister_state::with_staged(artifact, check)
        .and_then(|result| result)
        .unwrap_or_else(invalid)
}

/// Logs the cumulative instructions of `submit_merge`, including its registry
/// and self-call callbacks.
fn log_step(step: &str) {
    println!(
        "submit_merge: {} instructions after {step}",
        call_context_instruction_counter()
    );
}

/// Ends the step `step` of `submit_merge`, by calling the canister itself, so
/// that the next step runs in a message of its own.
async fn end_step(step: &str) {
    log_step(step);
    Call::unbounded_wait(canister_self(), "noop")
        .await
        .unwrap_or_else(|err| trap(format!("Failed to call itself after {step}: {err}")));
}

/// Does nothing, for `submit_merge` to call between its steps.
#[update(hidden = true)]
fn noop() {
    if msg_caller() != canister_self() {
        trap("Only the canister itself may call noop.");
    }
}

/// Parts of the CUPs of the merge of `source_subnet_id`, if that merge is
/// recorded.
#[query]
fn get_merge(source_subnet_id: Principal) -> Option<Merge> {
    canister_state::get_merge(&source_subnet_id)
}
