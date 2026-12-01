//! The public interface of the subnet merging canister.

use crate::canister_state;
use crate::registry;
use crate::validation::{
    Cup, check_distinct_subnets, check_merged, check_root_hash, decode_manifest_of,
    decode_merged_cup, halting_cup_registry_version, merge, verify_halting_cup,
};
use candid::{CandidType, Deserialize, Principal};
use ic_cdk::{
    api::{canister_self, instruction_counter, msg_caller},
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

/// An artifact of a subnet merge, see `MergeArtifacts` for its encoding.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, CandidType, Deserialize)]
pub enum Artifact {
    SourceCup,
    SourceManifest,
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

fn configure(InitArgs { whitelist }: InitArgs) {
    canister_state::set_config(whitelist);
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
/// keeping everything staged) otherwise, as well as if the caller changes the
/// staged artifacts before the validation completes.
///
/// For large states, the validation takes more instructions than a single
/// message may. It is therefore split into steps, after each of which the
/// canister calls itself (`noop`), so that the next step runs in a message of
/// its own, with an instruction limit of its own. The state of the canister is
/// persisted at each such call, even if a later step traps, so only the last
/// step changes the state: it records the merge and discards the staged
/// artifacts.
#[update]
async fn submit_merge(
    SubmitMergeArgs {
        source_subnet_id,
        destination_subnet_id,
    }: SubmitMergeArgs,
) {
    let caller = whitelisted_caller();
    check_not_recorded(source_subnet_id);
    let Some(stamp) = canister_state::staging_stamp(caller) else {
        trap("Nothing is staged.");
    };
    let source = |err: String| format!("source subnet {source_subnet_id}: {err}");
    let destination = |err: String| format!("destination subnet {destination_subnet_id}: {err}");
    let merged = |err: String| format!("merged {err}");

    check_distinct_subnets(source_subnet_id, destination_subnet_id).unwrap_or_else(invalid);
    let source_cup = verified_halting_cup(caller, stamp, Artifact::SourceCup, source_subnet_id)
        .await
        .map_err(source)
        .unwrap_or_else(invalid);
    let destination_cup = verified_halting_cup(
        caller,
        stamp,
        Artifact::DestinationCup,
        destination_subnet_id,
    )
    .await
    .map_err(destination)
    .unwrap_or_else(invalid);
    let merged_cup = with_staged(caller, stamp, Artifact::MergedCup, decode_merged_cup);
    end_step("verifying the CUPs").await;

    let source_manifest = validated_manifest(caller, stamp, Artifact::SourceManifest, &source_cup)
        .map_err(source)
        .unwrap_or_else(invalid);
    end_step("validating the manifest of the source subnet").await;

    let destination_manifest = validated_manifest(
        caller,
        stamp,
        Artifact::DestinationManifest,
        &destination_cup,
    )
    .map_err(destination)
    .unwrap_or_else(invalid);
    end_step("validating the manifest of the destination subnet").await;

    let expected_merged_manifest =
        merge(&destination_manifest, &source_manifest).unwrap_or_else(invalid);
    // Frees their memory, which the future of `submit_merge` would otherwise
    // hold until it completes.
    drop((source_manifest, destination_manifest));
    end_step("merging the manifests").await;

    let expected_merged_manifest_version = expected_merged_manifest.version;
    let expected_merged_manifest = encode_manifest(&expected_merged_manifest);
    with_staged(caller, stamp, Artifact::MergedManifest, |merged_manifest| {
        check_merged(
            merged_manifest,
            &expected_merged_manifest,
            &merged_cup,
            &source_cup,
            &destination_cup,
        )
    });
    // The merged manifest is the expected one, so it has its version.
    let merged_meta_manifest = staged_meta_manifest(
        caller,
        stamp,
        Artifact::MergedManifest,
        expected_merged_manifest_version,
    );
    check_root_hash(&merged_meta_manifest, &merged_cup)
        .map_err(merged)
        .unwrap_or_else(invalid);

    // The checks hold for the artifacts as staged when `submit_merge` was
    // called, as every step checks that the caller did not change them since.
    // Another call may have recorded a merge of `source_subnet_id` since.
    check_staging_unchanged(caller, stamp);
    check_not_recorded(source_subnet_id);
    let artifacts = canister_state::take_staged(caller).unwrap_or_else(|err| trap(err));
    let merge = Merge {
        source_cup: source_cup.into_info(source_subnet_id),
        destination_cup: destination_cup.into_info(destination_subnet_id),
        merged_cup: merged_cup.into_info(destination_subnet_id),
    };
    canister_state::record_merge(source_subnet_id, merge, artifacts);
    log_step("checking the merged manifest and recording the merge");
    println!(
        "Recorded the merge of subnet {source_subnet_id} into subnet {destination_subnet_id}."
    );
}

/// Traps if a merge of `source_subnet_id` is recorded.
fn check_not_recorded(source_subnet_id: Principal) {
    if canister_state::get_merge(&source_subnet_id).is_some() {
        trap(format!(
            "A merge of source subnet {source_subnet_id} is already recorded."
        ));
    }
}

/// Verifies `cup`, the CUP artifact of `subnet_id` that `caller` has staged,
/// against the public key that the registry holds for `subnet_id` at the
/// registry version of `cup`, trapping if the staging of `caller` changed since
/// it had `stamp`.
///
/// The registry holds the public key at that version even if `subnet_id` was
/// deleted or got a new key since, e.g. when it was recovered.
async fn verified_halting_cup(
    caller: Principal,
    stamp: u64,
    cup: Artifact,
    subnet_id: Principal,
) -> Result<Cup, String> {
    let registry_version = with_staged(caller, stamp, cup, |bytes| {
        Ok(halting_cup_registry_version(bytes))
    })?;
    let subnet_public_key = registry::subnet_public_key(subnet_id, registry_version).await?;
    with_staged(caller, stamp, cup, |bytes| {
        Ok(verify_halting_cup(bytes, &subnet_public_key))
    })
}

/// Decodes `manifest`, a manifest artifact `caller` has staged, and checks that
/// its root hash is the state hash of `cup`, trapping if the staging of
/// `caller` changed since it had `stamp`.
fn validated_manifest(
    caller: Principal,
    stamp: u64,
    manifest: Artifact,
    cup: &Cup,
) -> Result<Manifest, String> {
    let decoded = with_staged(caller, stamp, manifest, |bytes| {
        Ok(decode_manifest_of(bytes))
    })?;
    let meta_manifest = staged_meta_manifest(caller, stamp, manifest, decoded.version);
    check_root_hash(&meta_manifest, cup)?;
    Ok(decoded)
}

/// The meta-manifest of `manifest`, a manifest artifact `caller` has staged,
/// assuming that it is of `version`, trapping if the staging of `caller`
/// changed since it had `stamp`.
fn staged_meta_manifest(
    caller: Principal,
    stamp: u64,
    manifest: Artifact,
    version: StateSyncVersion,
) -> MetaManifest {
    check_staging_unchanged(caller, stamp);
    canister_state::staged_meta_manifest(caller, manifest, version).unwrap_or_else(invalid)
}

/// Traps if the staging of `caller` changed since it had `stamp`.
fn check_staging_unchanged(caller: Principal, stamp: u64) {
    if canister_state::staging_stamp(caller) != Some(stamp) {
        trap("The staged artifacts changed during the validation.");
    }
}

fn invalid<T>(err: String) -> T {
    trap(format!("Invalid merge: {err}"))
}

/// Applies `check` to the bytes of `artifact` that `caller` has staged,
/// trapping if the staging of `caller` changed since it had `stamp`, or if
/// `artifact` is not staged or `check` fails.
fn with_staged<T>(
    caller: Principal,
    stamp: u64,
    artifact: Artifact,
    check: impl FnOnce(&[u8]) -> Result<T, String>,
) -> T {
    check_staging_unchanged(caller, stamp);
    canister_state::with_staged(caller, artifact, check)
        .and_then(|result| result)
        .unwrap_or_else(invalid)
}

/// Logs the number of instructions the current message took, the message of
/// the step `step` of `submit_merge`.
fn log_step(step: &str) {
    println!(
        "submit_merge: {step} took {} instructions.",
        instruction_counter()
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

/// The CUPs of the merge of `source_subnet_id`, if that merge is recorded.
#[query]
fn get_merge(source_subnet_id: Principal) -> Option<Merge> {
    canister_state::get_merge(&source_subnet_id)
}
