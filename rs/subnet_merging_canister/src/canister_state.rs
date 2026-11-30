//! The state of the subnet merging canister.
//!
//! The configuration and the staged artifacts are kept on the heap: the
//! configuration is set anew on every upgrade, and an upgrade discards
//! everything staged. The recorded merges are kept in stable memory.

use crate::validation::BlsPublicKey;
use crate::{Artifact, Merge, MergeArtifacts};
use candid::{Decode, Encode, Principal};
use ic_stable_structures::{
    BTreeMap as StableBTreeMap, DefaultMemoryImpl, Storable,
    memory_manager::{MemoryId, MemoryManager, VirtualMemory},
    storable::Bound,
};
use ic_state_manifest::{MetaManifest, MetaManifestBuilder};
use ic_types::state_sync::StateSyncVersion;
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

type Memory = VirtualMemory<DefaultMemoryImpl>;

struct Config {
    whitelist: BTreeSet<Principal>,
    root_key: BlsPublicKey,
}

/// The artifacts a principal has staged.
#[derive(Default)]
struct Staging {
    /// Identifies the last change of the staging, see `STAGING_STAMP`.
    stamp: u64,
    artifacts: BTreeMap<Artifact, StagedArtifact>,
}

struct StagedArtifact {
    bytes: Vec<u8>,
    /// For a manifest, its meta-manifest, built as the manifest is staged, so
    /// that `submit_merge` does not have to hash the manifest.
    meta_manifest: Option<MetaManifestBuilder>,
}

impl StagedArtifact {
    fn new(artifact: Artifact) -> Self {
        let is_manifest = matches!(
            artifact,
            Artifact::SourceManifest | Artifact::DestinationManifest | Artifact::MergedManifest
        );
        Self {
            bytes: vec![],
            meta_manifest: is_manifest.then(MetaManifestBuilder::default),
        }
    }
}

thread_local! {
    static CONFIG: RefCell<Option<Config>> = const { RefCell::new(None) };

    /// The artifacts each whitelisted principal has staged.
    static STAGED: RefCell<BTreeMap<Principal, Staging>> =
        const { RefCell::new(BTreeMap::new()) };

    /// Incremented on every change of a staging, which then gets the new value
    /// as its stamp. A staging thus has the same stamp at two points in time if
    /// and only if it did not change in between (even if it was discarded and
    /// staged anew).
    static STAGING_STAMP: RefCell<u64> = const { RefCell::new(0) };

    static MEMORY_MANAGER: RefCell<MemoryManager<DefaultMemoryImpl>> =
        RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));

    /// The CUPs of each recorded merge, keyed by the source subnet of the
    /// merge, which is deleted afterwards and thus merged at most once. Kept
    /// apart from `MERGE_ARTIFACTS` so that they can be looked up without
    /// loading the artifacts.
    static MERGES: RefCell<StableBTreeMap<Principal, Merge, Memory>> =
        RefCell::new(StableBTreeMap::init(
            MEMORY_MANAGER.with_borrow(|m| m.get(MemoryId::new(0))),
        ));

    /// The artifacts of each recorded merge, keyed like `MERGES`.
    static MERGE_ARTIFACTS: RefCell<StableBTreeMap<Principal, MergeArtifacts, Memory>> =
        RefCell::new(StableBTreeMap::init(
            MEMORY_MANAGER.with_borrow(|m| m.get(MemoryId::new(1))),
        ));
}

pub(crate) fn set_config(whitelist: Vec<Principal>, root_key: BlsPublicKey) {
    CONFIG.set(Some(Config {
        whitelist: whitelist.into_iter().collect(),
        root_key,
    }));
}

pub(crate) fn is_whitelisted(principal: &Principal) -> bool {
    CONFIG.with_borrow(|config| {
        config
            .as_ref()
            .is_some_and(|config| config.whitelist.contains(principal))
    })
}

pub(crate) fn root_key() -> BlsPublicKey {
    CONFIG.with_borrow(|config| {
        config
            .as_ref()
            .expect("the configuration is set on init and post-upgrade")
            .root_key
    })
}

/// Appends `chunk` to the bytes of `artifact` that `caller` has staged, if
/// these are `offset` bytes.
pub(crate) fn append_chunk(
    caller: Principal,
    artifact: Artifact,
    offset: u64,
    chunk: Vec<u8>,
) -> Result<(), String> {
    STAGED.with_borrow_mut(|staged| {
        let staging = staged.entry(caller).or_default();
        let staged_artifact = staging
            .artifacts
            .entry(artifact)
            .or_insert_with(|| StagedArtifact::new(artifact));
        if staged_artifact.bytes.len() as u64 != offset {
            return Err(format!(
                "Chunk at offset {offset}, but {} bytes of {artifact:?} are staged.",
                staged_artifact.bytes.len()
            ));
        }
        if let Some(meta_manifest) = &mut staged_artifact.meta_manifest {
            meta_manifest.append(&chunk);
        }
        staged_artifact.bytes.extend_from_slice(&chunk);
        staging.stamp = next_staging_stamp();
        Ok(())
    })
}

pub(crate) fn clear_staged(caller: Principal) {
    STAGED.with_borrow_mut(|staged| staged.remove(&caller));
    next_staging_stamp();
}

fn next_staging_stamp() -> u64 {
    STAGING_STAMP.with_borrow_mut(|stamp| {
        *stamp += 1;
        *stamp
    })
}

/// The stamp of the staging of `caller`, if any.
pub(crate) fn staging_stamp(caller: Principal) -> Option<u64> {
    STAGED.with_borrow(|staged| staged.get(&caller).map(|staging| staging.stamp))
}

/// Applies `f` to the bytes of `artifact` that `caller` has staged.
pub(crate) fn with_staged<R>(
    caller: Principal,
    artifact: Artifact,
    f: impl FnOnce(&[u8]) -> R,
) -> Result<R, String> {
    STAGED.with_borrow(|staged| {
        staged
            .get(&caller)
            .and_then(|staging| staging.artifacts.get(&artifact))
            .map(|staged_artifact| f(&staged_artifact.bytes))
            .ok_or_else(|| format!("{artifact:?} is not staged."))
    })
}

/// The meta-manifest of `manifest`, a manifest artifact that `caller` has
/// staged, assuming that it is of `version`.
pub(crate) fn staged_meta_manifest(
    caller: Principal,
    manifest: Artifact,
    version: StateSyncVersion,
) -> Result<MetaManifest, String> {
    STAGED.with_borrow(|staged| {
        staged
            .get(&caller)
            .and_then(|staging| staging.artifacts.get(&manifest))
            .and_then(|staged_artifact| staged_artifact.meta_manifest.as_ref())
            .map(|meta_manifest| meta_manifest.build(version))
            .ok_or_else(|| format!("{manifest:?} is not a staged manifest."))
    })
}

pub(crate) fn staged_sizes(caller: Principal) -> Vec<(Artifact, u64)> {
    STAGED.with_borrow(|staged| {
        staged
            .get(&caller)
            .into_iter()
            .flat_map(|staging| &staging.artifacts)
            .map(|(artifact, staged_artifact)| (*artifact, staged_artifact.bytes.len() as u64))
            .collect()
    })
}

/// Removes and returns the artifacts `caller` has staged, if all of them are.
pub(crate) fn take_staged(caller: Principal) -> Result<MergeArtifacts, String> {
    let mut staged = STAGED
        .with_borrow_mut(|staged| staged.remove(&caller))
        .unwrap_or_default()
        .artifacts;
    let mut take = |artifact| {
        staged
            .remove(&artifact)
            .map(|staged_artifact| staged_artifact.bytes)
            .ok_or_else(|| format!("{artifact:?} is not staged."))
    };
    Ok(MergeArtifacts {
        source_certificate: take(Artifact::SourceCertificate)?,
        source_cup: take(Artifact::SourceCup)?,
        source_manifest: take(Artifact::SourceManifest)?,
        destination_certificate: take(Artifact::DestinationCertificate)?,
        destination_cup: take(Artifact::DestinationCup)?,
        destination_manifest: take(Artifact::DestinationManifest)?,
        merged_cup: take(Artifact::MergedCup)?,
        merged_manifest: take(Artifact::MergedManifest)?,
    })
}

pub(crate) fn record_merge(source_subnet_id: Principal, merge: Merge, artifacts: MergeArtifacts) {
    MERGES.with_borrow_mut(|merges| merges.insert(source_subnet_id, merge));
    MERGE_ARTIFACTS
        .with_borrow_mut(|merge_artifacts| merge_artifacts.insert(source_subnet_id, artifacts));
}

pub(crate) fn get_merge(source_subnet_id: &Principal) -> Option<Merge> {
    MERGES.with_borrow(|merges| merges.get(source_subnet_id))
}

impl Storable for Merge {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(Encode!(self).expect("failed to encode a merge"))
    }

    fn into_bytes(self) -> Vec<u8> {
        self.to_bytes().into_owned()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        Decode!(&bytes, Self).expect("failed to decode a merge")
    }

    const BOUND: Bound = Bound::Unbounded;
}

impl Storable for MergeArtifacts {
    fn to_bytes(&self) -> Cow<'_, [u8]> {
        Cow::Owned(Encode!(self).expect("failed to encode merge artifacts"))
    }

    fn into_bytes(self) -> Vec<u8> {
        self.to_bytes().into_owned()
    }

    fn from_bytes(bytes: Cow<[u8]>) -> Self {
        Decode!(&bytes, Self).expect("failed to decode merge artifacts")
    }

    const BOUND: Bound = Bound::Unbounded;
}
