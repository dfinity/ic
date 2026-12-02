//! The state of the subnet merging canister.
//!
//! The configuration and the staged artifacts are kept on the heap: the
//! configuration is set anew on every upgrade, and an upgrade discards
//! everything staged. The recorded merges are kept in stable memory.

use crate::{Artifact, Merge};
use candid::{Decode, Encode, Principal};
use ic_stable_structures::{
    BTreeMap as StableBTreeMap, DefaultMemoryImpl, Storable,
    memory_manager::{MemoryId, MemoryManager, VirtualMemory},
    storable::Bound,
};
use ic_state_manifest::{MetaManifest, MetaManifestBuilder};
use ic_types::state_sync::StateSyncVersion;
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

type Memory = VirtualMemory<DefaultMemoryImpl>;

struct Config {
    whitelist: BTreeSet<Principal>,
}

/// The bytes of an artifact staged so far.
enum StagedArtifact {
    Cup(Vec<u8>),
    Manifest {
        bytes: Vec<u8>,
        /// The meta-manifest of `bytes`, built as the manifest is staged, so
        /// that `submit_merge` does not have to hash the manifest.
        meta_manifest: MetaManifestBuilder,
    },
}

impl StagedArtifact {
    fn new(artifact: Artifact) -> Self {
        match artifact {
            Artifact::SourceCup | Artifact::DestinationCup => Self::Cup(vec![]),
            Artifact::SourceManifest | Artifact::DestinationManifest | Artifact::MergedManifest => {
                Self::Manifest {
                    bytes: vec![],
                    meta_manifest: MetaManifestBuilder::default(),
                }
            }
        }
    }

    fn bytes(&self) -> &[u8] {
        match self {
            Self::Cup(bytes) | Self::Manifest { bytes, .. } => bytes,
        }
    }

    fn append(&mut self, chunk: &[u8]) {
        match self {
            Self::Cup(bytes) => bytes.extend_from_slice(chunk),
            Self::Manifest {
                bytes,
                meta_manifest,
            } => {
                meta_manifest.append(chunk);
                bytes.extend_from_slice(chunk);
            }
        }
    }
}

thread_local! {
    static CONFIG: RefCell<Option<Config>> = const { RefCell::new(None) };

    /// The staged artifacts, which all whitelisted principals stage into.
    static STAGED: RefCell<BTreeMap<Artifact, StagedArtifact>> =
        const { RefCell::new(BTreeMap::new()) };

    /// Whether `SubmissionLock` is held.
    static SUBMISSION_LOCKED: Cell<bool> = const { Cell::new(false) };

    static MEMORY_MANAGER: RefCell<MemoryManager<DefaultMemoryImpl>> =
        RefCell::new(MemoryManager::init(DefaultMemoryImpl::default()));

    /// Every recorded merge, keyed by the source subnet of the merge, which is
    /// deleted afterwards and thus merged at most once.
    static MERGES: RefCell<StableBTreeMap<Principal, Merge, Memory>> =
        RefCell::new(StableBTreeMap::init(
            MEMORY_MANAGER.with_borrow(|m| m.get(MemoryId::new(0))),
        ));
}

pub(crate) fn set_config(whitelist: Vec<Principal>) {
    CONFIG.set(Some(Config {
        whitelist: whitelist.into_iter().collect(),
    }));
}

pub(crate) fn is_whitelisted(principal: &Principal) -> bool {
    CONFIG.with_borrow(|config| {
        config
            .as_ref()
            .is_some_and(|config| config.whitelist.contains(principal))
    })
}

/// Held by `submit_merge` while it validates the staged artifacts, which
/// cannot be changed in the meantime. At most one call holds it at a time.
///
/// Released when dropped, which also happens if `submit_merge` traps after its
/// first inter-canister call, as the CDK then drops its future. If it traps
/// before, acquiring the lock is rolled back with the rest of the message.
pub(crate) struct SubmissionLock(());

impl SubmissionLock {
    pub(crate) fn acquire() -> Result<Self, String> {
        check_not_submitting()?;
        SUBMISSION_LOCKED.set(true);
        Ok(Self(()))
    }
}

impl Drop for SubmissionLock {
    fn drop(&mut self) {
        SUBMISSION_LOCKED.set(false);
    }
}

fn check_not_submitting() -> Result<(), String> {
    if SUBMISSION_LOCKED.get() {
        return Err("A merge is being submitted.".to_string());
    }
    Ok(())
}

/// Appends `chunk` to the staged bytes of `artifact`, if these are `offset`
/// bytes.
pub(crate) fn append_chunk(artifact: Artifact, offset: u64, chunk: Vec<u8>) -> Result<(), String> {
    check_not_submitting()?;
    STAGED.with_borrow_mut(|staged| {
        let staged_artifact = staged
            .entry(artifact)
            .or_insert_with(|| StagedArtifact::new(artifact));
        let staged_len = staged_artifact.bytes().len();
        if staged_len as u64 != offset {
            return Err(format!(
                "Chunk at offset {offset}, but {staged_len} bytes of {artifact:?} are staged."
            ));
        }
        staged_artifact.append(&chunk);
        Ok(())
    })
}

/// Discards all staged artifacts.
pub(crate) fn clear_staged() -> Result<(), String> {
    check_not_submitting()?;
    STAGED.with_borrow_mut(BTreeMap::clear);
    Ok(())
}

/// Applies `f` to the staged bytes of `artifact`.
pub(crate) fn with_staged<R>(artifact: Artifact, f: impl FnOnce(&[u8]) -> R) -> Result<R, String> {
    STAGED.with_borrow(|staged| {
        staged
            .get(&artifact)
            .map(|staged_artifact| f(staged_artifact.bytes()))
            .ok_or_else(|| format!("{artifact:?} is not staged."))
    })
}

/// The meta-manifest of the staged manifest artifact `manifest`, assuming that
/// it is of `version`.
pub(crate) fn staged_meta_manifest(
    manifest: Artifact,
    version: StateSyncVersion,
) -> Result<MetaManifest, String> {
    STAGED.with_borrow(|staged| match staged.get(&manifest) {
        Some(StagedArtifact::Manifest { meta_manifest, .. }) => Ok(meta_manifest.build(version)),
        _ => Err(format!("{manifest:?} is not a staged manifest.")),
    })
}

pub(crate) fn staged_sizes() -> Vec<(Artifact, u64)> {
    STAGED.with_borrow(|staged| {
        staged
            .iter()
            .map(|(artifact, staged_artifact)| (*artifact, staged_artifact.bytes().len() as u64))
            .collect()
    })
}

/// Records `merge`, keyed by `source_subnet_id`, and discards all staged
/// artifacts, which `submit_merge` validated under `_lock`.
pub(crate) fn record_merge(source_subnet_id: Principal, merge: Merge, _lock: &SubmissionLock) {
    MERGES.with_borrow_mut(|merges| merges.insert(source_subnet_id, merge));
    STAGED.with_borrow_mut(BTreeMap::clear);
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
