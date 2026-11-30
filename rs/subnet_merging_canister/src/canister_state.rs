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
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

type Memory = VirtualMemory<DefaultMemoryImpl>;

struct Config {
    whitelist: BTreeSet<Principal>,
    root_key: BlsPublicKey,
}

thread_local! {
    static CONFIG: RefCell<Option<Config>> = const { RefCell::new(None) };

    /// The bytes of the artifacts each whitelisted principal has staged.
    static STAGED: RefCell<BTreeMap<Principal, BTreeMap<Artifact, Vec<u8>>>> =
        const { RefCell::new(BTreeMap::new()) };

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
        let bytes = staged
            .entry(caller)
            .or_default()
            .entry(artifact)
            .or_default();
        if bytes.len() as u64 != offset {
            return Err(format!(
                "Chunk at offset {offset}, but {} bytes of {artifact:?} are staged.",
                bytes.len()
            ));
        }
        bytes.extend_from_slice(&chunk);
        Ok(())
    })
}

pub(crate) fn clear_staged(caller: Principal) {
    STAGED.with_borrow_mut(|staged| staged.remove(&caller));
}

pub(crate) fn staged_sizes(caller: Principal) -> Vec<(Artifact, u64)> {
    STAGED.with_borrow(|staged| {
        staged
            .get(&caller)
            .into_iter()
            .flatten()
            .map(|(artifact, bytes)| (*artifact, bytes.len() as u64))
            .collect()
    })
}

/// Removes and returns the artifacts `caller` has staged, if all of them are.
pub(crate) fn take_staged(caller: Principal) -> Result<MergeArtifacts, String> {
    let mut staged = STAGED
        .with_borrow_mut(|staged| staged.remove(&caller))
        .unwrap_or_default();
    let mut take = |artifact| {
        staged
            .remove(&artifact)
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
