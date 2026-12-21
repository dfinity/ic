//! State sync types.
//!
//! The manifest types are defined in `ic_state_manifest` (see note [Manifest
//! Hash] there) and re-exported here.

pub use ic_state_manifest::{
    ChunkInfo, DEFAULT_CHUNK_SIZE, FileInfo, MAX_SUPPORTED_STATE_SYNC_VERSION, Manifest,
    ManifestData, MetaManifest, decode_manifest, encode_manifest, encode_meta_manifest,
};

use ic_interfaces::p2p::state_sync::{Chunk, ChunkId};
use ic_protobuf::{proxy::ProtoProxy, state::sync::v1 as pb};
use ic_types::{CryptoHashOfState, Height, malicious_flags::MaliciousFlags};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};

/// ID of the meta-manifest chunk in StateSync artifact.
pub const META_MANIFEST_CHUNK: ChunkId = ChunkId::new(0);

/// The IDs of file chunks in state sync start from 1 as chunk id 0 is for the meta-manifest.
/// The chunk id of a file chunk is equal to its index in the chunk table plus 1.
pub const FILE_CHUNK_ID_OFFSET: usize = 1;

/// Some small files are grouped into chunks during state sync and
/// they need to use a separate range of chunk id to avoid conflicts with normal chunks.
//
// The value of `FILE_GROUP_CHUNK_ID_OFFSET` is set as 1 << 30 (1_073_741_824).
// It is within the whole chunk id range and also large enough to avoid conflicts as shown in the calculations below.
// Every subnet starts off with an allocation of 1 << 20 canister IDs. Suppose a subnet ends up with 10 * 1 << 20 canisters and 100 TiB state.
// Given that each canister has fewer than 10 files in a checkpoint and 1 TiB of state has approximately 1 << 20 chunks,
// the length of chunk table will be smaller than 10 * 10 * 1 << 20 + 100 * 1 << 20 = 209_715_200.
// The real number of canisters and size of state are not even close to the assumption so the value of `FILE_GROUP_CHUNK_ID_OFFSET` is chosen safely.
pub const FILE_GROUP_CHUNK_ID_OFFSET: u32 = 1 << 30;

/// The IDs of chunks for fetching the manifest in state sync start from this offset.
//
// The value of `MANIFEST_CHUNK_ID_OFFSET` is set as 1 << 31 (2_147_483_648).
// It is within the whole chunk id range (1 << 32) and can avoid collision with normal file chunks and file group chunks.
// First, the length of the chunk table is smaller than 1_073_741_824 from the analysis for `FILE_GROUP_CHUNK_ID_OFFSET`. Second, each file group chunk contains multiple files.
// Therefore the number of file groups is smaller than the length of chunk table, and thus much smaller than 1_073_741_824.
// From another perspective, the number of file group chunks is smaller than the number of canisters because currently it only includes `canister.pbuf` files smaller than `MAX_FILE_SIZE_TO_GROUP`.
// Therefore, the space between `FILE_GROUP_CHUNK_ID_OFFSET` and `MANIFEST_CHUNK_ID_OFFSET` is adequate for file group chunks.
pub const MANIFEST_CHUNK_ID_OFFSET: u32 = 1 << 31;

/// `MANIFEST_CHUNK_ID_OFFSET` should be greater than `FILE_GROUP_CHUNK_ID_OFFSET` to have valid ID range assignment.
#[allow(clippy::assertions_on_constants)]
const _: () = assert!(MANIFEST_CHUNK_ID_OFFSET > FILE_GROUP_CHUNK_ID_OFFSET);

/// The type and associated index (if applicable) of a chunk in state sync.
#[derive(Eq, PartialEq, Debug)]
pub enum StateSyncChunk {
    /// The chunk representing the meta-manifest.
    MetaManifestChunk,
    /// Nth file chunk (0-based).
    FileChunk(u32),
    /// Chunk grouping multiple small files (index starting from `FILE_GROUP_CHUNK_ID_OFFSET`).
    FileGroupChunk(u32),
    /// Nth encoded manifest chunk (0-based).
    ManifestChunk(u32),
}

/// Convert a chunk ID to its chunk type and associated index based on chunk ID range assignment.
/// Note that the conversion only works when `MANIFEST_CHUNK_ID_OFFSET` is greater than `FILE_GROUP_CHUNK_ID_OFFSET`.
pub fn state_sync_chunk_type(chunk_id: u32) -> StateSyncChunk {
    const FILE_CHUNK_END_INCLUSIVE: u32 = FILE_GROUP_CHUNK_ID_OFFSET - 1;
    const FILE_GROUP_CHUNK_END_INCLUSIVE: u32 = MANIFEST_CHUNK_ID_OFFSET - 1;
    match chunk_id {
        0 => StateSyncChunk::MetaManifestChunk,
        1..=FILE_CHUNK_END_INCLUSIVE => {
            StateSyncChunk::FileChunk(chunk_id - FILE_CHUNK_ID_OFFSET as u32)
        }
        FILE_GROUP_CHUNK_ID_OFFSET..=FILE_GROUP_CHUNK_END_INCLUSIVE => {
            // Note that key of file group chunks mapping is the exact chunk id so it does not need to be offset.
            StateSyncChunk::FileGroupChunk(chunk_id)
        }
        MANIFEST_CHUNK_ID_OFFSET.. => {
            StateSyncChunk::ManifestChunk(chunk_id - MANIFEST_CHUNK_ID_OFFSET)
        }
    }
}

pub fn decode_meta_manifest(bytes: Chunk) -> Result<MetaManifest, String> {
    pb::MetaManifest::proxy_decode(bytes.as_bytes())
        .map_err(|err| format!("failed to convert MetaManifest proto into an object: {err}"))
}

pub(crate) type P2PChunkId = u32;
pub(crate) type ManifestChunkIndex = u32;

/// A chunk id from the P2P level is mapped to a group of indices from the manifest chunk table.
/// `FileGroupChunks` stores the mapping and can be used to assemble or split the file group chunk.
#[derive(Clone, Eq, PartialEq, Debug, Default, Deserialize, Serialize)]
pub struct FileGroupChunks(BTreeMap<P2PChunkId, Vec<ManifestChunkIndex>>);

impl FileGroupChunks {
    pub fn new(value: BTreeMap<P2PChunkId, Vec<ManifestChunkIndex>>) -> Self {
        FileGroupChunks(value)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn keys(&self) -> impl Iterator<Item = &P2PChunkId> {
        self.0.keys()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&P2PChunkId, &Vec<ManifestChunkIndex>)> {
        self.0.iter()
    }

    pub fn get(&self, chunk_id: &P2PChunkId) -> Option<&Vec<ManifestChunkIndex>> {
        self.0.get(chunk_id)
    }

    pub fn last_chunk_id(&self) -> Option<P2PChunkId> {
        self.0.last_key_value().map(|(chunk_id, _)| *chunk_id)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// State sync message.
//
// P2P will call get_chunk() on it to get a byte array to send to a peer, and
// this byte array will be read from the FS.
#[derive(Clone, Eq, PartialEq, Debug)]
pub struct StateSyncMessage {
    pub height: Height,
    pub root_hash: CryptoHashOfState,
    /// Absolute path to the checkpoint root directory.
    pub checkpoint_root: std::path::PathBuf,
    pub meta_manifest: Arc<MetaManifest>,
    /// The manifest containing the summary of the content.
    pub manifest: Manifest,
    pub state_sync_file_group: Arc<FileGroupChunks>,
    pub malicious_flags: MaliciousFlags,
}

#[cfg(feature = "malicious_code")]
pub(crate) fn maliciously_alter_chunk_payload(mut payload: Vec<u8>) -> Vec<u8> {
    match payload.last_mut() {
        Some(last) => {
            // Alter the last element of chunk payload.
            *last = last.wrapping_add(1);
        }
        None => {
            // The chunk payload is empty. Set it to some non-empty value.
            payload = vec![1; 100];
        }
    }
    payload
}

#[cfg(feature = "malicious_code")]
pub(crate) fn maliciously_alter_meta_manifest(mut meta_manifest: MetaManifest) -> Vec<u8> {
    match meta_manifest.sub_manifest_hashes.last_mut() {
        Some(last) => {
            last[0] = last[0].wrapping_add(1);
        }
        None => {
            meta_manifest.sub_manifest_hashes.push([1; 32]);
        }
    }
    encode_meta_manifest(&meta_manifest)
}

impl StateSyncMessage {
    pub fn get_chunk(&self, chunk_id: ChunkId) -> Option<Chunk> {
        #[cfg(not(target_family = "unix"))]
        {
            let _keep_clippy_quiet = chunk_id;
            panic!("This method should only be used when the target OS family is unix.");
        }

        #[cfg(target_family = "unix")]
        {
            let get_single_chunk = |chunk_index: usize| -> Option<Vec<u8>> {
                let chunk = self.manifest.chunk_table.get(chunk_index).cloned()?;
                let path = self
                    .checkpoint_root
                    .join(&self.manifest.file_table[chunk.file_index as usize].relative_path);
                let mut buf = vec![0; chunk.size_bytes as usize];
                let f = std::fs::File::open(path).ok()?;
                // A peer catching up may fetch most of the checkpoint, which this
                // node mostly doesn't need: keep it from evicting what it does.
                ic_sys::fs::read_exact_at_uncached(&f, &mut buf[..], chunk.offset).ok()?;
                Some(buf)
            };

            let mut payload: Vec<u8> = Vec::new();
            match state_sync_chunk_type(chunk_id.get()) {
                StateSyncChunk::MetaManifestChunk => {
                    payload = encode_meta_manifest(&self.meta_manifest);
                }
                StateSyncChunk::ManifestChunk(index) => {
                    let index = index as usize;
                    if index < self.meta_manifest.sub_manifest_hashes.len() {
                        let encoded_manifest = encode_manifest(&self.manifest);
                        let start = index * DEFAULT_CHUNK_SIZE as usize;
                        let end = std::cmp::min(
                            start + DEFAULT_CHUNK_SIZE as usize,
                            encoded_manifest.len(),
                        );
                        let sub_manifest = encoded_manifest.get(start..end).unwrap_or_else(||
                            panic!("We cannot get the {index}th piece of the encoded manifest. The manifest and/or meta-manifest must be in abnormal state.")
                        );
                        payload = sub_manifest.to_vec();
                    } else {
                        // The chunk request is either malicious or invalid due to the collision between normal file chunks and manifest chunks.
                        // Neither case could be resolved and a `None` has to be returned in both cases.
                        return None;
                    }
                }
                StateSyncChunk::FileGroupChunk(index) => {
                    let chunk_table_indices = self.state_sync_file_group.get(&index)?;
                    for chunk_table_index in chunk_table_indices {
                        payload.extend(get_single_chunk(*chunk_table_index as usize)?);
                    }
                }
                StateSyncChunk::FileChunk(index) => {
                    payload = get_single_chunk(index as usize)?;
                }
            }

            #[cfg(feature = "malicious_code")]
            {
                if self
                    .malicious_flags
                    .maliciously_alter_state_sync_chunk_sending_side
                {
                    match state_sync_chunk_type(chunk_id.get()) {
                        StateSyncChunk::MetaManifestChunk => {
                            // If the chunk is for the meta-manifest, we alter its inner content and then encode it.
                            payload =
                                maliciously_alter_meta_manifest((*self.meta_manifest).clone());
                        }
                        _ => {
                            // Otherwise, we alter the raw payload directly.
                            payload = maliciously_alter_chunk_payload(payload);
                        }
                    }
                }
            }

            Some(payload.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_state_sync_chunk_type() {
        assert_eq!(state_sync_chunk_type(0), StateSyncChunk::MetaManifestChunk);

        (1..FILE_GROUP_CHUNK_ID_OFFSET)
            .step_by(100)
            .chain(std::iter::once(FILE_GROUP_CHUNK_ID_OFFSET - 1))
            .for_each(|i| assert_eq!(state_sync_chunk_type(i), StateSyncChunk::FileChunk(i - 1)));

        (FILE_GROUP_CHUNK_ID_OFFSET..MANIFEST_CHUNK_ID_OFFSET)
            .step_by(100)
            .chain(std::iter::once(MANIFEST_CHUNK_ID_OFFSET - 1))
            .for_each(|i| assert_eq!(state_sync_chunk_type(i), StateSyncChunk::FileGroupChunk(i)));

        (MANIFEST_CHUNK_ID_OFFSET..=u32::MAX)
            .step_by(100)
            .chain(std::iter::once(u32::MAX))
            .for_each(|i| {
                assert_eq!(
                    state_sync_chunk_type(i),
                    StateSyncChunk::ManifestChunk(i - MANIFEST_CHUNK_ID_OFFSET)
                )
            });
    }
}
