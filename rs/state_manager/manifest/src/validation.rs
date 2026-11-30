//! Validation and root hash computation of manifests.

use crate::hash::{
    ManifestHash, file_hasher, manifest_hasher, meta_manifest_hasher, sub_manifest_hasher,
};
use crate::types::{
    ChunkInfo, DEFAULT_CHUNK_SIZE, MAX_SUPPORTED_STATE_SYNC_VERSION, Manifest, MetaManifest,
    encode_manifest,
};
use ic_crypto_sha2::Sha256;
use ic_types::{CryptoHashOfState, state_sync::StateSyncVersion};
use std::fmt;
use std::path::{Path, PathBuf};

#[derive(Eq, PartialEq, Debug)]
pub enum ManifestValidationError {
    InvalidRootHash {
        expected_hash: Vec<u8>,
        actual_hash: Vec<u8>,
    },
    InvalidFileHash {
        relative_path: PathBuf,
        expected_hash: Vec<u8>,
        actual_hash: Vec<u8>,
    },
    UnsupportedManifestVersion {
        manifest_version: StateSyncVersion,
        max_supported_version: StateSyncVersion,
    },
    InconsistentManifest {
        reason: String,
    },
}

impl fmt::Display for ManifestValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRootHash {
                expected_hash,
                actual_hash,
            } => write!(
                f,
                "manifest root hash mismatch, expected {}, got {}",
                hex::encode(&expected_hash[..]),
                hex::encode(&actual_hash[..])
            ),
            Self::InvalidFileHash {
                relative_path,
                expected_hash,
                actual_hash,
            } => write!(
                f,
                "file {} hash mismatch, expected {}, got {}",
                relative_path.display(),
                hex::encode(&expected_hash[..]),
                hex::encode(&actual_hash[..])
            ),
            Self::UnsupportedManifestVersion {
                manifest_version,
                max_supported_version,
            } => write!(
                f,
                "manifest version {manifest_version} not supported, maximum supported version {max_supported_version}",
            ),
            Self::InconsistentManifest { reason } => write!(f, "inconsistent manifest: {reason}"),
        }
    }
}

impl std::error::Error for ManifestValidationError {}

/// Adds `chunk_info` to the hash of the file it belongs to. See note [Manifest Hash].
pub fn write_chunk_hash(hasher: &mut Sha256, chunk_info: &ChunkInfo, version: StateSyncVersion) {
    // Starting with `V3`, no longer include file index in chunk/file hash.
    if version < StateSyncVersion::V3 {
        chunk_info.file_index.update_hash(hasher);
    }
    chunk_info.size_bytes.update_hash(hasher);
    chunk_info.offset.update_hash(hasher);
    chunk_info.hash.update_hash(hasher);
}

/// Returns the number of chunks of size `max_chunk_size` required to cover a
/// Validates the internal consistency of the manifest.
pub fn validate_manifest_internal_consistency(
    manifest: &Manifest,
) -> Result<(), ManifestValidationError> {
    if manifest.version > MAX_SUPPORTED_STATE_SYNC_VERSION {
        return Err(ManifestValidationError::UnsupportedManifestVersion {
            manifest_version: manifest.version,
            max_supported_version: MAX_SUPPORTED_STATE_SYNC_VERSION,
        });
    }

    let mut chunk_start: usize = 0;
    let mut last_path: Option<&Path> = None;
    for (file_index, f) in manifest.file_table.iter().enumerate() {
        if f.relative_path.is_absolute() {
            return Err(ManifestValidationError::InconsistentManifest {
                reason: format!("absolute file path: {},", f.relative_path.display(),),
            });
        }
        if let Some(last_path) = last_path
            && f.relative_path <= last_path
        {
            return Err(ManifestValidationError::InconsistentManifest {
                reason: format!(
                    "file paths are not sorted: {}, {}",
                    last_path.display(),
                    f.relative_path.display()
                ),
            });
        }

        let mut hasher = file_hasher();

        let chunk_count: usize = manifest.chunk_table[chunk_start..]
            .iter()
            .take_while(|chunk| chunk.file_index as usize == file_index)
            .count();

        (chunk_count as u32).update_hash(&mut hasher);

        let mut file_offset = 0;
        for i in chunk_start..chunk_start + chunk_count {
            let chunk_info = manifest.chunk_table.get(i).unwrap();
            assert_eq!(chunk_info.file_index, file_index as u32);
            if chunk_info.offset != file_offset {
                return Err(ManifestValidationError::InconsistentManifest {
                    reason: format!(
                        "unexpected offset for chunk {} of file {}: was {}, expected {}",
                        i,
                        f.relative_path.display(),
                        chunk_info.offset,
                        file_offset
                    ),
                });
            }
            file_offset += chunk_info.size_bytes as u64;
            write_chunk_hash(&mut hasher, chunk_info, manifest.version);
        }
        if f.size_bytes != file_offset {
            return Err(ManifestValidationError::InconsistentManifest {
                reason: format!(
                    "mismatching file size and total chunk size for {}: {} vs {}",
                    f.relative_path.display(),
                    f.size_bytes,
                    file_offset
                ),
            });
        }

        let hash = hasher.finish();
        if hash != f.hash {
            return Err(ManifestValidationError::InvalidFileHash {
                relative_path: f.relative_path.clone(),
                expected_hash: f.hash.to_vec(),
                actual_hash: hash.to_vec(),
            });
        }

        chunk_start += chunk_count;
        last_path = Some(&f.relative_path);
    }

    if manifest.chunk_table.len() != chunk_start {
        return Err(ManifestValidationError::InconsistentManifest {
            reason: format!(
                "extra chunks in manifest: actual {}, expected {}",
                manifest.chunk_table.len(),
                chunk_start
            ),
        });
    }

    Ok(())
}

/// Validates manifest contents and checks that the hash of the manifest matches
/// the expected root hash.
pub fn validate_manifest(
    manifest: &Manifest,
    root_hash: &CryptoHashOfState,
) -> Result<(), ManifestValidationError> {
    validate_manifest_internal_consistency(manifest)?;

    let hash = manifest_hash(manifest);

    if root_hash.get_ref().0 != hash {
        return Err(ManifestValidationError::InvalidRootHash {
            expected_hash: root_hash.get_ref().0.clone(),
            actual_hash: hash.to_vec(),
        });
    }

    Ok(())
}

/// Computes root hash of the manifest based on its version.
/// See note [Manifest Hash].
pub fn manifest_hash(manifest: &Manifest) -> [u8; 32] {
    assert!(manifest.version <= MAX_SUPPORTED_STATE_SYNC_VERSION);
    if manifest.version >= StateSyncVersion::V2 {
        manifest_hash_v2(manifest)
    } else {
        manifest_hash_v1(manifest)
    }
}

pub fn manifest_hash_v1(manifest: &Manifest) -> [u8; 32] {
    assert!(manifest.version <= StateSyncVersion::V1);

    let mut hash = manifest_hasher();

    if manifest.version >= StateSyncVersion::V1 {
        manifest.version.update_hash(&mut hash);
    }

    (manifest.file_table.len() as u32).update_hash(&mut hash);

    for f in manifest.file_table.iter() {
        let path = f
            .relative_path
            .to_str()
            .expect("failed to convert path to a str");

        path.update_hash(&mut hash);
        f.size_bytes.update_hash(&mut hash);
        f.hash.update_hash(&mut hash);
    }

    if manifest.version >= StateSyncVersion::V1 {
        (manifest.chunk_table.len() as u32).update_hash(&mut hash);

        for c in manifest.chunk_table.iter() {
            write_chunk_hash(&mut hash, c, manifest.version);
        }
    }

    hash.finish()
}

/// Builds meta-manifest from a manifest by encoding, splitting and hashing.
pub fn build_meta_manifest(manifest: &Manifest) -> MetaManifest {
    let mut builder = MetaManifestBuilder::default();
    builder.append(&encode_manifest(manifest));
    builder.build(manifest.version)
}

/// Builds the meta-manifest of a manifest from its encoding, which can be
/// appended in pieces, e.g. as it is received, hashing each sub-manifest as
/// soon as it is complete.
#[derive(Clone, Debug, Default)]
pub struct MetaManifestBuilder {
    /// The hashes of the complete sub-manifests appended so far.
    sub_manifest_hashes: Vec<[u8; 32]>,
    /// The bytes appended since the last complete sub-manifest.
    pending: Vec<u8>,
}

impl MetaManifestBuilder {
    /// Appends the next bytes of the encoding of the manifest.
    pub fn append(&mut self, mut bytes: &[u8]) {
        let sub_manifest_size = DEFAULT_CHUNK_SIZE as usize;
        if !self.pending.is_empty() {
            let missing = (sub_manifest_size - self.pending.len()).min(bytes.len());
            self.pending.extend_from_slice(&bytes[..missing]);
            bytes = &bytes[missing..];
            if self.pending.len() < sub_manifest_size {
                return;
            }
            self.sub_manifest_hashes
                .push(sub_manifest_hash(&self.pending));
            self.pending.clear();
        }
        let mut sub_manifests = bytes.chunks_exact(sub_manifest_size);
        for sub_manifest in &mut sub_manifests {
            self.sub_manifest_hashes
                .push(sub_manifest_hash(sub_manifest));
        }
        self.pending.extend_from_slice(sub_manifests.remainder());
    }

    /// The meta-manifest of the manifest of the given version whose encoding
    /// was appended.
    pub fn build(&self, version: StateSyncVersion) -> MetaManifest {
        let mut sub_manifest_hashes = self.sub_manifest_hashes.clone();
        if !self.pending.is_empty() {
            sub_manifest_hashes.push(sub_manifest_hash(&self.pending));
        }
        MetaManifest {
            version,
            sub_manifest_hashes,
        }
    }
}

fn sub_manifest_hash(sub_manifest: &[u8]) -> [u8; 32] {
    let mut hasher = sub_manifest_hasher();
    sub_manifest.update_hash(&mut hasher);
    hasher.finish()
}

/// Computes the hash of meta-manifest.
pub fn meta_manifest_hash(meta_manifest: &MetaManifest) -> [u8; 32] {
    let mut hash = meta_manifest_hasher();
    meta_manifest.version.update_hash(&mut hash);
    (meta_manifest.sub_manifest_hashes.len() as u32).update_hash(&mut hash);
    for sub_manifest_hash in &meta_manifest.sub_manifest_hashes {
        sub_manifest_hash.update_hash(&mut hash);
    }
    hash.finish()
}

/// The meta-manifest hash is used as the manifest hash if its version is greater than or equal to `StateSyncVersion::V1`.
pub fn manifest_hash_v2(manifest: &Manifest) -> [u8; 32] {
    assert!(manifest.version >= StateSyncVersion::V2);
    let meta_manifest = build_meta_manifest(manifest);
    meta_manifest_hash(&meta_manifest)
}

/// Checks that the hash of the meta-manifest matches the expected root hash.
pub fn validate_meta_manifest(
    meta_manifest: &MetaManifest,
    root_hash: &CryptoHashOfState,
) -> Result<(), ManifestValidationError> {
    if meta_manifest.version > MAX_SUPPORTED_STATE_SYNC_VERSION {
        return Err(ManifestValidationError::UnsupportedManifestVersion {
            manifest_version: meta_manifest.version,
            max_supported_version: MAX_SUPPORTED_STATE_SYNC_VERSION,
        });
    }

    let hash = meta_manifest_hash(meta_manifest);

    if root_hash.get_ref().0 != hash {
        return Err(ManifestValidationError::InvalidRootHash {
            expected_hash: root_hash.get_ref().0.clone(),
            actual_hash: hash.to_vec(),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meta_manifest_builder_does_not_depend_on_how_the_encoding_is_split() {
        let sub_manifest_size = DEFAULT_CHUNK_SIZE as usize;
        let encoding: Vec<u8> = (0..2 * sub_manifest_size + 12345)
            .map(|i| (i % 251) as u8)
            .collect();
        let expected = MetaManifest {
            version: StateSyncVersion::V3,
            sub_manifest_hashes: encoding
                .chunks(sub_manifest_size)
                .map(sub_manifest_hash)
                .collect(),
        };
        assert_eq!(expected.sub_manifest_hashes.len(), 3);

        for piece_size in [
            1,
            1000,
            sub_manifest_size - 1,
            sub_manifest_size,
            sub_manifest_size + 1,
            encoding.len(),
        ] {
            let mut builder = MetaManifestBuilder::default();
            for piece in encoding.chunks(piece_size) {
                builder.append(piece);
            }
            assert_eq!(
                builder.build(StateSyncVersion::V3),
                expected,
                "pieces of {piece_size} bytes"
            );
        }
    }

    #[test]
    fn meta_manifest_builder_of_an_empty_encoding() {
        let mut builder = MetaManifestBuilder::default();
        builder.append(&[]);
        assert_eq!(
            builder.build(StateSyncVersion::V3),
            MetaManifest {
                version: StateSyncVersion::V3,
                sub_manifest_hashes: vec![],
            }
        );
    }
}
