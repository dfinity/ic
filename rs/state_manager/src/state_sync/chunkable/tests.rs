use super::*;
use crate::state_sync::types::ChunkInfo;
use ic_types::state_sync::CURRENT_STATE_SYNC_VERSION;

/// A manifest of files with the given paths and numbers of chunks.
fn manifest(files: &[(&str, u64)]) -> Manifest {
    let mut file_table = vec![];
    let mut chunk_table = vec![];
    for (file_index, (path, chunks)) in files.iter().enumerate() {
        file_table.push(FileInfo {
            relative_path: PathBuf::from(path),
            size_bytes: chunks * 100,
            hash: [0; 32],
        });
        for i in 0..*chunks {
            chunk_table.push(ChunkInfo {
                file_index: file_index as u32,
                size_bytes: 100,
                offset: i * 100,
                hash: [0; 32],
            });
        }
    }
    Manifest::new(CURRENT_STATE_SYNC_VERSION, file_table, chunk_table)
}

#[test]
fn download_order_prefers_low_ranks_then_nearly_complete_files() {
    let manifest = manifest(&[
        // Chunks 0..4.
        ("c1/vmemory_0.bin", 4),
        // Chunks 4..8.
        ("c2/vmemory_0.bin", 4),
        // Chunks 8..10.
        ("c1/0000000000000064_0000_vmemory_0.overlay", 2),
        // Chunk 10.
        ("c1/software.wasm", 1),
        // Chunk 11.
        ("system_metadata.pbuf", 1),
    ]);
    // The order of the given file chunks left, plus a file group chunk.
    let order = |file_chunks: &[usize]| -> Vec<usize> {
        let file_group_chunk = FILE_GROUP_CHUNK_ID_OFFSET as usize;
        let fetch_chunks: HashSet<usize> = file_chunks
            .iter()
            .map(|index| index + FILE_CHUNK_ID_OFFSET)
            .chain([file_group_chunk])
            .collect();
        download_order(&manifest, &fetch_chunks)
            .into_iter()
            .map(|id| match id.get() as usize {
                id if id == file_group_chunk => usize::MAX,
                id => id - FILE_CHUNK_ID_OFFSET,
            })
            .collect()
    };

    // Half of c1's base was fetched already; all of the rest is left.
    assert_eq!(
        order(&[3, 2, 4, 5, 6, 7, 8, 9, 10, 11]),
        [2, 3, 4, 5, 6, 7, 10, 8, 9, 11, usize::MAX]
    );
    // Once 3 of c2's base's 4 chunks are fetched too, it comes first.
    assert_eq!(
        order(&[3, 2, 7, 8, 9, 10, 11]),
        [7, 2, 3, 10, 8, 9, 11, usize::MAX]
    );
}
