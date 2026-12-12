use std::collections::{HashMap, HashSet, VecDeque};

use ic_base_types::NodeId;
use ic_interfaces::p2p::state_sync::ChunkId;

/// Maintains a list of chunks that still need to be downloaded.
///
/// New chunks are handed out in the order in which they were added.
/// The most recently failed chunk is retried before new ones, from a peer it has not failed from
/// yet. A peer that fails a download without being dropped (e.g. by answering "overloaded") frees
/// the slot that gets refilled next, so handing it the same chunk again could stall the sync
/// forever. Older failed chunks wait until they are the most recent again to avoid a quadratic
/// blowup.
pub(crate) struct ChunksToDownload {
    chunks: VecDeque<ChunkId>,
    retries: Vec<ChunkId>,
    failed_from: HashMap<ChunkId, HashSet<NodeId>>,
}

impl ChunksToDownload {
    pub(crate) fn new() -> Self {
        Self {
            chunks: VecDeque::new(),
            retries: vec![],
            failed_from: HashMap::new(),
        }
    }

    /// Add chunks to the chunks to download list
    pub(crate) fn add_chunks(&mut self, chunks: impl Iterator<Item = ChunkId>) -> usize {
        let initial_len = self.chunks.len();
        self.chunks.extend(chunks);
        self.chunks.len() - initial_len
    }

    /// Pick the next chunk to download from `peer`, one of the `peers` serving the state.
    pub(crate) fn next_chunk_to_download(
        &mut self,
        peer: &NodeId,
        peers: &[NodeId],
    ) -> Option<ChunkId> {
        if let Some(chunk) = self.retries.last() {
            let failed = self.failed_from.entry(*chunk).or_default();
            if peers.iter().all(|p| failed.contains(p)) {
                // If all peers failed to send the chunk with a transient error, it was likely something on our end.
                failed.clear();
            }
            if !failed.contains(peer) {
                return self.retries.pop();
            }
        }
        self.chunks.pop_front()
    }

    /// Register a chunk download as failed, i.e. requeue the chunk
    pub(crate) fn download_failed(&mut self, chunk_id: ChunkId, peer: NodeId) {
        self.failed_from.entry(chunk_id).or_default().insert(peer);
        self.retries.push(chunk_id);
    }

    pub(crate) fn download_succeeded(&mut self, chunk_id: ChunkId) {
        self.failed_from.remove(&chunk_id);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.chunks.is_empty() && self.retries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use ic_types_test_utils::ids::{NODE_1, NODE_2, NODE_3};

    use super::*;

    #[test]
    fn chunks_are_handed_out_in_the_order_added() {
        let peers = [NODE_1];
        let mut chunks = ChunksToDownload::new();
        chunks.add_chunks([3, 1, 2].map(ChunkId::from).into_iter());
        chunks.add_chunks(std::iter::once(ChunkId::from(0)));

        let order: Vec<_> =
            std::iter::from_fn(|| chunks.next_chunk_to_download(&NODE_1, &peers)).collect();
        assert_eq!(order, [3, 1, 2, 0].map(ChunkId::from));
    }

    #[test]
    fn failed_chunk_is_retried_from_another_peer() {
        let peers = [NODE_1, NODE_2];
        let mut chunks = ChunksToDownload::new();
        chunks.add_chunks([ChunkId::from(1), ChunkId::from(2)].into_iter());

        let failed = chunks.next_chunk_to_download(&NODE_1, &peers).unwrap();
        chunks.download_failed(failed, NODE_1);

        let next = chunks.next_chunk_to_download(&NODE_1, &peers).unwrap();
        assert_ne!(next, failed);
        assert_eq!(chunks.next_chunk_to_download(&NODE_2, &peers), Some(failed));
    }

    #[test]
    fn chunk_failed_from_all_peers_is_retried() {
        let peers = [NODE_1, NODE_2];
        let mut chunks = ChunksToDownload::new();
        chunks.add_chunks(std::iter::once(ChunkId::from(1)));

        let chunk = chunks.next_chunk_to_download(&NODE_1, &peers).unwrap();
        chunks.download_failed(chunk, NODE_1);
        assert_eq!(chunks.next_chunk_to_download(&NODE_1, &peers), None);
        assert_eq!(chunks.next_chunk_to_download(&NODE_2, &peers), Some(chunk));

        chunks.download_failed(chunk, NODE_2);
        assert_eq!(chunks.next_chunk_to_download(&NODE_2, &peers), Some(chunk));

        // The new round again excludes the peer that failed.
        chunks.download_failed(chunk, NODE_2);
        assert_eq!(chunks.next_chunk_to_download(&NODE_2, &peers), None);
        assert_eq!(chunks.next_chunk_to_download(&NODE_1, &peers), Some(chunk));
    }

    #[test]
    fn chunk_failed_from_all_remaining_peers_is_retried() {
        let mut chunks = ChunksToDownload::new();
        chunks.add_chunks(std::iter::once(ChunkId::from(1)));
        let chunk = chunks
            .next_chunk_to_download(&NODE_1, &[NODE_1, NODE_2, NODE_3])
            .unwrap();
        chunks.download_failed(chunk, NODE_1);
        chunks.download_failed(chunk, NODE_2);
        assert_eq!(
            chunks.next_chunk_to_download(&NODE_1, &[NODE_1, NODE_2, NODE_3]),
            None
        );

        // NODE_3 dropped out.
        assert_eq!(
            chunks.next_chunk_to_download(&NODE_1, &[NODE_1, NODE_2]),
            Some(chunk)
        );
    }
}
