//! State sync manager.
//!
//! Implements the logic that drives the chunk download for a particular state sync.
//! Mechanism:
//!  - Ask State sync for which chunks to download
//!  - Download this batch of chunk in parallel with a concurrency limiter per peer.
//!    Note:
//!      - Each peer that advertised this state gets a fixed number of download slots, refilled
//!        as soon as one of its downloads finishes. Faster peers thus serve more chunks.
//!      - The most recently failed download is retried first, from another peer if possible.
//!  - Add downloaded chunk to state.
//!  - Repeat until state sync reports completed or we hit the state sync timeout or
//!    this object is dropped.
use std::{
    collections::{HashMap, hash_map::Entry},
    sync::{Arc, Mutex},
    time::Duration,
};

use crate::routes::{build_chunk_handler_request, parse_chunk_handler_response};
use crate::{metrics::OngoingStateSyncMetrics, ongoing::chunks_to_download::ChunksToDownload};

use ic_base_types::NodeId;
use ic_http_endpoints_async_utils::JoinMap;
use ic_interfaces::p2p::state_sync::{ChunkId, Chunkable, StateSyncArtifactId};
use ic_logger::{ReplicaLogger, error, info};
use ic_quic_transport::{Shutdown, Transport};
use thiserror::Error;
use tokio::{
    runtime::Handle,
    select,
    sync::mpsc::{Receiver, Sender},
};
use tokio_util::sync::CancellationToken;

mod chunks_to_download;

// TODO: NET-1461 find appropriate value for the parallelism
const PARALLEL_CHUNK_DOWNLOADS: usize = 10;
const ONGOING_STATE_SYNC_CHANNEL_SIZE: usize = 200;
const CHUNK_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(10);

struct OngoingStateSync {
    log: ReplicaLogger,
    rt: Handle,
    artifact_id: StateSyncArtifactId,
    metrics: OngoingStateSyncMetrics,
    transport: Arc<dyn Transport>,
    // Peer management
    new_peers_rx: Receiver<NodeId>,
    // Peers that advertised state and the number of outstanding chunk downloads to that peer.
    active_downloads: HashMap<NodeId, usize>,
    // Download management
    chunks_to_download: ChunksToDownload,
    // Event tasks
    downloading_chunks: JoinMap<ChunkId, DownloadResult>,
}

pub(crate) struct OngoingStateSyncHandle {
    pub sender: Sender<NodeId>,
    pub artifact_id: StateSyncArtifactId,
    pub shutdown: Shutdown,
}

pub(crate) struct DownloadResult {
    peer_id: NodeId,
    result: Result<(), DownloadChunkError>,
}

pub(crate) fn start_ongoing_state_sync<T: Send + 'static>(
    log: ReplicaLogger,
    rt: &Handle,
    metrics: OngoingStateSyncMetrics,
    tracker: Arc<Mutex<Box<dyn Chunkable<T> + Send>>>,
    artifact_id: StateSyncArtifactId,
    transport: Arc<dyn Transport>,
) -> OngoingStateSyncHandle {
    let (new_peers_tx, new_peers_rx) = tokio::sync::mpsc::channel(ONGOING_STATE_SYNC_CHANNEL_SIZE);
    let ongoing = OngoingStateSync {
        log,
        rt: rt.clone(),
        artifact_id: artifact_id.clone(),
        metrics,
        transport,
        new_peers_rx,
        active_downloads: HashMap::new(),
        chunks_to_download: ChunksToDownload::new(),
        downloading_chunks: JoinMap::new(),
    };

    let shutdown = Shutdown::spawn_on_with_cancellation(
        |cancellation: CancellationToken| ongoing.run(cancellation, tracker),
        rt,
    );

    OngoingStateSyncHandle {
        sender: new_peers_tx,
        artifact_id,
        shutdown,
    }
}

impl OngoingStateSync {
    pub async fn run<T: 'static + Send>(
        mut self,
        cancellation: CancellationToken,
        tracker: Arc<Mutex<Box<dyn Chunkable<T> + Send>>>,
    ) {
        loop {
            select! {
                () = cancellation.cancelled() => {
                    break
                },
                Some(download_result) = self.downloading_chunks.join_next() => {
                    match download_result {
                        Ok((result, chunk_id)) => {
                            // We do a saturating sub here because it can happen (in rare cases) that a peer that just
                            // joined this sync was previously removed from the sync and still had outstanding downloads.
                            // As a consequence there is the possibiliy of an underflow. In the case where we close old
                            // download task while having active downloads we might start to undercount active downloads
                            // for this peer but this is acceptable since everything will be reset anyway every 5-10min
                            // when state sync restarts.
                            self.active_downloads
                                .entry(result.peer_id)
                                .and_modify(|v| *v = v.saturating_sub(1));
                            self.handle_downloaded_chunk_result(chunk_id, result);
                            self.spawn_chunk_downloads(cancellation.clone(), tracker.clone());
                        }
                        Err(err) => {
                            // If task panic we propagate but we allow tasks to be cancelled.
                            // Task can be cancelled if someone calls .abort()
                            if err.is_panic() {
                                std::panic::resume_unwind(err.into_panic());
                            } else {
                                error!(self.log, "Bug: JoinMap task was cancelled.");
                            }
                        }
                    }
                }
                Some(new_peer) = self.new_peers_rx.recv() => {
                    if let Entry::Vacant(e) = self.active_downloads.entry(new_peer) {
                        info!(
                            self.log,
                            "Adding peer {} to ongoing state sync of height {}.",
                            new_peer,
                            self.artifact_id.height
                        );
                        e.insert(0);
                        self.spawn_chunk_downloads(cancellation.clone(), tracker.clone());
                    }
                }
            }

            // Collect metrics
            self.metrics
                .peers_serving_state
                .set(self.active_downloads.len() as i64);
            if self.active_downloads.is_empty() {
                info!(self.log, "Stopping ongoing state sync because no peers.",);
                break;
            }
        }
        // All tracker objects must be dropped before closing the channel.
        while let Some(Ok((finished, chunk_id))) = self.downloading_chunks.join_next().await {
            self.handle_downloaded_chunk_result(chunk_id, finished);
        }
        self.new_peers_rx.close();
    }

    fn handle_downloaded_chunk_result(
        &mut self,
        chunk_id: ChunkId,
        DownloadResult { peer_id, result }: DownloadResult,
    ) {
        self.metrics.record_chunk_download_result(&result);
        match result {
            // Received chunk
            Ok(()) => self.chunks_to_download.download_succeeded(chunk_id),
            Err(DownloadChunkError::NoContent) => {
                self.active_downloads.remove(&peer_id);

                self.chunks_to_download.download_failed(chunk_id, peer_id);
            }
            Err(DownloadChunkError::RequestError { chunk_id, err }) => {
                info!(
                    self.log,
                    "Failed to download chunk {} from {}: {} ", chunk_id, peer_id, err
                );
                self.active_downloads.remove(&peer_id);
                self.chunks_to_download.download_failed(chunk_id, peer_id);
            }
            Err(
                err @ (DownloadChunkError::Overloaded
                | DownloadChunkError::Timeout
                | DownloadChunkError::Cancelled),
            ) => {
                info!(
                    every_n_seconds => 15,
                    self.log,
                    "Failed to download chunk from {}: {} ", peer_id, err
                );
                self.chunks_to_download.download_failed(chunk_id, peer_id);
            }
        }
    }

    fn spawn_chunk_downloads<T: 'static + Send>(
        &mut self,
        cancellation: CancellationToken,
        tracker: Arc<Mutex<Box<dyn Chunkable<T> + Send>>>,
    ) {
        if self.active_downloads.is_empty() {
            return;
        }

        if self.chunks_to_download.is_empty() {
            self.update_chunks_to_download(&tracker);
        }

        let peers: Vec<NodeId> = self.active_downloads.keys().copied().collect();
        for (peer_id, active) in self.active_downloads.iter_mut() {
            while *active < PARALLEL_CHUNK_DOWNLOADS {
                let Some(chunk) = self
                    .chunks_to_download
                    .next_chunk_to_download(peer_id, &peers)
                else {
                    break;
                };
                *active += 1;
                self.downloading_chunks.spawn_on(
                    chunk,
                    self.metrics
                        .download_task_monitor
                        .instrument(Self::download_chunk_task(
                            *peer_id,
                            self.transport.clone(),
                            tracker.clone(),
                            self.artifact_id.clone(),
                            chunk,
                            cancellation.child_token(),
                            self.metrics.clone(),
                        )),
                    &self.rt,
                );
            }
        }
    }

    fn update_chunks_to_download<T: 'static + Send>(
        &mut self,
        tracker: &Mutex<Box<dyn Chunkable<T> + Send>>,
    ) {
        // If we store chunks in self.chunks_to_download we will eventually initiate a download and
        // by filtering with the current in flight request we avoid double download.
        let chunks_to_download = tracker
            .lock()
            .unwrap()
            .chunks_to_download()
            .filter(|chunk| !self.downloading_chunks.contains(chunk));
        let added = self.chunks_to_download.add_chunks(chunks_to_download);

        if added != 0 {
            info!(
                self.log,
                "Requesting new chunks, added {} chunks to download list", added
            );
        } else {
            info!(
                self.log,
                "Requesting new chunks, no more chunks to be added"
            );
        }

        self.metrics.chunks_to_download_calls_total.inc();
        self.metrics.chunks_to_download_total.inc_by(added as u64);
    }

    async fn download_chunk_task<T: 'static + Send>(
        peer_id: NodeId,
        client: Arc<dyn Transport>,
        tracker: Arc<Mutex<Box<dyn Chunkable<T> + Send>>>,
        artifact_id: StateSyncArtifactId,
        chunk_id: ChunkId,
        download_cancel_token: CancellationToken,
        metrics: OngoingStateSyncMetrics,
    ) -> DownloadResult {
        let response_result = {
            let _timer = metrics.chunk_download_duration.start_timer();
            select! {
                () = download_cancel_token.cancelled() => {
                    return DownloadResult {
                        peer_id,
                        result: Err(DownloadChunkError::Cancelled)
                    }
                }
                res = tokio::time::timeout(
                    CHUNK_DOWNLOAD_TIMEOUT,
                    client.rpc(&peer_id, build_chunk_handler_request(artifact_id, chunk_id)),
                ) => res
            }
        };

        let response = match response_result {
            Ok(Ok(response)) => response,
            Ok(Err(e)) => {
                return DownloadResult {
                    peer_id,
                    result: Err(DownloadChunkError::RequestError {
                        chunk_id,
                        err: e.to_string(),
                    }),
                };
            }
            Err(_) => {
                return DownloadResult {
                    peer_id,
                    result: Err(DownloadChunkError::Timeout),
                };
            }
        };

        let result = tokio::task::spawn_blocking(move || {
            let chunk = parse_chunk_handler_response(response, chunk_id, metrics)?;
            let mut tracker_guard = tracker.lock().unwrap();
            tracker_guard.add_chunk(chunk_id, chunk).map_err(|err| {
                DownloadChunkError::RequestError {
                    chunk_id,
                    err: err.to_string(),
                }
            })
        })
        .await
        .map_err(|err| DownloadChunkError::RequestError {
            chunk_id,
            err: err.to_string(),
        })
        .flatten();

        DownloadResult { peer_id, result }
    }
}

#[derive(Clone, Debug, Error)]
pub(crate) enum DownloadChunkError {
    /// Request was processed but requested content was not available.
    /// This error is permanent.
    #[error("no_content")]
    NoContent,
    /// Download was cancelled.
    #[error("cancelled")]
    Cancelled,
    /// Request was not processed because peer endpoint is overloaded.
    /// This error is transient.
    #[error("overloaded")]
    Overloaded,
    /// Request was not processed because of a timeout either on the client side or on the server side.
    #[error("timeout")]
    Timeout,
    /// An unexpected error occurred during the request. Requests to well-behaving peers
    /// do not return a RequestError.
    #[error("request_error")]
    RequestError { chunk_id: ChunkId, err: String },
}

#[cfg(test)]
mod tests {
    use axum::http::{Response, StatusCode};
    use bytes::{Bytes, BytesMut};
    use ic_interfaces::p2p::state_sync::AddChunkError;
    use ic_metrics::MetricsRegistry;
    use ic_p2p_test_utils::mocks::{MockChunkable, MockTransport};
    use ic_test_utilities_logger::with_test_replica_logger;
    use ic_types::{Height, crypto::CryptoHash};
    use ic_types_test_utils::ids::{NODE_1, NODE_2};
    use prost::Message;
    use tokio::runtime::Runtime;

    use super::*;
    #[derive(Clone)]
    struct TestMessage;

    fn compress_empty_bytes() -> Bytes {
        let mut raw = BytesMut::new();
        Bytes::new()
            .encode(&mut raw)
            .expect("Allocated enough memory");
        Bytes::from(zstd::bulk::compress(&raw, zstd::DEFAULT_COMPRESSION_LEVEL).unwrap())
    }

    /// Verify that state sync gets aborted if state sync should be cancelled.
    #[test]
    fn test_cancel_if_running() {
        with_test_replica_logger(|log| {
            let mut t = MockTransport::default();
            t.expect_rpc().returning(|_, _| {
                Ok(Response::builder()
                    .status(StatusCode::TOO_MANY_REQUESTS)
                    .body(compress_empty_bytes())
                    .unwrap())
            });
            let mut c = MockChunkable::<TestMessage>::default();
            c.expect_chunks_to_download()
                .returning(|| Box::new(std::iter::once(ChunkId::from(1))));

            let rt = Runtime::new().unwrap();
            let ongoing = start_ongoing_state_sync(
                log,
                rt.handle(),
                OngoingStateSyncMetrics::new(&MetricsRegistry::default()),
                Arc::new(Mutex::new(Box::new(c))),
                StateSyncArtifactId {
                    height: Height::from(1),
                    hash: CryptoHash::for_test(),
                },
                Arc::new(t),
            );

            rt.block_on(async move {
                ongoing.sender.send(NODE_1).await.unwrap();
                ongoing.shutdown.shutdown().await.unwrap();
            });
        });
    }

    /// Verify that peer gets removed if chunk verification fails.
    #[test]
    fn test_chunk_verification_failed() {
        with_test_replica_logger(|log| {
            let mut t = MockTransport::default();
            t.expect_rpc().returning(|_, _| {
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .body(compress_empty_bytes())
                    .unwrap())
            });
            let mut c = MockChunkable::<TestMessage>::default();
            c.expect_chunks_to_download()
                .returning(|| Box::new(std::iter::once(ChunkId::from(1))));
            c.expect_add_chunk()
                .return_const(Err(AddChunkError::Invalid));

            let rt = Runtime::new().unwrap();
            let ongoing = start_ongoing_state_sync(
                log,
                rt.handle(),
                OngoingStateSyncMetrics::new(&MetricsRegistry::default()),
                Arc::new(Mutex::new(Box::new(c))),
                StateSyncArtifactId {
                    height: Height::from(1),
                    hash: CryptoHash::for_test(),
                },
                Arc::new(t),
            );

            rt.block_on(async move {
                ongoing.sender.send(NODE_1).await.unwrap();
                // State sync should exit because NODE_1 got removed.
                ongoing.shutdown.shutdown().await.unwrap();
            });
        });
    }

    /// Add peer multiple times to ongoing sync.
    #[test]
    fn test_add_peer_multiple_times_to_ongoing_state_sync() {
        with_test_replica_logger(|log| {
            let mut t = MockTransport::default();
            t.expect_rpc().returning(|_, _| {
                Ok(Response::builder()
                    .status(StatusCode::OK)
                    .body(compress_empty_bytes())
                    .unwrap())
            });
            let mut c = MockChunkable::<TestMessage>::default();
            // Endless iterator
            c.expect_chunks_to_download()
                .returning(|| Box::new(std::iter::once(ChunkId::from(1))));
            c.expect_add_chunk().return_const(Ok(()));

            let rt = Runtime::new().unwrap();
            let ongoing = start_ongoing_state_sync(
                log,
                rt.handle(),
                OngoingStateSyncMetrics::new(&MetricsRegistry::default()),
                Arc::new(Mutex::new(Box::new(c))),
                StateSyncArtifactId {
                    height: Height::from(1),
                    hash: CryptoHash::for_test(),
                },
                Arc::new(t),
            );

            rt.block_on(async move {
                ongoing.sender.send(NODE_1).await.unwrap();
                ongoing.sender.send(NODE_1).await.unwrap();
                ongoing.sender.send(NODE_1).await.unwrap();
                // State sync should exit because NODE_1 got removed.
                ongoing.shutdown.shutdown().await.unwrap();
            });
        });
    }

    /// Verify that chunks that keep failing from a peer that does not get removed are
    /// downloaded from another peer.
    #[test]
    fn test_chunks_failing_from_peer_are_downloaded_from_another_peer() {
        with_test_replica_logger(|log| {
            let mut t = MockTransport::default();
            t.expect_rpc().returning(|peer, _| {
                let status = if *peer == NODE_1 {
                    StatusCode::TOO_MANY_REQUESTS
                } else {
                    StatusCode::OK
                };
                Ok(Response::builder()
                    .status(status)
                    .body(compress_empty_bytes())
                    .unwrap())
            });
            let missing = Arc::new(Mutex::new((0..100).map(ChunkId::from).collect::<Vec<_>>()));
            let mut c = MockChunkable::<TestMessage>::default();
            let m = missing.clone();
            c.expect_chunks_to_download()
                .returning(move || Box::new(m.lock().unwrap().clone().into_iter()));
            let m = missing.clone();
            c.expect_add_chunk().returning(move |chunk_id, _| {
                m.lock().unwrap().retain(|c| *c != chunk_id);
                Ok(())
            });

            let rt = Runtime::new().unwrap();
            let ongoing = start_ongoing_state_sync(
                log,
                rt.handle(),
                OngoingStateSyncMetrics::new(&MetricsRegistry::default()),
                Arc::new(Mutex::new(Box::new(c))),
                StateSyncArtifactId {
                    height: Height::from(1),
                    hash: CryptoHash::for_test(),
                },
                Arc::new(t),
            );

            rt.block_on(async move {
                ongoing.sender.send(NODE_1).await.unwrap();
                ongoing.sender.send(NODE_2).await.unwrap();
                tokio::time::timeout(Duration::from_secs(30), async {
                    while !missing.lock().unwrap().is_empty() {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .expect("All chunks are downloaded");
                ongoing.shutdown.shutdown().await.unwrap();
            });
        });
    }
}
