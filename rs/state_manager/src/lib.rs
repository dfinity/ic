//! Commits, certifies and persists the replicated state.
//!
//! [`StateManagerImpl`] implements [`StateManager`] and [`StateReader`] for [`ReplicatedState`],
//! and [`CertifiedStreamStore`] for XNet streams.
//!
//! # Overview
//!
//! * **Rounds.** Message Routing takes the previously committed state (the *tip*) with
//!   [`StateManager::take_tip`] and commits the result with [`StateManager::commit_and_certify`].
//!   Committed states stay in memory, for reads, until Consensus no longer needs them
//!   ([`StateManager::remove_inmemory_states_below`]).
//! * **Certification.** On every commit, the hash thread hashes the canonical representation of
//!   the committed state (see [`ic_canonical_state`]), except when catching up through heights
//!   Consensus has already certified. Consensus collects these hashes
//!   ([`StateManager::list_state_hashes_to_certify`]), signs them and hands back the signatures
//!   ([`StateManager::deliver_state_certification`]), which back certified reads
//!   ([`StateReader::read_certified_state`]) and XNet stream slices. A certification that doesn't
//!   match the hash computed locally means this replica diverged: it marks the state diverged and
//!   panics.
//! * **Checkpoints.** At the heights where Consensus needs a catch-up package (CUP), it asks for a
//!   full state hash ([`CertificationScope::Full`]): the state is then written to disk as a
//!   checkpoint (see [`StateLayout`]). A checkpoint's manifest hashes all its files, chunk by chunk;
//!   the manifest's root hash is the state hash in the CUP ([`StateManager::get_state_hash_at`]). A
//!   checkpoint stays *unverified* until it has been checked against the state it was written from.
//!   On restart, the replica archives unverified checkpoints, and verified ones newer than the
//!   height Consensus resumes from (keeping at least one), so that it can recompute the states
//!   Consensus still needs; it then loads the latest remaining one.
//! * **State sync** ([`state_sync`]) serves checkpoints to peers, chunk by chunk, and fetches one when
//!   Consensus needs a state this replica doesn't have ([`StateManager::fetch_state`]), from peers
//!   except for the chunks it can copy from local checkpoints.
//! * **Removal.** [`StateManager::remove_states_below`] removes the states and checkpoints below a
//!   height, except:
//!   * the latest state, the latest certified state and the latest checkpoint;
//!   * the latest checkpoint at or below that height, which a restart loads;
//!   * the latest checkpoint with a manifest, which the next manifest and state sync build on, and
//!     the latest verified one, which survives a restart.
//!
//! # A checkpoint interval
//!
//! Between consecutive checkpoints H and H′, Execution and Message Routing modify the replicated
//! state in memory, including canister memory (the [`PageMap`](ic_replicated_state::PageMap)s),
//! whose changes are written as overlay files. Meanwhile, the state manager writes, reads and merges
//! files in the background, mostly on the tip thread, which owns the `tip/` directory (the next
//! checkpoint, being written):
//!
//! | Thread | When | Reads | Writes |
//! |---|---|---|---|
//! | Canister sandboxes | Every round | Canister memory: page faults on the checkpoint files that back it | Nothing to disk: modified pages stay in memory, in the PageMaps' page delta |
//! | Tip thread: flush | At H′-50 ([`NUM_ROUNDS_BEFORE_CHECKPOINT_TO_WRITE_OVERLAY`]) | — | The page delta accumulated since H, as new overlay files in `tip/` |
//! | Tip thread: checkpoint (**blocks Execution**) | At H′ | — | The rest of the page delta and new Wasm binaries; then renames `tip/` into the checkpoint and switches the state's PageMaps to its files. Execution resumes, and the protobufs are written after |
//! | Manifest thread | After H | The checkpoint's files, in chunks, except files hard-linked from the previous checkpoint, whose hashes it reuses | — |
//! | Tip thread: validate | After H, while the manifest is computed | The checkpoint's protobufs, loaded and compared with the state | Marks the files read-only, `syncfs`es and removes the unverified marker |
//! | Tip thread: publish | Once validated and the manifest is ready | — | The manifest, into the states' metadata: only now can Consensus make the CUP |
//! | Manifest thread: rehash | After handing over a manifest computed from the previous one | One in 10 (`REHASH_EVERY_NTH_CHUNK`) of all the checkpoint's chunks, compared with the manifest just computed; on a mismatch, the next manifest is computed from scratch | — |
//! | Tip thread: reset tip, merge | After publishing | The files being merged | In `tip/`: hard links to the checkpoint's files (except protobufs), then the merged files |
//! | Checkpoint removal thread | Once Consensus no longer needs the previous checkpoint ([`StateManager::remove_states_below`]) | — | Deletes it, after renaming it into `fs_tmp/` |
//! | `syncfs` thread | After the tip thread's larger writes | — | Starts writeback early, so the `syncfs` before verification has less left to do |
//!
//! The diagram shows how they wait for each other in the worst case: the manifest isn't published
//! by H+130 (see the CUP gap below) and the merge runs past H′. Not to scale.
//!
//! ```text
//!                   H                                   H+130                                                           H′-50       H′
//! Consensus       --┼-------------------------------------┼░░░░ waits for CUP H ░░░░--------------------------------------┼---------┼--------░ certification gap ░-----
//!                   │                                     │                         ▲                                     │         │                             ▲
//! Execution       --┼░ blocked ░░-------------------------┼-------------------------┼-------------------------------------┼---------┼-░░░░░░░░░ blocked ░░░░░░░░░░-----
//!                   │            ▲                        │                         │                                     │ │       │ └┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┐           ▲
//!                   │            │                        │                         │                                     │ └┄┄┄┄┄┄┄┼┄┄┄┄┄┄┄┄┄▼       ▼           │
//! Tip thread        ┿━checkpoint━━ ━protos━ ━validate━━░░░░░░░░░░░░░░░░░░░░ ━publish━ ━reset tip━ ━━━━━━━━━━━━merge━━━━━━━┿━━━━━━━━━┿━━━━━━━━ ━flush━ ━checkpoint━━
//!                   │                      ▼              │               ▲        ┌┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┼┄┄┄┄┄┄┄┄┄┼┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄▲
//! Manifest thread   │                      ━hash new files┿━━━━━━━━━━━━━━━━ ━rehash━                                      │         │                 │
//!                   │                                     │                                                        ┌┄┄┄┄┄┄┼┄┄┄┄┄┄┄┄┄┼┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┄┘
//! Removal thread    │                                     │                             ━remove previous checkpoint━      │         │
//!
//! ━ work   ░ waiting   - running   ▼ request   ▲ reply or result   ┄ waits behind earlier work
//! ```
//!
//! * **One request at a time.** The tip thread handles its requests in order, so each one waits for
//!   all earlier ones. The checkpoint at H′ first waits for all of them, for the manifest thread
//!   (e.g. a rehash) and for pending checkpoint removals: whatever of this is still running at H′
//!   (typically a long merge) blocks Execution. After the checkpoint, `commit_and_certify` also
//!   waits for the hash thread to hash the canonical state for certification and, at checkpoints,
//!   to record the checkpoint in the states' metadata.
//! * **Merges.** On disk, a PageMap is, for each 40 GiB shard of its pages
//!   (`LsmtConfig::shard_num_pages`), a stack of overlay files (see `MergeCandidate`). Older replicas
//!   also wrote an unsharded base file, which is still read but no longer written. After each
//!   checkpoint, once its manifest is published, the tip thread merges, in parallel, the stacks of
//!   shards with too many files, and of enough others to keep the files' total size under 2.5 times
//!   the PageMaps' size (see `merge` in [`tip`]).
//! * **Publication order.** The manifest is computed while the checkpoint is validated, but only
//!   published once the validation is complete, so that a CUP never refers to an unverified
//!   checkpoint.
//! * **CUP gap.** The CUP for H needs H's manifest. Consensus stops notarizing 130 heights past the
//!   next CUP's height (`ACCEPTABLE_NOTARIZATION_CUP_GAP` in `ic_consensus`), so a manifest that
//!   takes longer than about 130 rounds stops block making.
//! * **Certification gap.** Consensus also stops notarizing 70 heights past the latest certified
//!   state (`ACCEPTABLE_NOTARIZATION_CERTIFICATION_GAP`), and slows down well before that. While a
//!   checkpoint blocks Execution, no new states are certified, so block making stops 70 heights
//!   after the last certified one.
//! * **Page cache.** Manifest, rehash and merge reads go through the operating system's page cache
//!   (the kernel's cache of file contents in RAM), as do the sandboxes' page faults on checkpoint
//!   files: the state manager's reads compete with Execution for memory.

// `pub` so that the benchmarks in `state_benches` can access it.
mod allowed_panics;
pub mod checkpoint;
pub mod labeled_tree_visitor;
pub mod manifest;
pub mod split;
pub mod state_sync;
pub mod stream_encoding;
pub mod tip;
pub mod tree_diff;
pub mod tree_hash;

use crate::{
    checkpoint::{PageMapType, flush_checkpoint_ops_and_page_maps},
    manifest::compute_bundled_manifest,
    state_sync::{
        chunkable::cache::StateSyncCache,
        types::{FileGroupChunks, Manifest, MetaManifest},
    },
    tip::{PageMapToFlush, TipRequest, flush_tip_channel, spawn_tip_thread},
};
use allowed_panics::panic_with_replica_diverged_at_height;
use crossbeam_channel::{Sender, bounded, unbounded};
use ic_canonical_state::lazy_tree_conversion::{
    compute_state_height_witness, replicated_state_as_lazy_tree,
};
use ic_canonical_state_tree_hash::{
    hash_tree::{HashTree, HashTreeError, hash_lazy_tree},
    lazy_tree::{LazyTree, materialize::materialize_partial},
};
use ic_config::flag_status::FlagStatus;
use ic_config::state_manager::Config;
use ic_crypto_tree_hash::{
    Digest, LabeledTree, MatchPatternPath, MixedHashTree, Witness, recompute_digest,
};
use ic_interfaces::certification::Verifier;
use ic_interfaces_certified_stream_store::{
    CertifiedStreamStore, DecodeStreamError, EncodeStreamError,
};
use ic_interfaces_state_manager::{
    CertificationScope, CertifiedStateSnapshot, Labeled, PermanentStateHashError::*,
    StateHashError, StateHashMetadata, StateManager, StateReader, TransientStateHashError::*,
};
use ic_logger::{ReplicaLogger, debug, error, fatal, info, warn};
use ic_metrics::{
    MetricsRegistry,
    buckets::{decimal_buckets, decimal_buckets_with_zero, exponential_buckets},
};
use ic_protobuf::proxy::{ProtoProxy, ProxyDecodeError};
use ic_protobuf::{messaging::xnet::v1, state::v1 as pb};
use ic_registry_subnet_type::SubnetType;
use ic_replicated_state::ReplicatedState;
use ic_replicated_state::metrics::{ReplicatedStateInvariants, ReplicatedStateMetrics};
use ic_replicated_state::page_map::{
    PageAllocatorFileDescriptor, PersistenceError, StorageMetrics,
};
use ic_state_layout::{
    CheckpointLayout, CheckpointStatus, ReadOnly, StateLayout, error::LayoutError,
};
use ic_sys::fs::Clobber;
use ic_types::{
    CryptoHashOfPartialState, CryptoHashOfState, Height, RegistryVersion, SubnetId,
    batch::BatchSummary,
    consensus::certification::{Certification, SignedCertificationContent},
    crypto::CryptoHash,
    malicious_flags::MaliciousFlags,
    state_manager::{StateManagerError, StateManagerResult},
    state_sync::CURRENT_STATE_SYNC_VERSION,
    xnet::{CertifiedStreamSlice, StreamIndex, StreamSlice},
};
use ic_utils_thread::JoinOnDrop;
use ic_utils_thread::deallocator_thread::DeallocatorThread;
use ic_utils_thread::worker_thread::WorkerThread;
use ic_wasm_types::ModuleLoadingStatus;
use parking_lot::RwLockWriteGuard;
use prometheus::{Histogram, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec};
use prost::Message;
use std::cmp::min;
use std::convert::{From, TryFrom};
use std::fs::File;
use std::fs::OpenOptions;
use std::ops::Deref;
use std::os::unix::io::RawFd;
use std::os::unix::prelude::IntoRawFd;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::time::{Duration, Instant, SystemTime};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet, VecDeque},
    sync::Mutex,
};
use tempfile::tempfile;
use tokio::sync::watch;
use uuid::Uuid;

/// The number of threads that state manager starts to construct checkpoints.
/// It is exported as public for use in tests and benchmarks.
pub const NUMBER_OF_CHECKPOINT_THREADS: u32 = 16;

/// Critical error tracking mismatches between reused and recomputed chunk
/// hashes during manifest computation.
const CRITICAL_ERROR_REUSED_CHUNK_HASH: &str =
    "state_manager_manifest_reused_chunk_hash_error_count";

/// Critical error tracking unexpectedly corrupted chunks.
const CRITICAL_ERROR_STATE_SYNC_CORRUPTED_CHUNKS: &str = "state_sync_corrupted_chunks";

/// Critical error tracking that chunk ID space usage of any state sync chunk type is nearing the limit.
const CRITICAL_ERROR_CHUNK_ID_USAGE_NEARING_LIMITS: &str =
    "state_sync_chunk_id_usage_nearing_limits";

/// Critical error tracking broken soft invariants encountered upon checkpoint loading.
/// See note [Replicated State Invariants].
pub(crate) const CRITICAL_ERROR_CHECKPOINT_SOFT_INVARIANT_BROKEN: &str =
    "state_manager_checkpoint_soft_invariant_broken";

/// Critical error tracking ReplicatedState altering after checkpoint.
const CRITICAL_ERROR_REPLICATED_STATE_ALTERED_AFTER_CHECKPOINT: &str =
    "state_manager_replicated_state_altered_after_checkpoint";

/// Critical error tracking canister directories unexpectedly removed from tip by
/// `TipRequest::FilterTipCanisters`, which is only meant to be a safety net: every
/// canister directory removal should be covered by an explicit
/// `UnflushedCheckpointOp::DeleteCanister`.
pub(crate) const CRITICAL_ERROR_TIP_CANISTERS_FILTERED: &str =
    "state_manager_tip_canisters_filtered";

/// Critical error tracking snapshot directories unexpectedly removed from tip by
/// `TipRequest::FilterTipCanisters`, which is only meant to be a safety net: every
/// snapshot directory removal should be covered by an explicit
/// `UnflushedCheckpointOp::DeleteSnapshot`.
pub(crate) const CRITICAL_ERROR_TIP_SNAPSHOTS_FILTERED: &str =
    "state_manager_tip_snapshots_filtered";

/// Critical error tracking failures to persist a manifest into its checkpoint (see
/// `CheckpointLayout::manifest_file`), after which a restart has to recompute that manifest.
const CRITICAL_ERROR_CHECKPOINT_MANIFEST_NOT_PERSISTED: &str =
    "state_manager_checkpoint_manifest_not_persisted";

/// How long to keep archived and diverged states.
const ARCHIVED_DIVERGED_CHECKPOINT_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60); // 30 days

/// The maximum number of consecutive rounds for which the optimization of
/// skipping state cloning and computing certification metadata triggers
/// while catching up.
const MAX_CONSECUTIVE_ROUNDS_WITHOUT_STATE_CLONING_AND_HASHING: u64 = 10;

/// The maximum number of future heights starting at tip height
/// that the state manager optimistically asks consensus to certify
/// in advance while catching up.
const MAX_FUTURE_HEIGHTS_TO_CERTIFY: u64 = 20;

/// Write an overlay file this many rounds before each checkpoint.
pub const NUM_ROUNDS_BEFORE_CHECKPOINT_TO_WRITE_OVERLAY: u64 = 50;

/// Labels for manifest metrics
const LABEL_TYPE: &str = "type";
const LABEL_VALUE_HASHED: &str = "hashed";
const LABEL_VALUE_HASHED_AND_COMPARED: &str = "hashed_and_compared";
const LABEL_VALUE_REUSED: &str = "reused";

/// Labels for state sync metrics
const LABEL_FETCH: &str = "fetch";
const LABEL_HARDLINK_FILES: &str = "hardlink_files";
const LABEL_COPY_CHUNKS: &str = "copy_chunks";
const LABEL_PREALLOCATE: &str = "preallocate";
const LABEL_PREALLOCATE_DIRECTORIES: &str = "preallocate_directories";
const LABEL_PREALLOCATE_FILES: &str = "preallocate_files";
const LABEL_STATE_SYNC_MAKE_CHECKPOINT: &str = "state_sync_make_checkpoint";
const LABEL_LOAD_AND_VALIDATE_CHECKPOINT: &str = "load_and_validate_checkpoint";
const LABEL_LOAD_CHECKPOINT: &str = "load_checkpoint";
const LABEL_MARK_FILES_READONLY_AND_SYNC: &str = "mark_files_readonly_and_sync";
const LABEL_ON_SYNCED_CHECKPOINT: &str = "on_synced_checkpoint";
const LABEL_FETCH_META_MANIFEST_CHUNK: &str = "fetch_meta_manifest_chunk";
const LABEL_FETCH_MANIFEST_CHUNK: &str = "fetch_manifest_chunk";
const LABEL_FETCH_STATE_CHUNK: &str = "fetch_state_chunk";

/// Labels for slice validation metrics
const LABEL_VERIFY_SIG: &str = "verify";
const LABEL_CMP_HASH: &str = "compare";
const LABEL_VALUE_SUCCESS: &str = "success";
const LABEL_VALUE_FAILURE: &str = "failure";

#[derive(Clone)]
pub struct StateManagerMetrics {
    state_manager_error_count: IntCounterVec,
    checkpoint_op_duration: HistogramVec,
    api_call_duration: HistogramVec,
    last_diverged_state_timestamp: IntGauge,
    latest_certified_height: IntGauge,
    certification_duration: Histogram,
    max_resident_height: IntGauge,
    min_resident_height: IntGauge,
    last_computed_manifest_height: IntGauge,
    resident_state_count: IntGauge,
    checkpoints_on_disk_count: IntGauge,
    unfiltered_checkpoint_heights_count: IntGauge,
    state_sync_metrics: StateSyncMetrics,
    state_size: IntGauge,
    states_metadata_pbuf_size: IntGauge,
    hot_canisters_count: Histogram,
    checkpoint_metrics: CheckpointMetrics,
    manifest_metrics: ManifestMetrics,
    tip_handler_queue_length: IntGauge,
    decode_slice_status: IntCounterVec,
    height_update_time_seconds: Histogram,
    storage_metrics: StorageMetrics,
    merge_metrics: MergeMetrics,
    latest_hash_tree_size: IntGauge,
    latest_hash_tree_max_index: IntGauge,
    hash_tree_size: Histogram,
    hash_tree_reused_stubs: Histogram,
    hash_tree_parallel_built_children: Histogram,
    fast_forward_height: IntGauge,
    no_state_clone_count: IntCounter,
    skip_optimization_missing_cert_count: IntCounter,
    state_observation_blocked_duration: Histogram,
}

#[derive(Clone)]
pub struct ManifestMetrics {
    chunk_bytes: IntCounterVec,
    reused_chunk_hash_error_count: IntCounter,
    manifest_size: IntGauge,
    chunk_table_length: IntGauge,
    file_table_length: IntGauge,
    file_group_chunks: IntGauge,
    sub_manifest_chunks: IntGauge,
    chunk_id_usage_nearing_limits_critical: IntCounter,
    file_size_bytes: HistogramVec,
    new_file_sizes_bytes: HistogramVec,
    duplicated_chunks_num: IntGauge,
    duplicated_chunks_size_bytes: IntGauge,
}

#[derive(Clone)]
pub struct StateSyncMetrics {
    size: IntCounterVec,
    duration: HistogramVec,
    step_duration: HistogramVec,
    remaining: IntGauge,
    corrupted_chunks_critical: IntCounter,
    corrupted_chunks: IntCounterVec,
    add_chunk_duration: HistogramVec,
}

#[derive(Clone)]
pub struct CheckpointMetrics {
    make_checkpoint_step_duration: HistogramVec,
    load_checkpoint_step_duration: HistogramVec,
    load_canister_step_duration: HistogramVec,
    load_checkpoint_soft_invariant_broken: IntCounter,
    replicated_state_altered_after_checkpoint: IntCounter,
    tip_canisters_filtered: IntCounter,
    tip_snapshots_filtered: IntCounter,
    checkpoint_manifest_not_persisted: IntCounter,
    tip_handler_request_duration: HistogramVec,
    num_page_maps_by_load_status: IntGaugeVec,
    num_loaded_wasm_files_by_source: IntGaugeVec,
    log: ReplicaLogger,
}

impl CheckpointMetrics {
    pub fn new(metrics_registry: &MetricsRegistry, replica_logger: ReplicaLogger) -> Self {
        let make_checkpoint_step_duration = metrics_registry.histogram_vec(
            "state_manager_checkpoint_steps_duration_seconds",
            "Duration of make_checkpoint steps in seconds.",
            // 1ms, 2ms, 5ms, 10ms, 20ms, 50ms, …, 10s, 20s, 50s
            decimal_buckets(-3, 1),
            &["step"],
        );
        let load_checkpoint_step_duration = metrics_registry.histogram_vec(
            "state_manager_load_checkpoint_steps_duration_seconds",
            "Duration of load_checkpoint steps in seconds.",
            // 1ms, 2ms, 5ms, 10ms, 20ms, 50ms, …, 10s, 20s, 50s
            decimal_buckets(-3, 1),
            &["step"],
        );

        let load_canister_step_duration = metrics_registry.histogram_vec(
            "state_manager_load_canister_steps_duration_seconds",
            "Duration of load_canister_state steps in seconds.",
            // 1ms, 2ms, 5ms, 10ms, 20ms, 50ms, …, 10s, 20s, 50s
            decimal_buckets(-3, 1),
            &["step"],
        );

        let load_checkpoint_soft_invariant_broken =
            metrics_registry.error_counter(CRITICAL_ERROR_CHECKPOINT_SOFT_INVARIANT_BROKEN);

        let replicated_state_altered_after_checkpoint = metrics_registry
            .error_counter(CRITICAL_ERROR_REPLICATED_STATE_ALTERED_AFTER_CHECKPOINT);

        let tip_canisters_filtered =
            metrics_registry.error_counter(CRITICAL_ERROR_TIP_CANISTERS_FILTERED);

        let tip_snapshots_filtered =
            metrics_registry.error_counter(CRITICAL_ERROR_TIP_SNAPSHOTS_FILTERED);

        let checkpoint_manifest_not_persisted =
            metrics_registry.error_counter(CRITICAL_ERROR_CHECKPOINT_MANIFEST_NOT_PERSISTED);

        let tip_handler_request_duration = metrics_registry.histogram_vec(
            "state_manager_tip_handler_request_duration_seconds",
            "Duration to execute requests to Tip handling thread in seconds.",
            // 1ms, 2ms, 5ms, 10ms, 20ms, 50ms, …, 10s, 20s, 50s
            decimal_buckets(-3, 1),
            &["request"],
        );

        let num_page_maps_by_load_status = metrics_registry.int_gauge_vec(
            "state_manager_num_page_maps_by_load_status",
            "How many PageMaps are loaded or not at the end of checkpoint interval.",
            &["status"],
        );

        let num_loaded_wasm_files_by_source = metrics_registry.int_gauge_vec(
            "state_manager_num_loaded_wasm_files_by_source",
            "How many WasmFiles of canisters or snapshots are loaded at the end of checkpoint interval.",
            &["source"],
        );
        Self {
            make_checkpoint_step_duration,
            load_checkpoint_step_duration,
            load_canister_step_duration,
            load_checkpoint_soft_invariant_broken,
            replicated_state_altered_after_checkpoint,
            tip_canisters_filtered,
            tip_snapshots_filtered,
            checkpoint_manifest_not_persisted,
            tip_handler_request_duration,
            num_page_maps_by_load_status,
            num_loaded_wasm_files_by_source,
            log: replica_logger,
        }
    }
}

#[derive(Clone)]
pub struct MergeMetrics {
    disk_size_bytes: IntGauge,
    memory_size_bytes: IntGauge,
    estimated_storage_savings_bytes: Histogram,
    num_page_maps_merged: HistogramVec,
}

impl MergeMetrics {
    pub fn new(metrics_registry: &MetricsRegistry) -> Self {
        let disk_size_bytes = metrics_registry.int_gauge(
            "state_manager_merge_disk_size_bytes",
            "Number of bytes of on disk for all PageMaps, measured before merging.",
        );

        let memory_size_bytes = metrics_registry.int_gauge(
            "state_manager_merge_memory_size_bytes",
            "Number of bytes of memory for all PageMaps, not counting duplicate data in overlays, measured before merging.",
        );

        let estimated_storage_savings_bytes = metrics_registry.histogram(
            "state_manager_merge_estimated_storage_savings_bytes",
            "Estimated number of bytes saved in disk space across all PageMaps for a merge, estimated by the merge strategy.",
            // 10MB, 20MB, 50MB, 100MB, 200MB, 500MB, …, 100GB, 200GB, 500GB
            decimal_buckets(7, 11),
        );

        let num_page_maps_merged = metrics_registry.histogram_vec(
            "state_manager_num_page_maps_merged",
            "Number of PapeMaps merged separated by which part of the merge strategy triggered the merge.",
            // 1, 2, 5, 10, 20, 50, …, 10k, 20k, 50k
            decimal_buckets(0, 4),
            &["reason"],
        );

        Self {
            disk_size_bytes,
            memory_size_bytes,
            estimated_storage_savings_bytes,
            num_page_maps_merged,
        }
    }
}

// Note [Metrics preallocation]
// ============================
//
// If vectorized metrics are used for events that happen rarely (like state
// sync), it becomes a challenge to visualize them.  As Prometheus doesn't know
// which label values are going to be used in advance, the values are simply
// missing until they are set for the first time.  This leads to
// rate(metric[period]) returning 0 because the value switched from NONE to,
// say, 1, not from 0 to 1.  So only the next update of the metric will result
// in a meaningful rate, which in the case of state sync might never appear.
//
// In order to solve this, we "preallocate" metrics with values of labels we
// expect to see. This makes initial vectorized metric values equal to 0, so the
// very first metric update should be visible to Prometheus.

impl StateManagerMetrics {
    pub fn new(metrics_registry: &MetricsRegistry, log: ReplicaLogger) -> Self {
        let checkpoint_op_duration = metrics_registry.histogram_vec(
            "state_manager_checkpoint_op_duration_seconds",
            "Duration of checkpoint operations in seconds.",
            // 1ms, 2ms, 5ms, 10ms, 20ms, 50ms, …, 10s, 20s, 50s
            decimal_buckets(-3, 1),
            &["op"],
        );

        for op in &["compute_manifest", "create"] {
            checkpoint_op_duration.with_label_values(&[*op]);
        }

        let api_call_duration = metrics_registry.histogram_vec(
            "state_manager_api_call_duration_seconds",
            "Duration of a StateManager API call in seconds.",
            // 1ms, 2ms, 5ms, 10ms, 20ms, 50ms, …, 10s, 20s, 50s
            decimal_buckets(-3, 1),
            &["op"],
        );

        let state_manager_error_count = metrics_registry.int_counter_vec(
            "state_manager_error_count",
            "Total number of errors encountered in the state manager.",
            &["source"],
        );

        let last_diverged_state_timestamp = metrics_registry.int_gauge(
            "state_manager_last_diverged_state_timestamp_seconds",
            "The (UTC) timestamp of the last diverged state report.",
        );

        let latest_certified_height = metrics_registry.int_gauge(
            "state_manager_latest_certified_height",
            "Height of the latest certified state.",
        );

        let certification_latency = metrics_registry.histogram(
            "state_manager_certification_latency_seconds",
            "Wall time taken to deliver a certification, in seconds.",
            // 1ms, 2ms, 5ms, 10ms, 20ms, 50ms, …, 10s, 20s, 50s
            decimal_buckets(-3, 2),
        );

        let min_resident_height = metrics_registry.int_gauge(
            "state_manager_min_resident_height",
            "Height of the oldest state resident in memory.",
        );

        let max_resident_height = metrics_registry.int_gauge(
            "state_manager_max_resident_height",
            "Height of the latest state resident in memory.",
        );

        let resident_state_count = metrics_registry.int_gauge(
            "state_manager_resident_state_count",
            "Total count of states loaded to memory by the state manager.",
        );

        let checkpoints_on_disk_count = metrics_registry.int_gauge(
            "state_manager_checkpoints_on_disk_count",
            "Number of verified checkpoints on disk, independent of if they are loaded or not.",
        );

        let unfiltered_checkpoint_heights_count = metrics_registry.int_gauge(
            "state_manager_unfiltered_checkpoint_heights_count",
            "Number of unfiltered checkpoints on disk, independent of if they are verified or not.",
        );

        let last_computed_manifest_height = metrics_registry.int_gauge(
            "state_manager_last_computed_manifest_height",
            "Height of the last checkpoint we computed manifest for.",
        );

        let state_size = metrics_registry.int_gauge(
            "state_manager_state_size_bytes",
            "Total size of the state on disk in bytes.",
        );

        let states_metadata_pbuf_size = metrics_registry.int_gauge(
            "state_manager_states_metadata_pbuf_size_bytes",
            "Size of states_metadata.pbuf in bytes.",
        );

        let hot_canisters_count = metrics_registry.histogram(
            "state_manager_hot_canisters_count",
            "Number of canisters in the hot pool before repartitioning.",
            // 0, 1, 2, 5, 10, …, 500_000, 1_000_000
            decimal_buckets_with_zero(0, 5),
        );

        let tip_handler_queue_length = metrics_registry.int_gauge(
            "state_manager_tip_handler_queue_length",
            "Length of TipChannel queue.",
        );

        let decode_slice_status = metrics_registry.int_counter_vec(
            "state_manager_decode_slice",
            "Statuses of slice decoding.",
            &["op", "status"],
        );

        // Initialize all `decode_slice_status` counters with zero, so they are all
        // exported from process start (`IntCounterVec` is really a map).
        for op in &[LABEL_VERIFY_SIG, LABEL_CMP_HASH] {
            for status in &[LABEL_VALUE_SUCCESS, LABEL_VALUE_FAILURE] {
                decode_slice_status.with_label_values(&[op, status]);
            }
        }
        let height_update_time_seconds = metrics_registry.histogram(
            "state_manager_height_update_time_seconds",
            "Time between invocations of commit_and_certify that update height.",
            // 1s, 2s, 5s, 10s, …, 100s, 200s, 500s
            decimal_buckets(0, 2),
        );

        let latest_hash_tree_size = metrics_registry.int_gauge(
            "state_manager_latest_hash_tree_size",
            "Number of digests in the latest hash tree.",
        );

        let latest_hash_tree_max_index = metrics_registry.int_gauge(
            "state_manager_latest_hash_tree_max_index",
            "Largest index in the latest hash tree.",
        );

        let hash_tree_size = metrics_registry.histogram(
            "state_manager_hash_tree_size",
            "Number of digests in the hash tree.",
            // 1, 2, 5, …, 1M, 2M, 5M
            decimal_buckets(0, 6),
        );

        let hash_tree_reused_stubs = metrics_registry.histogram(
            "state_manager_hash_tree_reused_stubs",
            "Number of digests (stubs) reused from the previous hash tree.",
            // 1, 2, 5, …, 1M, 2M, 5M
            decimal_buckets(0, 6),
        );

        let hash_tree_parallel_built_children = metrics_registry.histogram(
            "state_manager_hash_tree_parallel_built_children",
            "Number of children built in parallel during the construction of the hash tree.",
            // 1, 2, 5, …, 1M, 2M, 5M
            decimal_buckets(0, 6),
        );

        let fast_forward_height = metrics_registry.int_gauge(
            "state_manager_fast_forward_height",
            "Height below which states do not need to be cloned and hashed.",
        );

        let no_state_clone_count = metrics_registry.int_counter(
            "state_manager_no_state_clone_count",
            "Number of heights whose states were not cloned and not stored by this node.",
        );

        let skip_optimization_missing_cert_count = metrics_registry.int_counter(
            "state_manager_skip_optimization_missing_cert_count",
            "How often we could have skipped state cloning but did not because no certification was available.",
        );

        let metrics_observation_blocked_duration = metrics_registry.histogram(
            "state_manager_observe_metrics_blocked_duration_seconds",
            "Duration spent blocked on the critical path handing off a `ReplicatedStateMetrics::observe` invocation to the background metrics thread, in seconds. Zero when enqueued immediately.",
            decimal_buckets_with_zero(-3, 0),
        );

        Self {
            state_manager_error_count,
            checkpoint_op_duration,
            api_call_duration,
            last_diverged_state_timestamp,
            latest_certified_height,
            certification_duration: certification_latency,
            max_resident_height,
            min_resident_height,
            last_computed_manifest_height,
            resident_state_count,
            checkpoints_on_disk_count,
            unfiltered_checkpoint_heights_count,
            state_sync_metrics: StateSyncMetrics::new(metrics_registry),
            state_size,
            states_metadata_pbuf_size,
            hot_canisters_count,
            checkpoint_metrics: CheckpointMetrics::new(metrics_registry, log),
            manifest_metrics: ManifestMetrics::new(metrics_registry),
            tip_handler_queue_length,
            decode_slice_status,
            height_update_time_seconds,
            storage_metrics: StorageMetrics::new(metrics_registry),
            merge_metrics: MergeMetrics::new(metrics_registry),
            latest_hash_tree_size,
            latest_hash_tree_max_index,
            hash_tree_size,
            hash_tree_reused_stubs,
            hash_tree_parallel_built_children,
            fast_forward_height,
            no_state_clone_count,
            skip_optimization_missing_cert_count,
            state_observation_blocked_duration: metrics_observation_blocked_duration,
        }
    }

    /// Records a decode slice status for `label`.
    fn observe_decode_slice(&self, operation: &str, success: bool) {
        let status = if success {
            LABEL_VALUE_SUCCESS
        } else {
            LABEL_VALUE_FAILURE
        };
        self.decode_slice_status
            .with_label_values(&[operation, status])
            .inc();
    }

    /// Records a decode slice status for a signature verification.
    fn observe_decode_slice_signature_verification(&self, success: bool) {
        self.observe_decode_slice(LABEL_VERIFY_SIG, success);
    }

    /// Records a decode slice status for a comparison of a tree's root
    /// hash and the hash in the corresponding certification.
    fn observe_decode_slice_hash_comparison(&self, success: bool) {
        self.observe_decode_slice(LABEL_CMP_HASH, success);
    }
}

impl ManifestMetrics {
    pub fn new(metrics_registry: &MetricsRegistry) -> Self {
        let chunk_bytes = metrics_registry.int_counter_vec(
            "state_manager_manifest_chunk_bytes",
            "Size of chunks in manifest by hash type ('reused', 'hashed', 'hashed_and_compared') during all manifest computations in bytes.",
            &[LABEL_TYPE],
        );

        for tp in &[
            LABEL_VALUE_REUSED,
            LABEL_VALUE_HASHED,
            LABEL_VALUE_HASHED_AND_COMPARED,
        ] {
            chunk_bytes.with_label_values(&[*tp]);
        }

        let manifest_size = metrics_registry.int_gauge(
            "state_manager_manifest_state_size_bytes",
            "Size of the encoded manifest in bytes.",
        );

        let chunk_table_length = metrics_registry.int_gauge(
            "state_manager_manifest_chunk_table_length",
            "Number of chunks in the manifest chunk table.",
        );

        let file_table_length = metrics_registry.int_gauge(
            "state_manager_manifest_file_table_length",
            "Number of files in the manifest file table.",
        );

        let file_group_chunks = metrics_registry.int_gauge(
            "state_manager_file_group_chunks",
            "Number of virtual chunks containing the grouped small files.",
        );

        let sub_manifest_chunks = metrics_registry.int_gauge(
            "state_manager_sub_manifest_chunks",
            "Number of chunks of the manifest after it is encoded and split into sub-manifests.",
        );

        let file_size_bytes = metrics_registry.histogram_vec(
            "state_manager_file_size_bytes",
            "File sizes in bytes by file type (canister.pbuf, overlay, queues.pbuf, snapshot.pbuf, software.wasm).",
            // 1KiB, 2KiB, 4KiB, 8KiB(current limit for grouping), 16KiB, …,
            // 1MiB(state manager chunk size), 2MiB, …, 1GiB
            exponential_buckets(1024.0, 2.0, 21),
            &["file_type"],
        );

        let new_file_sizes_bytes = metrics_registry.histogram_vec(
            "state_manager_new_file_sizes_bytes",
            "File sizes in bytes for files that are new since the previous manifest, by file type.",
            // 1KiB, 2KiB, 4KiB, 8KiB(current limit for grouping), 16KiB, …,
            // 1MiB(state manager chunk size), 2MiB, …, 1GiB
            exponential_buckets(1024.0, 2.0, 21),
            &["file_type"],
        );

        // Note [Metrics preallocation]
        for file_type in crate::manifest::FILE_TYPES_TO_OBSERVE_SIZE
            .iter()
            .chain(std::iter::once(&"other"))
        {
            file_size_bytes.with_label_values(&[*file_type]);
            new_file_sizes_bytes.with_label_values(&[*file_type]);
        }

        let duplicated_chunks_num = metrics_registry.int_gauge(
            "state_manager_duplicated_chunks_num",
            "Number of all duplicated chunks in the manifest.",
        );

        let duplicated_chunks_size_bytes = metrics_registry.int_gauge(
            "state_manager_duplicated_chunks_size_bytes",
            "Size of all duplicated chunks in bytes in the manifest.",
        );

        Self {
            // Number of bytes that are either reused, hashed, or hashed and compared during the
            // manifest computation
            chunk_bytes,
            // Count of the chunks which have a mismatch between the recomputed hash and the reused
            // one.
            reused_chunk_hash_error_count: metrics_registry
                .error_counter(CRITICAL_ERROR_REUSED_CHUNK_HASH),
            manifest_size,
            chunk_table_length,
            file_table_length,
            file_group_chunks,
            sub_manifest_chunks,
            chunk_id_usage_nearing_limits_critical: metrics_registry
                .error_counter(CRITICAL_ERROR_CHUNK_ID_USAGE_NEARING_LIMITS),
            file_size_bytes,
            new_file_sizes_bytes,
            duplicated_chunks_num,
            duplicated_chunks_size_bytes,
        }
    }
}

impl StateSyncMetrics {
    pub fn new(metrics_registry: &MetricsRegistry) -> Self {
        let size = metrics_registry.int_counter_vec(
            "state_sync_size_bytes_total",
            "Size of chunks synchronized by different operations ('fetch', 'hardlink_files', 'copy_chunks', 'preallocate') during all the state sync in bytes.",
            &["op"],
        );

        // Note [Metrics preallocation]
        for op in &[
            LABEL_FETCH,
            LABEL_HARDLINK_FILES,
            LABEL_COPY_CHUNKS,
            LABEL_PREALLOCATE,
        ] {
            size.with_label_values(&[*op]);
        }

        let remaining = metrics_registry.int_gauge(
            "state_sync_remaining_chunks",
            "Number of chunks not synchronized yet of all active state syncs",
        );

        let duration = metrics_registry.histogram_vec(
            "state_sync_duration_seconds",
            "Duration of state sync in seconds indexed by status ('ok', 'already_exists', 'unrecoverable', 'io_err', 'aborted', 'aborted_blank').",
            // 1s, 2s, 5s, 10s, 20s, 50s, …, 1000s, 2000s, 5000s
            decimal_buckets(0, 3),
            &["status"],
        );

        // Note [Metrics preallocation]
        for status in &[
            "ok",
            "already_exists",
            "unrecoverable",
            "io_err",
            "aborted",
            "aborted_blank",
        ] {
            duration.with_label_values(&[*status]);
        }

        let step_duration = metrics_registry.histogram_vec(
            "state_sync_step_duration_seconds",
            "Duration of state sync sub-steps in seconds indexed by step ('hardlink_files', 'copy_chunks', 'fetch', 'state_sync_make_checkpoint', 'preallocate_directories', 'preallocate_files', 'load_and_validate_checkpoint', 'on_synced_checkpoint')",
            // 0.1s, 0.2s, 0.5s, 1s, 2s, 5s, …, 1000s, 2000s, 5000s
            decimal_buckets(-1, 3),
            &["step"],
        );

        // Note [Metrics preallocation]
        for step in &[
            LABEL_HARDLINK_FILES,
            LABEL_COPY_CHUNKS,
            LABEL_FETCH,
            LABEL_STATE_SYNC_MAKE_CHECKPOINT,
            LABEL_PREALLOCATE_DIRECTORIES,
            LABEL_PREALLOCATE_FILES,
            LABEL_LOAD_AND_VALIDATE_CHECKPOINT,
            LABEL_LOAD_CHECKPOINT,
            LABEL_MARK_FILES_READONLY_AND_SYNC,
            LABEL_ON_SYNCED_CHECKPOINT,
        ] {
            step_duration.with_label_values(&[*step]);
        }

        let corrupted_chunks_critical =
            metrics_registry.error_counter(CRITICAL_ERROR_STATE_SYNC_CORRUPTED_CHUNKS);

        let corrupted_chunks = metrics_registry.int_counter_vec(
            "state_sync_corrupted_chunks",
            "Number of chunks not copied/applied during state sync due to hash mismatch by source ('hardlink_files', 'copy_chunks', 'fetch_meta_manifest_chunk', 'fetch_manifest_chunk', 'fetch_state_chunk')",
            &["source"],
        );

        // Note [Metrics preallocation]
        for source in &[
            LABEL_HARDLINK_FILES,
            LABEL_COPY_CHUNKS,
            LABEL_FETCH_META_MANIFEST_CHUNK,
            LABEL_FETCH_MANIFEST_CHUNK,
            LABEL_FETCH_STATE_CHUNK,
        ] {
            corrupted_chunks.with_label_values(&[*source]);
        }

        let add_chunk_duration = metrics_registry.histogram_vec(
            "state_sync_add_chunk_duration_seconds",
            "Duration of add_chunk calls indexed by state before, state after, and success status.",
            // 0.1ms, 0.2ms, 0.5ms, 1ms, 2ms, 5ms, …, 100s, 200s, 500s
            decimal_buckets(-4, 2),
            &["state_before", "state_after", "status"],
        );

        // Preallocate important state transitions
        let transitions_to_preallocate = &[
            // Successful transitions
            ("blank", "prep", "ok"),
            ("prep", "loading", "ok"),
            ("loading", "complete", "ok"),
            ("prep", "complete", "ok"),
            ("prep", "prep", "ok"),
            ("loading", "loading", "ok"),
            ("blank", "blank", "err"),
            ("prep", "prep", "err"),
            ("loading", "loading", "err"),
        ];

        for (state_before, state_after, success) in transitions_to_preallocate {
            add_chunk_duration.with_label_values(&[state_before, state_after, success]);
        }

        Self {
            size,
            duration,
            step_duration,
            remaining,
            corrupted_chunks_critical,
            corrupted_chunks,
            add_chunk_duration,
        }
    }
}

type StatesMetadata = BTreeMap<Height, StateMetadata>;

type CertificationsMetadata = BTreeMap<Height, CertificationMetadata>;
type Certifications = BTreeMap<Height, Certification>;

/// This struct bundles the root hash, manifest and meta-manifest.
#[derive(Clone, Debug)]
pub(crate) struct BundledManifest {
    root_hash: CryptoHashOfState,
    manifest: Manifest,
    meta_manifest: Arc<MetaManifest>,
}

#[derive(Clone, Debug, Default)]
struct StateMetadata {
    /// We don't persist the checkpoint layout because we re-create it every
    /// time we discover a checkpoint on disk.
    checkpoint_layout: Option<CheckpointLayout<ReadOnly>>,
    /// Manifest and root hash are computed asynchronously, so the bundle is set to
    /// None before the values are computed.
    bundled_manifest: Option<BundledManifest>,
    /// The field is set as `None` until we serve a state sync for the first time.
    state_sync_file_group: Option<Arc<FileGroupChunks>>,
}

impl StateMetadata {
    pub fn root_hash(&self) -> Option<&CryptoHashOfState> {
        self.bundled_manifest
            .as_ref()
            .map(|bundled_manifest| &bundled_manifest.root_hash)
    }
    pub fn manifest(&self) -> Option<&Manifest> {
        self.bundled_manifest
            .as_ref()
            .map(|bundled_manifest| &bundled_manifest.manifest)
    }

    pub fn meta_manifest(&self) -> Option<Arc<MetaManifest>> {
        self.bundled_manifest
            .as_ref()
            .map(|bundled_manifest| bundled_manifest.meta_manifest.clone())
    }
}

impl From<&StateMetadata> for pb::StateMetadata {
    fn from(metadata: &StateMetadata) -> Self {
        Self {
            manifest: metadata.manifest().map(|m| m.clone().into()),
        }
    }
}

impl TryFrom<pb::StateMetadata> for StateMetadata {
    type Error = ProxyDecodeError;

    fn try_from(proto: pb::StateMetadata) -> Result<Self, ProxyDecodeError> {
        match proto.manifest {
            None => Ok(Default::default()),
            Some(manifest) => {
                let manifest = Manifest::try_from(manifest)?;
                let bundled_manifest = compute_bundled_manifest(manifest);

                Ok(Self {
                    checkpoint_layout: None,
                    bundled_manifest: Some(bundled_manifest),
                    state_sync_file_group: None,
                })
            }
        }
    }
}

/// This type holds per-height metadata related to certification.
#[derive(Debug)]
struct CertificationMetadata {
    /// Fully materialized hash tree built from the part of the state that is
    /// certified every round and wall time when the tree was built.
    /// Dropped as soon as a higher state is certified.
    hash_tree: Option<(Arc<HashTree>, Instant)>,
    /// Root hash of the tree above. It's stored even if the hash tree is
    /// dropped.
    certified_state_hash: CryptoHash,
    /// Witness for the state height. It's stored even if the hash tree is
    /// dropped.
    height_witness: Witness,
    /// Certification of the root hash delivered by consensus via
    /// `deliver_state_certification()`.
    certification: Option<Certification>,
}

fn crypto_hash_of_partial_state(d: &Digest) -> CryptoHashOfPartialState {
    CryptoHashOfPartialState::from(CryptoHash(d.0.to_vec()))
}

#[derive(Clone)]
pub struct Snapshot {
    pub height: Height,
    pub state: Arc<ReplicatedState>,
}

/// StateSyncRefs keeps track of the ongoing and aborted state syncs.
#[derive(Clone)]
pub struct StateSyncRefs {
    /// IncompleteState adds the corresponding height to StateSyncRefs when
    /// it's constructed and removes the height from active syncs when it's
    /// dropped.
    /// The priority function for state sync artifacts uses this information on
    /// to prioritize state fetches.
    active: Arc<parking_lot::RwLock<Option<(Height, CryptoHashOfState)>>>,
    /// A cache of chunks from a previously aborted IncompleteState. State syncs
    /// can take chunks from the cache instead of fetching them from other nodes
    /// when possible.
    cache: Arc<parking_lot::RwLock<StateSyncCache>>,
}

impl StateSyncRefs {
    fn new(log: ReplicaLogger) -> Self {
        Self {
            active: Arc::new(parking_lot::RwLock::new(None)),
            cache: Arc::new(parking_lot::RwLock::new(StateSyncCache::new(log))),
        }
    }
}

/// SharedState is mutable state that can be accessed from multiple threads.
struct SharedState {
    /// Certifications metadata kept for all states
    certifications_metadata: CertificationsMetadata,
    /// Certifications delivered optimistically to optimize state hashing.
    certifications: Certifications,
    /// Metadata for each checkpoint
    states_metadata: StatesMetadata,
    /// A list of states present in the memory.  This list is guaranteed to not be
    /// empty as it should always contain the state at height=0.
    snapshots: VecDeque<Snapshot>,
    /// The last checkpoint that was advertised.
    last_advertised: Height,
    /// The state we are are trying to fetch.
    fetch_state: Option<(Height, CryptoHashOfState, Height)>,
    /// State representing the on disk mutable state and its height
    tip_height: Height,
    tip: Option<ReplicatedState>,
}

impl SharedState {
    fn disable_state_fetch_below(&mut self, height: Height) {
        if let Some((sync_height, _hash, _cup_interval_length)) = &self.fetch_state
            && *sync_height <= height
        {
            self.fetch_state = None
        }
    }
}

/// The number of archived and diverged states to keep before we start deleting the old ones.
const MAX_ARCHIVED_DIVERGED_CHECKPOINTS_TO_KEEP: usize = 1;

/// The number of diverged state markers to keep.
const MAX_DIVERGED_STATE_MARKERS_TO_KEEP: usize = 100;

/// The number of extra checkpoints to keep for state sync.
const EXTRA_CHECKPOINTS_TO_KEEP: usize = 0;

pub struct StateManagerImpl {
    log: ReplicaLogger,
    metrics: StateManagerMetrics,
    /// Runs expensive `ReplicatedStateMetrics::observe()` and
    /// `ReplicatedStateInvariants::check()` calls in the background, so that
    /// `commit_and_certify` does not have to do it on the critical path.
    replicated_state_metrics_thread: ReplicatedStateMetricsThread,
    state_layout: StateLayout,
    /// The main metadata. Different threads will need to access this field.
    ///
    /// To avoid the risk of deadlocks, this lock should be held as short a time
    /// as possible.
    states: Arc<parking_lot::RwLock<SharedState>>,
    verifier: Arc<dyn Verifier>,
    own_subnet_id: SubnetId,
    own_subnet_type: SubnetType,
    deallocator_thread: DeallocatorThread,
    /// Cached latest state height.  We cache it separately because it's
    /// requested quite often and this causes high contention on the lock.
    latest_state_height: Arc<AtomicU64>,
    latest_certified_height: Arc<AtomicU64>,
    fast_forward_height: AtomicU64,
    persist_metadata_guard: Arc<Mutex<()>>,
    /// Whether published manifests are also persisted into their checkpoints (see
    /// `Config::persist_manifests_into_checkpoints`).
    persist_manifests_into_checkpoints: bool,
    /// Queue of checkpoint work, processed sequentially by the tip thread.
    ///
    /// `ComputeManifest` requests (only) are forwarded by the tip thread to a
    /// dedicated manifest thread, to be processed concurrently with validation. The
    /// tip thread then publishes the result via a paired `WaitForManifest` request.
    tip_channel: Sender<TipRequest>,
    _tip_thread_handle: JoinOnDrop<()>,
    hash_channel: Sender<HashRequest>,
    _hash_thread_handle: JoinOnDrop<()>,
    fd_factory: Arc<dyn PageAllocatorFileDescriptor>,
    malicious_flags: MaliciousFlags,
    latest_height_update_time: Arc<Mutex<Instant>>,
    /// The height at which this StateManager was started. Set once during initialization and never modified.
    started_height: Height,
    max_certified_height_tx: Arc<watch::Sender<Height>>,
}

#[cfg(debug_assertions)]
impl Drop for StateManagerImpl {
    fn drop(&mut self) {
        // Make sure the tip thread didn't panic. Otherwise we may be blind to it in tests.
        // If the tip thread panics after the latest communication with tip_channel the test returns
        // success.
        self.flush_all();
    }
}

fn load_checkpoint(
    state_layout: &StateLayout,
    height: Height,
    metrics: &StateManagerMetrics,
    own_subnet_type: SubnetType,
    fd_factory: Arc<dyn PageAllocatorFileDescriptor>,
) -> Result<(ReplicatedState, CheckpointLayout<ReadOnly>), CheckpointError> {
    let mut thread_pool = scoped_threadpool::Pool::new(NUMBER_OF_CHECKPOINT_THREADS);

    let cp_layout = state_layout.checkpoint_verified(height)?;
    let _timer = metrics
        .checkpoint_op_duration
        .with_label_values(&["recover"])
        .start_timer();
    let state = checkpoint::load_checkpoint(
        &cp_layout,
        own_subnet_type,
        &metrics.checkpoint_metrics,
        Some(&mut thread_pool),
        Arc::clone(&fd_factory),
    )?;
    Ok((state, cp_layout))
}

#[cfg(debug_assertions)]
fn check_certifications_metadata_snapshots_and_states_metadata_are_consistent(
    states: &SharedState,
) {
    let certification_heights = states
        .certifications_metadata
        .keys()
        .copied()
        .collect::<Vec<_>>();
    let snapshot_heights = states
        .snapshots
        .iter()
        .map(|s| s.height)
        .filter(|h| h.get() != 0)
        .collect::<Vec<_>>();
    debug_assert_eq!(certification_heights, snapshot_heights);
}

fn initialize_tip(
    log: &ReplicaLogger,
    tip_channel: &Sender<TipRequest>,
    snapshot: &Snapshot,
    checkpoint_layout: CheckpointLayout<ReadOnly>,
) -> ReplicatedState {
    debug_assert_eq!(snapshot.height, checkpoint_layout.height());

    info!(log, "Recovering checkpoint @{} as tip", snapshot.height);

    // Since we initialize tip from checkpoint states, we expect a clean sandbox slate
    #[cfg(debug_assertions)]
    for canister in snapshot.state.canisters_iter() {
        use ic_replicated_state::canister_state::execution_state::SandboxMemory;
        if let Some(canister_state) = &canister.execution_state {
            if let SandboxMemory::Synced(_) =
                *canister_state.wasm_memory.sandbox_memory.lock().unwrap()
            {
                panic!(
                    "Unexpected sandbox state for canister {}",
                    canister.canister_id()
                );
            }
            if let SandboxMemory::Synced(_) =
                *canister_state.stable_memory.sandbox_memory.lock().unwrap()
            {
                panic!(
                    "Unexpected sandbox state for canister {}",
                    canister.canister_id()
                );
            }
        }
    }

    tip_channel
        .send(TipRequest::ResetTipAndMerge {
            checkpoint_layout,
            pagemaptypes: PageMapType::list_all(&snapshot.state),
        })
        .unwrap();
    ReplicatedState::clone(&snapshot.state)
}

/// Return duration since path creation (or modification, if no creation)
/// Return zero duration and log a warning on failure.
fn path_age(log: &ReplicaLogger, path: &Path) -> Duration {
    let now = SystemTime::now();
    match path.metadata().and_then(|m| m.modified()) {
        Ok(mtime) => {
            if let Ok(duration) = now.duration_since(mtime) {
                duration
            } else {
                // Only happens when created in the future. Return 0 is OK
                Duration::from_secs(0)
            }
        }
        Err(err) => {
            warn!(
                log,
                "Could not determine age for the path {}; error: {:?}",
                path.display(),
                err
            );
            Duration::from_secs(0)
        }
    }
}

/// Deletes obsolete diverged states and state backups, keeping at most
/// MAX_ARCHIVED_DIVERGED_CHECKPOINTS_TO_KEEP archived checkpoints and backups no older than
/// ARCHIVED_DIVERGED_CHECKPOINT_MAX_AGE. The same for diverged checkpoints.
/// On top of that we keep maximum MAX_DIVERGED_STATE_MARKERS_TO_KEEP of diverged markers
/// no older then ARCHIVED_DIVERGED_CHECKPOINT_MAX_AGE
fn cleanup_diverged_states(log: &ReplicaLogger, layout: &StateLayout) {
    let last_checkpoint: Height = match layout.verified_checkpoint_heights() {
        Err(err) => {
            fatal!(log, "Failed to get list of checkpoints: {}", err);
        }
        Ok(v) => v
            .last()
            .copied()
            .unwrap_or(StateManagerImpl::INITIAL_STATE_HEIGHT),
    };
    if let Ok(diverged_heights) = layout.diverged_checkpoint_heights() {
        let to_remove = diverged_heights
            .len()
            .saturating_sub(MAX_ARCHIVED_DIVERGED_CHECKPOINTS_TO_KEEP);
        for (i, h) in diverged_heights.iter().enumerate() {
            if i < to_remove
                || (last_checkpoint > *h
                    && path_age(log, &layout.diverged_checkpoint_path(*h))
                        > ARCHIVED_DIVERGED_CHECKPOINT_MAX_AGE)
            {
                match layout.remove_diverged_checkpoint(*h) {
                    Ok(()) => info!(log, "Successfully removed diverged state {}", *h),
                    Err(err) => info!(log, "{}", err),
                }
            }
        }
    }
    if let Ok(backup_heights) = layout.backup_heights() {
        let to_remove = backup_heights
            .len()
            .saturating_sub(MAX_ARCHIVED_DIVERGED_CHECKPOINTS_TO_KEEP);
        for (i, h) in backup_heights.iter().enumerate() {
            if i < to_remove
                || (last_checkpoint > *h
                    && path_age(log, &layout.backup_checkpoint_path(*h))
                        > ARCHIVED_DIVERGED_CHECKPOINT_MAX_AGE)
            {
                match layout.remove_backup(*h) {
                    Ok(()) => info!(log, "Successfully removed backup {}", *h),
                    Err(err) => info!(log, "Failed to remove backup {}", err),
                }
            }
        }
    }
    if let Ok(state_heights) = layout.diverged_state_heights() {
        let to_remove = state_heights
            .len()
            .saturating_sub(MAX_DIVERGED_STATE_MARKERS_TO_KEEP);
        for (i, h) in state_heights.iter().enumerate() {
            if i < to_remove
                || path_age(log, &layout.diverged_state_marker_path(*h))
                    > ARCHIVED_DIVERGED_CHECKPOINT_MAX_AGE
            {
                match layout.remove_diverged_state_marker(*h) {
                    Ok(()) => info!(log, "Successfully removed diverged state marker {}", h),
                    Err(err) => info!(log, "{}", err),
                }
            }
        }
    }
}

fn report_last_diverged_state(
    log: &ReplicaLogger,
    metrics: &StateManagerMetrics,
    state_layout: &StateLayout,
) {
    let mut diverged_paths = std::vec::Vec::new();
    let mut last_time = SystemTime::UNIX_EPOCH;
    match state_layout.diverged_checkpoint_heights() {
        Err(e) => warn!(log, "failed to enumerate diverged checkpoints: {}", e),
        Ok(heights) => {
            for h in heights {
                diverged_paths.push(state_layout.diverged_checkpoint_path(h));
            }
        }
    }
    match state_layout.diverged_state_heights() {
        Err(e) => warn!(log, "failed to enumerate diverged states: {}", e),
        Ok(heights) => {
            for h in heights {
                diverged_paths.push(state_layout.diverged_state_marker_path(h));
            }
        }
    }
    for p in diverged_paths {
        match p.metadata().and_then(|m| m.modified()) {
            Ok(mtime) => {
                last_time = last_time.max(mtime);
            }
            Err(e) => info!(
                log,
                "Failed to stat diverged checkpoint directory {}: {}",
                p.display(),
                e
            ),
        }
    }
    metrics.last_diverged_state_timestamp.set(
        last_time
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64,
    )
}

/// Type for the return value of populate_metadata
#[derive(Default)]
struct PopulatedMetadata {
    certifications_metadata: CertificationsMetadata,
    states_metadata: StatesMetadata,
    checkpoint_layouts_to_compute_manifest: Vec<CheckpointLayout<ReadOnly>>,
    snapshots_with_checkpoint_layouts: Vec<(Snapshot, CheckpointLayout<ReadOnly>)>,
    /// Whether the persisted states metadata must be rewritten, because it differs from what was
    /// loaded:
    /// * It has entries for checkpoints that were not loaded (e.g. archived ones). Otherwise, until
    ///   the manifest of a checkpoint re-created at such a height is published, a restart would
    ///   give it the old checkpoint's manifest.
    /// * It lacks a manifest persisted into a checkpoint, or has a different one. A release that
    ///   reads only the states metadata would otherwise compute that manifest from scratch,
    ///   counting the checkpoint's manifest file in.
    states_metadata_outdated: bool,
}

/// Persists metadata after releasing the write lock
///
/// A common pattern is that we modify the metadata in
/// StateManagerImpl.states.states_metadata and then want to persist
/// this change to disk using persist_metadata_or_die.
///
/// In order to modify states_metadata a write lock on states is
/// required. As persisting needs to interact with the disk and hence
/// is slow, we can't afford to hold the write lock for the duration
/// of that step. At the same time, we want to ensure that all changes
/// are persisted, with no race conditions such as reordering of write
/// commands.
///
/// Hence we do the following pattern:
/// 1. Clone the relevant data
/// 2. Grab a lock to be held for the duration of the persist step
/// 3. Release the write lock on states_metadata
/// 4. Persist the cloned data
fn release_lock_and_persist_metadata(
    log: &ReplicaLogger,
    metrics: &StateManagerMetrics,
    state_layout: &StateLayout,
    states: parking_lot::RwLockWriteGuard<SharedState>,
    persist_metadata_lock: &Arc<Mutex<()>>,
) {
    let states_metadata = states.states_metadata.clone();
    // The only place where this mutex is locked to persist (`wait_for_latest_checkpoint`
    // locks it only to wait for a persist to complete).
    let _guard = persist_metadata_lock.lock().unwrap();
    drop(states);
    persist_metadata_or_die(log, metrics, state_layout, &states_metadata);
}

/// Like `release_lock_and_persist_metadata`; then, if `persist_into_checkpoint`, also persists the
/// manifest at `height` into its checkpoint (see `CheckpointLayout::manifest_file`), under the same
/// lock, so that waiting for the lock also waits for it.
///
/// The states metadata is written first: a replica rolled back to a release that reads only the
/// states metadata must find there every manifest persisted into a checkpoint.
fn release_lock_and_persist_metadata_and_manifest(
    log: &ReplicaLogger,
    metrics: &StateManagerMetrics,
    state_layout: &StateLayout,
    states: parking_lot::RwLockWriteGuard<SharedState>,
    persist_metadata_lock: &Arc<Mutex<()>>,
    height: Height,
    persist_into_checkpoint: bool,
) {
    let states_metadata = states.states_metadata.clone();
    let checkpoint_manifest = states
        .states_metadata
        .get(&height)
        .filter(|_| persist_into_checkpoint)
        .and_then(|metadata| {
            Some((
                metadata.checkpoint_layout.clone()?,
                metadata.manifest()?.clone(),
            ))
        });
    let _guard = persist_metadata_lock.lock().unwrap();
    drop(states);
    persist_metadata_or_die(log, metrics, state_layout, &states_metadata);
    if let Some((checkpoint_layout, manifest)) = checkpoint_manifest {
        persist_checkpoint_manifest(log, metrics, state_layout, &checkpoint_layout, &manifest);
    }
}

/// Persists `manifest` into the checkpoint at `checkpoint_layout` (see
/// `CheckpointLayout::manifest_file`). It only saves recomputing the manifest after a restart, so
/// a failure is a critical error rather than fatal.
fn persist_checkpoint_manifest(
    log: &ReplicaLogger,
    metrics: &StateManagerMetrics,
    state_layout: &StateLayout,
    checkpoint_layout: &CheckpointLayout<ReadOnly>,
    manifest: &Manifest,
) {
    use std::io::Write;

    let path = checkpoint_layout.manifest_file();
    let tmp = state_layout
        .tmp()
        .join(format!("tmp_manifest_{}.pb", checkpoint_layout.height()));
    let result = ic_sys::fs::write_atomically_using_tmp_file(&path, &tmp, Clobber::Yes, |w| {
        let proto = pb::StateMetadata {
            manifest: Some(manifest.clone().into()),
        };
        w.write_all(&proto.encode_to_vec())?;
        // Like every file of a verified checkpoint.
        let file = w.get_ref();
        let mut permissions = file.metadata()?.permissions();
        permissions.set_readonly(true);
        file.set_permissions(permissions)
    });
    if let Err(err) = result {
        error!(
            log,
            "{}: Failed to persist the manifest of checkpoint @{} to {}: {}",
            CRITICAL_ERROR_CHECKPOINT_MANIFEST_NOT_PERSISTED,
            checkpoint_layout.height(),
            path.display(),
            err
        );
        metrics
            .checkpoint_metrics
            .checkpoint_manifest_not_persisted
            .inc();
    }
}

/// Persist the metadata of `StateManagerImpl` to disk
///
/// This function is a free function, so that it can easily be called
/// by threads computing manifests.
///
/// An important principle is that any persisted metadata is not
/// necessary for correct behavior of `StateManager`, and the
/// checkpoints alone are sufficient. The metadata does however
/// improve performance. For example, if the metadata is missing or
/// corrupt, manifests will have to be recomputed for any checkpoints
/// on disk.
fn persist_metadata_or_die(
    log: &ReplicaLogger,
    metrics: &StateManagerMetrics,
    state_layout: &StateLayout,
    metadata: &StatesMetadata,
) {
    use std::io::Write;

    let started_at = Instant::now();
    let tmp = state_layout.tmp().join("tmp_states_metadata.pb");

    ic_sys::fs::write_atomically_using_tmp_file(
        state_layout.states_metadata(),
        &tmp,
        Clobber::Yes,
        |w| {
            let mut pb_meta = pb::StatesMetadata::default();
            for (h, m) in metadata.iter() {
                pb_meta.by_height.insert(h.get(), m.into());
            }

            let mut buf = vec![];
            pb_meta.encode(&mut buf).unwrap_or_else(|e| {
                fatal!(log, "Failed to encode states metadata to protobuf: {}", e);
            });
            metrics.states_metadata_pbuf_size.set(buf.len() as i64);
            w.write_all(&buf[..])
        },
    )
    .unwrap_or_else(|err| {
        fatal!(
            log,
            "Failed to serialize states metadata to {}: {}",
            tmp.display(),
            err
        )
    });
    let elapsed = started_at.elapsed();
    metrics
        .checkpoint_op_duration
        .with_label_values(&["persist_meta"])
        .observe(elapsed.as_secs_f64());

    debug!(log, "Persisted states metadata in {:?}", elapsed);
}

struct CreateCheckpointResult {
    /// ReplicatedState switched to the new checkpoint.
    state: Arc<ReplicatedState>,
    state_metadata: StateMetadata,
    /// TipRequests to enqueue after `ValidateReplicatedStateAndFinalize`: the
    /// paired `WaitForManifest` (iff a manifest is not already available, e.g. from
    /// state sync), which publishes the manifest once the checkpoint is verified;
    /// followed by `ResetTipAndMerge`.
    tip_requests: Vec<TipRequest>,
}

impl StateManagerImpl {
    /// Finish all asynchronous checkpointing operations, including checkpoint verification and manifest computation.
    pub fn flush_tip_channel(&self) {
        flush_tip_channel(&self.tip_channel)
    }

    /// Finish all asynchronous operations.
    pub fn flush_all(&self) {
        self.flush_hash_channel();
        self.flush_tip_channel();
        self.state_layout().flush_checkpoint_removal_channel();
    }

    /// Height for the initial default state.
    const INITIAL_STATE_HEIGHT: Height = Height::new(0);

    pub fn new(
        verifier: Arc<dyn Verifier>,
        own_subnet_id: SubnetId,
        own_subnet_type: SubnetType,
        config: &Config,
        starting_height: Option<Height>,
        malicious_flags: MaliciousFlags,
        max_certified_height_tx: watch::Sender<Height>,
        replicated_state_invariants: Option<ReplicatedStateInvariants>,
        metrics_registry: &MetricsRegistry,
        log: ReplicaLogger,
    ) -> Self {
        let metrics = StateManagerMetrics::new(metrics_registry, log.clone());

        let _timer = metrics
            .api_call_duration
            .with_label_values(&["new"])
            .start_timer();

        let replicated_state_metrics = ReplicatedStateMetrics::new(metrics_registry);
        let replicated_state_metrics_thread = ReplicatedStateMetricsThread {
            metrics: Arc::new(replicated_state_metrics),
            invariants: replicated_state_invariants.map(Arc::new),
            worker_thread: WorkerThread::new(
                "StateMetrics",
                // One slot of slack, so that we need not block if the worker thread has not
                // been scheduled since the previous round. May hold on to a `ReplicatedState`
                // (which the State Manager likely also holds, as the latest state).
                1,
                metrics.state_observation_blocked_duration.clone(),
            ),
        };

        info!(
            log,
            "Using path '{}' to manage local state",
            config.state_root.display()
        );
        let starting_time = Instant::now();
        let state_layout =
            StateLayout::try_new(log.clone(), config.state_root.clone(), metrics_registry)
                .unwrap_or_else(|err| fatal!(&log, "Failed to init state layout: {:?}", err));
        // Init scripts after upgrade change all files to be read write. This introduces a danger
        // of accidental modification of checkpoint data and also confuses hard-linking logic.
        state_layout
            .mark_checkpoint_files_readonly(&mut Some(scoped_threadpool::Pool::new(
                NUMBER_OF_CHECKPOINT_THREADS,
            )))
            .unwrap_or_else(|err| fatal!(&log, "Failed to mark checkpoints readonly: {:?}", err));
        info!(log, "StateLayout init took {:?}", starting_time.elapsed());

        // Create the file descriptor factory that is used to create files for PageMaps.
        let page_delta_path = state_layout.page_deltas();
        let fd_factory: Arc<dyn PageAllocatorFileDescriptor> =
            Arc::new(PageAllocatorFileDescriptorImpl {
                root: page_delta_path,
                file_backed_memory_allocator: config.file_backed_memory_allocator,
            });

        let (_tip_thread_handle, tip_channel) = spawn_tip_thread(
            log.clone(),
            state_layout.capture_tip_handler(),
            state_layout.clone(),
            config.lsmt_config.clone(),
            metrics.clone(),
            malicious_flags.clone(),
        );
        let persist_metadata_guard = Arc::new(Mutex::new(()));
        let persist_manifests_into_checkpoints =
            config.persist_manifests_into_checkpoints == FlagStatus::Enabled;
        let (_hash_thread_handle, hash_channel) =
            spawn_hash_thread(state_layout.clone(), metrics.clone(), log.clone());

        let starting_time = Instant::now();
        let loaded_states_metadata =
            Self::load_metadata(&log, state_layout.states_metadata().as_path());
        info!(log, "Loading metadata took {:?}", starting_time.elapsed());

        let starting_time = Instant::now();
        // Archive unverified checkpoints.
        let unfiltered_checkpoint_heights = state_layout
            .unfiltered_checkpoint_heights()
            .unwrap_or_else(|err| {
                fatal!(
                    &log,
                    "Failed to retrieve unfiltered checkpoint heights: {:?}",
                    err
                )
            });

        for h in unfiltered_checkpoint_heights {
            match state_layout.checkpoint_status(h) {
                // If the checkpoint is verified, we don't need to do anything.
                Ok(CheckpointStatus::Verified) => {}
                // If the checkpoint is unverified (regular or state sync), we archive it.
                Ok(CheckpointStatus::UnverifiedRegular | CheckpointStatus::UnverifiedStateSync) => {
                    info!(log, "Archiving unverified checkpoint {}", h);
                    state_layout
                        .archive_checkpoint(h)
                        .unwrap_or_else(|err| fatal!(&log, "{:?}", err))
                }
                Err(err) => {
                    fatal!(
                        log,
                        "Failed to retrieve the checkpoint status @{} from disk: {}",
                        h,
                        err
                    )
                }
            }
        }

        let mut verified_checkpoint_heights = state_layout
            .verified_checkpoint_heights()
            .unwrap_or_else(|err| fatal!(&log, "Failed to retrieve checkpoint heights: {:?}", err));

        if let Some(starting_height) = starting_height {
            // Note [Starting Height State Recovery]
            // =====================================
            //
            // We "archive" all the checkpoints that are newer than `starting_height` and can
            // prevent us from recomputing states that consensus might still need.
            // If `starting_height` is None, we start from the most recent checkpoint.
            //
            // For example, let's say we have checkpoints @100 and @200, and consensus still
            // needs all states from 150 onwards. If we now recover from checkpoint @200, we'll never
            // recompute states 150 and above.  So we archive checkpoint @200, to make sure it doesn't
            // interfere with normal operation and continue from @100 instead.
            //
            // NB. We do not apply this heuristic if we only have one
            // checkpoint. Rationale:
            //
            //   1. It's unlikely that we'll be able to recompute old states
            //      this way as we'll have to start from the genesis state.
            //
            //   2. It's a common case if we completed a state sync and
            //      restarted, in which case we'll have to sync again.
            //
            //   3. It looks dangerous to remove the only last state.
            //      What if this somehow happens on all the nodes simultaneously?
            while verified_checkpoint_heights.len() > 1
                && verified_checkpoint_heights.last().cloned().unwrap() > starting_height
            {
                let h = verified_checkpoint_heights.pop().unwrap();
                info!(
                    log,
                    "Archiving checkpoint {} (starting height = {})", h, starting_height
                );
                state_layout
                    .archive_checkpoint(h)
                    .unwrap_or_else(|err| fatal!(&log, "{:?}", err));
            }
        }

        info!(
            log,
            "Archiving checkpoints took {:?}",
            starting_time.elapsed()
        );

        let starting_time = Instant::now();
        cleanup_diverged_states(&log, &state_layout);
        info!(
            log,
            "Cleaning up diverged states took {:?}",
            starting_time.elapsed()
        );

        let starting_time = Instant::now();

        let states = verified_checkpoint_heights
            .iter()
            .map(|height| {
                let cp_layout = state_layout
                    .checkpoint_verified(*height)
                    .unwrap_or_else(|err| {
                        fatal!(
                            log,
                            "Failed to create checkpoint layout @{}: {}",
                            height,
                            err
                        )
                    });
                let state = checkpoint::load_checkpoint_and_validate_parallel(
                    &cp_layout,
                    own_subnet_type,
                    &metrics.checkpoint_metrics,
                    Arc::clone(&fd_factory),
                )
                .unwrap_or_else(|err| {
                    fatal!(log, "Failed to load checkpoint @{}: {}", height, err)
                });

                (cp_layout, state)
            })
            .collect();

        info!(
            log,
            "Loading checkpoints took {:?}",
            starting_time.elapsed()
        );

        let starting_time = Instant::now();
        let PopulatedMetadata {
            certifications_metadata,
            states_metadata,
            checkpoint_layouts_to_compute_manifest,
            snapshots_with_checkpoint_layouts,
            states_metadata_outdated,
        } = Self::populate_metadata(&log, &metrics, loaded_states_metadata, states);

        info!(
            log,
            "Populating metadata took {:?}",
            starting_time.elapsed()
        );

        let latest_state_height = Arc::new(AtomicU64::new(0));
        let latest_certified_height = Arc::new(AtomicU64::new(0));
        let fast_forward_height = AtomicU64::new(0);

        let initial_snapshot = Snapshot {
            height: Self::INITIAL_STATE_HEIGHT,
            state: Arc::new(initial_state(own_subnet_id, own_subnet_type).take()),
        };

        let tip_height_and_state = match snapshots_with_checkpoint_layouts.last() {
            Some((snapshot, checkpoint_layout)) => {
                // Set latest state height in metadata to be last checkpoint height
                latest_state_height.store(snapshot.height.get(), Ordering::Relaxed);
                let starting_time = Instant::now();

                let tip = initialize_tip(&log, &tip_channel, snapshot, checkpoint_layout.clone());

                info!(log, "Initialize tip took {:?}", starting_time.elapsed());
                (snapshot.height, tip)
            }
            None => (
                Self::INITIAL_STATE_HEIGHT,
                ReplicatedState::new(own_subnet_id, own_subnet_type),
            ),
        };
        let started_height = Height::new(latest_state_height.load(Ordering::Relaxed));

        let snapshots: VecDeque<Snapshot> = std::iter::once(initial_snapshot)
            .chain(
                snapshots_with_checkpoint_layouts
                    .into_iter()
                    .map(|(snapshot, _)| snapshot),
            )
            .collect();

        // Make sure the snapshots' order is maintained in initialization.
        debug_assert!(
            snapshots
                .iter()
                .zip(snapshots.iter().skip(1))
                .all(|(s0, s1)| s0.height < s1.height)
        );

        let last_snapshot_height = snapshots.back().map_or(0, |s| s.height.get() as i64);

        metrics.resident_state_count.set(snapshots.len() as i64);

        metrics.min_resident_height.set(last_snapshot_height);
        metrics.max_resident_height.set(last_snapshot_height);
        metrics.state_size.set(
            states_metadata
                .values()
                .last()
                .and_then(|metadata| metadata.manifest())
                .map_or(0, |manifest| manifest.state_size_bytes() as i64),
        );

        let states = Arc::new(parking_lot::RwLock::new(SharedState {
            certifications_metadata,
            certifications: BTreeMap::new(),
            states_metadata,
            snapshots,
            last_advertised: Self::INITIAL_STATE_HEIGHT,
            fetch_state: None,
            tip_height: tip_height_and_state.0,
            tip: Some(tip_height_and_state.1),
        }));
        if states_metadata_outdated {
            release_lock_and_persist_metadata(
                &log,
                &metrics,
                &state_layout,
                states.write(),
                &persist_metadata_guard,
            );
        }

        let deallocator_thread =
            DeallocatorThread::new("StateDeallocator", Duration::from_millis(1));

        for checkpoint_layout in checkpoint_layouts_to_compute_manifest {
            // Find the largest height where both the `manifest` and the `checkpoint_layout` are available;
            // build the manifest data from this height.
            let base_manifest_info = states
                .read()
                .states_metadata
                .iter()
                .rev()
                .filter(|(height, _)| **height < checkpoint_layout.height())
                .find_map(|(height, metadata)| match metadata {
                    StateMetadata {
                        checkpoint_layout: Some(checkpoint_layout),
                        bundled_manifest: Some(bundled_manifest),
                        ..
                    } => Some(crate::manifest::BaseManifestInfo {
                        base_manifest: bundled_manifest.manifest.clone(),
                        base_height: *height,
                        target_height: checkpoint_layout.height(),
                        base_checkpoint: checkpoint_layout.clone(),
                    }),
                    _ => None,
                });

            // Same split as the steady-state path: compute on the manifest thread, publish
            // via `WaitForManifest` on the tip thread. Here the recovered checkpoint is
            // already verified, so the two are enqueued back-to-back (no concurrent
            // validation).
            let height = checkpoint_layout.height();
            #[allow(clippy::disallowed_methods)]
            let (manifest_sender, manifest_receiver) = crossbeam_channel::unbounded();
            tip_channel
                .send(TipRequest::ComputeManifest {
                    checkpoint_layout,
                    base_manifest_info,
                    manifest_sender,
                })
                .expect("failed to send ComputeManifest");
            tip_channel
                .send(TipRequest::WaitForManifest {
                    height,
                    states: states.clone(),
                    persist_metadata_guard: persist_metadata_guard.clone(),
                    persist_manifest_into_checkpoint: persist_manifests_into_checkpoints,
                    manifest_receiver,
                })
                .expect("failed to send WaitForManifest");
        }

        report_last_diverged_state(&log, &metrics, &state_layout);
        let latest_height_update_time = Arc::new(Mutex::new(Instant::now()));
        Self {
            log,
            metrics,
            replicated_state_metrics_thread,
            state_layout,
            states,
            verifier,
            own_subnet_id,
            own_subnet_type,
            deallocator_thread,
            latest_state_height,
            latest_certified_height,
            fast_forward_height,
            persist_metadata_guard,
            persist_manifests_into_checkpoints,
            tip_channel,
            _tip_thread_handle,
            hash_channel,
            _hash_thread_handle,
            fd_factory,
            malicious_flags,
            latest_height_update_time,
            started_height,
            max_certified_height_tx: Arc::new(max_certified_height_tx),
        }
    }

    /// Returns the Page Allocator file descriptor factory. This will then be
    /// used down the line in hypervisor and state to pass to the page allocators
    /// that are instantiated by the page maps
    pub fn get_fd_factory(&self) -> Arc<dyn PageAllocatorFileDescriptor> {
        Arc::clone(&self.fd_factory)
    }

    /// Returns `StateLayout` pointing to the directory managed by this
    /// StateManager.
    pub fn state_layout(&self) -> &StateLayout {
        &self.state_layout
    }

    /// Returns the height at which this StateManager was started.
    pub fn started_height(&self) -> Height {
        self.started_height
    }

    /// Populate `num_page_maps_by_load_status` in the metrics with their actual
    /// values in provided state.
    fn observe_num_loaded_pagemaps(&self, state: &ReplicatedState) {
        let mut loaded = 0;
        let mut not_loaded = 0;
        for entry in PageMapType::list_all(state) {
            if let Some(page_map) = entry.get(state) {
                if page_map.is_loaded() {
                    loaded += 1;
                } else {
                    not_loaded += 1;
                }
            }
        }
        self.metrics
            .checkpoint_metrics
            .num_page_maps_by_load_status
            .with_label_values(&["loaded"])
            .set(loaded);
        self.metrics
            .checkpoint_metrics
            .num_page_maps_by_load_status
            .with_label_values(&["not_loaded"])
            .set(not_loaded);
    }

    /// Populate `num_loaded_wasm_files_by_source` in the metrics with their actual
    /// values in provided state.
    fn observe_num_loaded_wasm_files(&self, state: &ReplicatedState) {
        let num_loaded_canister_wasm = state
            .canister_states()
            .all_iter()
            .filter_map(|(_, canister)| canister.execution_state.as_ref())
            .filter(|execution_state| {
                execution_state.wasm_binary.binary.module_loading_status()
                    == ModuleLoadingStatus::FileLoaded
            })
            .count();

        let num_loaded_snapshot_wasm: usize = state
            .canister_states()
            .all_values()
            .map(|canister| {
                canister
                    .canister_snapshots
                    .iter()
                    .filter(|(_, snapshot)| {
                        snapshot
                            .execution_snapshot()
                            .wasm_binary
                            .module_loading_status()
                            == ModuleLoadingStatus::FileLoaded
                    })
                    .count()
            })
            .sum();

        self.metrics
            .checkpoint_metrics
            .num_loaded_wasm_files_by_source
            .with_label_values(&["canister"])
            .set(num_loaded_canister_wasm as i64);
        self.metrics
            .checkpoint_metrics
            .num_loaded_wasm_files_by_source
            .with_label_values(&["snapshot"])
            .set(num_loaded_snapshot_wasm as i64);
    }

    /// Loads the manifest persisted into `checkpoint_layout` (see
    /// `CheckpointLayout::manifest_file`), if any.
    fn load_checkpoint_manifest(
        log: &ReplicaLogger,
        checkpoint_layout: &CheckpointLayout<ReadOnly>,
    ) -> Option<BundledManifest> {
        let path = checkpoint_layout.manifest_file();
        let buf = match std::fs::read(&path) {
            Ok(buf) => buf,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return None,
            Err(err) => {
                warn!(log, "Failed to read {}: {}", path.display(), err);
                return None;
            }
        };
        let metadata = pb::StateMetadata::decode(&buf[..])
            .map_err(|err| err.to_string())
            .and_then(|proto| StateMetadata::try_from(proto).map_err(|err| err.to_string()));
        match metadata {
            Ok(metadata) => metadata.bundled_manifest,
            Err(err) => {
                warn!(log, "Failed to decode {}: {}", path.display(), err);
                None
            }
        }
    }

    /// Reads states metadata file, returning an empty one if any errors occurs.
    ///
    /// It's OK to miss some (or all) metadata entries as it will be re-computed
    /// as part of the recovery procedure.
    fn load_metadata(log: &ReplicaLogger, path: &Path) -> StatesMetadata {
        use std::io::Read;

        let mut file = match OpenOptions::new().read(true).open(path) {
            Ok(file) => file,
            Err(io_err) if io_err.kind() == std::io::ErrorKind::NotFound => {
                return Default::default();
            }
            Err(io_err) => {
                error!(
                    log,
                    "Failed to open system metadata file {}: {}",
                    path.display(),
                    io_err
                );
                return Default::default();
            }
        };

        let mut buf = vec![];
        if let Err(e) = file.read_to_end(&mut buf) {
            warn!(
                log,
                "Failed to read metadata file {}: {}",
                path.display(),
                e
            );
            return Default::default();
        }

        match pb::StatesMetadata::decode(&buf[..]) {
            Ok(pb_meta) => {
                let mut map = StatesMetadata::new();
                for (h, pb) in pb_meta.by_height {
                    match StateMetadata::try_from(pb) {
                        Ok(meta) => {
                            if let Some(root_hash) = meta.root_hash() {
                                info!(
                                    log,
                                    "Root hash {:?} when loading state metadata at height {}",
                                    root_hash,
                                    h
                                );
                            }
                            map.insert(Height::new(h), meta);
                        }
                        Err(e) => {
                            warn!(log, "Failed to decode metadata for state {}: {}", h, e);
                        }
                    }
                }
                map
            }
            Err(err) => {
                warn!(
                    log,
                    "Failed to deserialize states metadata at {}: {}",
                    path.display(),
                    err
                );
                Default::default()
            }
        }
    }

    fn release_lock_and_persist_metadata(
        &self,
        states: parking_lot::RwLockWriteGuard<SharedState>,
    ) {
        release_lock_and_persist_metadata(
            &self.log,
            &self.metrics,
            &self.state_layout,
            states,
            &self.persist_metadata_guard,
        );
    }

    fn latest_certified_state(
        &self,
    ) -> Option<(Arc<ReplicatedState>, Certification, Arc<HashTree>)> {
        let states = self.states.read();

        let (height, certification, hash_tree) = states
            .certifications_metadata
            .iter()
            .rev()
            .find_map(|(height, metadata)| {
                let (hash_tree, _) = metadata.hash_tree.as_ref()?;
                metadata
                    .certification
                    .clone()
                    .map(|certification| (*height, certification, Arc::clone(hash_tree)))
            })
            .or_else(|| {
                warn!(every_n_seconds => 5,
                      self.log,
                      "No state available with certification.");
                None
            })?;
        let state = states
            .snapshots
            .iter()
            .find_map(|snapshot| (snapshot.height == height).then(|| Arc::clone(&snapshot.state)))
            .or_else(|| {
                warn!(
                    self.log,
                    "Certified state at height {} not available.", height
                );
                None
            })?;
        Some((state, certification, hash_tree))
    }

    /// Returns the manifest and checkpoint layout of the latest checkpoint with a manifest.
    ///
    /// Unverified regular checkpoints are naturally excluded since they don't have manifests.
    fn latest_checkpoint_with_manifest(&self) -> Option<(Manifest, CheckpointLayout<ReadOnly>)> {
        let states = self.states.read();
        states
            .states_metadata
            .iter()
            .rev()
            .find_map(|(_, state_metadata)| {
                let manifest = state_metadata.manifest()?.clone();
                let checkpoint_layout = state_metadata.checkpoint_layout.clone()?;
                Some((manifest, checkpoint_layout))
            })
    }

    /// Computes the certification metadata (hash tree, root hash, height
    /// witness) for `state` at `height`.
    ///
    /// If a `baseline` hash tree (typically the immediately preceding height's)
    /// is provided, the stubbed subtrees that are unchanged relative to the
    /// baseline (i.e. backed by the same `Arc`) are reused instead of being
    /// recomputed.
    fn compute_certification_metadata(
        state: &ReplicatedState,
        height: Height,
        baseline: Option<&HashTree>,
        metrics: &StateManagerMetrics,
        log: &ReplicaLogger,
    ) -> Result<CertificationMetadata, HashTreeError> {
        let started_hashing_at = Instant::now();
        let lazy_tree = replicated_state_as_lazy_tree(state, height);
        let hash_tree = hash_lazy_tree(&lazy_tree, baseline)?;
        let elapsed = started_hashing_at.elapsed();
        debug!(log, "Computed hash tree in {:?}", elapsed);

        update_hash_tree_metrics(&hash_tree, metrics);
        metrics
            .checkpoint_op_duration
            .with_label_values(&["hash_tree"])
            .observe(elapsed.as_secs_f64());

        let certified_state_hash = crypto_hash_of_tree(&hash_tree);

        let height_witness = state_height_witness(&lazy_tree, &hash_tree, metrics);

        Ok(CertificationMetadata {
            hash_tree: Some((Arc::new(hash_tree), Instant::now())),
            certified_state_hash,
            height_witness,
            certification: None,
        })
    }

    /// Populates appropriate CertificationsMetadata and StatesMetadata for a StateManager
    /// that contains the heights from `states`. A StateMetadata for that state can also
    /// be provided for a subnet of the heights if available.
    fn populate_metadata(
        log: &ReplicaLogger,
        metrics: &StateManagerMetrics,
        mut metadatas: BTreeMap<Height, StateMetadata>,
        states: Vec<(CheckpointLayout<ReadOnly>, ReplicatedState)>,
    ) -> PopulatedMetadata {
        let mut checkpoint_layouts_to_compute_manifest = Vec::<CheckpointLayout<ReadOnly>>::new();

        let mut certifications_metadata = CertificationsMetadata::default();
        let mut states_metadata = StatesMetadata::default();
        let mut snapshots_with_checkpoint_layouts: Vec<(Snapshot, CheckpointLayout<ReadOnly>)> =
            Default::default();
        let mut states_metadata_outdated = false;

        for (checkpoint_layout, state) in states {
            let height = checkpoint_layout.height();
            let certification =
                Self::compute_certification_metadata(&state, height, None, metrics, log)
                    .unwrap_or_else(|err| fatal!(log, "Failed to compute hash tree: {:?}", err));
            info!(
                log,
                "Certification hash for height {} at startup: {:?}",
                height,
                certification.certified_state_hash
            );
            certifications_metadata.insert(height, certification);

            let from_states_metadata = metadatas
                .remove(&height)
                .and_then(|metadata| metadata.bundled_manifest);
            let from_checkpoint = Self::load_checkpoint_manifest(log, &checkpoint_layout);
            if let Some(manifest) = &from_checkpoint
                && from_states_metadata
                    .as_ref()
                    .map(|manifest| &manifest.root_hash)
                    != Some(&manifest.root_hash)
            {
                states_metadata_outdated = true;
            }
            // The checkpoint's own manifest file, if it has one: unlike a states metadata entry, it
            // cannot be an earlier checkpoint's at the same height. The states metadata also covers
            // checkpoints published by releases that wrote only that.
            let bundled_manifest = from_checkpoint.or(from_states_metadata);

            if bundled_manifest.is_some() {
                states_metadata.insert(
                    height,
                    StateMetadata {
                        checkpoint_layout: Some(checkpoint_layout.clone()),
                        bundled_manifest,
                        state_sync_file_group: None,
                    },
                );
            } else {
                // It is possible that the replica did not finish manifest computation before restarting.
                // In this case, we need to send a request of manifest computation for this checkpoint.
                checkpoint_layouts_to_compute_manifest.push(checkpoint_layout.clone());

                states_metadata.insert(
                    height,
                    StateMetadata {
                        checkpoint_layout: Some(checkpoint_layout.clone()),
                        bundled_manifest: None,
                        state_sync_file_group: None,
                    },
                );
            }

            snapshots_with_checkpoint_layouts.push((
                Snapshot {
                    height,
                    state: Arc::new(state),
                },
                checkpoint_layout,
            ));
        }

        PopulatedMetadata {
            certifications_metadata,
            states_metadata,
            checkpoint_layouts_to_compute_manifest,
            snapshots_with_checkpoint_layouts,
            states_metadata_outdated: states_metadata_outdated || !metadatas.is_empty(),
        }
    }

    fn populate_extra_metadata(&self, state: &mut ReplicatedState) {
        state.metadata.state_sync_version = CURRENT_STATE_SYNC_VERSION;
        state.metadata.certification_version = ic_canonical_state::CURRENT_CERTIFICATION_VERSION;
    }

    fn find_checkpoint_by_root_hash(
        &self,
        root_hash: &CryptoHashOfState,
    ) -> Option<(Height, Manifest, Arc<MetaManifest>)> {
        self.states
            .read()
            .states_metadata
            .iter()
            .find_map(|(h, metadata)| {
                let bundled_manifest = metadata.bundled_manifest.clone()?;
                if &bundled_manifest.root_hash == root_hash {
                    Some((
                        *h,
                        bundled_manifest.manifest,
                        bundled_manifest.meta_manifest,
                    ))
                } else {
                    None
                }
            })
    }

    /// Helper to share `on_synced_checkpoint` code with testing code.
    fn push_state_and_cert_metadata(
        &self,
        height: Height,
        latest_state_height: &AtomicU64,
        state: ReplicatedState,
        states: &mut RwLockWriteGuard<'_, SharedState>,
    ) {
        let lazy_tree = replicated_state_as_lazy_tree(&state, height);
        let hash_tree = hash_lazy_tree(&lazy_tree, None)
            .unwrap_or_else(|err| fatal!(self.log, "Failed to compute hash tree: {:?}", err));
        update_hash_tree_metrics(&hash_tree, &self.metrics);
        let height_witness = state_height_witness(&lazy_tree, &hash_tree, &self.metrics);
        drop(lazy_tree);
        let certification_metadata = CertificationMetadata {
            certified_state_hash: crypto_hash_of_tree(&hash_tree),
            height_witness,
            hash_tree: Some((Arc::new(hash_tree), Instant::now())),
            certification: None,
        };

        states.snapshots.push_back(Snapshot {
            height,
            state: Arc::new(state),
        });
        states
            .snapshots
            .make_contiguous()
            .sort_by_key(|snapshot| snapshot.height);

        self.metrics
            .resident_state_count
            .set(states.snapshots.len() as i64);

        states
            .certifications_metadata
            .insert(height, certification_metadata);

        update_latest_height(latest_state_height, height);
    }

    fn on_synced_checkpoint(
        &self,
        state: ReplicatedState,
        cp_layout: CheckpointLayout<ReadOnly>,
        manifest: Manifest,
        meta_manifest: Arc<MetaManifest>,
        root_hash: CryptoHashOfState,
    ) {
        let height = cp_layout.height();
        if self
            .state_layout
            .diverged_checkpoint_heights()
            .unwrap_or_default()
            .contains(&height)
        {
            // We have just fetched a state that was marked as diverged
            // before. We make a backup of the pristine state for future
            // investigation and debugging.
            if let Err(err) = self.state_layout.backup_checkpoint(height) {
                info!(
                    self.log,
                    "Failed to backup a pristine version of diverged state {}: {}", height, err
                );
            }
        }

        let mut states = self.states.write();
        #[cfg(debug_assertions)]
        check_certifications_metadata_snapshots_and_states_metadata_are_consistent(&states);
        states.disable_state_fetch_below(height);

        let is_snapshot_present = states
            .snapshots
            .iter()
            .any(|snapshot| snapshot.height == height);

        let is_state_metadata_present = states.states_metadata.contains_key(&height);

        // If both the snapshot and the state metadata are present, we can safely skip it.
        if is_snapshot_present && is_state_metadata_present {
            info!(
                self.log,
                "Completed StateSync for state {} that we already have locally", height
            );
            return;
        }

        if !is_snapshot_present {
            // Normal case: we don't have the in-memory state yet.
            self.push_state_and_cert_metadata(
                height,
                &self.latest_state_height,
                state,
                &mut states,
            );
        } else {
            // Rare case: we already have the in-memory state.
            info!(
                self.log,
                "Completed StateSync for state {} that we already have a in-memory state locally for",
                height
            );
        }

        let state_size_bytes = manifest.state_size_bytes() as i64;

        if !is_state_metadata_present {
            // Normal case: we don't have the state metadata yet.
            states.states_metadata.insert(
                height,
                StateMetadata {
                    checkpoint_layout: Some(cp_layout),
                    bundled_manifest: Some(BundledManifest {
                        root_hash,
                        manifest,
                        meta_manifest,
                    }),
                    state_sync_file_group: None,
                },
            );
        } else {
            // Rare case: we already have the state metadata.
            info!(
                self.log,
                "Completed StateSync for state {} that we already have a StateMetadata locally for",
                height
            );
        }

        let latest_height = update_latest_height(&self.latest_state_height, height);
        if latest_height == height.get() {
            self.metrics.max_resident_height.set(latest_height as i64);
            self.metrics.state_size.set(state_size_bytes);
        }

        release_lock_and_persist_metadata_and_manifest(
            &self.log,
            &self.metrics,
            &self.state_layout,
            states,
            &self.persist_metadata_guard,
            height,
            self.persist_manifests_into_checkpoints,
        );

        // Note: it might feel tempting to also set states.tip here.  We should
        // NOT do that.  We might be applying blocks and fetching states in
        // parallel.  Tip is a unique resource that only the state machine
        // should touch.  Instead of pro-actively updating tip here, we let the
        // state machine discover a newer state the next time it calls
        // `take_tip()` and update the tip accordingly.
    }

    /// Remove inmemory states below `last_height_to_keep`, except for heights in
    /// `extra_inmemory_heights_to_keep`. Also remove checkpoints below `last_checkpoint_to_keep`
    /// if provided. If `last_checkpoint_to_keep` is None, all checkpoints are kept.
    ///
    /// Shared inner function of the public functions `remove_states_below`
    /// and `remove_inmemory_states_below`.
    fn remove_states_below_impl(
        &self,
        requested_height: Height,
        last_height_to_keep: Height,
        last_checkpoint_to_keep: Option<Height>,
        extra_inmemory_heights_to_keep: &BTreeSet<Height>,
    ) {
        debug_assert!(
            Some(last_height_to_keep) >= last_checkpoint_to_keep,
            "last_height_to_keep: {last_height_to_keep}, last_checkpoint_to_keep: {:?}",
            last_checkpoint_to_keep
        );

        let tip_height = {
            let states = self.states.read();
            states.tip_height
        };

        // In debug builds we store the latest_state_height here so
        // that we can verify later that this height is retained.
        #[cfg(debug_assertions)]
        let latest_state_height = self.latest_state_height();

        // Practically, Consensus does not ask state manager to keep states which are already removed.
        // However, in debug builds, we filter `extra_inmemory_heights_to_keep` and store `existing_extra_inmemory_heights_to_keep`
        // so that we can verify later that they are all retained.
        #[cfg(debug_assertions)]
        let state_heights = self.list_state_heights(ic_interfaces_state_manager::CERT_ANY);
        #[cfg(debug_assertions)]
        let existing_extra_inmemory_heights_to_keep: Vec<Height> = extra_inmemory_heights_to_keep
            .iter()
            .filter(|h| state_heights.contains(h))
            .copied()
            .collect();

        let heights_to_remove = std::ops::Range {
            start: Height::new(1),
            end: last_height_to_keep,
        };

        let mut states = self.states.write();

        // We obtain the latest certified state inside the state mutex to avoid race conditions where new certifications might arrive
        let latest_certified_height = self.latest_certified_height();

        let checkpoint_heights_to_keep: BTreeSet<Height> = match last_checkpoint_to_keep {
            Some(last_checkpoint_to_keep) => {
                // Keep the latest checkpoint with a manifest (verified or state sync) for incremental
                // manifest computation and state sync. Both types are valid base checkpoints.
                let latest_manifest_height =
                    states
                        .states_metadata
                        .iter()
                        .rev()
                        .find_map(|(height, state_metadata)| {
                            state_metadata.bundled_manifest.as_ref()?;
                            state_metadata
                                .checkpoint_layout
                                .as_ref()?
                                .is_verified_or_state_sync_checkpoint()
                                .then_some(*height)
                        });

                // Keep the latest verified checkpoint with a manifest to ensure availability after restart,
                // since only verified checkpoints survive restarts.
                // Typically matches `latest_manifest_height` unless state sync checkpoints are present.
                let latest_verified_checkpoint_with_manifest_height = states
                    .states_metadata
                    .iter()
                    .rev()
                    .find_map(|(height, state_metadata)| {
                        state_metadata.bundled_manifest.as_ref()?;
                        state_metadata
                            .checkpoint_layout
                            .as_ref()?
                            .is_checkpoint_verified()
                            .then_some(*height)
                    });
                // We keep checkpoints at or above the `last_checkpoint_to_keep` height
                // as well as the one with latest manifest for the purpose of incremental manifest computation and fast state sync.
                states
                    .states_metadata
                    .iter()
                    .filter_map(|(height, state_metadata)| {
                        if *height < last_checkpoint_to_keep {
                            return None;
                        }
                        let checkpoint_layout = state_metadata.checkpoint_layout.as_ref()?;
                        // Exclude state sync checkpoints below `requested_height` to prevent accumulation during state sync loops.
                        // We use `requested_height` instead of `last_checkpoint_to_keep` because the latter may not advance
                        // during state sync loops when no new verified checkpoints are created.
                        // If a state sync checkpoint is also the latest checkpoint, it will be protected via `latest_manifest_height` below
                        // because state sync checkpoints always have manifests.
                        //
                        // Note: Regular unverified checkpoints don't need this handling as they block new checkpoint creation.
                        if checkpoint_layout.is_unverified_state_sync_checkpoint()
                            && *height < requested_height
                        {
                            return None;
                        }
                        Some(*height)
                    })
                    .chain(latest_manifest_height)
                    .chain(latest_verified_checkpoint_with_manifest_height)
                    .collect()
            }
            None => states.states_metadata.keys().copied().collect(),
        };

        // In addition, we retain the latest certified state and any extra states specified to keep.
        // Note that `checkpoint_heights_to_keep` and `inmemory_heights_to_keep` are separate,
        // as decisions to retain a checkpoint or an in-memory state are made independently.
        let inmemory_heights_to_keep = std::iter::once(latest_certified_height)
            .chain(extra_inmemory_heights_to_keep.iter().copied())
            .chain(std::iter::once(tip_height))
            .collect::<BTreeSet<_>>();

        let (removed, retained) = states.snapshots.drain(0..).partition(|snapshot| {
            heights_to_remove.contains(&snapshot.height)
                && !inmemory_heights_to_keep.contains(&snapshot.height)
        });
        states.snapshots = retained;

        self.metrics
            .resident_state_count
            .set(states.snapshots.len() as i64);

        let latest_height = states
            .snapshots
            .back()
            .map_or(Self::INITIAL_STATE_HEIGHT, |s| s.height);

        self.latest_state_height
            .store(latest_height.get(), Ordering::Relaxed);

        let min_resident_height: Option<Height> = states
            .snapshots
            .iter()
            .map(|s| s.height)
            .filter(|h| h.get() != 0)
            .min();
        if let Some(min_resident_height) = min_resident_height {
            self.metrics
                .min_resident_height
                .set(min_resident_height.get() as i64);
        }

        self.metrics
            .max_resident_height
            .set(latest_height.get() as i64);

        // Send removed snapshot to deallocator thread
        self.deallocator_thread.send(Box::new(removed));

        for (height, metadata) in states.states_metadata.range(heights_to_remove) {
            if checkpoint_heights_to_keep.contains(height) {
                continue;
            }
            if let Some(ref checkpoint_layout) = metadata.checkpoint_layout {
                self.state_layout
                    .remove_checkpoint_when_unused(checkpoint_layout.height());
            }
        }

        let mut certifications_metadata = states
            .certifications_metadata
            .split_off(&last_height_to_keep);

        for h in inmemory_heights_to_keep.iter() {
            if let Some(cert_metadata) = states.certifications_metadata.remove(h) {
                certifications_metadata.insert(*h, cert_metadata);
            }
        }

        std::mem::swap(
            &mut certifications_metadata,
            &mut states.certifications_metadata,
        );

        // Send removed certification metadata to deallocator thread.
        self.deallocator_thread
            .send(Box::new(certifications_metadata));

        let latest_certified_height = states
            .certifications_metadata
            .iter()
            .rev()
            .find_map(|(h, m)| m.certification.as_ref().map(|_| *h))
            .unwrap_or(Self::INITIAL_STATE_HEIGHT);

        self.latest_certified_height
            .store(latest_certified_height.get(), Ordering::Relaxed);

        self.metrics
            .latest_certified_height
            .set(latest_certified_height.get() as i64);

        let mut certifications = states.certifications.split_off(&last_height_to_keep);
        for h in inmemory_heights_to_keep.iter() {
            if let Some(cert) = states.certifications.remove(h) {
                certifications.insert(*h, cert);
            }
        }
        std::mem::swap(&mut certifications, &mut states.certifications);
        self.deallocator_thread.send(Box::new(certifications));

        let mut metadata_to_keep = states.states_metadata.split_off(&last_height_to_keep);

        for h in checkpoint_heights_to_keep.iter() {
            if let Some(metadata) = states.states_metadata.remove(h) {
                metadata_to_keep.insert(*h, metadata);
            }
        }
        std::mem::swap(&mut states.states_metadata, &mut metadata_to_keep);
        if *ic_sys::IS_WSL {
            // We send obsolete metadata to deallocation thread so that they are freed
            // AFTER the in-memory states. We do this because in-memory states might
            // have PageMap objects that are still referencing the checkpoints, and
            // attempting to delete a file that is still open causes errors when
            // running on WSL (even though it's a perfectly valid usage on UNIX systems).
            //
            // NOTE: we rely on deallocations happening sequentially, adding more
            // deallocation threads might break the desired behavior.
            //
            // FIXME: Objects are not necessarily deleted in order: if the backlog is too
            // large, we drop them synchronously.
            self.deallocator_thread.send(Box::new(metadata_to_keep));
        }

        // Not persisted: the file keeps the removed checkpoints' entries until the next manifest
        // is published, and a restart ignores entries whose checkpoint is not on disk. Persisting
        // here would make Consensus, which calls this, wait for the disk.
        drop(states);

        #[cfg(debug_assertions)]
        {
            let unfiltered_checkpoint_heights = self
                .state_layout
                .unfiltered_checkpoint_heights()
                .unwrap_or_else(|err| {
                    fatal!(
                        &self.log,
                        "Failed to retrieve unfiltered checkpoint heights: {err}",
                    )
                });

            let state_heights = self.list_state_heights(ic_interfaces_state_manager::CERT_ANY);

            // All checkpoints to keep should exist on disk.
            debug_assert!(
                checkpoint_heights_to_keep
                    .iter()
                    .all(|h| unfiltered_checkpoint_heights.contains(h))
            );

            // If the in-memory states that Consensus ask to keep exist in the beginning, they should be all retained.
            debug_assert!(
                existing_extra_inmemory_heights_to_keep
                    .iter()
                    .all(|h| state_heights.contains(h))
            );

            debug_assert!(state_heights.contains(&latest_state_height));
            debug_assert!(state_heights.contains(&latest_certified_height));
        }
    }

    pub fn checkpoint_heights(&self) -> Vec<Height> {
        let unfiltered_checkpoint_heights = self
            .state_layout
            .unfiltered_checkpoint_heights()
            .unwrap_or_else(|err| {
                fatal!(
                    &self.log,
                    "Failed to retrieve unfiltered checkpoint heights: {err}",
                )
            });
        self.metrics
            .unfiltered_checkpoint_heights_count
            .set(unfiltered_checkpoint_heights.len() as i64);

        let verified_checkpoint_heights = self
            .state_layout
            .filter_verified_checkpoint_heights(unfiltered_checkpoint_heights);

        self.metrics
            .checkpoints_on_disk_count
            .set(verified_checkpoint_heights.len() as i64);

        verified_checkpoint_heights
    }

    /// Returns the list of heights corresponding to snapshots matching
    /// the mask. E.g. `list_state_heights(CERT_ANY)` will return all snapshots.
    ///
    /// Note that the initial state at height 0 is considered uncertified from
    /// the State Manager point of view.  This is because the protocol requires
    /// each replica to individually obtain the initial state using some
    /// out-of-band mechanism (i.e., not state sync).  Also note that the
    /// authenticity of this initial state will be verified by some protocol
    /// external to this component.
    ///
    /// The list of heights is guaranteed to be
    /// * Non-empty if `cert_mask = CERT_ANY` as it will contain at least height
    ///   0 even if no states were committed yet.
    /// * Sorted in ascending order.
    #[allow(dead_code)]
    pub fn list_state_heights(
        &self,
        cert_mask: ic_interfaces_state_manager::CertificationMask,
    ) -> Vec<Height> {
        let _timer = self
            .metrics
            .api_call_duration
            .with_label_values(&["list_state_heights"])
            .start_timer();

        fn matches(
            cert: Option<&Certification>,
            mask: ic_interfaces_state_manager::CertificationMask,
        ) -> bool {
            match cert {
                Some(_) => mask.is_set(ic_interfaces_state_manager::CERT_CERTIFIED),
                None => mask.is_set(ic_interfaces_state_manager::CERT_UNCERTIFIED),
            }
        }

        let states = self.states.read();

        let heights: BTreeSet<_> = states
            .snapshots
            .iter()
            .map(|snapshot| snapshot.height)
            .filter(|h| {
                matches(
                    states
                        .certifications_metadata
                        .get(h)
                        .and_then(|metadata| metadata.certification.as_ref()),
                    cert_mask,
                )
            })
            .collect();

        // convert the b-tree into a vector
        heights.into_iter().collect()
    }

    /// Creates a checkpoint and switches state to it.
    ///
    /// Issues and awaits the completion of a `TipToCheckpointAndSwitch` request to
    /// the tip thread, to serialize the Wasms and protos to disk and create an
    /// unvalidated checkpoint. Then enqueues a `ValidateReplicatedStateAndFinalize`
    /// request and (if the manifest is not already available, e.g. from state sync)
    /// a `ComputeManifest` request to the tip thread. Returns the checkpoint layout
    /// and the list of tip requests to be enqueued after `states_metadata` has been
    /// populated with the root hash (`WaitForManifest`, if needed, and
    /// `ResetTipAndMerge`).
    fn create_checkpoint_and_switch(
        &self,
        state: ReplicatedState,
        height: Height,
    ) -> CreateCheckpointResult {
        self.observe_num_loaded_pagemaps(&state);
        self.observe_num_loaded_wasm_files(&state);

        let start = Instant::now();
        {
            let _timer = self
                .metrics
                .checkpoint_metrics
                .make_checkpoint_step_duration
                .with_label_values(&["flush_prev_async_checkpointing"])
                .start_timer();
            // At this point, some asynchronous operations related to previous checkpointing may still be in progress.
            // These operations do not block execution, but we must ensure they complete before continuing with the new checkpoint.
            // Specifically, these operations include:
            //   1) Serializing protos to the unverified checkpoint,
            //   2) Validating replicated state and finalizing the checkpoint,
            //   3) Computing manifest for the checkpoint,
            //   4) Resetting the tip and merging the overlays.
            //
            // In particular, we need the previous manifest computation to complete because:
            //   1) We need it to speed up the next manifest computation using BaseManifestInfo
            //   2) We don't want to run too much ahead of the latest ready manifest.
            self.flush_tip_channel();

            // Ensure all pending asynchronous checkpoint removals are completed before creating a new one.
            // This prevents excessive accumulation of checkpoints in `fs_tmp`, which could lead to high disk usage.
            self.state_layout.flush_checkpoint_removal_channel();
        }

        let previous_checkpoint_info = {
            let _timer = self
                .metrics
                .checkpoint_metrics
                .make_checkpoint_step_duration
                .with_label_values(&["previous_checkpoint_info"])
                .start_timer();
            self.latest_checkpoint_with_manifest()
        };

        let (state, cp_layout) = checkpoint::make_unvalidated_checkpoint(
            state,
            height,
            &self.tip_channel,
            &self.metrics.checkpoint_metrics,
            self.get_fd_factory(),
        )
        .unwrap_or_else(|err| {
            fatal!(
                self.log,
                "Failed to make a checkpoint @{}: {:?}",
                height,
                err
            )
        });

        // One-shot channel carrying the computed manifest from the manifest thread to
        // the tip thread's `WaitForManifest` handler.
        #[allow(clippy::disallowed_methods)]
        let (manifest_sender, manifest_receiver) = crossbeam_channel::unbounded();

        // Enqueue `ComputeManifest` *before* `ValidateReplicatedStateAndFinalize`: the
        // tip thread forwards it to the dedicated manifest thread only _after_ the
        // preceding `TipToCheckpointAndSwitch` has finished serializing the protos;
        // then `ValidateReplicatedStateAndFinalize` runs validation concurrently with
        // manifest computation; finally, `WaitForManifest` waits for the manifest
        // computation to complete and publishes the manifest.
        //
        // Skip it (and the paired `WaitForManifest`) iff a manifest is already present
        // (e.g. populated by state sync).
        let already_has_manifest = self
            .states
            .read()
            .states_metadata
            .get(&height)
            .and_then(|m| m.bundled_manifest.as_ref())
            .is_some();
        let mut tip_requests = Vec::new();
        if !already_has_manifest {
            let base_manifest_info =
                previous_checkpoint_info.map(|(base_manifest, checkpoint_layout)| {
                    manifest::BaseManifestInfo {
                        base_manifest,
                        base_height: checkpoint_layout.height(),
                        target_height: height,
                        base_checkpoint: checkpoint_layout,
                    }
                });
            self.tip_channel
                .send(TipRequest::ComputeManifest {
                    checkpoint_layout: cp_layout.clone(),
                    base_manifest_info,
                    manifest_sender,
                })
                .expect("failed to send ComputeManifest");

            // Publish the computed manifest once the checkpoint is verified.
            tip_requests.push(TipRequest::WaitForManifest {
                height,
                states: self.states.clone(),
                persist_metadata_guard: self.persist_metadata_guard.clone(),
                persist_manifest_into_checkpoint: self.persist_manifests_into_checkpoints,
                manifest_receiver,
            });
        }

        self.tip_channel
            .send(TipRequest::ValidateReplicatedStateAndFinalize {
                checkpoint_layout: cp_layout.clone(),
                reference_state: Arc::clone(&state),
                own_subnet_type: self.own_subnet_type,
                fd_factory: self.fd_factory.clone(),
            })
            .expect("Failed to send Validate request");

        let result = {
            let _timer = self
                .metrics
                .checkpoint_metrics
                .make_checkpoint_step_duration
                .with_label_values(&["create_checkpoint_result"])
                .start_timer();
            tip_requests.push(TipRequest::ResetTipAndMerge {
                checkpoint_layout: cp_layout.clone(),
                pagemaptypes: PageMapType::list_all(&state),
            });

            CreateCheckpointResult {
                tip_requests,
                state,
                state_metadata: StateMetadata {
                    checkpoint_layout: Some(cp_layout),
                    bundled_manifest: None,
                    state_sync_file_group: None,
                },
            }
        };

        let elapsed = start.elapsed();
        info!(
            self.log,
            "Created unverified checkpoint @{} in {:?}", height, elapsed
        );
        self.metrics
            .checkpoint_op_duration
            .with_label_values(&["create"])
            .observe(elapsed.as_secs_f64());
        result
    }

    fn certified_state_reader(&self) -> Option<CertifiedStateSnapshotImpl> {
        let read_certified_state_duration_histogram = self
            .metrics
            .api_call_duration
            .with_label_values(&["read_certified_state"]);

        let (state, certification, hash_tree) = self.latest_certified_state()?;
        Some(CertifiedStateSnapshotImpl {
            read_certified_state_duration_histogram,
            state,
            certification,
            hash_tree,
        })
    }

    /// Waits until the latest checkpoint is verified and its manifest persisted, so
    /// that a restart neither archives the checkpoint nor recomputes the manifest,
    /// checking every 100 ms. Returns right away if there is no checkpoint.
    ///
    /// Only looks at the latest checkpoint: if it came from state sync (which stays
    /// unverified until superseded, and is archived on restart), returns right away,
    /// even if an older checkpoint is still being validated.
    ///
    /// For shutting down: doesn't wait for the rest of the checkpoint work (resetting
    /// the tip, merging), which a replica about to exit doesn't need.
    pub fn wait_for_latest_checkpoint(&self) {
        let start = Instant::now();
        loop {
            let Some(height) = self
                .state_layout
                .unfiltered_checkpoint_heights()
                .ok()
                .and_then(|heights| heights.last().copied())
            else {
                return;
            };
            let unverified = matches!(
                self.state_layout.checkpoint_status(height),
                Ok(CheckpointStatus::UnverifiedRegular)
            );
            let has_manifest = self
                .states
                .read()
                .states_metadata
                .get(&height)
                .is_some_and(|metadata| metadata.bundled_manifest.is_some());
            if !unverified && has_manifest {
                // Publishing the manifest locks this before releasing the `states` lock
                // (under which we saw the manifest) and until the metadata is persisted.
                drop(self.persist_metadata_guard.lock().unwrap());
                info!(
                    self.log,
                    "Checkpoint @{} verified and its manifest persisted after {:?}",
                    height,
                    start.elapsed()
                );
                return;
            }
            info!(every_n_seconds => 5, self.log, "Waiting for checkpoint @{} to be verified and its manifest persisted", height);
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn update_latest_certified_height(
    latest_certified_height: &AtomicU64,
    metrics: &StateManagerMetrics,
    max_certified_height_tx: &watch::Sender<Height>,
    height: Height,
) {
    let latest_certified = update_latest_height(latest_certified_height, height);
    metrics.latest_certified_height.set(latest_certified as i64);
    max_certified_height_tx.send_if_modified(|h| {
        if height > *h {
            *h = height;
            true
        } else {
            false
        }
    });
}

fn initial_state(own_subnet_id: SubnetId, own_subnet_type: SubnetType) -> Labeled<ReplicatedState> {
    Labeled::new(
        StateManagerImpl::INITIAL_STATE_HEIGHT,
        ReplicatedState::new(own_subnet_id, own_subnet_type),
    )
}

fn crypto_hash_of_tree(t: &HashTree) -> CryptoHash {
    CryptoHash(t.root_hash().0.to_vec())
}

fn state_height_witness(
    lazy_tree: &LazyTree,
    hash_tree: &HashTree,
    metrics: &StateManagerMetrics,
) -> Witness {
    let _timer = metrics
        .checkpoint_op_duration
        .with_label_values(&["state_height_witness"])
        .start_timer();

    compute_state_height_witness(lazy_tree, hash_tree)
}

fn update_latest_height(cached: &AtomicU64, h: Height) -> u64 {
    let h = h.get();
    cached.fetch_max(h, Ordering::Relaxed).max(h)
}

/// Helper function to set metrics related to hash trees
fn update_hash_tree_metrics(hash_tree: &HashTree, metrics: &StateManagerMetrics) {
    let hash_tree_size = hash_tree.size();
    metrics.latest_hash_tree_size.set(hash_tree_size as i64);
    metrics
        .latest_hash_tree_max_index
        .set(hash_tree.max_index() as i64);
    metrics.hash_tree_size.observe(hash_tree_size as f64);
    metrics
        .hash_tree_reused_stubs
        .observe(hash_tree.reused_stubs() as f64);
    metrics
        .hash_tree_parallel_built_children
        .observe(hash_tree.parallel_built_children() as f64);
}

impl StateManager for StateManagerImpl {
    /// Note that this function intentionally does not use
    /// `latest_state_height()` to figure out if state at the requested height
    /// has been committed yet or not because `latest_state_height()` consults
    /// the disk to figure out what the latest state is.  So if the state at the
    /// requested height is only available on disk, there is still no snapshot
    /// of the state so the root_hash is not available.
    fn get_state_hash_at(&self, height: Height) -> Result<CryptoHashOfState, StateHashError> {
        let _timer = self
            .metrics
            .api_call_duration
            .with_label_values(&["get_state_hash_at"])
            .start_timer();

        let states = self.states.read();

        states
            .states_metadata
            .get(&height)
            .ok_or_else(|| match states.certifications_metadata.iter().next_back() {
                Some((key, _)) => {
                    if *key < height {
                        StateHashError::Transient(StateNotCommittedYet(height))
                    } else {
                        // If the state is older than the oldest state we still have,
                        // we report it as having been removed
                        let oldest_kept = states
                            .certifications_metadata
                            .iter()
                            .next()
                            .map(|(height, _)| *height)
                            .unwrap(); // certifications_metadata cannot be empty in this branch

                        if height < oldest_kept {
                            // The state might have been not fully certified in addition to
                            // being removed. We don't know anymore.
                            StateHashError::Permanent(StateRemoved(height))
                        } else {
                            StateHashError::Permanent(StateNotFullyCertified(height))
                        }
                    }
                }
                None => StateHashError::Transient(StateNotCommittedYet(height)),
            })
            .map(|metadata| metadata.root_hash().cloned())
            .transpose()
            .unwrap_or(Err(StateHashError::Transient(HashNotComputedYet(height))))
    }

    fn tip_height(&self) -> Height {
        self.states.read().tip_height
    }

    fn take_tip(&self) -> (Height, ReplicatedState) {
        let _timer = self
            .metrics
            .api_call_duration
            .with_label_values(&["take_tip"])
            .start_timer();

        let mut states = self.states.write();
        let tip_height = states.tip_height;
        let tip = states.tip.take().expect("failed to get TIP");

        let target_snapshot = match states.snapshots.back() {
            // The most recent available state is more recent than what we have in the tip,
            // because we are catching up.
            Some(snapshot) if snapshot.height > tip_height => snapshot.clone(),
            // The tip is the most recent state we know of, proceed with that.
            _ => {
                return (tip_height, tip);
            }
        };

        // The latest checkpoint is newer than tip.
        // This can happen when we replay blocks and sync states concurrently.
        //
        // We release the states write lock here because loading a checkpoint
        // can take a lot of time (many seconds), and we do not want to block
        // state readers (like HTTP handler) for too long.
        //
        // We are keeping a CheckpointLayout for the checkpoint that is becoming
        // the tip, in order to ensure that it does not get deleted.
        //
        // Note that we still will not call initialize_tip()
        // concurrently because only a thread that owns the tip can call
        // this function.
        //
        // This thread has already consumed states.tip, so a concurrent call to
        // take_tip() will fail on states.tip.take().
        //
        // In general, there should always be one thread that calls
        // take_tip() and commit_and_certify() — the state machine thread.

        let checkpoint_layout = states
            .states_metadata
            .get(&target_snapshot.height)
            .expect("Attempting to initialize tip from a non-checkpoint height")
            .checkpoint_layout
            .as_ref()
            .expect("Missing CheckpointLayout")
            .clone();

        states.tip_height = target_snapshot.height;
        std::mem::drop(states);

        let new_tip = initialize_tip(
            &self.log,
            &self.tip_channel,
            &target_snapshot,
            checkpoint_layout,
        );

        // This might still not be the latest version: there might have been
        // another successful state sync while we were updating the tip.
        // That is not a problem: we will handle this case later in commit_and_certify().
        (target_snapshot.height, new_tip)
    }

    fn take_tip_at(&self, height: Height) -> StateManagerResult<ReplicatedState> {
        let _timer = self
            .metrics
            .api_call_duration
            .with_label_values(&["take_tip_at"])
            .start_timer();

        let (tip_height, state) = self.take_tip();

        let mut states = self.states.write();
        assert!(states.tip.is_none());

        if height < tip_height {
            states.tip_height = tip_height;
            states.tip = Some(state);
            return Err(StateManagerError::StateRemoved(height));
        }
        if tip_height < height {
            states.tip_height = tip_height;
            states.tip = Some(state);
            return Err(StateManagerError::StateNotCommittedYet(height));
        }

        Ok(state)
    }

    fn fetch_state(
        &self,
        height: Height,
        root_hash: CryptoHashOfState,
        cup_interval_length: Height,
    ) {
        let _timer = self
            .metrics
            .api_call_duration
            .with_label_values(&["fetch_state"])
            .start_timer();

        match self.get_state_hash_at(height) {
            Ok(hash) => assert_eq!(
                hash, root_hash,
                "The hash of requested state {root_hash:?} at height {height} doesn't match the locally computed hash {hash:?}"
            ),
            Err(StateHashError::Transient(HashNotComputedYet(_))) => {
                // The state is already available, but we haven't finished
                // computing the hash yet.
            }
            Err(StateHashError::Permanent(StateRemoved(_))) => {
                // No need to fetch an old state, nothing to do.
                info!(
                    self.log,
                    "Requested fetch of an old state @{}, hash = {:?}", height, root_hash
                );
            }
            Err(StateHashError::Permanent(StateNotFullyCertified(_))) => {
                // This could trigger if we already have a local state at that height, but that height is not a checkpoint. This could possibly be a fatal log.
                error!(
                    self.log,
                    "Requested fetch of a state @{}, which was committed with `CertificationScope::Metadata`, hash = {:?}",
                    height,
                    root_hash
                );
            }
            Err(StateHashError::Transient(StateNotCommittedYet(_))) => {
                // Let's see if we already have this state locally.  This might
                // be the case if we are in subnet recovery mode and
                // re-introducing some old state with a new height.
                if let Some((checkpoint_height, manifest, meta_manifest)) =
                    self.find_checkpoint_by_root_hash(&root_hash)
                {
                    info!(
                        self.log,
                        "Copying checkpoint {} with root hash {:?} under new height {}",
                        checkpoint_height,
                        root_hash,
                        height
                    );

                    match self.state_layout.checkpoint_status(checkpoint_height) {
                        Ok(CheckpointStatus::Verified) => {}
                        Ok(
                            CheckpointStatus::UnverifiedRegular
                            | CheckpointStatus::UnverifiedStateSync,
                        ) => {
                            warn!(
                                self.log,
                                "Unverified checkpoint @{} cannot be cloned to a new checkpoint height.",
                                checkpoint_height
                            );
                            return;
                        }
                        Err(err) => {
                            warn!(
                                self.log,
                                "Checkpoint @{} does not exist but it is found in states metadata: {:?}",
                                checkpoint_height,
                                err
                            );
                            return;
                        }
                    }

                    // Clone the checkpoint if it is verified.
                    match self
                        .state_layout
                        .clone_checkpoint(checkpoint_height, height)
                    {
                        Ok(_) => {
                            let (state, cp_layout) = load_checkpoint(
                                &self.state_layout,
                                height,
                                &self.metrics,
                                self.own_subnet_type,
                                Arc::clone(&self.get_fd_factory()),
                            )
                            .expect("failed to load checkpoint");
                            self.on_synced_checkpoint(
                                state,
                                cp_layout,
                                manifest,
                                meta_manifest,
                                root_hash,
                            );
                            return;
                        }
                        Err(e) => {
                            warn!(
                                self.log,
                                "Failed to clone checkpoint {} => {}: {}",
                                checkpoint_height,
                                height,
                                e
                            );
                        }
                    }
                }

                // Normal path: we don't have the state locally, let's fetch it.
                let mut states = self.states.write();
                match &states.fetch_state {
                    None => {
                        info!(
                            self.log,
                            "Setting new target state to fetch: height = {}, hash = {:?}",
                            height,
                            root_hash
                        );
                        states.fetch_state = Some((height, root_hash, cup_interval_length));
                    }
                    Some((prev_height, prev_hash, _prev_cup_interval_length)) => {
                        use std::cmp::Ordering;

                        match prev_height.cmp(&height) {
                            Ordering::Less => {
                                info!(
                                    self.log,
                                    "Updating target state to fetch from {} to {}",
                                    prev_height,
                                    height
                                );
                                states.fetch_state = Some((height, root_hash, cup_interval_length))
                            }
                            Ordering::Equal => {
                                assert_eq!(
                                    *prev_hash, root_hash,
                                    "Requested to fetch the same state {height} twice with different hashes: first {prev_hash:?}, then {root_hash:?}"
                                );
                            }
                            Ordering::Greater => {
                                info!(
                                    self.log,
                                    "Ignoring request to fetch state {} below current target state {}",
                                    height,
                                    prev_height
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    fn list_state_hashes_to_certify(&self) -> Vec<StateHashMetadata> {
        let _timer = self
            .metrics
            .api_call_duration
            .with_label_values(&["list_state_hashes_to_certify"])
            .start_timer();

        self.states
            .read()
            .certifications_metadata
            .iter()
            .filter(|(_, metadata)| metadata.certification.is_none())
            .map(|(height, metadata)| StateHashMetadata {
                height: *height,
                hash: CryptoHashOfPartialState::from(metadata.certified_state_hash.clone()),
                height_witness: metadata.height_witness.clone(),
            })
            .collect()
    }

    fn list_state_heights_to_certify(&self) -> Vec<Height> {
        let _timer = self
            .metrics
            .api_call_duration
            .with_label_values(&["list_state_heights_to_certify"])
            .start_timer();

        let states = self.states.read();
        let tip_height = states.tip_height.get();
        let heights_with_certification_in_metadata: HashSet<_> = states
            .certifications_metadata
            .iter()
            .filter_map(|(height, metadata)| {
                if metadata.certification.is_some() {
                    Some(height)
                } else {
                    None
                }
            })
            .cloned()
            .collect();
        let heights_with_certification: HashSet<_> =
            states.certifications.keys().cloned().collect();
        drop(states);

        let fast_forward_height = self.fast_forward_height.load(Ordering::Relaxed);
        let state_heights = tip_height
            ..min(
                tip_height + MAX_FUTURE_HEIGHTS_TO_CERTIFY,
                fast_forward_height,
            );
        state_heights
            .into_iter()
            .map(Height::new)
            .filter(|h| {
                !heights_with_certification_in_metadata.contains(h)
                    && !heights_with_certification.contains(h)
            })
            .collect()
    }

    fn deliver_state_certification(&self, certification: Certification) {
        let _timer = self
            .metrics
            .api_call_duration
            .with_label_values(&["deliver_state_certification"])
            .start_timer();
        let certification_height = certification.height;
        let mut states = self.states.write();
        if let Some(metadata) = states
            .certifications_metadata
            .get_mut(&certification.height)
        {
            let hash = metadata.certified_state_hash.clone();
            if certification.signed.content.hash.get_ref() != &hash {
                if let Err(err) = self
                    .state_layout
                    .create_diverged_state_marker(certification_height)
                {
                    error!(
                        self.log,
                        "Failed to mark state @{} diverged: {}", certification_height, err
                    );
                }
                panic!(
                    "delivered certification has invalid hash, expected {:?}, received {:?}",
                    hash, certification.signed.content.hash
                );
            }

            update_latest_certified_height(
                &self.latest_certified_height,
                &self.metrics,
                &self.max_certified_height_tx,
                certification_height,
            );

            if let Some((_, certification_requested_at)) = metadata.hash_tree {
                self.metrics
                    .certification_duration
                    .observe(certification_requested_at.elapsed().as_secs_f64());
            }

            metadata.certification = Some(certification);

            for (_, certification_metadata) in states
                .certifications_metadata
                .range_mut(Self::INITIAL_STATE_HEIGHT..certification_height)
            {
                if let Some((tree, _)) = certification_metadata.hash_tree.take() {
                    self.deallocator_thread.send(Box::new(tree));
                }
            }
        } else {
            let height = certification.height;
            states.certifications.insert(height, certification);
        }
    }

    /// This method instructs the state manager that Consensus doesn't need
    /// any states strictly lower than the specified `height`.  The
    /// implementation purges some of these states using the heuristic
    /// described below.
    ///
    /// # Notation
    ///
    ///  * *OCK* stands for "Oldest verified Checkpoint to Keep". This is the height of
    ///    the latest verified checkpoint ≤ H passed to `remove_states_below`.
    ///  * *LSH* stands for "Latest State Height". This is the latest state that
    ///    the state manager has.
    ///  * *LCH* stands for "Latest verified Checkpoint Height". This is the height of
    ///    the latest verified checkpoint that the state manager created.
    ///  * *CHS* stands for "verified CHeckpoint Heights". These are heights of all the
    ///    verified checkpoints available.
    ///
    /// # Heuristic
    ///
    /// We remove all states with heights greater than 0 and smaller than
    /// `min(LSH, H)` while keeping all the checkpoints more recent or equal
    /// to OCK together with the most recent checkpoint.
    ///
    /// ```text
    ///   removed_states(H) := (0, min(LSH, H))
    ///                        \ { ch | ch ∈ CHS ∧ ch >= OCK }
    ///                        \ { max(CHS) }
    ///  ```
    ///
    /// # Rationale
    ///
    /// * We can only remove states strictly lower than LSH because the replica won't
    ///   be able to make progress otherwise. It's quite normal for Consensus to be
    ///   slightly ahead of execution, so we can't blindly remove everything that
    ///   Consensus doesn't need anymore.
    ///
    /// * When state manager restarts, it needs to load the oldest checkpoint to keep,
    ///   see Note [Oldest Required State Recovery]. Therefore, we keep the
    ///   oldest checkpoint to keep and more recent checkpoints.
    ///
    /// * We keep the (EXTRA_CHECKPOINTS_TO_KEEP + 1) most recent checkpoints to increase
    ///   average checkpoint lifetime. The larger the lifetime, the more time other nodes
    ///   have to sync states.
    ///
    /// * We always keep the latest certified state
    fn remove_states_below(&self, requested_height: Height) {
        let _timer = self
            .metrics
            .api_call_duration
            .with_label_values(&["remove_states_below"])
            .start_timer();

        let checkpoint_heights: BTreeSet<Height> = self.checkpoint_heights().into_iter().collect();

        // The latest state must be kept.
        let latest_state_height = self.latest_state_height();
        let oldest_height_to_keep = latest_state_height
            .min(requested_height)
            .max(Height::new(1));

        let oldest_checkpoint_to_keep = if checkpoint_heights.is_empty() {
            Self::INITIAL_STATE_HEIGHT
        } else {
            // The latest checkpoint below or at the requested height will also be kept
            // because the state manager needs to load from it when restarting.
            let oldest_checkpoint_to_keep = checkpoint_heights
                .iter()
                .filter(|x| **x <= requested_height)
                .max()
                .copied()
                .unwrap_or(requested_height);

            // Keep extra checkpoints for state sync.
            checkpoint_heights
                .iter()
                .rev()
                .take(EXTRA_CHECKPOINTS_TO_KEEP + 1)
                .copied()
                .min()
                .unwrap_or(oldest_height_to_keep)
                .min(oldest_height_to_keep)
                .min(oldest_checkpoint_to_keep)
        };

        // The public interface does not protect extra states, so we pass an empty set here.
        self.remove_states_below_impl(
            requested_height,
            oldest_height_to_keep,
            Some(oldest_checkpoint_to_keep),
            &BTreeSet::new(),
        );
    }

    /// Variant of `remove_states_below()` that only removes states committed with
    /// partial certification scope.
    ///
    /// The heights in `extra_heights_to_keep` only apply to this call.
    ///
    /// The following states are NOT removed:
    /// * Any state with height >= min(requested_height, latest state height)
    /// * Checkpoint heights
    /// * The latest state
    /// * The latest certified state
    /// * State 0
    /// * Specified extra heights to keep
    fn remove_inmemory_states_below(
        &self,
        requested_height: Height,
        extra_heights_to_keep: &BTreeSet<Height>,
    ) {
        let _timer = self
            .metrics
            .api_call_duration
            .with_label_values(&["remove_inmemory_states_below"])
            .start_timer();

        let requested_height = min(requested_height, self.latest_state_height());

        // The latest state must be kept.
        let latest_state_height = self.latest_state_height();
        let oldest_height_to_keep = latest_state_height
            .min(requested_height)
            .max(Height::new(1));

        // Log how Consensus calls this API when it has some extra states to keep.
        if !extra_heights_to_keep.is_empty() {
            info!(
                self.log,
                "Removing in-memory states below {} except for {:?}",
                requested_height,
                extra_heights_to_keep,
            );

            let states = self.states.read();
            let checkpoint_heights_below_oldest_height_to_keep: BTreeSet<Height> = states
                .snapshots
                .iter()
                .map(|snapshot| snapshot.height)
                .filter(|height| {
                    states.states_metadata.contains_key(height) && *height < oldest_height_to_keep
                })
                .collect();
            drop(states);

            // Memory usage can be saved by removing them if they are not protected by `extra_heights_to_keep`.
            // Log these potential removal candidates and evaluate them against `extra_heights_to_keep` before actual removal in future versions.
            if !checkpoint_heights_below_oldest_height_to_keep.is_empty() {
                info!(
                    self.log,
                    "In-memory states at checkpoint heights {:?} are candidates for removal in future.",
                    checkpoint_heights_below_oldest_height_to_keep,
                );
            }
        }

        self.remove_states_below_impl(
            requested_height,
            oldest_height_to_keep,
            None,
            extra_heights_to_keep,
        );
    }

    /// Notify the state manager that it could skip cloning and hashing the state
    /// at heights strictly less than the specified `height`.
    fn update_fast_forward_height(&self, height: Height) {
        let fast_forward_height = update_latest_height(&self.fast_forward_height, height);
        self.metrics
            .fast_forward_height
            .set(fast_forward_height as i64);
    }

    fn commit_and_certify(
        &self,
        mut state: Self::State,
        scope: CertificationScope,
        batch_summary: Option<BatchSummary>,
    ) {
        let _timer = self
            .metrics
            .api_call_duration
            .with_label_values(&["commit_and_certify"])
            .start_timer();

        let states = self.states.read();
        let (prev_height, height) = {
            let prev_height = states.tip_height;
            let height = prev_height.increment();
            (prev_height, height)
        };

        self.populate_extra_metadata(&mut state);

        // Get the previous state hash either from consensus via certifications (if we are catching up)
        // or wait for the hashing thread to finish computing it.
        let maybe_hash = states
            .certifications
            .get(&prev_height)
            .map(|x| x.signed.content.hash.clone().get());
        drop(states);
        let prev_state_hash = if let Some(hash) = maybe_hash {
            hash
        } else {
            // At prev_height 0, we don't have a hash yet, so we have to compute it.
            if prev_height.get() == 0 {
                let states = self.states.read();
                let initial_snapshot = &states
                    .snapshots
                    .front()
                    .expect("Initial state should always be present in states.snapshots.");
                debug_assert_eq!(initial_snapshot.height.get(), 0);
                let initial_state = &initial_snapshot.state;
                let certification = StateManagerImpl::compute_certification_metadata(
                    initial_state,
                    prev_height,
                    None,
                    &self.metrics,
                    &self.log,
                )
                .unwrap_or_else(|err| fatal!(self.log, "Failed to compute hash tree: {:?}", err));
                certification.certified_state_hash.clone()
            } else {
                // Wait for the hashing thread.
                let (sender, recv) = bounded(1);
                self.hash_channel
                    .send(HashRequest::Wait { sender })
                    .expect("Failed to send `Wait` to hash channel");
                recv.recv().expect("Failed to wait for hash channel");
                // After awaiting the hashing thread, snapshot and certification_metadata
                // must have an entry at prev_height.
                let states = self.states.read();
                if let Some(cert_md) = states.certifications_metadata.get(&prev_height) {
                    cert_md.certified_state_hash.clone()
                } else {
                    fatal!(
                        self.log,
                        "Previous state hash was not available after awaiting the hash thread. This is a bug."
                    );
                }
            }
        };
        // Write the previous state hash to the state.
        state.metadata.prev_state_hash = Some(CryptoHashOfPartialState::from(prev_state_hash));

        if let CertificationScope::Metadata = scope {
            // We want to balance writing too many overlay files with having too many unflushed pages at
            // checkpoint time, when we always flush all remaining pages while blocking. As a compromise,
            // we flush all pages `NUM_ROUNDS_BEFORE_CHECKPOINT_TO_WRITE_OVERLAY` rounds before each
            // checkpoint, giving us roughly that many seconds to write these overlay files in the background.
            if let Some(batch_summary) = batch_summary
                && batch_summary
                    .next_checkpoint_height
                    .get()
                    .saturating_sub(height.get())
                    == NUM_ROUNDS_BEFORE_CHECKPOINT_TO_WRITE_OVERLAY
            {
                flush_checkpoint_ops_and_page_maps(&mut state, height, &self.tip_channel);
            }
        }

        // Re-establish strict hot/cold partitioning of canister states. Mutations
        // during the round may have left canisters that are now cold in `hot`. The
        // partition must be canonical at checkpoint time so that a replica continuing
        // through a checkpoint and one (re)starting from it agree on the partition.
        self.metrics
            .hot_canisters_count
            .observe(state.canister_states().hot_len() as f64);
        state.repartition_canister_states();

        // Like the repartitioning above, this must stay unconditional: the aggregate
        // is derived from the canisters at checkpoint load, so refreshing it here,
        // right before the state is hashed, is what makes a replica that restarts
        // from the checkpoint agree with one that keeps running.
        state.refresh_consumed_cycles();

        let assert_tip_is_none = |states: &SharedState| {
            // The following assert validates that we don't have two clients
            // modifying TIP at the same time and that each commit_and_certify()
            // is preceded by a call to take_tip().
            if states.tip.is_some() {
                fatal!(
                    self.log,
                    "Attempt to commit state not borrowed from this StateManager, height = {}, tip_height = {}",
                    height,
                    states.tip_height,
                );
            }
        };

        // If the node is catching up (`height.get() < fast_forward_height`)
        // and this is not a checkpoint height (`matches!(scope, CertificationScope::Metadata)`),
        // and the state hash @ height is present in states.certifications (via consensus),
        // then we do not clone, do not hash, and do not store the state and certification metadata.
        // This optimization is skipped every `MAX_CONSECUTIVE_ROUNDS_WITHOUT_STATE_CLONING_AND_HASHING` heights
        // so that we always have a reasonably "recent" state snapshot and
        // its certification metadata available.
        let maybe_delivered_certification = {
            // Scope to drop this lock.
            let mut states = self.states.write();
            let maybe_delivered_certification = states.certifications.get(&height).cloned();
            let fast_forward_height = self.fast_forward_height.load(Ordering::Relaxed);
            if matches!(scope, CertificationScope::Metadata)
                && height.get() < fast_forward_height
                && !height
                    .get()
                    .is_multiple_of(MAX_CONSECUTIVE_ROUNDS_WITHOUT_STATE_CLONING_AND_HASHING)
            {
                if maybe_delivered_certification.is_some() {
                    #[cfg(debug_assertions)]
                    check_certifications_metadata_snapshots_and_states_metadata_are_consistent(
                        &states,
                    );

                    assert_tip_is_none(&states);

                    self.metrics.no_state_clone_count.inc();

                    states.tip_height = height;
                    states.tip = Some(state);
                    return;
                } else {
                    self.metrics.skip_optimization_missing_cert_count.inc();
                }
            }
            maybe_delivered_certification
        };

        self.metrics
            .tip_handler_queue_length
            .set(self.tip_channel.len() as i64);

        let mut state_metadata: Option<StateMetadata> = None;
        let mut follow_up_tip_requests = Vec::new();

        let state = match scope {
            CertificationScope::Full => {
                let CreateCheckpointResult {
                    state,
                    state_metadata: metadata,
                    tip_requests,
                } = self.create_checkpoint_and_switch(state, height);
                state_metadata = Some(metadata);
                follow_up_tip_requests = tip_requests;

                state
            }
            CertificationScope::Metadata => Arc::new(state),
        };

        // Kick off hashing of the new state. This will also compare the result with the
        // delivered hash, if present, in order to detect divergence. For checkpointing
        // heights, the hash thread also inserts `state_metadata` into `states_metadata`
        // under the same write lock as `certifications_metadata`, so the two maps stay
        // consistent.
        let hash_req = HashRequest::HashState {
            state: Arc::clone(&state),
            states: Arc::clone(&self.states),
            latest_state_height: Arc::clone(&self.latest_state_height),
            latest_certified_height: Arc::clone(&self.latest_certified_height),
            height,
            latest_height_update_time: Arc::clone(&self.latest_height_update_time),
            reference_certification: Box::new(maybe_delivered_certification),
            scope: scope.clone(),
            max_certified_height_tx: Arc::clone(&self.max_certified_height_tx),
            state_metadata,
        };
        self.hash_channel.send(hash_req).unwrap();

        // This step is expensive, so we do it before the write lock for `states`.
        let next_tip = {
            let _timer = self
                .metrics
                .checkpoint_op_duration
                .with_label_values(&["copy_state"])
                .start_timer();
            (height, state.deref().clone())
        };

        // For checkpoint heights, we await the state hash immediately. This is also what
        // ensures that `states_metadata` has been populated by the hash thread before we
        // read it below.
        // Note: This must not be called while a write lock to `states` is being held.
        if scope == CertificationScope::Full {
            self.flush_hash_channel();
        }

        let mut states = self.states.write();
        #[cfg(debug_assertions)]
        check_certifications_metadata_snapshots_and_states_metadata_are_consistent(&states);

        assert_tip_is_none(&states);

        self.metrics
            .resident_state_count
            .set(states.snapshots.len() as i64);

        // The next call to take_tip() will take care of updating the
        // tip if needed.
        states.tip_height = next_tip.0;
        states.tip = Some(next_tip.1);
        // For `Full` scope, `states_metadata` is persisted when the checkpoint's manifest is
        // published.
        drop(states);
        for req in follow_up_tip_requests {
            self.tip_channel
                .send(req)
                .expect("failed to send tip request");
        }

        // `ReplicatedStateMetrics::observe()` and `ReplicatedStateInvariants::check()`
        // only update Prometheus metrics, so defer them to a background thread to keep
        // them off the critical path.
        let is_checkpoint_round = scope == CertificationScope::Full;
        self.replicated_state_metrics_thread
            .enqueue_observe_and_check(state, height, is_checkpoint_round, &self.log);
    }

    fn report_diverged_checkpoint(&self, height: Height) {
        let mut states = self.states.write();
        // Unverified checkpoints should also be considered when removing checkpoints higher than the diverged height.
        let heights = self
            .state_layout
            .unfiltered_checkpoint_heights()
            .unwrap_or_else(|err| {
                fatal!(
                    &self.log,
                    "Failed to retrieve unfiltered checkpoint heights: {:?}",
                    err
                )
            });

        info!(self.log, "Moving diverged checkpoint @{}", height);
        if let Err(err) = self.state_layout.mark_checkpoint_diverged(height) {
            error!(
                self.log,
                "Failed to mark checkpoint @{} diverged: {}", height, err
            );
        }
        // At this point we broke quite few assumptions by removing files outside the
        // Tip thread, so Tip thread may panic if it tries to do some work with the checkpoint
        // files.
        // But the rename is atomic, and all the work past this comment is optional. If we don't
        // remove further diverged checkpoint, we crash again at the next startup but each restart
        // we do progress by removing the diverged checkpoints.
        // The metadata part is for performance.
        for h in heights {
            if h > height {
                info!(self.log, "Removing diverged checkpoint @{}", h);
                if let Err(err) = self.state_layout.force_remove_checkpoint(h) {
                    error!(
                        self.log,
                        "Failed to remove diverged checkpoint @{}: {}", h, err
                    );
                }
            }
        }

        states.states_metadata.split_off(&height);

        self.release_lock_and_persist_metadata(states);

        panic_with_replica_diverged_at_height(height);
    }
}

enum HashRequest {
    HashState {
        state: Arc<ReplicatedState>,
        states: Arc<parking_lot::RwLock<SharedState>>,
        latest_state_height: Arc<AtomicU64>,
        latest_certified_height: Arc<AtomicU64>,
        height: Height,
        latest_height_update_time: Arc<Mutex<Instant>>,
        /// A certification from consensus. If `Some`, we compare it with the state hash
        /// we calculate and panic on divergence. It should be `Some` whenever we are catching up and could
        /// skip hashing, but we do hash anyway because we are at a height which is a multiple of
        /// `MAX_CONSECUTIVE_ROUNDS_WITHOUT_STATE_CLONING`.
        reference_certification: Box<Option<Certification>>,
        scope: CertificationScope,
        max_certified_height_tx: Arc<watch::Sender<Height>>,
        /// For checkpointing heights, the `StateMetadata` to insert into `states_metadata`
        /// atomically with `certifications_metadata` (i.e. under the same write lock on
        /// `SharedState`). This guarantees that after the hash thread has processed the
        /// request, both metadata maps contain a consistent entry for `height`.
        state_metadata: Option<StateMetadata>,
    },
    /// Wait for the message to be executed and notify back via `sender`.
    Wait { sender: Sender<()> },
}

fn spawn_hash_thread(
    state_layout: StateLayout,
    metrics: StateManagerMetrics,
    log: ReplicaLogger,
) -> (JoinOnDrop<()>, Sender<HashRequest>) {
    #[allow(clippy::disallowed_methods)]
    let (hash_req_sender, receiver) = unbounded();
    let handle = JoinOnDrop::new(
        std::thread::Builder::new()
            .name("HashThread".to_string())
            .spawn(move || {
                while let Ok(req) = receiver.recv() {
                    match req {
                        HashRequest::HashState {
                            state,
                            states,
                            latest_state_height,
                            latest_certified_height,
                            height,
                            latest_height_update_time,
                            reference_certification,
                            scope,
                            max_certified_height_tx,
                            state_metadata,
                        } => {
                            // Reuse the most recent resident hash tree as a baseline: the state being
                            // hashed derives from it via copy-on-write, so unchanged stubbed subtrees share
                            // the same underlying `Arc` and can be reused directly.
                            let baseline = states
                                .read()
                                .certifications_metadata
                                .last_key_value()
                                .and_then(|(_, md)| {
                                    md.hash_tree.as_ref().map(|(tree, _)| Arc::clone(tree))
                                });
                            let mut certification_metadata =
                                StateManagerImpl::compute_certification_metadata(
                                    &state,
                                    height,
                                    baseline.as_deref(),
                                    &metrics,
                                    &log,
                                )
                                .unwrap_or_else(|err| {
                                    fatal!(log, "Failed to compute hash tree: {:?}", err)
                                });
                            if scope == CertificationScope::Full {
                                info!(
                                    log,
                                    "Certification hash for height {}: {:?}",
                                    height,
                                    certification_metadata.certified_state_hash
                                );
                            }
                            let hash = &certification_metadata.certified_state_hash;

                            // Closure to compare computed hash with potential hashes from other sources.
                            let assert_prev_hash_matches = |prev_hash: &CryptoHash, msg: &str| {
                                if prev_hash != hash {
                                    if let Err(err) = state_layout.create_diverged_state_marker(height) {
                                        error!(
                                            log,
                                            "Failed to mark state @{} diverged: {}", height, err
                                        );
                                    }
                                    panic!(
                                        "Committed state @{height} with hash {hash:?} which is different from {msg} hash {prev_hash:?}"
                                    );
                                }
                            };
                            // If a reference hash from consensus is available, check if we agree.
                            if let Some(ref cert) = *reference_certification {
                                let delivered_hash = cert.signed.content.hash.as_ref();
                                assert_prev_hash_matches(delivered_hash, "delivered");
                                // If we do agree, write the certification to the metadata, so that consensus does
                                // not have to deliver it again.
                                certification_metadata.certification = *reference_certification;
                            }

                            // It's possible that we already computed this state before. We
                            // validate that hashes agree to spot bugs causing non-determinism as
                            // early as possible.
                            let mut states = states.write();
                            if let Some(prev_metadata) = states.certifications_metadata.get(&height) {
                                let prev_hash = &prev_metadata.certified_state_hash;
                                assert_prev_hash_matches(prev_hash, "previously computed");
                            }

                            // For checkpointing heights, insert `states_metadata` under the same
                            // write lock as `certifications_metadata`, so the two maps are always
                            // consistent. We use `or_insert` so that an existing entry (e.g.
                            // populated by state sync) is preserved. It is persisted when its
                            // manifest is published.
                            if let Some(state_metadata) = state_metadata {
                                states
                                    .states_metadata
                                    .entry(height)
                                    .or_insert(state_metadata);
                            }

                            // Add state and hash to snapshots and certification_metadata
                            if !states
                                .snapshots
                                .iter()
                                .any(|snapshot| snapshot.height == height)
                            {
                                states.snapshots.push_back(Snapshot {
                                    height,
                                    state: Arc::clone(&state),
                                });
                                states
                                    .snapshots
                                    .make_contiguous()
                                    .sort_by_key(|snapshot| snapshot.height);

                                let has_certification =
                                    certification_metadata.certification.is_some();
                                states
                                    .certifications_metadata
                                    .insert(height, certification_metadata);
                                let latest_height =
                                    update_latest_height(&latest_state_height, height);

                                metrics.max_resident_height.set(latest_height as i64);
                                {
                                    let mut last_height_update_time = latest_height_update_time
                                        .lock()
                                        .expect("Failed to lock last height update time.");
                                    let now = Instant::now();
                                    metrics
                                        .height_update_time_seconds
                                        .observe((now - *last_height_update_time).as_secs_f64());
                                    *last_height_update_time = now;
                                }
                                // Only update the certified height and notify the channel if the
                                // certification is actually being stored. We must not fire the channel
                                // when the snapshot already existed (e.g., due to state sync), because
                                // in that case `certification_metadata` is not updated and the
                                // certified state at this height would not be available.
                                if has_certification {
                                    update_latest_certified_height(
                                        &latest_certified_height,
                                        &metrics,
                                        &max_certified_height_tx,
                                        height,
                                    );
                                }
                            }
                        }
                        HashRequest::Wait { sender } => {
                            sender.send(()).unwrap();
                        }
                    }
                }
            })
            .unwrap(),
    );
    (handle, hash_req_sender)
}

impl StateManagerImpl {
    /// After this method terminates, both `SharedState.snapshots` and `SharedState.certification_metadata`
    /// at the height from the previous `commit_and_certify` are populated. It also updates `latest_state_height`
    /// to the maximum of the value before and the committed height. It may also update `latest_certified_state_height`.
    ///
    /// This used to happen synchronously inside `commit_and_certify`, but now happens in the hash thread
    /// at an unpredictable time.
    ///
    /// Note: Do not call this function while the calling scope holds a write lock to `SharedState`.
    pub fn flush_hash_channel(&self) {
        let (sender, recv) = bounded(1);
        self.hash_channel
            .send(HashRequest::Wait { sender })
            .expect("failed to send Wait message to hashing thread");
        recv.recv().expect("failed to wait for hashing thread");
    }
}

struct CertifiedStateSnapshotImpl {
    certification: Certification,
    state: Arc<ReplicatedState>,
    hash_tree: Arc<HashTree>,
    read_certified_state_duration_histogram: Histogram,
}

impl CertifiedStateSnapshot for CertifiedStateSnapshotImpl {
    type State = ReplicatedState;

    fn get_state(&self) -> &Self::State {
        &self.state
    }

    fn get_height(&self) -> Height {
        self.certification.height
    }

    fn read_certified_state_with_exclusion(
        &self,
        paths: &LabeledTree<()>,
        exclusion: Option<&MatchPatternPath>,
    ) -> Option<(MixedHashTree, Certification)> {
        let _timer = self.read_certified_state_duration_histogram.start_timer();

        let mixed_hash_tree = {
            let lazy_tree = replicated_state_as_lazy_tree(self.get_state(), self.get_height());
            let partial_tree = materialize_partial(&lazy_tree, paths, exclusion.map(|v| &v[..]));
            self.hash_tree.witness::<MixedHashTree>(&partial_tree)
        }
        .ok()?;

        debug_assert_eq!(
            crypto_hash_of_partial_state(&mixed_hash_tree.digest()),
            self.certification.signed.content.hash,
            "produced invalid hash tree {:?} for paths {:?}, full hash tree: {:?}",
            mixed_hash_tree,
            paths,
            self.hash_tree
        );

        Some((mixed_hash_tree, self.certification.clone()))
    }
}

impl StateReader for StateManagerImpl {
    type State = ReplicatedState;

    fn latest_state_height(&self) -> Height {
        Height::new(self.latest_state_height.load(Ordering::Relaxed))
    }

    fn latest_certified_height(&self) -> Height {
        Height::new(self.latest_certified_height.load(Ordering::Relaxed))
    }

    fn get_latest_state(&self) -> Labeled<Arc<Self::State>> {
        let _timer = self
            .metrics
            .api_call_duration
            .with_label_values(&["get_latest_state"])
            .start_timer();

        self.states
            .read()
            .snapshots
            .back()
            .map(|snapshot| Labeled::new(snapshot.height, snapshot.state.clone()))
            .unwrap_or_else(|| {
                Labeled::new(
                    Self::INITIAL_STATE_HEIGHT,
                    Arc::new(initial_state(self.own_subnet_id, self.own_subnet_type).take()),
                )
            })
    }

    fn get_latest_certified_state(&self) -> Option<Labeled<Arc<Self::State>>> {
        let reader = self.certified_state_reader()?;

        Some(Labeled::new(reader.get_height(), reader.state))
    }

    fn get_state_at(&self, height: Height) -> StateManagerResult<Labeled<Arc<Self::State>>> {
        let _timer = self
            .metrics
            .api_call_duration
            .with_label_values(&["get_state_at"])
            .start_timer();

        if self.latest_state_height() < height {
            return Err(StateManagerError::StateNotCommittedYet(height));
        }
        match self.states.read().snapshots.iter().find_map(|snapshot| {
            (snapshot.height == height).then(|| Labeled::new(height, snapshot.state.clone()))
        }) {
            Some(state) => Ok(state),
            // In normal operation, getting in-memory states should not fall back to loading checkpoints.
            None => match load_checkpoint(
                &self.state_layout,
                height,
                &self.metrics,
                self.own_subnet_type,
                Arc::clone(&self.get_fd_factory()),
            ) {
                Ok((state, _)) => {
                    self.metrics
                        .state_manager_error_count
                        .with_label_values(&["state_fallback_to_checkpoint"])
                        .inc();
                    warn!(
                        self.log,
                        "State @{} unavailable in memory; fallback to checkpoint succeeded.",
                        height
                    );

                    Ok(Labeled::new(height, Arc::new(state)))
                }
                Err(CheckpointError::NotFound(_)) => Err(StateManagerError::StateRemoved(height)),
                Err(err) => {
                    self.metrics
                        .state_manager_error_count
                        .with_label_values(&["state_fallback_to_checkpoint"])
                        .inc();
                    warn!(
                        self.log,
                        "State @{} unavailable in memory; fallback to checkpoint failed.", height
                    );

                    self.metrics
                        .state_manager_error_count
                        .with_label_values(&["recover_checkpoint"])
                        .inc();
                    error!(self.log, "Failed to recover state @{}: {}", height, err);

                    Err(StateManagerError::StateRemoved(height))
                }
            },
        }
    }

    fn read_certified_state_with_exclusion(
        &self,
        paths: &LabeledTree<()>,
        exclusion: Option<&MatchPatternPath>,
    ) -> Option<(Arc<Self::State>, MixedHashTree, Certification)> {
        let reader = self.certified_state_reader()?;
        let (mixed_hash_tree, certification) =
            reader.read_certified_state_with_exclusion(paths, exclusion)?;

        Some((reader.state, mixed_hash_tree, certification))
    }

    fn get_certified_state_snapshot(
        &self,
    ) -> Option<Box<dyn CertifiedStateSnapshot<State = Self::State> + 'static>> {
        self.certified_state_reader()
            .map(|reader| Box::new(reader) as Box<_>)
    }
}

impl CertifiedStreamStore for StateManagerImpl {
    fn encode_certified_stream_slice(
        &self,
        remote_subnet: SubnetId,
        witness_begin: Option<StreamIndex>,
        msg_begin: Option<StreamIndex>,
        msg_limit: Option<usize>,
        byte_limit: Option<usize>,
    ) -> Result<CertifiedStreamSlice, EncodeStreamError> {
        match (witness_begin, msg_begin) {
            (None, None) => {}
            (Some(witness_begin), Some(msg_begin)) if witness_begin <= msg_begin => {}
            _ => {
                return Err(EncodeStreamError::InvalidSliceIndices {
                    witness_begin,
                    msg_begin,
                });
            }
        }

        let _timer = self
            .metrics
            .api_call_duration
            .with_label_values(&["encode_certified_stream"])
            .start_timer();

        let (state, certification, hash_tree) = self
            .latest_certified_state()
            .ok_or(EncodeStreamError::NoStreamForSubnet(remote_subnet))?;

        let stream = state
            .get_stream(&remote_subnet)
            .ok_or(EncodeStreamError::NoStreamForSubnet(remote_subnet))?;

        let validate_slice_begin = |begin| {
            if begin < stream.messages_begin() || stream.messages_end() < begin {
                return Err(EncodeStreamError::InvalidSliceBegin {
                    slice_begin: begin,
                    stream_begin: stream.messages_begin(),
                    stream_end: stream.messages_end(),
                });
            }
            Ok(())
        };
        let msg_from = msg_begin.unwrap_or_else(|| stream.messages_begin());
        validate_slice_begin(msg_from)?;
        let witness_from = witness_begin.unwrap_or(msg_from);
        validate_slice_begin(witness_from)?;

        let to = msg_limit
            .map(|n| msg_from + StreamIndex::new(n as u64))
            .filter(|end| end <= &stream.messages_end())
            .unwrap_or_else(|| stream.messages_end());

        let (slice_as_tree, to) = stream_encoding::encode_stream_slice(
            &state,
            certification.height,
            remote_subnet,
            msg_from,
            to,
            byte_limit,
            // For full slices, include one message (if any) regardless of `byte_limit`.
            witness_from == msg_from,
        );

        let witness_partial_tree =
            stream_encoding::stream_slice_partial_tree(remote_subnet, witness_from, to);
        let witness = hash_tree
            .witness::<Witness>(&witness_partial_tree)
            .expect("Failed to generate witness.");

        Ok(CertifiedStreamSlice {
            payload: stream_encoding::encode_tree(slice_as_tree),
            merkle_proof: v1::Witness::proxy_encode(witness),
            certification: certification.signed,
        })
    }

    fn decode_certified_stream_slice(
        &self,
        remote_subnet: SubnetId,
        registry_version: RegistryVersion,
        certified_slice: &CertifiedStreamSlice,
    ) -> Result<StreamSlice, DecodeStreamError> {
        let _timer = self
            .metrics
            .api_call_duration
            .with_label_values(&["decode_certified_stream"])
            .start_timer();

        fn verify_recomputed_digest(
            verifier: &Arc<dyn Verifier>,
            remote_subnet: SubnetId,
            certification: &SignedCertificationContent,
            registry_version: RegistryVersion,
            digest: Digest,
            metrics: &StateManagerMetrics,
            #[allow(unused_variables)] log: &ReplicaLogger,
            #[allow(unused_variables)] malicious_flags: &MaliciousFlags,
        ) -> bool {
            #[cfg(feature = "malicious_code")]
            let certification = &maliciously_alter_certified_hash(
                certification.clone(),
                malicious_flags,
                &remote_subnet,
                log,
            );

            let hash_matches = digest.as_bytes() == certification.content.hash.get_ref().0;
            let verification_status =
                verifier.validate(remote_subnet, certification, registry_version);
            let signature_verifies = verification_status.is_ok();

            metrics.observe_decode_slice_hash_comparison(hash_matches);
            metrics.observe_decode_slice_signature_verification(signature_verifies);

            hash_matches && signature_verifies
        }

        let tree = stream_encoding::decode_labeled_tree(&certified_slice.payload)?;

        let witness = v1::Witness::proxy_decode(&certified_slice.merkle_proof).map_err(|e| {
            DecodeStreamError::SerializationError(format!("Failed to deserialize witness: {e:?}"))
        })?;

        let digest = recompute_digest(&tree, &witness).map_err(|e| {
            DecodeStreamError::SerializationError(format!("Failed to recompute digest: {e:?}"))
        })?;

        if !verify_recomputed_digest(
            &self.verifier,
            remote_subnet,
            &certified_slice.certification,
            registry_version,
            digest,
            &self.metrics,
            &self.log,
            &self.malicious_flags,
        ) {
            return Err(DecodeStreamError::InvalidSignature(remote_subnet));
        }

        // `decode_slice_from_tree()` already checks internally whether the
        // slice only contains a stream for a single destination subnet.
        let (subnet_id, slice) = stream_encoding::decode_slice_from_tree(&tree)?;

        if subnet_id != self.own_subnet_id {
            return Err(DecodeStreamError::InvalidDestination {
                sender: remote_subnet,
                receiver: subnet_id,
            });
        }

        Ok(slice)
    }

    fn decode_valid_certified_stream_slice(
        &self,
        certified_slice: &CertifiedStreamSlice,
    ) -> Result<StreamSlice, DecodeStreamError> {
        let (_subnet, slice) = stream_encoding::decode_stream_slice(&certified_slice.payload)?;
        Ok(slice)
    }

    fn subnets_with_certified_streams(&self) -> Vec<SubnetId> {
        self.get_latest_state()
            .get_ref()
            .subnets_with_available_streams()
    }
}

#[cfg(feature = "malicious_code")]
fn maliciously_alter_certified_hash(
    mut certification: SignedCertificationContent,
    malicious_flags: &MaliciousFlags,
    remote_subnet: &SubnetId,
    log: &ReplicaLogger,
) -> SignedCertificationContent {
    if malicious_flags.maliciously_alter_certified_hash {
        info!(
            log,
            "[MALICIOUS] Corrupting root hash of certification in stream slice from {}",
            remote_subnet
        );
        certification.content.hash = CryptoHashOfPartialState::from(CryptoHash(vec![0; 32]));
    }
    certification
}

#[derive(Clone, Eq, PartialEq, Hash, Debug)]
pub enum CheckpointError {
    /// Wraps a stringified `std::io::Error`, a message and the path of the
    /// affected file/directory.
    IoError {
        path: PathBuf,
        message: String,
        io_err: String,
    },
    /// The layout of state root on disk is corrupted.
    CorruptedLayout { path: PathBuf, message: String },
    /// Wraps a stringified `ic_protobuf::proxy::ProxyDecodeError`, a field and
    /// the path of the affected file.
    ProtoError {
        path: std::path::PathBuf,
        field: String,
        proto_err: String,
    },
    /// Checkpoint at the specified height already exists.
    AlreadyExists(Height),
    /// Checkpoint for the requested height not found.
    NotFound(Height),
    /// Wraps a PageMap error.
    Persistence(PersistenceError),
    /// Trying to remove the last checkpoint.
    LatestCheckpoint(Height),
    /// Checkpoint for the requested height is unverified.
    CheckpointUnverified(Height),
}

impl std::error::Error for CheckpointError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CheckpointError::Persistence(err) => Some(err),
            _ => None,
        }
    }
}

impl std::fmt::Display for CheckpointError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CheckpointError::IoError {
                path,
                message,
                io_err,
            } => write!(f, "{}: {}: {}", path.display(), message, io_err),

            CheckpointError::CorruptedLayout { path, message } => {
                write!(f, "{}: {}", path.display(), message)
            }

            CheckpointError::ProtoError {
                path,
                field,
                proto_err,
            } => write!(
                f,
                "{}: failed to deserialize {}: {}",
                path.display(),
                field,
                proto_err
            ),

            CheckpointError::AlreadyExists(height) => write!(
                f,
                "failed to create checkpoint at height {height} because it already exists"
            ),

            CheckpointError::NotFound(height) => {
                write!(f, "checkpoint at height {height} not found")
            }

            CheckpointError::Persistence(err) => write!(f, "persistence error: {err}"),

            CheckpointError::LatestCheckpoint(height) => write!(
                f,
                "Trying to remove the latest checkpoint at height @{height}"
            ),
            CheckpointError::CheckpointUnverified(height) => {
                write!(f, "Checkpoint at height @{height} is unverified")
            }
        }
    }
}

impl From<PersistenceError> for CheckpointError {
    fn from(err: PersistenceError) -> Self {
        CheckpointError::Persistence(err)
    }
}

impl From<LayoutError> for CheckpointError {
    fn from(err: LayoutError) -> Self {
        match err {
            LayoutError::IoError {
                path,
                message,
                io_err,
            } => CheckpointError::IoError {
                path,
                message,
                io_err: io_err.to_string(),
            },
            LayoutError::CorruptedLayout { path, message } => {
                CheckpointError::CorruptedLayout { path, message }
            }
            LayoutError::NotFound(h) => CheckpointError::NotFound(h),
            LayoutError::AlreadyExists(h) => CheckpointError::AlreadyExists(h),
            LayoutError::LatestCheckpoint(h) => CheckpointError::LatestCheckpoint(h),
            LayoutError::CheckpointUnverified(h) => CheckpointError::CheckpointUnverified(h),
        }
    }
}

#[cfg(feature = "malicious_code")]
/// When maliciously_corrupt_own_state_at_heights contains the given height,
/// this function returns a false hash that contains all 0s.
fn maliciously_return_wrong_hash(
    manifest: &Manifest,
    log: &ReplicaLogger,
    malicious_flags: &MaliciousFlags,
    height: Height,
) -> CryptoHashOfState {
    use ic_protobuf::log::malicious_behavior_log_entry::v1::{
        MaliciousBehavior, MaliciousBehaviorLogEntry,
    };

    if malicious_flags
        .maliciously_corrupt_own_state_at_heights
        .contains(&height.get())
    {
        ic_logger::info!(
            log,
            "[MALICIOUS] corrupting the hash of the state at height {}",
            height.get();
            malicious_behavior => MaliciousBehaviorLogEntry { malicious_behavior: MaliciousBehavior::CorruptOwnStateAtHeights as i32}
        );
        CryptoHashOfState::from(CryptoHash(vec![0_u8; 32]))
    } else {
        CryptoHashOfState::from(CryptoHash(
            crate::manifest::manifest_hash(manifest).to_vec(),
        ))
    }
}

#[derive(Debug)]
pub struct PageAllocatorFileDescriptorImpl {
    root: PathBuf,
    file_backed_memory_allocator: FlagStatus,
}

impl PageAllocatorFileDescriptor for PageAllocatorFileDescriptorImpl {
    fn get_fd(&self) -> RawFd {
        // Only use the file-backed allocator if the feature flag is enabled.
        if self.file_backed_memory_allocator == FlagStatus::Enabled {
            self.get_file_backed_fd()
        } else {
            self.get_memory_backed_fd()
        }
    }
}

impl PageAllocatorFileDescriptorImpl {
    /// Create a file using an unique name to back memory pages
    fn get_file_backed_fd(&self) -> RawFd {
        // create a string uuid
        let uuid_str = Uuid::new_v4().to_string();
        let uuid_str_file = uuid_str + ".mem";
        // first clone the root
        let mut file_path = self.root.clone();
        // add the unique uuid value
        file_path.push(uuid_str_file);
        // open the file and return the fd
        match File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&file_path)
        {
            Err(why) => panic!("MmapPageAllocatorCore failed to create the backing file {why}"),
            Ok(file) => {
                let crnt_fd = file.into_raw_fd();
                // In Unix-based systems, when deleting a file while there are still open file
                // descriptors pointing to it, the file still exists and can be used. It will
                // finally be deleted when the last file descriptor pointing to it is closed.
                std::fs::remove_file(file_path.as_path()).expect(
                    "Error when deleting the file backing up the heap delta page allocator",
                );
                crnt_fd
            }
        }
    }

    // A platform-specific function that creates the backing file of the page allocator.
    // On Linux it uses `memfd_create` to create an in-memory file.
    // On MacOS and WSL it uses an ordinary temporary file.
    #[cfg(target_os = "linux")]
    fn get_memory_backed_fd(&self) -> RawFd {
        if *ic_sys::IS_WSL {
            return self.create_backing_file_portable();
        }

        match nix::sys::memfd::memfd_create(c"", nix::sys::memfd::MFdFlags::empty()) {
            Ok(fd) => fd.into_raw_fd(),
            Err(err) => {
                panic!("MmapPageAllocatorCore failed to create the memory backing file {err}")
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn get_memory_backed_fd(&self) -> RawFd {
        self.create_backing_file_portable()
    }

    fn create_backing_file_portable(&self) -> RawFd {
        match tempfile() {
            Ok(file) => file.into_raw_fd(),
            Err(err) => {
                panic!("MmapPageAllocatorCore failed to create the MacOS/WSL backing file {err}")
            }
        }
    }
}

/// A wrapper around a `ReplicatedStateMetrics`, an optional
/// `ReplicatedStateInvariants` and a `WorkerThread` to run
/// observations in the background.
struct ReplicatedStateMetricsThread {
    /// The metrics to be observed.
    metrics: Arc<ReplicatedStateMetrics>,

    /// Optional invariants to be checked.
    ///
    /// Always `Some` in the replica. May be `None` in tests or other binaries.
    invariants: Option<Arc<ReplicatedStateInvariants>>,

    /// Worker thread that runs the metrics observations and invariants checks.
    worker_thread: WorkerThread,
}

impl ReplicatedStateMetricsThread {
    /// Enqueues background metric observations and invariant checks for the given
    /// state.
    ///
    /// Blocks if the worker thread has not yet picked up the previously enqueued
    /// observation, recording the time spent blocked in
    /// `state_manager_observe_metrics_blocked_duration_seconds`.
    fn enqueue_observe_and_check(
        &self,
        state: Arc<ReplicatedState>,
        height: Height,
        is_checkpoint_round: bool,
        log: &ReplicaLogger,
    ) {
        let metrics = Arc::clone(&self.metrics);
        let invariants = self.invariants.clone();
        let log = log.clone();
        self.worker_thread.enqueue(Box::new(move || {
            metrics.observe(state.metadata.own_subnet_id, &state, height, &log);
            if let Some(invariants) = invariants {
                invariants.check(&state, is_checkpoint_round, height, &log);
            }
        }));
    }
}

pub mod testing {
    use super::*;

    /// Trait for test-only functionality on StateSync
    pub trait StateSyncTesting {
        /// Force validation to be enabled for testing purposes
        fn set_test_force_validate(&mut self);
    }

    impl StateSyncTesting for crate::state_sync::StateSync {
        fn set_test_force_validate(&mut self) {
            #[cfg(debug_assertions)]
            {
                self.test_force_validate = true;
            }
        }
    }

    pub trait StateManagerTesting {
        /// Testing only: Asserts that the given `height` matches the height used by `commit_and_certify`.
        fn commit_and_certify_at_height(
            &self,
            state: ReplicatedState,
            height: Height,
            scope: CertificationScope,
            batch_summary: Option<BatchSummary>,
        );

        /// Testing only: Like `commit_and_certify_at_height`, but waits for hashing thread to finish.
        /// Note that this does not guarantee that the certification metadata is populated, if a
        /// catch-up optimization is active.
        fn commit_and_certify_at_height_sync(
            &self,
            state: ReplicatedState,
            height: Height,
            scope: CertificationScope,
            batch_summary: Option<BatchSummary>,
        );

        /// Testing only: Like `commit_and_certify`, but waits for hashing thread to finish.
        /// Note that this does not guarantee that the certification metadata is populated, if a
        /// catch-up optimization is active.
        fn commit_and_certify_sync(
            &self,
            state: ReplicatedState,
            scope: CertificationScope,
            batch_summary: Option<BatchSummary>,
        );

        /// Testing only: Purges the `manifest` at `height` in `states.states_metadata`.
        fn purge_manifest(&mut self, height: Height) -> bool;

        /// Testing only: Wait until deallocation queue is empty.
        fn flush_deallocation_channel(&self);

        /// Testing only: Wait until all enqueued replicated state metrics observations
        /// have been processed by the background metrics thread.
        fn flush_metrics_channel(&self);

        /// Testing only: Returns heights in `states.snapshots`.
        fn state_snapshot_heights(&self) -> Vec<Height>;

        /// Testing only: Returns state at a given height in `states.snapshots`.
        fn state_snapshot(&self, height: Height) -> Arc<ReplicatedState>;

        /// Testing only: Returns heights in `states.certifications_metadata`.
        fn certifications_metadata_heights(&self) -> Vec<Height>;

        /// Testing only: Returns hash tree at a given height in `states.certifications_metadata`.
        fn certifications_metadata_hash_tree(&self, height: Height) -> Option<Arc<HashTree>>;

        /// Testing only: Returns state hash at a given height in `states.certifications_metadata`.
        fn certifications_metadata_state_hash(&self, height: Height) -> CryptoHash;

        /// Testing only: Returns certification at a given height in `states.certifications_metadata`.
        fn certifications_metadata_certification(&self, height: Height) -> Option<Certification>;

        /// Testing only: Returns certifications in `states.certifications`.
        fn certifications(&self) -> BTreeMap<Height, Certification>;

        /// Testing only: Returns `fast_forward_height`.
        fn fast_forward_height(&self) -> u64;

        /// Testing only: Push state
        fn push_state_and_cert_metadata(&self, height: Height, state: ReplicatedState);
    }

    impl StateManagerTesting for StateManagerImpl {
        fn commit_and_certify_at_height(
            &self,
            state: ReplicatedState,
            height: Height,
            scope: CertificationScope,
            batch_summary: Option<BatchSummary>,
        ) {
            let actual_height = {
                let states = self.states.read();
                states.tip_height.increment()
            };
            assert_eq!(
                height, actual_height,
                "`commit_and_certify` would use height {} which is different from provided height {}",
                actual_height, height
            );

            self.commit_and_certify(state, scope, batch_summary);
        }

        fn commit_and_certify_at_height_sync(
            &self,
            state: ReplicatedState,
            height: Height,
            scope: CertificationScope,
            batch_summary: Option<BatchSummary>,
        ) {
            self.commit_and_certify_at_height(state, height, scope, batch_summary);
            self.flush_hash_channel();
        }

        fn commit_and_certify_sync(
            &self,
            state: ReplicatedState,
            scope: CertificationScope,
            batch_summary: Option<BatchSummary>,
        ) {
            self.commit_and_certify(state, scope, batch_summary);
            self.flush_hash_channel();
        }

        fn purge_manifest(&mut self, height: Height) -> bool {
            // The tip thread may be reading the checkpoint, whose manifest file is removed below.
            self.flush_tip_channel();
            let mut guard = self.states.write();
            let purged = match guard.states_metadata.get_mut(&height) {
                Some(metadata) => {
                    metadata.bundled_manifest = None;
                    if let Some(checkpoint_layout) = &metadata.checkpoint_layout {
                        std::fs::remove_file(checkpoint_layout.manifest_file()).ok();
                    }
                    true
                }
                None => false,
            };
            if purged {
                release_lock_and_persist_metadata(
                    &self.log,
                    &self.metrics,
                    &self.state_layout,
                    guard,
                    &self.persist_metadata_guard,
                );
            }
            purged
        }

        fn flush_deallocation_channel(&self) {
            self.deallocator_thread.flush_deallocation_channel();
        }

        fn flush_metrics_channel(&self) {
            self.replicated_state_metrics_thread
                .worker_thread
                .flush_channel();
        }

        fn state_snapshot_heights(&self) -> Vec<Height> {
            let states = self.states.read();
            states.snapshots.iter().map(|s| s.height).collect()
        }

        fn state_snapshot(&self, height: Height) -> Arc<ReplicatedState> {
            let states = self.states.read();
            states
                .snapshots
                .iter()
                .find(|s| s.height == height)
                .expect("Did not find state at given height")
                .state
                .clone()
        }

        fn certifications_metadata_heights(&self) -> Vec<Height> {
            let states = self.states.read();
            states.certifications_metadata.keys().cloned().collect()
        }

        fn certifications_metadata_hash_tree(&self, height: Height) -> Option<Arc<HashTree>> {
            let states = self.states.read();
            states
                .certifications_metadata
                .get(&height)
                .expect("Did not find metadata at given height")
                .hash_tree
                .clone()
                .map(|(hash_tree, _)| hash_tree)
        }

        fn certifications_metadata_state_hash(&self, height: Height) -> CryptoHash {
            let states = self.states.read();
            states
                .certifications_metadata
                .get(&height)
                .expect("Did not find metadata at given height")
                .certified_state_hash
                .clone()
        }

        fn certifications_metadata_certification(&self, height: Height) -> Option<Certification> {
            let states = self.states.read();
            states
                .certifications_metadata
                .get(&height)
                .expect("Did not find metadata at given height")
                .certification
                .clone()
        }

        fn certifications(&self) -> BTreeMap<Height, Certification> {
            let states = self.states.read();
            states.certifications.clone()
        }

        fn fast_forward_height(&self) -> u64 {
            self.fast_forward_height.load(Ordering::Relaxed)
        }

        fn push_state_and_cert_metadata(&self, height: Height, state: ReplicatedState) {
            let mut states = self.states.write();
            self.push_state_and_cert_metadata(
                height,
                &self.latest_state_height,
                state,
                &mut states,
            );
        }
    }
}
