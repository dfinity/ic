mod header;
mod index_table;
mod log_record;
mod memory;
mod ring_buffer;
mod struct_io;

use crate::canister_state::system_state::log_memory_store::{
    header::{HEADER_ENCODED_SIZE, Header, MAGIC},
    log_record::LogRecord,
    memory::MemorySize,
    ring_buffer::{
        DATA_CAPACITY_MIN, HEADER_SIZE, INDEX_TABLE_PAGES, RingBuffer, VIRTUAL_PAGE_SIZE,
    },
};
use crate::page_map::{PageAllocatorFileDescriptor, PageMap};
use ic_management_canister_types_private::{CanisterLogRecord, FetchCanisterLogsFilter};
use ic_types::CanisterLog;
use ic_validate_eq::ValidateEq;
use ic_validate_eq_derive::ValidateEq;
use std::sync::Arc;
use std::time::Duration;

/// Returns the ring buffer data capacity to use for a non-zero log memory limit.
///
/// Non-zero limits below `DATA_CAPACITY_MIN` are rejected when canister settings
/// are validated, so the clamping here is only a safety net for the release
/// build; in debug builds such a limit trips the assertion instead.
fn data_capacity_for_limit(limit: usize) -> usize {
    debug_assert!(
        limit >= DATA_CAPACITY_MIN,
        "non-zero log memory limit {limit} is below the minimum {DATA_CAPACITY_MIN}"
    );
    limit.max(DATA_CAPACITY_MIN)
}

/// The ring buffer's header and the timestamp of its oldest record, as
/// persisted in the canister's checkpoint bits. Together they describe the
/// store (e.g. its memory usage) without reading the ring buffer.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub struct LogMemoryStoreMetadata {
    header: Header,
    first_timestamp: Option<u64>,
}

impl LogMemoryStoreMetadata {
    /// Reads the metadata of `ring_buffer` from its page map.
    fn read(ring_buffer: &RingBuffer) -> Self {
        let header = ring_buffer.get_header();
        Self {
            header,
            first_timestamp: ring_buffer.first_timestamp(&header),
        }
    }

    /// Returns the data capacity of the ring buffer.
    pub fn byte_capacity(&self) -> u64 {
        self.header.data_capacity.get()
    }

    /// Returns the header, encoded as it is stored at the start of the ring buffer.
    pub fn encoded_header(&self) -> Vec<u8> {
        self.header.to_bytes().to_vec()
    }

    /// Returns the timestamp of the oldest record, or `None` if the ring buffer
    /// is empty.
    pub fn first_timestamp(&self) -> Option<u64> {
        self.first_timestamp
    }

    /// Decodes the metadata from the values of `encoded_header` and
    /// `first_timestamp`.
    pub fn decode(encoded_header: &[u8], first_timestamp: Option<u64>) -> Result<Self, String> {
        let bytes: &[u8; HEADER_ENCODED_SIZE] = encoded_header.try_into().map_err(|_| {
            format!(
                "log memory store header has {} bytes, expected {HEADER_ENCODED_SIZE}",
                encoded_header.len()
            )
        })?;
        let header = Header::from_bytes(bytes);
        if header.magic != *MAGIC {
            return Err(format!(
                "log memory store header has invalid magic {:?}",
                header.magic
            ));
        }
        let is_empty = header.data_size.get() == 0;
        if first_timestamp.is_some() == is_empty {
            return Err(format!(
                "log memory store first timestamp {first_timestamp:?} is inconsistent with data size {}",
                header.data_size.get()
            ));
        }
        Ok(Self {
            header,
            first_timestamp,
        })
    }
}

/// Canister log storage backed by a PageMap-based ring buffer.
///
/// Using PageMap allows log data to be stored outside the heap and
/// checkpointed efficiently via copy-on-write pages.
///
/// Stores the canister's accumulated log records. During execution,
/// log messages are collected into delta logs in the sandbox, then
/// appended to this store in bulk after each message completes.
///
/// The ring buffer has a configurable capacity. Resizing reads all
/// existing records and rewrites them into a new ring buffer of the
/// requested size.
///
/// When the ring buffer is full, oldest records at the head are
/// evicted to make room for new ones.
///
/// An index table partitions the data region into segments, enabling
/// filtered queries by record index or timestamp without scanning
/// the entire ring buffer. Returned results are trimmed to fit within
/// the maximum message response size.
#[derive(Clone, Debug, PartialEq, ValidateEq)]
pub struct LogMemoryStore {
    /// Optional PageMap for storing log records ring-buffer with metadata.
    /// It can be None when canister code is uninstalled and logs are
    /// removed.
    #[validate_eq(CompareWithValidateEq)]
    maybe_page_map: Option<PageMap>,

    /// A persistent high-water mark for log record indexing.
    ///
    /// This value is persisted independently of the `PageMap` to ensure that
    /// global record IDs continue to increment monotonically, even if the
    /// underlying logs are cleared or the canister is reinstalled.
    ///
    /// It is updated with the current `next_idx()` whenever the logs are
    /// modified: appended, cleared or deallocated.
    persistent_next_idx: u64,

    /// The ring buffer's header and the timestamp of its oldest record, as
    /// stored in `maybe_page_map`. `None` exactly when there is no ring buffer.
    ///
    /// Every mutation updates it, and loading a checkpoint takes it from the
    /// canister's checkpoint bits. So memory usage, the retention metric and
    /// the other accessors that need only these values never read the page
    /// map.
    metadata: Option<LogMemoryStoreMetadata>,
}

impl Default for LogMemoryStore {
    fn default() -> Self {
        Self::new()
    }
}

impl LogMemoryStore {
    /// Creates a new uninitialized store with an empty ring buffer.
    ///
    /// The store technically exists but has 0 capacity and is considered "uninitialized".
    /// Any attempts to append logs will be silently ignored until the store is
    /// explicitly resized to a non-zero capacity.
    pub fn new() -> Self {
        const DEFAULT_NEXT_IDX: u64 = 0;
        Self::from_checkpoint(None, DEFAULT_NEXT_IDX)
    }

    /// Creates a new store from a checkpoint: the ring buffer's page map, if
    /// there is one, with the metadata `checkpoint_metadata` returned for it.
    ///
    /// Reads nothing from the page map until records are read or written.
    pub fn from_checkpoint(
        ring_buffer: Option<(PageMap, LogMemoryStoreMetadata)>,
        persistent_next_idx: u64,
    ) -> Self {
        let (maybe_page_map, metadata) = ring_buffer.unzip();
        let store = Self {
            maybe_page_map,
            persistent_next_idx,
            metadata,
        };
        debug_assert!(store.stats_ok());
        store
    }

    /// Provides access to the underlying `PageMap`.
    pub fn maybe_page_map(&self) -> Option<&PageMap> {
        self.maybe_page_map.as_ref()
    }

    /// Provides mutable access to the underlying `PageMap`.
    ///
    /// ### IMPORTANT(!) Safety & Invariants
    /// Use this **exclusively** for stripping page map deltas. Do not modify the
    /// map's contents directly: `metadata` must keep describing them.
    pub fn maybe_page_map_mut(&mut self) -> Option<&mut PageMap> {
        self.maybe_page_map.as_mut()
    }

    /// Returns true if the underlying page map is allocated.
    pub fn is_allocated(&self) -> bool {
        self.maybe_page_map.is_some()
    }

    /// Clears the canister log records without deallocating the ring buffer.
    pub fn clear(&mut self) {
        if let Some(mut ring_buffer) = self.load_ring_buffer() {
            ring_buffer.clear();
            self.save_ring_buffer(ring_buffer);
        }
    }

    /// Update page_map, metadata and persistent_next_idx.
    fn save_ring_buffer(&mut self, ring_buffer: RingBuffer) {
        self.metadata = Some(LogMemoryStoreMetadata::read(&ring_buffer));
        self.maybe_page_map = Some(ring_buffer.to_page_map());
        // Must come after the metadata update, since next_idx() reads from it.
        self.persistent_next_idx = self.next_idx();
        debug_assert!(self.stats_ok());
    }

    /// Deallocates underlying memory.
    pub fn deallocate(&mut self) {
        // Must come before clearing the metadata, since next_idx() reads from it.
        self.persistent_next_idx = self.next_idx();
        self.maybe_page_map = None;
        self.metadata = None;
        debug_assert!(self.stats_ok());
    }

    /// Loads the ring buffer from the page map.
    fn load_ring_buffer(&self) -> Option<RingBuffer> {
        self.maybe_page_map
            .clone()
            .and_then(RingBuffer::load_checked)
    }

    /// Invariant: `metadata` must match what a fresh read of the ring buffer
    /// would return. Intended to be called only via `debug_assert!`; the
    /// `cfg!` guard keeps the body a no-op in release regardless of caller, so
    /// it's fine for the check to be expensive.
    fn stats_ok(&self) -> bool {
        if !cfg!(debug_assertions) {
            return true;
        }
        self.metadata
            == self
                .load_ring_buffer()
                .map(|rb| LogMemoryStoreMetadata::read(&rb))
    }

    /// Returns the metadata to persist at a checkpoint, for `from_checkpoint`,
    /// or `None` if there is no ring buffer.
    pub fn checkpoint_metadata(&self) -> Option<LogMemoryStoreMetadata> {
        self.metadata
    }

    /// Returns the ring buffer header.
    fn get_header(&self) -> Option<Header> {
        self.metadata.map(|m| m.header)
    }

    /// Returns the timestamp of the most recently appended record, or `None`
    /// if the buffer is empty.
    pub fn max_timestamp(&self) -> Option<u64> {
        let header = self.get_header()?;
        (header.data_size.get() > 0).then_some(header.max_timestamp)
    }

    /// Returns the timestamp of the oldest live record, or `None` if the
    /// buffer is empty.
    pub fn first_timestamp(&self) -> Option<u64> {
        self.metadata.and_then(|m| m.first_timestamp)
    }

    /// Returns the time span between the oldest and newest records, or
    /// `None` if the buffer is empty. Returns `Duration::ZERO` when both
    /// timestamps are equal (single record).
    pub fn retention(&self) -> Option<Duration> {
        let max = self.max_timestamp()?;
        let first = self.first_timestamp()?;
        Some(Duration::from_nanos(max.saturating_sub(first)))
    }

    /// Returns the total allocated memory.
    pub fn memory_usage(&self) -> usize {
        self.total_virtual_memory_usage()
    }

    /// Returns the total virtual memory usage of the ring buffer.
    ///
    /// Includes header, index table and data region.
    /// It is 'virtual' because it is not aligned to actual OS page size.
    pub fn total_virtual_memory_usage(&self) -> usize {
        self.get_header()
            .map(|h| self.virtual_memory_for_data_capacity(h.data_capacity.get() as usize))
            .unwrap_or(0)
    }

    /// Single source of truth for the ring-buffer memory layout formula.
    ///
    /// Returns the total virtual bytes consumed by a ring buffer whose data
    /// region has the given capacity: header + index table + data.
    fn virtual_memory_for_data_capacity(&self, data_capacity: usize) -> usize {
        let index_table_pages = self
            .get_header()
            .map(|h| h.index_table_pages as usize)
            .unwrap_or(INDEX_TABLE_PAGES);
        HEADER_SIZE.get() as usize + index_table_pages * VIRTUAL_PAGE_SIZE + data_capacity
    }

    /// Returns the data capacity of the ring buffer.
    pub fn byte_capacity(&self) -> usize {
        self.get_header()
            .map(|h| h.data_capacity.get() as usize)
            .unwrap_or(0)
    }

    /// Returns `true` if calling `resize(limit)` would actually do work
    /// (migrate records, reallocate, or deallocate), `false` if it would
    /// be a no-op.
    ///
    /// Also used as the early-return guard inside `resize_impl`, so the
    /// two cannot diverge.
    pub fn would_resize(&self, limit: usize) -> bool {
        if limit == 0 {
            // Limit zero deallocates — work only if allocated.
            return self.maybe_page_map.is_some();
        }
        let target_limit = data_capacity_for_limit(limit);
        let current_capacity = self.get_header().map(|h| h.data_capacity.get() as usize);
        current_capacity != Some(target_limit)
    }

    /// Resizes the ring buffer to the specified limit, preserving existing records.
    ///
    /// This method enforces a minimum safe capacity and performs no operation if the
    /// effective capacity has not changed.
    pub fn resize(&mut self, limit: usize, fd_factory: Arc<dyn PageAllocatorFileDescriptor>) {
        self.resize_impl(limit, || PageMap::new(fd_factory))
    }

    /// Resizes the ring buffer to the specified limit, preserving existing records.
    ///
    /// This method is used for testing purposes and does not use file descriptors.
    pub fn resize_for_testing(&mut self, limit: usize) {
        self.resize_impl(limit, PageMap::new_for_testing)
    }

    fn resize_impl(&mut self, limit: usize, create_page_map: impl FnOnce() -> PageMap) {
        if !self.would_resize(limit) {
            return;
        }
        if limit == 0 {
            self.deallocate();
            return;
        }
        let target_limit = data_capacity_for_limit(limit);
        let current_capacity = self.get_header().map(|h| h.data_capacity.get() as usize);

        // Determine the PageMap strategy and create a new ring buffer.
        let page_map = match current_capacity {
            // Downsizing: New map to ensure we free old physical pages.
            Some(curr) if target_limit < curr => create_page_map(),
            // Upsizing or First-time init: Reuse existing or create new.
            _ => self.maybe_page_map.clone().unwrap_or(create_page_map()),
        };
        let mut new_buffer = RingBuffer::new(page_map, MemorySize::new(target_limit as u64));

        // Migrate records.
        if let Some(old_buffer) = self.load_ring_buffer() {
            new_buffer.append_log(old_buffer.iter());
        }

        // Update of the state.
        self.save_ring_buffer(new_buffer);
    }

    /// Returns the monotonic sequence index for the next log record.
    ///
    /// Calculates the maximum of the `persistent_next_idx` and the current
    /// buffer's index to prevent ID collisions across lifecycle events.
    pub fn next_idx(&self) -> u64 {
        self.persistent_next_idx
            .max(self.get_header().map(|h| h.next_idx).unwrap_or(0))
    }

    /// Returns true if the ring buffer is empty.
    pub fn is_empty(&self) -> bool {
        self.bytes_used() == 0
    }

    /// Returns bytes occupied by stored log records (not allocated capacity).
    pub fn bytes_used(&self) -> usize {
        self.get_header()
            .map(|h| h.data_size.get() as usize)
            .unwrap_or(0)
    }

    /// Returns the canister log records, optionally filtered.
    ///
    /// The result is trimmed to fit within the maximum message response size
    /// (`RESULT_MAX_SIZE`), so this must NOT be used (e.g. with a `None` filter)
    /// to obtain the complete set of stored records: doing so silently drops
    /// records once they exceed the response-size limit. Callers that need all
    /// records must use [`Self::all_records_for_testing`] instead.
    pub fn records(&self, filter: Option<FetchCanisterLogsFilter>) -> Vec<CanisterLogRecord> {
        self.load_ring_buffer()
            .map(|rb| rb.records(filter))
            .unwrap_or_default()
    }

    /// Returns all canister log records currently stored in the ring buffer.
    ///
    /// Unlike `records`, this does not trim the result to the maximum message
    /// response size, so it is only intended for testing.
    pub fn all_records_for_testing(&self) -> Vec<CanisterLogRecord> {
        self.load_ring_buffer()
            .map(|rb| rb.iter().collect())
            .unwrap_or_default()
    }

    /// Appends a delta log to the ring buffer if it exists.
    ///
    /// The records are removed from the delta log even if there is no ring
    /// buffer, so that appending the same delta log again has no effect.
    pub fn append_delta_log(&mut self, delta_log: &mut CanisterLog) {
        if delta_log.is_empty() {
            // No records to append, but still carry the monotone index forward.
            // This case is particularly relevant for migrating canister logs
            // from the legacy `canister_log` which can be empty after uninstalling
            // the canister in which case we still want to preserve `next_idx`.
            // This way, a service can continuously fetch canister logs
            // by keeping track of the last fetched index which is monotonically
            // increasing.
            self.persistent_next_idx = self.persistent_next_idx.max(delta_log.next_idx());
            return;
        }
        let Some(mut ring_buffer) = self.load_ring_buffer() else {
            // No ring buffer exists (e.g., log_memory_limit is zero), but still
            // carry the monotone index forward so consumers can track progress.
            self.persistent_next_idx = self.persistent_next_idx.max(delta_log.next_idx());
            delta_log.take_records();
            return;
        };
        // If the delta overflowed and evicted records, there is a gap between the
        // aggregate's next expected index and the delta's first record. Clear the
        // ring buffer to maintain index continuity.
        if let Some(first) = delta_log.records().front()
            && first.idx > self.next_idx()
        {
            ring_buffer.clear();
        }
        // Append the delta records and persist the ring buffer.
        ring_buffer.append_log(delta_log.take_records());
        self.save_ring_buffer(ring_buffer);
    }

    /// Calculates the total memory footprint of canister log records
    /// when encoded and stored within the `LogMemoryStore`.
    ///
    /// `CanisterLog` and `LogMemoryStore` use different structures for storing
    /// log records, so we need to calculate the storage size for each type separately.
    pub fn estimate_storage_size(log: &CanisterLog) -> usize {
        log.records()
            .iter()
            .map(|r| LogRecord::estimate_bytes_len(r.content.len()))
            .sum()
    }

    /// Calculates the size of a single log record when encoded
    /// and stored within the `LogMemoryStore`.
    pub const fn estimate_record_size(content_size: usize) -> usize {
        LogRecord::estimate_bytes_len(content_size)
    }
}

impl Eq for LogMemoryStore {}

#[cfg(test)]
mod tests;
