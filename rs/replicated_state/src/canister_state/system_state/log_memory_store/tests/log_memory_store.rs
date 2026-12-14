use super::super::ring_buffer::RESULT_MAX_SIZE;
use super::super::*;
use ic_management_canister_types_private::{
    DataSize, FetchCanisterLogsFilter, FetchCanisterLogsRange, FetchCanisterLogsResponse, Payload,
};
use ic_types::canister_log::MAX_DELTA_LOG_MEMORY_LIMIT;
use more_asserts::{assert_gt, assert_le, assert_lt};

const KIB: usize = 1024;
const EXPECTED_DATA_CAPACITY_MIN: usize = 4 * KIB;
const TEST_LOG_MEMORY_LIMIT: usize = 6 * KIB; // Different value from minimal value.
const TEST_NEXT_IDX: u64 = 123;

fn make_canister_record(idx: u64, ts: u64, message: &str) -> CanisterLogRecord {
    CanisterLogRecord {
        idx,
        timestamp_nanos: ts,
        content: message.as_bytes().to_vec(),
    }
}

/// Creates a full delta log without exceeding the byte capacity.
fn make_full_delta(mut next_idx: u64, byte_capacity: usize, content_len: usize) -> CanisterLog {
    let mut delta = CanisterLog::new_delta_with_next_index(next_idx, byte_capacity);
    let fake_record = make_canister_record(TEST_NEXT_IDX, 0, &"x".repeat(content_len));
    let count = delta.byte_capacity() / fake_record.data_size();
    for _ in 0..count {
        delta.add_record(next_idx * 1_000, vec![b'x'; content_len]);
        next_idx = delta.next_idx();
    }
    delta
}

fn append_deltas(
    store: &mut LogMemoryStore,
    start_idx: u64,
    volume_bytes: usize,
    delta_log_byte_capacity: usize,
    content_len: usize,
) {
    let mut next_idx = start_idx;
    let mut total = 0;
    while total < volume_bytes {
        let mut delta = make_full_delta(next_idx, delta_log_byte_capacity, content_len);
        let added_size = LogMemoryStore::estimate_storage_size(&delta);
        if added_size == 0 {
            break;
        }
        total += added_size;
        store.append_delta_log(&mut delta);
        next_idx = store.next_idx();
    }
}

fn total_size(records: &[CanisterLogRecord]) -> usize {
    records.iter().map(|r| r.data_size()).sum()
}

#[test]
fn initialization_defaults() {
    let s = LogMemoryStore::new();
    assert!(s.is_empty());
    assert_eq!(s.memory_usage(), 0);
    assert_eq!(s.byte_capacity(), 0);
    assert_eq!(s.bytes_used(), 0);
    assert_eq!(s.records(None).len(), 0);
    assert_eq!(s.next_idx(), 0);
}

#[test]
fn test_retention_across_lifecycle() {
    use std::time::Duration;

    // Empty store: no header, no retention.
    let mut s = LogMemoryStore::new();
    assert_eq!(s.first_timestamp(), None);
    assert_eq!(s.max_timestamp(), None);
    assert_eq!(s.retention(), None);

    // Allocated but still empty: both timestamps report None.
    s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);
    assert_eq!(s.first_timestamp(), None);
    assert_eq!(s.max_timestamp(), None);
    assert_eq!(s.retention(), None);

    // Single record: retention is zero.
    let mut delta = CanisterLog::default_delta();
    delta.add_record(1_000_000_000, b"a".to_vec());
    s.append_delta_log(&mut delta);
    assert_eq!(s.first_timestamp(), Some(1_000_000_000));
    assert_eq!(s.max_timestamp(), Some(1_000_000_000));
    assert_eq!(s.retention(), Some(Duration::ZERO));

    // Multiple records: retention spans first..last.
    let mut delta = CanisterLog::new_delta_with_next_index(s.next_idx(), TEST_LOG_MEMORY_LIMIT);
    delta.add_record(1_500_000_000, b"b".to_vec()); // t = 1.5 s
    delta.add_record(61_000_000_000, b"c".to_vec()); // t = 61 s
    s.append_delta_log(&mut delta);
    assert_eq!(s.first_timestamp(), Some(1_000_000_000));
    assert_eq!(s.max_timestamp(), Some(61_000_000_000));
    assert_eq!(s.retention(), Some(Duration::from_secs(60)));

    // Clear empties the buffer — both timestamps report None.
    s.clear();
    assert_eq!(s.first_timestamp(), None);
    assert_eq!(s.max_timestamp(), None);
    assert_eq!(s.retention(), None);

    // Reappend, then deallocate — both caches go empty.
    let mut delta = CanisterLog::new_delta_with_next_index(s.next_idx(), TEST_LOG_MEMORY_LIMIT);
    delta.add_record(2_000_000_000, b"d".to_vec());
    s.append_delta_log(&mut delta);
    assert!(s.retention().is_some());
    s.deallocate();
    assert_eq!(s.first_timestamp(), None);
    assert_eq!(s.max_timestamp(), None);
    assert_eq!(s.retention(), None);
}

#[test]
fn test_appending_to_uninitialized_store_updates_next_idx() {
    let mut s = LogMemoryStore::new();
    let mut delta = CanisterLog::default_delta();
    delta.add_record(1, b"data".to_vec());

    // Append without setting limit: no data stored, but next_idx advances.
    s.append_delta_log(&mut delta);

    assert!(s.is_empty());
    assert_eq!(s.memory_usage(), 0);
    assert_eq!(s.byte_capacity(), 0);
    assert_eq!(s.bytes_used(), 0);
    assert_eq!(s.records(None).len(), 0);
    assert_eq!(s.next_idx(), 1);
}

#[test]
fn test_minimal_allowed_capacity() {
    let mut s = LogMemoryStore::new();

    s.resize_for_testing(EXPECTED_DATA_CAPACITY_MIN); // Set the smallest allowed limit.

    assert_eq!(s.byte_capacity(), EXPECTED_DATA_CAPACITY_MIN);
}

// Non-zero limits below the minimum are rejected when canister settings are
// validated, so reaching the store with one is a bug.
#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "non-zero log memory limit 1 is below the minimum 4096")]
fn test_resize_below_minimal_allowed_capacity_panics() {
    let mut s = LogMemoryStore::new();

    s.resize_for_testing(1);
}

#[test]
fn test_memory_usage_after_appending_logs() {
    // Collect some delta logs.
    let mut delta = CanisterLog::default_delta();
    delta.add_record(100, b"a".to_vec());
    delta.add_record(200, b"bb".to_vec());
    delta.add_record(300, b"ccc".to_vec());

    let mut s = LogMemoryStore::new();
    s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);
    s.append_delta_log(&mut delta);

    // Assert memory usage.
    assert!(!s.is_empty());
    assert_eq!(s.memory_usage(), 4 * KIB + 4 * KIB + TEST_LOG_MEMORY_LIMIT);
    assert_eq!(
        s.total_virtual_memory_usage(),
        4 * KIB + 4 * KIB + TEST_LOG_MEMORY_LIMIT // header + index + data
    );
    assert_eq!(s.byte_capacity(), TEST_LOG_MEMORY_LIMIT);
    assert_gt!(s.bytes_used(), 0);
    assert_lt!(s.bytes_used(), TEST_LOG_MEMORY_LIMIT);
    assert_eq!(s.records(None).len(), 3);
    assert_eq!(s.next_idx(), 3);
}

#[test]
fn test_memory_usage_after_appending_empty_log_records() {
    // Collect some delta logs with no messages.
    let mut delta = CanisterLog::default_delta();
    delta.add_record(100, vec![]);
    delta.add_record(200, vec![]);
    delta.add_record(300, vec![]);

    let mut s = LogMemoryStore::new();
    s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);
    s.append_delta_log(&mut delta);

    // Assert memory usage.
    assert!(!s.is_empty());
    assert_eq!(s.memory_usage(), 4 * KIB + 4 * KIB + TEST_LOG_MEMORY_LIMIT);
    assert_eq!(
        s.total_virtual_memory_usage(),
        4 * KIB + 4 * KIB + TEST_LOG_MEMORY_LIMIT // header + index + data
    );
    assert_eq!(s.byte_capacity(), TEST_LOG_MEMORY_LIMIT);
    assert_gt!(s.bytes_used(), 0);
    assert_lt!(s.bytes_used(), TEST_LOG_MEMORY_LIMIT);
    assert_eq!(s.records(None).len(), 3);
    assert_eq!(s.next_idx(), 3);
}

#[test]
fn append_preserves_order_and_metadata() {
    // Append a small delta and verify ordering + metadata.
    let mut delta = CanisterLog::default_delta();
    delta.add_record(100, b"a".to_vec());
    delta.add_record(200, b"bb".to_vec());
    delta.add_record(300, b"ccc".to_vec());

    let mut s = LogMemoryStore::new();
    s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);
    s.append_delta_log(&mut delta);

    assert!(!s.is_empty());
    assert_eq!(s.next_idx(), 3);
    assert_gt!(s.bytes_used(), 0);
    assert_eq!(
        s.records(None),
        vec![
            make_canister_record(0, 100, "a"),
            make_canister_record(1, 200, "bb"),
            make_canister_record(2, 300, "ccc"),
        ]
    );
}

#[test]
fn filtering_by_idx_and_timestamp() {
    // Same small dataset — test index and timestamp filters.
    let mut delta = CanisterLog::default_delta();
    delta.add_record(10, b"a".to_vec());
    delta.add_record(20, b"b".to_vec());
    delta.add_record(30, b"c".to_vec());

    let mut s = LogMemoryStore::new();
    s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);
    s.append_delta_log(&mut delta);

    // By index — inclusive range.
    // Range is [1, 2).
    let records = s.records(Some(FetchCanisterLogsFilter::ByIdx(
        FetchCanisterLogsRange { start: 1, end: 2 },
    )));
    assert_eq!(records, vec![make_canister_record(1, 20, "b")]);

    // By timestamp — inclusive range that picks middle record.
    // Range is [15, 25).
    let records = s.records(Some(FetchCanisterLogsFilter::ByTimestampNanos(
        FetchCanisterLogsRange { start: 15, end: 25 },
    )));
    assert_eq!(records, vec![make_canister_record(1, 20, "b")]);
}

#[test]
fn filter_range_outside_live_records_returns_empty() {
    // A valid filter whose range lies entirely below the live records must return
    // nothing. Its `start` is below every stored key, so the index seek lands at the
    // head and the first scanned record is already past the range's end; `records()`
    // must early-exit there (see `LogRecord::is_past_range_end`) instead of scanning
    // the whole buffer.

    // By timestamp — range entirely below the oldest timestamp (10).
    let mut delta = CanisterLog::default_delta();
    delta.add_record(10, b"a".to_vec()); // idx 0, ts 10
    delta.add_record(20, b"b".to_vec()); // idx 1, ts 20
    delta.add_record(30, b"c".to_vec()); // idx 2, ts 30
    let mut s = LogMemoryStore::new();
    s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);
    s.append_delta_log(&mut delta);
    assert!(
        s.records(Some(FetchCanisterLogsFilter::ByTimestampNanos(
            FetchCanisterLogsRange { start: 0, end: 5 },
        )))
        .is_empty()
    );

    // By index — range entirely below the oldest live index. Force eviction so the
    // oldest index is > 0, giving a non-empty `[0, oldest)` range that matches nothing.
    let mut s = LogMemoryStore::new();
    s.resize_for_testing(50_000);
    append_deltas(&mut s, 0, 100_000, 10_000, 1_000);
    let live = s.records(None);
    let oldest_idx = live.first().unwrap().idx;
    let newest_idx = live.last().unwrap().idx;
    assert_gt!(oldest_idx, 0, "records should have been evicted");
    assert!(
        s.records(Some(FetchCanisterLogsFilter::ByIdx(
            FetchCanisterLogsRange {
                start: 0,
                end: oldest_idx,
            },
        )))
        .is_empty()
    );
    // And a range entirely above the newest live index is likewise empty.
    assert!(
        s.records(Some(FetchCanisterLogsFilter::ByIdx(
            FetchCanisterLogsRange {
                start: newest_idx + 1,
                end: u64::MAX,
            },
        )))
        .is_empty()
    );
}

#[test]
fn filter_end_boundary_around_a_record() {
    // Three records at idx 0/1/2 with timestamps 10/20/30. The gaps between the
    // timestamps let the (exclusive) filter `end` fall before, exactly on, or after
    // the middle record's key. The scan early-exits at the first record whose key is
    // `>= end` (`LogRecord::is_past_range_end`), so the middle record is returned iff
    // `end` is strictly greater than its key.
    let mut delta = CanisterLog::default_delta();
    delta.add_record(10, b"a".to_vec()); // idx 0, ts 10
    delta.add_record(20, b"b".to_vec()); // idx 1, ts 20
    delta.add_record(30, b"c".to_vec()); // idx 2, ts 30
    let mut s = LogMemoryStore::new();
    s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);
    s.append_delta_log(&mut delta);

    let first = make_canister_record(0, 10, "a");
    let middle = make_canister_record(1, 20, "b");

    // By timestamp: end before / exactly on / just after the middle record (ts 20).
    let by_ts = |start: u64, end: u64| {
        s.records(Some(FetchCanisterLogsFilter::ByTimestampNanos(
            FetchCanisterLogsRange { start, end },
        )))
    };
    assert_eq!(by_ts(0, 19), vec![first.clone()]);
    assert_eq!(by_ts(0, 20), vec![first.clone()]); // exclusive end excludes ts 20
    assert_eq!(by_ts(0, 21), vec![first.clone(), middle.clone()]);

    // By index: end exactly on the middle record (idx 1) excludes it; end past it
    // includes it (indices are contiguous, so there is no "before" gap).
    let by_idx = |start: u64, end: u64| {
        s.records(Some(FetchCanisterLogsFilter::ByIdx(
            FetchCanisterLogsRange { start, end },
        )))
    };
    assert_eq!(by_idx(0, 1), vec![first.clone()]);
    assert_eq!(by_idx(0, 2), vec![first, middle]);
}

#[test]
fn eviction_when_capacity_reached() {
    // Force repeated large appends so aggregate log approaches capacity — beginning records should be dropped.
    let aggregate_capacity = 50_000; // keep small for the test.
    let start_idx = 0;
    let mut s = LogMemoryStore::new();
    s.resize_for_testing(aggregate_capacity);

    // Append 100k records in batches of 10k deltas of ~1KB record each.
    append_deltas(&mut s, start_idx, 100_000, 10_000, 1_000);

    let used = s.bytes_used();
    assert_le!(used, s.byte_capacity());
    // If store is non-empty, at least one record should remain and next_id advances.
    let records = s.records(None);
    assert!(!records.is_empty());
    assert_ne!(
        records.first().unwrap().idx,
        start_idx,
        "beginning records should be evicted"
    );
    assert_eq!(
        records.last().unwrap().idx + 1,
        s.next_idx(),
        "end records should be present"
    );
}

#[test]
fn max_response_size_respected_without_filtering() {
    // Ensure results are trimmed to RESULT_MAX_SIZE — both for full range and for range-filtered queries.
    let aggregate_capacity = 10_000_000;
    let start_idx = 1_000;
    assert_gt!(
        aggregate_capacity,
        RESULT_MAX_SIZE.get() as usize,
        "large enough capacity"
    );

    let mut s = LogMemoryStore::new();
    s.resize_for_testing(aggregate_capacity);
    // Append 5 MB records in batches of 1 MB deltas of ~1KB record each.
    append_deltas(&mut s, start_idx, 5_000_000, 1_000_000, 1_000);

    // Without filters — returned bytes must not exceed RESULT_MAX_SIZE.
    let result = s.records(None);
    assert_le!(total_size(&result), RESULT_MAX_SIZE.get() as usize);
    // And recent records (tail) must be present.
    assert_eq!(result.last().unwrap().idx + 1, s.next_idx());
}

#[test]
fn max_response_size_respected_with_filtering_by_idx() {
    // Ensure results are trimmed to RESULT_MAX_SIZE — both for full range and for range-filtered queries.
    let aggregate_capacity = 10_000_000;
    let start_idx = 1_000;
    assert_gt!(
        aggregate_capacity,
        RESULT_MAX_SIZE.get() as usize,
        "large enough capacity"
    );

    let mut s = LogMemoryStore::new();
    s.resize_for_testing(aggregate_capacity);
    // Append 5 MB records in batches of 1 MB deltas of ~1KB record each.
    append_deltas(&mut s, start_idx, 5_000_000, 1_000_000, 1_000);

    // With an explicit wide index filter — response must also be capped.
    let result = s.records(Some(FetchCanisterLogsFilter::ByIdx(
        FetchCanisterLogsRange {
            start: 0,
            end: u64::MAX,
        },
    )));
    assert_le!(total_size(&result), RESULT_MAX_SIZE.get() as usize);
    // Oldest records (head) must be present.
    assert_eq!(result.first().unwrap().idx, start_idx);

    // For a partial range that fits within the available records — beginning should match requested start.
    let partial_start = start_idx + 50;
    let result = s.records(Some(FetchCanisterLogsFilter::ByIdx(
        FetchCanisterLogsRange {
            start: partial_start,
            end: partial_start + 300,
        },
    )));
    assert_le!(total_size(&result), RESULT_MAX_SIZE.get() as usize);
    // Oldest records (head) must be present.
    assert_eq!(result.first().unwrap().idx, partial_start);
}

#[test]
fn max_response_size_respected_with_filtering_by_timestamp() {
    // Ensure results are trimmed to RESULT_MAX_SIZE — both for full range and for range-filtered queries.
    let aggregate_capacity = 10_000_000;
    let start_idx = 1_000;
    assert_gt!(
        aggregate_capacity,
        RESULT_MAX_SIZE.get() as usize,
        "large enough capacity"
    );

    let mut s = LogMemoryStore::new();
    s.resize_for_testing(aggregate_capacity);
    // Append 5 MB records in batches of 1 MB deltas of ~1KB record each.
    append_deltas(&mut s, start_idx, 5_000_000, 1_000_000, 1_000);

    // With an explicit wide timestamp filter — response must also be capped.
    let result = s.records(Some(FetchCanisterLogsFilter::ByTimestampNanos(
        FetchCanisterLogsRange {
            start: 0,
            end: u64::MAX,
        },
    )));
    assert_le!(total_size(&result), RESULT_MAX_SIZE.get() as usize);
    // Oldest records (head) must be present.
    assert_eq!(result.first().unwrap().timestamp_nanos, start_idx * 1_000);

    // For a partial range that fits within the available records — beginning should match requested start.
    let partial_start_ts = (start_idx + 50) * 1_000;
    let result = s.records(Some(FetchCanisterLogsFilter::ByTimestampNanos(
        FetchCanisterLogsRange {
            start: partial_start_ts,
            end: partial_start_ts + 300_000,
        },
    )));
    assert_le!(total_size(&result), RESULT_MAX_SIZE.get() as usize);
    // Oldest records (head) must be present.
    assert_eq!(result.first().unwrap().timestamp_nanos, partial_start_ts);
}

#[test]
fn fetch_canister_logs_response_within_limit() {
    // `records()` trims the returned set to `RESULT_MAX_SIZE` by stored data size
    // (`CanisterLogRecord::data_size()` = 40 B + content per record), while Candid
    // encodes each record's fixed fields in fewer bytes (two `nat64` = 16 B). The
    // worst case for the encoded size is therefore the fewest/largest records, so we
    // sweep record sizes from empty content up to a single near-maximal record and
    // assert the encoded `FetchCanisterLogsResponse` fits within the result cap plus a
    // 4 KiB page for Candid framing (the bound that `ic-types` asserts fits in an
    // inter-canister message). `append_deltas` below appends at least `2 * RESULT_MAX_SIZE` bytes
    // of stored records (across one or more deltas), so the buffer always exceeds the cap and
    // `records()` must trim.
    let max_response = RESULT_MAX_SIZE.get() as usize + 4 * KIB;
    let aggregate_capacity = 3 * RESULT_MAX_SIZE.get() as usize;
    let content_lens = [
        0,
        16 * KIB,
        128 * KIB,
        RESULT_MAX_SIZE.get() as usize - CanisterLogRecord::default().data_size(),
    ];
    let last = content_lens.len() - 1;
    for (i, content_len) in content_lens.into_iter().enumerate() {
        let mut s = LogMemoryStore::new();
        s.resize_for_testing(aggregate_capacity);
        // Append records until at least `2 * RESULT_MAX_SIZE` bytes have been added
        // (so the buffer ends up larger than what can be returned in a single
        // result), packing each delta up to `MAX_DELTA_LOG_MEMORY_LIMIT`.
        append_deltas(
            &mut s,
            0,
            2 * RESULT_MAX_SIZE.get() as usize,
            MAX_DELTA_LOG_MEMORY_LIMIT,
            content_len,
        );
        // The buffer now holds more than the result cap, so `records()` must trim.
        assert_gt!(s.bytes_used(), RESULT_MAX_SIZE.get() as usize);

        let records = s.records(None);
        // The returned records are trimmed to `RESULT_MAX_SIZE` by stored data size.
        let returned_size = total_size(&records);
        assert_le!(returned_size, RESULT_MAX_SIZE.get() as usize);

        let response = FetchCanisterLogsResponse {
            canister_log_records: records,
        };
        let encoded_len = response.encode().len();
        assert_le!(
            encoded_len,
            max_response,
            "content_len={content_len}: encoded response of {encoded_len} bytes exceeds \
             the result cap plus Candid framing ({max_response})"
        );

        // The last (largest) content case is a single record whose `data_size()` equals
        // `RESULT_MAX_SIZE` exactly (content = `RESULT_MAX_SIZE` minus the fixed per-record
        // overhead), so the trim keeps precisely that one record and the returned size hits
        // the cap exactly — not merely below it. This pins the trim boundary: an off-by-one
        // that dropped the boundary record (`>` vs `>=`) would leave `returned_size` short
        // of the cap and fail here. And although the stored per-record overhead (40 B)
        // exceeds the Candid-encoded fixed fields (16 B), that maximal record's encoding
        // still spills past `RESULT_MAX_SIZE` once content plus framing are counted — the
        // exact case the 4 KiB `max_response` margin exists for, so assert the margin is
        // genuinely exercised rather than slack.
        if i == last {
            assert_eq!(returned_size, RESULT_MAX_SIZE.get() as usize);
            assert_gt!(encoded_len, RESULT_MAX_SIZE.get() as usize);
        }
    }
}

#[test]
fn test_increasing_capacity_preserves_records() {
    let mut s = LogMemoryStore::new();
    let big_size = 100 * KIB;
    let delta_size = 10 * KIB;
    let message_len = 0;
    s.resize_for_testing(big_size - 100); // Initial size is smaller.

    // Append records.
    append_deltas(&mut s, 0, big_size, delta_size, message_len);

    let bytes_used_before = s.bytes_used();

    // Increase capacity.
    s.resize_for_testing(big_size);

    let bytes_used_after = s.bytes_used();

    // Verify all records are preserved.
    assert_eq!(bytes_used_before, bytes_used_after);
}

#[test]
fn test_decreasing_capacity_drops_oldest_records_but_preserves_recent() {
    let mut s = LogMemoryStore::new();
    let big_size = 100 * KIB;
    let delta_size = 10 * KIB;
    let message_len = 0;
    s.resize_for_testing(big_size); // Initial size is bigger.

    // Append records.
    append_deltas(&mut s, 0, big_size, delta_size, message_len);

    let byte_capacity_before = s.byte_capacity();
    let bytes_used_before = s.bytes_used();
    let next_idx_before = s.next_idx();

    // Decrease capacity.
    s.resize_for_testing(big_size - 100);

    let byte_capacity_after = s.byte_capacity();
    let bytes_used_after = s.bytes_used();

    // Verify some records are dropped.
    assert_gt!(byte_capacity_before, byte_capacity_after);
    assert_gt!(bytes_used_before, bytes_used_after);
    // Verify recent records are preserved.
    assert_eq!(next_idx_before, s.next_idx());
}

#[test]
fn test_small_capacity_indexing() {
    let mut s = LogMemoryStore::new();
    // Set the smallest allowed capacity, so that each of the 146 index entries
    // (INDEX_ENTRY_COUNT_MAX) covers a segment of just 4096 / 146 = 28 bytes.
    s.resize_for_testing(EXPECTED_DATA_CAPACITY_MIN);

    let mut delta = CanisterLog::new_delta_with_next_index(0, 100);
    // Add multiple records, each larger than a single 28-byte segment.
    // Header overhead is 8+8+4 = 20 bytes.
    // Content is 10 bytes.
    // Total 30 bytes per record.
    let content_a = b"aaaaaaaaaa".to_vec();
    let content_b = b"bbbbbbbbbb".to_vec();
    delta.add_record(0, content_a.clone());
    delta.add_record(1, content_b.clone());

    s.append_delta_log(&mut delta);

    assert!(!s.is_empty());
    // 30 * 2 = 60 bytes used.
    assert_eq!(s.bytes_used(), 60);

    // Try to read it back.
    let records = s.records(None);
    assert_eq!(records.len(), 2, "Should return 2 records");
    assert_eq!(records[0].content, content_a);
    assert_eq!(records[1].content, content_b);
}

#[test]
fn test_multiple_records_in_same_segment() {
    let mut s = LogMemoryStore::new();
    // Capacity 100KB. Segment size ~685 bytes.
    s.resize_for_testing(100_000);

    let mut delta = CanisterLog::new_delta_with_next_index(0, 100_000);
    // Add 10 records, each ~21 bytes. All should fit in segment 0.
    for i in 0..10 {
        delta.add_record(i, vec![i as u8]);
    }
    s.append_delta_log(&mut delta);

    // Verify we can retrieve all of them.
    let records = s.records(None);
    assert_eq!(records.len(), 10);
    for (i, r) in records.iter().enumerate() {
        assert_eq!(r.idx, i as u64);
    }

    // Verify filtering works.
    // Filter for record 5. Range is [5, 6).
    let records = s.records(Some(FetchCanisterLogsFilter::ByIdx(
        FetchCanisterLogsRange { start: 5, end: 6 },
    )));
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].idx, 5);
}

#[test]
fn test_minimal_allowed_capacity_single_record() {
    let mut s = LogMemoryStore::new();
    // Set capacity to DATA_CAPACITY_MIN (4096 bytes).
    s.resize_for_testing(EXPECTED_DATA_CAPACITY_MIN);

    assert_eq!(s.byte_capacity(), 4096);

    let mut delta = CanisterLog::new_delta_with_next_index(0, 4096);
    // Add a record - it should fit within the minimum capacity.
    delta.add_record(0, b"a".to_vec());

    s.append_delta_log(&mut delta);

    // The record should be stored.
    assert_eq!(s.byte_capacity(), 4096);
    assert_eq!(s.next_idx(), 1);
    assert_eq!(s.bytes_used(), 21);
    let records = s.records(None);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].content, b"a");
}

#[test]
fn test_small_capacity_with_eviction() {
    let mut s = LogMemoryStore::new();
    let capacity = 4096;
    s.resize_for_testing(capacity);

    assert_eq!(s.byte_capacity(), capacity);

    // Fill the buffer with records until we're close to capacity.
    // Each record is ~21 bytes (8+8+4+1), so we can fit ~195 records.
    let record_size = 21;
    let max_records = capacity / record_size; // ~195

    // Add records to fill the buffer.
    for i in 0..max_records {
        let mut delta = CanisterLog::new_delta_with_next_index(i as u64, capacity);
        delta.add_record(i as u64, vec![i as u8]);
        s.append_delta_log(&mut delta);
    }

    // Verify all records fit.
    assert_eq!(s.byte_capacity(), capacity);
    assert_eq!(s.next_idx(), max_records as u64);
    let records = s.records(None);
    assert_eq!(records.len(), max_records);

    // Add one more record - this should evict the oldest one.
    let mut delta = CanisterLog::new_delta_with_next_index(max_records as u64, capacity);
    delta.add_record(max_records as u64, vec![255]);
    s.append_delta_log(&mut delta);

    // Verify the oldest record was evicted.
    assert_eq!(s.next_idx(), (max_records + 1) as u64);
    let records = s.records(None);
    assert_eq!(records.len(), max_records);
    assert_eq!(records[0].idx, 1); // First record (idx=0) was evicted.
    assert_eq!(records.last().unwrap().idx, max_records as u64);
}

#[test]
fn test_filtering_with_multiple_records_in_same_segment() {
    let mut s = LogMemoryStore::new();
    // Capacity 100KB. Segment size ~685 bytes.
    s.resize_for_testing(100_000);

    let mut delta = CanisterLog::new_delta_with_next_index(0, 100_000);
    // Add 20 records, each ~21 bytes. All should fit in segment 0.
    for i in 0..20 {
        delta.add_record(i * 1000, vec![i as u8]);
    }
    s.append_delta_log(&mut delta);

    // Filter for records in the middle: [5000, 15000).
    let records = s.records(Some(FetchCanisterLogsFilter::ByTimestampNanos(
        FetchCanisterLogsRange {
            start: 5000,
            end: 15000,
        },
    )));
    // Should return records 5-14 (10 records).
    assert_eq!(records.len(), 10);
    assert_eq!(records[0].idx, 5);
    assert_eq!(records[9].idx, 14);

    // Filter by idx: [10, 15).
    let records = s.records(Some(FetchCanisterLogsFilter::ByIdx(
        FetchCanisterLogsRange { start: 10, end: 15 },
    )));
    // Should return records 10-14 (5 records).
    assert_eq!(records.len(), 5);
    assert_eq!(records[0].idx, 10);
    assert_eq!(records[4].idx, 14);
}

#[test]
fn test_cache_lifecycle() {
    let mut s = LogMemoryStore::new();

    // 1. Initial state: Uninitialized (None in OnceLock)
    assert!(s.header_cache.get().is_none());

    // 2. Read triggers load: Uninitialized -> Empty (since no ring buffer yet)
    assert_eq!(s.byte_capacity(), 0);
    assert_eq!(s.header_cache.get(), Some(&None));

    // 3. Set limit: Empty -> Initialized
    s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);
    match s.header_cache.get() {
        Some(Some(h)) => {
            assert_eq!(h.data_capacity.get() as usize, TEST_LOG_MEMORY_LIMIT);
        }
        state => panic!("Expected Initialized, got {:?}", state),
    }

    // 4. Append: Initialized -> Initialized (updated)
    let mut delta = CanisterLog::default_delta();
    delta.add_record(1, b"test".to_vec());
    s.append_delta_log(&mut delta);

    match s.header_cache.get() {
        Some(Some(h)) => {
            assert_gt!(h.data_size.get(), 0);
        }
        state => panic!("Expected Initialized, got {:?}", state),
    }

    // 5. Strip deltas: cache is preserved.
    s.maybe_page_map_mut();
    assert!(s.header_cache.get().is_some());
}

#[test]
fn test_clear() {
    let mut s = LogMemoryStore::new();
    s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);
    let mut delta = CanisterLog::default_delta();
    delta.add_record(1, b"a".to_vec());
    delta.add_record(2, b"b".to_vec());
    s.append_delta_log(&mut delta);
    assert!(!s.is_empty());
    assert_gt!(s.bytes_used(), 0);
    assert_eq!(s.next_idx(), 2);

    s.clear();

    assert!(s.is_empty());
    assert_eq!(s.bytes_used(), 0);
    assert_eq!(s.records(None).len(), 0);
    assert_eq!(s.next_idx(), 2); // Next index is preserved.
    assert_eq!(s.byte_capacity(), TEST_LOG_MEMORY_LIMIT); // Capacity is preserved.
}

#[test]
fn test_deallocate() {
    let mut s = LogMemoryStore::new();
    s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);
    assert!(s.maybe_page_map().is_some());
    assert_eq!(s.byte_capacity(), TEST_LOG_MEMORY_LIMIT);

    s.deallocate();

    assert!(s.maybe_page_map().is_none());
    assert_eq!(s.byte_capacity(), 0);
    // Re-initializing (e.g. via resize) should work.
    s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);
    assert_eq!(s.byte_capacity(), TEST_LOG_MEMORY_LIMIT);
}

#[test]
fn test_deallocate_when_resize_to_zero() {
    let mut s = LogMemoryStore::new();
    s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);
    assert!(s.maybe_page_map().is_some());
    assert_eq!(s.byte_capacity(), TEST_LOG_MEMORY_LIMIT);

    s.resize_for_testing(0);

    assert!(s.maybe_page_map().is_none());
    assert_eq!(s.byte_capacity(), 0);
}

#[test]
fn test_single_record_returned_by_records_no_filter() {
    let mut s = LogMemoryStore::new();
    s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);

    let mut delta = CanisterLog::new_delta_with_next_index(0, TEST_LOG_MEMORY_LIMIT);
    delta.add_record(1000, b"only_record".to_vec());
    s.append_delta_log(&mut delta);

    // No filter — the single record must be returned.
    let records = s.records(None);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].idx, 0);
    assert_eq!(records[0].content, b"only_record");
}

#[test]
fn test_resize_up_preserves_records_and_next_idx() {
    let initial_capacity = EXPECTED_DATA_CAPACITY_MIN;
    let larger_capacity = 3 * initial_capacity;

    let mut s = LogMemoryStore::new();
    s.resize_for_testing(initial_capacity);

    // Append 3 records.
    let mut delta = CanisterLog::new_delta_with_next_index(0, initial_capacity);
    delta.add_record(1000, b"aaa".to_vec());
    delta.add_record(2000, b"bbb".to_vec());
    delta.add_record(3000, b"ccc".to_vec());
    s.append_delta_log(&mut delta);

    let records_before = s.records(None);
    assert_eq!(records_before.len(), 3);
    assert_eq!(s.next_idx(), 3);
    assert_eq!(s.byte_capacity(), initial_capacity);

    // Resize up.
    s.resize_for_testing(larger_capacity);

    // Records and next_idx must be preserved.
    assert_eq!(s.records(None), records_before);
    assert_eq!(s.next_idx(), 3);
    assert_eq!(s.byte_capacity(), larger_capacity);

    // Appending after resize must continue from next_idx == 3.
    let mut delta = CanisterLog::new_delta_with_next_index(s.next_idx(), larger_capacity);
    delta.add_record(4000, b"ddd".to_vec());
    s.append_delta_log(&mut delta);

    assert_eq!(s.next_idx(), 4);
    let records = s.records(None);
    assert_eq!(records.len(), 4);
    assert_eq!(records[3].idx, 3);
    assert_eq!(records[3].content, b"ddd");
}

#[test]
fn test_resize_down_preserves_records_and_next_idx() {
    let smaller_capacity = EXPECTED_DATA_CAPACITY_MIN;
    let initial_capacity = 3 * smaller_capacity;

    let mut s = LogMemoryStore::new();
    s.resize_for_testing(initial_capacity);

    // Append a few small records (fit in both capacities).
    let mut delta = CanisterLog::new_delta_with_next_index(0, initial_capacity);
    delta.add_record(1000, b"aaa".to_vec());
    delta.add_record(2000, b"bbb".to_vec());
    s.append_delta_log(&mut delta);

    let records_before = s.records(None);
    assert_eq!(records_before.len(), 2);
    assert_eq!(s.next_idx(), 2);

    // Resize down.
    s.resize_for_testing(smaller_capacity);

    // Records and next_idx must be preserved.
    assert_eq!(s.records(None), records_before);
    assert_eq!(s.next_idx(), 2);
    assert_eq!(s.byte_capacity(), smaller_capacity);
}

#[test]
fn test_from_checkpoint() {
    let some_page_map = Some(PageMap::new_for_testing());

    let s = LogMemoryStore::from_checkpoint(some_page_map, TEST_NEXT_IDX, None);
    assert!(s.maybe_page_map().is_some());
    assert_eq!(s.next_idx(), TEST_NEXT_IDX);
}

/// Returns a store holding one record, logged at `timestamp`.
fn store_with_one_record(timestamp: u64) -> LogMemoryStore {
    let mut s = LogMemoryStore::new();
    s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);
    let mut delta = CanisterLog::default_delta();
    delta.add_record(timestamp, b"a".to_vec());
    s.append_delta_log(&mut delta);
    s
}

/// Returns a store loaded, without metadata, from the page map of a store
/// holding one record, logged at `timestamp`.
fn loaded_store_with_one_record(timestamp: u64) -> LogMemoryStore {
    let s = store_with_one_record(timestamp);
    LogMemoryStore::from_checkpoint(s.maybe_page_map().cloned(), s.next_idx(), None)
}

/// Returns `store` reloaded from its page map with the given metadata, as when
/// loading a checkpoint.
fn reload_with_metadata(
    store: &LogMemoryStore,
    metadata: Option<LogMemoryStoreMetadata>,
) -> LogMemoryStore {
    LogMemoryStore::from_checkpoint(store.maybe_page_map().cloned(), store.next_idx(), metadata)
}

/// Returns `store`'s checkpoint metadata after a round trip through its
/// encoding.
fn encoded_and_decoded_metadata(store: &LogMemoryStore) -> Option<LogMemoryStoreMetadata> {
    store.checkpoint_metadata().map(|metadata| {
        LogMemoryStoreMetadata::decode(&metadata.encoded_header(), metadata.first_timestamp())
            .unwrap()
    })
}

#[test]
fn test_checkpoint_metadata_of_unallocated_store_is_none() {
    assert_eq!(LogMemoryStore::new().checkpoint_metadata(), None);
}

#[test]
fn test_checkpoint_metadata_of_empty_store() {
    let mut s = LogMemoryStore::new();
    s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);

    let metadata = encoded_and_decoded_metadata(&s);
    assert_eq!(metadata, s.checkpoint_metadata());
    assert_eq!(metadata.unwrap().first_timestamp(), None);

    let loaded = reload_with_metadata(&s, metadata);
    assert_eq!(loaded.header_cache.get(), s.header_cache.get());
    assert_eq!(loaded.first_timestamp_cache.get(), Some(&None));
    assert!(loaded.is_empty());
    assert_eq!(loaded.memory_usage(), s.memory_usage());
}

#[test]
fn test_loading_with_checkpoint_metadata_seeds_the_caches() {
    let s = store_with_one_record(1_000_000_000);

    let metadata = encoded_and_decoded_metadata(&s);
    assert_eq!(metadata, s.checkpoint_metadata());
    assert_eq!(metadata.unwrap().first_timestamp(), Some(1_000_000_000));

    let loaded = reload_with_metadata(&s, metadata);
    assert_eq!(loaded.header_cache.get(), s.header_cache.get());
    assert_eq!(
        loaded.first_timestamp_cache.get(),
        Some(&Some(1_000_000_000))
    );
    assert_eq!(loaded.memory_usage(), s.memory_usage());
    assert_eq!(loaded.byte_capacity(), s.byte_capacity());
    assert_eq!(loaded.bytes_used(), s.bytes_used());
    assert_eq!(loaded.next_idx(), s.next_idx());
    assert_eq!(loaded.retention(), s.retention());
    assert_eq!(loaded.records(None), s.records(None));
}

#[test]
fn test_checkpoint_metadata_fills_empty_caches() {
    let loaded = loaded_store_with_one_record(1_000_000_000);
    assert_eq!(loaded.header_cache.get(), None);
    assert_eq!(loaded.first_timestamp_cache.get(), None);

    // The same metadata as for the store before it was loaded.
    assert_eq!(
        loaded.checkpoint_metadata(),
        store_with_one_record(1_000_000_000).checkpoint_metadata()
    );
}

#[test]
fn test_checkpoint_metadata_is_ignored_without_page_map() {
    let metadata = store_with_one_record(1_000_000_000).checkpoint_metadata();
    let loaded = LogMemoryStore::from_checkpoint(None, TEST_NEXT_IDX, metadata);
    assert!(!loaded.is_allocated());
    assert_eq!(loaded.memory_usage(), 0);
    assert_eq!(loaded.first_timestamp(), None);
    assert_eq!(loaded.next_idx(), TEST_NEXT_IDX);
}

#[test]
fn test_validate_eq_accepts_store_loaded_with_its_metadata() {
    use ic_validate_eq::ValidateEq;

    let s = store_with_one_record(1_000_000_000);
    let loaded = reload_with_metadata(&s, s.checkpoint_metadata());
    assert_eq!(loaded.validate_eq(&s), Ok(()));
    assert_eq!(s.validate_eq(&loaded), Ok(()));

    // Also when the caches of one side are empty.
    let without_metadata = reload_with_metadata(&s, None);
    assert_eq!(loaded.validate_eq(&without_metadata), Ok(()));
    assert_eq!(without_metadata.validate_eq(&loaded), Ok(()));
}

#[test]
fn test_validate_eq_rejects_store_loaded_with_mismatching_metadata() {
    use ic_validate_eq::ValidateEq;

    let s = store_with_one_record(1_000_000_000);
    let metadata = s.checkpoint_metadata().unwrap();
    let mismatching = [
        // A different first timestamp.
        LogMemoryStoreMetadata::decode(&metadata.encoded_header(), Some(2_000_000_000)).unwrap(),
        // A different data capacity, as recorded in the persisted header.
        LogMemoryStoreMetadata {
            header: Header {
                data_capacity: MemorySize::new(metadata.header.data_capacity.get() * 2),
                ..metadata.header
            },
            ..metadata
        },
    ];
    for metadata in mismatching {
        // Constructed directly: in debug builds, `from_checkpoint` asserts
        // that the metadata matches the page map.
        let loaded = LogMemoryStore {
            maybe_page_map: s.maybe_page_map.clone(),
            persistent_next_idx: s.persistent_next_idx,
            header_cache: OnceLock::from(Some(metadata.header)),
            first_timestamp_cache: Arc::new(OnceLock::from(metadata.first_timestamp)),
        };
        let err = loaded.validate_eq(&s).unwrap_err();
        assert!(err.starts_with("checkpoint_metadata"), "{err}");
        assert!(s.validate_eq(&loaded).is_err());
    }
}

#[test]
fn test_decoding_checkpoint_metadata_rejects_invalid_input() {
    let empty = {
        let mut s = LogMemoryStore::new();
        s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);
        s.checkpoint_metadata().unwrap()
    };
    let non_empty = store_with_one_record(1_000_000_000)
        .checkpoint_metadata()
        .unwrap();

    // Wrong length.
    let mut too_long = non_empty.encoded_header();
    too_long.push(0);
    assert!(LogMemoryStoreMetadata::decode(&too_long, Some(1)).is_err());
    let too_short = &non_empty.encoded_header()[1..];
    assert!(LogMemoryStoreMetadata::decode(too_short, Some(1)).is_err());

    // Invalid magic.
    let mut bad_magic = non_empty.encoded_header();
    bad_magic[0] ^= 0xff;
    assert!(LogMemoryStoreMetadata::decode(&bad_magic, Some(1)).is_err());

    // A first timestamp exactly when the buffer is non-empty.
    assert!(LogMemoryStoreMetadata::decode(&non_empty.encoded_header(), None).is_err());
    assert!(LogMemoryStoreMetadata::decode(&empty.encoded_header(), Some(1)).is_err());
}

#[test]
fn test_first_timestamp_filled_on_first_use_after_loading() {
    let loaded = loaded_store_with_one_record(1_000_000_000);
    // Loading doesn't read the ring buffer.
    assert_eq!(loaded.first_timestamp_cache.get(), None);

    // Filled through a clone, it's there for the original too.
    let clone = loaded.clone();
    assert_eq!(clone.first_timestamp(), Some(1_000_000_000));
    assert_eq!(
        loaded.first_timestamp_cache.get(),
        Some(&Some(1_000_000_000))
    );
}

#[test]
fn test_fill_caches_reads_the_header_and_first_timestamp() {
    let loaded = loaded_store_with_one_record(1_000_000_000);
    assert_eq!(loaded.header_cache.get(), None);
    assert_eq!(loaded.first_timestamp_cache.get(), None);

    loaded.fill_caches();
    assert!(matches!(loaded.header_cache.get(), Some(Some(_))));
    assert_eq!(
        loaded.first_timestamp_cache.get(),
        Some(&Some(1_000_000_000))
    );
}

#[test]
fn test_mutating_a_clone_leaves_the_first_timestamp_of_the_others() {
    let loaded = loaded_store_with_one_record(1_000_000_000);
    let mut clone = loaded.clone();
    clone.clear();
    assert_eq!(clone.first_timestamp(), None);
    assert_eq!(loaded.first_timestamp(), Some(1_000_000_000));
}

#[test]
fn test_next_idx_preserved_after_deallocate() {
    let log_size = 4096;
    let mut delta = ic_types::CanisterLog::new_delta_with_next_index(TEST_NEXT_IDX, log_size);
    delta.add_record(1001, b"a".to_vec());
    delta.add_record(1002, b"b".to_vec());

    let mut store = LogMemoryStore::new();
    store.resize_for_testing(log_size);
    store.append_delta_log(&mut delta);
    assert_eq!(store.next_idx(), TEST_NEXT_IDX + 2);

    // Setting limit to 0 invokes deallocate()
    store.resize_for_testing(0);

    // The next_idx should be preserved even if deallocated
    assert_eq!(store.next_idx(), TEST_NEXT_IDX + 2);
}

#[test]
fn test_next_idx_preserved_when_appending_empty_delta_log() {
    let log_size = 4096;
    let next_idx = TEST_NEXT_IDX;

    let mut store = LogMemoryStore::new();
    store.resize_for_testing(log_size);
    assert_eq!(store.next_idx(), 0);

    // Delta log with no records but next_idx > 0, as produced by a message that
    // emitted no log records after the store had already moved on.
    let mut empty_delta = CanisterLog::new_delta_with_next_index(next_idx, log_size);
    assert!(empty_delta.is_empty());

    store.append_delta_log(&mut empty_delta);

    assert_eq!(store.next_idx(), next_idx);
}

#[test]
fn test_append_delta_log_drains_delta_log() {
    for log_memory_limit in [0, TEST_LOG_MEMORY_LIMIT] {
        let mut store = LogMemoryStore::new();
        store.resize_for_testing(log_memory_limit);

        let mut delta = CanisterLog::new_delta_with_next_index(TEST_NEXT_IDX, 4096);
        delta.add_record(1001, b"a".to_vec());
        delta.add_record(1002, b"b".to_vec());
        let byte_capacity = delta.byte_capacity();

        store.append_delta_log(&mut delta);

        // The records are removed, but the next index and capacity are kept.
        assert!(delta.is_empty());
        assert_eq!(delta.bytes_used(), 0);
        assert_eq!(delta.next_idx(), TEST_NEXT_IDX + 2);
        assert_eq!(delta.byte_capacity(), byte_capacity);
        assert_eq!(store.next_idx(), TEST_NEXT_IDX + 2);

        // Appending the drained delta log again has no effect.
        let records = store.records(None);
        store.append_delta_log(&mut delta);
        assert_eq!(store.records(None), records);
        assert_eq!(store.next_idx(), TEST_NEXT_IDX + 2);
    }
}

#[test]
fn test_gap_in_delta_clears_store() {
    // Simulate a delta that overflowed its capacity and evicted older records,
    // creating a gap between the store's next_idx and the delta's first record.
    //
    // Setup: store has records idx 0 and 1 (next_idx == 2).
    // Delta: starts at idx 5 (gap: 2, 3, 4 were evicted from the delta).
    // Expected: store is cleared before appending, so only idx 5 remains.
    let mut s = LogMemoryStore::new();
    s.resize_for_testing(TEST_LOG_MEMORY_LIMIT);

    // Populate the store with records 0 and 1.
    let mut initial = CanisterLog::new_delta_with_next_index(0, TEST_LOG_MEMORY_LIMIT);
    initial.add_record(100, b"store #0".to_vec());
    initial.add_record(101, b"store #1".to_vec());
    s.append_delta_log(&mut initial);
    assert_eq!(s.next_idx(), 2);
    assert_eq!(s.records(None).len(), 2);

    // Build a delta that starts at idx 5 (gap: 2, 3, 4 evicted).
    let mut delta = CanisterLog::new_delta_with_next_index(5, TEST_LOG_MEMORY_LIMIT);
    delta.add_record(202, b"delta #2".to_vec());
    s.append_delta_log(&mut delta);

    // The gap (5 > 2) triggers a clear; only the delta record survives.
    let records = s.records(None);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].idx, 5);
    assert_eq!(records[0].content, b"delta #2");
    assert_eq!(s.next_idx(), 6);
}
