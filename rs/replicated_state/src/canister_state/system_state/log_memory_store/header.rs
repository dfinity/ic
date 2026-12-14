use crate::canister_state::system_state::log_memory_store::{
    memory::{MemoryAddress, MemoryPosition, MemorySize},
    ring_buffer::{DATA_REGION_OFFSET, INDEX_TABLE_PAGES},
};
use more_asserts::{debug_assert_gt, debug_assert_lt};

/// Magic prefix that marks a properly initialized canister log buffer.
pub(super) const MAGIC: &[u8; 3] = b"CLB";

/// Size in bytes of the encoded header (see `Header::to_bytes`).
pub(super) const HEADER_ENCODED_SIZE: usize = 3 + 1 + 2 + 2 + 7 * 8;

/// Header structure for the log memory store (version 1).
/// This is the in-memory representation of the header.
#[derive(Copy, Clone, Eq, PartialEq, Debug)]
pub(super) struct Header {
    // Validation and compatibility.
    pub magic: [u8; 3],
    pub version: u8,

    // Index table metadata.
    pub index_table_pages: u16,
    pub index_entries_count: u16,

    // Data region metadata.
    pub data_offset: MemoryAddress,
    pub data_capacity: MemorySize,
    pub data_size: MemorySize,
    pub data_head: MemoryPosition,
    pub data_tail: MemoryPosition,

    // Monotonicity.
    pub next_idx: u64,
    pub max_timestamp: u64,
}

impl Header {
    pub fn new(data_capacity: MemorySize) -> Self {
        Self {
            version: 1,
            magic: *MAGIC,

            index_table_pages: INDEX_TABLE_PAGES as u16,
            index_entries_count: 0,

            data_offset: DATA_REGION_OFFSET,
            data_capacity,
            data_head: MemoryPosition::new(0),
            data_tail: MemoryPosition::new(0),
            data_size: MemorySize::new(0),

            next_idx: 0,
            max_timestamp: 0,
        }
    }

    /// Encodes the header as it is stored at the start of the ring buffer:
    /// the fields in declaration order, integers in little-endian.
    pub fn to_bytes(self) -> [u8; HEADER_ENCODED_SIZE] {
        let mut bytes = [0; HEADER_ENCODED_SIZE];
        let mut offset = 0;
        let mut put = |field: &[u8]| {
            bytes[offset..offset + field.len()].copy_from_slice(field);
            offset += field.len();
        };
        put(&self.magic);
        put(&[self.version]);
        put(&self.index_table_pages.to_le_bytes());
        put(&self.index_entries_count.to_le_bytes());
        put(&self.data_offset.get().to_le_bytes());
        put(&self.data_capacity.get().to_le_bytes());
        put(&self.data_size.get().to_le_bytes());
        put(&self.data_head.get().to_le_bytes());
        put(&self.data_tail.get().to_le_bytes());
        put(&self.next_idx.to_le_bytes());
        put(&self.max_timestamp.to_le_bytes());
        debug_assert_eq!(offset, HEADER_ENCODED_SIZE);
        bytes
    }

    /// Decodes a header encoded by `to_bytes`. Does not validate it.
    pub fn from_bytes(bytes: &[u8; HEADER_ENCODED_SIZE]) -> Self {
        fn take<const N: usize>(rest: &mut &[u8]) -> [u8; N] {
            let (field, tail) = rest
                .split_first_chunk::<N>()
                .expect("HEADER_ENCODED_SIZE covers all header fields");
            *rest = tail;
            *field
        }
        fn take_u64(rest: &mut &[u8]) -> u64 {
            u64::from_le_bytes(take(rest))
        }
        let mut rest: &[u8] = bytes;
        let header = Self {
            magic: take(&mut rest),
            version: u8::from_le_bytes(take(&mut rest)),
            index_table_pages: u16::from_le_bytes(take(&mut rest)),
            index_entries_count: u16::from_le_bytes(take(&mut rest)),
            data_offset: MemoryAddress::new(take_u64(&mut rest)),
            data_capacity: MemorySize::new(take_u64(&mut rest)),
            data_size: MemorySize::new(take_u64(&mut rest)),
            data_head: MemoryPosition::new(take_u64(&mut rest)),
            data_tail: MemoryPosition::new(take_u64(&mut rest)),
            next_idx: take_u64(&mut rest),
            max_timestamp: take_u64(&mut rest),
        };
        debug_assert!(rest.is_empty());
        header
    }

    /// Clears log records and index table, but keeps the data capacity.
    pub fn clear(&mut self) {
        // Clear index table.
        self.index_entries_count = 0;
        // Clear log entries, but keep data capacity unchanged.
        self.data_head = MemoryPosition::new(0);
        self.data_tail = MemoryPosition::new(0);
        self.data_size = MemorySize::new(0);
        // Do not clear next_idx, it must be always growing.
        self.max_timestamp = 0;
    }

    pub fn advance_position(
        &self,
        position: MemoryPosition,
        distance: MemorySize,
    ) -> MemoryPosition {
        debug_assert_gt!(self.data_capacity.get(), 0);
        debug_assert_gt!(distance.get(), 0);
        debug_assert_lt!(position.get(), self.data_capacity.get());
        (position + distance) % self.data_capacity
    }

    pub fn is_alive(&self, position: MemoryPosition) -> bool {
        let capacity_position = MemoryPosition::new(self.data_capacity.get());
        if position >= capacity_position {
            return false;
        }

        if self.data_head == self.data_tail {
            // If head==tail and size==0, the buffer is empty.
            if self.data_size.get() == 0 {
                return false;
            }
            // if head==tail but size==capacity, the buffer is full.
            if self.data_size == self.data_capacity {
                return true;
            }
        }
        if self.data_head < self.data_tail {
            // No wrap, position is in [head, tail)
            self.data_head <= position && position < self.data_tail
        } else {
            // Wraps around, position is in [0, tail) or [head, capacity)
            position < self.data_tail
                || (self.data_head <= position && position < capacity_position)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_header_sets_defaults() {
        let capacity = MemorySize::new(1024);
        let h = Header::new(capacity);
        assert_eq!(h.magic, *b"CLB");
        assert_eq!(h.version, 1);
        assert_eq!(h.index_table_pages, 1);
        assert_eq!(h.index_entries_count, 0);
        assert_eq!(h.data_capacity, capacity);
        assert_eq!(h.data_head, MemoryPosition::new(0));
        assert_eq!(h.data_tail, MemoryPosition::new(0));
        assert_eq!(h.data_size, MemorySize::new(0));
        assert_eq!(h.next_idx, 0);
        assert_eq!(h.max_timestamp, 0);
    }

    #[test]
    fn advance_position_wraps_correctly() {
        // With capacity 100, advancing 20 from position 90 wraps to 10.
        let capacity = MemorySize::new(100);
        let h = Header::new(capacity);
        let next = h.advance_position(MemoryPosition::new(90), MemorySize::new(20));
        assert_eq!(next, MemoryPosition::new(10));
    }

    #[test]
    fn is_alive_returns_false_when_outside_capacity() {
        // Positions >= capacity are always not alive.
        let mut h = Header::new(MemorySize::new(64));
        h.data_head = MemoryPosition::new(0);
        h.data_tail = MemoryPosition::new(0);
        h.data_size = MemorySize::new(64);
        assert!(!h.is_alive(MemoryPosition::new(64)));
        assert!(!h.is_alive(MemoryPosition::new(65)));
    }

    #[test]
    fn is_alive_returns_false_when_empty() {
        // When head==tail and size==0, buffer is empty, no positions are alive.
        let mut h = Header::new(MemorySize::new(64));
        h.data_head = MemoryPosition::new(0);
        h.data_tail = MemoryPosition::new(0);
        h.data_size = MemorySize::new(0);
        assert!(!h.is_alive(MemoryPosition::new(0)));
        assert!(!h.is_alive(MemoryPosition::new(1)));
    }

    #[test]
    fn is_alive_returns_true_when_full() {
        // When head==tail and size==capacity, buffer is full, all positions are alive.
        let mut h = Header::new(MemorySize::new(16));
        h.data_head = MemoryPosition::new(0);
        h.data_tail = MemoryPosition::new(0);
        h.data_size = MemorySize::new(16);
        assert!(h.is_alive(MemoryPosition::new(0)));
        assert!(h.is_alive(MemoryPosition::new(10)));
        assert!(h.is_alive(MemoryPosition::new(15)));
    }

    #[test]
    fn is_alive_no_wrap_range() {
        // Capacity 100, no wrap, live bytes span [10..50).
        let mut h = Header::new(MemorySize::new(100));
        h.data_head = MemoryPosition::new(10);
        h.data_tail = MemoryPosition::new(50);
        h.data_size = MemorySize::new(40);
        // [10..50)
        assert!(!h.is_alive(MemoryPosition::new(9)));
        assert!(h.is_alive(MemoryPosition::new(10)));
        assert!(h.is_alive(MemoryPosition::new(49)));
        assert!(!h.is_alive(MemoryPosition::new(50)));
    }

    #[test]
    fn encoding_has_the_documented_layout() {
        let header = Header {
            magic: *MAGIC,
            version: 1,
            index_table_pages: 0x0302,
            index_entries_count: 0x0504,
            data_offset: MemoryAddress::new(6),
            data_capacity: MemorySize::new(7),
            data_size: MemorySize::new(8),
            data_head: MemoryPosition::new(9),
            data_tail: MemoryPosition::new(10),
            next_idx: 11,
            max_timestamp: 0x0c0d_0e0f_1011_1213,
        };
        let mut expected = b"CLB".to_vec();
        expected.extend([1, 0x02, 0x03, 0x04, 0x05]);
        for value in [6_u64, 7, 8, 9, 10, 11, 0x0c0d_0e0f_1011_1213] {
            expected.extend(value.to_le_bytes());
        }

        let bytes = header.to_bytes();
        assert_eq!(bytes.to_vec(), expected);
        assert_eq!(Header::from_bytes(&bytes), header);
    }

    #[test]
    fn is_alive_wraps_around() {
        // Capacity 100, wraps around, live bytes span [80..100) and [0..20).
        let mut h = Header::new(MemorySize::new(100));
        h.data_head = MemoryPosition::new(80);
        h.data_tail = MemoryPosition::new(20);
        h.data_size = MemorySize::new(40);
        // [80..100)
        assert!(!h.is_alive(MemoryPosition::new(79)));
        assert!(h.is_alive(MemoryPosition::new(80)));
        assert!(h.is_alive(MemoryPosition::new(99)));
        assert!(!h.is_alive(MemoryPosition::new(100)));
        // [0..20)
        assert!(h.is_alive(MemoryPosition::new(0)));
        assert!(h.is_alive(MemoryPosition::new(19)));
        assert!(!h.is_alive(MemoryPosition::new(20)));
    }
}
