//! Peak heap allocations of writing, validating and loading a checkpoint's ingress
//! history. In a test binary of its own, so that no other test allocates while it
//! measures.

use ic_base_types::NumBytes;
use ic_protobuf::state::ingress::v1 as pb_ingress;
use ic_replicated_state::IngressHistoryState;
use ic_state_layout::{ProtoFileWith, ReadOnly, WriteOnly};
use ic_test_utilities_tmpdir::tmpdir;
use ic_test_utilities_types::ids::{canister_test_id, message_test_id, user_test_id};
use ic_types::ingress::{IngressState, IngressStatus, WasmResult};
use ic_types::time::UNIX_EPOCH;
use prost::Message;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

/// The system allocator, counting the bytes allocated and their peak.
struct CountingAllocator;

static ALLOCATED: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn on_alloc(size: usize) {
    let allocated = ALLOCATED.fetch_add(size, Ordering::Relaxed) + size;
    PEAK.fetch_max(allocated, Ordering::Relaxed);
}

fn on_dealloc(size: usize) {
    ALLOCATED.fetch_sub(size, Ordering::Relaxed);
}

// SAFETY: delegates to `System`, only counting.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            on_alloc(layout.size());
        }
        ptr
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc_zeroed(layout) };
        if !ptr.is_null() {
            on_alloc(layout.size());
        }
        ptr
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) };
        on_dealloc(layout.size());
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let new_ptr = unsafe { System.realloc(ptr, layout, new_size) };
        if !new_ptr.is_null() {
            // Counted as if both buffers existed at once, as they may while the
            // old one is copied.
            on_alloc(new_size);
            on_dealloc(layout.size());
        }
        new_ptr
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

/// Runs `f`, returning its result and the peak of its allocations above those
/// made before.
fn peak_allocated_by<R>(f: impl FnOnce() -> R) -> (R, usize) {
    let before = ALLOCATED.load(Ordering::Relaxed);
    PEAK.store(before, Ordering::Relaxed);
    let result = f();
    (result, PEAK.load(Ordering::Relaxed) - before)
}

const REPLY_SIZE: usize = 1 << 20;
const REPLIES: u64 = 16;
const REPLIES_SIZE: usize = REPLIES as usize * REPLY_SIZE;
/// Allowance for everything but the replies: statuses, message IDs, buffers.
const OVERHEAD: usize = 2 * REPLY_SIZE;

#[test]
fn ingress_history_takes_little_memory_beyond_its_replies() {
    let mut ingress_history = IngressHistoryState::new();
    for i in 0..REPLIES {
        ingress_history.insert(
            message_test_id(i),
            IngressStatus::Known {
                receiver: canister_test_id(i).get(),
                user_id: user_test_id(i),
                time: UNIX_EPOCH,
                state: IngressState::Completed(WasmResult::Reply(vec![i as u8; REPLY_SIZE])),
            },
            UNIX_EPOCH,
            NumBytes::from(u64::MAX),
            |_| {},
        );
    }
    let tempdir = tmpdir("ingress_history_memory");
    let path = tempdir.path().join("ingress_history.pbuf");

    // The measurement does see a copy of the replies, e.g. their encoding.
    let ((), peak) = peak_allocated_by(|| {
        let encoded = pb_ingress::IngressHistoryState::from(&ingress_history).encode_to_vec();
        assert!(encoded.len() > REPLIES_SIZE);
    });
    assert!(peak > REPLIES_SIZE, "{peak}");

    // Writing: the protobuf shares the replies, and is encoded straight to the file.
    let ((), peak) = peak_allocated_by(|| {
        ProtoFileWith::<pb_ingress::IngressHistoryState, WriteOnly>::from(path.clone())
            .serialize((&ingress_history).into())
            .unwrap()
    });
    assert!(peak < OVERHEAD, "{peak}");

    let file = ProtoFileWith::<pb_ingress::IngressHistoryState, ReadOnly>::from(path);

    // Validating: the replies stay in the mapped file, converted one at a time.
    let (result, peak) =
        peak_allocated_by(|| ingress_history.validate_eq_proto(file.deserialize().unwrap()));
    assert_eq!(result, Ok(()));
    assert!(peak < OVERHEAD, "{peak}");

    // Loading: the loaded ingress history's copy of the replies, and no other.
    let (loaded, peak) =
        peak_allocated_by(|| IngressHistoryState::try_from(file.deserialize().unwrap()).unwrap());
    assert_eq!(loaded, ingress_history);
    assert!(peak < REPLIES_SIZE + OVERHEAD, "{peak}");
}
