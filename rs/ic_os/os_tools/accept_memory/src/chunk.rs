//! Memory claimed from the kernel and locked in RAM.

use nix::sys::mman::{MapFlags, ProtFlags, mlock, mmap_anonymous, munmap};
use std::ffi::c_void;
use std::num::NonZeroUsize;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};

/// How much memory to lock per `mlock` call. While `mlock` faults pages in, it holds the process's
/// memory map lock, which `munmap` must wait for; so releasing other chunks waits for at most this
/// much memory to be faulted in, not a whole chunk. It is also how much the kernel accepts at a
/// time.
const LOCK_STEP: usize = 4 << 20;

/// Anonymous memory, locked in RAM until dropped.
pub struct LockedChunk {
    ptr: NonNull<c_void>,
    len: usize,
}

// SAFETY: A `LockedChunk` never reads or writes its memory; it only unmaps it, which any thread
// may do.
unsafe impl Send for LockedChunk {}

impl LockedChunk {
    /// Maps `len` bytes of anonymous memory and locks them in RAM, which makes the kernel allocate,
    /// and so accept if need be, every page of it. Returns `None`, having released the memory, if
    /// `stop` is set before all of it is locked.
    pub fn new(len: NonZeroUsize, stop: &AtomicBool) -> nix::Result<Option<Self>> {
        // SAFETY: A new private mapping, at an address that the kernel chooses, aliases nothing.
        let ptr = unsafe {
            mmap_anonymous(
                None,
                len,
                ProtFlags::PROT_READ | ProtFlags::PROT_WRITE,
                MapFlags::MAP_PRIVATE,
            )?
        };
        // Unmaps the memory if the calls below fail.
        let chunk = Self {
            ptr,
            len: len.get(),
        };

        // Base pages only, so that the kernel doesn't compact memory to find free huge pages, and
        // khugepaged leaves this memory alone. This fails only if the kernel doesn't support
        // transparent huge pages, in which case there are no huge pages to avoid.
        #[cfg(target_os = "linux")]
        {
            use nix::sys::mman::{MmapAdvise, madvise};
            // SAFETY: Only affects how the kernel backs this chunk's own mapping.
            let _ = unsafe { madvise(ptr, chunk.len, MmapAdvise::MADV_NOHUGEPAGE) };
        }

        // Faults in every page, for writing, as the mapping is private and writable: so each page is
        // newly allocated (and zeroed), not the shared zero page. Locked pages stay allocated until
        // unmapped: they are never swapped out or reclaimed.
        for offset in (0..chunk.len).step_by(LOCK_STEP) {
            if stop.load(Ordering::Relaxed) {
                return Ok(None);
            }
            // SAFETY: `offset` is within the mapping, and locking only affects this chunk's own
            // mapping.
            unsafe { mlock(ptr.byte_add(offset), LOCK_STEP.min(chunk.len - offset))? };
        }

        Ok(Some(chunk))
    }
}

impl Drop for LockedChunk {
    fn drop(&mut self) {
        // SAFETY: `self` owns the mapping, and nothing references its memory.
        if let Err(err) = unsafe { munmap(self.ptr, self.len) } {
            eprintln!("accept-memory: failed to unmap {} bytes: {err}", self.len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks_nothing_once_stopped() {
        let len = NonZeroUsize::new(2 * LOCK_STEP).unwrap();
        assert!(
            LockedChunk::new(len, &AtomicBool::new(true))
                .unwrap()
                .is_none()
        );
    }

    /// Memory locked by this process, from `VmLck` in `/proc/self/status`.
    #[cfg(target_os = "linux")]
    fn locked_bytes() -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").unwrap();
        let value = status
            .lines()
            .find_map(|line| line.strip_prefix("VmLck:"))
            .unwrap();
        crate::proc::parse_kib(value).unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn locks_memory_until_dropped() {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a valid `rlimit` to write to.
        assert_eq!(
            unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) },
            0
        );
        let before = locked_bytes();
        // A whole lock step and part of another if the limit allows, in whole 64 KiB units (whole
        // pages of any size up to that).
        let len =
            (LOCK_STEP as u64 + (1 << 20)).min(limit.rlim_cur.saturating_sub(before)) & !0xffff;
        let Some(len) = NonZeroUsize::new(len as usize) else {
            eprintln!("Skipping: RLIMIT_MEMLOCK leaves less than 64 KiB to lock");
            return;
        };

        let chunk = LockedChunk::new(len, &AtomicBool::new(false))
            .unwrap()
            .unwrap();
        assert_eq!(locked_bytes(), before + len.get() as u64);
        drop(chunk);
        assert_eq!(locked_bytes(), before);
    }
}
