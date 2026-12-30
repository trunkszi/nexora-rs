//! Allocator that keeps freed I/O buffers mapped and checks them for late writes.
//!
//! AddressSanitizer instruments CPU accesses only. A kernel completion that
//! writes into a freed receive buffer is invisible to it, so freed blocks of
//! buffer size are filled with a pattern and held until the pattern is checked.
use std::{
    alloc::{GlobalAlloc, Layout},
    ptr,
    sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering},
};

const POISON: u8 = 0xa5;
const SLOTS: usize = 1024;
/// Sizes of socket receive and transmit buffers fall inside this range.
const HELD_SIZES: std::ops::RangeInclusive<usize> = 1024..=64 * 1024;

struct Slot {
    claimed: AtomicBool,
    block: AtomicPtr<u8>,
    size: AtomicUsize,
    align: AtomicUsize,
}
impl Slot {
    const fn empty() -> Self {
        Self {
            claimed: AtomicBool::new(false),
            block: AtomicPtr::new(ptr::null_mut()),
            size: AtomicUsize::new(0),
            align: AtomicUsize::new(0),
        }
    }
}

static HELD: [Slot; SLOTS] = [const { Slot::empty() }; SLOTS];
static CURSOR: AtomicUsize = AtomicUsize::new(0);
static TOTAL: AtomicU64 = AtomicU64::new(0);
static DIRTY: AtomicU64 = AtomicU64::new(0);

/// Global allocator that delays the release of buffer-sized blocks.
pub struct Quarantine<A>(pub A);

// SAFETY: Every request is forwarded to the inner allocator with its original
// layout. A held block stays allocated there and is released exactly once, by
// the thread that claimed its slot.
unsafe impl<A: GlobalAlloc> GlobalAlloc for Quarantine<A> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: The caller supplies a valid non-zero layout.
        unsafe { self.0.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        if !HELD_SIZES.contains(&layout.size()) {
            // SAFETY: The caller returns a block of this allocator and layout.
            return unsafe { self.0.dealloc(block, layout) };
        }
        let slot = &HELD[CURSOR.fetch_add(1, Ordering::Relaxed) % SLOTS];
        if slot.claimed.swap(true, Ordering::Acquire) {
            // SAFETY: As above. A concurrent owner of the slot keeps its block.
            return unsafe { self.0.dealloc(block, layout) };
        }
        // SAFETY: The caller gave up the block, which stays allocated for its
        // full size while it is held.
        unsafe { ptr::write_bytes(block, POISON, layout.size()) };
        let old = slot.block.swap(block, Ordering::Relaxed);
        let size = slot.size.swap(layout.size(), Ordering::Relaxed);
        let align = slot.align.swap(layout.align(), Ordering::Relaxed);
        TOTAL.fetch_add(1, Ordering::Relaxed);
        if !old.is_null() {
            // SAFETY: The claimed slot held this block with the recorded layout,
            // which was valid when the block was allocated.
            unsafe {
                if is_dirty(old, size) {
                    DIRTY.fetch_add(1, Ordering::Relaxed);
                }
                self.0
                    .dealloc(old, Layout::from_size_align_unchecked(size, align));
            }
        }
        slot.claimed.store(false, Ordering::Release);
    }
}

/// # Safety
/// `block` must be allocated for `size` bytes and filled with the pattern.
unsafe fn is_dirty(block: *const u8, size: usize) -> bool {
    // The kernel may have written here, so the compiler must not assume the
    // pattern stored earlier is still present.
    (0..size).any(|at| {
        // SAFETY: `at` is below the size of the live, initialized block.
        unsafe { block.add(at).read_volatile() != POISON }
    })
}

/// Counts freed blocks modified after release, including blocks still held.
#[must_use]
pub fn late_writes() -> u64 {
    let mut dirty = DIRTY.load(Ordering::Relaxed);
    for slot in &HELD {
        if slot.claimed.swap(true, Ordering::Acquire) {
            continue;
        }
        let block = slot.block.load(Ordering::Relaxed);
        // SAFETY: The claimed slot keeps its block allocated for this check.
        if !block.is_null() && unsafe { is_dirty(block, slot.size.load(Ordering::Relaxed)) } {
            dirty += 1;
        }
        slot.claimed.store(false, Ordering::Release);
    }
    dirty
}

/// Number of blocks that entered quarantine since process start.
#[must_use]
pub fn held_total() -> u64 {
    TOTAL.load(Ordering::Relaxed)
}
