#[path = "../gateway_bench/steady.rs"]
mod steady;
use std::{
    alloc::{GlobalAlloc, Layout},
    sync::atomic::{AtomicUsize, Ordering::Relaxed},
};

use nexora_qualification::gateway_bench::*;

static ALLOC: AtomicUsize = AtomicUsize::new(0);
struct CountingAllocator;
// SAFETY: Both operations delegate the exact layout and pointer to the same allocator.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC.fetch_add(1, Relaxed);
        // SAFETY: GlobalAlloc callers supply a nonzero layout.
        unsafe { mimalloc::MiMalloc.alloc(layout) }
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        // SAFETY: p belongs to MiMalloc and layout matches the original allocation.
        unsafe { mimalloc::MiMalloc.dealloc(p, layout) }
    }
}
#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;
fn main() -> Check {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("server") => traffic::serve(),
        Some("soak") => traffic::soak(args.next().ok_or("seconds")?.parse()?),
        Some(kind @ ("ws" | "event_driven" | "sqpoll")) => traffic::measure(
            kind,
            args.next().ok_or("port")?.parse()?,
            args.next().ok_or("rate")?.parse()?,
            args.next().ok_or("count")?.parse()?,
        ),
        Some("steady") => steady::trace(&ALLOC, args.next().as_deref() == Some("inject")),
        _ => Err("unknown benchmark".into()),
    }
}
