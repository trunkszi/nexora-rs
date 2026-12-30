//! HTTP/1 messages under every chunk plan, with an encode and decode round trip.
#![no_main]
#![feature(cfg_sanitize)]

use libfuzzer_sys::fuzz_target;
use nexora_qualification::chaos_fuzz::properties;

// AddressSanitizer must own the heap to detect invalid accesses.
#[cfg(not(sanitize = "address"))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fuzz_target!(|input: &[u8]| properties::http1(input));
