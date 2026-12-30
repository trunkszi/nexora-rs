//! Common send preparation for both socket owners.
use std::os::fd::RawFd;

use liburing::{backend::RawSqe, ops::net};

/// # Safety
/// The caller owns the SQE and retains the socket and buffer until the final CQE.
#[inline]
pub(crate) unsafe fn prepare(sqe: *mut RawSqe, fd: RawFd, ptr: *const u8, len: usize) {
    // SAFETY: The socket owner guarantees the SQE and DMA lifetimes.
    unsafe { net::prep_send(sqe, fd, ptr, len, libc::MSG_NOSIGNAL) }
}
