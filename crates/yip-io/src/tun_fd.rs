//! `read(2)` and `write(2)` on a fd that may be a TUN device, with the
//! syscalls' return convention (`-1` and `errno` on failure).
//!
//! Linux TUN fds carry bare IP packets (`IFF_NO_PI`), so these are the plain
//! syscalls. On FreeBSD and OpenBSD a TUN fd's packets carry a 4-byte
//! address-family header; `yip-device` registers each such fd for as long as
//! it is open, and for those these add the header on write and strip it on
//! read. Any other fd (a pipe, a socket) is read and written as is.

use std::os::fd::RawFd;

/// Read one packet from `fd` into `buf`.
#[inline]
pub(crate) fn read(fd: RawFd, buf: &mut [u8]) -> libc::ssize_t {
    #[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos"))]
    if yip_device::af_frame::is_framed(fd) {
        return yip_device::af_frame::read(fd, buf);
    }
    // SAFETY: `buf` is a live, exclusively borrowed buffer of `buf.len()`
    // bytes; `read` writes at most that many.
    unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) }
}

/// Write the packet `buf` to `fd`.
#[inline]
pub(crate) fn write(fd: RawFd, buf: &[u8]) -> libc::ssize_t {
    #[cfg(any(target_os = "freebsd", target_os = "openbsd", target_os = "macos"))]
    if yip_device::af_frame::is_framed(fd) {
        return yip_device::af_frame::write(fd, buf);
    }
    // SAFETY: `buf` is a live buffer of `buf.len()` bytes; `write` only
    // reads it.
    unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) }
}

/// How often, at most, [`note_full_queue`] logs.
#[cfg(not(target_os = "linux"))]
const FULL_QUEUE_LOG_EVERY_MS: u64 = 10_000;

/// Packets dropped on a full TUN queue since the last log.
#[cfg(not(target_os = "linux"))]
static FULL_QUEUE_DROPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// When it last logged, in ms since [`full_queue_epoch`] (0: never).
#[cfg(not(target_os = "linux"))]
static FULL_QUEUE_LOGGED_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[cfg(not(target_os = "linux"))]
fn full_queue_epoch() -> std::time::Instant {
    static EPOCH: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    *EPOCH.get_or_init(std::time::Instant::now)
}

/// A packet `who` wrote to a TUN fd was dropped with `ENOBUFS`: the BSDs'
/// netisr queue is full, which under load happens at packet rate. Counted,
/// and logged at most every 10 s with the count, not once per packet.
#[cfg(not(target_os = "linux"))]
pub(crate) fn note_full_queue(who: &str) {
    use std::sync::atomic::Ordering;
    FULL_QUEUE_DROPS.fetch_add(1, Ordering::Relaxed);
    // 1 + elapsed, so the first call (elapsed 0) is not "never logged".
    let now = 1 + u64::try_from(full_queue_epoch().elapsed().as_millis()).unwrap_or(u64::MAX - 1);
    let last = FULL_QUEUE_LOGGED_MS.load(Ordering::Relaxed);
    if full_queue_log_due(last, now)
        && FULL_QUEUE_LOGGED_MS
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    {
        let n = FULL_QUEUE_DROPS.swap(0, Ordering::Relaxed);
        eprintln!(
            "{who}: tun queue full (ENOBUFS): {n} packet(s) dropped; raise \
             net.inet.ip.intr_queue_maxlen if this persists"
        );
    }
}

/// Whether a log is due at `now_ms`, last one at `last_ms` (0: never).
#[cfg(not(target_os = "linux"))]
fn full_queue_log_due(last_ms: u64, now_ms: u64) -> bool {
    last_ms == 0 || now_ms.saturating_sub(last_ms) >= FULL_QUEUE_LOG_EVERY_MS
}

#[cfg(all(test, not(target_os = "linux")))]
mod tests {
    use super::*;

    #[test]
    fn a_full_queue_is_logged_at_most_every_10_s() {
        assert!(full_queue_log_due(0, 1));
        assert!(!full_queue_log_due(1, 9_999));
        assert!(full_queue_log_due(1, 10_001));
        assert!(!full_queue_log_due(5_000, 14_999));
    }
}
