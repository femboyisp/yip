//! How long the system has spent suspended.
//!
//! `std::time::Instant` reads `CLOCK_MONOTONIC` on Linux, which stops while
//! the system is suspended. A clock that must keep step with a peer's across
//! a suspend adds [`suspended_ms`] to it: `CLOCK_BOOTTIME` runs on through a
//! suspend, so the gap between the two grows by exactly the time suspended.
//!
//! What [`suspended_ms`] must count is the suspend that `Instant` missed,
//! so it pairs a suspend-inclusive clock with `CLOCK_MONOTONIC`, the clock
//! `Instant` reads on every Unix but Apple's:
//!
//! - OpenBSD: `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME` are the same clock
//!   (`nanouptime`), which runs on through a suspend (it is `CLOCK_UPTIME`
//!   that stops). `Instant` already counts the suspend, so the gap stays 0,
//!   and 0 is right: adding more would count the suspend twice.
//! - FreeBSD: `CLOCK_BOOTTIME` is an alias of `CLOCK_UPTIME`, and both read
//!   the same `nanouptime` as `CLOCK_MONOTONIC`. No pair of clocks there
//!   tells a suspend apart, so the gap stays 0 whether or not `Instant` ran
//!   on through it. If it did not, the key ratchet's desync detection (a
//!   forced rekey on step clocks out of line) is what brings the peers back.
//!
//! Elsewhere there is no such pair of clocks here, and [`suspended_ms`] is 0.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

/// Milliseconds the system spent suspended between two readings, each a
/// `(suspend-inclusive, monotonic)` pair of clocks in nanoseconds.
pub fn suspended_between(base: (u64, u64), now: (u64, u64)) -> u64 {
    let gap = |(with, without): (u64, u64)| with.saturating_sub(without);
    gap(now).saturating_sub(gap(base)) / 1_000_000
}

/// Milliseconds the system has spent suspended since this process first
/// asked, so the same for every thread. It never goes back, even though the
/// two clocks behind it are read one after the other.
pub fn suspended_ms() -> u64 {
    static BASE: OnceLock<(u64, u64)> = OnceLock::new();
    static MOST: AtomicU64 = AtomicU64::new(0);
    let now = read();
    let base = *BASE.get_or_init(|| now);
    let suspended = suspended_between(base, now);
    MOST.fetch_max(suspended, Ordering::Relaxed).max(suspended)
}

/// The suspend-inclusive and the monotonic clock, in nanoseconds. The
/// monotonic one is read first, so the other is never behind it.
fn read() -> (u64, u64) {
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "openbsd"
    ))]
    {
        let without = clock_ns(libc::CLOCK_MONOTONIC);
        (clock_ns(libc::CLOCK_BOOTTIME), without)
    }
    #[cfg(target_os = "macos")]
    {
        let without = clock_ns(libc::CLOCK_UPTIME_RAW);
        (clock_ns(libc::CLOCK_MONOTONIC_RAW), without)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "macos"
    )))]
    {
        (0, 0)
    }
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "macos"
))]
fn clock_ns(clock: libc::clockid_t) -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, writable `timespec` on the stack, and both
    // clocks this module passes are supported by every Linux since 2.6.39,
    // FreeBSD since 14 (`CLOCK_UPTIME` itself is older) and OpenBSD 6.1.
    // On failure `ts` stays zero, which reads as no suspend.
    let _ = unsafe { libc::clock_gettime(clock, &raw mut ts) };
    let secs = u64::try_from(ts.tv_sec).unwrap_or(0);
    let nanos = u64::try_from(ts.tv_nsec).unwrap_or(0);
    secs.saturating_mul(1_000_000_000).saturating_add(nanos)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suspend_is_the_growth_of_the_gap_between_the_clocks() {
        let s = 1_000_000_000;
        // Both ran together: nothing suspended.
        assert_eq!(suspended_between((10 * s, 4 * s), (20 * s, 14 * s)), 0);
        // The suspend-inclusive clock ran 7.5 s more.
        assert_eq!(
            suspended_between((10 * s, 4 * s), (27 * s + s / 2, 14 * s)),
            7_500
        );
        // Whole milliseconds only.
        assert_eq!(suspended_between((0, 0), (1_999_999, 0)), 1);
        // A reading that looks like less than none is none.
        assert_eq!(suspended_between((10 * s, 4 * s), (10 * s, 5 * s)), 0);
    }

    /// Nothing suspends a test run between two reads.
    #[test]
    fn no_suspend_while_the_tests_run() {
        assert_eq!(suspended_ms(), 0);
        assert_eq!(suspended_ms(), 0);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn the_clocks_read_time_since_boot() {
        let (with, without) = read();
        assert!(with >= without, "{with} {without}");
        // `/proc/uptime` counts seconds since boot, suspend included.
        let uptime: f64 = std::fs::read_to_string("/proc/uptime")
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .unwrap();
        let ours = with as f64 / 1e9;
        assert!((ours - uptime).abs() < 2.0, "{ours} s vs {uptime} s");
        let a = clock_ns(libc::CLOCK_MONOTONIC);
        std::thread::sleep(std::time::Duration::from_millis(20));
        let b = clock_ns(libc::CLOCK_MONOTONIC);
        assert!((20_000_000..2_000_000_000).contains(&(b - a)), "{}", b - a);
    }

    /// On the BSDs the suspend-inclusive clock is the very clock `Instant`
    /// reads, so the gap between them never grows and none is added.
    #[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
    #[test]
    fn the_bsd_clocks_are_one_clock() {
        let base = read();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let now = read();
        assert!(now.0 >= now.1, "{now:?}");
        assert_eq!(suspended_between(base, now), 0);
        // `Instant` reads `CLOCK_MONOTONIC`: it moves with ours.
        let i = std::time::Instant::now();
        let a = clock_ns(libc::CLOCK_MONOTONIC);
        std::thread::sleep(std::time::Duration::from_millis(20));
        let b = clock_ns(libc::CLOCK_MONOTONIC);
        let e = u64::try_from(i.elapsed().as_nanos()).unwrap();
        assert!(e + 5_000_000 >= b - a, "{e} vs {}", b - a);
    }
}
