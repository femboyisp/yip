//! The relay reconciler's clock (#454).
//!
//! Dwells, hydrate timeouts, relay health (`last_seen`) and unhealthy and
//! per-network holds are durations. They are kept in the database as
//! Unix seconds (so a restart resumes them), but measured in-process with
//! [`CtrlClock::monotonic`]: the wall clock read once at start plus a
//! monotonic `Instant`, so an NTP step while running neither abandons
//! hydrates and holds relays out (forward) nor stalls dwells (backward).
//! A step across a restart is absorbed by
//! [`crate::store::StoreHandle::normalize_relay_times`] at startup.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use crate::store::now_unix;

enum Inner {
    Monotonic { wall0: u64, start: Instant },
    Manual(AtomicU64),
}

/// Seconds on a clock that never steps within a process.
#[derive(Clone)]
pub struct CtrlClock(Arc<Inner>);

impl Default for CtrlClock {
    fn default() -> Self {
        Self::monotonic()
    }
}

impl CtrlClock {
    /// The wall clock now, advancing with a monotonic clock from here on.
    pub fn monotonic() -> Self {
        Self(Arc::new(Inner::Monotonic {
            wall0: now_unix(),
            start: Instant::now(),
        }))
    }

    /// A clock that reads `secs` until [`set`](Self::set) (tests).
    pub fn manual(secs: u64) -> Self {
        Self(Arc::new(Inner::Manual(AtomicU64::new(secs))))
    }

    /// Set a [`manual`](Self::manual) clock; no effect on a monotonic one.
    pub fn set(&self, secs: u64) {
        if let Inner::Manual(v) = &*self.0 {
            v.store(secs, Ordering::Relaxed);
        }
    }

    /// The current time, in Unix-like seconds.
    pub fn now(&self) -> u64 {
        match &*self.0 {
            Inner::Monotonic { wall0, start } => wall0.saturating_add(start.elapsed().as_secs()),
            Inner::Manual(v) => v.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_monotonic_clock_starts_at_the_wall_clock_and_never_goes_back() {
        let c = CtrlClock::monotonic();
        let wall = now_unix();
        let a = c.now();
        assert!(a.abs_diff(wall) <= 1, "{a} vs {wall}");
        let b = c.clone().now();
        assert!(b >= a);
    }

    #[test]
    fn a_manual_clock_reads_what_it_is_set_to() {
        let c = CtrlClock::manual(100);
        let shared = c.clone();
        assert_eq!(c.now(), 100);
        shared.set(250);
        assert_eq!(c.now(), 250);
        CtrlClock::monotonic().set(5);
    }
}
