//! Portable send/receive error accounting for non-Unix targets (Windows).

use std::io;
use std::sync::atomic::{AtomicU64, Ordering};

/// Why a datagram was not sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropReason {
    Buffer,
    TooBig,
    Refused,
}

impl DropReason {
    pub const ALL: [Self; 3] = [Self::Buffer, Self::TooBig, Self::Refused];

    pub fn label(self) -> &'static str {
        match self {
            Self::Buffer => "buffer",
            Self::TooBig => "too_big",
            Self::Refused => "refused",
        }
    }

    pub fn from_error(e: &io::Error) -> Self {
        if e.raw_os_error() == Some(10040) {
            return Self::TooBig;
        }
        match e.kind() {
            io::ErrorKind::WouldBlock => Self::Buffer,
            _ => Self::Refused,
        }
    }
}

static DROPPED: [AtomicU64; 3] = [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)];

fn reason_idx(reason: DropReason) -> usize {
    match reason {
        DropReason::Buffer => 0,
        DropReason::TooBig => 1,
        DropReason::Refused => 2,
    }
}

/// Total datagrams dropped for `reason` since process start.
pub fn dropped(reason: DropReason) -> u64 {
    DROPPED[reason_idx(reason)].load(Ordering::Relaxed)
}

/// Account for `count` dropped datagrams.
pub fn note_dropped(e: &io::Error, count: usize) {
    let idx = reason_idx(DropReason::from_error(e));
    DROPPED[idx].fetch_add(u64::try_from(count).unwrap_or(u64::MAX), Ordering::Relaxed);
}

/// Rate-limited logger for socket errors.
pub struct LogLimiter {
    next_ms: AtomicU64,
    unlogged: AtomicU64,
}

impl LogLimiter {
    #[expect(clippy::new_without_default, reason = "made for statics")]
    pub const fn new() -> Self {
        Self {
            next_ms: AtomicU64::new(0),
            unlogged: AtomicU64::new(0),
        }
    }

    pub fn log(&self, what: &str, e: &io::Error) -> bool {
        use std::sync::OnceLock;
        use std::time::Instant;
        static START: OnceLock<Instant> = OnceLock::new();
        let now_ms = u64::try_from(START.get_or_init(Instant::now).elapsed().as_millis())
            .unwrap_or(u64::MAX);
        self.unlogged.fetch_add(1, Ordering::Relaxed);
        let next = self.next_ms.load(Ordering::Relaxed);
        if now_ms < next {
            return false;
        }
        if self
            .next_ms
            .compare_exchange(
                next,
                now_ms.saturating_add(10_000),
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_err()
        {
            return false;
        }
        let count = self.unlogged.swap(0, Ordering::Relaxed);
        eprintln!("yipd: warning: {what} failed {count} time(s): {e} (logged at most every 10 s)");
        true
    }
}

/// Tells receive errors that leave the socket usable from those that end the loop.
#[derive(Debug, Default)]
pub struct RecvErrors {
    denied: u32,
}

impl RecvErrors {
    pub const fn new() -> Self {
        Self { denied: 0 }
    }

    pub fn soft(&mut self, e: &io::Error) -> bool {
        if e.kind() == io::ErrorKind::PermissionDenied {
            self.denied += 1;
            return self.denied < 100;
        }
        self.denied = 0;
        matches!(
            e.kind(),
            io::ErrorKind::WouldBlock
                | io::ErrorKind::Interrupted
                | io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::TimedOut
        )
    }

    pub fn received(&mut self) {
        self.denied = 0;
    }
}
