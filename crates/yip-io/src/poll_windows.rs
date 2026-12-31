//! Portable data-plane dispatch types for non-Unix targets (Windows).
//!
//! Mirrors the public types of [`crate::poll`] used by `yipd`'s `PeerManager`
//! and `DataPlane` without pulling in Unix `epoll`/`fcntl` syscalls.

use std::net::SocketAddr;
use std::time::Instant;

/// The `fate` of padding and cover datagrams.
pub const PADDING_FATE: u16 = u16::MAX;

/// Refresh `now_ms` after at most this many packets in a single burst.
pub const CLOCK_REFRESH_PACKETS: usize = 32;

/// Maximum TUN reads per event-loop wake.
pub const MAX_TUN_READS_PER_WAKE: usize = 64;

/// Maximum UDP batches per event-loop wake.
pub const MAX_UDP_BATCHES_PER_WAKE: usize = 16;

/// One egress datagram: its destination, FEC fate group, payload, and DF flag.
#[derive(Debug, Clone)]
pub struct EgressDatagram {
    pub fate: u16,
    pub dst: SocketAddr,
    pub bytes: Vec<u8>,
    pub df_clear: bool,
}

impl AsRef<[u8]> for EgressDatagram {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// What the event loop must do after a call to [`Dispatch::on_udp`].
pub enum DispatchOut<'a> {
    None,
    Tun(&'a [u8]),
    Udp(&'a [EgressDatagram]),
    Both(&'a [u8], &'a [EgressDatagram]),
    TunBatch(&'a [Vec<u8>]),
    TunBatchThenUdp(&'a [Vec<u8>], &'a [EgressDatagram]),
}

/// A single-threaded data-plane dispatch interface.
pub trait Dispatch {
    fn on_udp(
        &mut self,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
        out: &mut Vec<EgressDatagram>,
    ) -> DispatchOut<'_>;

    fn on_tun(&mut self, inner: &[u8], now_ms: u64, out: &mut Vec<EgressDatagram>);

    fn finish_tun(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}

    fn tick(&mut self, now_ms: u64, out: &mut Vec<EgressDatagram>);

    fn should_stop(&self) -> bool {
        false
    }

    fn recycle(&mut self, _batch: &mut Vec<EgressDatagram>) {}

    fn flush_due(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}

    fn next_flush_ms(&self, _now_ms: u64) -> Option<u64> {
        None
    }

    fn next_tick_ms(&self, now_ms: u64) -> Option<u64> {
        self.next_timeout_ms(now_ms)
    }

    fn next_timeout_ms(&self, _now_ms: u64) -> Option<u64> {
        None
    }

    fn drain_tun(&mut self, _out: &mut Vec<Vec<u8>>) {}
}

/// Cached monotonic millisecond clock refreshed periodically during a burst.
pub struct BurstClock {
    origin: Instant,
    base_ms: u64,
    now_ms: u64,
    seen: usize,
}

impl BurstClock {
    pub fn new(origin: Instant, now_ms: u64) -> Self {
        Self {
            origin,
            base_ms: now_ms,
            now_ms,
            seen: 0,
        }
    }

    pub fn now_ms(&mut self) -> u64 {
        self.seen += 1;
        if self.seen >= CLOCK_REFRESH_PACKETS {
            self.seen = 0;
            let elapsed = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.now_ms = self.base_ms.saturating_add(elapsed);
        }
        self.now_ms
    }
}
