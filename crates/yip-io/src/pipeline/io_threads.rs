//! I/O stage threads of the pipelined data plane. Each thread does syscalls
//! only: it moves packets between a file descriptor and [`Batch`] slots that
//! travel through SPSC rings.
//!
//! Slots circulate: a reader takes an empty slot from `free`, fills it and
//! pushes it to `out`; a writer pops a slot from `input`, writes it and hands
//! it back through `free`. A reader never reads data it has no slot for, and
//! never drops a slot it filled unless it is stopped.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::batch::{Batch, BATCH_PACKETS, SLOTS_PER_DIRECTION};
use super::waker::Waker;
use crate::ack_coalesce::AckCompressor;
use crate::poll::{
    flush_tx, recv_mmsg, tun_read_once, write_to_tun_with, GsoScratch, MmsgBatchArena, TunRead,
    MAX_TUN_READS_PER_WAKE,
};
use crate::spsc::{SpscConsumer, SpscProducer};
use crate::tun_offload::{Coalescer, MAX_GSO_PAYLOAD, VNET_HDR_LEN};
use crate::MAX_WIRE_DATAGRAM;

/// Producer end of a slot ring.
pub type Tx = SpscProducer<Box<Batch>, SLOTS_PER_DIRECTION>;
/// Consumer end of a slot ring.
pub type Rx = SpscConsumer<Box<Batch>, SLOTS_PER_DIRECTION>;

/// Shared stop flag for the pipeline threads.
#[derive(Clone, Debug, Default)]
pub struct Stop(Arc<AtomicBool>);

impl Stop {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ask every thread holding a clone to return.
    pub fn stop(&self) {
        self.0.store(true, Ordering::SeqCst);
    }

    #[must_use]
    pub fn stopped(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// `poll` timeout while a reader's fd has nothing to read.
const IDLE_POLL_MS: libc::c_int = 10;
/// Busy spins before a waiting thread starts parking.
const SPINS: u32 = 64;
/// Maximum wait per step once spinning is over.
const SNOOZE: Duration = Duration::from_micros(500);
/// Source address stamped on packets read from the TUN device.
const TUN_SRC: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

/// Spin briefly, then park in short bounded steps.
struct Backoff(u32);

impl Backoff {
    const fn new() -> Self {
        Self(0)
    }

    fn snooze(&mut self) {
        if self.0 < SPINS {
            self.0 += 1;
            std::hint::spin_loop();
        } else {
            // A slot returned between the failed pop and this call leaves
            // an unpark token. The timeout also serves standalone readers
            // and rings whose producers do not send notifications.
            std::thread::park_timeout(SNOOZE);
        }
    }
}

#[expect(
    clippy::expect_used,
    reason = "pipeline I/O thread spawn failure is unrecoverable at startup"
)]
fn spawn(
    name: &str,
    f: impl FnOnce() -> io::Result<()> + Send + 'static,
) -> JoinHandle<io::Result<()>> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(f)
        .expect("spawn pipeline I/O thread")
}

/// Wait up to `timeout_ms` for `events` on `fd`. `EINTR` counts as a wakeup.
fn poll_fd(fd: RawFd, events: libc::c_short, timeout_ms: libc::c_int) -> io::Result<()> {
    let mut pfd = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    // SAFETY: one valid pollfd for the duration of the call.
    let r = unsafe { libc::poll(&raw mut pfd, 1, timeout_ms) };
    if r < 0 {
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
    Ok(())
}

/// Take an empty slot from `free`, waiting while it is empty. `None` once stopped.
fn take_slot(free: &Rx, stop: &Stop) -> Option<Box<Batch>> {
    let mut backoff = Backoff::new();
    loop {
        if let Some(mut b) = free.pop() {
            b.clear();
            return Some(b);
        }
        if stop.stopped() {
            return None;
        }
        backoff.snooze();
    }
}

/// Push `b` to `out` and wake its consumer, waiting while `out` is full.
/// `false` once stopped (the batch is dropped).
fn hand_over(mut b: Box<Batch>, out: &Tx, wake: &Waker, stop: &Stop) -> bool {
    let mut backoff = Backoff::new();
    loop {
        match out.push(b) {
            Ok(()) => {
                wake.wake();
                return true;
            }
            Err(back) => {
                b = back;
                if stop.stopped() {
                    return false;
                }
                // The consumer has work queued; make sure it is not parked.
                wake.wake();
                backoff.snooze();
            }
        }
    }
}

/// Return a written slot to `free` and wake its owner (`back`), waiting
/// while `free` is full. `false` once stopped.
fn give_back(mut b: Box<Batch>, free: &Tx, back: &Waker, stop: &Stop) -> bool {
    b.clear();
    let mut backoff = Backoff::new();
    loop {
        match free.push(b) {
            Ok(()) => {
                back.wake();
                return true;
            }
            Err(back) => {
                b = back;
                if stop.stopped() {
                    return false;
                }
                backoff.snooze();
            }
        }
    }
}

/// UDP reader: one `recv_mmsg` per slot, stamped with a sequence number and
/// handed to the consumer behind `wake`. It holds a slot before reading and
/// waits (without reading) while `free` is empty or `out` is full.
pub fn spawn_udp_reader(
    udp_fd: RawFd,
    free: Rx,
    out: Tx,
    wake: Arc<Waker>,
    stop: Stop,
) -> JoinHandle<io::Result<()>> {
    spawn("yip-udp-rx", move || {
        let mut arena = MmsgBatchArena::new_boxed();
        let mut seq = 0u64;
        let mut slot: Option<Box<Batch>> = None;
        while !stop.stopped() {
            let mut b = match slot.take() {
                Some(b) => b,
                None => match take_slot(&free, &stop) {
                    Some(b) => b,
                    None => break,
                },
            };
            let n = {
                let Batch {
                    bufs, lens, srcs, ..
                } = &mut *b;
                recv_mmsg(
                    udp_fd,
                    &mut bufs[..],
                    &mut lens[..],
                    &mut srcs[..],
                    &mut arena,
                )?
            };
            if n == 0 {
                slot = Some(b);
                poll_fd(udp_fd, libc::POLLIN, IDLE_POLL_MS)?;
                continue;
            }
            b.count = n;
            b.seq = seq;
            seq += 1;
            if !hand_over(b, &out, &wake, &stop) {
                break;
            }
        }
        Ok(())
    })
}

/// Fills TUN packets into slots in arrival order, handing each slot over as
/// soon as it is full (a super-packet continues into the next slot).
struct TunFill<'a> {
    free: &'a Rx,
    out: &'a Tx,
    wake: &'a Waker,
    stop: &'a Stop,
    cur: Option<Box<Batch>>,
    seq: u64,
    /// Set once stopped: no further packets are taken.
    halted: bool,
}

impl TunFill<'_> {
    /// Make sure a slot is held; `false` once stopped.
    fn ensure_slot(&mut self) -> bool {
        if self.halted {
            return false;
        }
        if self.cur.is_none() {
            self.cur = take_slot(self.free, self.stop);
            self.halted = self.cur.is_none();
        }
        !self.halted
    }

    fn send(&mut self, mut b: Box<Batch>) {
        b.seq = self.seq;
        self.seq += 1;
        if !hand_over(b, self.out, self.wake, self.stop) {
            self.halted = true;
        }
    }

    fn emit(&mut self, pkt: &[u8]) {
        if pkt.len() > MAX_WIRE_DATAGRAM || !self.ensure_slot() {
            return; // larger than any slot: dropped, as no wire datagram can carry it
        }
        let Some(b) = self.cur.as_mut() else {
            return;
        };
        b.push(pkt, TUN_SRC);
        if b.count == BATCH_PACKETS {
            if let Some(full) = self.cur.take() {
                self.send(full);
            }
        }
    }

    /// Hand over a partly filled slot (the fd ran dry).
    fn flush(&mut self) {
        if self.cur.as_ref().is_some_and(|b| b.count > 0) {
            if let Some(b) = self.cur.take() {
                self.send(b);
            }
        }
    }
}

/// TUN reader: reads, `split_gro`s and ACK-compresses exactly as
/// [`crate::poll::drain_tun`] does, filling slots in arrival order.
/// Unpark the returned handle's thread after replenishing `free` to
/// resume a stalled reader without waiting for the backoff timeout.
pub fn spawn_tun_reader(
    tun_fd: RawFd,
    vnet_hdr: bool,
    free: Rx,
    out: Tx,
    wake: Arc<Waker>,
    stop: Stop,
) -> JoinHandle<io::Result<()>> {
    spawn("yip-tun-rx", move || {
        let mut buf = vec![
            0u8;
            if vnet_hdr {
                VNET_HDR_LEN + MAX_GSO_PAYLOAD
            } else {
                MAX_WIRE_DATAGRAM
            }
        ];
        let mut split_out: Vec<u8> = Vec::new();
        let mut split_offs: Vec<(usize, usize)> = Vec::new();
        let mut ack = AckCompressor::new();
        let mut fill = TunFill {
            free: &free,
            out: &out,
            wake: &wake,
            stop: &stop,
            cur: None,
            seq: 0,
            halted: false,
        };
        let mut reads = 0usize;
        while !stop.stopped() {
            // Hold a slot before reading so nothing is read without a place to go.
            if !fill.ensure_slot() {
                break;
            }
            let read = tun_read_once(
                tun_fd,
                vnet_hdr,
                &mut buf,
                &mut split_out,
                &mut split_offs,
                &mut ack,
                |pkt| {
                    fill.emit(pkt);
                    !fill.halted
                },
            )?;
            match read {
                TunRead::Interrupted => continue,
                TunRead::Packets => {}
                TunRead::Dry | TunRead::Eof => {
                    // Dry: release what is buffered, then wait for more.
                    ack.flush(|pkt| fill.emit(pkt));
                    fill.flush();
                    reads = 0;
                    if fill.halted {
                        break;
                    }
                    if read == TunRead::Eof {
                        std::thread::sleep(SNOOZE); // nothing to poll for
                    } else {
                        poll_fd(tun_fd, libc::POLLIN, IDLE_POLL_MS)?;
                    }
                    continue;
                }
            }
            if fill.halted {
                break;
            }
            // drain_tun flushes the compressor after each burst of reads.
            reads += 1;
            if reads == MAX_TUN_READS_PER_WAKE {
                ack.flush(|pkt| fill.emit(pkt));
                reads = 0;
            }
        }
        Ok(())
    })
}

/// Wait on `wake` until `input` has a slot or `stop` is set. The producer
/// wakes it after each push; the timeout only bounds a missed wakeup.
fn wait_input(input: &Rx, wake: &Waker, stop: &Stop) -> io::Result<()> {
    wake.wait(IDLE_POLL_MS, || !input.is_empty() || stop.stopped())
}

/// Datagrams the UDP writer may send back to back.
const PACE_BURST: f64 = BATCH_PACKETS as f64;
/// How often the writer re-measures its send rate.
const PACE_WINDOW: Duration = Duration::from_millis(1);
/// The writer may send this much faster than it has been sending.
const PACE_HEADROOM: f64 = 1.75;
/// Lowest pace in datagrams per second (about 3.3-4.0 Gbit/s of full-size
/// datagrams), balancing fast TCP ramp-up with burst headroom on rate-capped paths.
const PACE_MIN_PPS: f64 = 350_000.0;
/// Weight of the newest window in the measured rate.
const PACE_EWMA: f64 = 0.25;
/// An idle gap at least this long resets the window without decaying `rate`.
const PACE_IDLE_GAP: Duration = Duration::from_millis(50);

/// Token bucket in front of the UDP writer, sized from its measured send rate.
///
/// The writer gets whole slots at once, often several when workers finish
/// together, and sends them as one burst. On a veth path (netem, containers)
/// such a burst lands in one CPU's receive backlog (`netdev_max_backlog`,
/// 1000 by default) faster than its softirq drains it, and the kernel drops
/// the rest; `run_poll`, which interleaves sends with packet work, does not
/// burst like that. The bucket lets the writer send at `PACE_HEADROOM` times
/// its recent rate (at least `PACE_MIN_PPS`), at most `PACE_BURST` datagrams
/// back to back, so a rising rate is followed within a few windows but a
/// burst is spread out.
struct Pacer {
    /// Datagrams per nanosecond the bucket refills at.
    per_ns: f64,
    tokens: f64,
    last: Instant,
    window_start: Instant,
    window_sent: f64,
    /// Measured rate, datagrams per second.
    rate: f64,
}

impl Pacer {
    fn new(now: Instant) -> Self {
        Self {
            per_ns: PACE_MIN_PPS / 1e9,
            tokens: PACE_BURST,
            last: now,
            window_start: now,
            window_sent: 0.0,
            rate: 0.0,
        }
    }

    fn refill(&mut self, now: Instant) {
        let ns = (now - self.last).as_nanos() as f64;
        self.tokens = (self.tokens + ns * self.per_ns).min(PACE_BURST);
        self.last = now;
        let elapsed = now - self.window_start;
        if elapsed >= PACE_WINDOW {
            if self.window_sent == 0.0 && elapsed >= PACE_IDLE_GAP {
                self.window_start = now;
            } else {
                let measured = self.window_sent / elapsed.as_secs_f64();
                self.rate += PACE_EWMA * (measured - self.rate);
                self.per_ns = (self.rate * PACE_HEADROOM).max(PACE_MIN_PPS) / 1e9;
                self.window_start = now;
                self.window_sent = 0.0;
            }
        }
    }

    /// How long to wait before `n` datagrams may go; zero once they may (and
    /// then they are counted as sent).
    fn delay(&mut self, n: usize, now: Instant) -> Duration {
        self.refill(now);
        let n = (n as f64).min(PACE_BURST);
        if self.tokens >= n {
            self.tokens -= n;
            self.window_sent += n;
            return Duration::ZERO;
        }
        Duration::from_nanos(((n - self.tokens) / self.per_ns).ceil() as u64)
    }

    /// Wait until `n` datagrams may go (spinning for sub-50 µs delays to avoid
    /// kernel timer-slack oversleep, and sleeping in steps of at most 100 µs
    /// for longer waits).
    fn wait_for(&mut self, n: usize, stop: &Stop) {
        const SPIN_THRESHOLD: Duration = Duration::from_micros(50);
        loop {
            let d = self.delay(n, Instant::now());
            if d.is_zero() || stop.stopped() {
                return;
            }
            if d <= SPIN_THRESHOLD {
                std::hint::spin_loop();
            } else {
                std::thread::sleep(d.min(PACE_STEP));
            }
        }
    }
}

/// Longest single wait step.
const PACE_STEP: Duration = Duration::from_micros(100);

/// UDP writer: sends each slot's `egress` with [`flush_tx`] (GSO enabled
/// until a send reports it unsupported, as in `run_poll`), then returns the
/// cleared slot through `free` and wakes `back`. It parks on `wake`, which
/// the producer wakes after each push.
pub fn spawn_udp_writer(
    udp_fd: RawFd,
    input: Rx,
    free: Tx,
    wake: Arc<Waker>,
    back: Arc<Waker>,
    stop: Stop,
) -> JoinHandle<io::Result<()>> {
    spawn("yip-udp-tx", move || {
        let mut gso = GsoScratch::new();
        let mut pacer = Pacer::new(Instant::now());
        let mut chunk = Vec::with_capacity(BATCH_PACKETS);
        while !stop.stopped() {
            let Some(mut b) = input.pop() else {
                wait_input(&input, &wake, &stop)?;
                continue;
            };
            if b.egress.len() <= BATCH_PACKETS {
                pacer.wait_for(b.egress.len(), &stop);
                let sent = flush_tx(udp_fd, &mut b.egress, &mut gso);
                // flush_tx parks the sent buffers in `gso.recycle`; hand them back
                // to the slot so `clear` keeps them for reuse.
                b.egress.append(&mut gso.recycle);
                sent?;
            } else {
                // Split slots carrying > BATCH_PACKETS (e.g. FEC parity) so no
                // burst exceeds `PACE_BURST` datagrams on the wire.
                let mut total = b.egress.len();
                let mut it = b.egress.drain(..);
                while total > 0 && !stop.stopped() {
                    let take = total.min(BATCH_PACKETS);
                    chunk.extend(it.by_ref().take(take));
                    total -= take;
                    pacer.wait_for(chunk.len(), &stop);
                    let sent = flush_tx(udp_fd, &mut chunk, &mut gso);
                    if let Err(e) = sent {
                        drop(it);
                        b.egress.append(&mut gso.recycle);
                        return Err(e);
                    }
                }
                drop(it);
                b.egress.append(&mut gso.recycle);
            }
            if !give_back(b, &free, &back, &stop) {
                break;
            }
        }
        Ok(())
    })
}

/// Write all of `frame` to the TUN fd, waiting on `POLLOUT` while it would block.
/// Other errors drop the frame, as `poll`'s TUN write does. `false` once stopped.
#[expect(
    clippy::expect_used,
    reason = "non-negative write(2) return value always fits usize"
)]
fn write_frame(tun_fd: RawFd, mut frame: &[u8], stop: &Stop) -> io::Result<bool> {
    loop {
        // SAFETY: `frame` is a live slice; `tun_fd` is an open fd.
        let rc = unsafe { libc::write(tun_fd, frame.as_ptr().cast(), frame.len()) };
        if rc >= 0 {
            // A TUN write is all or nothing; a short write (a pipe standing in
            // for TUN) continues with the rest.
            let n = usize::try_from(rc).expect("non-negative write return fits usize");
            frame = &frame[n.min(frame.len())..];
            if frame.is_empty() || n == 0 {
                return Ok(true);
            }
            continue;
        }
        let e = io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::EINTR) => {}
            Some(libc::EAGAIN) => {
                if stop.stopped() {
                    return Ok(false);
                }
                poll_fd(tun_fd, libc::POLLOUT, 1)?;
            }
            _ => {
                eprintln!("pipeline: tun write error: {e}");
                return Ok(true);
            }
        }
    }
}

/// TUN writer: writes each packet through `write_to_tun_with` and a
/// [`Coalescer`] (UDP segments coalesce when `has_uso`, as in `run_poll`),
/// retrying on `EAGAIN`, then returns the cleared slot and wakes `back`. It
/// parks on `wake`, which the producer wakes after each push.
#[expect(
    clippy::too_many_arguments,
    reason = "fds, offload flags, both rings, both wakers and stop"
)]
pub fn spawn_tun_writer(
    tun_fd: RawFd,
    vnet_hdr: bool,
    has_uso: bool,
    input: Rx,
    free: Tx,
    wake: Arc<Waker>,
    back: Arc<Waker>,
    stop: Stop,
) -> JoinHandle<io::Result<()>> {
    spawn("yip-tun-tx", move || {
        let mut coalescer = Coalescer::new(has_uso);
        while !stop.stopped() {
            let Some(b) = input.pop() else {
                wait_input(&input, &wake, &stop)?;
                continue;
            };
            let mut res: io::Result<bool> = Ok(true);
            for i in 0..b.count {
                write_to_tun_with(b.packet(i), vnet_hdr, &mut coalescer, |frame| {
                    if matches!(res, Ok(true)) {
                        res = write_frame(tun_fd, frame, &stop);
                    }
                });
                if !matches!(res, Ok(true)) {
                    break;
                }
            }
            // Nothing more queued: do not hold a coalesced frame back.
            if vnet_hdr && matches!(res, Ok(true)) && input.is_empty() {
                if let Some(frame) = coalescer.flush() {
                    res = write_frame(tun_fd, frame, &stop);
                }
            }
            if !res? || !give_back(b, &free, &back, &stop) {
                break;
            }
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::poll::EgressDatagram;
    use crate::spsc::spsc_pair;
    use crate::tun_offload::{write_vnet_hdr, VnetHdr, GSO_TCPV4, VNET_HDR_LEN};
    use std::net::{SocketAddr, UdpSocket};
    use std::os::fd::AsRawFd;
    use std::time::{Duration, Instant};

    #[test]
    fn pacer_spreads_a_burst_of_slots() {
        let t0 = Instant::now();
        let mut p = Pacer::new(t0);
        assert_eq!(
            p.delay(BATCH_PACKETS, t0),
            Duration::ZERO,
            "one slot goes at once"
        );
        let wait = p.delay(BATCH_PACKETS, t0);
        // At the floor rate a second slot waits BATCH_PACKETS / PACE_MIN_PPS.
        let want = Duration::from_secs_f64(BATCH_PACKETS as f64 / PACE_MIN_PPS);
        assert!(
            wait >= want.mul_f64(0.99) && wait <= want.mul_f64(1.01),
            "second slot waits {wait:?}, want {want:?}"
        );
        assert_eq!(p.delay(BATCH_PACKETS, t0 + wait), Duration::ZERO);
    }

    #[test]
    fn pacer_follows_a_rising_rate() {
        // Demand: a slot every 100 us (640k datagrams/s), six times the
        // floor. The writer sends each slot once the pacer lets it, as
        // `wait_for` does.
        let t0 = Instant::now();
        let mut p = Pacer::new(t0);
        let step = Duration::from_micros(100);
        let mut t = t0;
        let mut lag = Duration::ZERO;
        for i in 1..=400u32 {
            let arrives = t0 + step * i;
            t = t.max(arrives);
            loop {
                let d = p.delay(BATCH_PACKETS, t);
                if d.is_zero() {
                    break;
                }
                t += d;
            }
            lag = t - arrives;
        }
        // After 40 ms the pace has caught up with what arrives.
        assert!(lag <= step * 2, "last slot sent {lag:?} after it arrived");
    }

    #[test]
    fn pacer_refill_ewma_and_idle_gap_preserves_rate() {
        let t0 = Instant::now();
        let mut p = Pacer::new(t0);
        // Send 1000 packets in 1 ms -> measured = 1_000_000 pps.
        // EWMA with alpha=0.25 from rate=0 -> rate = 250_000 pps.
        p.window_sent = 1000.0;
        let t1 = t0 + Duration::from_millis(1);
        p.refill(t1);
        assert!(
            (p.rate - 250_000.0).abs() < 1_000.0,
            "expected EWMA ~250k, got {}",
            p.rate
        );
        // Second active window with 0 sent after 1 ms (< PACE_IDLE_GAP): decays rate by 0.75.
        let t2 = t1 + Duration::from_millis(1);
        p.refill(t2);
        assert!(
            (p.rate - 187_500.0).abs() < 1_000.0,
            "short quiet window must decay rate, got {}",
            p.rate
        );
        let saved_rate = p.rate;
        // Idle gap >= PACE_IDLE_GAP with window_sent == 0: must NOT decay rate.
        let t3 = t2 + PACE_IDLE_GAP;
        p.refill(t3);
        assert_eq!(
            p.rate, saved_rate,
            "idle gap must reset window without decaying rate"
        );
    }

    #[test]
    fn pacer_wait_for_paces_and_honors_stop() {
        let mut p = Pacer::new(Instant::now());
        let stop = Stop::new();
        // First burst goes immediately.
        p.wait_for(BATCH_PACKETS, &stop);
        // Drain tokens completely, then stop so `wait_for` exits early.
        p.tokens = 0.0;
        p.per_ns = 1.0 / 1_000_000_000.0; // 1 pps -> would wait 64 s without stop
        stop.stop();
        let t = Instant::now();
        p.wait_for(BATCH_PACKETS, &stop);
        assert!(
            t.elapsed() < Duration::from_secs(1),
            "wait_for ignored stop"
        );
    }

    #[test]
    fn pacer_preserves_rate_across_idle_gap() {
        let t0 = Instant::now();
        let mut p = Pacer::new(t0);
        // Simulate a fast rate learned before going idle.
        p.rate = 500_000.0;
        p.per_ns = (p.rate * PACE_HEADROOM) / 1e9;
        // 200 ms idle gap with 0 sent must not decay `rate` toward zero.
        let d = p.delay(BATCH_PACKETS, t0 + Duration::from_millis(200));
        assert_eq!(d, Duration::ZERO);
        assert_eq!(p.rate, 500_000.0);
    }

    const SRC: SocketAddr = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 0, 0, 1)),
        4000,
    );

    fn ring() -> (Tx, Rx) {
        spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>()
    }

    /// A ring holding `n` empty slots.
    fn free_ring(n: usize) -> (Tx, Rx) {
        let (tx, rx) = ring();
        for _ in 0..n {
            tx.push(Batch::new()).unwrap();
        }
        (tx, rx)
    }

    /// Non-blocking loopback socket with a receive buffer large enough to
    /// hold every datagram a test sends.
    fn rx_socket() -> UdpSocket {
        let s = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        s.set_recv_buffer_size(16 << 20).unwrap();
        s.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
            .unwrap();
        s.set_nonblocking(true).unwrap();
        s.into()
    }

    fn pipe() -> (RawFd, RawFd) {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: fds is a valid 2-element array; pipe2 creates two fds.
        let r = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK) };
        assert_eq!(r, 0);
        (fds[0], fds[1])
    }

    fn close(fd: RawFd) {
        // SAFETY: the test owns `fd` and closes it once.
        unsafe { libc::close(fd) };
    }

    /// True once `sock` has no queued datagram (peeked, not consumed).
    fn socket_empty(sock: &UdpSocket) -> bool {
        let mut b = [0u8; 8];
        matches!(sock.peek_from(&mut b), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
    }

    /// Poll `cond` until it holds or `timeout` passes; returns whether it held.
    fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if cond() {
                return true;
            }
            std::thread::yield_now();
        }
        cond()
    }

    /// Wait up to `timeout` for `h` to finish, then join it.
    fn join_within(h: JoinHandle<io::Result<()>>, timeout: Duration) -> io::Result<()> {
        assert!(
            wait_until(timeout, || h.is_finished()),
            "thread did not stop within {timeout:?}"
        );
        h.join().expect("thread panicked")
    }

    fn number(p: &[u8]) -> u32 {
        u32::from_be_bytes(p[..4].try_into().unwrap())
    }

    /// Pop every batch from `out` until `want` packets were seen, recycling
    /// slots into `free`. Returns (seq, packets) per batch.
    fn collect(
        out: &Rx,
        free: &Tx,
        wake: &Waker,
        want: usize,
        timeout: Duration,
    ) -> Vec<(u64, Vec<Vec<u8>>)> {
        let deadline = Instant::now() + timeout;
        let mut got = Vec::new();
        let mut n = 0;
        while n < want && Instant::now() < deadline {
            match out.pop() {
                Some(mut b) => {
                    let pkts: Vec<Vec<u8>> = (0..b.count).map(|i| b.packet(i).to_vec()).collect();
                    n += pkts.len();
                    got.push((b.seq, pkts));
                    b.clear();
                    free.push(b).unwrap();
                }
                None => wake.wait(10, || !out.is_empty()).unwrap(),
            }
        }
        got
    }

    #[test]
    fn udp_reader_delivers_datagrams_in_order() {
        let sock = rx_socket();
        let dst = sock.local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (free_tx, free_rx) = free_ring(8);
        let (out_tx, out_rx) = ring();
        let wake = Waker::new().unwrap();
        let stop = Stop::new();
        let h = spawn_udp_reader(
            sock.as_raw_fd(),
            free_rx,
            out_tx,
            wake.clone(),
            stop.clone(),
        );

        for i in 0u32..200 {
            sender.send_to(&i.to_be_bytes(), dst).unwrap();
        }
        let got = collect(&out_rx, &free_tx, &wake, 200, Duration::from_secs(10));
        stop.stop();
        join_within(h, Duration::from_secs(1)).unwrap();

        for (i, (seq, _)) in got.iter().enumerate() {
            assert_eq!(*seq, i as u64, "seq must be consecutive from 0");
        }
        let nums: Vec<u32> = got
            .iter()
            .flat_map(|(_, p)| p.iter().map(|p| number(p)))
            .collect();
        assert_eq!(nums, (0u32..200).collect::<Vec<_>>());
    }

    /// One IPv4/TCP packet (no options) carrying `payload`.
    fn ipv4_tcp(seq: u32, payload: &[u8]) -> Vec<u8> {
        let total = 40 + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
        p[8] = 64;
        p[9] = 6;
        p[12..16].copy_from_slice(&[10, 0, 0, 1]);
        p[16..20].copy_from_slice(&[10, 0, 0, 2]);
        p[20..22].copy_from_slice(&1234u16.to_be_bytes());
        p[22..24].copy_from_slice(&80u16.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[32] = 0x50;
        p[33] = 0x10; // ACK
        p[40..].copy_from_slice(payload);
        p
    }

    #[test]
    #[ignore = "manual timing of slot returns under forced backpressure (#491)"]
    fn tun_slot_return_latency() {
        use std::os::unix::net::UnixDatagram;

        let (writer, tun) = UnixDatagram::pair().unwrap();
        tun.set_nonblocking(true).unwrap();
        writer.set_nonblocking(true).unwrap();
        let (replenish, free) = ring();
        let (out, got) = ring();
        let wake = Waker::new().unwrap();
        let stop = Stop::new();
        let handle = spawn_tun_reader(
            tun.as_raw_fd(),
            false,
            free,
            out,
            wake.clone(),
            stop.clone(),
        );
        let mut slot = Batch::new();
        let mut samples = [Vec::new(), Vec::new()];

        // ABBA order. Withhold the only slot until after the packet arrives.
        for i in 0..600_u64 {
            let notify = matches!(i % 4, 1 | 2);
            let mut payload = [0u8; 1200];
            payload[..8].copy_from_slice(&i.to_be_bytes());
            assert_eq!(writer.send(&payload).unwrap(), payload.len());
            std::thread::sleep(Duration::from_micros(50));
            let start = Instant::now();
            replenish.push(slot).unwrap();
            if notify {
                handle.thread().unpark();
            }
            slot = loop {
                if let Some(slot) = got.pop() {
                    break slot;
                }
                wake.wait(10, || !got.is_empty()).unwrap();
                assert!(start.elapsed() < Duration::from_secs(3));
            };
            let elapsed = start.elapsed().as_nanos();
            assert_eq!(slot.packet(0), payload);
            assert_eq!(slot.count, 1);
            assert_eq!(slot.seq, i);
            if i >= 40 {
                samples[usize::from(notify)].push(elapsed);
            }
            println!("{i}\t{notify}\t{elapsed}");
        }
        stop.stop();
        handle.thread().unpark();
        handle.join().unwrap().unwrap();
        for (id, s) in samples.iter_mut().enumerate() {
            s.sort_unstable();
            let p = |n: usize| s[(s.len() - 1) * n / 100];
            eprintln!(
                "wake {id} n={} median_ns={} p95_ns={} p99_ns={}",
                s.len(),
                p(50),
                p(95),
                p(99)
            );
        }
    }

    #[test]
    fn tun_reader_continues_a_split_super_packet_into_the_next_batch() {
        const SEG: usize = 100;
        const SEGS: usize = 100;
        let payload: Vec<u8> = (0..SEGS)
            .flat_map(|i| std::iter::repeat_n(u8::try_from(i).unwrap(), SEG))
            .collect();
        let mut frame = vec![0u8; VNET_HDR_LEN];
        write_vnet_hdr(
            &VnetHdr {
                flags: 0,
                gso_type: GSO_TCPV4,
                hdr_len: 40,
                gso_size: u16::try_from(SEG).unwrap(),
                csum_start: 20,
                csum_offset: 16,
            },
            &mut frame,
        );
        frame.extend_from_slice(&ipv4_tcp(1000, &payload));

        let (rd, wr) = pipe();
        // Only one slot. Continuing the split requires a slot return
        // while the reader still holds the rest of the super-packet.
        let (free_tx, free_rx) = free_ring(1);
        let (out_tx, out_rx) = ring();
        let wake = Waker::new().unwrap();
        let stop = Stop::new();
        let h = spawn_tun_reader(rd, true, free_rx, out_tx, wake.clone(), stop.clone());

        // SAFETY: `frame` is a live buffer; `wr` is the open pipe write end.
        let n = unsafe { libc::write(wr, frame.as_ptr().cast(), frame.len()) };
        assert_eq!(usize::try_from(n).unwrap(), frame.len());

        let mut got = collect(
            &out_rx,
            &free_tx,
            &wake,
            BATCH_PACKETS,
            Duration::from_secs(5),
        );
        h.thread().unpark();
        got.extend(collect(
            &out_rx,
            &free_tx,
            &wake,
            SEGS - BATCH_PACKETS,
            Duration::from_secs(5),
        ));
        stop.stop();
        h.thread().unpark();
        join_within(h, Duration::from_secs(1)).unwrap();
        close(rd);
        close(wr);

        assert_eq!(got.len(), 2, "100 segments span two batches");
        assert_eq!(got[0].0, 0);
        assert_eq!(got[1].0, 1);
        assert_eq!(got[0].1.len(), crate::pipeline::BATCH_PACKETS);
        let pkts: Vec<&Vec<u8>> = got.iter().flat_map(|(_, p)| p.iter()).collect();
        assert_eq!(pkts.len(), SEGS);
        for (i, p) in pkts.iter().enumerate() {
            assert_eq!(p.len(), 40 + SEG);
            let seq = u32::from_be_bytes(p[24..28].try_into().unwrap());
            assert_eq!(
                seq,
                1000 + u32::try_from(i * SEG).unwrap(),
                "segment {i} out of order"
            );
            assert!(p[40..].iter().all(|&b| usize::from(b) == i));
        }
    }

    #[test]
    fn full_ring_stops_the_reader_without_losing_datagrams() {
        const TOTAL: u32 = 64 * 64 + 500;
        let sock = rx_socket();
        let dst = sock.local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (_free_tx, free_rx) = free_ring(SLOTS_PER_DIRECTION);
        let (out_tx, out_rx) = ring();
        let wake = Waker::new().unwrap();
        let stop = Stop::new();
        let h = spawn_udp_reader(
            sock.as_raw_fd(),
            free_rx,
            out_tx,
            wake.clone(),
            stop.clone(),
        );

        // Pace the sends so the socket never overflows while the reader still
        // drains it; once the reader stops draining (every slot is in `out`),
        // send the rest at once.
        let mut sent = 0u32;
        while sent < TOTAL {
            let chunk = (TOTAL - sent).min(64);
            for i in sent..sent + chunk {
                sender.send_to(&i.to_be_bytes(), dst).unwrap();
            }
            sent += chunk;
            if !wait_until(Duration::from_secs(1), || socket_empty(&sock)) {
                break;
            }
        }
        for i in sent..TOTAL {
            sender.send_to(&i.to_be_bytes(), dst).unwrap();
        }

        // Stopping cannot lose a slot: every slot fits in `out`.
        stop.stop();
        join_within(h, Duration::from_secs(1)).unwrap();

        let mut delivered = Vec::new();
        let mut batches = 0u64;
        while let Some(b) = out_rx.pop() {
            assert_eq!(b.seq, batches);
            batches += 1;
            delivered.extend((0..b.count).map(|i| number(b.packet(i))));
        }
        assert_eq!(
            batches, SLOTS_PER_DIRECTION as u64,
            "reader fills every slot"
        );
        let k = u32::try_from(delivered.len()).unwrap();
        assert_eq!(delivered, (0..k).collect::<Vec<_>>());

        let mut rest = Vec::new();
        let mut buf = [0u8; 64];
        while let Ok((n, _)) = sock.recv_from(&mut buf) {
            rest.push(number(&buf[..n]));
        }
        assert!(!rest.is_empty(), "the reader stopped with datagrams unread");
        let m = k + u32::try_from(rest.len()).unwrap();
        assert_eq!(
            rest,
            (k..m).collect::<Vec<_>>(),
            "unread datagrams follow on"
        );
        assert!(m <= TOTAL);
    }

    /// Park on `back` (with a long timeout) until a slot comes back on
    /// `free`; returns how long that took.
    fn time_slot_return(back: &Waker, free: &Rx) -> Duration {
        let t0 = Instant::now();
        while free.is_empty() && t0.elapsed() < Duration::from_secs(10) {
            back.wait(5_000, || !free.is_empty()).unwrap();
        }
        assert!(!free.is_empty(), "no slot came back");
        t0.elapsed()
    }

    /// A writer whose socket is unusable ends with that error, for a slot sent
    /// in one go and for one sent in chunks.
    #[test]
    fn udp_writer_returns_the_error_of_an_unusable_socket() {
        let null = std::fs::File::open("/dev/null").unwrap();
        for n in [1, BATCH_PACKETS + 1] {
            let (in_tx, in_rx) = ring();
            let (free_tx, _free_rx) = ring();
            let wake = Waker::new().unwrap();
            let stop = Stop::new();
            let mut b = Batch::new();
            b.egress.extend((0..n).map(|_| EgressDatagram {
                fate: 0,
                dst: "127.0.0.1:9".parse().unwrap(),
                bytes: vec![0; 8],
                df_clear: false,
            }));
            in_tx.push(b).unwrap();
            let h = spawn_udp_writer(
                null.as_raw_fd(),
                in_rx,
                free_tx,
                wake,
                Waker::new().unwrap(),
                stop,
            );
            let e = join_within(h, Duration::from_secs(2)).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(libc::ENOTSOCK), "{n}: {e}");
        }
    }

    #[test]
    fn writers_wake_their_owner_when_they_return_a_slot() {
        // UDP writer: the owner parks on `back` with a 5 s timeout; only the
        // writer's wake after returning the slot gets it out quickly.
        let peer = rx_socket();
        let dst = peer.local_addr().unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let (in_tx, in_rx) = ring();
        let (free_tx, free_rx) = ring();
        let (wake, back) = (Waker::new().unwrap(), Waker::new().unwrap());
        let stop = Stop::new();
        let h = spawn_udp_writer(
            sock.as_raw_fd(),
            in_rx,
            free_tx,
            wake.clone(),
            back.clone(),
            stop.clone(),
        );
        std::thread::sleep(Duration::from_millis(30)); // let it park
        let mut b = Batch::new();
        let mut bytes = b.egress_buf();
        bytes.extend_from_slice(&7u32.to_be_bytes());
        b.egress.push(EgressDatagram {
            fate: 0,
            dst,
            bytes,
            df_clear: false,
        });
        in_tx.push(b).unwrap();
        wake.wake();
        assert!(time_slot_return(&back, &free_rx) < Duration::from_secs(1));
        stop.stop();
        wake.wake();
        join_within(h, Duration::from_secs(1)).unwrap();

        // TUN writer, same check.
        let (rd, wr) = pipe();
        let (in_tx, in_rx) = ring();
        let (free_tx, free_rx) = ring();
        let (wake, back) = (Waker::new().unwrap(), Waker::new().unwrap());
        let stop = Stop::new();
        let h = spawn_tun_writer(
            wr,
            false,
            false,
            in_rx,
            free_tx,
            wake.clone(),
            back.clone(),
            stop.clone(),
        );
        std::thread::sleep(Duration::from_millis(30));
        let mut b = Batch::new();
        assert!(b.push(&[0x45; 40], TUN_SRC));
        in_tx.push(b).unwrap();
        wake.wake();
        assert!(time_slot_return(&back, &free_rx) < Duration::from_secs(1));
        stop.stop();
        wake.wake();
        join_within(h, Duration::from_secs(1)).unwrap();
        close(rd);
        close(wr);
    }

    #[test]
    fn writers_preserve_batch_order() {
        // UDP writer.
        let peer = rx_socket();
        let dst = peer.local_addr().unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let (in_tx, in_rx) = ring();
        let (free_tx, free_rx) = ring();
        let stop = Stop::new();
        let h = spawn_udp_writer(
            sock.as_raw_fd(),
            in_rx,
            free_tx,
            Waker::new().unwrap(),
            Waker::new().unwrap(),
            stop.clone(),
        );
        for seq in 0u64..10 {
            let mut b = Batch::new();
            b.seq = seq;
            for j in 0..5u32 {
                let n = u32::try_from(seq).unwrap() * 5 + j;
                let mut bytes = b.egress_buf();
                bytes.extend_from_slice(&n.to_be_bytes());
                b.egress.push(EgressDatagram {
                    fate: u16::try_from(n).unwrap(),
                    dst,
                    bytes,
                    df_clear: false,
                });
            }
            in_tx.push(b).unwrap();
        }
        let mut nums = Vec::new();
        let mut buf = [0u8; 64];
        wait_until(Duration::from_secs(10), || {
            while let Ok((n, _)) = peer.recv_from(&mut buf) {
                nums.push(number(&buf[..n]));
            }
            nums.len() >= 50
        });
        assert_eq!(nums, (0u32..50).collect::<Vec<_>>());
        let mut returned = 0;
        assert!(wait_until(Duration::from_secs(5), || {
            while let Some(b) = free_rx.pop() {
                assert!(b.egress.is_empty(), "returned slot is cleared");
                returned += 1;
            }
            returned == 10
        }));
        stop.stop();
        join_within(h, Duration::from_secs(1)).unwrap();

        // TUN writer (plain, no vnet_hdr): fixed-size packets so the pipe's
        // byte stream splits back into them.
        const PKT: usize = 100;
        let (rd, wr) = pipe();
        let (in_tx, in_rx) = ring();
        let (free_tx, free_rx) = ring();
        let stop = Stop::new();
        let h = spawn_tun_writer(
            wr,
            false,
            false,
            in_rx,
            free_tx,
            Waker::new().unwrap(),
            Waker::new().unwrap(),
            stop.clone(),
        );
        for seq in 0u64..10 {
            let mut b = Batch::new();
            b.seq = seq;
            for j in 0..5u32 {
                let n = u32::try_from(seq).unwrap() * 5 + j;
                let mut p = [0u8; PKT];
                p[..4].copy_from_slice(&n.to_be_bytes());
                assert!(b.push(&p, SRC));
            }
            in_tx.push(b).unwrap();
        }
        let mut stream = Vec::new();
        let mut buf = [0u8; 4096];
        wait_until(Duration::from_secs(10), || {
            // SAFETY: `buf` is a live buffer; `rd` is the open pipe read end.
            let n = unsafe { libc::read(rd, buf.as_mut_ptr().cast(), buf.len()) };
            if n > 0 {
                stream.extend_from_slice(&buf[..usize::try_from(n).unwrap()]);
            }
            stream.len() >= 50 * PKT
        });
        let nums: Vec<u32> = stream.chunks(PKT).map(number).collect();
        assert_eq!(nums, (0u32..50).collect::<Vec<_>>());
        let mut returned = 0;
        assert!(wait_until(Duration::from_secs(5), || {
            while let Some(b) = free_rx.pop() {
                assert_eq!(b.count, 0, "returned slot is cleared");
                returned += 1;
            }
            returned == 10
        }));
        stop.stop();
        join_within(h, Duration::from_secs(1)).unwrap();
        close(rd);
        close(wr);
    }

    /// A ring with every slot occupied.
    fn full_ring() -> (Tx, Rx) {
        free_ring(SLOTS_PER_DIRECTION)
    }

    #[test]
    fn stop_ends_every_thread_even_with_full_rings() {
        let stop = Stop::new();

        // UDP reader: data waiting, `out` already full.
        let usock = rx_socket();
        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        for i in 0u32..100 {
            sender
                .send_to(&i.to_be_bytes(), usock.local_addr().unwrap())
                .unwrap();
        }
        let (_ufree_tx, ufree_rx) = free_ring(4);
        let (uout_tx, _uout_rx) = full_ring();
        let uwake = Waker::new().unwrap();
        let ur = spawn_udp_reader(usock.as_raw_fd(), ufree_rx, uout_tx, uwake, stop.clone());

        // TUN reader: data waiting, `out` already full.
        let (trd, twr) = pipe();
        let pkt = ipv4_tcp(1, &[7u8; 200]);
        // SAFETY: `pkt` is live; `twr` is the open pipe write end.
        let wn = unsafe { libc::write(twr, pkt.as_ptr().cast(), pkt.len()) };
        assert_eq!(wn, isize::try_from(pkt.len()).unwrap());
        let (_tfree_tx, tfree_rx) = free_ring(4);
        let (tout_tx, _tout_rx) = full_ring();
        let twake = Waker::new().unwrap();
        let tr = spawn_tun_reader(trd, false, tfree_rx, tout_tx, twake, stop.clone());

        // UDP writer: input full, its `free` ring already full.
        let wsock = UdpSocket::bind("127.0.0.1:0").unwrap();
        wsock.set_nonblocking(true).unwrap();
        let (win_tx, win_rx) = ring();
        for seq in 0..SLOTS_PER_DIRECTION as u64 {
            let mut b = Batch::new();
            b.seq = seq;
            let mut bytes = b.egress_buf();
            bytes.extend_from_slice(b"x");
            b.egress.push(EgressDatagram {
                fate: 0,
                dst: usock.local_addr().unwrap(),
                bytes,
                df_clear: false,
            });
            win_tx.push(b).unwrap();
        }
        let (wfree_tx, _wfree_rx) = full_ring();
        let uw = spawn_udp_writer(
            wsock.as_raw_fd(),
            win_rx,
            wfree_tx,
            Waker::new().unwrap(),
            Waker::new().unwrap(),
            stop.clone(),
        );

        // TUN writer: input full, the pipe is never read so it fills up.
        let (prd, pwr) = pipe();
        let (pin_tx, pin_rx) = ring();
        for seq in 0..SLOTS_PER_DIRECTION as u64 {
            let mut b = Batch::new();
            b.seq = seq;
            for _ in 0..crate::pipeline::BATCH_PACKETS {
                assert!(b.push(&[1u8; 1500], SRC));
            }
            assert!(!b.push(&[1u8; 1500], SRC));
            pin_tx.push(b).unwrap();
        }
        let (pfree_tx, _pfree_rx) = ring();
        let tw = spawn_tun_writer(
            pwr,
            false,
            false,
            pin_rx,
            pfree_tx,
            Waker::new().unwrap(),
            Waker::new().unwrap(),
            stop.clone(),
        );
        // Wait until the pipe is full, so the TUN writer is parked on POLLOUT.
        let probe = [1u8; 1500];
        assert!(wait_until(Duration::from_secs(5), || {
            // SAFETY: `probe` is live; `pwr` is the open pipe write end.
            unsafe { libc::write(pwr, probe.as_ptr().cast(), probe.len()) < 0 }
        }));

        stop.stop();
        let t = Instant::now();
        for h in [ur, tr, uw, tw] {
            join_within(h, Duration::from_secs(1)).unwrap();
        }
        assert!(t.elapsed() < Duration::from_secs(2));
        for fd in [trd, twr, prd, pwr] {
            close(fd);
        }
    }

    /// Read whatever the pipe holds into `stream`; at most `max` bytes per call.
    fn read_some(rd: RawFd, stream: &mut Vec<u8>, max: usize) {
        let mut buf = [0u8; 65536];
        let max = max.min(buf.len());
        // SAFETY: `buf` is live and at least `max` bytes; `rd` is an open pipe read end.
        let n = unsafe { libc::read(rd, buf.as_mut_ptr().cast(), max) };
        if n > 0 {
            stream.extend_from_slice(&buf[..usize::try_from(n).unwrap()]);
        }
    }

    /// Pop returned slots until `want` came back.
    fn slots_returned(free: &Rx, want: usize) -> bool {
        let mut returned = 0;
        wait_until(Duration::from_secs(10), || {
            while let Some(b) = free.pop() {
                assert_eq!(b.count, 0, "returned slot is cleared");
                returned += 1;
            }
            returned == want
        })
    }

    #[test]
    fn slow_tun_writer_loses_nothing_when_the_device_blocks() {
        // 64 x 64 x 1500 B is ~6 MB through a 64 KB pipe that is read slowly,
        // so the writer keeps hitting EAGAIN and must retry, not drop.
        const PKT: usize = 1500;
        const BATCHES: usize = SLOTS_PER_DIRECTION;
        const TOTAL: usize = BATCHES * crate::pipeline::BATCH_PACKETS;
        let (rd, wr) = pipe();
        let (in_tx, in_rx) = ring();
        let (free_tx, free_rx) = ring();
        let stop = Stop::new();
        let h = spawn_tun_writer(
            wr,
            false,
            false,
            in_rx,
            free_tx,
            Waker::new().unwrap(),
            Waker::new().unwrap(),
            stop.clone(),
        );
        let mut n = 0u32;
        for seq in 0..BATCHES as u64 {
            let mut b = Batch::new();
            b.seq = seq;
            let mut p = [0u8; PKT];
            while b.count < crate::pipeline::BATCH_PACKETS {
                p[..4].copy_from_slice(&n.to_be_bytes());
                assert!(b.push(&p, SRC));
                n += 1;
            }
            in_tx.push(b).unwrap();
        }
        let mut stream = Vec::new();
        assert!(wait_until(Duration::from_secs(10), || {
            read_some(rd, &mut stream, PKT);
            std::thread::yield_now();
            stream.len() >= TOTAL * PKT
        }));
        // Nothing beyond the packets either.
        read_some(rd, &mut stream, PKT);
        assert_eq!(stream.len(), TOTAL * PKT);
        let nums: Vec<u32> = stream.chunks(PKT).map(number).collect();
        assert_eq!(nums, (0..u32::try_from(TOTAL).unwrap()).collect::<Vec<_>>());
        assert!(slots_returned(&free_rx, BATCHES));
        stop.stop();
        join_within(h, Duration::from_secs(1)).unwrap();
        close(rd);
        close(wr);
    }

    /// Split a byte stream of vnet_hdr frames (IPv4) into TCP segments.
    /// Returns (segments, frames, frames that carried more than one segment).
    fn decode_vnet_stream(stream: &[u8]) -> (Vec<Vec<u8>>, usize, usize) {
        let (mut segs, mut frames, mut gso_frames) = (Vec::new(), 0, 0);
        let mut off = 0;
        let (mut out, mut offs) = (Vec::new(), Vec::new());
        while stream.len() >= off + VNET_HDR_LEN + 4 {
            let ip = off + VNET_HDR_LEN;
            let total = usize::from(u16::from_be_bytes([stream[ip + 2], stream[ip + 3]]));
            let end = ip + total;
            if stream.len() < end {
                break;
            }
            assert!(crate::tun_offload::split_gro(
                &stream[off..end],
                &mut out,
                &mut offs
            ));
            frames += 1;
            if offs.len() > 1 {
                gso_frames += 1;
            }
            segs.extend(offs.iter().map(|&(s, l)| out[s..s + l].to_vec()));
            off = end;
        }
        (segs, frames, gso_frames)
    }

    #[test]
    fn vnet_hdr_tun_writer_coalesces_every_segment_once_in_order() {
        const SEG: usize = 100;
        const SEGS: usize = 150;
        for has_uso in [false, true] {
            let (rd, wr) = pipe();
            let (in_tx, in_rx) = ring();
            let (free_tx, free_rx) = ring();
            let stop = Stop::new();
            let h = spawn_tun_writer(
                wr,
                true,
                has_uso,
                in_rx,
                free_tx,
                Waker::new().unwrap(),
                Waker::new().unwrap(),
                stop.clone(),
            );
            // Three batches of 50 contiguous segments of one flow.
            for seq in 0u64..3 {
                let mut b = Batch::new();
                b.seq = seq;
                for j in 0..50 {
                    let i = usize::try_from(seq).unwrap() * 50 + j;
                    let mut payload = [0u8; SEG];
                    payload[..4].copy_from_slice(&u32::try_from(i).unwrap().to_be_bytes());
                    let tcp_seq = 1000 + u32::try_from(i * SEG).unwrap();
                    assert!(b.push(&ipv4_tcp(tcp_seq, &payload), SRC));
                }
                in_tx.push(b).unwrap();
            }
            // The last segments are only written by the flush on empty input.
            let mut stream = Vec::new();
            let mut decoded = (Vec::new(), 0, 0);
            assert!(
                wait_until(Duration::from_secs(10), || {
                    read_some(rd, &mut stream, usize::MAX);
                    decoded = decode_vnet_stream(&stream);
                    decoded.0.len() >= SEGS
                }),
                "has_uso={has_uso}: got {} of {SEGS} segments",
                decoded.0.len()
            );
            let (segs, frames, gso_frames) = decoded;
            assert_eq!(segs.len(), SEGS, "has_uso={has_uso}");
            for (i, p) in segs.iter().enumerate() {
                let tcp_seq = u32::from_be_bytes(p[24..28].try_into().unwrap());
                assert_eq!(
                    tcp_seq,
                    1000 + u32::try_from(i * SEG).unwrap(),
                    "segment {i}"
                );
                assert_eq!(number(&p[40..]), u32::try_from(i).unwrap(), "segment {i}");
            }
            assert!(gso_frames > 0, "segments were coalesced into GSO frames");
            assert!(frames < SEGS);
            assert!(slots_returned(&free_rx, 3));
            stop.stop();
            join_within(h, Duration::from_secs(1)).unwrap();
            close(rd);
            close(wr);
        }
    }

    #[test]
    fn pacer_idle_gap_rate_adaptation_and_delay_math() {
        let t0 = Instant::now();
        let mut p = Pacer::new(t0);
        // Drain initial burst.
        assert_eq!(p.delay(64, t0), Duration::ZERO);
        // Advance past PACE_WINDOW with window_sent > 0 to adapt rate downward/upward.
        let t1 = t0 + PACE_WINDOW + Duration::from_millis(5);
        p.refill(t1);
        let rate_after_active = p.rate;
        assert!(rate_after_active < 10_000_000.0);
        assert!(p.per_ns > 0.0 && p.per_ns < 1.0);

        // Advance past PACE_IDLE_GAP with window_sent == 0: rate must be preserved.
        let t2 = t1 + PACE_IDLE_GAP + Duration::from_millis(5);
        p.refill(t2);
        assert_eq!(p.rate, rate_after_active);
        assert_eq!(p.window_start, t2);

        // Drain burst, refill a small 2us slice: tokens must be > 0 and < PACE_BURST.
        assert_eq!(p.delay(64, t2), Duration::ZERO);
        let t3 = t2 + Duration::from_micros(2);
        p.refill(t3);
        assert!(
            p.tokens > 0.0 && p.tokens < PACE_BURST,
            "tokens={}",
            p.tokens
        );
        let tok_before = p.tokens;
        let d = p.delay(10, t3);
        assert!(d > Duration::ZERO);
        assert!(
            d < Duration::from_nanos((10.0 / p.per_ns).ceil() as u64),
            "delay {d:?} must subtract existing tokens ({tok_before})"
        );

        // wait_for must actually sleep when tokens are depleted.
        let stop = Stop::new();
        let w_start = Instant::now();
        p.wait_for(64, &stop);
        assert!(w_start.elapsed() >= Duration::from_micros(100));
    }

    #[test]
    fn udp_writer_chunks_over_batch_packets_and_write_frame_paths() {
        use std::net::UdpSocket;
        let rx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dst = rx_sock.local_addr().unwrap();
        rx_sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let tx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();

        let (in_tx, in_rx) =
            crate::spsc::spsc_pair::<Box<Batch>, { super::super::SLOTS_PER_DIRECTION }>();
        let (free_tx, free_rx) =
            crate::spsc::spsc_pair::<Box<Batch>, { super::super::SLOTS_PER_DIRECTION }>();
        let wake = Waker::new().unwrap();
        let back = Waker::new().unwrap();
        let stop = Stop::new();
        let h = spawn_udp_writer(
            tx_sock.as_raw_fd(),
            in_rx,
            free_tx,
            wake.clone(),
            back,
            stop.clone(),
        );

        let mut b = Batch::new();
        let total = BATCH_PACKETS + 10;
        for i in 0..total {
            b.egress.push(EgressDatagram {
                fate: i as u16 + 1,
                dst,
                bytes: vec![i as u8; 32],
                df_clear: false,
            });
        }
        assert!(in_tx.push(b).is_ok());
        wake.wake();

        let mut buf = [0u8; 64];
        for i in 0..total {
            let n = rx_sock.recv(&mut buf).unwrap();
            assert_eq!(n, 32);
            assert_eq!(buf[0], i as u8);
        }
        assert!(slots_returned(&free_rx, 1));
        stop.stop();
        wake.wake();
        join_within(h, Duration::from_secs(1)).unwrap();

        // write_frame: empty frame, invalid fd, and EAGAIN + stop on full pipe.
        assert!(write_frame(-1, &[], &stop).unwrap());
        assert!(write_frame(-1, b"abc", &stop).unwrap());

        let (rd, wr) = pipe();
        let stop2 = Stop::new();
        let big = vec![0x55u8; 4096];
        loop {
            // SAFETY: `big` is a live buffer of 4096 bytes and `wr` is an open nonblocking pipe fd.
            let rc = unsafe { libc::write(wr, big.as_ptr().cast(), big.len()) };
            if rc < 0 {
                break;
            }
        }
        stop2.stop();
        assert!(!write_frame(wr, b"more", &stop2).unwrap());
        close(rd);
        close(wr);

        // Backoff + poll_fd smoke.
        let mut bo = Backoff::new();
        for _ in 0..=SPINS {
            bo.snooze();
        }
        assert!(poll_fd(-1, libc::POLLIN, 1).is_ok());
    }
}
