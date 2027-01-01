//! `run_pipeline`: the threaded data plane. The calling thread is the ordered
//! stage; readers, writers and workers run on their own threads.
//!
//! Slot pools and where their slots travel (every ring holds 64 slots, at
//! least a whole pool, so no push can find a ring full):
//!
//! - inbound (64): UDP reader → ordered → worker → ordered (`InOrder`, then
//!   `on_udp`) → UDP reader.
//! - outbound (64): TUN reader → ordered (`on_tun`, `finish_tun`) → worker →
//!   ordered (`InOrder`) → UDP writer → ordered (`recycle`) → TUN reader. The
//!   ordered stage keeps a few back to carry UDP that `on_udp`, `tick` and
//!   `drain_tun` produce; such a batch takes the next outbound sequence
//!   number, so it cannot overtake egress already handed to workers.
//! - TUN out (16): ordered → TUN writer → ordered. When none is free the
//!   ordered stage stops taking inbound batches, which backs up to the socket.
//!   Output of a single `on_udp`/`drain_tun` call that outgrows the free
//!   slots is spilled in order rather than waited for, so ticks and the
//!   outbound path keep running while the TUN device is stuck.

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::RawFd;
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::batch::{Batch, BATCH_PACKETS, SLOTS_PER_DIRECTION};
use super::io_threads::{
    spawn_tun_reader, spawn_tun_writer, spawn_udp_reader, spawn_udp_writer, Rx, Stop, Tx,
};
use super::order::InOrder;
use super::waker::Waker;
use super::work::{spawn_worker, Direction, StageWork, WorkerRings};
use crate::poll::{route_dispatch_out, set_nonblocking, Dispatch, EgressDatagram};
use crate::spsc::spsc_pair;
use crate::MAX_WIRE_DATAGRAM;

/// Pipeline sizing.
#[derive(Debug, Clone)]
pub struct PipelineConfig {
    /// Worker threads (at least 1).
    pub workers: usize,
}

/// Tick period, as in `run_poll`.
const TICK: Duration = Duration::from_millis(10);
/// Outbound slots the ordered stage keeps back for the UDP it produces itself.
const OUT_RESERVE: usize = 2;
/// Revisit worker completions, feedback and timers after at most four
/// queued TUN batches. At 2 Gbit/s of 1,200-byte payloads this is about
/// 1.2 ms of data, versus 19 ms for the entire outbound slot pool.
const TUN_BATCHES_PER_PASS: usize = 4;
/// Slots carrying decoded packets to the TUN writer.
const TUN_OUT_SLOTS: usize = 16;
/// Recycled egress buffers kept for `Dispatch::recycle`, as `flush_tx` keeps.
const RECYCLE_CAP: usize = 512;
/// Bound on pending feedback datagrams in the ordered stage when `out_stash`
/// is empty (prevents unbounded growth if the UDP writer is backed up).
const FB_CAP: usize = BATCH_PACKETS * 4;
const UNSPECIFIED: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);

static OVERSIZED_TUN_DROPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn ring() -> (Tx, Rx) {
    spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>()
}

fn bug(what: &str) -> io::Error {
    io::Error::other(format!("pipeline: {what} (slot accounting bug)"))
}

/// Push to a ring that by construction has room.
fn put(tx: &Tx, b: Box<Batch>, what: &str) -> io::Result<()> {
    tx.push(b).map_err(|_| bug(what))
}

/// Every spawned thread. Dropping it (or [`Self::finish`]) sets `stop`, wakes
/// the workers and joins everything, so no thread outlives `run_pipeline`.
struct Threads {
    handles: Vec<JoinHandle<io::Result<()>>>,
    wakers: Vec<Arc<Waker>>,
    stop: Stop,
}

impl Threads {
    fn any_finished(&self) -> bool {
        self.handles.iter().any(JoinHandle::is_finished)
    }

    /// Stop and join every thread; the first error (or panic) is returned.
    fn finish(&mut self) -> io::Result<()> {
        self.stop.stop();
        for w in &self.wakers {
            w.wake();
        }
        // A reader waiting for a free slot may be parked off its fd.
        for h in &self.handles {
            h.thread().unpark();
        }
        let mut first = Ok(());
        for h in self.handles.drain(..) {
            let r = h
                .join()
                .unwrap_or_else(|_| Err(io::Error::other("pipeline: a stage thread panicked")));
            if first.is_ok() {
                first = r;
            }
        }
        first
    }
}

impl Drop for Threads {
    fn drop(&mut self) {
        let _ = self.finish();
    }
}

/// The ordered stage's ends of one worker's rings.
struct WorkerEnds {
    inbound_to: Tx,
    inbound_back: Rx,
    outbound_to: Tx,
    outbound_back: Rx,
    wake: Arc<Waker>,
}

/// Slots carrying decoded packets to the TUN writer. Never blocks: a packet
/// that finds no free slot is copied to `spill`, and packets after it follow
/// it there until slots come back, so order is kept. The ordered stage checks
/// [`Self::has_room`] (which requires an empty spill) before each `on_udp`
/// and `drain_tun`, so the spill holds at most one such call's output.
struct TunOut {
    cur: Option<Box<Batch>>,
    #[expect(
        clippy::vec_box,
        reason = "slots stay boxed: they move between rings as Box<Batch>"
    )]
    stash: Vec<Box<Batch>>,
    to_writer: Tx,
    /// The TUN writer's waker, woken after each push to `to_writer`.
    writer_wake: Arc<Waker>,
    back: Rx,
    /// Spilled packets back to back; `spill_lens[spill_next..]` are pending.
    spill: Vec<u8>,
    spill_lens: Vec<usize>,
    spill_next: usize,
    spill_off: usize,
}

impl TunOut {
    fn new(slots: usize, to_writer: Tx, writer_wake: Arc<Waker>, back: Rx) -> Self {
        Self {
            cur: None,
            stash: (0..slots).map(|_| Batch::new()).collect(),
            to_writer,
            writer_wake,
            back,
            spill: Vec::new(),
            spill_lens: Vec::new(),
            spill_next: 0,
            spill_off: 0,
        }
    }

    fn reclaim(&mut self) {
        while let Some(b) = self.back.pop() {
            self.stash.push(b);
        }
    }

    fn spilled(&self) -> bool {
        self.spill_next < self.spill_lens.len()
    }

    /// Whether at least one more packet can go straight into a slot: nothing
    /// is spilled (after moving what fits) and a slot has room.
    fn has_room(&mut self) -> io::Result<bool> {
        self.drain_spill()?;
        if self.spilled() {
            return Ok(false);
        }
        if self.cur.is_some() {
            return Ok(true); // a held slot is never full: full slots go at once
        }
        self.reclaim();
        Ok(!self.stash.is_empty())
    }

    /// Hand the current slot to the TUN writer if it holds anything.
    fn flush(&mut self) -> io::Result<()> {
        if self.cur.as_ref().is_some_and(|b| b.count > 0) {
            if let Some(b) = self.cur.take() {
                put(&self.to_writer, b, "TUN writer ring full")?;
                self.writer_wake.wake();
            }
        }
        Ok(())
    }

    /// Put `pkt` in a slot; `false` if no slot is free.
    fn try_put(&mut self, pkt: &[u8]) -> io::Result<bool> {
        if self.cur.is_none() {
            self.reclaim();
            let Some(mut b) = self.stash.pop() else {
                return Ok(false);
            };
            b.clear();
            self.cur = Some(b);
        }
        let Some(b) = self.cur.as_mut() else {
            return Ok(false);
        };
        let pushed = b.push(pkt, UNSPECIFIED);
        debug_assert!(pushed, "a held slot has room and pkt fits");
        if b.count == BATCH_PACKETS {
            self.flush()?;
        }
        Ok(true)
    }

    /// Queue one packet, in order behind anything spilled.
    fn push(&mut self, pkt: &[u8]) -> io::Result<()> {
        if pkt.len() > MAX_WIRE_DATAGRAM {
            let n = OVERSIZED_TUN_DROPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
            if n == 1 || n.is_power_of_two() {
                eprintln!(
                    "yip-io: pipeline: dropping oversized inner packet ({} > {MAX_WIRE_DATAGRAM} bytes, total={n})",
                    pkt.len()
                );
            }
            return Ok(());
        }
        if self.spilled() || !self.try_put(pkt)? {
            self.spill.extend_from_slice(pkt);
            self.spill_lens.push(pkt.len());
        }
        Ok(())
    }

    /// Move spilled packets into slots as far as slots allow.
    fn drain_spill(&mut self) -> io::Result<()> {
        if !self.spilled() {
            return Ok(());
        }
        let spill = std::mem::take(&mut self.spill);
        let mut res = Ok(());
        while self.spill_next < self.spill_lens.len() {
            let len = self.spill_lens[self.spill_next];
            match self.try_put(&spill[self.spill_off..self.spill_off + len]) {
                Ok(true) => {
                    self.spill_next += 1;
                    self.spill_off += len;
                }
                Ok(false) => break,
                Err(e) => {
                    res = Err(e);
                    break;
                }
            }
        }
        self.spill = spill;
        if !self.spilled() {
            // Keep the capacity for the next overflow.
            self.spill.clear();
            self.spill_lens.clear();
            self.spill_next = 0;
            self.spill_off = 0;
        }
        res
    }
}

/// Small batches (e.g. pings, interactive packets, sparse ACKs) are processed
/// inline on the ordered stage when no earlier worker batch is in flight,
/// avoiding cross-thread eventfd wakeups on the latency-sensitive path.
const INLINE_BATCH_LIMIT: usize = 4;

/// State and ring ends of the ordered stage (the calling thread).
struct Ordered {
    wake: Arc<Waker>,
    stop: Stop,
    work: Arc<dyn StageWork>,
    workers: Vec<WorkerEnds>,
    // inbound
    udp_free: Tx,
    udp_in: Rx,
    in_order: InOrder,
    in_seq: u64,
    /// A released inbound batch paused for want of TUN room, and its next packet.
    in_cur: Option<(Box<Batch>, usize)>,
    // outbound
    tun_free: Tx,
    tun_reader: std::thread::Thread,
    tun_in: Rx,
    out_order: InOrder,
    out_seq: u64,
    #[expect(
        clippy::vec_box,
        reason = "slots stay boxed: they move between rings as Box<Batch>"
    )]
    out_stash: Vec<Box<Batch>>,
    udp_writer: Tx,
    /// The UDP writer's waker, woken after pushes to `udp_writer`.
    udp_writer_wake: Arc<Waker>,
    udp_written: Rx,
    /// UDP produced by the ordered stage, not yet in a sequenced batch.
    fb: Vec<EgressDatagram>,
    /// Sent egress buffers offered to `Dispatch::recycle`.
    pool: Vec<EgressDatagram>,
    tun: TunOut,
    tun_drained: Vec<Vec<u8>>,
}

impl Ordered {
    fn worker_for(&self, seq: u64) -> usize {
        (seq % self.workers.len() as u64) as usize
    }

    /// Slots back from the UDP writer: offer their buffers to `d.recycle`,
    /// keep a reserve, give the rest to the TUN reader.
    fn take_written<D: Dispatch>(&mut self, d: &mut D) -> io::Result<bool> {
        let mut any = false;
        let mut returned = false;
        while let Some(mut b) = self.udp_written.pop() {
            any = true;
            while let Some(bytes) = b.take_spare() {
                if self.pool.len() < RECYCLE_CAP {
                    self.pool.push(EgressDatagram {
                        fate: 0,
                        dst: UNSPECIFIED,
                        bytes,
                        df_clear: false,
                    });
                }
            }
            if self.out_stash.len() < OUT_RESERVE {
                self.out_stash.push(b);
            } else {
                put(&self.tun_free, b, "TUN reader free ring full")?;
                returned = true;
            }
        }
        // Publish the slots before waking. One notification covers the
        // entire group, even if the reader has not parked yet.
        if returned {
            self.tun_reader.unpark();
        }
        if any {
            d.recycle(&mut self.pool);
        }
        Ok(any)
    }

    /// Inbound batches from the UDP reader go to their worker, or run inline
    /// when small and nothing is in flight on workers.
    fn forward_inbound<D: Dispatch>(&mut self, d: &mut D) -> io::Result<bool> {
        let mut any = false;
        while let Some(mut b) = self.udp_in.pop() {
            any = true;
            d.prepare_inbound_batch(&mut b);
            b.seq = self.in_seq;
            self.in_seq += 1;
            if b.count <= INLINE_BATCH_LIMIT && b.seq == self.in_order.next_seq() {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.work.process(Direction::Inbound, &mut b);
                }))
                .map_err(|_| io::Error::other("pipeline: inline stage work panicked"))?;
                self.in_order
                    .push(b)
                    .map_err(|_| bug("inbound reorder slot taken"))?;
            } else {
                let w = &self.workers[self.worker_for(b.seq)];
                put(&w.inbound_to, b, "worker inbound ring full")?;
                w.wake.wake();
            }
        }
        Ok(any)
    }

    /// TUN batches: pending feedback first, then `prepare_outbound_batch`,
    /// then to a worker (or inline when small and nothing is in flight).
    ///
    /// Up to [`SLOTS_PER_DIRECTION`] batches of [`BATCH_PACKETS`] can wait
    /// here. Each call plans at most [`TUN_BATCHES_PER_PASS`] of them and
    /// reads `now` for each batch so later sends get their own timestamps.
    fn plan_outbound<D: Dispatch>(&mut self, d: &mut D, now: &dyn Fn() -> u64) -> io::Result<bool> {
        let mut any = false;
        // A completed pass with work stays busy, so queued batches resume
        // immediately after the ordered stage services the other rings.
        for _ in 0..TUN_BATCHES_PER_PASS {
            let Some(mut b) = self.tun_in.pop() else {
                break;
            };
            any = true;
            // The slot's egress is empty; swapping keeps both vectors' capacity.
            std::mem::swap(&mut b.egress, &mut self.fb);
            d.prepare_outbound_batch(&mut b, now());
            b.seq = self.out_seq;
            self.out_seq += 1;
            if b.count <= INLINE_BATCH_LIMIT && b.seq == self.out_order.next_seq() {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    self.work.process(Direction::Outbound, &mut b);
                }))
                .map_err(|_| io::Error::other("pipeline: inline stage work panicked"))?;
                self.out_order
                    .push(b)
                    .map_err(|_| bug("outbound reorder slot taken"))?;
            } else {
                let w = &self.workers[self.worker_for(b.seq)];
                put(&w.outbound_to, b, "worker outbound ring full")?;
                w.wake.wake();
            }
        }
        Ok(any)
    }

    /// Put pending feedback in a sequenced batch of its own, if a slot is free.
    fn flush_feedback(&mut self) -> io::Result<bool> {
        if self.fb.is_empty() {
            return Ok(false);
        }
        let Some(mut b) = self.out_stash.pop() else {
            return Ok(false); // stays pending; the next TUN batch carries it first
        };
        b.clear();
        std::mem::swap(&mut b.egress, &mut self.fb);
        b.seq = self.out_seq;
        self.out_seq += 1;
        self.out_order
            .push(b)
            .map_err(|_| bug("outbound reorder slot taken"))?;
        Ok(true)
    }

    /// Finished batches from the workers into their reorder buffers.
    fn collect(&mut self) -> io::Result<bool> {
        let mut any = false;
        for w in &self.workers {
            while let Some(b) = w.inbound_back.pop() {
                any = true;
                self.in_order
                    .push(b)
                    .map_err(|_| bug("inbound reorder slot taken"))?;
            }
            while let Some(b) = w.outbound_back.pop() {
                any = true;
                self.out_order
                    .push(b)
                    .map_err(|_| bug("outbound reorder slot taken"))?;
            }
        }
        Ok(any)
    }

    /// Outbound batches, in sequence, to the UDP writer.
    fn release_outbound(&mut self) -> io::Result<bool> {
        let mut any = false;
        while let Some(b) = self.out_order.pop_ready() {
            any = true;
            put(&self.udp_writer, b, "UDP writer ring full")?;
        }
        if any {
            self.udp_writer_wake.wake();
        }
        Ok(any)
    }

    /// Inbound batches, in sequence, through `on_udp`; pauses at a datagram
    /// boundary while the TUN writer has no free room. Each batch gets the
    /// time `now` reads as it starts (see [`Self::plan_outbound`]).
    fn deliver_inbound<D: Dispatch>(
        &mut self,
        d: &mut D,
        now: &dyn Fn() -> u64,
    ) -> io::Result<bool> {
        let mut any = false;
        loop {
            let (mut b, mut i) = match self.in_cur.take() {
                Some(cur) => cur,
                None => match self.in_order.pop_ready() {
                    Some(b) => (b, 0),
                    None => return Ok(any),
                },
            };
            let now_ms = now();
            while i < b.count {
                if !self.tun.has_room()? || (self.fb.len() >= FB_CAP && self.out_stash.is_empty()) {
                    self.in_cur = Some((b, i));
                    return Ok(any);
                }
                any = true;
                let src = b.srcs[i];
                let out = d.on_udp_batch_item(src, &mut b, i, now_ms, &mut self.fb);
                let tun = &mut self.tun;
                let mut res = Ok(());
                route_dispatch_out(
                    out,
                    |pkt| {
                        if res.is_ok() {
                            res = tun.push(pkt);
                        }
                    },
                    &mut self.fb,
                    &mut self.pool,
                );
                res?;
                i += 1;
            }
            put(&self.udp_free, b, "UDP reader free ring full")?;
        }
    }

    /// `Dispatch::drain_tun` output to the TUN writer, in order.
    fn drain_tun<D: Dispatch>(&mut self, d: &mut D) -> io::Result<()> {
        if !self.tun.has_room()? {
            return Ok(()); // left in `d` until the TUN writer catches up
        }
        d.drain_tun(&mut self.tun_drained);
        for pkt in self.tun_drained.drain(..) {
            self.tun.push(&pkt)?;
        }
        Ok(())
    }

    /// Whether any ring this stage consumes has something queued.
    fn input_ready(&self) -> bool {
        !self.udp_in.is_empty()
            || !self.tun_in.is_empty()
            || !self.udp_written.is_empty()
            || !self.tun.back.is_empty()
            || self
                .workers
                .iter()
                .any(|w| !w.inbound_back.is_empty() || !w.outbound_back.is_empty())
    }

    fn run<D: Dispatch>(&mut self, d: &mut D, threads: &Threads) -> io::Result<()> {
        let start = Instant::now();
        let ms = |t: Instant| u64::try_from((t - start).as_millis()).unwrap_or(u64::MAX);
        let stop = self.stop.clone();
        let quit = move || stop.stopped() || threads.any_finished();
        let mut next_tick = start + TICK;
        loop {
            if quit() || d.should_stop() {
                return Ok(());
            }
            let now = || ms(Instant::now());
            let mut busy = self.take_written(d)?;
            busy |= self.forward_inbound(d)?;
            busy |= self.plan_outbound(d, &now)?;
            busy |= self.collect()?;
            busy |= self.deliver_inbound(d, &now)?;
            busy |= self.flush_feedback()?;

            let now = Instant::now();
            let now_ms = ms(now);
            // Copies (and the like) go on their own deadline: a full tick
            // for each would run the tick nearly every pass.
            if d.next_flush_ms(now_ms) == Some(0) {
                let before = self.fb.len();
                d.flush_due(now_ms, &mut self.fb);
                if self.fb.len() > before {
                    busy |= self.flush_feedback()?;
                }
            }
            if let Some(delay) = d.next_tick_ms(now_ms) {
                next_tick = next_tick.min(now + Duration::from_millis(delay));
            }
            if now >= next_tick {
                d.tick(now_ms, &mut self.fb);
                next_tick = now + TICK;
                // `tick` may have scheduled egress sooner than the next
                // cadence tick (jitter, junk): wake for it, as `run_poll`
                // clamps its wait to `next_timeout_ms` after every tick.
                if let Some(delay) = d.next_tick_ms(now_ms) {
                    next_tick = next_tick.min(now + Duration::from_millis(delay));
                }
                busy |= self.flush_feedback()?;
            }
            self.drain_tun(d)?;
            self.tun.drain_spill()?;
            self.tun.flush()?;
            if self.in_cur.is_some()
                && self.tun.has_room()?
                && (self.fb.len() < FB_CAP || !self.out_stash.is_empty())
            {
                busy = true;
            }
            busy |= self.release_outbound()?;

            if !busy {
                let now = Instant::now();
                let next_flush = d
                    .next_flush_ms(ms(now))
                    .map(|delay| now + Duration::from_millis(delay));
                let wake_at = next_flush.map_or(next_tick, |f| f.min(next_tick));
                let until_tick = wake_at.saturating_duration_since(now);
                // Writers wake us when they return a slot, so a stage
                // waiting for one (a paused inbound batch, a spill, pending
                // feedback) parks like any other.
                let timeout = i32::try_from(until_tick.as_micros().div_ceil(1000))
                    .unwrap_or(10)
                    .min(10);
                if timeout > 0 {
                    self.wake
                        .wait(timeout, || self.input_ready() || self.stop.stopped())?;
                }
            }
        }
    }
}

/// Run the pipelined data plane until `stop` is set (then `Ok`) or a stage
/// fails (then its error). The calling thread is the ordered stage and drives
/// `d` like [`crate::poll::run_poll`]: inbound datagrams reach `on_udp` in
/// arrival order and their results are routed as `drain_udp` routes them; TUN
/// packets reach `on_tun` in arrival order, with `finish_tun` after each batch
/// (not each drain); `tick` runs on a 10 ms deadline (sooner per
/// `next_tick_ms`), not after every wakeup, and `flush_due` whenever
/// `next_flush_ms` says it is due; sent egress goes back through
/// `recycle`. AF_XDP (`xsk_fd`/`on_xsk`) is not driven. `work` runs on
/// `cfg.workers` threads between the two ordered visits of each batch.
#[expect(
    clippy::too_many_arguments,
    reason = "run_poll's arguments plus the pipeline's config, work and stop"
)]
pub fn run_pipeline<D: Dispatch>(
    udp_fd: RawFd,
    tun_fd: RawFd,
    vnet_hdr: bool,
    has_uso: bool,
    d: &mut D,
    cfg: &PipelineConfig,
    work: Arc<dyn StageWork>,
    stop: Stop,
) -> io::Result<()> {
    if cfg.workers == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pipeline needs at least one worker",
        ));
    }
    set_nonblocking(udp_fd)?;
    set_nonblocking(tun_fd)?;
    let wake = Waker::new()?;
    let mut threads = Threads {
        handles: Vec::new(),
        wakers: Vec::new(),
        stop: stop.clone(),
    };

    let (udp_free, udp_free_rx) = ring();
    for _ in 0..SLOTS_PER_DIRECTION {
        put(&udp_free, Batch::new(), "UDP reader free ring full")?;
    }
    let (udp_in_tx, udp_in) = ring();
    threads.handles.push(spawn_udp_reader(
        udp_fd,
        udp_free_rx,
        udp_in_tx,
        wake.clone(),
        stop.clone(),
    ));

    let (tun_free, tun_free_rx) = ring();
    let mut out_stash = Vec::with_capacity(SLOTS_PER_DIRECTION);
    for _ in 0..OUT_RESERVE {
        out_stash.push(Batch::new());
    }
    for _ in OUT_RESERVE..SLOTS_PER_DIRECTION {
        put(&tun_free, Batch::new(), "TUN reader free ring full")?;
    }
    let (tun_in_tx, tun_in) = ring();
    let reader = spawn_tun_reader(
        tun_fd,
        vnet_hdr,
        tun_free_rx,
        tun_in_tx,
        wake.clone(),
        stop.clone(),
    );
    let tun_reader = reader.thread().clone();
    threads.handles.push(reader);

    let (udp_writer, udp_writer_rx) = ring();
    let (udp_written_tx, udp_written) = ring();
    let udp_writer_wake = Waker::new()?;
    threads.wakers.push(udp_writer_wake.clone());
    threads.handles.push(spawn_udp_writer(
        udp_fd,
        udp_writer_rx,
        udp_written_tx,
        udp_writer_wake.clone(),
        wake.clone(),
        stop.clone(),
    ));

    let (tun_writer, tun_writer_rx) = ring();
    let (tun_written_tx, tun_written) = ring();
    let tun_writer_wake = Waker::new()?;
    threads.wakers.push(tun_writer_wake.clone());
    threads.handles.push(spawn_tun_writer(
        tun_fd,
        vnet_hdr,
        has_uso,
        tun_writer_rx,
        tun_written_tx,
        tun_writer_wake.clone(),
        wake.clone(),
        stop.clone(),
    ));

    let mut workers = Vec::with_capacity(cfg.workers);
    for index in 0..cfg.workers {
        let own = Waker::new()?;
        let (inbound_to, inbound_in) = ring();
        let (inbound_out, inbound_back) = ring();
        let (outbound_to, outbound_in) = ring();
        let (outbound_out, outbound_back) = ring();
        threads.handles.push(spawn_worker(
            index,
            work.clone(),
            WorkerRings {
                inbound_in,
                inbound_out,
                outbound_in,
                outbound_out,
            },
            own.clone(),
            wake.clone(),
            stop.clone(),
        ));
        threads.wakers.push(own.clone());
        workers.push(WorkerEnds {
            inbound_to,
            inbound_back,
            outbound_to,
            outbound_back,
            wake: own,
        });
    }

    let mut ordered = Ordered {
        wake,
        stop,
        work,
        workers,
        udp_free,
        udp_in,
        in_order: InOrder::new(),
        in_seq: 0,
        in_cur: None,
        tun_free,
        tun_reader,
        tun_in,
        out_order: InOrder::new(),
        out_seq: 0,
        out_stash,
        udp_writer,
        udp_writer_wake,
        udp_written,
        fb: Vec::with_capacity(BATCH_PACKETS * 4),
        pool: Vec::with_capacity(RECYCLE_CAP),
        tun: TunOut::new(TUN_OUT_SLOTS, tun_writer, tun_writer_wake, tun_written),
        tun_drained: Vec::new(),
    };
    let res = ordered.run(d, &threads);
    let joined = threads.finish();
    res.and(joined)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::{Batch, Direction, PassThrough};
    use crate::poll::{run_poll, DispatchOut, EgressDatagram};
    use crate::send_error::make_sends_fail;
    use std::net::{SocketAddr, UdpSocket};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::thread::JoinHandle;
    use std::time::{Duration, Instant};

    /// Non-blocking loopback UDP socket with large buffers.
    fn udp_socket() -> UdpSocket {
        let s = socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        )
        .unwrap();
        s.set_recv_buffer_size(16 << 20).unwrap();
        s.set_send_buffer_size(16 << 20).unwrap();
        s.bind(&SocketAddr::from(([127, 0, 0, 1], 0)).into())
            .unwrap();
        s.set_nonblocking(true).unwrap();
        s.into()
    }

    /// A packet-preserving socket pair standing in for the TUN device: the
    /// pipeline reads and writes one end, the test the other.
    fn seqpacket_pair() -> (OwnedFd, OwnedFd) {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-element array for socketpair to fill.
        let r = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(r, 0, "socketpair: {}", io::Error::last_os_error());
        // SAFETY: both fds were just created and are owned by nobody else.
        let a = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        // SAFETY: as above, for the second fd.
        let b = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        (a, b)
    }

    fn poll_in(fds: &[RawFd], timeout_ms: i32) {
        let mut pfds: Vec<libc::pollfd> = fds
            .iter()
            .map(|&fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        // SAFETY: `pfds` is a live array of `pfds.len()` pollfds.
        unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
    }

    struct Rig {
        yip: UdpSocket,
        sender: UdpSocket,
        peer: UdpSocket,
        tun_dev: OwnedFd,
        tun_test: OwnedFd,
    }

    impl Rig {
        fn new() -> Self {
            let (tun_dev, tun_test) = seqpacket_pair();
            Self {
                yip: udp_socket(),
                sender: udp_socket(),
                peer: udp_socket(),
                tun_dev,
                tun_test,
            }
        }

        fn send_udp(&self, p: &[u8]) {
            let to = self.yip.local_addr().unwrap();
            loop {
                match self.sender.send_to(p, to) {
                    Ok(_) => return,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => std::thread::yield_now(),
                    Err(e) => panic!("send_udp: {e}"),
                }
            }
        }

        /// Write one TUN packet; `false` if the socket is full.
        fn try_send_tun(&self, p: &[u8]) -> bool {
            // SAFETY: `p` is a live slice; `tun_test` is an open fd.
            let r = unsafe { libc::write(self.tun_test.as_raw_fd(), p.as_ptr().cast(), p.len()) };
            if r >= 0 {
                return true;
            }
            let e = io::Error::last_os_error();
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock, "tun write: {e}");
            false
        }

        fn send_tun(&self, p: &[u8], deadline: Instant) {
            while !self.try_send_tun(p) {
                assert!(Instant::now() < deadline, "TUN side never drained");
                std::thread::yield_now();
            }
        }

        fn recv_peer(&self, out: &mut Vec<Vec<u8>>) {
            let mut buf = [0u8; 4096];
            while let Ok((n, _)) = self.peer.recv_from(&mut buf) {
                out.push(buf[..n].to_vec());
            }
        }

        fn recv_tun(&self, out: &mut Vec<Vec<u8>>) {
            let mut buf = [0u8; 4096];
            loop {
                // SAFETY: `buf` is a live, writable buffer of `buf.len()` bytes.
                let r = unsafe {
                    libc::read(
                        self.tun_test.as_raw_fd(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                    )
                };
                if r <= 0 {
                    return;
                }
                out.push(buf[..r as usize].to_vec());
            }
        }

        fn wait_readable(&self, timeout_ms: i32) {
            poll_in(
                &[self.peer.as_raw_fd(), self.tun_test.as_raw_fd()],
                timeout_ms,
            );
        }

        fn yip_socket_empty(&self) -> bool {
            let mut b = [0u8; 8];
            matches!(self.yip.peek_from(&mut b), Err(e) if e.kind() == io::ErrorKind::WouldBlock)
        }
    }

    /// Echo dispatch: inbound datagrams go to TUN unchanged; each TUN packet
    /// goes to `peer` unchanged.
    struct Echo {
        peer: SocketAddr,
        buf: Vec<u8>,
        fate: u16,
        /// Every datagram `on_udp` was given, in order.
        seen: Arc<Mutex<Vec<Vec<u8>>>>,
        udp_calls: Arc<AtomicUsize>,
        /// When each tick ran.
        ticks: Arc<Mutex<Vec<Instant>>>,
        /// `run_poll` only returns on an error: once set, `tick` emits a
        /// datagram, which ends it on a socket [`make_sends_fail`] replaced.
        quit: Arc<AtomicBool>,
    }

    impl Echo {
        fn new(peer: SocketAddr) -> Self {
            Self {
                peer,
                buf: Vec::new(),
                fate: 0,
                seen: Arc::default(),
                udp_calls: Arc::default(),
                ticks: Arc::default(),
                quit: Arc::default(),
            }
        }
    }

    impl Dispatch for Echo {
        fn on_udp(
            &mut self,
            _src: SocketAddr,
            dg: &[u8],
            _now_ms: u64,
            _out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            self.seen.lock().unwrap().push(dg.to_vec());
            self.udp_calls.fetch_add(1, Ordering::SeqCst);
            self.buf.clear();
            self.buf.extend_from_slice(dg);
            DispatchOut::Tun(&self.buf)
        }

        fn on_tun(&mut self, inner: &[u8], _now_ms: u64, out: &mut Vec<EgressDatagram>) {
            self.fate = self.fate.wrapping_add(1);
            out.push(EgressDatagram {
                fate: self.fate,
                dst: self.peer,
                bytes: inner.to_vec(),
                df_clear: false,
            });
        }

        fn tick(&mut self, _now_ms: u64, out: &mut Vec<EgressDatagram>) {
            self.ticks.lock().unwrap().push(Instant::now());
            if self.quit.load(Ordering::SeqCst) {
                out.push(EgressDatagram {
                    fate: 0,
                    dst: self.peer,
                    bytes: vec![0],
                    df_clear: false,
                });
            }
        }
    }

    fn test_stage() -> Ordered {
        let wake = Waker::new().unwrap();
        Ordered {
            wake: wake.clone(),
            stop: Stop::new(),
            work: Arc::new(PassThrough),
            workers: Vec::new(),
            udp_free: ring().0,
            udp_in: ring().1,
            in_order: InOrder::new(),
            in_seq: 1,
            in_cur: None,
            tun_free: ring().0,
            tun_reader: std::thread::current(),
            tun_in: ring().1,
            out_order: InOrder::new(),
            out_seq: 1,
            out_stash: Vec::new(),
            udp_writer: ring().0,
            udp_writer_wake: wake.clone(),
            udp_written: ring().1,
            fb: Vec::new(),
            pool: Vec::new(),
            tun: TunOut::new(1, ring().0, wake, ring().1),
            tun_drained: Vec::new(),
        }
    }

    #[test]
    fn returning_tun_slots_wakes_the_reader_even_before_it_parks() {
        let mut stage = test_stage();
        let (written, done) = ring();
        stage.udp_written = done;
        let (free, slots) = ring();
        stage.tun_free = free;
        let mut d = Echo::new(UNSPECIFIED);

        // The first two completions replenish only the feedback reserve.
        for _ in 0..OUT_RESERVE {
            written.push(Batch::new()).unwrap();
        }
        assert!(stage.take_written(&mut d).unwrap());
        assert!(slots.is_empty());

        // Use a fresh thread with no previous wake token. Make the gap
        // between checking the ring and parking cover the whole return.
        let returned = Arc::new(AtomicBool::new(false));
        let flag = returned.clone();
        let (ready, started) = std::sync::mpsc::channel();
        let (received, result) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            assert!(slots.is_empty());
            ready.send(()).unwrap();
            while !flag.load(Ordering::Acquire) {
                std::thread::yield_now();
            }
            std::thread::park_timeout(Duration::from_secs(10));
            received.send(()).unwrap();
            for seq in 0..2 {
                assert_eq!(slots.pop().unwrap().seq, seq);
            }
            assert!(slots.is_empty());
        });
        stage.tun_reader = reader.thread().clone();
        started.recv_timeout(Duration::from_secs(3)).unwrap();
        for seq in 0..2 {
            let mut b = Batch::new();
            b.seq = seq;
            written.push(b).unwrap();
        }
        let taken = stage.take_written(&mut d);
        returned.store(true, Ordering::Release);
        assert!(taken.unwrap());
        result.recv_timeout(Duration::from_secs(3)).unwrap();
        reader.join().unwrap();
    }

    /// No scheduler or clocks are needed. Keep the TUN reader full, a
    /// finished outbound slot waiting for release, and a worker result
    /// carrying inbound feedback. Simulate the worker between passes.
    #[test]
    fn a_tun_backlog_yields_to_worker_results_and_feedback() {
        let mut stage = test_stage();
        let (reader, tun_in) = ring();
        let (to_worker, plans) = ring();
        let (results, outbound_back) = ring();
        let (incoming, inbound_back) = ring();
        let (udp_writer, writes) = ring();
        stage.tun_in = tun_in;
        stage.udp_writer = udp_writer;
        stage.workers.push(WorkerEnds {
            inbound_to: ring().0,
            inbound_back,
            outbound_to: to_worker,
            outbound_back,
            wake: stage.wake.clone(),
        });

        let backlog = SLOTS_PER_DIRECTION - OUT_RESERVE - 1;
        for index in 0..backlog {
            let mut slot = Batch::new();
            for _ in 0..BATCH_PACKETS {
                assert!(slot.push(&index.to_be_bytes(), UNSPECIFIED));
            }
            reader.push(slot).unwrap();
        }
        results.push(Batch::new()).unwrap();
        let mut feedback = Batch::new();
        assert!(feedback.push(b"feedback", UNSPECIFIED));
        incoming.push(feedback).unwrap();

        // The very next inbound item must emit a marker naming the next
        // data packet, even with both feedback-only slots in use.
        let mut d = Marker {
            peer: UNSPECIFIED,
            next_data: 0,
            udp_count: 9,
        };
        assert!(stage.plan_outbound(&mut d, &|| 1).unwrap());
        let boundary = u32::try_from(4 * BATCH_PACKETS).unwrap();
        assert_eq!(d.next_data, boundary);
        assert!(stage.collect().unwrap());
        assert!(stage.deliver_inbound(&mut d, &|| 2).unwrap());
        assert!(!stage.flush_feedback().unwrap());
        assert!(stage.release_outbound().unwrap());
        assert_eq!(writes.pop().unwrap().seq, 0);
        assert!(stage.input_ready());

        let mut next = 0_usize;
        let mut data = 0;
        loop {
            while let Some(b) = plans.pop() {
                results.push(b).unwrap();
            }
            assert!(stage.collect().unwrap());
            assert!(stage.release_outbound().unwrap());
            while let Some(sent) = writes.pop() {
                assert_eq!(sent.seq, u64::try_from(next + 1).unwrap());
                assert_eq!(sent.packet(0), next.to_be_bytes());
                let mut packets = sent.egress.iter();
                if data == boundary {
                    assert_eq!(packets.next().unwrap().bytes, tagged(b'M', boundary));
                }
                assert_eq!(packets.len(), BATCH_PACKETS);
                for dg in packets {
                    assert_eq!(dg.bytes, tagged(b'D', data));
                    data += 1;
                }
                next += 1;
            }
            if !stage.plan_outbound(&mut d, &|| 3).unwrap() {
                break;
            }
        }
        assert_eq!(next, backlog);
    }

    enum Engine {
        Poll,
        Pipeline {
            workers: usize,
            work: Arc<dyn StageWork>,
        },
    }

    fn pass_through(workers: usize) -> Engine {
        Engine::Pipeline {
            workers,
            work: Arc::new(PassThrough),
        }
    }

    struct Running {
        handle: JoinHandle<io::Result<()>>,
        stop: Stop,
        quit: Arc<AtomicBool>,
        /// The UDP socket, for [`run_poll`], which has no `stop`.
        poll_udp_fd: Option<RawFd>,
    }

    impl Running {
        fn finished_within(&self, timeout: Duration) -> bool {
            let deadline = Instant::now() + timeout;
            while !self.handle.is_finished() {
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::yield_now();
            }
            true
        }

        /// Stop the engine and join it.
        fn finish(self) -> io::Result<()> {
            self.stop.stop();
            if let Some(fd) = self.poll_udp_fd {
                make_sends_fail(fd);
            }
            self.quit.store(true, Ordering::SeqCst);
            assert!(
                self.finished_within(Duration::from_secs(5)),
                "engine did not stop"
            );
            self.handle.join().expect("engine panicked")
        }
    }

    fn start<D: Dispatch + Send + 'static>(
        engine: Engine,
        rig: &Rig,
        mut d: D,
        quit: Arc<AtomicBool>,
    ) -> Running {
        let udp_fd = rig.yip.as_raw_fd();
        let tun_fd = rig.tun_dev.as_raw_fd();
        let stop = Stop::new();
        let s = stop.clone();
        let poll_udp_fd = matches!(engine, Engine::Poll).then_some(udp_fd);
        let handle = std::thread::spawn(move || match engine {
            Engine::Poll => run_poll(udp_fd, tun_fd, false, false, &mut d),
            Engine::Pipeline { workers, work } => run_pipeline(
                udp_fd,
                tun_fd,
                false,
                false,
                &mut d,
                &PipelineConfig { workers },
                work,
                s,
            ),
        });
        Running {
            handle,
            stop,
            quit,
            poll_udp_fd,
        }
    }

    /// Variable-length numbered payload. The tag keeps the first byte away
    /// from an IP version nibble so the TUN reader's ACK compressor leaves it.
    fn payload(tag: u8, i: usize) -> Vec<u8> {
        let mut v = vec![tag];
        v.extend_from_slice(&(i as u32).to_be_bytes());
        v.resize(5 + 20 + i % 300, (i % 251) as u8);
        v
    }

    fn number(p: &[u8]) -> u32 {
        u32::from_be_bytes(p[1..5].try_into().unwrap())
    }

    const EXCHANGE: usize = 500;
    /// Packets either side may be ahead of what has come out.
    const WINDOW: usize = 64;

    /// What the exchange script needs from its Dispatch.
    trait Scripted: Dispatch + Send + 'static {
        fn make(peer: SocketAddr) -> Self;
        /// `on_udp` calls so far.
        fn udp_calls(&self) -> Arc<AtomicUsize>;
        fn quit(&self) -> Arc<AtomicBool>;
        /// TUN packets and peer datagrams `n` inbound and `n` TUN packets yield.
        fn expected(n: usize) -> (usize, usize);
    }

    impl Scripted for Echo {
        fn make(peer: SocketAddr) -> Self {
            Echo::new(peer)
        }
        fn udp_calls(&self) -> Arc<AtomicUsize> {
            self.udp_calls.clone()
        }
        fn quit(&self) -> Arc<AtomicBool> {
            self.quit.clone()
        }
        fn expected(n: usize) -> (usize, usize) {
            (n, n)
        }
    }

    /// Copy of `p` with its tag byte replaced.
    fn retag(tag: u8, p: &[u8]) -> Vec<u8> {
        let mut v = p.to_vec();
        v[0] = tag;
        v
    }

    /// UDP reply `Cycler` makes from `dg`. Padded past any `payload` length:
    /// `flush_tx` coalesces same-length datagrams to one destination into one
    /// GSO run, which can reorder them within a send burst, and bursts are
    /// grouped differently in `run_poll` and the pipeline. Disjoint lengths
    /// keep replies and echoes from ever sharing a run.
    fn reply(dg: &[u8]) -> Vec<u8> {
        let mut v = retag(b'R', dg);
        v.resize(dg.len() + 400, 0xEE);
        v
    }

    /// Returns every `DispatchOut` variant in turn from `on_udp`; TUN packets
    /// go to the peer as `Echo` sends them.
    struct Cycler {
        peer: SocketAddr,
        n: usize,
        one: Vec<u8>,
        many: Vec<Vec<u8>>,
        udp: Vec<EgressDatagram>,
        udp_calls: Arc<AtomicUsize>,
        quit: Arc<AtomicBool>,
    }

    /// Per variant in `Cycler`'s order: TUN packets and UDP datagrams.
    const CYCLE: [(usize, usize); 6] = [(0, 0), (1, 0), (0, 1), (1, 1), (2, 0), (2, 1)];

    impl Dispatch for Cycler {
        fn on_udp(
            &mut self,
            _src: SocketAddr,
            dg: &[u8],
            _now_ms: u64,
            _out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            self.udp_calls.fetch_add(1, Ordering::SeqCst);
            let k = self.n % CYCLE.len();
            self.n += 1;
            self.one = dg.to_vec();
            self.many = vec![dg.to_vec(), retag(b'V', dg)];
            self.udp = vec![EgressDatagram {
                fate: k as u16,
                dst: self.peer,
                bytes: reply(dg),
                df_clear: false,
            }];
            match k {
                0 => DispatchOut::None,
                1 => DispatchOut::Tun(&self.one),
                2 => DispatchOut::Udp(&self.udp),
                3 => DispatchOut::Both(&self.one, &self.udp),
                4 => DispatchOut::TunBatch(&self.many),
                _ => DispatchOut::TunBatchThenUdp(&self.many, &self.udp),
            }
        }

        fn on_tun(&mut self, inner: &[u8], _now_ms: u64, out: &mut Vec<EgressDatagram>) {
            out.push(EgressDatagram {
                fate: 7,
                dst: self.peer,
                bytes: inner.to_vec(),
                df_clear: false,
            });
        }

        fn tick(&mut self, _now_ms: u64, out: &mut Vec<EgressDatagram>) {
            if self.quit.load(Ordering::SeqCst) {
                out.push(EgressDatagram {
                    fate: 0,
                    dst: self.peer,
                    bytes: vec![0],
                    df_clear: false,
                });
            }
        }
    }

    impl Scripted for Cycler {
        fn make(peer: SocketAddr) -> Self {
            Self {
                peer,
                n: 0,
                one: Vec::new(),
                many: Vec::new(),
                udp: Vec::new(),
                udp_calls: Arc::default(),
                quit: Arc::default(),
            }
        }
        fn udp_calls(&self) -> Arc<AtomicUsize> {
            self.udp_calls.clone()
        }
        fn quit(&self) -> Arc<AtomicBool> {
            self.quit.clone()
        }
        fn expected(n: usize) -> (usize, usize) {
            let (tun, udp) = (0..n).fold((0, 0), |(t, u), i| {
                let (dt, du) = CYCLE[i % CYCLE.len()];
                (t + dt, u + du)
            });
            (tun, n + udp)
        }
    }

    /// Peer datagrams carrying `tag`, in arrival order.
    fn with_tag(peer: &[Vec<u8>], tag: u8) -> Vec<Vec<u8>> {
        peer.iter().filter(|p| p[0] == tag).cloned().collect()
    }

    /// Feed `EXCHANGE` datagrams and TUN packets, interleaved, and return the
    /// TUN byte stream and the peer's datagram sequence.
    fn scripted_exchange<D: Scripted>(engine: Engine) -> (Vec<u8>, Vec<Vec<u8>>) {
        let rig = Rig::new();
        let d = D::make(rig.peer.local_addr().unwrap());
        let (calls, quit) = (d.udp_calls(), d.quit());
        let (want_tun, want_peer) = D::expected(EXCHANGE);
        let is_poll = matches!(engine, Engine::Poll);
        let run = start(engine, &rig, d, quit);
        let deadline = Instant::now() + Duration::from_secs(30);
        let (mut tun_got, mut peer_got) = (Vec::new(), Vec::new());
        for i in 0..EXCHANGE {
            rig.send_udp(&payload(b'U', i));
            rig.send_tun(&payload(b'T', i), deadline);
            loop {
                rig.recv_peer(&mut peer_got);
                rig.recv_tun(&mut tun_got);
                let echoed = peer_got.iter().filter(|p| p[0] == b'T').count();
                if i + 1 - calls.load(Ordering::SeqCst).min(echoed) <= WINDOW {
                    break;
                }
                assert!(Instant::now() < deadline, "exchange stalled at {i}");
                rig.wait_readable(50);
            }
        }
        while tun_got.len() < want_tun || peer_got.len() < want_peer {
            assert!(
                Instant::now() < deadline,
                "exchange incomplete: tun {} peer {}",
                tun_got.len(),
                peer_got.len()
            );
            rig.wait_readable(50);
            rig.recv_peer(&mut peer_got);
            rig.recv_tun(&mut tun_got);
        }
        let res = run.finish();
        if is_poll {
            assert!(res.is_err(), "run_poll only returns on an error");
        } else {
            res.unwrap();
        }
        assert_eq!(tun_got.len(), want_tun);
        assert_eq!(peer_got.len(), want_peer);
        (tun_got.concat(), peer_got)
    }

    #[test]
    fn pipeline_matches_run_poll_for_a_scripted_exchange() {
        let (poll_tun, poll_peer) = scripted_exchange::<Echo>(Engine::Poll);
        let (pipe_tun, pipe_peer) = scripted_exchange::<Echo>(pass_through(3));
        let want_tun: Vec<u8> = (0..EXCHANGE).flat_map(|i| payload(b'U', i)).collect();
        let want_peer: Vec<Vec<u8>> = (0..EXCHANGE).map(|i| payload(b'T', i)).collect();
        assert!(
            poll_tun == want_tun,
            "run_poll TUN stream differs from input"
        );
        assert!(
            poll_peer == want_peer,
            "run_poll peer stream differs from input"
        );
        assert!(
            pipe_tun == poll_tun,
            "pipeline TUN stream differs from run_poll"
        );
        assert!(
            pipe_peer == poll_peer,
            "pipeline peer stream differs from run_poll"
        );
    }

    /// Every `DispatchOut` variant routes as `drain_udp` routes it. The peer
    /// stream mixes two directions whose interleaving is timing (in
    /// `run_poll` too), so each direction's subsequence is compared.
    #[test]
    fn pipeline_matches_run_poll_for_every_dispatch_out_variant() {
        let (poll_tun, poll_peer) = scripted_exchange::<Cycler>(Engine::Poll);
        let (pipe_tun, pipe_peer) = scripted_exchange::<Cycler>(pass_through(3));
        assert!(
            pipe_tun == poll_tun,
            "pipeline TUN stream differs from run_poll"
        );
        for tag in *b"TR" {
            let (poll, pipe) = (with_tag(&poll_peer, tag), with_tag(&pipe_peer, tag));
            assert!(!poll.is_empty());
            assert!(
                pipe == poll,
                "pipeline peer datagrams tagged {} differ from run_poll",
                tag as char
            );
        }
        assert_eq!(pipe_peer.len(), poll_peer.len());
        // run_poll itself did what each variant asks.
        let want_tun: Vec<u8> = (0..EXCHANGE)
            .flat_map(|i| {
                let p = payload(b'U', i);
                match i % CYCLE.len() {
                    1 | 3 => p,
                    4 | 5 => [p.clone(), retag(b'V', &p)].concat(),
                    _ => Vec::new(),
                }
            })
            .collect();
        assert!(poll_tun == want_tun, "run_poll TUN stream differs");
        let want_r: Vec<Vec<u8>> = (0..EXCHANGE)
            .filter(|i| matches!(i % CYCLE.len(), 2 | 3 | 5))
            .map(|i| reply(&payload(b'U', i)))
            .collect();
        assert!(
            with_tag(&poll_peer, b'R') == want_r,
            "run_poll UDP replies differ"
        );
    }

    /// `on_tun` emits a numbered data datagram per packet; every 10th
    /// `on_udp` emits a mark carrying how many data datagrams exist so far.
    struct Marker {
        peer: SocketAddr,
        next_data: u32,
        udp_count: u32,
    }

    fn tagged(tag: u8, n: u32) -> Vec<u8> {
        let mut v = vec![tag];
        v.extend_from_slice(&n.to_be_bytes());
        v
    }

    impl Dispatch for Marker {
        fn on_udp(
            &mut self,
            _src: SocketAddr,
            _dg: &[u8],
            _now_ms: u64,
            out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            self.udp_count += 1;
            if self.udp_count.is_multiple_of(10) {
                out.push(EgressDatagram {
                    fate: 0,
                    dst: self.peer,
                    bytes: tagged(b'M', self.next_data),
                    df_clear: false,
                });
            }
            DispatchOut::None
        }

        fn on_tun(&mut self, _inner: &[u8], _now_ms: u64, out: &mut Vec<EgressDatagram>) {
            out.push(EgressDatagram {
                fate: 1,
                dst: self.peer,
                bytes: tagged(b'D', self.next_data),
                df_clear: false,
            });
            self.next_data += 1;
        }

        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}
    }

    /// Holds every other outbound batch on its worker, so egress batches are
    /// still in flight when feedback is produced and finish out of order.
    struct SlowEvenOutbound;

    impl StageWork for SlowEvenOutbound {
        fn process(&self, dir: Direction, batch: &mut Batch) {
            if dir == Direction::Outbound && batch.seq.is_multiple_of(2) {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }

    #[test]
    fn feedback_does_not_overtake_queued_data() {
        const TUN_PACKETS: usize = 3000;
        let rig = Rig::new();
        let marker = Marker {
            peer: rig.peer.local_addr().unwrap(),
            next_data: 0,
            udp_count: 0,
        };
        let engine = Engine::Pipeline {
            workers: 3,
            work: Arc::new(SlowEvenOutbound),
        };
        let run = start(engine, &rig, marker, Arc::default());
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut got = Vec::new();
        let mut marks_sent = 0usize;
        for i in 0..TUN_PACKETS {
            rig.send_tun(&payload(b'T', i), deadline);
            rig.send_udp(&payload(b'U', i));
            if (i + 1) % 10 == 0 {
                marks_sent += 1;
            }
            loop {
                rig.recv_peer(&mut got);
                let data = got.iter().filter(|p| p[0] == b'D').count();
                if i + 1 - data <= 4 * WINDOW {
                    break;
                }
                assert!(Instant::now() < deadline, "stalled at {i}");
                rig.wait_readable(50);
            }
        }
        while got.len() < TUN_PACKETS + marks_sent {
            assert!(
                Instant::now() < deadline,
                "incomplete: {} of {}",
                got.len(),
                TUN_PACKETS + marks_sent
            );
            rig.wait_readable(50);
            rig.recv_peer(&mut got);
        }
        run.finish().unwrap();
        let mut data_seen = 0u32;
        let mut marks = 0usize;
        for p in &got {
            let n = u32::from_be_bytes(p[1..5].try_into().unwrap());
            match p[0] {
                b'D' => {
                    assert_eq!(n, data_seen, "data out of order");
                    data_seen += 1;
                }
                b'M' => {
                    marks += 1;
                    assert!(
                        data_seen >= n,
                        "mark made after {n} data datagrams arrived after only {data_seen}"
                    );
                }
                t => panic!("unexpected tag {t}"),
            }
        }
        assert_eq!(marks, marks_sent);
    }

    #[test]
    fn ticks_keep_cadence_while_idle() {
        let rig = Rig::new();
        let echo = Echo::new(rig.peer.local_addr().unwrap());
        let ticks = echo.ticks.clone();
        let run = start(pass_through(2), &rig, echo, Arc::default());
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            {
                let t = ticks.lock().unwrap();
                if t.len() >= 2 && t[t.len() - 1] - t[0] >= Duration::from_millis(220) {
                    break;
                }
            }
            assert!(Instant::now() < deadline, "ticks stalled");
            std::thread::yield_now();
        }
        run.finish().unwrap();
        let t = ticks.lock().unwrap();
        let window: Vec<Instant> = t
            .iter()
            .copied()
            .take_while(|&x| x - t[0] <= Duration::from_millis(200))
            .collect();
        // What matters is that ticks do not stall while idle; a loaded CI
        // host may run them late, so the bounds leave room (10 ms cadence).
        assert!(window.len() >= 10, "{} ticks in 200 ms", window.len());
        let worst = window.windows(2).map(|w| w[1] - w[0]).max().unwrap();
        assert!(worst <= Duration::from_millis(40), "tick gap {worst:?}");
    }

    /// Takes `delay` over each TUN packet and keeps the time it was handed.
    struct SlowTun {
        delay: Duration,
        seen: Arc<Mutex<Vec<u64>>>,
    }

    impl Dispatch for SlowTun {
        fn on_udp(
            &mut self,
            _src: SocketAddr,
            _dg: &[u8],
            _now_ms: u64,
            _out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            DispatchOut::None
        }

        fn on_tun(&mut self, _inner: &[u8], now_ms: u64, _out: &mut Vec<EgressDatagram>) {
            self.seen.lock().unwrap().push(now_ms);
            std::thread::sleep(self.delay);
        }

        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}
    }

    /// TUN batches that queue up behind a slow ordered stage are each handed
    /// the time they start at, not the time the first of them did.
    ///
    /// Every packet takes at least 1 ms, so a batch starts at least 1 ms after
    /// the one before it, on any host however loaded: packets handed the same
    /// time are of one batch, 64 at most. One time for the whole queue is
    /// shared by several batches.
    #[test]
    fn queued_tun_batches_each_read_the_clock() {
        let rig = Rig::new();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let slow = SlowTun {
            delay: Duration::from_millis(1),
            seen: seen.clone(),
        };
        let run = start(pass_through(1), &rig, slow, Arc::default());
        let deadline = Instant::now() + Duration::from_secs(10);
        for i in 0..400u32 {
            rig.send_tun(&i.to_be_bytes(), deadline);
        }
        while seen.lock().unwrap().len() < 400 {
            assert!(Instant::now() < deadline, "TUN packets not all handled");
            std::thread::yield_now();
        }
        run.finish().unwrap();
        let seen = seen.lock().unwrap();
        assert!(seen.is_sorted(), "time went back: {seen:?}");
        let most = seen.chunk_by(|a, b| a == b).map(<[u64]>::len).max();
        assert!(
            most <= Some(BATCH_PACKETS),
            "{most:?} packets were handed one time, more than a batch"
        );
    }

    /// Each `tick` schedules something `SOON_MS` ahead and reports it through
    /// `next_timeout_ms`.
    struct Soon {
        due_ms: Option<u64>,
        ticks: Arc<Mutex<Vec<Instant>>>,
    }

    const SOON_MS: u64 = 2;

    impl Dispatch for Soon {
        fn on_udp(
            &mut self,
            _src: SocketAddr,
            _dg: &[u8],
            _now_ms: u64,
            _out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            DispatchOut::None
        }

        fn on_tun(&mut self, _inner: &[u8], _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}

        fn tick(&mut self, now_ms: u64, _out: &mut Vec<EgressDatagram>) {
            self.ticks.lock().unwrap().push(Instant::now());
            self.due_ms = Some(now_ms + SOON_MS);
        }

        fn next_timeout_ms(&self, now_ms: u64) -> Option<u64> {
            self.due_ms.map(|due| due.saturating_sub(now_ms))
        }
    }

    #[test]
    fn a_deadline_set_by_tick_is_kept() {
        let rig = Rig::new();
        let soon = Soon {
            due_ms: None,
            ticks: Arc::default(),
        };
        let ticks = soon.ticks.clone();
        let run = start(pass_through(1), &rig, soon, Arc::default());
        let deadline = Instant::now() + Duration::from_secs(10);
        while ticks.lock().unwrap().len() < 41 {
            assert!(Instant::now() < deadline, "ticks stalled");
            std::thread::yield_now();
        }
        run.finish().unwrap();
        let t = ticks.lock().unwrap();
        let mut gaps: Vec<Duration> = t.windows(2).map(|w| w[1] - w[0]).take(40).collect();
        gaps.sort();
        // Waiting out the 10 ms cadence instead of the 2 ms deadline would
        // put the median near 10 ms.
        let median = gaps[gaps.len() / 2];
        assert!(
            median < Duration::from_millis(7),
            "median tick gap {median:?} with a {SOON_MS} ms deadline"
        );
    }

    /// Each datagram leaves something due at once that `flush_due` (or a
    /// tick) sends, as an answer to a NACK leaves its copies.
    struct OwesNow {
        owed: bool,
        ticks: Arc<Mutex<Vec<Instant>>>,
        flushes: Arc<AtomicUsize>,
        udp_calls: Arc<AtomicUsize>,
    }

    impl Dispatch for OwesNow {
        fn on_udp(
            &mut self,
            _src: SocketAddr,
            _dg: &[u8],
            _now_ms: u64,
            _out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            self.udp_calls.fetch_add(1, Ordering::SeqCst);
            self.owed = true;
            DispatchOut::None
        }

        fn on_tun(&mut self, _inner: &[u8], _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}

        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {
            self.ticks.lock().unwrap().push(Instant::now());
            self.owed = false;
        }

        fn flush_due(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {
            if self.owed {
                self.flushes.fetch_add(1, Ordering::SeqCst);
            }
            self.owed = false;
        }

        fn next_flush_ms(&self, _now_ms: u64) -> Option<u64> {
            self.owed.then_some(0)
        }

        fn next_tick_ms(&self, _now_ms: u64) -> Option<u64> {
            None
        }
    }

    /// What `flush_due` sends does not cost a whole tick: ticks keep their
    /// cadence while datagrams leave something due every millisecond.
    #[test]
    fn egress_due_now_goes_through_flush_due_not_tick() {
        let rig = Rig::new();
        let owes = OwesNow {
            owed: false,
            ticks: Arc::default(),
            flushes: Arc::default(),
            udp_calls: Arc::default(),
        };
        let (ticks, flushes, calls) = (
            owes.ticks.clone(),
            owes.flushes.clone(),
            owes.udp_calls.clone(),
        );
        let run = start(pass_through(1), &rig, owes, Arc::default());
        let t0 = Instant::now();
        for i in 0..300 {
            rig.send_udp(&payload(b'U', i));
            std::thread::sleep(Duration::from_millis(1));
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while calls.load(Ordering::SeqCst) < 300 {
            assert!(Instant::now() < deadline, "datagrams not all handled");
            std::thread::yield_now();
        }
        let took = t0.elapsed();
        run.finish().unwrap();
        let ticks = ticks.lock().unwrap().len();
        let flushes = flushes.load(Ordering::SeqCst);
        // Ticking for each datagram would be ~300 ticks; the cadence gives
        // one per 10 ms.
        let cadence = usize::try_from(took.as_millis() / 10).unwrap();
        assert!(ticks <= cadence * 2 + 10, "{ticks} ticks in {took:?}");
        assert!(flushes >= 100, "{flushes} flushes for 300 datagrams");
    }

    /// Owes something every `EVERY_MS` on a timer, as a copy waiting out its
    /// gap does.
    struct TimedCopy {
        due_ms: u64,
        ticks: Arc<Mutex<Vec<Instant>>>,
        flushes: Arc<Mutex<Vec<Instant>>>,
    }

    const EVERY_MS: u64 = 3;

    impl Dispatch for TimedCopy {
        fn on_udp(
            &mut self,
            _src: SocketAddr,
            _dg: &[u8],
            _now_ms: u64,
            _out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            DispatchOut::None
        }

        fn on_tun(&mut self, _inner: &[u8], _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}

        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {
            self.ticks.lock().unwrap().push(Instant::now());
        }

        fn flush_due(&mut self, now_ms: u64, _out: &mut Vec<EgressDatagram>) {
            if now_ms >= self.due_ms {
                self.flushes.lock().unwrap().push(Instant::now());
                self.due_ms = now_ms + EVERY_MS;
            }
        }

        fn next_flush_ms(&self, now_ms: u64) -> Option<u64> {
            Some(self.due_ms.saturating_sub(now_ms))
        }

        fn next_tick_ms(&self, _now_ms: u64) -> Option<u64> {
            None
        }
    }

    /// A copy due on time alone wakes the loop for `flush_due`, on time, and
    /// not for a full tick: ticks keep their 10 ms cadence.
    #[test]
    fn a_timed_copy_wakes_flush_due_not_tick() {
        let rig = Rig::new();
        let timed = TimedCopy {
            due_ms: EVERY_MS,
            ticks: Arc::default(),
            flushes: Arc::default(),
        };
        let (ticks, flushes) = (timed.ticks.clone(), timed.flushes.clone());
        let t0 = Instant::now();
        let run = start(pass_through(1), &rig, timed, Arc::default());
        std::thread::sleep(Duration::from_millis(300));
        run.finish().unwrap();
        let took = t0.elapsed();
        let ticks = ticks.lock().unwrap().len();
        let flushes = flushes.lock().unwrap();
        let cadence = usize::try_from(took.as_millis() / 10).unwrap();
        assert!(ticks <= cadence * 2 + 10, "{ticks} ticks in {took:?}");
        // One every 3 ms against a tick every 10: waiting for the ticks
        // would make them no more than the ticks, however slow the host.
        assert!(
            flushes.len() > ticks,
            "{} flushes, {ticks} ticks in {took:?}",
            flushes.len()
        );
    }

    #[test]
    fn slow_tun_writer_backpressures_without_loss() {
        const MAX_SENT: usize = 10_000;
        /// Datagrams per send burst: well inside the receive buffer below.
        const BURST: usize = 64;
        let rig = Rig::new();
        // The kernel default (net.core.rmem_default), so the test does not
        // depend on the host allowing a large receive buffer.
        socket2::SockRef::from(&rig.yip)
            .set_recv_buffer_size(212_992)
            .unwrap();
        let echo = Echo::new(rig.peer.local_addr().unwrap());
        let seen = echo.seen.clone();
        let calls = echo.udp_calls.clone();
        let run = start(pass_through(3), &rig, echo, Arc::default());
        let t0 = Instant::now();
        // The TUN side is not read. Send bursts the socket can hold until one
        // stays queued while `on_udp` sees nothing new for 100 ms: the
        // pipeline is full and its reader has stopped. Then check that it
        // stays stopped: the socket keeps its datagrams and `on_udp` is not
        // called for another 300 ms. On a busy host the threads can merely
        // be descheduled for a while; if they then move on, that was no
        // backpressure, so keep filling. A reader that never stops (one that
        // reads past backpressure) runs out the MAX_SENT budget instead.
        let mut sent = 0usize;
        let mut false_stalls = 0usize;
        let stuck_at = loop {
            assert!(
                sent < MAX_SENT,
                "reader never stopped after {sent} datagrams \
                 ({false_stalls} stalls that later moved on)"
            );
            for _ in 0..BURST {
                rig.send_udp(&payload(b'U', sent));
                sent += 1;
            }
            let before = calls.load(Ordering::SeqCst);
            let waited = Instant::now();
            let backed_up = loop {
                if rig.yip_socket_empty() {
                    break false;
                }
                if waited.elapsed() >= Duration::from_millis(100) {
                    break calls.load(Ordering::SeqCst) == before;
                }
                std::thread::yield_now();
            };
            if !backed_up {
                continue;
            }
            let stuck_at = calls.load(Ordering::SeqCst);
            let blocked = Instant::now();
            let still_stuck =
                || !rig.yip_socket_empty() && calls.load(Ordering::SeqCst) == stuck_at;
            while still_stuck()
                && (t0.elapsed() < Duration::from_millis(300)
                    || blocked.elapsed() < Duration::from_millis(300))
            {
                std::thread::yield_now();
            }
            if still_stuck() {
                break stuck_at;
            }
            false_stalls += 1;
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut tun_got = Vec::new();
        // Done once the socket is empty and everything `on_udp` saw has come
        // out, with nothing more arriving for 200 ms.
        loop {
            rig.recv_tun(&mut tun_got);
            let quiet = rig.yip_socket_empty() && tun_got.len() == seen.lock().unwrap().len();
            if quiet {
                // Packets that arrive end the wait early, and more may be on
                // their way through the pipeline: only a silent wait counts.
                let before = tun_got.len();
                poll_in(&[rig.tun_test.as_raw_fd()], 200);
                rig.recv_tun(&mut tun_got);
                if tun_got.len() == before
                    && rig.yip_socket_empty()
                    && before == seen.lock().unwrap().len()
                {
                    break;
                }
            }
            assert!(Instant::now() < deadline, "backpressure never drained");
            poll_in(&[rig.tun_test.as_raw_fd()], 50);
        }
        run.finish().unwrap();
        rig.recv_tun(&mut tun_got);
        let seen = seen.lock().unwrap();
        assert!(seen.len() > stuck_at);
        assert!(
            tun_got == *seen,
            "TUN stream differs from what left the socket"
        );
        let nums: Vec<u32> = tun_got.iter().map(|p| number(p)).collect();
        assert!(
            nums.windows(2).all(|w| w[0] < w[1]),
            "out of order or duplicated"
        );
    }

    const BURST_PACKETS: usize = 100;

    fn burst_packet(n: u32, j: usize) -> Vec<u8> {
        let mut v = vec![b'B'];
        v.extend_from_slice(&n.to_be_bytes());
        v.extend_from_slice(&(j as u32).to_be_bytes());
        v.resize(200, j as u8);
        v
    }

    /// Each inbound datagram becomes a `TunBatch` of `BURST_PACKETS` packets
    /// (more than one slot holds); TUN packets go to the peer.
    struct Burst {
        peer: SocketAddr,
        batch: Vec<Vec<u8>>,
        udp_calls: Arc<AtomicUsize>,
        ticks: Arc<Mutex<Vec<Instant>>>,
    }

    impl Dispatch for Burst {
        fn on_udp(
            &mut self,
            _src: SocketAddr,
            dg: &[u8],
            _now_ms: u64,
            _out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            self.udp_calls.fetch_add(1, Ordering::SeqCst);
            let n = number(dg);
            self.batch = (0..BURST_PACKETS).map(|j| burst_packet(n, j)).collect();
            DispatchOut::TunBatch(&self.batch)
        }

        fn on_tun(&mut self, inner: &[u8], _now_ms: u64, out: &mut Vec<EgressDatagram>) {
            out.push(EgressDatagram {
                fate: 0,
                dst: self.peer,
                bytes: inner.to_vec(),
                df_clear: false,
            });
        }

        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {
            self.ticks.lock().unwrap().push(Instant::now());
        }
    }

    #[test]
    fn a_stuck_tun_does_not_stall_ticks_or_outbound() {
        const DATAGRAMS: usize = 50;
        const UPLOAD: usize = 20;
        let rig = Rig::new();
        let burst = Burst {
            peer: rig.peer.local_addr().unwrap(),
            batch: Vec::new(),
            udp_calls: Arc::default(),
            ticks: Arc::default(),
        };
        let (calls, ticks) = (burst.udp_calls.clone(), burst.ticks.clone());
        let run = start(pass_through(3), &rig, burst, Arc::default());
        let deadline = Instant::now() + Duration::from_secs(30);
        for i in 0..DATAGRAMS {
            rig.send_udp(&payload(b'U', i));
        }
        // The TUN side is not read: DATAGRAMS * BURST_PACKETS packets are far
        // more than the TUN-out slots and the socket buffer hold.
        while calls.load(Ordering::SeqCst) == 0 {
            assert!(Instant::now() < deadline, "no datagram reached on_udp");
            std::thread::yield_now();
        }
        let t0 = Instant::now();
        let mut peer_got = Vec::new();
        for j in 0..UPLOAD {
            rig.send_tun(&payload(b'T', j), deadline);
        }
        while peer_got.len() < UPLOAD {
            assert!(
                Instant::now() < t0 + Duration::from_secs(5),
                "outbound stalled while the TUN was blocked: {} of {UPLOAD}",
                peer_got.len()
            );
            poll_in(&[rig.peer.as_raw_fd()], 50);
            rig.recv_peer(&mut peer_got);
        }
        while t0.elapsed() < Duration::from_millis(250) {
            std::thread::yield_now();
        }
        let in_window = ticks
            .lock()
            .unwrap()
            .iter()
            .filter(|&&t| t >= t0 && t - t0 <= Duration::from_millis(200))
            .count();
        assert!(
            in_window >= 10,
            "{in_window} ticks in 200 ms while the TUN was blocked"
        );
        assert!(
            calls.load(Ordering::SeqCst) < DATAGRAMS,
            "the TUN was never blocked"
        );
        let want: Vec<Vec<u8>> = (0..DATAGRAMS as u32)
            .flat_map(|n| (0..BURST_PACKETS).map(move |j| burst_packet(n, j)))
            .collect();
        let mut tun_got = Vec::new();
        while tun_got.len() < want.len() {
            assert!(
                Instant::now() < deadline,
                "TUN drained only {} of {}",
                tun_got.len(),
                want.len()
            );
            poll_in(&[rig.tun_test.as_raw_fd()], 50);
            rig.recv_tun(&mut tun_got);
        }
        run.finish().unwrap();
        rig.recv_tun(&mut tun_got);
        assert!(
            tun_got == want,
            "TUN stream lost, duplicated or reordered packets"
        );
        assert!(peer_got == (0..UPLOAD).map(|j| payload(b'T', j)).collect::<Vec<_>>());
    }

    #[test]
    fn a_failing_stage_thread_tears_down_and_returns_its_error() {
        let rig = Rig::new();
        let echo = Echo::new(rig.peer.local_addr().unwrap());
        let quit = echo.quit.clone();
        let run = start(pass_through(3), &rig, echo, Arc::default());
        // The UDP writer's next send fails (or the reader's next receive).
        make_sends_fail(rig.yip.as_raw_fd());
        quit.store(true, Ordering::SeqCst);
        assert!(
            run.finished_within(Duration::from_secs(2)),
            "run_pipeline kept running after a stage thread failed"
        );
        let e = run.handle.join().expect("engine panicked").unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENOTSOCK), "{e}");
        assert!(run.stop.stopped());
    }

    struct PanicOnWork;

    impl StageWork for PanicOnWork {
        fn process(&self, _dir: Direction, _batch: &mut Batch) {
            panic!("worker panic (expected by the test)");
        }
    }

    #[test]
    fn a_panicking_worker_tears_down_with_an_error() {
        let rig = Rig::new();
        let echo = Echo::new(rig.peer.local_addr().unwrap());
        let engine = Engine::Pipeline {
            workers: 2,
            work: Arc::new(PanicOnWork),
        };
        let run = start(engine, &rig, echo, Arc::default());
        rig.send_udp(&payload(b'U', 0));
        assert!(
            run.finished_within(Duration::from_secs(2)),
            "run_pipeline kept running after a worker panicked"
        );
        let e = run.handle.join().expect("engine panicked").unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Other, "{e}");
    }

    #[test]
    fn shutdown_wakes_a_reader_waiting_for_a_slot() {
        let stop = Stop::new();
        let waiting = stop.clone();
        let (ready, started) = std::sync::mpsc::channel();
        let reader = std::thread::spawn(move || {
            // Shutdown can race with the first park after reading the old
            // stop flag. Spurious wakes must not extend the deadline.
            assert!(!waiting.stopped());
            let deadline = Instant::now() + Duration::from_secs(5);
            ready.send(()).unwrap();
            loop {
                std::thread::park_timeout(deadline.saturating_duration_since(Instant::now()));
                assert!(Instant::now() < deadline, "shutdown failed to wake reader");
                if waiting.stopped() {
                    break;
                }
            }
            Ok(())
        });
        let mut threads = Threads {
            handles: vec![reader],
            wakers: Vec::new(),
            stop,
        };
        started.recv_timeout(Duration::from_secs(3)).unwrap();
        threads.finish().unwrap();
        assert!(threads.handles.is_empty());
    }

    #[test]
    fn stop_returns_promptly() {
        let rig = Rig::new();
        let echo = Echo::new(rig.peer.local_addr().unwrap());
        let run = start(pass_through(3), &rig, echo, Arc::default());
        let t0 = Instant::now();
        let mut i = 0usize;
        // Traffic both ways; nothing is read back, so both writers end up
        // blocked or dropping while `stop` arrives.
        while t0.elapsed() < Duration::from_millis(100) {
            rig.send_udp(&payload(b'U', i));
            let _ = rig.try_send_tun(&payload(b'T', i));
            i += 1;
        }
        let stopped = Instant::now();
        run.stop.stop();
        assert!(
            run.finished_within(Duration::from_secs(1)),
            "run_pipeline still running after stop"
        );
        assert!(stopped.elapsed() <= Duration::from_secs(1));
        run.handle.join().expect("engine panicked").unwrap();
    }

    #[test]
    fn pipeline_low_latency_echo_and_oversized_tun_drop() {
        let rig = Rig::new();
        let echo = Echo::new(rig.peer.local_addr().unwrap());
        let run = start(pass_through(2), &rig, echo, Arc::default());

        // A stage that sleeps out its 10 ms tick instead of waking on input
        // holds each packet until the next tick: as the next packet goes out
        // right after the last one came back, nearly every roundtrip takes
        // about 10 ms. A saturated host delays roundtrips too (in scheduler
        // slices of a few ms), but in stretches, not for good. So time
        // batches of roundtrips until one has a median under 2 ms, for up to
        // 20 s; a stage that waits out its tick almost never gets there.
        const ROUNDS: usize = 20;
        let fast = Duration::from_millis(2);
        let give_up = Instant::now() + Duration::from_secs(20);
        let mut got = Vec::new();
        let mut medians = Vec::new();
        for batch in 0.. {
            if Instant::now() >= give_up {
                break;
            }
            let mut rtts = Vec::with_capacity(ROUNDS);
            for i in 0..ROUNDS {
                let msg = payload(b'L', batch * ROUNDS + i);
                let sent = Instant::now();
                rig.send_udp(&msg);
                let deadline = sent + Duration::from_secs(10);
                loop {
                    got.clear();
                    rig.recv_tun(&mut got);
                    if let Some(pkt) = got.first() {
                        assert_eq!(pkt.as_slice(), msg.as_slice());
                        break;
                    }
                    if Instant::now() >= deadline {
                        panic!("timed out waiting for packet {i} of batch {batch}");
                    }
                    std::thread::yield_now();
                }
                rtts.push(sent.elapsed());
            }
            rtts.sort();
            medians.push(rtts[ROUNDS / 2]);
            if rtts[ROUNDS / 2] < fast {
                break;
            }
        }
        assert!(
            medians.last().is_some_and(|&m| m < fast),
            "no batch of {ROUNDS} roundtrips had a median under {fast:?} in {} \
             batches (best {:?}, last {:?}); busy/input_ready must wake \
             without 10ms poll sleeps",
            medians.len(),
            medians.iter().min(),
            medians.last()
        );

        run.stop.stop();
        assert!(run.finished_within(Duration::from_secs(1)));
        run.handle.join().expect("engine panicked").unwrap();

        // TunOut::push drops oversized packets and counts them.
        let (free_tx, _free_rx) = crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();
        let (back_tx, back_rx) = crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();
        let _ = back_tx.push(Batch::new());
        let mut tun = TunOut {
            cur: None,
            stash: Vec::new(),
            spill: Vec::new(),
            spill_lens: Vec::new(),
            spill_next: 0,
            spill_off: 0,
            to_writer: free_tx,
            back: back_rx,
            writer_wake: Waker::new().unwrap(),
        };
        let before = OVERSIZED_TUN_DROPS.load(std::sync::atomic::Ordering::Relaxed);
        tun.push(&vec![1u8; MAX_WIRE_DATAGRAM]).unwrap();
        assert_eq!(
            OVERSIZED_TUN_DROPS.load(std::sync::atomic::Ordering::Relaxed),
            before
        );
        tun.push(&vec![1u8; MAX_WIRE_DATAGRAM + 1]).unwrap();
        assert_eq!(
            OVERSIZED_TUN_DROPS.load(std::sync::atomic::Ordering::Relaxed),
            before + 1
        );
        assert_eq!(FB_CAP, 256);
    }

    #[test]
    fn ordered_input_ready_and_worker_for_and_drain_tun() {
        // Test worker_for with 2 workers and input_ready on each ring.
        let rig = Rig::new();
        let mut d = Echo::new(rig.peer.local_addr().unwrap());
        let (udp_in_tx, udp_in_rx) = crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();
        let (udp_free_tx, _udp_free_rx) =
            crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();
        let (tun_in_tx, tun_in_rx) = crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();
        let (tun_free_tx, _tun_free_rx) =
            crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();
        let (udp_out_tx, _udp_out_rx) = crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();
        let (udp_wr_tx, udp_wr_rx) = crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();
        let (tun_out_tx, tun_out_rx) = crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();
        let (tun_back_tx, tun_back_rx) =
            crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();

        let (w0_in_tx, _w0_in_rx) = crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();
        let (w0_ib_tx, w0_ib_rx) = crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();
        let (w0_out_tx, _w0_out_rx) = crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();
        let (w0_ob_tx, w0_ob_rx) = crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();
        let (w1_in_tx, _w1_in_rx) = crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();
        let (_w1_ib_tx, w1_ib_rx) = crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();
        let (w1_out_tx, _w1_out_rx) = crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();
        let (_w1_ob_tx, w1_ob_rx) = crate::spsc::spsc_pair::<Box<Batch>, SLOTS_PER_DIRECTION>();

        let wake = Waker::new().unwrap();
        let mut ord = Ordered {
            stop: Stop::new(),
            wake: wake.clone(),
            work: Arc::new(crate::pipeline::PassThrough),
            workers: vec![
                WorkerEnds {
                    inbound_to: w0_in_tx,
                    inbound_back: w0_ib_rx,
                    outbound_to: w0_out_tx,
                    outbound_back: w0_ob_rx,
                    wake: wake.clone(),
                },
                WorkerEnds {
                    inbound_to: w1_in_tx,
                    inbound_back: w1_ib_rx,
                    outbound_to: w1_out_tx,
                    outbound_back: w1_ob_rx,
                    wake: wake.clone(),
                },
            ],
            udp_in: udp_in_rx,
            udp_free: udp_free_tx,
            in_seq: 0,
            tun_in: tun_in_rx,
            tun_free: tun_free_tx,
            tun_reader: std::thread::current(),
            out_order: InOrder::new(),
            out_seq: 0,
            udp_writer: udp_out_tx,
            udp_writer_wake: wake.clone(),
            udp_written: udp_wr_rx,
            out_stash: Vec::new(),
            pool: Vec::new(),
            fb: Vec::new(),
            in_order: InOrder::new(),
            in_cur: None,
            tun: TunOut {
                cur: None,
                stash: vec![Batch::new()],
                spill: Vec::new(),
                spill_lens: Vec::new(),
                spill_next: 0,
                spill_off: 0,
                to_writer: tun_out_tx,
                back: tun_back_rx,
                writer_wake: wake,
            },
            tun_drained: Vec::new(),
        };

        assert_eq!(ord.worker_for(0), 0);
        assert_eq!(ord.worker_for(1), 1);
        assert!(!ord.input_ready());

        assert!(udp_in_tx.push(Batch::new()).is_ok());
        assert!(ord.input_ready());
        let _ = ord.udp_in.pop();
        assert!(!ord.input_ready());

        assert!(tun_in_tx.push(Batch::new()).is_ok());
        assert!(ord.input_ready());
        let _ = ord.tun_in.pop();

        assert!(udp_wr_tx.push(Batch::new()).is_ok());
        assert!(ord.input_ready());
        let _ = ord.udp_written.pop();

        assert!(tun_back_tx.push(Batch::new()).is_ok());
        assert!(ord.input_ready());
        let _ = ord.tun.back.pop();

        assert!(w0_ib_tx.push(Batch::new()).is_ok());
        assert!(ord.input_ready());
        let _ = ord.workers[0].inbound_back.pop();

        assert!(w0_ob_tx.push(Batch::new()).is_ok());
        assert!(ord.input_ready());
        let _ = ord.workers[0].outbound_back.pop();
        assert!(!ord.input_ready());

        // FB_CAP pause in deliver_inbound.
        let mut b = Batch::new();
        b.seq = 0;
        b.push(b"pkt", rig.peer.local_addr().unwrap());
        assert!(ord.in_order.push(b).is_ok());
        ord.fb.resize(
            FB_CAP,
            EgressDatagram {
                fate: 0,
                dst: rig.peer.local_addr().unwrap(),
                bytes: Vec::new(),
                df_clear: false,
            },
        );
        assert!(!ord.deliver_inbound(&mut d, &|| 0).unwrap());
        ord.fb.clear();
        assert!(ord.deliver_inbound(&mut d, &|| 0).unwrap());
        ord.tun.flush().unwrap();
        assert!(tun_out_rx.pop().is_some());
    }
}
