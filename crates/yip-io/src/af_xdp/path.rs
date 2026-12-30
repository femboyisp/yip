//! The AF_XDP ring data path (#531): bound sockets with mapped rings, and the
//! per-shard receive and transmit logic on top of them.
//!
//! Layout per socket ([`XskQueue`]): its own UMEM of `2 * ring_size` chunks.
//! The first half is handed to the kernel through the fill ring for receive;
//! a received chunk goes straight back to the fill ring once its datagram is
//! copied out. The second half is the transmit pool: a chunk is taken for each
//! frame put on the TX ring and comes back through the completion ring.
//!
//! Per shard ([`XdpPath`]): the sockets of the RX queues the shard owns. It
//! receives from all of them and transmits on the first. A datagram whose
//! next hop is not resolved yet, or that is larger than the path MTU (the
//! route's, learned or configured, else the interface's) or a frame, is sent
//! on the kernel UDP socket instead; so is one datagram every few seconds to
//! a next hop the kernel no longer holds as confirmed, which makes the kernel
//! re-check it. Next hops come from the netlink thread (`monitor.rs`); a shard
//! never waits on netlink.
//!
//! Memory: each socket's UMEM is `2 * ring_size` chunks of `chunk_size`
//! bytes, 16 MiB at the defaults (2048, 4096), faulted in at start. One
//! socket per RX queue: a 32-queue NIC takes 512 MiB.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroUsize;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::Arc;

use super::chain::{self, RxChain, Step, XDP_PKT_CONTD};
use super::frame::{self, FrameAddrs};
use super::monitor::{self, Hop, HopMsg, LinkSnap, Listen, NetMonitor, Shared};
use super::nexthop;
use super::ring::{ring_layout_fits, ConsRing, MappedRegion, ProdRing};
use super::{BindOpts, UmemPool, UmemPoolConfig, XdpStatistics, XskBindMode, XskSocket};
use crate::batch::ReceivedDatagram;
use crate::poll::{EgressDatagram, GsoScratch};
use crate::send_error::{count_dropped, DropReason};
use crate::MAX_WIRE_DATAGRAM;

/// Bytes the kernel reserves at the front of each RX chunk in copy mode
/// (`XDP_PACKET_HEADROOM`): a received frame starts at `chunk + 256`.
pub const XSK_FRAME_HEADROOM: usize = 256;

/// `XDP_MAX_TX_SKB_BUDGET` (`linux/if_xdp.h`, Linux 6.17+): how many frames
/// one copy-mode TX kick sends before it returns `EAGAIN`. The default is 32.
const XDP_MAX_TX_SKB_BUDGET: libc::c_int = 9;
/// Copy mode's default TX budget per kick.
const DEFAULT_TX_BUDGET: u32 = 32;

/// Let one kick send up to `want` frames (a whole TX ring), so a batch costs
/// one `sendto` instead of one per 32 frames. Older kernels refuse the
/// option; they keep 32. Returns the budget in force.
fn raise_tx_budget(fd: RawFd, want: u32) -> u32 {
    let v = want;
    // SAFETY: `fd` is an open AF_XDP socket; `v` is a stack u32 whose size is
    // passed.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_XDP,
            XDP_MAX_TX_SKB_BUDGET,
            std::ptr::addr_of!(v).cast::<libc::c_void>(),
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        want
    } else {
        DEFAULT_TX_BUDGET
    }
}

/// TX kicks per [`XdpPath::send`]: copy mode sends at most 32 frames per
/// kick, so this covers a 128-frame batch. What is left is kicked from the
/// shard loop ([`XdpPath::service`]) rather than spun on here.
const MAX_KICKS_PER_SEND: usize = 4;

/// Sizes for one [`XskQueue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XskQueueConfig {
    /// Entries in each of the four rings (a power of two).
    pub ring_size: u32,
    /// UMEM chunk size (a power of two, 2048 to the page size).
    pub chunk_size: usize,
}

impl Default for XskQueueConfig {
    fn default() -> Self {
        Self {
            ring_size: 2048,
            chunk_size: 4096,
        }
    }
}

impl XskQueueConfig {
    /// The longest frame a chunk takes on receive.
    pub fn max_rx_frame(&self) -> usize {
        self.chunk_size - XSK_FRAME_HEADROOM
    }
}

const ZERO_DESC: libc::xdp_desc = libc::xdp_desc {
    addr: 0,
    len: 0,
    options: 0,
};

/// One AF_XDP socket bound to one RX queue, with its rings mapped and its own
/// UMEM.
pub struct XskQueue {
    // Field order is drop order: the rings point into `maps`, which must be
    // unmapped before the socket closes, and the UMEM goes last.
    rx: ConsRing<libc::xdp_desc>,
    tx: ProdRing<libc::xdp_desc>,
    fill: ProdRing<u64>,
    comp: ConsRing<u64>,
    _maps: [MappedRegion; 4],
    sock: XskSocket,
    umem: UmemPool,
    chunk_mask: u64,
    tx_free: Vec<u64>,
    fill_pending: Vec<u64>,
    tx_pending: Vec<libc::xdp_desc>,
    /// UDP payload bytes of the frame in each TX chunk (by chunk index), so a
    /// completion counts what was sent.
    tx_payload: Vec<u32>,
    /// Chunks in the transmit pool: each is in `tx_free`, in `tx_pending`, or
    /// with the kernel (on the TX or completion ring).
    tx_pool: usize,
    /// Chunks in the receive pool: each is in `fill_pending`, or with the
    /// kernel (on the fill or RX ring).
    rx_pool: usize,
    /// Frames one TX kick may send in copy mode: 32 unless the kernel took a
    /// larger `XDP_MAX_TX_SKB_BUDGET` (Linux 6.17+).
    tx_budget: u32,
    queue_id: u32,
    /// Bound with `XDP_USE_SG`: RX descriptors may chain, and a TX frame
    /// longer than a chunk is split across descriptors (#542).
    sg: bool,
    /// Bound with `XDP_USE_NEED_WAKEUP`: kick only when the ring asks.
    need_wakeup: bool,
    /// Bound in zero-copy mode: the driver drains the TX ring on its own, so
    /// need-wakeup may skip a kick (copy mode sends only from inside one).
    zero_copy: bool,
    /// After a hard TX kick error (the link went down, the device went
    /// away): no kicks and no new frames on the ring until then, so the
    /// shard neither spins on a dead ring nor loses datagrams on it.
    stalled_until: Option<std::time::Instant>,
    /// How long the kernel has held its oldest TX chunk, for the
    /// no-progress stall (a driver that stopped completing).
    tx_age: TxAge,
    /// When the TX ring last moved: a completion came back, or frames went
    /// onto a ring with nothing outstanding. The shard loop spins on the ring
    /// only for [`TX_SPIN`] after that.
    tx_moved: Option<std::time::Instant>,
    /// Frames copy mode took off the ring and dropped (`EBUSY` from the
    /// kick: the device refused them), by first chunk, whose completions
    /// are still to be reaped: those completions are not counted as sent
    /// ([`Self::note_kick`]).
    tx_dropped: Vec<u64>,
    /// Dropped frames whose completion could not be told apart: as many
    /// completions after them are counted neither in packets nor in bytes.
    tx_drop_unmatched: u64,
    /// The stall and recovery notes for the shard loop to print.
    tx_notes: TxNotes,
    /// After a write-off ([`Self::probe_stall`]): one frame at a time goes
    /// on the ring, the rest on the kernel socket, until a completion shows
    /// the driver completes again. A driver that takes frames and never
    /// completes them then loses one datagram per stall, not every one.
    probing: bool,
    /// Per chunk (by [`Self::chunk_index`]): written off while the kernel
    /// held it. Its completion, should it come late, only returns the chunk:
    /// it is not progress, nor credited to newer frames.
    tx_lost: Vec<bool>,
    /// Every TX chunk was written off: noted once, until one comes back.
    all_lost_noted: bool,
    /// The TX kick: `sendto` on the socket (tests stand in).
    kick: fn(RawFd) -> io::Result<()>,
    /// The multi-buffer frame being received, across ring batches.
    chain: RxChain,
    /// A frame being built before it is split across TX chunks.
    tx_scratch: Vec<u8>,
}

/// How long a TX ring stays stalled after a hard kick error before the next
/// kick tries again.
const TX_STALL: std::time::Duration = std::time::Duration::from_millis(500);

/// How long the kernel may hold a TX chunk without completing it (and
/// without a kick error) before the ring counts as stalled: a driver that
/// stopped draining it, or took the descriptors and never completed them,
/// without saying so. The shard would otherwise kick it on every loop and
/// keep staging datagrams onto it.
const TX_NO_PROGRESS: std::time::Duration = std::time::Duration::from_secs(2);

/// After [`TX_NO_PROGRESS`], the ring is kicked once and given this long to
/// complete something before it counts as stalled: some drivers complete
/// only when kicked again, so an idle spell alone must not stall a ring.
const TX_NUDGE_GRACE: std::time::Duration = std::time::Duration::from_millis(200);

/// At most one stall note per queue this often; the recovery note follows
/// only a stall that was noted.
const TX_NOTE_EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// What the no-progress check found ([`TxAge::verdict`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TxProgress {
    /// Nothing held, or not held for long.
    Fine,
    /// Held past [`TX_NO_PROGRESS`]: kick once, then wait [`TX_NUDGE_GRACE`].
    Nudge,
    /// Still nothing completed after the nudge: stall. The datagrams
    /// stranded on the ring, counted once per stall episode (0 after).
    Wedged(u64),
}

/// The TX descriptors the kernel holds, by when it got them: batches in
/// order, each with the running count of descriptors at its end, so the
/// oldest batch not yet completed dates the oldest chunk the kernel still
/// holds (completions come back in order). A completion is progress; a
/// descriptor taken off the ring and never completed is not.
#[derive(Debug, Default)]
struct TxAge {
    batches: std::collections::VecDeque<(u64, std::time::Instant)>,
    submitted: u64,
    completed: u64,
    frames_submitted: u64,
    frames_completed: u64,
    /// When the ring was kicked for being held too long.
    nudged_at: Option<std::time::Instant>,
    /// `frames_submitted` when stranded datagrams were last counted: those
    /// up to it are never counted again, even on a ring that trickles
    /// (completes a few, then stalls again).
    counted_upto: u64,
}

impl TxAge {
    /// `descs` descriptors (`frames` datagrams) went on the ring at `now`.
    fn submit(&mut self, descs: u64, frames: u64, now: std::time::Instant) {
        if descs == 0 {
            return;
        }
        self.submitted += descs;
        self.frames_submitted += frames;
        self.batches.push_back((self.submitted, now));
    }

    /// `descs` descriptors (`frames` datagrams) came back completed:
    /// progress, so a nudge is over. Never past what was submitted: a late
    /// completion of a written-off chunk ([`Self::write_off`]) is dropped.
    fn complete(&mut self, descs: u64, frames: u64) {
        if descs == 0 {
            return;
        }
        self.completed = (self.completed + descs).min(self.submitted);
        self.frames_completed = (self.frames_completed + frames).min(self.frames_submitted);
        while self.batches.front().is_some_and(|b| b.0 <= self.completed) {
            self.batches.pop_front();
        }
        self.nudged_at = None;
    }

    /// Give up on every chunk the kernel holds, as completed. For a ring
    /// that stalled and is now empty: completions are counts, so one the
    /// kernel lost would otherwise keep the newest batch held forever and
    /// stall the ring again at every probe. Frames sent after this date
    /// the clock afresh, as the probe.
    fn write_off(&mut self) {
        self.completed = self.submitted;
        self.frames_completed = self.frames_submitted;
        self.counted_upto = self.frames_submitted;
        self.batches.clear();
        self.nudged_at = None;
    }

    /// Datagrams the kernel holds.
    fn stranded(&self) -> u64 {
        self.frames_submitted.saturating_sub(self.frames_completed)
    }

    /// Start over after a hard kick error: the time a dead link held the
    /// chunks says nothing about whether the driver completes once it is
    /// back, so the clock restarts for what is still held.
    fn restart(&mut self, now: std::time::Instant) {
        for b in &mut self.batches {
            b.1 = now;
        }
        self.nudged_at = None;
    }

    fn verdict(&mut self, now: std::time::Instant) -> TxProgress {
        let Some(&(_, oldest)) = self.batches.front() else {
            self.nudged_at = None;
            return TxProgress::Fine;
        };
        if now.saturating_duration_since(oldest) < TX_NO_PROGRESS {
            return TxProgress::Fine;
        }
        match self.nudged_at {
            None => {
                self.nudged_at = Some(now);
                TxProgress::Nudge
            }
            Some(n) if now.saturating_duration_since(n) < TX_NUDGE_GRACE => TxProgress::Fine,
            Some(_) => {
                let new = self
                    .frames_submitted
                    .saturating_sub(self.frames_completed.max(self.counted_upto));
                self.counted_upto = self.frames_submitted;
                TxProgress::Wedged(new)
            }
        }
    }
}

/// Why a TX ring stalled, for its note.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxStallCause {
    /// A hard error from the TX kick (the link down, the device gone).
    KickError(String),
    /// The kernel held a chunk past `TX_NO_PROGRESS` and a nudge.
    NoProgress,
}

/// A TX ring stalled or drained again; the shard loop prints these
/// ([`XdpPath::drain_tx_notes`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TxRingNote {
    /// New datagrams go on the kernel socket for a while; `stranded`
    /// datagrams were left with the kernel.
    Stalled {
        queue: u32,
        cause: TxStallCause,
        stranded: u64,
    },
    /// The ring completed frames again after a noted stall.
    Draining { queue: u32 },
    /// The kernel never completed any of the queue's `chunks` TX chunks:
    /// all were written off, so the queue sends on the kernel socket until
    /// one comes back.
    ChunksLost { queue: u32, chunks: u64 },
}

/// A queue's pending notes and their rate limit.
#[derive(Debug, Default)]
struct TxNotes {
    pending: Vec<TxRingNote>,
    last_stall: Option<std::time::Instant>,
    /// A stall was noted and no recovery yet.
    noted: bool,
    last_lost: Option<std::time::Instant>,
}

impl TxNotes {
    /// A stall, noted unless one was noted less than [`TX_NOTE_EVERY`] ago.
    fn stalled(&mut self, now: std::time::Instant, note: TxRingNote) {
        if self.noted
            || self
                .last_stall
                .is_some_and(|t| now.saturating_duration_since(t) < TX_NOTE_EVERY)
        {
            return;
        }
        self.last_stall = Some(now);
        self.noted = true;
        self.pending.push(note);
    }

    /// Every chunk lost, noted unless that was noted less than
    /// [`TX_NOTE_EVERY`] ago (a chunk that keeps coming back late and being
    /// lost again would otherwise repeat it at every stall).
    fn chunks_lost(&mut self, now: std::time::Instant, note: TxRingNote) {
        if self
            .last_lost
            .is_some_and(|t| now.saturating_duration_since(t) < TX_NOTE_EVERY)
        {
            return;
        }
        self.last_lost = Some(now);
        self.pending.push(note);
    }

    /// Progress: the recovery note, if the stall was noted.
    fn progress(&mut self, queue: u32) {
        if std::mem::take(&mut self.noted) {
            self.pending.push(TxRingNote::Draining { queue });
        }
    }
}

/// How long the shard loop spins (`wait(0)`) on frames the TX ring holds
/// while no completion comes back. A ring that drains (copy mode completes
/// inside the kick, zero copy within microseconds) makes progress well within
/// this; past it the loop sleeps its normal timeout between kicks instead of
/// using a whole core until [`TX_NO_PROGRESS`] stalls the ring (a link that
/// went down without a kick error).
const TX_SPIN: std::time::Duration = std::time::Duration::from_millis(2);

/// The AF_XDP TX kick: a zero-length, non-blocking `sendto` on `fd`.
fn kick_sendto(fd: RawFd) -> io::Result<()> {
    // SAFETY: a zero-length sendto with no buffer and no address is the
    // AF_XDP TX kick; the kernel reads only the socket's TX ring.
    let rc = unsafe {
        libc::sendto(
            fd,
            std::ptr::null(),
            0,
            libc::MSG_DONTWAIT,
            std::ptr::null(),
            0,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Whether a TX kick error only means "try again" (the ring is busy or the
/// kernel stopped at its budget), not that the device is gone.
fn kick_retryable(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EAGAIN | libc::EBUSY | libc::ENOBUFS | libc::EINTR)
    )
}

/// Whether frames on a TX ring that last moved at `since` are still worth a
/// spin at `now`: for [`TX_SPIN`] after it moved.
fn spin_worthy(since: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    since.is_none_or(|s| now.saturating_duration_since(s) < TX_SPIN)
}

/// Whether a retryable kick error `e` means the kernel took one frame off
/// the TX ring and dropped it. Copy mode answers `EBUSY` when the device
/// refused the frame (`NET_XMIT_DROP`: the link is down or has no carrier);
/// the frame is completed all the same, not sent. In zero-copy mode the kick
/// only wakes the driver, and `EBUSY` from it drops nothing.
fn kick_dropped_frame(e: &io::Error, zero_copy: bool) -> bool {
    !zero_copy && e.raw_os_error() == Some(libc::EBUSY)
}

/// Whether a stall ending at `until` still holds at `now`; it ends at `until`.
fn stalled_at(until: Option<std::time::Instant>, now: std::time::Instant) -> bool {
    until.is_some_and(|t| now < t)
}

/// Which shards own at least one queue, in shard order.
fn shards_with_queues<T>(per_shard: &[Vec<T>]) -> Vec<bool> {
    per_shard.iter().map(|q| !q.is_empty()).collect()
}

/// Marks a TX chunk that carries the continuation of a frame: its
/// completion is not a datagram of its own.
const TX_CONT: u32 = u32::MAX;

/// Received frame for `d`, if the descriptor lies inside one chunk of
/// `umem` (`chunk_mask` clears the offset within a chunk).
fn rx_frame_in<'a>(umem: &'a UmemPool, chunk_mask: u64, d: &libc::xdp_desc) -> Option<&'a [u8]> {
    let len = d.len as usize;
    let off = (d.addr & !chunk_mask) as usize;
    let end = d.addr.checked_add(d.len as u64)?;
    (off + len <= umem.chunk_size() && (end as usize) <= umem.size())
        .then(|| umem.chunk_slice(d.addr, len))
}

/// Why a frame was not staged for TX.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StageErr {
    /// The TX ring or the TX chunk pool is full.
    Full,
    /// The frame could not be built.
    Build,
    /// The TX ring is stalled after a hard kick error.
    Stalled,
}

/// TX frames the kernel completed: datagrams and UDP payload bytes.
#[derive(Debug, Default, Clone, Copy)]
struct Done {
    packets: u64,
    bytes: u64,
    /// Staged frames the TX ring had no room for, dropped (their chunks
    /// back in the pool) and counted under `tx_errors`, and in
    /// `yip_udp_send_dropped_total` as `buffer`.
    /// [`XskQueue::stage_tx`] checks the room, so this stays 0; it is
    /// counted, not asserted, so a release build shows it.
    unsent: u64,
    /// Datagrams stranded on TX rings found stalled for want of progress
    /// ([`TX_NO_PROGRESS`]), counted under `tx_errors` once per stall.
    wedged: u64,
}

// SAFETY: an `XskQueue` exclusively owns its socket, mappings and UMEM; the
// raw pointers inside its rings point only into those mappings. Moving it to
// another thread (a shard) moves all of it; nothing is shared.
unsafe impl Send for XskQueue {}

fn mmap_offsets(fd: RawFd) -> io::Result<libc::xdp_mmap_offsets> {
    let zero = libc::xdp_ring_offset {
        producer: 0,
        consumer: 0,
        desc: 0,
        flags: 0,
    };
    let mut off = libc::xdp_mmap_offsets {
        rx: zero,
        tx: zero,
        fr: zero,
        cr: zero,
    };
    let mut len = std::mem::size_of::<libc::xdp_mmap_offsets>() as libc::socklen_t;
    // SAFETY: `fd` is an AF_XDP socket; `off` is a live stack value and `len`
    // holds its exact size, which the kernel will not write past.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_XDP,
            libc::XDP_MMAP_OFFSETS,
            std::ptr::addr_of_mut!(off).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    if rc != 0 {
        let e = io::Error::last_os_error();
        return Err(io::Error::new(
            e.kind(),
            format!("getsockopt(XDP_MMAP_OFFSETS): {e}"),
        ));
    }
    check_offsets_len(len)?;
    Ok(off)
}

/// `XDP_MMAP_OFFSETS` answered with `len` bytes: anything short of the
/// current struct is a kernel without the ring `flags` words.
fn check_offsets_len(len: libc::socklen_t) -> io::Result<()> {
    if len as usize != std::mem::size_of::<libc::xdp_mmap_offsets>() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "kernel predates ring flags in XDP_MMAP_OFFSETS (needs Linux 5.4+)",
        ));
    }
    Ok(())
}

struct Mapped {
    rx: ConsRing<libc::xdp_desc>,
    tx: ProdRing<libc::xdp_desc>,
    fill: ProdRing<u64>,
    comp: ConsRing<u64>,
    maps: [MappedRegion; 4],
}

/// Page offsets of the RX, TX, fill and completion rings in an AF_XDP
/// socket's mmap space.
const RING_PGOFFS: [u64; 4] = [
    libc::XDP_PGOFF_RX_RING as u64,
    libc::XDP_PGOFF_TX_RING as u64,
    libc::XDP_UMEM_PGOFF_FILL_RING,
    libc::XDP_UMEM_PGOFF_COMPLETION_RING,
];

fn map_rings(fd: RawFd, size: u32) -> io::Result<Mapped> {
    let off = mmap_offsets(fd)?;
    map_rings_at(fd, size, &off, RING_PGOFFS)
}

/// Map the four rings of `size` entries from `fd` at page offsets `pgoffs`
/// (RX, TX, fill, completion), laid out within each mapping as `off` says.
fn map_rings_at(
    fd: RawFd,
    size: u32,
    off: &libc::xdp_mmap_offsets,
    pgoffs: [u64; 4],
) -> io::Result<Mapped> {
    let desc_sz = std::mem::size_of::<libc::xdp_desc>();
    let addr_sz = std::mem::size_of::<u64>();
    let desc_al = std::mem::align_of::<libc::xdp_desc>();
    let addr_al = std::mem::align_of::<u64>();
    let map_one = |o: &libc::xdp_ring_offset, esz: usize, ealign: usize, pgoff: u64, name: &str| {
        let len = usize::try_from(o.desc)
            .ok()
            .and_then(|d| d.checked_add(size as usize * esz))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "ring offset overflow"))?;
        if !ring_layout_fits(
            len,
            o.producer,
            o.consumer,
            o.flags,
            o.desc,
            size,
            (esz, ealign),
        ) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{name} ring offsets outside the mapping"),
            ));
        }
        let pgoff = libc::off_t::try_from(pgoff)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad page offset"))?;
        MappedRegion::map(fd, len, pgoff)
            .map_err(|e| io::Error::new(e.kind(), format!("mmap {name} ring: {e}")))
    };
    let rx_map = map_one(&off.rx, desc_sz, desc_al, pgoffs[0], "RX")?;
    let tx_map = map_one(&off.tx, desc_sz, desc_al, pgoffs[1], "TX")?;
    let fr_map = map_one(&off.fr, addr_sz, addr_al, pgoffs[2], "fill")?;
    let cr_map = map_one(&off.cr, addr_sz, addr_al, pgoffs[3], "completion")?;

    // SAFETY: each mapping is the kernel's ring for this socket, `size`
    // entries long, laid out at the offsets the kernel reported and checked
    // by `ring_layout_fits` to lie inside the mapping. The kernel aligns the
    // index words (u32) and descriptor arrays. The mappings move into the
    // same `XskQueue` as the rings and outlive them (field order). The same
    // holds for the three rings below.
    let rx = unsafe {
        ConsRing::new(
            rx_map.at(off.rx.producer),
            rx_map.at(off.rx.consumer),
            rx_map.at(off.rx.flags),
            rx_map.at(off.rx.desc),
            size,
        )
    };
    // SAFETY: as above, for the TX ring.
    let tx = unsafe {
        ProdRing::new(
            tx_map.at(off.tx.producer),
            tx_map.at(off.tx.consumer),
            tx_map.at(off.tx.flags),
            tx_map.at(off.tx.desc),
            size,
        )
    };
    // SAFETY: as above, for the fill ring.
    let fill = unsafe {
        ProdRing::new(
            fr_map.at(off.fr.producer),
            fr_map.at(off.fr.consumer),
            fr_map.at(off.fr.flags),
            fr_map.at(off.fr.desc),
            size,
        )
    };
    // SAFETY: as above, for the completion ring.
    let comp = unsafe {
        ConsRing::new(
            cr_map.at(off.cr.producer),
            cr_map.at(off.cr.consumer),
            cr_map.at(off.cr.flags),
            cr_map.at(off.cr.desc),
            size,
        )
    };
    Ok(Mapped {
        rx,
        tx,
        fill,
        comp,
        maps: [rx_map, tx_map, fr_map, cr_map],
    })
}

impl XskQueue {
    /// Bind an AF_XDP socket to `queue_id` of `ifname`, map its rings, and
    /// stock its fill ring. `mode` is `xdp_mode` (`generic` binds in copy
    /// mode; `native`/`offload` require zero-copy; `auto` tries zero-copy then
    /// copy).
    pub fn open(
        ifname: &str,
        queue_id: u32,
        mode: Option<&str>,
        cfg: XskQueueConfig,
        opts: BindOpts,
    ) -> io::Result<Self> {
        let umem = Self::umem_for(cfg)?;
        let mut mapped: Option<Mapped> = None;
        let sock = XskSocket::bind_inner(
            ifname,
            queue_id,
            &umem,
            mode,
            cfg.ring_size,
            opts,
            &mut |fd| {
                mapped = Some(map_rings(fd, cfg.ring_size)?);
                Ok(())
            },
        )?;
        let m = mapped.ok_or_else(|| io::Error::other("rings were not mapped"))?;
        let tx_budget = raise_tx_budget(sock.fd(), cfg.ring_size);
        Self::from_parts(m, sock, umem, cfg, tx_budget, queue_id)
    }

    /// The UMEM for `cfg`: `2 * ring_size` chunks, faulted in now.
    fn umem_for(cfg: XskQueueConfig) -> io::Result<UmemPool> {
        if !cfg.ring_size.is_power_of_two() || !cfg.chunk_size.is_power_of_two() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ring and chunk sizes must be powers of two",
            ));
        }
        UmemPool::with_config(UmemPoolConfig {
            num_chunks: cfg.ring_size as usize * 2,
            chunk_size: cfg.chunk_size,
            pre_fault: true,
            lock_memory: false,
        })
        .map_err(|e| io::Error::new(e.kind(), format!("UMEM: {e}")))
    }

    /// Assemble a queue from its bound socket, mapped rings and UMEM, and
    /// stock the fill ring with the RX half of the UMEM.
    fn from_parts(
        m: Mapped,
        sock: XskSocket,
        umem: UmemPool,
        cfg: XskQueueConfig,
        tx_budget: u32,
        queue_id: u32,
    ) -> io::Result<Self> {
        let half = cfg.ring_size as usize;
        let chunk = cfg.chunk_size as u64;
        let (sg, need_wakeup) = (sock.multi_buffer(), sock.need_wakeup());
        let zero_copy = sock.mode() == XskBindMode::ZeroCopy;
        let mut q = Self {
            rx: m.rx,
            tx: m.tx,
            fill: m.fill,
            comp: m.comp,
            _maps: m.maps,
            sock,
            umem,
            chunk_mask: !(chunk - 1),
            tx_free: (half..half * 2).rev().map(|i| i as u64 * chunk).collect(),
            fill_pending: (0..half).map(|i| i as u64 * chunk).collect(),
            tx_pending: Vec::with_capacity(64),
            tx_payload: vec![0; half * 2],
            tx_pool: half,
            rx_pool: half,
            queue_id,
            tx_budget,
            sg,
            need_wakeup,
            zero_copy,
            stalled_until: None,
            tx_age: TxAge::default(),
            tx_moved: None,
            tx_dropped: Vec::new(),
            tx_drop_unmatched: 0,
            tx_notes: TxNotes::default(),
            probing: false,
            tx_lost: vec![false; half * 2],
            all_lost_noted: false,
            kick: kick_sendto,
            chain: RxChain::default(),
            tx_scratch: Vec::new(),
        };
        q.flush_fill();
        if !q.fill_pending.is_empty() {
            return Err(io::Error::other("fill ring did not take the RX chunks"));
        }
        Ok(q)
    }

    /// The socket fd (for the XSK map and for `epoll`).
    pub fn fd(&self) -> RawFd {
        self.sock.fd()
    }

    /// The RX queue this socket is bound to.
    pub fn queue_id(&self) -> u32 {
        self.queue_id
    }

    /// Zero-copy or copy.
    pub fn mode(&self) -> XskBindMode {
        self.sock.mode()
    }

    /// The kernel's drop counters for this socket.
    pub fn statistics(&self) -> io::Result<XdpStatistics> {
        self.sock.statistics()
    }

    /// Whether the socket takes multi-buffer frames (`XDP_USE_SG`).
    pub fn multi_buffer(&self) -> bool {
        self.sg
    }

    /// Whether the socket was bound with `XDP_USE_NEED_WAKEUP`.
    pub fn need_wakeup(&self) -> bool {
        self.need_wakeup
    }

    /// UMEM chunks holding no frame (#564): free for sending (`tx_free`),
    /// waiting to go on the fill ring (`fill_pending`), or on the fill ring
    /// and not yet taken by the kernel. A chunk the kernel has taken from
    /// the fill ring (filled, or posted to the NIC in zero-copy mode), one on
    /// the RX ring, and one being sent (staged, on the TX ring or awaiting
    /// completion) is not free.
    ///
    /// The RX side is capped at the receive pool: a kernel that hands over
    /// descriptors for chunks still on the fill ring would otherwise have
    /// those chunks counted twice (pending and on the ring).
    pub fn free_chunks(&mut self) -> usize {
        let rx = self.fill_pending.len() + self.fill.outstanding() as usize;
        self.tx_free.len() + rx.min(self.rx_pool)
    }

    /// The longest frame one TX descriptor chain carries: a chunk, or
    /// [`chain::MAX_TX_SEGS`] chunks on a multi-buffer socket.
    fn max_tx_frame(&self) -> usize {
        let segs = if self.sg { chain::MAX_TX_SEGS } else { 1 };
        self.umem.chunk_size() * segs
    }

    fn flush_fill(&mut self) {
        if self.fill_pending.is_empty() {
            return;
        }
        let n = self.fill.push_batch(&self.fill_pending);
        self.fill_pending.drain(..n);
    }

    /// Wake the kernel for the fill ring when it asks (need-wakeup sockets:
    /// a zero-copy driver that ran out of fill entries stops polling until
    /// woken). Returns whether it was woken.
    fn wake_fill(&mut self) -> bool {
        if !self.need_wakeup || !self.fill.needs_wakeup() {
            return false;
        }
        // SAFETY: a zero-length, non-blocking recvfrom with no buffer and no
        // address is the AF_XDP RX wakeup; the kernel touches no memory of
        // ours.
        unsafe {
            libc::recvfrom(
                self.sock.fd(),
                std::ptr::null_mut(),
                0,
                libc::MSG_DONTWAIT,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
        }
        true
    }

    fn chunk_index(&self, addr: u64) -> usize {
        (addr / self.umem.chunk_size() as u64) as usize
    }

    /// Return completed TX chunks to the transmit pool, adding what they
    /// carried to `done`.
    ///
    /// Takes at most as many completions as chunks are with the kernel, so a
    /// completion ring holding more than that (a kernel or ring bug) can
    /// neither grow the pool past its size nor keep this loop going.
    fn reap_completions(&mut self, done: &mut Done) {
        const BATCH: usize = 64;
        let (mut descs, mut frames) = (0u64, 0u64);
        let mut addrs = [0u64; BATCH];
        let mut in_flight = self
            .tx_pool
            .saturating_sub(self.tx_free.len())
            .saturating_sub(self.tx_pending.len());
        while let Some(n) =
            NonZeroUsize::new(self.comp.pop_batch(&mut addrs[..in_flight.min(BATCH)]))
        {
            in_flight -= n.get();
            descs += n.get() as u64;
            for &a in &addrs[..n.get()] {
                let a = a & self.chunk_mask;
                let i = self.chunk_index(a);
                if let Some(lost) = self.tx_lost.get_mut(i).filter(|l| **l) {
                    // A written-off chunk, completed late: back to the pool,
                    // and nothing else.
                    *lost = false;
                    descs -= 1;
                    self.all_lost_noted = false;
                    self.tx_free.push(a);
                    continue;
                }
                match self.tx_payload.get(i) {
                    Some(&TX_CONT) | None => {}
                    Some(&b) => {
                        frames += 1;
                        if let Some(i) = self.tx_dropped.iter().position(|&d| d == a) {
                            // Completed, but the device dropped it.
                            self.tx_dropped.swap_remove(i);
                        } else if self.tx_drop_unmatched > 0 {
                            // A drop whose frame was not found: this one
                            // stands in for it (its bytes approximate).
                            self.tx_drop_unmatched -= 1;
                        } else {
                            done.packets += 1;
                            done.bytes += u64::from(b);
                        }
                    }
                }
                self.tx_free.push(a);
            }
        }
        if descs != 0 {
            self.tx_moved = Some(std::time::Instant::now());
            self.tx_age.complete(descs, frames);
            self.probing = false;
            self.all_lost_noted = false;
            // Frames handed back while the ring is stalled (the link went
            // down), or after a stall that has not been probed yet, are not
            // a recovery.
            if self.stalled_until.is_none() {
                self.tx_notes.progress(self.queue_id);
            }
        }
    }

    /// Build one frame of `flen` bytes into free TX chunks and queue its
    /// descriptors (not yet on the ring). `payload` is the UDP payload
    /// length, counted once the kernel completes the frame. A frame longer
    /// than a chunk (multi-buffer sockets only; the caller checks
    /// [`Self::max_tx_frame`]) is built aside and split across chunks, all of
    /// its descriptors staged or none.
    fn stage_tx(
        &mut self,
        payload: usize,
        flen: usize,
        done: &mut Done,
        build: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) -> Result<usize, StageErr> {
        if self.stalled() || self.probe_in_flight() {
            return Err(StageErr::Stalled);
        }
        let cs = self.umem.chunk_size();
        let segs = chain::segments(flen, cs).max(1);
        let need = self.tx_pending.len() + segs;
        let slots = self.tx.free(need as u32) as usize;
        if slots < need {
            return Err(StageErr::Full);
        }
        if self.tx_free.len() < segs {
            self.reap_completions(done);
        }
        if self.tx_free.len() < segs {
            return Err(StageErr::Full);
        }
        // A payload is at most MAX_WIRE_DATAGRAM bytes, far below TX_CONT.
        let payload = payload as u32;
        if segs == 1 {
            let Some(chunk) = self.tx_free.pop() else {
                return Err(StageErr::Full);
            };
            return match build(self.umem.chunk_slice_mut(chunk, cs)) {
                Some(len) => {
                    let i = self.chunk_index(chunk);
                    if let Some(slot) = self.tx_payload.get_mut(i) {
                        *slot = payload;
                    }
                    self.tx_pending.push(libc::xdp_desc {
                        addr: chunk,
                        len: len as u32,
                        options: 0,
                    });
                    Ok(1)
                }
                None => {
                    self.tx_free.push(chunk);
                    Err(StageErr::Build)
                }
            };
        }
        let mut scratch = std::mem::take(&mut self.tx_scratch);
        scratch.resize(flen, 0);
        let built = build(&mut scratch);
        let res = match built {
            Some(len) => {
                // Count what was built, not what was reserved: a frame that
                // came out shorter than `flen` takes fewer chunks.
                let mut pushed = 0;
                for (off, n, options) in chain::split(len, cs) {
                    // `tx_free` holds at least `segs` chunks (checked above),
                    // and `len <= flen` needs no more than that.
                    let Some(chunk) = self.tx_free.pop() else {
                        break;
                    };
                    self.umem
                        .chunk_slice_mut(chunk, n)
                        .copy_from_slice(&scratch[off..off + n]);
                    let i = self.chunk_index(chunk);
                    if let Some(slot) = self.tx_payload.get_mut(i) {
                        *slot = if pushed == 0 { payload } else { TX_CONT };
                    }
                    pushed += 1;
                    self.tx_pending.push(libc::xdp_desc {
                        addr: chunk,
                        len: n as u32,
                        options,
                    });
                }
                Ok(pushed)
            }
            None => Err(StageErr::Build),
        };
        self.tx_scratch = scratch;
        res
    }

    /// Put the staged frames on the TX ring and kick the kernel at most
    /// `kicks` times. Copy mode sends from inside `sendto`, at most 32 frames
    /// a call (answering `EAGAIN` while more are queued). Frames still on the
    /// ring after that are not lost: [`XdpPath::service`] kicks again from the
    /// shard loop. Only a hard error (not `EAGAIN`/`EBUSY`/`ENOBUFS`) is
    /// returned.
    fn submit_tx(&mut self, kicks: usize, done: &mut Done) -> io::Result<()> {
        if !self.tx_pending.is_empty() {
            let want = self.tx_pending.len();
            let room = self.tx.free(want as u32) as usize;
            // stage_tx never stages more than the ring has room for; if it
            // ever did, push whole frames only, never part of a chain, and
            // count the frames left over as dropped (under `tx_errors`, and
            // in `yip_udp_send_dropped_total`).
            let take = chain::whole_frames(&self.tx_pending, room);
            let was_idle = self.tx.outstanding() == 0;
            let n = self.tx.push_batch(&self.tx_pending[..take]);
            debug_assert_eq!(n, take);
            let frames = self.tx_pending[..take]
                .iter()
                .filter(|d| d.options & XDP_PKT_CONTD == 0)
                .count();
            let now = std::time::Instant::now();
            self.tx_age.submit(take as u64, frames as u64, now);
            // New frames on a ring that was stuck already do not make it
            // worth a spin again; on an idle one they do.
            if take != 0 && was_idle {
                self.tx_moved = Some(now);
            }
            let mut unsent = 0;
            for d in self.tx_pending.drain(take..) {
                unsent += usize::from(d.options & XDP_PKT_CONTD == 0);
                self.tx_free.push(d.addr);
            }
            if unsent != 0 {
                done.unsent += unsent as u64;
                count_dropped(DropReason::Buffer, unsent);
            }
            self.tx_pending.clear();
        }
        let mut res = Ok(());
        // A ring stalled already is not checked for progress: that would
        // push its stall out on every send and it would never recover.
        let live = !self.stalled();
        if live {
            // A stall that has run out is over: kicking again is the probe.
            self.stalled_until = None;
            for _ in 0..kicks {
                // A zero-copy need-wakeup socket whose driver is already
                // draining the ring needs no kick; copy mode sends only from
                // inside one, so it always gets it.
                if self.tx.outstanding() == 0
                    || (self.zero_copy && self.need_wakeup && !self.tx.needs_wakeup())
                {
                    break;
                }
                match (self.kick)(self.sock.fd()) {
                    Ok(()) => {}
                    Err(e) if kick_retryable(&e) => {
                        self.note_kick(&e);
                        self.reap_completions(done);
                    }
                    Err(e) => {
                        // The device is gone or down (ENETDOWN, ENXIO): stop
                        // kicking and staging for a while instead of spinning.
                        self.hard_stall(std::time::Instant::now(), &e);
                        res = Err(e);
                        break;
                    }
                }
            }
        }
        self.reap_completions(done);
        if live && res.is_ok() {
            self.no_progress(std::time::Instant::now(), done);
        }
        res
    }

    /// Stall the ring after a hard kick error `e`, and note it. The
    /// no-progress clock restarts ([`TxAge::restart`]).
    fn hard_stall(&mut self, now: std::time::Instant, e: &io::Error) {
        self.stalled_until = Some(now + TX_STALL);
        self.tx_age.restart(now);
        self.tx_notes.stalled(
            now,
            TxRingNote::Stalled {
                queue: self.queue_id,
                cause: TxStallCause::KickError(e.to_string()),
                stranded: self.tx_age.stranded(),
            },
        );
    }

    /// The no-progress check ([`TxAge::verdict`]): a chunk held past
    /// [`TX_NO_PROGRESS`] gets the ring one kick (some drivers complete only
    /// when kicked); still nothing completed [`TX_NUDGE_GRACE`] later, the
    /// ring is stalled like after a hard kick error, its stranded datagrams
    /// counted in `done` (once per episode) and the stall noted. Returns
    /// whether it stalled. The clock runs through the stall, so a ring still
    /// wedged when it runs out is stalled again by the probe, before
    /// anything is staged onto it.
    fn no_progress(&mut self, now: std::time::Instant, done: &mut Done) -> bool {
        match self.tx_age.verdict(now) {
            TxProgress::Fine => false,
            TxProgress::Nudge => {
                // A hard error is the next check's business: it shows up on
                // the next kick. A frame the device dropped is noted now.
                if let Err(e) = (self.kick)(self.sock.fd()) {
                    self.note_kick(&e);
                }
                self.reap_completions(done);
                false
            }
            TxProgress::Wedged(stranded) => {
                self.stalled_until = Some(now + TX_STALL);
                done.wedged += stranded;
                self.tx_notes.stalled(
                    now,
                    TxRingNote::Stalled {
                        queue: self.queue_id,
                        cause: TxStallCause::NoProgress,
                        stranded: self.tx_age.stranded(),
                    },
                );
                true
            }
        }
    }

    /// Before staging new frames after a stall has run out, kick once: a
    /// link still down stalls the ring again here, and so does a ring that
    /// still makes no progress ([`Self::no_progress`], counted in `done`),
    /// so the batch goes on the kernel socket instead of being staged onto a
    /// dead ring and lost. Returns the hard kick error, if any.
    fn probe_stall(&mut self, done: &mut Done) -> io::Result<()> {
        let now = std::time::Instant::now();
        match self.stalled_until {
            Some(t) if !stalled_at(Some(t), now) => {}
            _ => return Ok(()),
        }
        self.stalled_until = None;
        match (self.kick)(self.sock.fd()) {
            Err(e) if !kick_retryable(&e) => {
                self.hard_stall(now, &e);
                Err(e)
            }
            r => {
                if let Err(e) = r {
                    self.note_kick(&e);
                }
                self.reap_completions(done);
                // The kernel took everything off the ring and still holds
                // chunks it will not complete: write them off, and let one
                // frame through as the probe ([`TxAge::write_off`]).
                if self.tx.outstanding() == 0 {
                    self.write_off();
                }
                self.no_progress(now, done);
                Ok(())
            }
        }
    }

    /// A retryable kick error `e`: if it says the kernel dropped a frame
    /// ([`kick_dropped_frame`]), that datagram is counted and logged as a
    /// failed send ([`crate::send_error::note_dropped`], as the UDP socket
    /// paths do), once per refused kick, and one completion is left out of
    /// both packets and bytes.
    ///
    /// Which completion: the kernel's copy-mode send stops at the frame the
    /// device refused and frees it before the kick returns, which completes
    /// it, so it is the newest completion ([`Self::newest_completed_frame`]).
    /// The TX consumer index cannot say which frame it was: the kernel does
    /// not publish it on that path (5.15 to 6.16 never there; 6.17 and later
    /// only when the same kick sent an earlier frame). On 6.17 and later the
    /// newest completion is the refused frame unless another one lands in
    /// between; before 6.17 the kernel wrote completion addresses when it
    /// took a frame, so with earlier frames still in flight (a real driver,
    /// not a link without carrier) the newest published one can be one of
    /// those, and the bytes left out are that frame's. No frame found: the
    /// next completion stands in. A frame the kernel sends and drops from
    /// inside `epoll` (copy mode with need-wakeup) is not seen here at all,
    /// so these counts are a best view, not exact.
    fn note_kick(&mut self, e: &io::Error) {
        if !kick_dropped_frame(e, self.zero_copy) {
            return;
        }
        crate::send_error::note_dropped(e, 1);
        match self.newest_completed_frame() {
            Some(a) if self.tx_dropped.len() < self.tx_pool => self.tx_dropped.push(a),
            _ => {
                self.tx_drop_unmatched = (self.tx_drop_unmatched + 1).min(self.tx_pool as u64);
            }
        }
    }

    /// The first chunk of the newest frame on the completion ring not yet
    /// reaped, walking back over its continuation chunks (the kernel writes
    /// a frame's chunks in order); `None` when there is none, it is a
    /// written-off chunk, or an earlier drop has claimed it.
    fn newest_completed_frame(&mut self) -> Option<u64> {
        for back in 0..self.tx_pool as u32 {
            let a = self.comp.newest(back)? & self.chunk_mask;
            let i = self.chunk_index(a);
            if self.tx_lost.get(i) == Some(&true) {
                return None;
            }
            match self.tx_payload.get(i) {
                Some(&TX_CONT) => continue,
                Some(_) if !self.tx_dropped.contains(&a) => return Some(a),
                _ => return None,
            }
        }
        None
    }

    /// Give up on the chunks the kernel holds ([`TxAge::write_off`]), mark
    /// them lost, and probe with one frame at a time. Every chunk lost: the
    /// queue can only send on the kernel socket now, noted once.
    fn write_off(&mut self) {
        self.tx_age.write_off();
        self.probing = true;
        let mut held: Vec<bool> = vec![true; self.tx_lost.len()];
        for &a in self
            .tx_free
            .iter()
            .chain(self.tx_pending.iter().map(|d| &d.addr))
        {
            if let Some(h) = held.get_mut(self.chunk_index(a)) {
                *h = false;
            }
        }
        let mut lost = 0;
        // The TX chunks are the upper half of the UMEM.
        for i in self.tx_pool..self.tx_pool * 2 {
            if held.get(i) == Some(&true) {
                self.tx_lost[i] = true;
                lost += 1;
            }
        }
        if lost == self.tx_pool && !self.all_lost_noted {
            self.all_lost_noted = true;
            self.tx_notes.chunks_lost(
                std::time::Instant::now(),
                TxRingNote::ChunksLost {
                    queue: self.queue_id,
                    chunks: lost as u64,
                },
            );
        }
    }

    /// Probing after a write-off, with the probe frame staged or with the
    /// kernel: anything more goes on the kernel socket.
    fn probe_in_flight(&self) -> bool {
        self.probing && (!self.tx_pending.is_empty() || !self.tx_age.batches.is_empty())
    }

    /// Whether a stall has run out and not been probed yet.
    fn stall_ran_out(&self) -> bool {
        self.stalled_until.is_some() && !self.stalled()
    }

    /// Whether the TX ring is stalled after a hard kick error.
    fn stalled(&self) -> bool {
        stalled_at(self.stalled_until, std::time::Instant::now())
    }

    /// Frames on the TX ring the kernel has not taken yet.
    fn tx_outstanding(&mut self) -> bool {
        // A stalled ring is not backlog: the shard must not spin on it.
        !self.stalled() && self.tx.outstanding() != 0
    }

    /// [`Self::tx_outstanding`], and worth spinning on at `now`: the ring
    /// moved within the last [`TX_SPIN`]. A ring that stopped moving (the
    /// link went down without a kick error) is still kicked by
    /// [`XdpPath::service`] each time the loop wakes, just not in a spin.
    fn tx_spin_worthy(&mut self, now: std::time::Instant) -> bool {
        self.tx_outstanding() && spin_worthy(self.tx_moved, now)
    }
}

/// A shard's free-chunk gauge before its open path has published (#564).
pub const FREE_UNPUBLISHED: u64 = u64::MAX;
/// [`XdpCounters::program_state`]: not checked (or the check failed).
pub const PROGRAM_UNKNOWN: u8 = 0;
/// [`XdpCounters::program_state`]: the open program is attached.
pub const PROGRAM_ATTACHED: u8 = 1;
/// [`XdpCounters::program_state`]: the open program is not attached any
/// more (detached from outside, or the interface is gone).
pub const PROGRAM_GONE: u8 = 2;

/// Counters for the AF_XDP path, shared by every shard.
#[derive(Debug, Default)]
pub struct XdpCounters {
    /// Datagrams received through AF_XDP.
    pub rx_packets: AtomicU64,
    /// UDP payload bytes received through AF_XDP.
    pub rx_bytes: AtomicU64,
    /// Datagrams sent through AF_XDP (counted when the kernel completes
    /// the frame, not when it is queued).
    pub tx_packets: AtomicU64,
    /// UDP payload bytes sent through AF_XDP (as `tx_packets`).
    pub tx_bytes: AtomicU64,
    /// Datagrams received on the kernel UDP socket while AF_XDP was active.
    pub rx_kernel: AtomicU64,
    /// Datagrams sent on the kernel UDP socket while AF_XDP was active
    /// (next hop unresolved, refreshing the neighbour entry, larger than the
    /// path MTU or a frame, TX ring full, or a shard with no queue of its
    /// own). Not drops: the kernel socket sends them.
    pub tx_kernel: AtomicU64,
    /// Redirected frames that were not a deliverable UDP datagram (bad
    /// lengths, a bad IPv4 header checksum, too long for a receive buffer).
    pub rx_malformed: AtomicU64,
    /// Redirected frames for a destination address this listener does not
    /// take (the redirect program filters these; this catches a race with an
    /// address being removed). Dropped.
    pub rx_not_local: AtomicU64,
    /// Of `tx_kernel`: datagrams that found the TX ring or chunk pool full.
    /// Not drops: they went to the kernel socket.
    pub tx_ring_full: AtomicU64,
    /// Of `tx_kernel`: datagrams whose frame could not be built.
    pub tx_build_errors: AtomicU64,
    /// Failed sends: a hard error kicking the TX ring, or a kernel-socket
    /// send (`sendmmsg`/GSO) failing because the socket itself is unusable,
    /// counted per failed call (a datagram the kernel socket refuses for
    /// any other reason, such as no route, is dropped and counted only in
    /// `yip_udp_send_dropped_total`, see [`crate::send_error`]); and
    /// staged frames the TX ring turned out to have no room for, counted per
    /// frame (dropped, so in `yip_udp_send_dropped_total` too, as
    /// `buffer`; never expected: staging checks the room); and the
    /// datagrams left on a TX ring that stopped completing without an error
    /// (stalled after `TX_NO_PROGRESS`), counted once per stall.
    pub tx_errors: AtomicU64,
    /// Of `tx_kernel`: datagrams sent while the TX ring was stalled, after a
    /// hard kick error (the link down, the device gone) or after the kernel
    /// held a chunk for `TX_NO_PROGRESS` and a nudge without completing it.
    /// Not drops.
    pub tx_stalled: AtomicU64,
    /// Frames received over more than one descriptor (multi-buffer, #542),
    /// delivered or not.
    pub rx_multi_buffer: AtomicU64,
    /// Frames sent over more than one descriptor (multi-buffer, #542),
    /// counted when staged.
    pub tx_multi_buffer: AtomicU64,
    /// Redirected datagrams from a source no host may receive from
    /// (loopback, multicast, broadcast, unspecified, reserved, link-local to
    /// a non-link-local address) or from one of this host's own addresses:
    /// what the kernel's martian-source filter drops, which the redirect
    /// skips. Dropped.
    pub rx_martian: AtomicU64,
    /// Redirected datagrams with a wrong UDP checksum (or none over IPv6).
    /// Dropped.
    pub rx_bad_checksum: AtomicU64,
    /// Kernel `XDP_STATISTICS`, summed per shard (index = shard).
    pub kernel: Vec<[AtomicU64; 6]>,
    /// What sockets closed since (a mode change, #564) had counted, in
    /// [`Self::kernel`] order, so the totals never go back.
    pub kernel_closed: [AtomicU64; 6],
    /// Free UMEM chunks of each shard's sockets ([`XskQueue::free_chunks`]),
    /// as last published: a gauge, not a counter.
    pub free_chunks: Vec<AtomicU64>,
    /// Whether the open program is still attached (see
    /// [`Self::program_state`]); checked from outside the data path.
    pub program: std::sync::atomic::AtomicU8,
}

impl XdpCounters {
    /// Counters for `shards` shards.
    pub fn new(shards: usize) -> Self {
        Self {
            kernel: (0..shards).map(|_| Default::default()).collect(),
            free_chunks: (0..shards).map(|_| AtomicU64::new(0)).collect(),
            ..Default::default()
        }
    }

    /// Whether the open program is still attached, as last checked
    /// ([`PROGRAM_UNKNOWN`], [`PROGRAM_ATTACHED`] or [`PROGRAM_GONE`]).
    pub fn program_state(&self) -> u8 {
        self.program.load(Ordering::Relaxed)
    }

    /// Record whether the open program is still attached (#564).
    pub fn set_program_state(&self, state: u8) {
        self.program.store(state, Ordering::Relaxed);
    }

    /// Whether these counters have a slot for each of `shards` shards.
    pub fn covers(&self, shards: usize) -> bool {
        self.kernel.len() >= shards && self.free_chunks.len() >= shards
    }

    /// Free UMEM chunks summed over every shard's sockets, as last
    /// published; `None` until every open path has published once.
    pub fn free_chunks_total(&self) -> Option<u64> {
        self.free_chunks
            .iter()
            .map(|f| f.load(Ordering::Relaxed))
            .try_fold(0u64, |sum, v| {
                (v != FREE_UNPUBLISHED).then(|| sum.saturating_add(v))
            })
    }

    /// Kernel drop counters summed over every shard's sockets, open and
    /// closed.
    pub fn kernel_totals(&self) -> XdpStatistics {
        let mut t = [0u64; 6];
        for (acc, v) in t.iter_mut().zip(self.kernel_closed.iter()) {
            *acc += v.load(Ordering::Relaxed);
        }
        for s in &self.kernel {
            for (acc, v) in t.iter_mut().zip(s.iter()) {
                *acc += v.load(Ordering::Relaxed);
            }
        }
        XdpStatistics {
            rx_dropped: t[0],
            rx_invalid_descs: t[1],
            tx_invalid_descs: t[2],
            rx_ring_full: t[3],
            rx_fill_ring_empty_descs: t[4],
            tx_ring_empty_descs: t[5],
        }
    }
}

/// A change in how a destination is reached, for the daemon to log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NextHopEvent {
    /// Frames to `dst` now go to `mac` (the gateway `via`, or `dst` on-link)
    /// from `src`.
    Resolved {
        dst: IpAddr,
        via: Option<IpAddr>,
        mac: [u8; 6],
        src: IpAddr,
    },
    /// `dst` cannot be reached through AF_XDP yet; its datagrams use the
    /// kernel socket.
    Unresolved { dst: IpAddr, reason: String },
}

/// A shard's view of one destination.
struct ShardHop {
    /// `None`: asked for, or unresolved; use the kernel socket.
    hop: Option<Hop>,
    /// Send the next datagram on the kernel socket, so the kernel re-checks a
    /// neighbour entry nothing else is using.
    kernel_once: bool,
    /// The netlink thread has answered for this destination at least once.
    answered: bool,
}

/// The AF_XDP data path of one shard.
pub struct XdpPath {
    queues: Vec<XskQueue>,
    listen: SocketAddr,
    /// The netlink thread's published state (`None` only in unit tests,
    /// which have no thread: nothing is asked for and nothing changes).
    shared: Option<Arc<Shared>>,
    updates: Receiver<HopMsg>,
    link: LinkSnap,
    link_gen: u64,
    /// Destination addresses this listener takes (one address, or every
    /// local address of the families it takes).
    local: Arc<monitor::AddrSet>,
    local_gen: u64,
    /// Looked up for every datagram sent: FxHash, not SipHash.
    hops: rustc_hash::FxHashMap<IpAddr, ShardHop>,
    events: Vec<NextHopEvent>,
    ip_id: u16,
    counters: Arc<XdpCounters>,
    shard: usize,
    fallback: Vec<EgressDatagram>,
    rx_descs: Vec<libc::xdp_desc>,
    rr: usize,
    /// Set by [`Self::drain`]: new sends go on the kernel socket.
    draining: bool,
}

/// What a shard takes from the netlink thread.
struct NetView {
    shared: Option<Arc<Shared>>,
    updates: Receiver<HopMsg>,
    link: LinkSnap,
    local: Arc<monitor::AddrSet>,
}

impl XdpPath {
    fn new(
        queues: Vec<XskQueue>,
        listen: SocketAddr,
        started: &mut monitor::Started,
        counters: Arc<XdpCounters>,
        shard: usize,
    ) -> Self {
        let net = NetView {
            shared: Some(Arc::clone(&started.shared)),
            updates: started.receivers.remove(0),
            link: started.link,
            local: Arc::clone(&started.local),
        };
        Self::with_net(queues, listen, net, counters, shard)
    }

    fn with_net(
        queues: Vec<XskQueue>,
        listen: SocketAddr,
        net: NetView,
        counters: Arc<XdpCounters>,
        shard: usize,
    ) -> Self {
        if let Some(f) = counters.free_chunks.get(shard) {
            f.store(FREE_UNPUBLISHED, Ordering::Relaxed);
        }
        Self {
            draining: false,
            queues,
            listen,
            shared: net.shared,
            updates: net.updates,
            link: net.link,
            link_gen: 0,
            local: net.local,
            local_gen: 0,
            hops: rustc_hash::FxHashMap::default(),
            events: Vec::new(),
            ip_id: (std::process::id() as u16)
                .wrapping_mul(31)
                .wrapping_add(shard as u16),
            counters,
            shard,
            fallback: Vec::with_capacity(64),
            rx_descs: vec![ZERO_DESC; 64],
            rr: 0,
        }
    }

    /// Stop sending on the AF_XDP sockets (#564): the sockets are about to
    /// close, so new datagrams go on the kernel socket while what is on the
    /// rings drains.
    pub fn drain(&mut self) {
        self.draining = true;
    }

    /// Whether a frame sent on these sockets has not completed yet (staged,
    /// on a TX ring, or awaiting its completion): its chunk is still out.
    pub fn tx_in_flight(&mut self) -> bool {
        self.queues.iter().any(|q| q.tx_free.len() < q.tx_pool)
    }

    /// The sockets' fds, to wait on.
    pub fn fds(&self) -> Vec<RawFd> {
        self.queues.iter().map(XskQueue::fd).collect()
    }

    /// The RX queues this shard owns.
    pub fn queue_ids(&self) -> Vec<u32> {
        self.queues.iter().map(XskQueue::queue_id).collect()
    }

    /// Whether this shard has a socket of its own (a shard with none sends
    /// and receives on the kernel socket only).
    pub fn has_queues(&self) -> bool {
        !self.queues.is_empty()
    }

    /// The shared counters.
    pub fn counters(&self) -> &Arc<XdpCounters> {
        &self.counters
    }

    /// Next-hop changes since the last call (recorded by shard 0 only: every
    /// shard gets the same answers).
    pub fn drain_events(&mut self) -> std::vec::Drain<'_, NextHopEvent> {
        self.events.drain(..)
    }

    /// This shard's TX rings that stalled (new datagrams go on the kernel
    /// socket) or completed frames again since the last call, at most one
    /// stall note per queue a minute (`TX_NOTE_EVERY`).
    pub fn drain_tx_notes(&mut self) -> Vec<TxRingNote> {
        self.queues
            .iter_mut()
            .flat_map(|q| q.tx_notes.pending.drain(..))
            .collect()
    }

    /// Whether any socket has received frames waiting.
    pub fn rx_ready(&mut self) -> bool {
        self.queues.iter_mut().any(|q| q.rx.has_entries())
    }

    /// Whether frames sit on a TX ring the kernel is taking: the shard loop
    /// should not sleep, and should call [`Self::service`]. A ring that has
    /// made no progress for `TX_SPIN` (the link went down, the driver
    /// stopped) does not count: the loop sleeps between kicks instead of
    /// using a whole core, and [`Self::service`] still kicks it on wakeup.
    pub fn tx_pending(&mut self) -> bool {
        let now = std::time::Instant::now();
        self.queues.iter_mut().any(|q| q.tx_spin_worthy(now))
    }

    /// Store this shard's kernel `XDP_STATISTICS` and free UMEM chunks in
    /// the shared counters.
    pub fn publish_kernel_stats(&mut self) {
        let sum = sum_stats(self.queues.iter().map(XskQueue::statistics));
        if let Some(slot) = self.counters.kernel.get(self.shard) {
            for (a, v) in slot.iter().zip(sum) {
                a.store(v, Ordering::Relaxed);
            }
        }
        self.publish_free_chunks();
    }

    /// Free UMEM chunks of this shard's sockets ([`XskQueue::free_chunks`]).
    pub fn free_chunks(&mut self) -> usize {
        self.queues.iter_mut().map(XskQueue::free_chunks).sum()
    }

    /// Store [`Self::free_chunks`] in the shared counters.
    fn publish_free_chunks(&mut self) {
        let free = self.free_chunks() as u64;
        if let Some(f) = self.counters.free_chunks.get(self.shard) {
            f.store(free, Ordering::Relaxed);
        }
    }

    /// Move received datagrams into `bufs`/`out` (the arrays the kernel
    /// socket's `recvmmsg` fills), returning how many. Each source address is
    /// in the form the kernel socket reports (IPv4-mapped on an IPv6 socket),
    /// so a peer looks the same whichever path its datagram took.
    ///
    /// A frame is delivered only when it is UDP to the listen port and to an
    /// address this listener takes, as the redirect program already checked;
    /// the check is repeated here, where an address may just have been
    /// removed.
    pub fn recv_into(
        &mut self,
        bufs: &mut [[u8; MAX_WIRE_DATAGRAM]],
        out: &mut [ReceivedDatagram],
    ) -> usize {
        let cap = bufs.len().min(out.len());
        let nq = self.queues.len();
        let mut n = 0;
        if nq == 0 {
            return 0;
        }
        if let Some(l) =
            (self.shared.as_ref()).and_then(|s| s.local_if_changed(&mut self.local_gen))
        {
            self.local = l;
        }
        let listen_port = self.listen.port();
        let v6_socket = self.listen.is_ipv6();
        let local = &self.local;
        let mut rx_bytes = 0u64;
        let mut malformed = 0u64;
        let mut not_local = 0u64;
        let mut chained = 0u64;
        let mut martian = 0u64;
        let mut bad_csum = 0u64;
        for i in 0..nq {
            let q = &mut self.queues[(self.rr + i) % nq];
            // Stops once `cap` are delivered, or once as many descriptors
            // were taken as the kernel holds chunks (more would be a kernel
            // or ring bug): `want` is then 0, and so is what the ring hands
            // over.
            let mut with_kernel = q.rx_pool.saturating_sub(q.fill_pending.len());
            loop {
                let want = (cap - n).min(self.rx_descs.len()).min(with_kernel);
                let Some(got) = NonZeroUsize::new(q.rx.pop_batch(&mut self.rx_descs[..want]))
                else {
                    break;
                };
                with_kernel -= got.get();
                for d in &self.rx_descs[..got.get()] {
                    // Every chunk goes back to the fill ring, whatever
                    // becomes of its frame: the bytes are copied out below.
                    q.fill_pending.push(d.addr & q.chunk_mask);
                    let piece = rx_frame_in(&q.umem, q.chunk_mask, d);
                    let contd = d.options & XDP_PKT_CONTD != 0;
                    // Multi-buffer frames (#542): gather the pieces, which
                    // may span ring batches, before parsing.
                    let whole = if contd || q.chain.is_open() {
                        match q.chain.push(piece, contd) {
                            Step::More => continue,
                            Step::Frame(f) => {
                                chained += 1;
                                Some(f)
                            }
                            Step::Bad => {
                                chained += 1;
                                None
                            }
                        }
                    } else {
                        piece
                    };
                    let parsed = whole.map(frame::parse_udp_frame);
                    match parsed {
                        Some(Err(frame::ParseError::BadUdpChecksum)) => bad_csum += 1,
                        Some(Ok(u))
                            if u.dst.port() != listen_port
                                || u.payload.len() > MAX_WIRE_DATAGRAM =>
                        {
                            malformed += 1;
                        }
                        Some(Ok(u)) if !local.contains(&u.dst.ip()) => not_local += 1,
                        // The kernel's martian-source filter, which the
                        // redirect skips: nothing may arrive from loopback,
                        // multicast, broadcast, unspecified or reserved
                        // sources, nor from this host's own addresses.
                        Some(Ok(u))
                            if frame::martian_source(u.src.ip(), u.dst.ip())
                                || local.contains(&u.src.ip()) =>
                        {
                            martian += 1;
                        }
                        Some(Ok(u)) => {
                            bufs[n][..u.payload.len()].copy_from_slice(u.payload);
                            out[n] = ReceivedDatagram {
                                len: u.payload.len(),
                                src: frame::as_socket_family(u.src, v6_socket),
                            };
                            rx_bytes += u.payload.len() as u64;
                            n += 1;
                        }
                        Some(Err(_)) | None => malformed += 1,
                    }
                }
            }
            q.flush_fill();
            q.wake_fill();
        }
        self.rr = self.rr.wrapping_add(1);
        let c = &self.counters;
        c.rx_packets.fetch_add(n as u64, Ordering::Relaxed);
        c.rx_bytes.fetch_add(rx_bytes, Ordering::Relaxed);
        if malformed != 0 {
            c.rx_malformed.fetch_add(malformed, Ordering::Relaxed);
        }
        if not_local != 0 {
            c.rx_not_local.fetch_add(not_local, Ordering::Relaxed);
        }
        if chained != 0 {
            c.rx_multi_buffer.fetch_add(chained, Ordering::Relaxed);
        }
        if martian != 0 {
            c.rx_martian.fetch_add(martian, Ordering::Relaxed);
        }
        if bad_csum != 0 {
            c.rx_bad_checksum.fetch_add(bad_csum, Ordering::Relaxed);
        }
        n
    }

    /// Apply what the netlink thread sent since the last call: next-hop
    /// answers, and a new interface MAC or MTU. Never blocks.
    fn sync(&mut self) {
        if let Some(l) = (self.shared.as_ref()).and_then(|s| s.link_if_changed(&mut self.link_gen))
        {
            self.link = l;
        }
        while let Ok(msg) = self.updates.try_recv() {
            match msg {
                HopMsg::Flush => self.hops.clear(),
                HopMsg::Set { dst, hop, nudge } => {
                    let known = self.hops.get(&dst);
                    let answered = known.is_some_and(|e| e.answered);
                    let prev = known.and_then(|e| e.hop);
                    let next = hop.as_ref().ok().copied();
                    if self.shard == 0 {
                        // The first answer is worth a line, "not yet" or not;
                        // after that, only a change is.
                        let changed = !answered
                            || match (&prev, &hop) {
                                (Some(a), Ok(b)) => {
                                    a.mac != b.mac || a.src != b.src || a.via != b.via
                                }
                                (None, Err(_)) => false,
                                _ => true,
                            };
                        if changed {
                            self.events.push(match &hop {
                                Ok(h) => NextHopEvent::Resolved {
                                    dst,
                                    via: h.via,
                                    mac: h.mac,
                                    src: h.src,
                                },
                                Err(reason) => NextHopEvent::Unresolved {
                                    dst,
                                    reason: reason.clone(),
                                },
                            });
                        }
                    }
                    if self.hops.len() >= monitor::MAX_HOPS && !self.hops.contains_key(&dst) {
                        self.hops.clear();
                    }
                    let e = self.hops.entry(dst).or_insert(ShardHop {
                        hop: None,
                        kernel_once: false,
                        answered: false,
                    });
                    e.hop = next;
                    e.kernel_once |= nudge;
                    e.answered = true;
                }
            }
        }
    }

    /// The next hop for `dst`, if a datagram to it may go out on AF_XDP now.
    /// `None`: use the kernel socket (and ask the netlink thread, the first
    /// time).
    fn next_hop(&mut self, dst: IpAddr) -> Option<Hop> {
        match self.hops.get_mut(&dst) {
            None => {
                if self.hops.len() >= monitor::MAX_HOPS {
                    self.hops.clear();
                }
                self.hops.insert(
                    dst,
                    ShardHop {
                        hop: None,
                        kernel_once: false,
                        answered: false,
                    },
                );
                if let Some(s) = &self.shared {
                    s.request(dst);
                }
                None
            }
            Some(e) if e.kernel_once => {
                e.kernel_once = false;
                None
            }
            Some(e) => e.hop,
        }
    }

    /// Send `tx`: on the AF_XDP socket where the next hop is known and the
    /// datagram fits the path MTU and a frame, on the kernel socket
    /// `fallback_fd` otherwise. Leaves `tx` empty with its buffers in
    /// `gso.recycle`, as [`crate::poll::flush_tx`] does. An error is counted
    /// in [`XdpCounters::tx_errors`] as well as returned.
    pub fn send(
        &mut self,
        tx: &mut Vec<EgressDatagram>,
        fallback_fd: RawFd,
        gso: &mut GsoScratch,
    ) -> io::Result<()> {
        if tx.is_empty() {
            return Ok(());
        }
        if self.queues.is_empty() || self.draining {
            self.counters
                .tx_kernel
                .fetch_add(tx.len() as u64, Ordering::Relaxed);
            let r = crate::poll::flush_tx(fallback_fd, tx, gso);
            if r.is_err() {
                self.counters.tx_errors.fetch_add(1, Ordering::Relaxed);
            }
            return r;
        }
        self.sync();
        let mut done = Done::default();
        let probe = self.queues[0].probe_stall(&mut done);
        let mut fallback = std::mem::take(&mut self.fallback);
        let (mut full, mut build_err, mut stalled) = (0u64, 0u64, 0u64);
        let link_mtu = self.link.mtu;
        let max_frame = self.queues[0].max_tx_frame();
        let mut multi = 0u64;
        for mut dg in tx.drain(..) {
            // The frames built here carry DF. A datagram to go with DF clear
            // (#538) goes on the kernel socket, which clears it for that send.
            if dg.df_clear {
                fallback.push(dg);
                continue;
            }
            let dst = frame::unmap_v4(dg.dst);
            let ipv6 = dst.is_ipv6();
            let flen = frame::frame_overhead(ipv6) + dg.bytes.len();
            let ip_len = flen - frame::ETH_HLEN;
            let hop = self.next_hop(dst.ip()).filter(|h| {
                let mtu = h.mtu.map_or(link_mtu, |m| (m as usize).min(link_mtu));
                h.src.is_ipv6() == ipv6 && ip_len <= mtu && flen <= max_frame
            });
            let Some(hop) = hop else {
                fallback.push(dg);
                continue;
            };
            let addrs = FrameAddrs {
                dst_mac: hop.mac,
                src_mac: self.link.mac,
                src: SocketAddr::new(hop.src, self.listen.port()),
                dst,
            };
            self.ip_id = self.ip_id.wrapping_add(1);
            let id = self.ip_id;
            let payload = &dg.bytes;
            let staged = self.queues[0].stage_tx(payload.len(), flen, &mut done, |buf| {
                frame::build_udp_frame(buf, &addrs, payload, id).ok()
            });
            match staged {
                Ok(segs) => {
                    multi += u64::from(segs > 1);
                    dg.bytes.clear();
                    if gso.recycle.len() < 512 {
                        gso.recycle.push(dg);
                    }
                }
                Err(e) => {
                    match e {
                        StageErr::Full => full += 1,
                        StageErr::Build => build_err += 1,
                        StageErr::Stalled => stalled += 1,
                    }
                    fallback.push(dg);
                }
            }
        }
        let res = probe.and(self.queues[0].submit_tx(MAX_KICKS_PER_SEND, &mut done));
        let c = &self.counters;
        c.tx_packets.fetch_add(done.packets, Ordering::Relaxed);
        c.tx_bytes.fetch_add(done.bytes, Ordering::Relaxed);
        c.tx_errors
            .fetch_add(done.unsent + done.wedged, Ordering::Relaxed);
        if full != 0 {
            c.tx_ring_full.fetch_add(full, Ordering::Relaxed);
        }
        if build_err != 0 {
            c.tx_build_errors.fetch_add(build_err, Ordering::Relaxed);
        }
        if stalled != 0 {
            c.tx_stalled.fetch_add(stalled, Ordering::Relaxed);
        }
        if multi != 0 {
            c.tx_multi_buffer.fetch_add(multi, Ordering::Relaxed);
        }
        let kres = if fallback.is_empty() {
            Ok(())
        } else {
            c.tx_kernel
                .fetch_add(fallback.len() as u64, Ordering::Relaxed);
            crate::poll::flush_tx(fallback_fd, &mut fallback, gso)
        };
        self.fallback = fallback;
        let errors = u64::from(res.is_err()) + u64::from(kres.is_err());
        if errors != 0 {
            c.tx_errors.fetch_add(errors, Ordering::Relaxed);
        }
        res.and(kres)
    }

    /// Return completed TX chunks, and kick a TX ring the kernel has not
    /// emptied (copy mode stops after 32 frames per kick). Call once per loop
    /// iteration so the pool refills and queued frames leave even when
    /// nothing new is being sent.
    pub fn service(&mut self) {
        // An idle shard sends nothing, so next-hop answers and link changes
        // would wait in their queue until it did.
        self.sync();
        let mut done = Done::default();
        let mut errors = 0u64;
        for q in &mut self.queues {
            if q.tx_outstanding() {
                errors += u64::from(q.submit_tx(1, &mut done).is_err());
            } else {
                q.reap_completions(&mut done);
                // Nothing on the ring, but chunks the kernel took and has
                // not completed still age. A stall that ran out is probed
                // here too, or an idle ring would be stalled again forever.
                if q.stall_ran_out() {
                    errors += u64::from(q.probe_stall(&mut done).is_err());
                } else if !q.stalled() {
                    q.no_progress(std::time::Instant::now(), &mut done);
                }
            }
            q.wake_fill();
        }
        let c = &self.counters;
        if done.packets != 0 {
            c.tx_packets.fetch_add(done.packets, Ordering::Relaxed);
            c.tx_bytes.fetch_add(done.bytes, Ordering::Relaxed);
        }
        // A shared counter: no write when there is nothing to add.
        let errors = errors + done.unsent + done.wedged;
        if errors != 0 {
            c.tx_errors.fetch_add(errors, Ordering::Relaxed);
        }
    }
}

impl Drop for XdpPath {
    /// The sockets close with the path (a mode change, #564, or shutdown):
    /// what they last published moves to [`XdpCounters::kernel_closed`], so
    /// the totals carry on from there with the next path's sockets, and the
    /// shard has no free chunks until then.
    fn drop(&mut self) {
        if let Some(slot) = self.counters.kernel.get(self.shard) {
            for (closed, v) in self.counters.kernel_closed.iter().zip(slot.iter()) {
                closed.fetch_add(v.swap(0, Ordering::Relaxed), Ordering::Relaxed);
            }
        }
        if let Some(f) = self.counters.free_chunks.get(self.shard) {
            f.store(0, Ordering::Relaxed);
        }
    }
}

/// Kernel `XDP_STATISTICS` summed over sockets, in [`XdpCounters::kernel`]
/// order. A socket whose statistics cannot be read adds nothing.
fn sum_stats(stats: impl Iterator<Item = io::Result<XdpStatistics>>) -> [u64; 6] {
    let mut sum = [0u64; 6];
    for s in stats.flatten() {
        for (acc, v) in sum.iter_mut().zip([
            s.rx_dropped,
            s.rx_invalid_descs,
            s.tx_invalid_descs,
            s.rx_ring_full,
            s.rx_fill_ring_empty_descs,
            s.tx_ring_empty_descs,
        ]) {
            *acc += v;
        }
    }
    sum
}

/// Everything [`open_xdp_data_path`] set up.
pub struct XdpDataPath {
    /// One entry per shard; a shard with no queue gets a path with no sockets.
    pub paths: Vec<XdpPath>,
    /// The attached redirect program; dropping it detaches the program.
    pub filter: crate::bpf::XdpRedirectFilter,
    /// The netlink thread; dropping it stops the thread.
    pub monitor: XdpMonitor,
    /// The interface's index when it was opened: its name can change.
    pub ifindex: u32,
    /// Bind mode of the sockets: zero-copy only when every queue bound
    /// zero-copy, else copy ([`Self::zero_copy_queues`] names any that did).
    pub bound_mode: XskBindMode,
    /// The queues whose socket bound zero-copy. Neither empty nor every
    /// queue: the bind is mixed (a driver can refuse zero-copy per queue).
    pub zero_copy_queues: Vec<u32>,
    /// Frames one copy-mode TX kick sends (32, or a whole ring where the
    /// kernel takes `XDP_MAX_TX_SKB_BUDGET`).
    pub tx_budget: u32,
    /// RX queues on the interface (every one has a socket).
    pub queues: u32,
    /// Every socket was bound with `XDP_USE_SG`: frames may span
    /// descriptors (#542).
    pub multi_buffer: bool,
    /// The sockets were bound with `XDP_USE_NEED_WAKEUP`.
    pub need_wakeup: bool,
    /// Why zero-copy was refused, when it was tried and the sockets bound
    /// in copy mode (the first queue's error).
    pub zero_copy_refused: Option<String>,
    /// Counters shared by every shard.
    pub counters: Arc<XdpCounters>,
    /// UMEM chunks per socket and chunk size.
    pub cfg: XskQueueConfig,
}

/// The AF_XDP data path's netlink thread (next hops, link and address
/// changes); dropping this stops it.
pub struct XdpMonitor {
    _thread: NetMonitor,
}

/// Whether `sock` (an IPv6 socket) is `IPV6_V6ONLY`. An IPv4 socket, or one
/// the option cannot be read from, reads as `false`.
pub fn socket_is_v6only(sock: &std::net::UdpSocket) -> bool {
    use std::os::fd::AsRawFd;
    let mut v: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `sock` is a live socket; `v` and `len` are live stack values,
    // `len` holding `v`'s size.
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            std::ptr::addr_of_mut!(v).cast::<libc::c_void>(),
            &raw mut len,
        )
    };
    rc == 0 && v != 0
}

/// Bind one AF_XDP socket per RX queue of `ifname`, give queue `q` to shard
/// `q % shards`, start the netlink thread, then attach the redirect program
/// for `listen`.
///
/// Every queue gets a socket, so the NIC's RSS cannot steer a datagram to a
/// queue nobody reads; a queue missing from the map would still pass its
/// packets to the kernel stack (`XDP_PASS`), where the shards' kernel sockets
/// pick them up. `attach_flags` is an `XDP_FLAGS_*` mode (0: native, then
/// generic). `v6only` is the listening socket's `IPV6_V6ONLY` (see
/// [`socket_is_v6only`]): a `[::]` listener without it also takes IPv4.
///
/// The program takes only UDP to `listen`'s port, to an address the listener
/// takes, sent to the interface's MAC; everything else (transit traffic on a
/// router, other local addresses when bound to one, other MACs, VLAN-tagged
/// frames) goes to the kernel stack.
///
/// Steering: the NIC's RSS hash picks the queue, and with it the shard, by
/// the outer addresses and ports, so all of one peer's datagrams land on one
/// shard. The kernel socket path spreads a peer's data packets over the
/// shards by their counter (`steer_by_counter`); the AF_XDP path does not.
pub fn open_xdp_data_path(
    ifname: &str,
    shards: usize,
    mode: Option<&str>,
    attach_flags: u32,
    listen: SocketAddr,
    v6only: bool,
    cfg: XskQueueConfig,
) -> io::Result<XdpDataPath> {
    open_xdp_data_path_with(
        ifname,
        shards,
        mode,
        attach_flags,
        listen,
        v6only,
        cfg,
        &startup_retry(std::time::Instant::now()),
        &crate::signal::stop_requested,
    )
}

/// The busy retry for startup from `now`: [`super::BusyRetry::STARTUP`]
/// per queue, under one [`STARTUP_BIND_DEADLINE`] for all queues.
fn startup_retry(now: std::time::Instant) -> super::BusyRetry {
    super::BusyRetry {
        deadline: Some(now + STARTUP_BIND_DEADLINE),
        ..super::BusyRetry::STARTUP
    }
}

/// The deadline over all queues' binds at startup: past it, each remaining
/// queue gets one zero-copy and one copy try, with no retries (with 64
/// queues the per-queue retries alone could take about a minute). It counts
/// the time the binds themselves take, not only the retries: on a NIC that
/// resets at every zero-copy bind, many queues can use it up without any
/// being busy, so a queue still busy after that falls to copy mode (or
/// fails) sooner.
pub const STARTUP_BIND_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// [`open_xdp_data_path`], retrying a busy queue's bind as `retry` allows
/// and giving up when `stop()` turns true ([`super::retry_busy`]).
#[expect(
    clippy::too_many_arguments,
    reason = "open_xdp_data_path's settings plus the busy retry and its stop check"
)]
pub fn open_xdp_data_path_with(
    ifname: &str,
    shards: usize,
    mode: Option<&str>,
    attach_flags: u32,
    listen: SocketAddr,
    v6only: bool,
    cfg: XskQueueConfig,
    retry: &super::BusyRetry,
    stop: &dyn Fn() -> bool,
) -> io::Result<XdpDataPath> {
    let counters = Arc::new(XdpCounters::new(shards.max(1)));
    open_xdp_data_path_counting(
        ifname,
        shards,
        mode,
        attach_flags,
        listen,
        v6only,
        cfg,
        counters,
        retry,
        stop,
    )
}

/// [`open_xdp_data_path_with`] counting into `counters` (made for at least
/// `shards` shards): a data path opened again in another mode (#564)
/// carries on the counts of the one before.
#[expect(
    clippy::too_many_arguments,
    reason = "open_xdp_data_path_with's settings plus the counters"
)]
pub fn open_xdp_data_path_counting(
    ifname: &str,
    shards: usize,
    mode: Option<&str>,
    attach_flags: u32,
    listen: SocketAddr,
    v6only: bool,
    cfg: XskQueueConfig,
    counters: Arc<XdpCounters>,
    retry: &super::BusyRetry,
    stop: &dyn Fn() -> bool,
) -> io::Result<XdpDataPath> {
    let shards = shards.max(1);
    if !counters.covers(shards) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "counters for {} shards, not {shards}",
                counters.kernel.len()
            ),
        ));
    }
    let ifindex = nexthop::if_index(ifname)?;
    // Queues in use, from ethtool; a driver that reports no channels gets one
    // socket on queue 0, and the redirect passes the other queues' packets to
    // the kernel socket.
    let queues = nexthop::rx_queues_in_use(ifname)?.unwrap_or(1);
    let mut per_shard: Vec<Vec<XskQueue>> = (0..shards).map(|_| Vec::new()).collect();
    let mut queue_fds = Vec::with_capacity(queues as usize);
    // The smallest queue's: one kick sends at most that on every queue.
    let mut tx_budget: Option<u32> = None;
    let mut binds = BindSummary::default();
    let opts = BindOpts {
        sg: true,
        need_wakeup: true,
    };
    // The attach mode and the bind mode are separate choices: native (driver)
    // XDP works with copy-mode sockets on drivers without zero-copy (veth,
    // mainline ENA). Generic XDP takes copy mode only; anything else tries a
    // zero-copy bind first and falls back to copy.
    let generic = mode.is_some_and(|m| m.trim().eq_ignore_ascii_case("generic"));
    let bind_mode = if generic { Some("generic") } else { None };
    // Once zero-copy stayed busy on one queue, later queues try it once:
    // a memory provider on the NIC keeps it busy on every queue.
    let mut zero_copy_once = false;
    for q in 0..queues {
        let (xq, zero_copy_busy) =
            open_busy_tolerant(bind_mode, retry, stop, zero_copy_once, |m| {
                XskQueue::open(ifname, q, m, cfg, opts)
            })
            .map_err(|e| super::with_context(format!("queue {q}"), e))?;
        binds.add_mode(q, xq.mode());
        tx_budget = Some(tx_budget.map_or(xq.tx_budget, |t| t.min(xq.tx_budget)));
        if zero_copy_busy.is_some() {
            zero_copy_once = true;
        }
        let busy = zero_copy_busy.map(|e| format!("busy ({e}), so bound in copy mode"));
        binds.add(
            xq.multi_buffer(),
            xq.need_wakeup(),
            busy.as_deref().or(xq.sock.zero_copy_refused()),
        );
        queue_fds.push((q, xq.fd()));
        per_shard[shard_of(q, shards)].push(xq);
    }
    let with_queue = shards_with_queues(&per_shard);
    let mut started = NetMonitor::start(ifindex, Listen::new(listen, v6only), &with_queue)?;
    let filter = crate::bpf::XdpRedirectFilter::try_attach_filtered(
        ifname,
        &queue_fds,
        attach_flags,
        filter_spec(listen, started.map_fds, cfg, binds.multi_buffer),
    )?;
    let paths = per_shard
        .into_iter()
        .enumerate()
        .map(|(s, qs)| XdpPath::new(qs, listen, &mut started, Arc::clone(&counters), s))
        .collect();
    Ok(XdpDataPath {
        paths,
        filter,
        ifindex,
        monitor: XdpMonitor {
            _thread: started.monitor,
        },
        bound_mode: binds.bound_mode(),
        zero_copy_queues: binds.zero_copy_queues.clone(),
        tx_budget: tx_budget.unwrap_or(DEFAULT_TX_BUDGET),
        queues,
        multi_buffer: binds.multi_buffer,
        need_wakeup: binds.need_wakeup,
        zero_copy_refused: binds.zero_copy_refused,
        counters,
        cfg,
    })
}

/// The longest frame the redirect program hands the sockets: one chunk's
/// worth, or on multi-buffer sockets at least the longest frame a yip
/// datagram makes.
fn max_redirect_frame(cfg: XskQueueConfig, sg: bool) -> usize {
    if sg {
        cfg.max_rx_frame().max(chain::MAX_CHAIN_FRAME)
    } else {
        cfg.max_rx_frame()
    }
}

/// What every queue's bind came to: multi-buffer and need-wakeup only if
/// every socket has them (the redirect program and the startup line speak
/// for all queues), and the first queue's reason for refusing zero-copy.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BindSummary {
    multi_buffer: bool,
    need_wakeup: bool,
    zero_copy_refused: Option<String>,
    /// Queues seen, and those that bound zero-copy.
    queues: u32,
    zero_copy_queues: Vec<u32>,
}

impl Default for BindSummary {
    fn default() -> Self {
        Self {
            multi_buffer: true,
            need_wakeup: true,
            zero_copy_refused: None,
            queues: 0,
            zero_copy_queues: Vec::new(),
        }
    }
}

impl BindSummary {
    /// Queue `q` bound in `mode`.
    fn add_mode(&mut self, q: u32, mode: XskBindMode) {
        self.queues += 1;
        if mode == XskBindMode::ZeroCopy {
            self.zero_copy_queues.push(q);
        }
    }

    /// Zero-copy when every queue is, else copy (the last queue's mode
    /// would hide a mixed bind).
    fn bound_mode(&self) -> XskBindMode {
        if self.queues > 0 && self.zero_copy_queues.len() == self.queues as usize {
            XskBindMode::ZeroCopy
        } else {
            XskBindMode::Copy
        }
    }

    fn add(&mut self, multi_buffer: bool, need_wakeup: bool, zero_copy_refused: Option<&str>) {
        self.multi_buffer &= multi_buffer;
        self.need_wakeup &= need_wakeup;
        if self.zero_copy_refused.is_none() {
            self.zero_copy_refused = zero_copy_refused.map(str::to_string);
        }
    }
}

/// Open a queue with `open(mode)`, retrying while it is busy as `retry`
/// and `stop` allow ([`super::retry_busy`]): the kernel frees a closed
/// socket's queue asynchronously, so right after a restart the old
/// daemon's may still be held. If a bind that tries zero-copy first (`mode`
/// `None`) stays busy, open it in copy mode (`"generic"`) instead and return
/// the busy error alongside: kernels 6.12 and later keep refusing zero-copy
/// with `EBUSY` while another user holds a memory provider on the NIC,
/// where copy mode binds. `zero_copy_once`: try zero-copy only once (an
/// earlier queue already found it busy). Both phases share `retry`'s
/// deadline.
fn open_busy_tolerant<T>(
    mode: Option<&str>,
    retry: &super::BusyRetry,
    stop: &dyn Fn() -> bool,
    zero_copy_once: bool,
    mut open: impl FnMut(Option<&str>) -> io::Result<T>,
) -> io::Result<(T, Option<io::Error>)> {
    let first = if zero_copy_once && mode.is_none() {
        retry.once()
    } else {
        *retry
    };
    match super::retry_busy(&first, stop, || open(mode)) {
        Err(e) if mode.is_none() && super::is_busy(&e) => {
            let q = super::retry_busy(retry, stop, || open(Some("generic")))?;
            Ok((q, Some(e)))
        }
        r => r.map(|q| (q, None)),
    }
}

/// The shard that reads RX queue `q`.
fn shard_of(q: u32, shards: usize) -> usize {
    q as usize % shards
}

/// The redirect program's settings: frames to `listen`'s port up to the
/// longest the sockets take, filtered by the netlink thread's maps
/// (`map_fds`: MAC, local IPv4, local IPv6). The XSK map is the program's
/// own (`-1`).
///
/// The program is always the multi-buffer-aware one, so native XDP attaches
/// at any MTU (#542); it counts a frame's every fragment. A frame longer than
/// a chunk takes is redirected only to multi-buffer sockets (`sg`), and only
/// up to the longest frame a yip datagram makes
/// ([`chain::MAX_CHAIN_FRAME`]): a socket without `XDP_USE_SG` would drop it,
/// so it goes to the kernel stack instead, as does any fragmented buffer
/// for such sockets (`linear_only`), however short.
fn filter_spec(
    listen: SocketAddr,
    map_fds: (RawFd, Option<RawFd>, Option<RawFd>),
    cfg: XskQueueConfig,
    sg: bool,
) -> crate::bpf::XdpFilterSpec {
    let (mac_map_fd, local_v4_fd, local_v6_fd) = map_fds;
    crate::bpf::XdpFilterSpec {
        listen_port: listen.port(),
        xsk_map_fd: -1,
        mac_map_fd,
        local_v4_fd,
        local_v6_fd,
        max_frame: u32::try_from(max_redirect_frame(cfg, sg)).unwrap_or(u32::MAX),
        frags: true,
        linear_only: !sg,
    }
}

#[cfg(test)]
mod tests {
    //! The kernel is played by the tests: the rings live in a memfd mapped
    //! through the same [`map_rings_at`] as a socket's, the UMEM is a real
    //! anonymous mapping, and the socket fd is a Unix datagram socketpair (a
    //! TX kick is a zero-length datagram the peer counts), `-1` (a hard
    //! error), or a pair whose peer queue is full (`EAGAIN`).
    use super::*;
    use std::net::UdpSocket;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::mpsc::{self, Sender};

    use crate::af_xdp::ring::MappedRegion;

    /// Ring layout inside each mapping, as the kernel lays it out: the
    /// producer, consumer and flags words, then the descriptors.
    const OFF: libc::xdp_ring_offset = libc::xdp_ring_offset {
        producer: 0,
        consumer: 64,
        flags: 128,
        desc: 192,
    };
    const PAGE: usize = 4096;
    const OUR_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xaa];
    const PEER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 0xbb];
    const LOCAL: &str = "10.0.0.1";
    const PORT: u16 = 4500;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn offsets() -> libc::xdp_mmap_offsets {
        libc::xdp_mmap_offsets {
            rx: OFF,
            tx: OFF,
            fr: OFF,
            cr: OFF,
        }
    }

    /// Bytes between the four ring regions in the memfd.
    fn span(size: u32) -> usize {
        (OFF.desc as usize + size as usize * 16).next_multiple_of(PAGE)
    }

    /// A memfd standing in for the socket's mmap space, every ring index
    /// starting at `start`.
    fn ring_memfd(size: u32, start: u32) -> OwnedFd {
        // SAFETY: plain memfd_create with a NUL-terminated name; checked.
        let fd = unsafe { libc::memfd_create(c"yip-test-rings".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0, "memfd_create: {}", io::Error::last_os_error());
        // SAFETY: `fd` was just returned to us and is owned by nobody else.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let sp = span(size);
        // SAFETY: `fd` is a live memfd.
        let rc = unsafe { libc::ftruncate(fd.as_raw_fd(), (4 * sp) as libc::off_t) };
        assert_eq!(rc, 0);
        for r in 0..4 {
            for word in [OFF.producer, OFF.consumer] {
                let at = (r * sp) as u64 + word;
                // SAFETY: a live 4-byte stack value written inside the file.
                let n = unsafe {
                    libc::pwrite(
                        fd.as_raw_fd(),
                        std::ptr::addr_of!(start).cast(),
                        4,
                        at as libc::off_t,
                    )
                };
                assert_eq!(n, 4);
            }
        }
        fd
    }

    /// The kernel's side of one ring.
    struct KRing<T> {
        prod: *const AtomicU32,
        cons: *const AtomicU32,
        flags: *const AtomicU32,
        descs: *mut T,
        size: u32,
    }

    use std::sync::atomic::AtomicU32;

    impl<T: Copy> KRing<T> {
        fn on(map: &MappedRegion, size: u32) -> Self {
            Self {
                prod: map.at(OFF.producer),
                cons: map.at(OFF.consumer),
                flags: map.at(OFF.flags),
                descs: map.at(OFF.desc),
                size,
            }
        }

        /// The kernel sets or clears the ring's flags word.
        fn set_flags(&self, f: u32) {
            // SAFETY: an aligned u32 inside the live ring mapping.
            unsafe { &*self.flags }.store(f, Ordering::Release);
        }

        fn idx(&self) -> (&AtomicU32, &AtomicU32) {
            // SAFETY: both point into a live mapping owned by the queue the
            // test keeps alive alongside this ring; aligned u32 words.
            let prod = unsafe { &*self.prod };
            // SAFETY: as for `prod`.
            let cons = unsafe { &*self.cons };
            (prod, cons)
        }

        fn slot(&self, i: u32) -> *mut T {
            // SAFETY: masked index, inside the `size`-entry array.
            unsafe { self.descs.add((i & (self.size - 1)) as usize) }
        }

        /// The entry `i` places past the consumer index (not consumed).
        fn slot_at(&self, i: u32) -> T {
            let (_, c) = self.idx();
            // SAFETY: masked index inside the live mapping; the test reads
            // an entry the queue published and nobody else writes.
            unsafe { self.slot(c.load(Ordering::Acquire).wrapping_add(i)).read() }
        }

        /// Entries on the ring.
        fn len(&self) -> u32 {
            let (p, c) = self.idx();
            p.load(Ordering::Acquire)
                .wrapping_sub(c.load(Ordering::Acquire))
        }

        /// Kernel produces (RX, completion).
        fn produce(&self, items: &[T]) -> usize {
            let (p, c) = self.idx();
            let prod = p.load(Ordering::Relaxed);
            let free = self.size - prod.wrapping_sub(c.load(Ordering::Acquire));
            let n = free.min(items.len() as u32);
            for i in 0..n {
                // SAFETY: a free slot, ours until the producer store below.
                unsafe { self.slot(prod.wrapping_add(i)).write(items[i as usize]) }
            }
            p.store(prod.wrapping_add(n), Ordering::Release);
            n as usize
        }

        /// Kernel consumes (fill, TX).
        fn consume(&self, max: usize) -> Vec<T> {
            let (p, c) = self.idx();
            let cons = c.load(Ordering::Relaxed);
            let n = p.load(Ordering::Acquire).wrapping_sub(cons).min(max as u32);
            // SAFETY: published slots, ours until the consumer store below.
            let out = (0..n)
                .map(|i| unsafe { self.slot(cons.wrapping_add(i)).read() })
                .collect();
            c.store(cons.wrapping_add(n), Ordering::Release);
            out
        }
    }

    struct Kernel {
        rx: KRing<libc::xdp_desc>,
        tx: KRing<libc::xdp_desc>,
        fill: KRing<u64>,
        comp: KRing<u64>,
    }

    fn cfg(ring_size: u32, chunk_size: usize) -> XskQueueConfig {
        XskQueueConfig {
            ring_size,
            chunk_size,
        }
    }

    /// A queue over a memfd and a real UMEM, its socket fd `fd` (owned by
    /// the queue from here on).
    fn queue(c: XskQueueConfig, queue_id: u32, fd: RawFd, start: u32) -> (XskQueue, Kernel) {
        let mem = ring_memfd(c.ring_size, start);
        let sp = span(c.ring_size) as u64;
        let m = map_rings_at(
            mem.as_raw_fd(),
            c.ring_size,
            &offsets(),
            [0, sp, 2 * sp, 3 * sp],
        )
        .unwrap();
        let mut sock = XskSocket::fallback();
        sock.fd = fd;
        sock.mode = XskBindMode::Copy;
        let umem = XskQueue::umem_for(c).unwrap();
        let q = XskQueue::from_parts(m, sock, umem, c, 64, queue_id).unwrap();
        let k = Kernel {
            rx: KRing::on(&q._maps[0], c.ring_size),
            tx: KRing::on(&q._maps[1], c.ring_size),
            fill: KRing::on(&q._maps[2], c.ring_size),
            comp: KRing::on(&q._maps[3], c.ring_size),
        };
        (q, k)
    }

    /// A Unix datagram socketpair: (the queue's end, the peer counting kicks).
    fn kick_pair() -> (RawFd, OwnedFd) {
        let mut fds = [0; 2];
        // SAFETY: `fds` is a live 2-int array; checked.
        let rc = unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
                0,
                fds.as_mut_ptr(),
            )
        };
        assert_eq!(rc, 0);
        // SAFETY: just created, owned by nobody else.
        (fds[0], unsafe { OwnedFd::from_raw_fd(fds[1]) })
    }

    /// TX kicks the peer has seen since the last call.
    fn kicks(peer: &OwnedFd) -> usize {
        let mut n = 0;
        let mut b = [0u8; 1];
        // SAFETY: a live 1-byte buffer.
        while unsafe {
            libc::recv(
                peer.as_raw_fd(),
                b.as_mut_ptr().cast(),
                1,
                libc::MSG_DONTWAIT,
            )
        } >= 0
        {
            n += 1;
        }
        n
    }

    struct Rig {
        path: XdpPath,
        k: Vec<Kernel>,
        peers: Vec<Option<OwnedFd>>,
        hops: Sender<HopMsg>,
    }

    /// A shard path over queues whose socket fds are `fds` (`None`: a fresh
    /// kick pair), listening on `listen` and taking `local`.
    fn rig_fds(
        listen: &str,
        local: &[&str],
        c: XskQueueConfig,
        fds: &[Option<RawFd>],
        shard: usize,
    ) -> Rig {
        let mut queues = Vec::new();
        let mut k = Vec::new();
        let mut peers = Vec::new();
        for (i, fd) in fds.iter().enumerate() {
            let (fd, peer) = match fd {
                Some(fd) => (*fd, None),
                None => {
                    let (a, b) = kick_pair();
                    (a, Some(b))
                }
            };
            let (q, kq) = queue(c, 3 + 2 * i as u32, fd, u32::MAX - 5);
            queues.push(q);
            k.push(kq);
            peers.push(peer);
        }
        let (hops, updates) = mpsc::channel();
        let net = NetView {
            shared: None,
            updates,
            link: LinkSnap {
                mac: OUR_MAC,
                mtu: 1500,
            },
            local: Arc::new(local.iter().map(|a| ip(a)).collect()),
        };
        let mut path = XdpPath::with_net(
            queues,
            sa(listen),
            net,
            Arc::new(XdpCounters::new(2)),
            shard,
        );
        path.ip_id = 100;
        Rig {
            path,
            k,
            peers,
            hops,
        }
    }

    fn rig(nq: usize, c: XskQueueConfig) -> Rig {
        rig_fds("10.0.0.1:4500", &[LOCAL], c, &vec![None; nq], 0)
    }

    fn hop(src: &str, mac: [u8; 6]) -> Hop {
        Hop {
            mac,
            src: ip(src),
            via: None,
            confirmed: true,
            mtu: None,
        }
    }

    impl Rig {
        fn set(&self, dst: &str, hop: Result<Hop, String>, nudge: bool) {
            self.hops
                .send(HopMsg::Set {
                    dst: ip(dst),
                    hop,
                    nudge,
                })
                .unwrap();
        }

        fn kicks(&self, q: usize) -> usize {
            kicks(self.peers[q].as_ref().unwrap())
        }

        fn c(&self) -> &XdpCounters {
            &self.path.counters
        }

        /// Put frames on queue `q`'s RX ring in chunks taken from its fill
        /// ring, each at `XSK_FRAME_HEADROOM` or at the given offset.
        /// Returns the chunks used.
        fn rx(&mut self, q: usize, frames: &[(Option<usize>, Vec<u8>)]) -> Vec<u64> {
            let chunks = self.k[q].fill.consume(frames.len());
            assert_eq!(chunks.len(), frames.len());
            let mut descs = Vec::new();
            for (&chunk, (at, f)) in chunks.iter().zip(frames) {
                let addr = chunk + at.unwrap_or(XSK_FRAME_HEADROOM) as u64;
                self.path.queues[q]
                    .umem
                    .chunk_slice_mut(addr, f.len())
                    .copy_from_slice(f);
                descs.push(libc::xdp_desc {
                    addr,
                    len: f.len() as u32,
                    options: 0,
                });
            }
            assert_eq!(self.k[q].rx.produce(&descs), descs.len());
            chunks
        }

        fn recv(&mut self, cap: usize) -> Vec<(Vec<u8>, SocketAddr)> {
            let mut bufs = vec![[0u8; MAX_WIRE_DATAGRAM]; cap];
            let mut out = vec![
                ReceivedDatagram {
                    len: 0,
                    src: sa("0.0.0.0:0"),
                };
                cap
            ];
            let n = self.path.recv_into(&mut bufs, &mut out);
            (0..n)
                .map(|i| (bufs[i][..out[i].len].to_vec(), out[i].src))
                .collect()
        }

        /// Frames the kernel takes off queue `q`'s TX ring: (descriptor,
        /// parsed source, destination, payload, IPv4 id, MACs).
        fn tx(&mut self, q: usize) -> Vec<TxFrame> {
            let descs = self.k[q].tx.consume(1024);
            descs
                .into_iter()
                .map(|d| {
                    let f = self.path.queues[q].umem.chunk_slice(d.addr, d.len as usize);
                    let u = frame::parse_udp_frame(f).unwrap();
                    TxFrame {
                        addr: d.addr,
                        len: d.len,
                        src: u.src,
                        dst: u.dst,
                        payload: u.payload.to_vec(),
                        ip_id: u16::from_be_bytes([f[18], f[19]]),
                        dst_mac: f[0..6].try_into().unwrap(),
                        src_mac: f[6..12].try_into().unwrap(),
                    }
                })
                .collect()
        }

        fn send(&mut self, dgs: &[(SocketAddr, Vec<u8>)], fallback_fd: RawFd) -> io::Result<()> {
            let mut gso = GsoScratch::new();
            gso.enabled = false;
            self.send_gso(dgs, fallback_fd, &mut gso)
        }

        fn send_gso(
            &mut self,
            dgs: &[(SocketAddr, Vec<u8>)],
            fallback_fd: RawFd,
            gso: &mut GsoScratch,
        ) -> io::Result<()> {
            let mut tx: Vec<EgressDatagram> = dgs
                .iter()
                .map(|(dst, b)| EgressDatagram {
                    fate: 0,
                    dst: *dst,
                    bytes: b.clone(),
                    df_clear: false,
                })
                .collect();
            let r = self.path.send(&mut tx, fallback_fd, gso);
            assert!(tx.is_empty());
            r
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    struct TxFrame {
        addr: u64,
        len: u32,
        src: SocketAddr,
        dst: SocketAddr,
        payload: Vec<u8>,
        ip_id: u16,
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
    }

    fn ld(a: &AtomicU64) -> u64 {
        a.load(Ordering::Relaxed)
    }

    /// An Ethernet frame carrying a UDP datagram from `src` to `dst`.
    fn udp_frame(src: &str, dst: &str, payload: &[u8]) -> Vec<u8> {
        let (src, dst) = (sa(src), sa(dst));
        let mut buf = vec![0u8; frame::frame_overhead(dst.is_ipv6()) + payload.len()];
        let addrs = FrameAddrs {
            dst_mac: OUR_MAC,
            src_mac: PEER_MAC,
            src,
            dst,
        };
        let n = frame::build_udp_frame(&mut buf, &addrs, payload, 7).unwrap();
        assert_eq!(n, buf.len());
        buf
    }

    /// A non-blocking UDP socket on `addr`, standing in for a far end the
    /// kernel socket sends to.
    fn udp(addr: &str) -> UdpSocket {
        let s = UdpSocket::bind(addr).unwrap();
        s.set_nonblocking(true).unwrap();
        s
    }

    /// Lengths of the `n` datagrams `s` receives, waiting up to a second
    /// for each (loopback delivery may be deferred on a loaded host), then
    /// checking nothing more arrived.
    fn got_n(s: &UdpSocket, n: usize) -> Vec<usize> {
        let mut b = vec![0u8; 65536];
        s.set_nonblocking(false).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        let mut v: Vec<usize> = (0..n).map_while(|_| s.recv(&mut b).ok()).collect();
        s.set_nonblocking(true).unwrap();
        while let Ok(len) = s.recv(&mut b) {
            v.push(len);
        }
        v
    }

    fn fill(n: usize, b: u8) -> Vec<u8> {
        vec![b; n]
    }

    // ---- configuration and setup ----

    #[test]
    fn max_rx_frame_leaves_the_kernel_headroom() {
        assert_eq!(XskQueueConfig::default().max_rx_frame(), 4096 - 256);
        assert_eq!(cfg(64, 2048).max_rx_frame(), 1792);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn tx_budget_stays_at_the_default_when_the_option_is_refused() {
        let (fd, _peer) = kick_pair();
        assert_eq!(raise_tx_budget(fd, 2048), DEFAULT_TX_BUDGET);
        assert_eq!(raise_tx_budget(-1, 2048), 32);
        // SAFETY: `fd` is ours and not used again.
        unsafe { libc::close(fd) };
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn mmap_offsets_reports_a_socket_that_is_not_af_xdp() {
        let (fd, _peer) = kick_pair();
        let e = mmap_offsets(fd).unwrap_err();
        assert!(e.to_string().contains("XDP_MMAP_OFFSETS"), "{e}");
        // SAFETY: `fd` is ours and not used again.
        unsafe { libc::close(fd) };
    }

    #[test]
    fn offsets_from_a_kernel_without_ring_flags_are_refused() {
        let full = std::mem::size_of::<libc::xdp_mmap_offsets>() as libc::socklen_t;
        assert!(check_offsets_len(full).is_ok());
        let e = check_offsets_len(full - 32).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
        assert!(check_offsets_len(full + 8).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn ring_offsets_outside_the_mapping_are_refused() {
        let mem = ring_memfd(8, 0);
        let sp = span(8) as u64;
        let pg = [0, sp, 2 * sp, 3 * sp];
        assert!(map_rings_at(mem.as_raw_fd(), 8, &offsets(), pg).is_ok());
        let mut bad = offsets();
        bad.tx.consumer = 4096;
        let e = map_rings_at(mem.as_raw_fd(), 8, &bad, pg).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("TX ring offsets"), "{e}");
        let mut bad = offsets();
        bad.cr.desc = u64::MAX;
        let e = map_rings_at(mem.as_raw_fd(), 8, &bad, pg).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn umem_holds_two_chunks_per_ring_entry_and_sizes_must_be_powers_of_two() {
        let u = XskQueue::umem_for(cfg(8, 2048)).unwrap();
        assert_eq!(u.size(), 8 * 2 * 2048);
        assert_eq!(u.chunk_size(), 2048);
        for bad in [cfg(6, 2048), cfg(8, 3000), cfg(6, 3000)] {
            let e = XskQueue::umem_for(bad).err().unwrap();
            assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
        }
        // `open` checks before it looks for the interface.
        let e = XskQueue::open("yip-none0", 0, None, cfg(6, 4096), BindOpts::default())
            .err()
            .unwrap();
        assert_eq!(e.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_new_queue_gives_the_rx_half_to_the_fill_ring() {
        let (fd, _peer) = kick_pair();
        let (q, k) = queue(cfg(8, 2048), 6, fd, u32::MAX - 3);
        assert_eq!(q.fd(), fd);
        assert_eq!(q.queue_id(), 6);
        assert_eq!(q.mode(), XskBindMode::Copy);
        assert_eq!(q.tx_budget, 64);
        assert_eq!(q.chunk_mask, !2047u64);
        let want: Vec<u64> = (0..8).map(|i| i * 2048).collect();
        assert_eq!(k.fill.consume(64), want);
        // The TX half, lowest chunk first.
        let tx: Vec<u64> = q.tx_free.iter().rev().copied().collect();
        assert_eq!(tx, (8..16).map(|i| i * 2048).collect::<Vec<u64>>());
        assert_eq!(q.tx_payload.len(), 16);
        assert!(q.fill_pending.is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn statistics_of_a_socket_that_is_not_af_xdp_fail() {
        let (fd, _peer) = kick_pair();
        let (q, _k) = queue(cfg(8, 2048), 0, fd, 0);
        assert!(q.statistics().is_err());
        let (q, _k) = queue(cfg(8, 2048), 0, -1, 0);
        assert_eq!(q.statistics().unwrap(), XdpStatistics::default());
    }

    // ---- receive ----

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn received_frames_are_delivered_and_their_chunks_refilled() {
        let mut r = rig(1, cfg(16, 4096));
        let to = "10.0.0.1:4500";
        let edge = udp_frame("198.51.100.9:7", to, b"edge!!");
        let chunks = r.rx(
            0,
            &[
                (None, udp_frame("198.51.100.7:5555", to, b"hello")),
                (None, udp_frame("198.51.100.8:6", to, &fill(2048, 0x22))),
                (
                    None,
                    udp_frame("198.51.100.7:5555", "10.0.0.1:4501", b"port"),
                ),
                (
                    None,
                    udp_frame("198.51.100.7:5555", "10.0.0.9:4500", b"far"),
                ),
                // Ends exactly at the end of its chunk.
                (Some(4096 - edge.len()), edge),
            ],
        );
        assert!(r.path.rx_ready());
        let got = r.recv(8);
        assert!(!r.path.rx_ready());
        assert_eq!(
            got,
            vec![
                (b"hello".to_vec(), sa("198.51.100.7:5555")),
                (fill(2048, 0x22), sa("198.51.100.8:6")),
                (b"edge!!".to_vec(), sa("198.51.100.9:7")),
            ]
        );
        assert_eq!(ld(&r.c().rx_packets), 3);
        assert_eq!(ld(&r.c().rx_bytes), 5 + 2048 + 6);
        assert_eq!(ld(&r.c().rx_malformed), 1);
        assert_eq!(ld(&r.c().rx_not_local), 1);
        // Every chunk went back, at its start, whatever became of its frame.
        let fill_now = r.k[0].fill.consume(64);
        assert_eq!(&fill_now[fill_now.len() - 5..], &chunks[..]);
        assert_eq!(chunks[1], chunks[0] + 4096);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn rx_takes_no_more_descriptors_than_the_kernel_holds_chunks() {
        let mut r = rig(1, cfg(8, 2048));
        let to = "10.0.0.1:4500";
        let frames: Vec<_> = (0..8u8)
            .map(|i| (None, udp_frame("198.51.100.7:1", to, &[i])))
            .collect();
        let len = frames[0].1.len() as u32;
        let chunks = r.rx(0, &frames);
        assert_eq!(r.recv(16).len(), 8);
        // All 8 chunks are back on the fill ring. A buggy kernel now hands
        // over descriptors for chunks it never took from there.
        let bogus = |n: usize| -> Vec<libc::xdp_desc> {
            chunks[..n]
                .iter()
                .map(|&c| libc::xdp_desc {
                    addr: c + XSK_FRAME_HEADROOM as u64,
                    len,
                    options: 0,
                })
                .collect()
        };
        // The 8 chunks are not in `fill_pending`, so 8 are taken; the fill
        // ring is full, so all 8 stay pending.
        assert_eq!(r.k[0].rx.produce(&bogus(8)), 8);
        assert_eq!(r.recv(16).len(), 8);
        // Pending and still on the fill ring: counted once (#564), so the
        // free gauge stays within the 8 RX and 8 TX chunks.
        assert_eq!(r.path.free_chunks(), 16);
        // Every chunk is now ours: nothing is taken.
        assert_eq!(r.k[0].rx.produce(&bogus(3)), 3);
        assert!(r.recv(16).is_empty());
        assert_eq!(r.k[0].rx.len(), 3);
        // The kernel takes 5 fill entries; the next call returns 5 chunks to
        // the fill ring (after its receive pass, which still takes nothing).
        assert_eq!(r.k[0].fill.consume(5).len(), 5);
        assert!(r.recv(16).is_empty());
        assert_eq!(r.k[0].rx.len(), 3);
        // 5 chunks are with the kernel: of 7 descriptors, 5 are taken.
        assert_eq!(r.k[0].rx.produce(&bogus(4)), 4);
        assert_eq!(r.recv(16).len(), 5);
        assert_eq!(r.k[0].rx.len(), 2);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn frames_that_do_not_fit_their_chunk_or_a_buffer_are_malformed() {
        let mut r = rig(1, cfg(16, 4096));
        let to = "10.0.0.1:4500";
        let size = r.path.queues[0].umem.size() as u64;
        let chunks = r.rx(
            0,
            &[
                (None, udp_frame("198.51.100.7:1", to, &fill(2049, 1))),
                (None, vec![0u8; 60]),
                (None, udp_frame("198.51.100.7:1", "10.0.0.2:4500", b"x")),
                (None, udp_frame("198.51.100.7:1", "10.0.0.3:4500", b"y")),
            ],
        );
        // A frame running past the end of its chunk, and one past the UMEM.
        let straddle = libc::xdp_desc {
            addr: chunks[0] + 4096 - 50,
            len: 100,
            options: 0,
        };
        let outside = libc::xdp_desc {
            addr: size + 256,
            len: 60,
            options: 0,
        };
        assert_eq!(r.k[0].rx.produce(&[straddle, outside]), 2);
        assert!(r.recv(8).is_empty());
        assert_eq!(ld(&r.c().rx_packets), 0);
        assert_eq!(ld(&r.c().rx_bytes), 0);
        assert_eq!(ld(&r.c().rx_malformed), 4);
        assert_eq!(ld(&r.c().rx_not_local), 2);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn an_ipv6_listener_sees_ipv4_senders_as_mapped() {
        let mut r = rig_fds(
            "[::]:4500",
            &[LOCAL, "2001:db8::1"],
            cfg(16, 2048),
            &[None],
            0,
        );
        r.rx(
            0,
            &[
                (None, udp_frame("198.51.100.7:5555", "10.0.0.1:4500", b"v4")),
                (
                    None,
                    udp_frame("[2001:db8::7]:6000", "[2001:db8::1]:4500", b"v6"),
                ),
            ],
        );
        assert_eq!(
            r.recv(4),
            vec![
                (b"v4".to_vec(), sa("[::ffff:198.51.100.7]:5555")),
                (b"v6".to_vec(), sa("[2001:db8::7]:6000")),
            ]
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn receive_stops_at_the_buffers_and_takes_turns_between_queues() {
        let mut r = rig(2, cfg(128, 2048));
        let to = "10.0.0.1:4500";
        let f0: Vec<_> = (0..100u16)
            .map(|i| (None, udp_frame("198.51.100.1:1", to, &i.to_be_bytes())))
            .collect();
        let f1: Vec<_> = (0..3u16)
            .map(|i| {
                (
                    None,
                    udp_frame("198.51.100.2:2", to, &(1000 + i).to_be_bytes()),
                )
            })
            .collect();
        r.rx(0, &f0);
        r.rx(1, &f1);
        let ids = |v: Vec<(Vec<u8>, SocketAddr)>| -> Vec<u16> {
            v.iter()
                .map(|(b, _)| u16::from_be_bytes([b[0], b[1]]))
                .collect()
        };
        // More than one 64-descriptor batch, cut at the 80 buffers.
        assert_eq!(ids(r.recv(80)), (0..80).collect::<Vec<u16>>());
        // The next call starts with the second queue.
        let want: Vec<u16> = (1000..1003).chain(80..100).collect();
        assert_eq!(ids(r.recv(80)), want);
        assert_eq!(ld(&r.c().rx_packets), 103);
        assert!(r.recv(80).is_empty());
    }

    // ---- transmit ----

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn datagrams_with_a_next_hop_go_on_the_tx_ring_the_rest_to_the_kernel() {
        let mut r = rig(1, cfg(8, 2048));
        let near = udp("127.0.0.1:0");
        let far = udp("127.0.0.2:0");
        let fb = udp("127.0.0.1:0");
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        let (n, f) = (near.local_addr().unwrap(), far.local_addr().unwrap());
        let mut gso = GsoScratch::new();
        gso.enabled = false;
        r.send_gso(
            &[
                (n, fill(1472, 0x11)), // a 1500-byte IP packet: fits
                (n, fill(1473, 0x12)), // one byte over the MTU
                (f, fill(10, 0x13)),   // no next hop yet
                (n, fill(10, 0x14)),
            ],
            fb.as_raw_fd(),
            &mut gso,
        )
        .unwrap();
        assert_eq!(got_n(&near, 1), vec![1473]);
        assert_eq!(got_n(&far, 1), vec![10]);
        assert_eq!(gso.recycle.len(), 4);
        assert!(gso.recycle.iter().all(|d| d.bytes.is_empty()));
        // Kicked the most a send may, the kernel having taken nothing.
        assert_eq!(r.kicks(0), MAX_KICKS_PER_SEND);
        assert!(r.path.tx_pending());
        assert_eq!(r.k[0].tx.len(), 2);
        let tx = r.tx(0);
        assert!(!r.path.tx_pending());
        let src = sa("10.0.0.1:4500");
        assert_eq!(
            tx,
            vec![
                TxFrame {
                    addr: 8 * 2048,
                    len: 1514,
                    src,
                    dst: n,
                    payload: fill(1472, 0x11),
                    ip_id: 101,
                    dst_mac: PEER_MAC,
                    src_mac: OUR_MAC,
                },
                TxFrame {
                    addr: 9 * 2048,
                    len: 52,
                    src,
                    dst: n,
                    payload: fill(10, 0x14),
                    ip_id: 102,
                    dst_mac: PEER_MAC,
                    src_mac: OUR_MAC,
                },
            ]
        );
        let c = r.c();
        assert_eq!(ld(&c.tx_kernel), 2);
        assert_eq!(ld(&c.tx_ring_full), 0);
        assert_eq!(ld(&c.tx_build_errors), 0);
        assert_eq!(ld(&c.tx_errors), 0);
        // Counted once the kernel completes them.
        assert_eq!(ld(&c.tx_packets), 0);
        assert_eq!(r.k[0].comp.produce(&[8 * 2048, 9 * 2048]), 2);
        r.path.service();
        assert_eq!(r.kicks(0), 0);
        assert_eq!(ld(&r.c().tx_packets), 2);
        assert_eq!(ld(&r.c().tx_bytes), 1482);
        // The completed chunks are reused, last returned first.
        r.send(&[(n, fill(3, 1))], -1).unwrap();
        assert_eq!(r.tx(0)[0].addr, 9 * 2048);
        assert_eq!(ld(&r.c().tx_packets), 2);
    }

    #[test]
    fn only_copy_mode_ebusy_drops_a_frame() {
        let e = |n| io::Error::from_raw_os_error(n);
        assert!(kick_dropped_frame(&e(libc::EBUSY), false));
        assert!(!kick_dropped_frame(&e(libc::EBUSY), true), "zero copy");
        for n in [libc::EAGAIN, libc::ENOBUFS, libc::EINTR] {
            assert!(!kick_dropped_frame(&e(n), false), "errno {n}");
        }
    }

    /// A rig with one copy-mode queue holding two frames (20 and 30 bytes)
    /// on its TX ring, which the fake kernel has not consumed, and their
    /// chunk addresses.
    fn two_frames_on_the_ring() -> (Rig, u64, u64) {
        let mut r = rig(1, cfg(8, 2048));
        assert!(!r.path.queues[0].zero_copy);
        let n = sa("127.0.0.1:9");
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(20, 1)), (n, fill(30, 2))], -1).unwrap();
        let (a1, a2) = (r.k[0].tx.slot_at(0).addr, r.k[0].tx.slot_at(1).addr);
        (r, a1, a2)
    }

    fn ebusy() -> io::Error {
        io::Error::from_raw_os_error(libc::EBUSY)
    }

    /// A link without carrier, as kernels 5.15 to 6.16 (and 6.17 when
    /// nothing was sent) handle it: the kernel takes each frame, the device
    /// refuses it, the kernel completes it and answers `EBUSY`, and the TX
    /// consumer index is not published. Every refused kick is one failed
    /// send (`send_error`), and neither frame counts in `tx_packets` or
    /// `tx_bytes`.
    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_frame_the_device_dropped_is_not_counted_as_sent() {
        let (mut r, a1, a2) = two_frames_on_the_ring();
        let dropped = crate::send_error::dropped(DropReason::Refused);
        for a in [a1, a2] {
            assert_eq!(r.k[0].comp.produce(&[a]), 1);
            r.path.queues[0].note_kick(&ebusy());
            assert_eq!(r.path.queues[0].tx_dropped, vec![a]);
            assert_eq!(r.k[0].tx.len(), 2, "the consumer index never moved");
            r.path.service();
            assert!(r.path.queues[0].tx_dropped.is_empty());
        }
        assert!(crate::send_error::dropped(DropReason::Refused) >= dropped + 2);
        assert_eq!(ld(&r.c().tx_packets), 0);
        assert_eq!(ld(&r.c().tx_bytes), 0);
        assert_eq!(ld(&r.c().tx_errors), 0);
        assert!(!r.path.queues[0].stalled(), "retryable: no stall");
        assert_eq!(r.path.queues[0].tx_drop_unmatched, 0);
    }

    /// 6.17 and later, the kick sending the first frame and the device
    /// refusing the second: the refused one completes before the kick
    /// returns, the sent one later. Exactly the refused one is left out.
    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn the_refused_frame_is_the_newest_completion() {
        let (mut r, a1, a2) = two_frames_on_the_ring();
        assert_eq!(r.tx(0).len(), 2, "6.17 publishes after a sent frame");
        r.k[0].comp.produce(&[a2]);
        r.path.queues[0].note_kick(&ebusy());
        assert_eq!(r.path.queues[0].tx_dropped, vec![a2]);
        r.k[0].comp.produce(&[a1]);
        r.path.service();
        assert_eq!(ld(&r.c().tx_packets), 1);
        assert_eq!(ld(&r.c().tx_bytes), 20, "the frame sent");
    }

    /// Before 6.17 the kernel wrote a frame's completion address when it
    /// took the frame, so with the first frame still in flight the refused
    /// second one publishes the first one's address. One frame is still
    /// left out of `tx_packets`; the bytes left out are the first one's
    /// (as documented on `note_kick`).
    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn before_6_17_one_frame_is_left_out_and_its_bytes_may_be_another_s() {
        let (mut r, a1, a2) = two_frames_on_the_ring();
        r.k[0].comp.produce(&[a1]);
        r.path.queues[0].note_kick(&ebusy());
        r.k[0].comp.produce(&[a2]);
        r.path.service();
        assert_eq!(ld(&r.c().tx_packets), 1);
        assert_eq!(ld(&r.c().tx_bytes), 30);
    }

    /// The list of dropped frames holds at most `tx_pool` (the most chunks
    /// that can be in flight): a drop past that is counted unmatched, and
    /// the next completion stands in for it.
    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn the_dropped_frames_list_is_capped_at_the_tx_pool() {
        let (mut r, a1, _) = two_frames_on_the_ring();
        let q = &mut r.path.queues[0];
        // Full, of addresses that are not on the ring.
        let pool = q.tx_pool;
        q.tx_dropped = (0..pool as u64).map(|i| u64::MAX - i).collect();
        r.k[0].comp.produce(&[a1]);
        let q = &mut r.path.queues[0];
        assert_eq!(q.newest_completed_frame(), Some(a1));
        q.note_kick(&ebusy());
        assert_eq!(q.tx_dropped.len(), pool, "no room for one more");
        assert!(!q.tx_dropped.contains(&a1));
        assert_eq!(q.tx_drop_unmatched, 1);
        // One short of full: it goes on the list.
        q.tx_dropped.pop();
        q.tx_drop_unmatched = 0;
        q.note_kick(&ebusy());
        assert_eq!(q.tx_dropped.len(), pool);
        assert!(q.tx_dropped.contains(&a1));
        assert_eq!(q.tx_drop_unmatched, 0);
    }

    /// No completion to tell the refused frame by (none published yet, or
    /// a written-off chunk): the drop is counted all the same, and the next
    /// completion stands in for it. Zero copy: `EBUSY` only wakes the
    /// driver and drops nothing.
    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_drop_without_its_completion_leaves_out_the_next_one() {
        let (mut r, a1, a2) = two_frames_on_the_ring();
        let dropped = crate::send_error::dropped(DropReason::Refused);
        r.path.queues[0].note_kick(&ebusy());
        assert!(crate::send_error::dropped(DropReason::Refused) > dropped);
        assert!(r.path.queues[0].tx_dropped.is_empty());
        assert_eq!(r.path.queues[0].tx_drop_unmatched, 1);
        r.k[0].comp.produce(&[a1]);
        r.path.service();
        assert_eq!(ld(&r.c().tx_packets), 0);
        r.k[0].comp.produce(&[a2]);
        r.path.service();
        assert_eq!(ld(&r.c().tx_packets), 1);
        assert_eq!(ld(&r.c().tx_bytes), 30);
        // A written-off chunk is not a frame to tell it by.
        let (mut r, a1, _) = two_frames_on_the_ring();
        let i = r.path.queues[0].chunk_index(a1);
        r.path.queues[0].tx_lost[i] = true;
        r.k[0].comp.produce(&[a1]);
        assert_eq!(r.path.queues[0].newest_completed_frame(), None);
        r.path.queues[0].tx_lost[i] = false;
        // Claimed by an earlier drop already: not again.
        r.path.queues[0].note_kick(&ebusy());
        assert_eq!(r.path.queues[0].tx_dropped, vec![a1]);
        assert_eq!(r.path.queues[0].newest_completed_frame(), None);
        // Zero copy.
        let q = &mut r.path.queues[0];
        q.zero_copy = true;
        q.note_kick(&ebusy());
        assert_eq!(q.tx_dropped, vec![a1]);
        assert_eq!(q.tx_drop_unmatched, 0);
    }

    /// The newest frame on the completion ring is found by its first chunk,
    /// over its continuation chunks.
    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn the_newest_completed_frame_is_found_by_its_first_chunk() {
        let (mut r, a1, a2) = two_frames_on_the_ring();
        let q = &mut r.path.queues[0];
        assert_eq!(q.newest_completed_frame(), None, "nothing completed");
        // Make the second frame's chunk the continuation of the first.
        let i2 = q.chunk_index(a2);
        q.tx_payload[i2] = TX_CONT;
        r.k[0].comp.produce(&[a1, a2]);
        assert_eq!(r.path.queues[0].newest_completed_frame(), Some(a1));
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn service_applies_next_hop_answers_on_an_idle_shard() {
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.path.service();
        assert!(r.path.hops.contains_key(&ip("127.0.0.1")));
        assert!(r.path.updates.try_recv().is_err(), "the queue is empty");
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn service_kicks_a_ring_the_kernel_has_not_emptied() {
        let mut r = rig(1, cfg(8, 2048));
        let n = sa("127.0.0.1:9");
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(20, 1))], -1).unwrap();
        assert_eq!(r.kicks(0), 4);
        r.path.service();
        assert_eq!(r.kicks(0), 1);
        r.path.service();
        assert_eq!(r.kicks(0), 1);
        let tx = r.tx(0);
        r.path.service();
        assert_eq!(r.kicks(0), 0);
        assert_eq!(ld(&r.c().tx_packets), 0);
        r.k[0].comp.produce(&[tx[0].addr]);
        r.path.service();
        assert_eq!(ld(&r.c().tx_packets), 1);
        assert_eq!(ld(&r.c().tx_bytes), 20);
        assert_eq!(ld(&r.c().tx_errors), 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn completions_count_each_frames_own_payload() {
        let mut r = rig(1, cfg(8, 2048));
        let n = sa("127.0.0.1:9");
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(10, 1)), (n, fill(20, 2)), (n, fill(40, 3))], -1)
            .unwrap();
        let tx = r.tx(0);
        assert_eq!(tx.len(), 3);
        // Completed out of order.
        r.k[0].comp.produce(&[tx[2].addr, tx[0].addr]);
        r.path.service();
        assert_eq!(ld(&r.c().tx_packets), 2);
        assert_eq!(ld(&r.c().tx_bytes), 50);
        r.k[0].comp.produce(&[tx[1].addr]);
        r.path.service();
        assert_eq!(ld(&r.c().tx_packets), 3);
        assert_eq!(ld(&r.c().tx_bytes), 70);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn completions_beyond_the_frames_in_flight_are_left_on_the_ring() {
        let mut r = rig(1, cfg(8, 2048));
        let n = sa("127.0.0.1:9");
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(10, 1)), (n, fill(20, 2))], -1).unwrap();
        let tx = r.tx(0);
        assert_eq!(tx.len(), 2);
        // Two frames are with the kernel; it completes them, then three more
        // entries that match no frame in flight.
        let bogus = [tx[0].addr, tx[1].addr, tx[0].addr];
        let mut comp = vec![tx[1].addr, tx[0].addr];
        comp.extend_from_slice(&bogus);
        assert_eq!(r.k[0].comp.produce(&comp), 5);
        r.path.service();
        assert_eq!(ld(&r.c().tx_packets), 2);
        assert_eq!(ld(&r.c().tx_bytes), 30);
        assert_eq!(r.k[0].comp.len(), 3);
        // The pool is back to its size, no more.
        assert_eq!(r.path.queues[0].tx_free.len(), 8);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn the_route_mtu_the_address_family_and_the_chunk_bound_a_frame() {
        let mut r = rig(1, cfg(8, 2048));
        let sink = udp("127.0.0.1:0");
        let s = sink.local_addr().unwrap();
        let fb = udp("127.0.0.1:0");
        let mut h = hop(LOCAL, PEER_MAC);
        h.mtu = Some(1400);
        r.set("127.0.0.1", Ok(h), false);
        // A v6 source cannot send to a v4 destination.
        r.set("127.0.0.2", Ok(hop("2001:db8::1", PEER_MAC)), false);
        let sink2 = udp("127.0.0.2:0");
        let other = sink2.local_addr().unwrap();
        r.send(
            &[(s, fill(1372, 1)), (s, fill(1373, 2)), (other, fill(5, 3))],
            fb.as_raw_fd(),
        )
        .unwrap();
        assert_eq!(got_n(&sink, 1), vec![1373]);
        assert_eq!(got_n(&sink2, 1), vec![5]);
        let tx = r.tx(0);
        assert_eq!(tx.len(), 1);
        assert_eq!(tx[0].payload, fill(1372, 1));
        assert_eq!(tx[0].len, 1414);

        // A jumbo link: now the chunk is the limit (2048 bytes of frame).
        r.path.link.mtu = 9000;
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(s, fill(2006, 1)), (s, fill(2007, 2))], fb.as_raw_fd())
            .unwrap();
        assert_eq!(got_n(&sink, 1), vec![2007]);
        let tx = r.tx(0);
        assert_eq!(tx.len(), 1);
        assert_eq!(tx[0].len, 2048);

        // An IPv4-mapped destination uses the IPv4 next hop.
        let mapped = SocketAddr::new(ip("::ffff:127.0.0.1"), s.port());
        r.send(&[(mapped, fill(7, 7))], -1).unwrap();
        assert_eq!(r.tx(0)[0].dst, s);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn df_clear_datagrams_go_on_the_kernel_socket() {
        let _serial = crate::local_mtu::DF_CLEAR_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut r = rig(1, cfg(8, 2048));
        let sink = udp("127.0.0.1:0");
        let s = sink.local_addr().unwrap();
        let fb = udp("127.0.0.1:0");
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        let mut gso = GsoScratch::new();
        gso.enabled = false;
        // Marked DF clear: the kernel socket, not the TX ring.
        let mut tx = vec![EgressDatagram {
            fate: 0,
            dst: s,
            bytes: fill(100, 1),
            df_clear: true,
        }];
        r.path.send(&mut tx, fb.as_raw_fd(), &mut gso).unwrap();
        assert_eq!(got_n(&sink, 1), vec![100]);
        assert!(r.tx(0).is_empty());
        // Unflagged, to a destination held DF-clear: the TX ring. Sessions
        // flag their datagrams; the send path looks nothing up.
        crate::local_mtu::hold_df_clear(s);
        let sent = r.send(&[(s, fill(101, 2))], fb.as_raw_fd());
        crate::local_mtu::release_df_clear(s);
        sent.unwrap();
        assert_eq!(r.tx(0).len(), 1);
        assert_eq!(ld(&r.path.counters().tx_kernel), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn ipv6_frames_carry_the_larger_header() {
        let mut r = rig_fds("[::]:4500", &["2001:db8::1"], cfg(8, 2048), &[None], 0);
        let sink = udp("[::1]:0");
        let s = sink.local_addr().unwrap();
        let fb = udp("[::1]:0");
        r.set("::1", Ok(hop("2001:db8::1", PEER_MAC)), false);
        r.send(&[(s, fill(1452, 1)), (s, fill(1453, 2))], fb.as_raw_fd())
            .unwrap();
        assert_eq!(got_n(&sink, 1), vec![1453]);
        let tx = r.tx(0);
        assert_eq!(tx.len(), 1);
        assert_eq!(tx[0].len, 1514);
        assert_eq!(tx[0].src, sa("[2001:db8::1]:4500"));
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_draining_path_sends_on_the_kernel_socket_and_tracks_frames_in_flight() {
        let mut r = rig(1, cfg(4, 2048));
        let sink = udp("127.0.0.1:0");
        let s = sink.local_addr().unwrap();
        let fb = udp("127.0.0.1:0");
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        assert!(!r.path.tx_in_flight());
        r.send(&[(s, fill(10, 1))], fb.as_raw_fd()).unwrap();
        assert!(r.path.tx_in_flight(), "staged or on the ring");
        let tx = r.tx(0);
        assert_eq!(tx.len(), 1);
        assert!(r.path.tx_in_flight(), "taken by the kernel, not completed");
        r.k[0].comp.produce(&[tx[0].addr]);
        r.path.service();
        assert!(!r.path.tx_in_flight(), "completed");

        // Released (#564): new datagrams go on the kernel socket.
        r.path.drain();
        r.send(&[(s, fill(11, 2)), (s, fill(12, 3))], fb.as_raw_fd())
            .unwrap();
        assert_eq!(got_n(&sink, 2), vec![11, 12]);
        assert_eq!(ld(&r.c().tx_kernel), 2);
        assert!(r.tx(0).is_empty(), "nothing new on the AF_XDP ring");
        assert!(!r.path.tx_in_flight());
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_full_tx_ring_sends_the_rest_on_the_kernel_socket() {
        let mut r = rig(1, cfg(4, 2048));
        let sink = udp("127.0.0.1:0");
        let s = sink.local_addr().unwrap();
        let fb = udp("127.0.0.1:0");
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        let six: Vec<_> = (0..6u8).map(|i| (s, fill(10 + i as usize, i))).collect();
        r.send(&six, fb.as_raw_fd()).unwrap();
        assert_eq!(got_n(&sink, 2), vec![14, 15]);
        assert_eq!(ld(&r.c().tx_ring_full), 2);
        assert_eq!(ld(&r.c().tx_kernel), 2);
        let tx = r.tx(0);
        assert_eq!(tx.len(), 4);
        // The kernel took and completed all four: the next send finds room
        // on the ring (re-reading its consumer index) and in the pool.
        let addrs: Vec<u64> = tx.iter().map(|f| f.addr).collect();
        r.k[0].comp.produce(&addrs);
        r.send(&[(s, fill(3, 9))], fb.as_raw_fd()).unwrap();
        assert!(got_n(&sink, 0).is_empty());
        assert_eq!(r.tx(0).len(), 1);
        assert_eq!(ld(&r.c().tx_ring_full), 2);
        assert_eq!(ld(&r.c().tx_packets), 4);
        assert_eq!(ld(&r.c().tx_bytes), 10 + 11 + 12 + 13);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn an_exhausted_pool_without_completions_is_full() {
        let mut r = rig(1, cfg(4, 2048));
        let sink = udp("127.0.0.1:0");
        let s = sink.local_addr().unwrap();
        let fb = udp("127.0.0.1:0");
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        let four: Vec<_> = (0..4).map(|_| (s, fill(10, 1))).collect();
        r.send(&four, fb.as_raw_fd()).unwrap();
        assert_eq!(r.tx(0).len(), 4);
        // The ring is empty again, but no chunk has come back.
        r.send(&[(s, fill(11, 2))], fb.as_raw_fd()).unwrap();
        assert_eq!(got_n(&sink, 1), vec![11]);
        assert_eq!(ld(&r.c().tx_ring_full), 1);
        assert!(r.tx(0).is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_frame_that_cannot_be_built_goes_to_the_kernel_socket() {
        // Chunks and an MTU big enough for a UDP datagram no IPv4 header
        // can describe.
        let mut r = rig(1, cfg(4, 1 << 17));
        r.path.link.mtu = 1 << 20;
        let fb = udp("127.0.0.1:0");
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        let s = sa("127.0.0.1:9");
        let _ = r.send(&[(s, fill(65508, 1)), (s, fill(65508, 2))], fb.as_raw_fd());
        assert_eq!(ld(&r.c().tx_build_errors), 2);
        assert_eq!(ld(&r.c().tx_kernel), 2);
        assert_eq!(ld(&r.c().tx_ring_full), 0);
        assert!(r.tx(0).is_empty());
        // The chunks went back to the pool: four frames still fit.
        let four: Vec<_> = (0..4).map(|_| (s, fill(10, 1))).collect();
        r.send(&four, -1).unwrap();
        assert_eq!(r.tx(0).len(), 4);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn sent_datagram_buffers_are_recycled_up_to_a_bound() {
        let mut r = rig(1, cfg(8, 2048));
        let s = sa("127.0.0.1:9");
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        let mut gso = GsoScratch::new();
        r.send_gso(&[(s, fill(5, 1))], -1, &mut gso).unwrap();
        assert_eq!(gso.recycle.len(), 1);
        gso.recycle = (0..512)
            .map(|_| EgressDatagram {
                fate: 0,
                dst: s,
                bytes: Vec::new(),
                df_clear: false,
            })
            .collect();
        r.send_gso(&[(s, fill(5, 1))], -1, &mut gso).unwrap();
        assert_eq!(gso.recycle.len(), 512);
        assert_eq!(r.tx(0).len(), 2);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_hard_kick_error_and_a_kernel_socket_error_are_both_counted() {
        let mut r = rig_fds("10.0.0.1:4500", &[LOCAL], cfg(8, 2048), &[Some(-1)], 0);
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        let (n, f) = (sa("127.0.0.1:9"), sa("127.0.0.2:9"));
        assert!(r.send(&[(n, fill(5, 1))], -1).is_err());
        assert_eq!(ld(&r.c().tx_errors), 1);
        // The ring is stalled now: the next datagram to the same next hop
        // goes on the kernel socket (which fails too, -1), as does the one
        // without a next hop.
        assert!(r.send(&[(n, fill(5, 1)), (f, fill(5, 2))], -1).is_err());
        assert_eq!(ld(&r.c().tx_errors), 2);
        assert_eq!(ld(&r.c().tx_kernel), 2);
        assert_eq!(ld(&r.c().tx_stalled), 1);
        assert_eq!(r.tx(0).len(), 1);
    }

    /// A kick that fails as a downed link does.
    fn kick_enetdown(_: RawFd) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(libc::ENETDOWN))
    }

    /// A kick the kernel turns away for now (`EAGAIN`).
    fn kick_eagain(_: RawFd) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(libc::EAGAIN))
    }

    /// A kick that must not happen.
    fn kick_unreachable(_: RawFd) -> io::Result<()> {
        panic!("kicked a stalled ring")
    }

    thread_local! {
        /// The fake kernel [`kick_drops_one`] works on, and how many frames
        /// it has taken off its TX ring so far.
        static DROPPING: std::cell::Cell<(*const Kernel, u32)> =
            const { std::cell::Cell::new((std::ptr::null(), 0)) };
    }

    /// Point [`kick_drops_one`] at `k`, with nothing taken yet.
    fn drop_on_kick(k: &Kernel) {
        DROPPING.with(|d| d.set((std::ptr::from_ref(k), 0)));
    }

    /// A kick as copy mode answers it at a link without carrier, on 5.15 to
    /// 6.16: the kernel takes the next frame off the TX ring without
    /// publishing the consumer index, the device refuses it, the kernel
    /// completes it all the same, and the kick answers `EBUSY`. With no
    /// frame left it sends nothing and succeeds.
    fn kick_drops_one(_: RawFd) -> io::Result<()> {
        let (k, taken) = DROPPING.with(std::cell::Cell::get);
        assert!(!k.is_null(), "drop_on_kick first");
        // SAFETY: set by `drop_on_kick` from a kernel of the rig the test
        // holds for as long as it kicks.
        let k = unsafe { &*k };
        if taken >= k.tx.len() {
            return Ok(());
        }
        let d = k.tx.slot_at(taken);
        assert_eq!(k.comp.produce(&[d.addr]), 1);
        DROPPING.with(|c| c.set((std::ptr::from_ref(k), taken + 1)));
        Err(io::Error::from_raw_os_error(libc::EBUSY))
    }

    /// The kick itself drops the frame (no test calls `note_kick`): through
    /// the send path's kicks, the probe after a stall and the no-progress
    /// check's nudge, each
    /// dropped frame counts as a failed send and not under `tx_packets` or
    /// `tx_bytes`.
    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_kick_that_drops_its_frame_is_a_failed_send() {
        let n = sa("127.0.0.1:9");
        // The send path (`submit_tx`).
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        drop_on_kick(&r.k[0]);
        r.path.queues[0].kick = kick_drops_one;
        let dropped = crate::send_error::dropped(DropReason::Refused);
        r.send(&[(n, fill(20, 1)), (n, fill(30, 2))], -1).unwrap();
        r.path.service();
        // Checked first: the drop count is process-wide, so other tests
        // running at the same time can raise it.
        assert_eq!(ld(&r.c().tx_packets), 0);
        assert_eq!(ld(&r.c().tx_bytes), 0);
        assert!(crate::send_error::dropped(DropReason::Refused) >= dropped + 2);
        assert!(r.path.queues[0].tx_dropped.is_empty());
        assert_eq!(r.path.queues[0].tx_drop_unmatched, 0);
        // The probe after a stall (`probe_stall`).
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(20, 1))], -1).unwrap();
        drop_on_kick(&r.k[0]);
        let q = &mut r.path.queues[0];
        q.kick = kick_drops_one;
        q.stalled_until = Some(std::time::Instant::now() - std::time::Duration::from_millis(1));
        let dropped = crate::send_error::dropped(DropReason::Refused);
        let mut done = Done::default();
        assert!(q.probe_stall(&mut done).is_ok());
        assert_eq!((done.packets, done.bytes), (0, 0));
        assert!(crate::send_error::dropped(DropReason::Refused) > dropped);
        assert!(q.tx_dropped.is_empty());
        assert!(!q.stalled(), "a dropped frame is no stall");
        // The no-progress check's nudge (`no_progress`): a frame held past
        // TX_NO_PROGRESS gets one kick, which drops it.
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(40, 1))], -1).unwrap();
        r.kicks(0);
        drop_on_kick(&r.k[0]);
        let q = &mut r.path.queues[0];
        q.kick = kick_drops_one;
        let now = std::time::Instant::now();
        q.tx_age.batches[0].1 = now - TX_NO_PROGRESS;
        let dropped = crate::send_error::dropped(DropReason::Refused);
        let mut done = Done::default();
        assert!(!q.no_progress(now, &mut done));
        assert_eq!(
            (done.packets, done.bytes),
            (0, 0),
            "the nudged frame was dropped"
        );
        assert!(crate::send_error::dropped(DropReason::Refused) > dropped);
        assert!(q.tx_dropped.is_empty());
        assert_eq!(q.tx_drop_unmatched, 0);
        assert!(!q.stalled());
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_stall_that_runs_out_is_probed_before_anything_is_staged() {
        let near = udp("127.0.0.1:0");
        let fb = udp("127.0.0.1:0");
        let n = near.local_addr().unwrap();
        let expired = || Some(std::time::Instant::now() - std::time::Duration::from_millis(1));
        // Still down: the probe stalls the ring again and the batch goes on
        // the kernel socket; nothing is staged onto the dead ring.
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.path.queues[0].kick = kick_enetdown;
        r.path.queues[0].stalled_until = expired();
        let e = r
            .send(&[(n, fill(10, 1)), (n, fill(11, 2))], fb.as_raw_fd())
            .unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENETDOWN));
        assert!(r.path.queues[0].stalled());
        assert_eq!(got_n(&near, 2), vec![10, 11]);
        assert_eq!((r.k[0].tx.len(), ld(&r.c().tx_stalled)), (0, 2));
        assert_eq!(ld(&r.c().tx_errors), 1);
        // Back up (the probe is refused only for now, or goes through): the
        // stall is over and the batch is staged on the ring.
        for kick in [kick_eagain as fn(RawFd) -> io::Result<()>, kick_sendto] {
            let mut r = rig(1, cfg(8, 2048));
            r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
            r.path.queues[0].kick = kick;
            r.path.queues[0].stalled_until = expired();
            r.send(&[(n, fill(12, 3))], fb.as_raw_fd()).unwrap();
            assert_eq!(r.path.queues[0].stalled_until, None);
            assert_eq!(r.k[0].tx.len(), 1);
            assert_eq!(ld(&r.c().tx_stalled), 0);
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn frames_the_ring_has_no_room_for_are_counted_and_their_chunks_kept() {
        let n = sa("127.0.0.1:9");
        let mut r = rig_mb(cfg(4, 2048), true, false);
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        // Fill the ring (the fake kernel takes nothing off it), completing
        // every chunk so the pool is full again while the ring is not.
        for round in 0..64u8 {
            if r.path.queues[0].tx.free(1) == 0 {
                break;
            }
            let batch: Vec<_> = (0..4).map(|i| (n, fill(10, round ^ i))).collect();
            r.send(&batch, -1).unwrap();
            let comp: Vec<u64> = (0..r.k[0].tx.len())
                .map(|i| r.k[0].tx.slot_at(i).addr)
                .skip(usize::from(round) * 4)
                .collect();
            r.k[0].comp.produce(&comp);
            r.path.service();
        }
        let q = &mut r.path.queues[0];
        assert_eq!((q.tx_free.len(), q.tx.free(1)), (4, 0));
        // Staged around the room check: a single-descriptor frame and a
        // two-descriptor one, neither of which fits.
        for options in [0, XDP_PKT_CONTD, 0] {
            let addr = q.tx_free.pop().unwrap();
            q.tx_pending.push(libc::xdp_desc {
                addr,
                len: 64,
                options,
            });
        }
        let mut done = Done::default();
        let before = crate::send_error::dropped(DropReason::Buffer);
        q.submit_tx(1, &mut done).unwrap();
        assert_eq!(done.unsent, 2, "two frames, three descriptors");
        assert!(
            crate::send_error::dropped(DropReason::Buffer) >= before + 2,
            "dropped datagrams"
        );
        assert!(q.tx_pending.is_empty());
        assert_eq!(q.tx_free.len(), 4, "their chunks are back in the pool");
        let errors = ld(&r.c().tx_errors);
        let q = &mut r.path.queues[0];
        let addr = q.tx_free.pop().unwrap();
        q.tx_pending.push(libc::xdp_desc {
            addr,
            len: 64,
            options: 0,
        });
        let before = crate::send_error::dropped(DropReason::Buffer);
        r.path.service();
        assert_eq!(ld(&r.c().tx_errors), errors + 1, "service counts them too");
        assert!(crate::send_error::dropped(DropReason::Buffer) > before);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_downed_link_stalls_the_ring_instead_of_spinning_or_losing_datagrams() {
        let mut r = rig(1, cfg(8, 2048));
        r.path.queues[0].kick = kick_enetdown;
        let near = udp("127.0.0.1:0");
        let fb = udp("127.0.0.1:0");
        let n = near.local_addr().unwrap();
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        // The first frame reaches the ring; its kick fails: stalled.
        let e = r.send(&[(n, fill(10, 1))], fb.as_raw_fd()).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENETDOWN));
        assert!(r.path.queues[0].stalled());
        // Not backlog: the shard loop does not spin on it, and service
        // does not kick it. (No last move, here and below: the ring is worth
        // a spin however long the test took, so only the stall counts.)
        r.path.queues[0].tx_moved = None;
        assert!(!r.path.tx_pending());
        r.path.service();
        assert_eq!(ld(&r.c().tx_errors), 1);
        // New datagrams go on the kernel socket, not onto the dead ring,
        // and nothing kicks it while the stall lasts.
        r.path.queues[0].kick = kick_unreachable;
        r.send(&[(n, fill(11, 2)), (n, fill(12, 3))], fb.as_raw_fd())
            .unwrap();
        assert_eq!(got_n(&near, 2), vec![11, 12]);
        assert_eq!(ld(&r.c().tx_stalled), 2);
        assert_eq!(r.k[0].tx.len(), 1);
        // Once the stall is over, the frame left on the ring is backlog
        // again and the next kick tries; the link is back up now.
        r.path.queues[0].stalled_until = Some(std::time::Instant::now());
        r.path.queues[0].kick = kick_sendto;
        assert!(!r.path.queues[0].stalled());
        r.path.queues[0].tx_moved = None;
        assert!(r.path.tx_pending());
        r.path.service();
        assert_eq!(r.kicks(0), 1);
        r.send(&[(n, fill(13, 4))], fb.as_raw_fd()).unwrap();
        assert_eq!(r.k[0].tx.len(), 2, "the ring takes frames again");
        assert_eq!(ld(&r.c().tx_stalled), 2);
        // A retryable kick error does not stall.
        assert!(kick_retryable(&io::Error::from_raw_os_error(libc::EAGAIN)));
        assert!(kick_retryable(&io::Error::from_raw_os_error(libc::EBUSY)));
        assert!(kick_retryable(&io::Error::from_raw_os_error(libc::ENOBUFS)));
        assert!(kick_retryable(&io::Error::from_raw_os_error(libc::EINTR)));
        assert!(!kick_retryable(&io::Error::from_raw_os_error(
            libc::ENETDOWN
        )));
        assert!(!kick_retryable(&io::Error::from_raw_os_error(libc::ENXIO)));
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_kick_the_kernel_answers_with_eagain_is_not_an_error() {
        let (fd, _peer) = kick_pair();
        // Fill the peer's queue so every kick is refused with EAGAIN.
        let mut sent = 0;
        // SAFETY: a zero-length send on our own socket.
        while unsafe { libc::send(fd, std::ptr::null(), 0, libc::MSG_DONTWAIT) } == 0 {
            sent += 1;
            assert!(sent < 100_000);
        }
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EAGAIN)
        );
        let mut r = rig_fds("10.0.0.1:4500", &[LOCAL], cfg(8, 2048), &[Some(fd)], 0);
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(sa("127.0.0.1:9"), fill(5, 1))], -1).unwrap();
        r.path.service();
        assert_eq!(ld(&r.c().tx_errors), 0);
        assert_eq!(r.tx(0).len(), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_shard_without_queues_uses_the_kernel_socket() {
        let mut r = rig(0, cfg(8, 2048));
        assert!(!r.path.has_queues());
        assert!(r.path.fds().is_empty());
        assert!(r.path.queue_ids().is_empty());
        assert!(!r.path.rx_ready());
        assert!(!r.path.tx_pending());
        assert!(r.recv(8).is_empty());
        let sink = udp("127.0.0.1:0");
        let s = sink.local_addr().unwrap();
        let fb = udp("127.0.0.1:0");
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(s, fill(5, 1)), (s, fill(6, 1))], fb.as_raw_fd())
            .unwrap();
        assert_eq!(got_n(&sink, 2), vec![5, 6]);
        assert_eq!(ld(&r.c().tx_kernel), 2);
        assert!(r.send(&[(s, fill(5, 1))], -1).is_err());
        assert_eq!(ld(&r.c().tx_errors), 1);
        r.send(&[], -1).unwrap();
        assert_eq!(ld(&r.c().tx_kernel), 3);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn accessors_report_the_shards_queues() {
        let r = rig(2, cfg(8, 2048));
        assert!(r.path.has_queues());
        assert_eq!(r.path.queue_ids(), vec![3, 5]);
        let fds = r.path.fds();
        assert_eq!(fds, vec![r.path.queues[0].fd(), r.path.queues[1].fd()]);
        assert!(fds.iter().all(|&fd| fd > 2) && fds[0] != fds[1]);
        let c = Arc::clone(&r.path.counters);
        assert!(Arc::ptr_eq(r.path.counters(), &c));
    }

    // ---- next hops ----

    fn events(r: &mut Rig) -> Vec<NextHopEvent> {
        r.path.sync();
        r.path.drain_events().collect()
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn shard_zero_logs_first_answers_and_changes_only() {
        let mut r = rig(1, cfg(8, 2048));
        let a = ip("192.0.2.1");
        let h = hop(LOCAL, PEER_MAC);
        let resolved = |h: Hop| NextHopEvent::Resolved {
            dst: a,
            via: h.via,
            mac: h.mac,
            src: h.src,
        };
        let unresolved = |why: &str| NextHopEvent::Unresolved {
            dst: a,
            reason: why.into(),
        };
        r.set("192.0.2.1", Err("no route".into()), false);
        r.set("192.0.2.1", Err("still no route".into()), false);
        assert_eq!(events(&mut r), vec![unresolved("no route")]);
        r.set("192.0.2.1", Ok(h), false);
        r.set("192.0.2.1", Ok(h), false);
        assert_eq!(events(&mut r), vec![resolved(h)]);
        let mut h2 = h;
        h2.mac = [2, 0, 0, 0, 0, 0xcc];
        let mut h3 = h2;
        h3.via = Some(ip("10.0.0.254"));
        let mut h4 = h3;
        h4.src = ip("10.0.0.2");
        let mut h5 = h4;
        h5.confirmed = false;
        h5.mtu = Some(1400);
        for x in [h2, h3, h4, h5] {
            r.set("192.0.2.1", Ok(x), false);
        }
        assert_eq!(
            events(&mut r),
            vec![resolved(h2), resolved(h3), resolved(h4)]
        );
        r.set("192.0.2.1", Err("gone".into()), false);
        assert_eq!(events(&mut r), vec![unresolved("gone")]);
        // Asked for but not answered yet: the first answer is logged.
        assert_eq!(r.path.next_hop(ip("192.0.2.2")), None);
        r.set("192.0.2.2", Err("no neighbour".into()), false);
        assert_eq!(
            events(&mut r),
            vec![NextHopEvent::Unresolved {
                dst: ip("192.0.2.2"),
                reason: "no neighbour".into()
            }]
        );
        assert_eq!(r.path.next_hop(a), None);
        assert!(events(&mut r).is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn other_shards_apply_answers_without_logging() {
        let mut r = rig_fds("10.0.0.1:4500", &[LOCAL], cfg(8, 2048), &[None], 1);
        let h = hop(LOCAL, PEER_MAC);
        r.set("192.0.2.1", Ok(h), false);
        assert!(events(&mut r).is_empty());
        assert_eq!(r.path.next_hop(ip("192.0.2.1")), Some(h));
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_nudge_sends_one_datagram_on_the_kernel_socket() {
        let mut r = rig(1, cfg(8, 2048));
        let a = ip("192.0.2.1");
        let h = hop(LOCAL, PEER_MAC);
        r.set("192.0.2.1", Ok(h), true);
        r.path.sync();
        assert_eq!(r.path.next_hop(a), None);
        assert_eq!(r.path.next_hop(a), Some(h));
        r.set("192.0.2.1", Ok(h), false);
        r.path.sync();
        assert_eq!(r.path.next_hop(a), Some(h));
        r.set("192.0.2.1", Ok(h), true);
        r.set("192.0.2.1", Ok(h), false);
        r.path.sync();
        assert_eq!(r.path.next_hop(a), None);
        assert_eq!(r.path.next_hop(a), Some(h));
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn the_hop_table_starts_over_only_when_full() {
        let mut r = rig(1, cfg(8, 2048));
        let (a, b, c) = (ip("192.0.2.1"), ip("192.0.2.2"), ip("192.0.2.3"));
        let h = hop(LOCAL, PEER_MAC);
        r.set("192.0.2.1", Ok(h), false);
        r.path.sync();
        assert_eq!(r.path.next_hop(b), None);
        r.set("192.0.2.3", Ok(h), false);
        r.path.sync();
        assert_eq!(r.path.next_hop(a), Some(h));
        assert_eq!(r.path.next_hop(c), Some(h));
        assert_eq!(r.path.hops.len(), 3);
        // Fill the table with destinations asked for.
        let mut i = 0u32;
        while r.path.hops.len() < monitor::MAX_HOPS {
            r.path
                .next_hop(IpAddr::from(std::net::Ipv4Addr::from(0x0a10_0000 + i)));
            i += 1;
        }
        // An answer for a known destination keeps the table.
        r.set("192.0.2.1", Ok(h), false);
        r.path.sync();
        assert_eq!(r.path.hops.len(), monitor::MAX_HOPS);
        assert_eq!(r.path.next_hop(c), Some(h));
        // One for a new destination starts it over.
        r.set("192.0.2.4", Ok(h), false);
        r.path.sync();
        assert_eq!(r.path.hops.len(), 1);
        assert_eq!(r.path.next_hop(ip("192.0.2.4")), Some(h));
        // So does asking for a new one when full.
        while r.path.hops.len() < monitor::MAX_HOPS {
            r.path
                .next_hop(IpAddr::from(std::net::Ipv4Addr::from(0x0a20_0000 + i)));
            i += 1;
        }
        assert_eq!(r.path.next_hop(a), None);
        assert_eq!(r.path.hops.len(), 1);
        // A flush forgets everything.
        r.set("192.0.2.1", Ok(h), false);
        r.hops.send(HopMsg::Flush).unwrap();
        r.path.sync();
        assert!(r.path.hops.is_empty());
    }

    // ---- counters ----

    #[test]
    fn kernel_statistics_are_summed_per_shard_and_in_total() {
        let s = |base: u64| XdpStatistics {
            rx_dropped: base + 1,
            rx_invalid_descs: base + 2,
            tx_invalid_descs: base + 3,
            rx_ring_full: base + 4,
            rx_fill_ring_empty_descs: base + 5,
            tx_ring_empty_descs: base + 6,
        };
        let stats = [Ok(s(10)), Err(io::Error::other("unreadable")), Ok(s(20))];
        assert_eq!(sum_stats(stats.into_iter()), [32, 34, 36, 38, 40, 42]);

        let c = XdpCounters::new(2);
        for (i, v) in [[1, 2, 3, 4, 5, 6], [10, 20, 30, 40, 50, 60]]
            .iter()
            .enumerate()
        {
            for (a, x) in c.kernel[i].iter().zip(v) {
                a.store(*x, Ordering::Relaxed);
            }
        }
        assert_eq!(
            c.kernel_totals(),
            XdpStatistics {
                rx_dropped: 11,
                rx_invalid_descs: 22,
                tx_invalid_descs: 33,
                rx_ring_full: 44,
                rx_fill_ring_empty_descs: 55,
                tx_ring_empty_descs: 66,
            }
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn publishing_kernel_statistics_overwrites_this_shards_slot() {
        // fd -1 reads as all-zero statistics.
        let mut r = rig_fds("10.0.0.1:4500", &[LOCAL], cfg(8, 2048), &[Some(-1)], 1);
        for (s, v) in [(0, 9), (1, 7)] {
            for a in &r.c().kernel[s] {
                a.store(v, Ordering::Relaxed);
            }
        }
        r.path.publish_kernel_stats();
        assert!(r.c().kernel[1].iter().all(|a| ld(a) == 0));
        assert!(r.c().kernel[0].iter().all(|a| ld(a) == 9));
    }

    // ---- setup helpers ----

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn v6only_is_read_from_the_socket() {
        use socket2::{Domain, Socket, Type};
        let v6 = |only: bool| -> UdpSocket {
            let s = Socket::new(Domain::IPV6, Type::DGRAM, None).unwrap();
            s.set_only_v6(only).unwrap();
            s.into()
        };
        assert!(socket_is_v6only(&v6(true)));
        assert!(!socket_is_v6only(&v6(false)));
        assert!(!socket_is_v6only(&UdpSocket::bind("127.0.0.1:0").unwrap()));
    }

    #[test]
    fn queues_are_dealt_round_robin_to_shards() {
        assert_eq!(shard_of(5, 3), 2);
        assert_eq!(shard_of(0, 1), 0);
        let dealt: Vec<usize> = (0..6).map(|q| shard_of(q, 4)).collect();
        assert_eq!(dealt, vec![0, 1, 2, 3, 0, 1]);
    }

    #[test]
    fn a_bind_summary_needs_every_queue_and_keeps_the_first_refusal() {
        let mut b = BindSummary::default();
        assert_eq!(
            b,
            BindSummary {
                multi_buffer: true,
                need_wakeup: true,
                zero_copy_refused: None,
                queues: 0,
                zero_copy_queues: Vec::new(),
            }
        );
        b.add(true, true, None);
        assert!(b.multi_buffer && b.need_wakeup);
        b.add(false, true, Some("first"));
        assert!(!b.multi_buffer && b.need_wakeup);
        b.add(true, false, Some("second"));
        assert!(!b.multi_buffer && !b.need_wakeup);
        assert_eq!(b.zero_copy_refused.as_deref(), Some("first"));
        b.add(true, true, None);
        assert!(
            !b.multi_buffer && !b.need_wakeup,
            "a later queue does not undo it"
        );
        let mut b = BindSummary::default();
        b.add(true, true, None);
        b.add(true, true, Some("late"));
        assert_eq!(b.zero_copy_refused.as_deref(), Some("late"));
    }

    #[test]
    fn a_busy_queue_is_retried_and_zero_copy_that_stays_busy_falls_to_copy() {
        let r = |tries| super::super::BusyRetry {
            tries,
            pause: std::time::Duration::ZERO,
            deadline: None,
        };
        let go = super::super::tests::never_stop();
        let busy = || io::Error::from_raw_os_error(libc::EBUSY);
        let is_busy = super::super::is_busy;
        // Busy twice, then free: bound as asked, no fallback.
        let mut seen = Vec::new();
        let (m, why) = open_busy_tolerant(None, &r(5), &go, false, |m| {
            seen.push(m.map(str::to_string));
            if seen.len() < 3 {
                Err(busy())
            } else {
                Ok(m.map(str::to_string))
            }
        })
        .unwrap();
        assert_eq!((m, why.is_none(), seen.len()), (None, true, 3));
        // Zero-copy stays busy, copy binds: copy, and the busy error kept.
        let mut seen = Vec::new();
        let (m, why) = open_busy_tolerant(None, &r(3), &go, false, |m| {
            seen.push(m.map(str::to_string));
            if m.is_none() {
                Err(busy())
            } else {
                Ok(m.map(str::to_string))
            }
        })
        .unwrap();
        assert_eq!(m.as_deref(), Some("generic"));
        assert!(is_busy(&why.unwrap()));
        assert_eq!(seen.len(), 4, "three zero-copy tries, then copy");
        // After an earlier queue found zero-copy busy: one zero-copy try,
        // and copy still gets every try.
        let mut seen = Vec::new();
        let r1 = open_busy_tolerant(None, &r(3), &go, true, |m| -> io::Result<()> {
            seen.push(m.map(str::to_string));
            Err(busy())
        });
        assert!(is_busy(&r1.unwrap_err()));
        assert_eq!(
            seen,
            vec![
                None,
                Some("generic".into()),
                Some("generic".into()),
                Some("generic".into())
            ]
        );
        // Both busy: the error, still EBUSY.
        let e = open_busy_tolerant(None, &r(2), &go, false, |_| -> io::Result<()> {
            Err(busy())
        })
        .unwrap_err();
        assert!(is_busy(&e));
        // Copy only (generic) and busy: no other mode to fall to, and
        // `zero_copy_once` does not cut its tries.
        let mut calls = 0;
        let e = open_busy_tolerant(Some("generic"), &r(2), &go, true, |m| -> io::Result<()> {
            calls += 1;
            assert_eq!(m, Some("generic"));
            Err(busy())
        })
        .unwrap_err();
        assert!(is_busy(&e));
        assert_eq!(calls, 2);
        // Another error is final, with no copy attempt.
        let mut calls = 0;
        let e = open_busy_tolerant(None, &r(5), &go, false, |_| -> io::Result<()> {
            calls += 1;
            Err(io::Error::from_raw_os_error(libc::EPERM))
        })
        .unwrap_err();
        assert_eq!((e.raw_os_error(), calls), (Some(libc::EPERM), 1));
        // Stopping during the zero-copy phase: no copy attempt.
        let mut calls = 0;
        let e = open_busy_tolerant(None, &r(5), &|| true, false, |_| -> io::Result<()> {
            calls += 1;
            Err(busy())
        })
        .unwrap_err();
        assert_eq!((e.kind(), calls), (io::ErrorKind::Interrupted, 1));
    }

    #[test]
    fn startup_retries_ten_times_under_one_ten_second_deadline() {
        let now = std::time::Instant::now();
        let r = startup_retry(now);
        assert_eq!(r.tries, 10);
        assert_eq!(r.pause, std::time::Duration::from_millis(100));
        assert_eq!(r.deadline, Some(now + std::time::Duration::from_secs(10)));
        assert_eq!(STARTUP_BIND_DEADLINE, std::time::Duration::from_secs(10));
    }

    #[test]
    fn the_bind_mode_is_zero_copy_only_when_every_queue_is() {
        let b = BindSummary::default();
        assert_eq!(b.bound_mode(), XskBindMode::Copy, "no queue");
        let mut b = BindSummary::default();
        b.add_mode(0, XskBindMode::ZeroCopy);
        b.add_mode(1, XskBindMode::ZeroCopy);
        assert_eq!(b.bound_mode(), XskBindMode::ZeroCopy);
        assert_eq!((b.queues, b.zero_copy_queues.clone()), (2, vec![0, 1]));
        // The last queue zero-copy, an earlier one copy: mixed, so copy.
        let mut b = BindSummary::default();
        b.add_mode(0, XskBindMode::Copy);
        b.add_mode(1, XskBindMode::ZeroCopy);
        assert_eq!(b.bound_mode(), XskBindMode::Copy);
        assert_eq!(b.zero_copy_queues, vec![1]);
        let mut b = BindSummary::default();
        b.add_mode(0, XskBindMode::ZeroCopy);
        b.add_mode(1, XskBindMode::Copy);
        assert_eq!(b.bound_mode(), XskBindMode::Copy);
    }

    #[test]
    fn the_redirect_program_gets_the_listen_port_maps_and_frame_bound() {
        let spec = |c: XskQueueConfig, sg: bool| {
            filter_spec(sa("10.0.0.1:4500"), (7, Some(8), None), c, sg)
        };
        assert_eq!(
            spec(XskQueueConfig::default(), false),
            crate::bpf::XdpFilterSpec {
                listen_port: PORT,
                xsk_map_fd: -1,
                mac_map_fd: 7,
                local_v4_fd: Some(8),
                local_v6_fd: None,
                max_frame: 3840,
                frags: true,
                linear_only: true,
            }
        );
        // Multi-buffer sockets take fragmented buffers.
        assert!(!spec(XskQueueConfig::default(), true).linear_only);
        // Multi-buffer sockets at the default chunk: a chunk is still more
        // than any yip frame.
        assert_eq!(spec(XskQueueConfig::default(), true).max_frame, 3840);
        // 2048-byte chunks: without multi-buffer, one chunk's worth; with
        // it, every frame a yip datagram makes.
        assert_eq!(spec(cfg(64, 2048), false).max_frame, 1792);
        assert_eq!(spec(cfg(64, 2048), true).max_frame, 2048 + 82);
    }

    // ---- multi-buffer and need-wakeup (#542, #541) ----

    /// A rig whose queues were bound with `XDP_USE_SG` (`sg`) and
    /// `XDP_USE_NEED_WAKEUP` (`nw`), on a 9000-byte link.
    fn rig_mb(c: XskQueueConfig, sg: bool, nw: bool) -> Rig {
        let mut r = rig(1, c);
        for q in &mut r.path.queues {
            q.sg = sg;
            q.need_wakeup = nw;
        }
        r.path.link.mtu = 9000;
        r
    }

    impl Rig {
        /// Put one frame on queue `q`'s RX ring cut into `pieces` (each a
        /// chunk from the fill ring at its headroom), chained with
        /// `XDP_PKT_CONTD`; `publish` how many of the descriptors now.
        /// Returns all the descriptors, so the rest can follow later.
        fn rx_chain(&mut self, q: usize, f: &[u8], pieces: &[usize]) -> Vec<libc::xdp_desc> {
            assert_eq!(pieces.iter().sum::<usize>(), f.len());
            let chunks = self.k[q].fill.consume(pieces.len());
            assert_eq!(chunks.len(), pieces.len());
            let mut at = 0;
            let mut descs = Vec::new();
            for (i, (&chunk, &n)) in chunks.iter().zip(pieces).enumerate() {
                let addr = chunk + XSK_FRAME_HEADROOM as u64;
                self.path.queues[q]
                    .umem
                    .chunk_slice_mut(addr, n)
                    .copy_from_slice(&f[at..at + n]);
                at += n;
                descs.push(libc::xdp_desc {
                    addr,
                    len: n as u32,
                    options: if i + 1 < pieces.len() {
                        XDP_PKT_CONTD
                    } else {
                        0
                    },
                });
            }
            descs
        }

        /// TX descriptors the kernel takes off queue `q`, gathered into
        /// frames: (descriptors of the frame, the frame's bytes).
        fn tx_frames(&mut self, q: usize) -> Vec<(Vec<libc::xdp_desc>, Vec<u8>)> {
            let mut out = Vec::new();
            let mut cur: (Vec<libc::xdp_desc>, Vec<u8>) = (Vec::new(), Vec::new());
            for d in self.k[q].tx.consume(1024) {
                let piece = self.path.queues[q].umem.chunk_slice(d.addr, d.len as usize);
                cur.1.extend_from_slice(piece);
                cur.0.push(d);
                if d.options & XDP_PKT_CONTD == 0 {
                    out.push(std::mem::take(&mut cur));
                }
            }
            assert!(cur.0.is_empty(), "a TX chain was left open");
            out
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_chained_frame_is_delivered_whole_even_across_ring_batches() {
        let mut r = rig_mb(cfg(8, 2048), true, false);
        let payload: Vec<u8> = (0..1950u32).map(|i| i as u8).collect();
        let f = udp_frame("10.0.0.9:777", "10.0.0.1:4500", &payload);
        let descs = r.rx_chain(0, &f, &[1500, f.len() - 1500]);
        // Only the first descriptor is on the ring: nothing to deliver yet,
        // but its chunk already goes back to the fill ring.
        assert_eq!(r.k[0].rx.produce(&descs[..1]), 1);
        assert!(r.recv(4).is_empty());
        assert_eq!(r.k[0].fill.len(), 7);
        assert_eq!(ld(&r.c().rx_multi_buffer), 0);
        assert_eq!(r.k[0].rx.produce(&descs[1..]), 1);
        let got = r.recv(4);
        assert_eq!(got, vec![(payload.clone(), sa("10.0.0.9:777"))]);
        assert_eq!(r.k[0].fill.len(), 8, "every chunk of the chain refilled");
        assert_eq!(ld(&r.c().rx_multi_buffer), 1);
        assert_eq!(ld(&r.c().rx_packets), 1);
        assert_eq!(ld(&r.c().rx_bytes), 1950);
        assert_eq!(ld(&r.c().rx_malformed), 0);
        // A single-descriptor frame after it is unaffected.
        r.rx(
            0,
            &[(None, udp_frame("10.0.0.9:777", "10.0.0.1:4500", b"small"))],
        );
        assert_eq!(r.recv(4), vec![(b"small".to_vec(), sa("10.0.0.9:777"))]);
        assert_eq!(ld(&r.c().rx_multi_buffer), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn three_pieces_and_a_bad_piece_are_handled_per_frame() {
        let mut r = rig_mb(cfg(8, 2048), true, false);
        let payload = fill(1900, 0x5a);
        let f = udp_frame("10.0.0.9:777", "10.0.0.1:4500", &payload);
        let d = r.rx_chain(0, &f, &[100, 1000, f.len() - 1100]);
        r.k[0].rx.produce(&d);
        assert_eq!(r.recv(4), vec![(payload.clone(), sa("10.0.0.9:777"))]);
        // A chain with a piece outside the UMEM: dropped as malformed, the
        // next frame still delivered, every chunk refilled.
        let mut d = r.rx_chain(0, &f, &[1000, f.len() - 1000]);
        d[1].len = 4000; // past the chunk
        r.k[0].rx.produce(&d);
        r.rx(
            0,
            &[(None, udp_frame("10.0.0.9:777", "10.0.0.1:4500", b"next"))],
        );
        assert_eq!(r.recv(4), vec![(b"next".to_vec(), sa("10.0.0.9:777"))]);
        assert_eq!(ld(&r.c().rx_malformed), 1);
        assert_eq!(ld(&r.c().rx_multi_buffer), 2);
        assert_eq!(r.k[0].fill.len(), 8);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_frame_longer_than_a_chunk_is_split_across_two_descriptors() {
        let mut r = rig_mb(cfg(8, 2048), true, false);
        let n = sa("127.0.0.1:9");
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        let big = fill(2030, 0x21); // 2072-byte frame
        let exact = fill(2006, 0x22); // 2048 bytes: one chunk exactly
        r.send(&[(n, big.clone()), (n, exact.clone())], -1).unwrap();
        assert_eq!(ld(&r.c().tx_kernel), 0);
        assert_eq!(ld(&r.c().tx_multi_buffer), 1);
        let frames = r.tx_frames(0);
        assert_eq!(frames.len(), 2);
        let (d0, f0) = &frames[0];
        assert_eq!(d0.len(), 2);
        assert_eq!(
            (d0[0].len, d0[0].options, d0[1].len, d0[1].options),
            (2048, XDP_PKT_CONTD, 2072 - 2048, 0)
        );
        let u = frame::parse_udp_frame(f0).unwrap();
        assert_eq!(u.payload, &big[..]);
        assert_eq!(u.dst, n);
        let (d1, f1) = &frames[1];
        assert_eq!((d1.len(), d1[0].len, d1[0].options), (1, 2048, 0));
        assert_eq!(frame::parse_udp_frame(f1).unwrap().payload, &exact[..]);
        // Three completions (one per descriptor) are two datagrams.
        let addrs: Vec<u64> = frames
            .iter()
            .flat_map(|(d, _)| d.iter().map(|x| x.addr))
            .collect();
        assert_eq!(addrs.len(), 3);
        // The continuation completes first: it is not a datagram.
        r.k[0].comp.produce(&[addrs[1]]);
        r.path.service();
        assert_eq!(ld(&r.c().tx_packets), 0);
        r.k[0].comp.produce(&[addrs[0], addrs[2]]);
        r.path.service();
        assert_eq!(ld(&r.c().tx_packets), 2);
        assert_eq!(ld(&r.c().tx_bytes), 2030 + 2006);
        // All three chunks are back in the pool.
        assert_eq!(r.path.queues[0].tx_free.len(), 8);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn without_multi_buffer_a_frame_longer_than_a_chunk_uses_the_kernel_socket() {
        let mut r = rig_mb(cfg(8, 2048), false, false);
        let near = udp("127.0.0.1:0");
        let fb = udp("127.0.0.1:0");
        let n = near.local_addr().unwrap();
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(2007, 1)), (n, fill(2006, 2))], fb.as_raw_fd())
            .unwrap();
        assert_eq!(got_n(&near, 1), vec![2007]);
        assert_eq!(ld(&r.c().tx_kernel), 1);
        assert_eq!(ld(&r.c().tx_multi_buffer), 0);
        assert_eq!(r.tx_frames(0).len(), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_chain_needs_room_for_all_its_descriptors_or_none_is_staged() {
        // A 2-entry TX ring with one slot taken: the two-descriptor frame
        // does not fit and goes to the kernel socket whole.
        let mut r = rig_mb(cfg(2, 2048), true, false);
        let near = udp("127.0.0.1:0");
        let fb = udp("127.0.0.1:0");
        let n = near.local_addr().unwrap();
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(10, 1)), (n, fill(2030, 2))], fb.as_raw_fd())
            .unwrap();
        assert_eq!(got_n(&near, 1), vec![2030]);
        assert_eq!(ld(&r.c().tx_ring_full), 1);
        assert_eq!(ld(&r.c().tx_multi_buffer), 0);
        let frames = r.tx_frames(0);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].0.len(), 1);
        // The pool kept its chunk count: one out, one free.
        assert_eq!(r.path.queues[0].tx_free.len(), 1);
        // With the ring and pool free again, the long frame fits; with one
        // chunk free it would not.
        r.k[0].comp.produce(&[frames[0].0[0].addr]);
        r.path.service();
        r.send(&[(n, fill(2030, 3))], fb.as_raw_fd()).unwrap();
        assert_eq!(ld(&r.c().tx_multi_buffer), 1);
        assert_eq!(r.tx_frames(0)[0].0.len(), 2);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_need_wakeup_socket_is_kicked_only_when_the_kernel_asks() {
        let n = sa("127.0.0.1:9");
        // Copy mode sends only from inside a kick: always kicked, whatever
        // the flag says.
        let mut r = rig_mb(cfg(8, 2048), true, true);
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(20, 1))], -1).unwrap();
        assert_eq!(r.kicks(0), MAX_KICKS_PER_SEND);
        // Zero-copy with the flag clear: the driver is draining the ring.
        let mut r = rig_mb(cfg(8, 2048), true, true);
        r.path.queues[0].zero_copy = true;
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        // Flag clear: the kernel is draining the ring on its own.
        r.send(&[(n, fill(20, 1))], -1).unwrap();
        assert_eq!(r.kicks(0), 0);
        r.path.service();
        assert_eq!(r.kicks(0), 0);
        assert!(r.path.tx_pending());
        // Flag set: kicked, as a socket without need-wakeup always is.
        r.k[0]
            .tx
            .set_flags(crate::af_xdp::ring::XDP_RING_NEED_WAKEUP);
        r.path.service();
        assert_eq!(r.kicks(0), 1);
        r.send(&[(n, fill(20, 2))], -1).unwrap();
        assert_eq!(r.kicks(0), MAX_KICKS_PER_SEND);
        // Without need-wakeup the flag is not consulted.
        let mut r = rig_mb(cfg(8, 2048), true, false);
        r.path.queues[0].zero_copy = true;
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(20, 1))], -1).unwrap();
        assert_eq!(r.kicks(0), MAX_KICKS_PER_SEND);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn the_fill_ring_is_woken_only_when_flagged_on_need_wakeup_sockets() {
        let mut r = rig_mb(cfg(8, 2048), true, true);
        assert!(!r.path.queues[0].wake_fill());
        r.k[0]
            .fill
            .set_flags(crate::af_xdp::ring::XDP_RING_NEED_WAKEUP);
        assert!(r.path.queues[0].wake_fill());
        r.path.queues[0].need_wakeup = false;
        assert!(!r.path.queues[0].wake_fill());
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn the_longest_tx_frame_is_one_chunk_or_two_with_multi_buffer() {
        let mut r = rig_mb(cfg(8, 2048), false, false);
        assert_eq!(r.path.queues[0].max_tx_frame(), 2048);
        assert!(!r.path.queues[0].multi_buffer());
        assert!(!r.path.queues[0].need_wakeup());
        r.path.queues[0].sg = true;
        r.path.queues[0].need_wakeup = true;
        assert_eq!(r.path.queues[0].max_tx_frame(), 4096);
        assert!(r.path.queues[0].multi_buffer());
        assert!(r.path.queues[0].need_wakeup());
    }

    // ---- martian sources and UDP checksums (security follow-up to #537) ----

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn martian_sources_and_own_addresses_are_dropped_and_counted() {
        let mut r = rig_fds(
            "[::]:4500",
            &[LOCAL, "2001:db8::1", "fe80::1"],
            cfg(64, 2048),
            &[None],
            0,
        );
        let martians = [
            ("127.0.0.1:5555", "10.0.0.1:4500"),
            ("0.0.0.0:5555", "10.0.0.1:4500"),
            ("224.0.0.9:5555", "10.0.0.1:4500"),
            ("255.255.255.255:5555", "10.0.0.1:4500"),
            ("240.1.2.3:5555", "10.0.0.1:4500"),
            ("169.254.7.7:5555", "10.0.0.1:4500"),
            // This host's own address.
            ("10.0.0.1:5555", "10.0.0.1:4500"),
            ("[::1]:5555", "[2001:db8::1]:4500"),
            ("[::]:5555", "[2001:db8::1]:4500"),
            ("[ff02::1]:5555", "[2001:db8::1]:4500"),
            ("[::ffff:10.0.0.7]:5555", "[2001:db8::1]:4500"),
            ("[::10.0.0.7]:5555", "[2001:db8::1]:4500"),
            ("[fe80::7]:5555", "[2001:db8::1]:4500"),
            ("[2001:db8::1]:5555", "[2001:db8::1]:4500"),
        ];
        let frames: Vec<_> = martians
            .iter()
            .map(|(s, d)| (None, udp_frame(s, d, b"spoof")))
            .collect();
        r.rx(0, &frames);
        assert!(r.recv(32).is_empty(), "no martian is delivered");
        assert_eq!(ld(&r.c().rx_martian), martians.len() as u64);
        assert_eq!(ld(&r.c().rx_malformed), 0);
        assert_eq!(ld(&r.c().rx_packets), 0);
        // Ordinary sources still arrive, and a link-local source does when
        // it was sent to this host's link-local address.
        r.rx(
            0,
            &[
                (None, udp_frame("198.51.100.7:5555", "10.0.0.1:4500", b"a")),
                (
                    None,
                    udp_frame("[2001:db8::7]:5555", "[2001:db8::1]:4500", b"b"),
                ),
                (None, udp_frame("[fe80::7]:5555", "[fe80::1]:4500", b"c")),
            ],
        );
        assert_eq!(r.recv(8).len(), 3);
        assert_eq!(ld(&r.c().rx_martian), martians.len() as u64);
        // Every chunk went back to the fill ring.
        assert_eq!(r.k[0].fill.len(), 64);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn datagrams_with_a_bad_udp_checksum_are_dropped_and_counted() {
        let mut r = rig_fds(
            "[::]:4500",
            &[LOCAL, "2001:db8::1"],
            cfg(16, 2048),
            &[None],
            0,
        );
        let mut f4 = udp_frame("198.51.100.7:5555", "10.0.0.1:4500", b"payload");
        let mut f6 = udp_frame("[2001:db8::7]:5555", "[2001:db8::1]:4500", b"payload");
        let last4 = f4.len() - 1;
        f4[last4] ^= 0x40;
        let last6 = f6.len() - 1;
        f6[last6] ^= 0x40;
        // IPv6 with no checksum at all.
        let mut z6 = udp_frame("[2001:db8::7]:5555", "[2001:db8::1]:4500", b"payload");
        z6[14 + 40 + 6..14 + 40 + 8].fill(0);
        // IPv4 with none is fine.
        let mut z4 = udp_frame("198.51.100.7:5555", "10.0.0.1:4500", b"nosum");
        z4[14 + 20 + 6..14 + 20 + 8].fill(0);
        r.rx(0, &[(None, f4), (None, f6), (None, z6), (None, z4)]);
        assert_eq!(
            r.recv(8),
            vec![(b"nosum".to_vec(), sa("[::ffff:198.51.100.7]:5555"))]
        );
        assert_eq!(ld(&r.c().rx_bad_checksum), 3);
        assert_eq!(ld(&r.c().rx_malformed), 0);
        assert_eq!(ld(&r.c().rx_martian), 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_chain_is_staged_only_when_the_ring_has_room_for_every_descriptor() {
        // A kernel that completes frames before it takes them off the TX
        // ring: the chunk pool is free again while the ring is not, so the
        // ring's room is what limits staging.
        let n = sa("127.0.0.1:9");
        let fb = udp("127.0.0.1:0");
        for (on_ring, staged_big) in [(1usize, true), (2, false)] {
            let mut r = rig_mb(cfg(4, 2048), true, false);
            r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
            let first: Vec<_> = (0..on_ring).map(|i| (n, fill(10, i as u8))).collect();
            r.send(&first, fb.as_raw_fd()).unwrap();
            assert_eq!(r.k[0].tx.len() as usize, on_ring);
            // Complete those chunks without consuming the ring.
            let chunks: Vec<u64> = (0..on_ring)
                .map(|i| r.k[0].tx.slot_at(i as u32).addr)
                .collect();
            r.k[0].comp.produce(&chunks);
            r.path.service();
            assert_eq!(r.path.queues[0].tx_free.len(), 4);
            // A small frame, then a two-descriptor one: three slots needed,
            // 4 - on_ring free.
            r.send(&[(n, fill(10, 9)), (n, fill(2030, 7))], fb.as_raw_fd())
                .unwrap();
            assert_eq!(
                ld(&r.c().tx_multi_buffer),
                u64::from(staged_big),
                "{on_ring} on the ring"
            );
            assert_eq!(ld(&r.c().tx_ring_full), u64::from(!staged_big));
        }
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn staging_reaps_completions_only_when_the_pool_is_short() {
        let n = sa("127.0.0.1:9");
        let mut r = rig_mb(cfg(4, 2048), true, false);
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(10, 1)), (n, fill(10, 2))], -1).unwrap();
        let on_ring = r.tx(0);
        // Both frames completed, not yet reaped: two chunks free, two on
        // the completion ring.
        r.k[0].comp.produce(&[on_ring[0].addr, on_ring[1].addr]);
        let q = &mut r.path.queues[0];
        assert_eq!(q.tx_free.len(), 2);
        let mut done = Done::default();
        // Exactly enough for a two-descriptor frame: the completions stay
        // where they are.
        assert_eq!(
            q.stage_tx(2030, 2072, &mut done, |b| Some(b.len().min(2072))),
            Ok(2)
        );
        assert_eq!((done.packets, r.k[0].comp.len()), (0, 2));
        // Short by one for the next: now they are reaped.
        let q = &mut r.path.queues[0];
        assert_eq!(
            q.stage_tx(10, 52, &mut done, |b| Some(b.len().min(52))),
            Ok(1)
        );
        assert_eq!((done.packets, r.k[0].comp.len()), (2, 0));
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_frame_built_shorter_than_reserved_counts_the_chunks_it_took() {
        let mut r = rig_mb(cfg(4, 2048), true, false);
        let q = &mut r.path.queues[0];
        let mut done = Done::default();
        // Reserved for two chunks, built into one.
        assert_eq!(
            q.stage_tx(10, 2072, &mut done, |b| Some(b.len().min(52))),
            Ok(1)
        );
        assert_eq!((q.tx_pending.len(), q.tx_free.len()), (1, 3));
        assert_eq!(q.tx_pending[0].len, 52);
        assert_eq!(q.tx_payload[q.chunk_index(q.tx_pending[0].addr)], 10);
        // Built into both: the second is a continuation.
        assert_eq!(q.stage_tx(2030, 2072, &mut done, |b| Some(b.len())), Ok(2));
        assert_eq!((q.tx_pending.len(), q.tx_free.len()), (3, 1));
        assert_eq!(q.tx_payload[q.chunk_index(q.tx_pending[1].addr)], 2030);
        assert_eq!(q.tx_payload[q.chunk_index(q.tx_pending[2].addr)], TX_CONT);
    }

    /// Backdate queue `q`'s no-progress clock: every chunk the kernel holds
    /// got there `TX_NO_PROGRESS` ago, and it was nudged a grace ago.
    fn age_out(q: &mut XskQueue) {
        let now = std::time::Instant::now();
        for b in &mut q.tx_age.batches {
            b.1 = now - TX_NO_PROGRESS;
        }
        q.tx_age.nudged_at = Some(now - TX_NUDGE_GRACE);
    }

    /// The rig with one frame left on its TX ring (the fake kernel takes
    /// nothing), the no-progress clock backdated past the limit and nudge.
    fn wedged_rig(n: SocketAddr) -> Rig {
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(10, 1))], -1).unwrap();
        assert_eq!(r.path.queues[0].tx_age.batches.len(), 1);
        age_out(&mut r.path.queues[0]);
        r
    }

    #[test]
    fn the_tx_age_dates_the_oldest_chunk_the_kernel_holds() {
        use TxProgress::{Fine, Nudge, Wedged};
        let t = std::time::Instant::now();
        let ms = std::time::Duration::from_millis;
        let mut a = TxAge::default();
        // Nothing held: fine, however long.
        assert_eq!(a.verdict(t + TX_NO_PROGRESS * 9), Fine);
        a.submit(0, 0, t);
        assert!(a.batches.is_empty(), "an empty push is no batch");
        // Two batches: 3 descriptors (2 frames), then 1 (1 frame).
        a.submit(3, 2, t);
        a.submit(1, 1, t + ms(500));
        assert_eq!(a.stranded(), 3);
        let edge = t + TX_NO_PROGRESS;
        assert_eq!(a.verdict(edge - ms(1)), Fine);
        assert_eq!(a.nudged_at, None);
        // At the limit: nudge once, then the grace.
        assert_eq!(a.verdict(edge), Nudge);
        assert_eq!(a.nudged_at, Some(edge));
        assert_eq!(a.verdict(edge + TX_NUDGE_GRACE - ms(1)), Fine);
        // Part of the first batch completed: progress, but it is still the
        // oldest held, so it still dates the clock.
        a.complete(2, 1);
        assert_eq!((a.batches.len(), a.nudged_at), (2, None));
        assert_eq!(a.verdict(edge), Nudge);
        // The rest of it: the second batch dates the clock now.
        a.complete(1, 1);
        assert_eq!(a.batches.len(), 1);
        assert_eq!(a.verdict(edge + ms(499)), Fine);
        assert_eq!(a.verdict(edge + ms(500)), Nudge);
        // Past the grace with nothing completed: wedged, its stranded
        // datagrams counted once per episode.
        let late = edge + ms(500) + TX_NUDGE_GRACE;
        assert_eq!(a.verdict(late), Wedged(1));
        assert_eq!(a.verdict(late + TX_STALL), Wedged(0));
        assert_eq!(a.stranded(), 1);
        // A hard error restarts the clock for what is held.
        a.restart(late);
        assert_eq!(a.nudged_at, None);
        assert_eq!(a.verdict(late + TX_NO_PROGRESS - ms(1)), Fine);
        // Completion ends the episode: the next stall counts again.
        a.complete(1, 1);
        assert!(a.batches.is_empty());
        a.submit(2, 2, late);
        a.nudged_at = Some(late);
        assert_eq!(a.verdict(late + TX_NO_PROGRESS), Wedged(2));
        // Completions of nothing change nothing.
        a.complete(0, 0);
        assert_eq!((a.completed, a.counted_upto), (4, 5));
        // A trickle (one completion) does not make the rest count again;
        // a frame sent after the count does.
        a.complete(1, 1);
        a.nudged_at = Some(late);
        assert_eq!(a.verdict(late + TX_NO_PROGRESS), Wedged(0));
        a.submit(1, 1, late);
        assert_eq!(a.verdict(late + TX_NO_PROGRESS), Wedged(1));
        // Written off: nothing held, nothing counted again, and a late
        // completion of a written-off chunk does not run ahead of what was
        // submitted.
        a.write_off();
        assert!(a.batches.is_empty() && a.stranded() == 0);
        assert_eq!(a.nudged_at, None);
        a.complete(1, 1);
        assert_eq!((a.completed, a.submitted), (7, 7));
        assert_eq!(a.frames_completed, a.frames_submitted);
        a.submit(1, 1, late);
        assert_eq!(a.batches.len(), 1, "the probe's frame is held");
        // Nothing held clears a nudge.
        let mut b = TxAge {
            nudged_at: Some(t),
            ..TxAge::default()
        };
        assert_eq!(b.verdict(t), Fine);
        assert_eq!(b.nudged_at, None);
    }

    #[test]
    fn tx_notes_are_rate_limited_and_recover_only_after_a_noted_stall() {
        let t = std::time::Instant::now();
        let stall = |q| TxRingNote::Stalled {
            queue: q,
            cause: TxStallCause::NoProgress,
            stranded: 1,
        };
        let mut n = TxNotes::default();
        // Progress with nothing noted: no note.
        n.progress(4);
        assert!(n.pending.is_empty());
        n.stalled(t, stall(4));
        // Stalled again before recovering: one note.
        n.stalled(t + TX_NOTE_EVERY * 2, stall(4));
        n.progress(4);
        n.progress(4);
        assert_eq!(n.pending, vec![stall(4), TxRingNote::Draining { queue: 4 }]);
        n.pending.clear();
        // Within the minute: neither the stall nor its recovery.
        n.stalled(
            t + TX_NOTE_EVERY - std::time::Duration::from_millis(1),
            stall(4),
        );
        n.progress(4);
        assert!(n.pending.is_empty());
        // A minute on: noted again.
        n.stalled(t + TX_NOTE_EVERY, stall(4));
        assert_eq!(n.pending, vec![stall(4)]);
    }

    /// A stop while a busy queue is being bound again ends the retries at
    /// the next try, not after all of them, and no copy-mode fallback runs.
    #[test]
    fn a_stop_during_the_busy_wait_ends_it_at_the_next_try() {
        let stop = std::cell::Cell::new(false);
        let retry = super::super::BusyRetry {
            tries: 25,
            pause: std::time::Duration::from_millis(1),
            deadline: None,
        };
        let mut calls = 0;
        let r: io::Result<((), Option<io::Error>)> =
            open_busy_tolerant(None, &retry, &|| stop.get(), false, |_| {
                calls += 1;
                if calls == 2 {
                    stop.set(true); // SIGTERM arrives during the wait
                }
                Err(io::Error::from_raw_os_error(libc::EBUSY))
            });
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(calls, 2, "no bind after the stop");
    }

    /// The deadline ends a busy wait that would otherwise run all its tries,
    /// the copy-mode fallback included (both phases share it).
    #[test]
    fn the_deadline_ends_a_busy_wait() {
        let started = std::time::Instant::now();
        let retry = super::super::BusyRetry {
            tries: 1000,
            pause: std::time::Duration::from_millis(5),
            deadline: Some(started + std::time::Duration::from_millis(30)),
        };
        let mut calls = 0;
        let r: io::Result<((), Option<io::Error>)> =
            open_busy_tolerant(None, &retry, &|| false, false, |_| {
                calls += 1;
                Err(io::Error::from_raw_os_error(libc::EBUSY))
            });
        assert!(super::super::is_busy(&r.unwrap_err()));
        assert!(calls < 1000);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "1000 tries 5 ms apart would take 5 s, twice"
        );
    }

    #[test]
    fn a_ring_is_spun_on_only_for_tx_spin_without_progress() {
        let t = std::time::Instant::now();
        assert!(spin_worthy(None, t), "never moved: not known to be stuck");
        assert!(spin_worthy(Some(t), t));
        assert!(spin_worthy(
            Some(t),
            t + TX_SPIN - std::time::Duration::from_micros(1)
        ));
        assert!(!spin_worthy(Some(t), t + TX_SPIN));
        // A clock that went backwards is not a long wait.
        assert!(spin_worthy(Some(t + TX_SPIN), t));
        assert!(TX_SPIN < TX_NO_PROGRESS);
    }

    /// The shard loop sleeps (rather than spinning a core) on a ring that has
    /// not moved for `TX_SPIN`, yet `service` still kicks it each wakeup, and
    /// it is not stalled until `TX_NO_PROGRESS`; progress makes it spin again.
    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_ring_that_stopped_moving_lets_the_shard_sleep_between_kicks() {
        let n = udp("127.0.0.1:0").local_addr().unwrap();
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(10, 1))], -1).unwrap();
        assert!(
            r.path.queues[0].tx_moved.is_some(),
            "frames on an idle ring"
        );
        // Just queued, the fake kernel took nothing yet: spin. (Set the
        // clock rather than rely on the test running within TX_SPIN.)
        r.path.queues[0].tx_moved = Some(std::time::Instant::now());
        assert!(r.path.tx_pending());
        r.path.queues[0].tx_moved = Some(std::time::Instant::now() - TX_SPIN);
        assert!(!r.path.tx_pending(), "no progress for TX_SPIN: sleep");
        // What the loop spun on before #584's TX_SPIN: frames still on a
        // ring that is not stalled, which held for the 2.2 s until the
        // no-progress stall (a ring that stops without a kick error).
        assert!(r.path.queues[0].tx_outstanding(), "the old spin condition");
        assert!(!r.path.queues[0].stalled());
        // More frames onto the stuck ring do not restart the spin.
        r.send(&[(n, fill(11, 2))], -1).unwrap();
        assert!(!r.path.tx_pending(), "a stuck ring stays stuck");
        let _ = r.kicks(0); // reading them clears the count
        r.path.service();
        assert_eq!(r.kicks(0), 1, "still kicked on wakeup");
        assert!(!r.path.queues[0].stalled());
        assert_eq!(ld(&r.c().tx_errors), 0);
        // Frames that went onto the ring set the clock; so does progress,
        // and the loop spins again on what is left.
        r.path.queues[0].tx_moved = Some(std::time::Instant::now());
        assert!(r.path.tx_pending());
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn the_no_progress_check_nudges_then_stalls_and_runs_through_the_stall() {
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        let mut done = Done::default();
        let t = std::time::Instant::now();
        // Nothing held: never stalls.
        assert!(!r.path.queues[0].no_progress(t + TX_NO_PROGRESS * 9, &mut done));
        // The fake kernel takes nothing off the ring and completes nothing.
        r.send(&[(sa("127.0.0.1:9"), fill(10, 1))], -1).unwrap();
        // Drains the send's kicks.
        r.kicks(0);
        let q = &mut r.path.queues[0];
        let since = q.tx_age.batches[0].1;
        let edge = since + TX_NO_PROGRESS;
        assert!(!q.no_progress(edge - std::time::Duration::from_millis(1), &mut done));
        // At the limit: one kick to nudge it, no stall yet.
        assert!(!q.no_progress(edge, &mut done));
        assert!(!q.stalled());
        assert_eq!(r.kicks(0), 1, "the nudge");
        let q = &mut r.path.queues[0];
        assert!(!q.no_progress(edge + TX_NUDGE_GRACE / 2, &mut done));
        assert_eq!(r.kicks(0), 0, "nudged once");
        let q = &mut r.path.queues[0];
        let late = edge + TX_NUDGE_GRACE;
        assert!(q.no_progress(late, &mut done));
        assert_eq!(q.stalled_until, Some(late + TX_STALL));
        assert_eq!(done.wedged, 1, "the one datagram left with the kernel");
        assert_eq!(
            q.tx_notes.pending,
            vec![TxRingNote::Stalled {
                queue: q.queue_id,
                cause: TxStallCause::NoProgress,
                stranded: 1
            }]
        );
        // Still wedged when the stall runs out: stalled again at once,
        // counted and noted once.
        q.stalled_until = None;
        assert!(q.no_progress(late + TX_STALL, &mut done));
        assert_eq!(done.wedged, 1);
        assert_eq!(q.tx_notes.pending.len(), 1);
        // A hard kick error restarts the clock and is noted only if no
        // stall is pending a recovery note.
        q.hard_stall(late, &io::Error::from_raw_os_error(libc::ENETDOWN));
        assert_eq!(q.tx_age.batches[0].1, late);
        assert_eq!(q.tx_notes.pending.len(), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_hard_kick_error_notes_its_cause_and_the_datagrams_held() {
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.path.queues[0].kick = kick_enetdown;
        let n = sa("127.0.0.1:9");
        let _ = r.send(&[(n, fill(10, 1)), (n, fill(11, 2))], -1);
        let q = r.path.queues[0].queue_id;
        assert_eq!(
            r.path.drain_tx_notes(),
            vec![TxRingNote::Stalled {
                queue: q,
                cause: TxStallCause::KickError(
                    io::Error::from_raw_os_error(libc::ENETDOWN).to_string()
                ),
                stranded: 2
            }]
        );
        assert!(r.path.drain_tx_notes().is_empty(), "drained");
        // The ring completes again: the recovery note.
        r.path.queues[0].stalled_until = None;
        r.path.queues[0].kick = kick_sendto;
        let tx = r.tx(0);
        r.k[0].comp.produce(&[tx[0].addr, tx[1].addr]);
        r.path.service();
        assert_eq!(
            r.path.drain_tx_notes(),
            vec![TxRingNote::Draining { queue: q }]
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_tx_ring_that_stops_draining_is_stalled_by_the_shard_loop_once() {
        let near = udp("127.0.0.1:0");
        let fb = udp("127.0.0.1:0");
        let n = near.local_addr().unwrap();
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        // Three datagrams with the kernel: all three are counted, not 1.
        r.send(&[(n, fill(10, 1)), (n, fill(20, 7)), (n, fill(21, 8))], -1)
            .unwrap();
        age_out(&mut r.path.queues[0]);
        r.path.service();
        assert!(r.path.queues[0].stalled());
        assert!(!r.path.tx_pending());
        assert_eq!(ld(&r.c().tx_errors), 3);
        assert_eq!(r.path.drain_tx_notes().len(), 1);
        let until = r.path.queues[0].stalled_until;
        // While stalled: new datagrams go on the kernel socket, and the
        // stall is neither pushed out nor counted again.
        r.send(&[(n, fill(11, 2))], fb.as_raw_fd()).unwrap();
        assert_eq!(got_n(&near, 1), vec![11]);
        assert_eq!(ld(&r.c().tx_stalled), 1);
        assert_eq!(ld(&r.c().tx_errors), 3);
        assert_eq!(r.path.queues[0].stalled_until, until);
        r.path.service();
        assert_eq!(ld(&r.c().tx_errors), 3);
        assert_eq!(r.path.queues[0].stalled_until, until);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_ring_still_wedged_after_its_stall_gets_nothing_new() {
        let near = udp("127.0.0.1:0");
        let fb = udp("127.0.0.1:0");
        let n = near.local_addr().unwrap();
        let mut r = wedged_rig(n);
        r.path.service();
        assert_eq!(ld(&r.c().tx_errors), 1);
        let on_ring = r.k[0].tx.len();
        // The stall runs out; the probe kick succeeds (a wedged ring says
        // nothing), but the ring still made no progress: stalled again
        // before the batch is staged, and the batch goes on the kernel
        // socket. The same stranded datagram is not counted twice.
        r.path.queues[0].stalled_until =
            Some(std::time::Instant::now() - std::time::Duration::from_millis(1));
        r.send(&[(n, fill(12, 3))], fb.as_raw_fd()).unwrap();
        assert_eq!(got_n(&near, 1), vec![12]);
        assert_eq!(r.k[0].tx.len(), on_ring);
        assert!(r.path.queues[0].stalled());
        assert_eq!(ld(&r.c().tx_errors), 1);
        assert_eq!(ld(&r.c().tx_stalled), 1);
        assert_eq!(r.path.drain_tx_notes().len(), 1, "one note per episode");
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_wedged_ring_found_by_a_send_is_counted_by_it() {
        let n = sa("127.0.0.1:9");
        let mut r = wedged_rig(n);
        r.send(&[(n, fill(13, 4))], -1).unwrap();
        assert!(r.path.queues[0].stalled());
        // The held datagram and the one just put on the ring.
        assert_eq!(ld(&r.c().tx_errors), 2);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_driver_that_takes_descriptors_and_never_completes_is_stalled() {
        let n = sa("127.0.0.1:9");
        let mut r = wedged_rig(n);
        // The kernel takes the frame off the ring, never completing it:
        // nothing is outstanding on the ring, but the chunk still ages, so
        // the idle shard loop stalls the ring.
        let _ = r.tx(0);
        assert_eq!(r.path.queues[0].tx.outstanding(), 0);
        r.path.service();
        assert!(r.path.queues[0].stalled());
        assert_eq!(ld(&r.c().tx_errors), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_lost_completion_does_not_latch_the_stall() {
        let near = udp("127.0.0.1:0");
        let fb = udp("127.0.0.1:0");
        let n = near.local_addr().unwrap();
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        // Two frames taken off the ring; the kernel completes the second
        // and loses the first's completion.
        r.send(&[(n, fill(10, 1))], -1).unwrap();
        r.send(&[(n, fill(11, 2))], -1).unwrap();
        let tx = r.tx(0);
        assert_eq!(tx.len(), 2);
        r.k[0].comp.produce(&[tx[1].addr]);
        r.path.service();
        assert_eq!(ld(&r.c().tx_packets), 1);
        // The count says one is still held: stalled.
        age_out(&mut r.path.queues[0]);
        r.path.service();
        assert!(r.path.queues[0].stalled());
        assert_eq!(ld(&r.c().tx_errors), 1);
        // The stall runs out with the ring empty: the shard loop writes the
        // held chunk off instead of stalling again.
        r.path.queues[0].stalled_until =
            Some(std::time::Instant::now() - std::time::Duration::from_millis(1));
        r.path.service();
        assert!(!r.path.queues[0].stalled());
        // New frames go on the ring again, and their completion is the
        // recovery.
        r.path.drain_tx_notes();
        r.send(&[(n, fill(12, 3))], fb.as_raw_fd()).unwrap();
        assert_eq!(ld(&r.c().tx_stalled), 0);
        let tx = r.tx(0);
        assert_eq!(tx.len(), 1);
        r.k[0].comp.produce(&[tx[0].addr]);
        r.path.service();
        assert_eq!(ld(&r.c().tx_packets), 2);
        assert!(r.path.queues[0].tx_age.batches.is_empty());
        assert_eq!(ld(&r.c().tx_errors), 1);
    }

    /// Let queue 0's stall run out.
    fn expire(r: &mut Rig) {
        r.path.queues[0].stalled_until =
            Some(std::time::Instant::now() - std::time::Duration::from_millis(1));
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_driver_that_never_completes_loses_one_datagram_per_stall() {
        let near = udp("127.0.0.1:0");
        let fb = udp("127.0.0.1:0");
        let n = near.local_addr().unwrap();
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        // The driver takes every frame and completes none.
        r.send(&[(n, fill(1, 1))], fb.as_raw_fd()).unwrap();
        assert_eq!(r.tx(0).len(), 1);
        age_out(&mut r.path.queues[0]);
        r.path.service();
        assert!(r.path.queues[0].stalled());
        let mut on_ring = 1;
        let mut delivered = 0;
        for round in 0..3u8 {
            // The stall runs out: written off, one probe frame allowed.
            expire(&mut r);
            r.path.service();
            assert!(!r.path.queues[0].stalled(), "round {round}");
            let batch: Vec<_> = (0..5).map(|i| (n, fill(10 + i, round))).collect();
            r.send(&batch, fb.as_raw_fd()).unwrap();
            // A second send while the probe is out: all on the kernel socket.
            r.send(&[(n, fill(20, round))], fb.as_raw_fd()).unwrap();
            let took = r.tx(0).len();
            assert_eq!(took, 1, "round {round}: only the probe goes on the ring");
            on_ring += took;
            delivered += 5;
            assert_eq!(got_n(&near, 5).len(), 5);
            age_out(&mut r.path.queues[0]);
            r.path.service();
            assert!(r.path.queues[0].stalled(), "round {round}");
        }
        // Lost: what the ring took, one per stall, each counted once.
        assert_eq!(on_ring, 4);
        assert_eq!(ld(&r.c().tx_errors), 4);
        assert_eq!(ld(&r.c().tx_stalled), delivered);
        assert_eq!(ld(&r.c().tx_packets), 0);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn every_chunk_lost_is_noted_once_and_a_late_completion_is_no_recovery() {
        let near = udp("127.0.0.1:0");
        let fb = udp("127.0.0.1:0");
        let n = near.local_addr().unwrap();
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        let pool = r.path.queues[0].tx_pool;
        let batch: Vec<_> = (0..pool).map(|i| (n, fill(30, i as u8))).collect();
        r.send(&batch, fb.as_raw_fd()).unwrap();
        let tx = r.tx(0);
        assert_eq!(tx.len(), pool, "every TX chunk with the kernel");
        age_out(&mut r.path.queues[0]);
        r.path.service();
        assert!(r.path.queues[0].stalled());
        r.path.drain_tx_notes();
        expire(&mut r);
        r.path.service();
        let q = r.path.queues[0].queue_id;
        assert_eq!(
            r.path.drain_tx_notes(),
            vec![TxRingNote::ChunksLost {
                queue: q,
                chunks: pool as u64
            }]
        );
        // No chunk left: the kernel socket, counted as ring full.
        r.send(&[(n, fill(31, 1))], fb.as_raw_fd()).unwrap();
        assert_eq!(got_n(&near, 1), vec![31]);
        assert_eq!(ld(&r.c().tx_ring_full), 1);
        // One written-off chunk completes late: back in the pool, but not
        // progress (no recovery note, no packet counted, still probing).
        r.k[0].comp.produce(&[tx[0].addr]);
        r.path.service();
        let q0 = &r.path.queues[0];
        assert_eq!(q0.tx_free.len(), 1);
        assert!(q0.probing);
        assert_eq!(ld(&r.c().tx_packets), 0);
        assert!(r.path.drain_tx_notes().is_empty());
        // The probe goes out on that chunk; its completion is the recovery.
        r.send(&[(n, fill(32, 2))], fb.as_raw_fd()).unwrap();
        let probe = r.tx(0);
        assert_eq!(probe.len(), 1);
        r.k[0].comp.produce(&[probe[0].addr]);
        r.path.service();
        assert!(!r.path.queues[0].probing);
        assert_eq!(ld(&r.c().tx_packets), 1);
        assert_eq!(
            r.path.drain_tx_notes(),
            vec![TxRingNote::Draining { queue: q }]
        );
    }

    #[test]
    fn a_note_is_due_again_exactly_one_minute_on() {
        let t0 = std::time::Instant::now();
        let lost = || TxRingNote::ChunksLost {
            queue: 0,
            chunks: 1,
        };
        let stall = || TxRingNote::Stalled {
            queue: 0,
            cause: TxStallCause::KickError(String::new()),
            stranded: 0,
        };
        let mut n = TxNotes::default();
        n.chunks_lost(t0, lost());
        n.chunks_lost(
            t0 + TX_NOTE_EVERY - std::time::Duration::from_millis(1),
            lost(),
        );
        assert_eq!(n.pending.len(), 1);
        n.chunks_lost(t0 + TX_NOTE_EVERY, lost());
        assert_eq!(n.pending.len(), 2);
        let mut n = TxNotes::default();
        n.stalled(t0, stall());
        n.noted = false;
        n.stalled(
            t0 + TX_NOTE_EVERY - std::time::Duration::from_millis(1),
            stall(),
        );
        assert_eq!(n.pending.len(), 1);
        n.stalled(t0 + TX_NOTE_EVERY, stall());
        assert_eq!(n.pending.len(), 2);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn every_chunk_lost_is_noted_once_per_episode_and_once_a_minute() {
        let near = udp("127.0.0.1:0");
        let fb = udp("127.0.0.1:0");
        let n = near.local_addr().unwrap();
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        let pool = r.path.queues[0].tx_pool;
        let batch: Vec<_> = (0..pool).map(|i| (n, fill(30, i as u8))).collect();
        r.send(&batch, fb.as_raw_fd()).unwrap();
        let tx = r.tx(0);
        age_out(&mut r.path.queues[0]);
        r.path.service();
        expire(&mut r);
        r.path.service();
        let lost = |r: &mut Rig| {
            r.path
                .drain_tx_notes()
                .into_iter()
                .filter(|n| matches!(n, TxRingNote::ChunksLost { .. }))
                .count()
        };
        assert_eq!(lost(&mut r), 1);
        // A second write-off while every chunk is still lost: not again.
        r.path.queues[0].write_off();
        assert_eq!(lost(&mut r), 0);
        // One chunk comes back late, goes out as the probe and is lost
        // again: a new episode, but within the minute, so not noted.
        r.k[0].comp.produce(&[tx[0].addr]);
        r.path.service();
        assert!(!r.path.queues[0].all_lost_noted);
        r.send(&[(n, fill(31, 1))], fb.as_raw_fd()).unwrap();
        assert_eq!(r.tx(0).len(), 1);
        age_out(&mut r.path.queues[0]);
        r.path.service();
        assert!(r.path.queues[0].stalled());
        expire(&mut r);
        r.path.service();
        assert!(r.path.queues[0].all_lost_noted);
        assert_eq!(lost(&mut r), 0, "rate-limited");
        // The same a minute after the last note: noted.
        let q = &mut r.path.queues[0];
        q.tx_notes.last_lost = q.tx_notes.last_lost.map(|t| t - TX_NOTE_EVERY);
        q.all_lost_noted = false;
        q.write_off();
        assert_eq!(lost(&mut r), 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_completion_after_the_stall_ran_out_but_before_the_probe_is_no_recovery() {
        let n = sa("127.0.0.1:9");
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(1, 1))], -1).unwrap();
        let held = r.tx(0);
        age_out(&mut r.path.queues[0]);
        r.path.service();
        assert!(r.path.queues[0].stalled());
        r.path.drain_tx_notes();
        // The stall has run out (not stalled any more) but nothing probed
        // it yet when the held frame completes.
        expire(&mut r);
        assert!(!r.path.queues[0].stalled());
        r.k[0].comp.produce(&[held[0].addr]);
        r.path.service();
        assert_eq!(ld(&r.c().tx_packets), 1);
        assert!(r.path.drain_tx_notes().is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn the_recovery_line_waits_for_the_probe_to_complete() {
        let n = sa("127.0.0.1:9");
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(1, 1))], -1).unwrap();
        let held = r.tx(0);
        age_out(&mut r.path.queues[0]);
        r.path.service();
        assert!(r.path.queues[0].stalled());
        r.path.drain_tx_notes();
        // Written off; the probe goes out and is taken, not completed.
        expire(&mut r);
        r.path.service();
        r.send(&[(n, fill(2, 2))], -1).unwrap();
        let probe = r.tx(0);
        assert_eq!(probe.len(), 1);
        r.path.service();
        assert!(r.path.drain_tx_notes().is_empty(), "the probe is still out");
        // The written-off frame completes late: still no recovery.
        r.k[0].comp.produce(&[held[0].addr]);
        r.path.service();
        assert!(r.path.drain_tx_notes().is_empty(), "a late completion");
        assert!(r.path.queues[0].probing);
        // The probe completes: now.
        r.k[0].comp.produce(&[probe[0].addr]);
        r.path.service();
        let q = r.path.queues[0].queue_id;
        assert_eq!(
            r.path.drain_tx_notes(),
            vec![TxRingNote::Draining { queue: q }]
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn the_idle_probe_counts_a_hard_kick_error() {
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(sa("127.0.0.1:9"), fill(1, 1))], -1).unwrap();
        let _ = r.tx(0);
        age_out(&mut r.path.queues[0]);
        r.path.service();
        assert!(r.path.queues[0].stalled());
        let errors = ld(&r.c().tx_errors);
        // The stall runs out with the ring empty and the link down.
        r.path.queues[0].kick = kick_enetdown;
        expire(&mut r);
        r.path.service();
        assert!(r.path.queues[0].stalled());
        assert_eq!(ld(&r.c().tx_errors), errors + 1);
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn frames_handed_back_while_stalled_are_not_a_recovery() {
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.path.queues[0].kick = kick_enetdown;
        let n = sa("127.0.0.1:9");
        let _ = r.send(&[(n, fill(10, 1)), (n, fill(11, 2))], -1);
        assert!(r.path.queues[0].stalled());
        assert_eq!(r.path.drain_tx_notes().len(), 1, "the stall");
        // The link is down; the kernel hands the frames back while the ring
        // is still stalled: no "back on AF_XDP".
        let tx = r.tx(0);
        r.k[0].comp.produce(&[tx[0].addr, tx[1].addr]);
        r.path.service();
        assert!(r.path.queues[0].stalled());
        assert_eq!(ld(&r.c().tx_packets), 2);
        assert!(r.path.drain_tx_notes().is_empty());
        // Back up: the next completion after the stall is the recovery.
        r.path.queues[0].kick = kick_sendto;
        r.path.queues[0].stalled_until =
            Some(std::time::Instant::now() - std::time::Duration::from_millis(1));
        r.send(&[(n, fill(12, 3))], -1).unwrap();
        let tx = r.tx(0);
        r.k[0].comp.produce(&[tx[0].addr]);
        r.path.service();
        let q = r.path.queues[0].queue_id;
        assert_eq!(
            r.path.drain_tx_notes(),
            vec![TxRingNote::Draining { queue: q }]
        );
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_driver_that_completes_when_nudged_is_not_stalled() {
        let n = sa("127.0.0.1:9");
        let mut r = rig(1, cfg(8, 2048));
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(10, 1))], -1).unwrap();
        // Taken off the ring, held while idle (a lazy driver), past the
        // limit: the shard loop nudges instead of stalling.
        let tx = r.tx(0);
        let now = std::time::Instant::now();
        r.path.queues[0].tx_age.batches[0].1 = now - TX_NO_PROGRESS;
        r.kicks(0);
        r.path.service();
        assert!(!r.path.queues[0].stalled());
        assert_eq!(r.kicks(0), 1, "nudged");
        // It completes after the kick: progress, the clock and nudge clear.
        r.k[0].comp.produce(&[tx[0].addr]);
        r.path.queues[0].tx_age.nudged_at = Some(now - TX_NUDGE_GRACE);
        r.path.service();
        assert!(!r.path.queues[0].stalled());
        assert_eq!(ld(&r.c().tx_errors), 0);
        assert_eq!(ld(&r.c().tx_packets), 1);
        assert!(r.path.queues[0].tx_age.batches.is_empty());
        assert_eq!(r.path.queues[0].tx_age.nudged_at, None);
        // Long after: the next send's frame starts a new clock.
        r.send(&[(n, fill(14, 5))], -1).unwrap();
        assert!(!r.path.queues[0].stalled());
        assert_eq!(ld(&r.c().tx_errors), 0);
        // A completion with a frame still held moves the clock to it: the
        // newer frame is young, so no stall.
        let tx = r.tx(0);
        r.send(&[(n, fill(15, 6))], -1).unwrap();
        r.k[0].comp.produce(&[tx[0].addr]);
        r.path.queues[0].tx_age.batches[0].1 = std::time::Instant::now() - TX_NO_PROGRESS;
        r.path.queues[0].tx_age.nudged_at = Some(std::time::Instant::now() - TX_NUDGE_GRACE);
        r.path.service();
        assert!(!r.path.queues[0].stalled());
        assert_eq!(ld(&r.c().tx_errors), 0);
        assert_eq!(ld(&r.c().tx_packets), 2);
    }

    #[test]
    fn a_stall_ends_exactly_at_its_deadline() {
        let t = std::time::Instant::now();
        let d = std::time::Duration::from_millis(1);
        assert!(!stalled_at(None, t));
        assert!(stalled_at(Some(t + d), t));
        assert!(
            !stalled_at(Some(t), t),
            "the deadline itself is past the stall"
        );
        assert!(!stalled_at(Some(t), t + d));
    }

    #[test]
    fn only_shards_holding_a_queue_are_marked() {
        let per_shard: Vec<Vec<u8>> = vec![vec![1], vec![], vec![2, 3]];
        assert_eq!(shards_with_queues(&per_shard), [true, false, true]);
        assert!(shards_with_queues::<u8>(&[]).is_empty());
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn free_chunks_follow_the_rings_under_load() {
        // 8-entry rings: 8 RX chunks on the fill ring and 8 TX chunks free.
        let mut r = rig(1, cfg(8, 2048));
        assert_eq!(r.c().free_chunks_total(), None, "not published yet");
        assert_eq!(r.path.free_chunks(), 16);
        r.path.publish_kernel_stats();
        assert_eq!(r.c().free_chunks_total(), Some(16));

        // Frames arrive: the kernel took 3 chunks off the fill ring and
        // filled them; they are not free until the shard has read them.
        let to = "10.0.0.1:4500";
        let frames: Vec<_> = (0..3u8)
            .map(|i| (None, udp_frame("198.51.100.7:1", to, &[i])))
            .collect();
        r.rx(0, &frames);
        assert_eq!(r.path.free_chunks(), 13);
        // The kernel takes 2 more off the fill ring (still being filled).
        assert_eq!(r.k[0].fill.consume(2).len(), 2);
        assert_eq!(r.path.free_chunks(), 11);
        r.path.publish_kernel_stats();
        assert_eq!(r.c().free_chunks_total(), Some(11));
        // Read: the 3 go back on the fill ring.
        assert_eq!(r.recv(16).len(), 3);
        assert_eq!(r.path.free_chunks(), 14);

        // Sending: 2 frames take 2 TX chunks until the kernel completes them.
        let n = sa("127.0.0.1:9");
        r.set("127.0.0.1", Ok(hop(LOCAL, PEER_MAC)), false);
        r.send(&[(n, fill(10, 1)), (n, fill(20, 2))], -1).unwrap();
        assert_eq!(r.path.free_chunks(), 12);
        let tx = r.tx(0);
        assert_eq!(tx.len(), 2);
        assert_eq!(r.path.free_chunks(), 12, "on the wire, not yet completed");
        r.k[0].comp.produce(&[tx[0].addr, tx[1].addr]);
        r.path.service();
        assert_eq!(r.path.free_chunks(), 14);
        r.path.publish_kernel_stats();
        assert_eq!(r.c().free_chunks_total(), Some(14));
    }

    #[test]
    fn counters_cover_a_shard_count_only_with_both_slots() {
        let c = XdpCounters::new(2);
        assert!(c.covers(1));
        assert!(c.covers(2));
        assert!(!c.covers(3));
        let mut more_kernel = XdpCounters::new(2);
        more_kernel.kernel.push(Default::default());
        assert!(!more_kernel.covers(3), "a free-chunk slot is missing");
        let mut more_free = XdpCounters::new(2);
        more_free.free_chunks.push(AtomicU64::new(0));
        assert!(!more_free.covers(3), "a kernel slot is missing");
    }

    #[test]
    #[cfg_attr(miri, ignore = "sockets, memfd and mmap of an fd")]
    fn a_closed_paths_kernel_counts_carry_over() {
        let r = rig_fds("10.0.0.1:4500", &[LOCAL], cfg(8, 2048), &[Some(-1)], 1);
        let c = Arc::clone(r.path.counters());
        for a in &c.kernel[1] {
            a.store(5, Ordering::Relaxed);
        }
        for a in &c.kernel[0] {
            a.store(2, Ordering::Relaxed);
        }
        c.free_chunks[1].store(16, Ordering::Relaxed);
        let before = c.kernel_totals();
        assert_eq!(before.rx_dropped, 7);
        drop(r);
        // Shard 1's sockets closed: what they counted stays in the totals,
        // and their slot is free for the next path's sockets.
        assert_eq!(c.kernel_totals(), before);
        assert!(c.kernel[1].iter().all(|a| ld(a) == 0));
        assert!(c.kernel[0].iter().all(|a| ld(a) == 2));
        assert_eq!(c.free_chunks_total(), Some(0));
        c.kernel[1][0].store(1, Ordering::Relaxed);
        assert_eq!(c.kernel_totals().rx_dropped, 8);
    }

    #[test]
    fn xdp_counters_program_state_roundtrips_and_open_rejects_short_counters() {
        let c = XdpCounters::new(1);
        assert_eq!(c.program_state(), PROGRAM_UNKNOWN);
        c.set_program_state(PROGRAM_ATTACHED);
        assert_eq!(c.program_state(), PROGRAM_ATTACHED);
        c.set_program_state(PROGRAM_GONE);
        assert_eq!(c.program_state(), PROGRAM_GONE);
        c.set_program_state(PROGRAM_UNKNOWN);
        assert_eq!(c.program_state(), PROGRAM_UNKNOWN);

        let err = open_xdp_data_path_counting(
            "lo",
            2,
            None,
            0,
            "127.0.0.1:0".parse().unwrap(),
            false,
            cfg(8, 2048),
            Arc::new(XdpCounters::new(1)),
            &super::super::BusyRetry::STARTUP,
            &|| false,
        )
        .err()
        .expect("counters for 1 shard must be rejected when opening 2 shards");
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }
}
