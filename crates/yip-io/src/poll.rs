//! Single-threaded epoll-driven event loop for the yip data plane.
//!
//! `run_poll` drives both the UDP socket and TUN fd from a single OS thread,
//! eliminating the need for `Arc<Mutex<...>>` across two threads.  The caller
//! provides a [`Dispatch`] implementor that owns all mutable data-plane state.
//!
//! This module contains all Linux `epoll`/`fcntl` unsafe code for yipd.  Every
//! `unsafe` block carries a `// SAFETY:` comment explaining the invariants.

use std::io;
use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::time::Instant;

use crate::gso::UdpSegmentCmsg;
use crate::send_error::{count_dropped, DropReason};
use crate::send_error::{
    is_fatal_send, may_be_gso_unsupported, probe_plain, PlainProbe, RecvErrors,
};
use crate::{sockaddr_to_std, std_to_sockaddr, MAX_DATAGRAM_BATCH, MAX_WIRE_DATAGRAM};

pub use crate::batch::BatchUdpSocket;

/// A single-threaded data-plane dispatch interface.
///
/// Implementors hold all mutable state (AEAD session, FEC transport, codec,
/// auxiliary logs).  [`run_poll`] drives this trait from an `epoll` loop.
///
/// # Addressing (multipeer 2a seam)
///
/// `on_udp` is told the datagram's source address and every egress datagram
/// carries its own destination (see [`EgressDatagram::dst`]), so a future
/// multi-peer `Dispatch` can route by address. A single-peer implementor is
/// free to ignore `src` and stamp a fixed `dst` on everything it emits —
/// exactly what [`crate::poll`]'s test dispatches below do, and what
/// `yipd`'s `DataPlane` does until the Task 5 `PeerManager` lands.
pub trait Dispatch {
    /// Called when a UDP datagram arrives, with the address it came from.
    /// Returns what [`run_poll`] must forward (to TUN, back to UDP, both, or
    /// nothing). Datagrams to emit on UDP are appended directly to `out`.
    fn on_udp(
        &mut self,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
        out: &mut Vec<EgressDatagram>,
    ) -> DispatchOut<'_>;

    /// Called when a TUN frame arrives. Egress datagrams to send on the UDP
    /// socket are appended directly to `out` (zero-copy), each tagged with its
    /// FEC fate group and destination so a GSO-capable driver can coalesce safely
    /// (see [`EgressDatagram`]).
    fn on_tun(&mut self, inner: &[u8], now_ms: u64, out: &mut Vec<EgressDatagram>);

    /// Called once the TUN device has been drained, after a run of [`Self::on_tun`].
    /// Egress held back for the burst is appended to `out`.
    fn finish_tun(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}

    /// Called at least every 10 ms. Addressed feedback/keepalive datagrams to
    /// send on the UDP socket are appended directly to `out` (zero-copy).
    fn tick(&mut self, now_ms: u64, out: &mut Vec<EgressDatagram>);

    /// Whether the loop driving this should return `Ok(())` now, which every
    /// loop asks at least every 10 ms.
    fn should_stop(&self) -> bool {
        crate::signal::stop_requested()
    }

    /// Optional hook allowing `Dispatch` to recycle datagram buffers that were
    /// sent by `flush_tx`.
    fn recycle(&mut self, _batch: &mut Vec<EgressDatagram>) {}

    /// Optional: egress that needs no full [`Self::tick`] (copies, #522),
    /// sent when [`Self::next_flush_ms`] says it is due. The pipelined data
    /// plane calls it on its own deadline, apart from the tick cadence.
    fn flush_due(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}

    /// Optional: milliseconds from `now_ms` until [`Self::flush_due`] has
    /// something to send.
    fn next_flush_ms(&self, _now_ms: u64) -> Option<u64> {
        None
    }

    /// Optional: milliseconds from `now_ms` until something needs a full
    /// [`Self::tick`]. Defaults to [`Self::next_timeout_ms`]; a `Dispatch`
    /// with a [`Self::next_flush_ms`] leaves what `flush_due` sends out of it.
    fn next_tick_ms(&self, now_ms: u64) -> Option<u64> {
        self.next_timeout_ms(now_ms)
    }

    /// Optional next timeout hint in milliseconds from `now_ms`.
    /// When provided, [`run_poll`] clamps its epoll wait timeout to
    /// `min(10, delay)`.
    fn next_timeout_ms(&self, _now_ms: u64) -> Option<u64> {
        None
    }

    /// Drain pending decoded packets destined for TUN (e.g. from expired reorder deadlines).
    fn drain_tun(&mut self, _out: &mut Vec<Vec<u8>>) {}

    /// Optional raw file descriptor for an AF_XDP socket registered with the epoll reactor.
    fn xsk_fd(&self) -> Option<RawFd> {
        None
    }

    /// Optional hook called when the AF_XDP socket or its RX ring has packets ready.
    /// Implementations consume descriptors from their RX ring, dispatch payloads,
    /// replenish the fill ring, and push egress packets to `out`.
    /// Returns the number of packets processed.
    fn on_xsk(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) -> usize {
        0
    }

    /// Optional auxiliary fd (an epoll fd, say) [`run_poll`] watches for
    /// readability next to the UDP and TUN fds, queried once at start: the
    /// per-peer QUIC/TLS carriers (yipd #565) put their TCP sockets behind it.
    fn aux_fd(&self) -> Option<RawFd> {
        None
    }

    /// Called when [`Self::aux_fd`] is readable. Egress datagrams to send on
    /// the UDP socket are appended to `out`; decoded inner packets are handed
    /// back through [`Self::drain_tun`].
    fn on_aux(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}

    /// Optional pipeline hook: attach per-batch metadata before an inbound batch
    /// is handed to a worker thread (`StageWork::process(Direction::Inbound, ..)`).
    fn prepare_inbound_batch(&mut self, _batch: &mut crate::pipeline::Batch) {}

    /// Optional pipeline hook: process one item of an inbound batch after the
    /// worker thread returns it. Defaults to [`Self::on_udp`].
    fn on_udp_batch_item(
        &mut self,
        src: SocketAddr,
        batch: &mut crate::pipeline::Batch,
        index: usize,
        now_ms: u64,
        out: &mut Vec<EgressDatagram>,
    ) -> DispatchOut<'_> {
        self.on_udp(src, batch.packet(index), now_ms, out)
    }

    /// Optional pipeline hook: plan an outbound TUN batch before it is handed
    /// to a worker thread (`StageWork::process(Direction::Outbound, ..)`).
    /// Defaults to calling [`Self::on_tun`] per packet followed by
    /// [`Self::finish_tun`].
    fn prepare_outbound_batch(&mut self, batch: &mut crate::pipeline::Batch, now_ms: u64) {
        let crate::pipeline::Batch {
            count,
            lens,
            bufs,
            egress,
            ..
        } = batch;
        for i in 0..*count {
            self.on_tun(&bufs[i][..lens[i]], now_ms, egress);
        }
        self.finish_tun(now_ms, egress);
    }
}

/// The `fate` of padding and cover datagrams: no FEC object of their own,
/// but not 0 either, so a driver that sets control datagrams (`fate` 0:
/// handshakes, rekeys, gossip) apart counts them with data (the io_uring
/// DF-clear backlog). Sharing one fate, padding loses GSO coalescing: a GSO
/// send takes one datagram per fate, so a DAITA or cover burst goes as
/// separate skbs. A real FEC object 0xFFFF only loses coalescing with them.
pub const PADDING_FATE: u16 = u16::MAX;

/// One egress datagram: its destination, plus the FEC "fate group" it
/// belongs to.
///
/// GSO coalesces same-length, same-destination UDP datagrams into one
/// `UDP_SEGMENT` super-skb; under loss the whole skb is dropped/delayed as a
/// unit (segmentation is deferred to the receiver). Two datagrams that are
/// symbols of the same RaptorQ object must never share a skb — losing them
/// together can defeat FEC recovery for that object. `fate` is the RaptorQ
/// object id (source symbols and this object's repair symbols share it; a
/// different object gets a different value). A GSO-capable driver must
/// guarantee at most one datagram per distinct `fate` *and* per distinct
/// `dst` in any single coalesced send (datagrams to different peers must
/// never share a skb either). Non-GSO drivers ignore `fate`.
#[derive(Debug, Clone)]
pub struct EgressDatagram {
    pub fate: u16,
    pub dst: SocketAddr,
    pub bytes: Vec<u8>,
    /// Send this one datagram with DF clear, so the kernel and routers may
    /// fragment it (#538). For control-plane datagrams whose size yip cannot
    /// cut (handshake flights, gossip records, rendezvous registrations):
    /// the data sockets otherwise never fragment
    /// ([`crate::set_no_fragment`]). Data and MTU probes keep it `false`.
    /// Sent one by one, outside any batch.
    pub df_clear: bool,
}

impl AsRef<[u8]> for EgressDatagram {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// What [`run_poll`] must do after a call to [`Dispatch::on_udp`].
pub enum DispatchOut<'a> {
    /// Nothing to forward.
    None,
    /// Write this slice to the TUN device (decoded inner packet).
    Tun(&'a [u8]),
    /// Send these datagrams on the UDP socket (ARQ retransmits).
    Udp(&'a [EgressDatagram]),
    /// Write to TUN *and* send datagrams.
    Both(&'a [u8], &'a [EgressDatagram]),
    /// Write a contiguous batch of decoded inner packets to TUN.
    TunBatch(&'a [Vec<u8>]),
    /// Write a contiguous batch of packets to TUN *and* send datagrams on UDP.
    TunBatchThenUdp(&'a [Vec<u8>], &'a [EgressDatagram]),
}

// ── internal helpers ──────────────────────────────────────────────────────────

/// Set a file descriptor to non-blocking mode via `fcntl(O_NONBLOCK)`.
pub(crate) fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: `fd` is a valid open file descriptor supplied by the caller.
    // `fcntl(F_SETFL, O_NONBLOCK)` is a pure flag-set on the open-file
    // description; it cannot invalidate memory or cause UB.
    let rc = unsafe { libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Drain pending datagrams from `udp_fd` with `recvmmsg`, dispatching each and
/// forwarding the outcome. Loops until the socket is empty (recv_mmsg returns 0).
///
/// When `vnet_hdr` is set (kernel GSO/GRO offload active on the TUN fd),
/// decoded inner packets destined for TUN are pushed through `coalescer`
/// instead of written straight through: same-flow contiguous TCP segments
/// merge into one GSO super-frame, flushed once the whole UDP socket has been
/// drained for this call (not per recv burst) so a burst of same-flow packets
/// coalesces maximally. `!vnet_hdr` is byte-for-byte today's plain-write path.
#[expect(
    clippy::too_many_arguments,
    reason = "batch buffers (the GSO scratch `gso`, and the TUN-offload `vnet_hdr`/`coalescer` \
              state) are owned by run_poll and threaded through explicitly rather than bundled \
              into a struct, to keep the hot-path buffers' aliasing/lifetimes obvious"
)]
fn drain_udp(
    udp_fd: RawFd,
    tun_fd: RawFd,
    d: &mut impl Dispatch,
    now_ms: u64,
    bufs: &mut [[u8; MAX_WIRE_DATAGRAM]; MAX_DATAGRAM_BATCH],
    lens: &mut [usize; MAX_DATAGRAM_BATCH],
    srcs: &mut [SocketAddr; MAX_DATAGRAM_BATCH],
    tx: &mut Vec<EgressDatagram>,
    gso: &mut GsoScratch,
    vnet_hdr: bool,
    coalescer: &mut crate::tun_offload::Coalescer,
) -> io::Result<()> {
    let mut clock = BurstClock::new(Instant::now(), now_ms);
    let mut now_ms = now_ms;
    for _ in 0..MAX_UDP_BATCHES_PER_WAKE {
        let n = recv_mmsg(udp_fd, bufs, lens, srcs, &mut gso.rx_arena)?;
        if n == 0 {
            break; // socket drained
        }
        for i in 0..n {
            let dg = &bufs[i][..lens[i]];
            if let Some(ms) = clock.after_packets(1, Instant::now) {
                now_ms = ms;
            }
            let out = d.on_udp(srcs[i], dg, now_ms, tx);
            route_dispatch_out(
                out,
                |inner| write_to_tun(tun_fd, inner, vnet_hdr, coalescer),
                tx,
                &mut gso.recycle,
            );
        }
        flush_tx(udp_fd, tx, gso)?; // send any UDP replies for this recv burst
        d.recycle(&mut gso.recycle);
        if n < MAX_DATAGRAM_BATCH {
            break; // partial batch → socket drained
        }
    }
    if vnet_hdr {
        if let Some(frame) = coalescer.flush() {
            send_to_tun(tun_fd, frame);
        }
    }
    Ok(())
}

/// Route one [`Dispatch::on_udp`] result: inner packets go to `tun` in order,
/// datagrams are copied onto `tx` (TUN first where a variant has both).
/// Shared by [`drain_udp`] and the pipeline's ordered stage.
pub(crate) fn route_dispatch_out(
    out: DispatchOut<'_>,
    mut tun: impl FnMut(&[u8]),
    tx: &mut Vec<EgressDatagram>,
    recycle: &mut Vec<EgressDatagram>,
) {
    match out {
        DispatchOut::None => {}
        DispatchOut::Tun(inner) => tun(inner),
        DispatchOut::Udp(pkts) => copy_egress(pkts, tx, recycle),
        DispatchOut::Both(inner, pkts) => {
            tun(inner);
            copy_egress(pkts, tx, recycle);
        }
        DispatchOut::TunBatch(batch) => {
            for pkt in batch {
                tun(pkt);
            }
        }
        DispatchOut::TunBatchThenUdp(batch, pkts) => {
            for pkt in batch {
                tun(pkt);
            }
            copy_egress(pkts, tx, recycle);
        }
    }
}

/// Copy `pkts` onto `tx`, reusing buffers from `recycle` where it has any.
fn copy_egress(
    pkts: &[EgressDatagram],
    tx: &mut Vec<EgressDatagram>,
    recycle: &mut Vec<EgressDatagram>,
) {
    for s in pkts {
        let mut slot = recycle.pop().unwrap_or_else(|| EgressDatagram {
            fate: s.fate,
            dst: s.dst,
            bytes: Vec::with_capacity(crate::MAX_WIRE_DATAGRAM),
            df_clear: s.df_clear,
        });
        slot.fate = s.fate;
        slot.dst = s.dst;
        slot.df_clear = s.df_clear;
        slot.bytes.clear();
        slot.bytes.extend_from_slice(&s.bytes);
        tx.push(slot);
    }
}

/// Write a decoded inner packet destined for TUN. With `vnet_hdr` active,
/// route it through `coalescer` (which may hold it pending a same-flow
/// contiguous follow-up, or return a just-flushed super-frame to write now);
/// otherwise write it straight through, unchanged from today's behaviour.
#[inline]
pub(crate) fn write_to_tun(
    tun_fd: RawFd,
    inner: &[u8],
    vnet_hdr: bool,
    coalescer: &mut crate::tun_offload::Coalescer,
) {
    write_to_tun_with(inner, vnet_hdr, coalescer, |frame| {
        send_to_tun(tun_fd, frame)
    });
}

/// [`write_to_tun`] with the final write supplied by the caller: `send` gets
/// each frame that is ready for the TUN device.
#[inline]
pub(crate) fn write_to_tun_with(
    inner: &[u8],
    vnet_hdr: bool,
    coalescer: &mut crate::tun_offload::Coalescer,
    mut send: impl FnMut(&[u8]),
) {
    if inner.is_empty() {
        return;
    }
    if vnet_hdr {
        if let Some(frame) = coalescer.push(inner) {
            send(frame);
        }
    } else {
        send(inner);
    }
}

/// Packets handled between reads of the clock within one wakeup.
///
/// One wakeup drains up to [`MAX_TUN_READS_PER_WAKE`] TUN reads of up to 64 GRO
/// segments each, or [`MAX_UDP_BATCHES_PER_WAKE`] full receive batches: tens of
/// milliseconds of packets at a few hundred Mbit/s. Stamped with the wakeup's
/// millisecond, every send in them looked as old as the wakeup, round-trip
/// samples read that much high, and rate limits and timers driven by the clock
/// stood still for the whole burst. Reading it (vDSO, ~20 ns) every 64 packets
/// costs well under a nanosecond per packet.
pub const CLOCK_REFRESH_PACKETS: u32 = 64;

/// A millisecond clock for one burst of packets: read when the burst starts and
/// again every [`CLOCK_REFRESH_PACKETS`] packets in it.
#[derive(Debug, Clone)]
pub struct BurstClock {
    origin: Instant,
    origin_ms: u64,
    since_read: u32,
}

impl BurstClock {
    /// A clock reading `origin_ms` at `origin`.
    pub fn new(origin: Instant, origin_ms: u64) -> Self {
        Self {
            origin,
            origin_ms,
            since_read: 0,
        }
    }

    /// The time at `at` in milliseconds, starting a new count of packets.
    pub fn read(&mut self, at: Instant) -> u64 {
        self.since_read = 0;
        let elapsed = u64::try_from(at.saturating_duration_since(self.origin).as_millis())
            .unwrap_or(u64::MAX);
        self.origin_ms.saturating_add(elapsed)
    }

    /// Count `n` handled packets. Once [`CLOCK_REFRESH_PACKETS`] have gone by
    /// since the last read, read the clock from `now` and return it.
    pub fn after_packets(&mut self, n: u32, now: impl FnOnce() -> Instant) -> Option<u64> {
        self.since_read = self.since_read.saturating_add(n);
        (self.since_read >= CLOCK_REFRESH_PACKETS).then(|| self.read(now()))
    }
}

/// Drain pending TUN frames, accumulating each frame's egress datagrams into `tx`
/// and flushing them with `send_mmsg` (chunked at the batch cap).
///
struct TunEmitter<'a, D: Dispatch> {
    d: &'a mut D,
    tx: &'a mut Vec<EgressDatagram>,
    gso: &'a mut GsoScratch,
    udp_fd: RawFd,
    now_ms: u64,
    clock: BurstClock,
    err: Option<io::Error>,
}

impl<D: Dispatch> TunEmitter<'_, D> {
    #[inline]
    fn emit(&mut self, pkt: &[u8]) {
        if self.err.is_some() {
            return;
        }
        if let Some(ms) = self.clock.after_packets(1, Instant::now) {
            self.now_ms = ms;
        }
        self.d.on_tun(pkt, self.now_ms, self.tx);
        if self.tx.len() >= MAX_DATAGRAM_BATCH {
            if let Err(e) = flush_tx(self.udp_fd, self.tx, self.gso) {
                self.err = Some(e);
            }
            self.d.recycle(&mut self.gso.recycle);
        }
    }
}

/// TUN reads, and UDP receive batches, handled before the other source gets its
/// turn. Draining one until it is empty would never end while something fills it
/// as fast as it is read, and the other, with `tick`, would starve.
pub const MAX_TUN_READS_PER_WAKE: usize = 256;
pub const MAX_UDP_BATCHES_PER_WAKE: usize = 8;

/// When `vnet_hdr` is set (kernel GSO/GRO offload active on the TUN fd), each
/// read may be a kernel-GRO'd super-frame prefixed with a `virtio_net_hdr`;
/// `split_gro` splits it into `split_out`/`split_offs` and each resulting MTU
/// packet is fed to `d.on_tun` individually, exactly as the non-offload path
/// feeds one packet per read. A read that fails to parse as valid vnet_hdr
/// framing falls back to feeding the frame body (post-prefix) as-is. `buf` is
/// the (possibly GSO-sized) reusable read buffer owned by `run_poll`.
/// `!vnet_hdr` is byte-for-byte today's plain-read path.
#[expect(
    clippy::too_many_arguments,
    reason = "batch buffers (the GSO scratch `gso`, the reusable read buffer `buf`, and the \
              TUN-offload `vnet_hdr`/split scratch) are owned by run_poll and threaded through \
              explicitly rather than bundled into a struct, to keep the hot-path buffers' \
              aliasing/lifetimes obvious"
)]
pub fn drain_tun(
    tun_fd: RawFd,
    udp_fd: RawFd,
    d: &mut impl Dispatch,
    now_ms: u64,
    tx: &mut Vec<EgressDatagram>,
    gso: &mut GsoScratch,
    vnet_hdr: bool,
    buf: &mut [u8],
    split_out: &mut Vec<u8>,
    split_offs: &mut Vec<(usize, usize)>,
) -> io::Result<()> {
    let mut ack_compressor = crate::ack_coalesce::AckCompressor::new();
    let mut now_ms = now_ms;

    {
        let mut emitter = TunEmitter {
            d,
            tx,
            gso,
            udp_fd,
            now_ms,
            clock: BurstClock::new(Instant::now(), now_ms),
            err: None,
        };

        for _ in 0..MAX_TUN_READS_PER_WAKE {
            let read = tun_read_once(
                tun_fd,
                vnet_hdr,
                buf,
                split_out,
                split_offs,
                &mut ack_compressor,
                |pkt| {
                    emitter.emit(pkt);
                    emitter.err.is_none()
                },
            )?;
            if matches!(read, TunRead::Dry | TunRead::Eof) || emitter.err.is_some() {
                break;
            }
        }

        ack_compressor.flush(|pkt| emitter.emit(pkt));

        if let Some(e) = emitter.err {
            return Err(e);
        }
        now_ms = emitter.now_ms;
    }

    d.finish_tun(now_ms, tx);
    flush_tx(udp_fd, tx, gso)?; // send the burst's remaining egress
    d.recycle(&mut gso.recycle);
    Ok(())
}

/// What one [`tun_read_once`] call saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TunRead {
    /// A frame was read and its packets fed to the compressor.
    Packets,
    /// `EAGAIN`: nothing queued.
    Dry,
    /// The read returned 0.
    Eof,
    /// `EINTR`: nothing read, try again.
    Interrupted,
}

/// One TUN read, shared by [`drain_tun`] and the pipeline TUN reader so both
/// handle a read identically. With `vnet_hdr`, a kernel-GRO'd super-frame is
/// `split_gro`'d into `split_out`/`split_offs` and each MTU packet is pushed
/// through `ack`; an unparseable frame feeds its body (post-prefix) as one
/// packet; a read shorter than the prefix is dropped. Without `vnet_hdr` the
/// read is one packet. `emit` returns `false` to stop feeding the rest of
/// this frame's segments (an error downstream).
pub(crate) fn tun_read_once(
    tun_fd: RawFd,
    vnet_hdr: bool,
    buf: &mut [u8],
    split_out: &mut Vec<u8>,
    split_offs: &mut Vec<(usize, usize)>,
    ack: &mut crate::ack_coalesce::AckCompressor,
    mut emit: impl FnMut(&[u8]) -> bool,
) -> io::Result<TunRead> {
    // SAFETY: `buf` is a valid caller-owned buffer; `tun_fd` is a valid
    // non-blocking TUN fd. TUN is not a socket, so we `read` rather than `recv`.
    let n = unsafe { libc::read(tun_fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::WouldBlock {
            return Ok(TunRead::Dry);
        }
        if e.kind() == io::ErrorKind::Interrupted {
            return Ok(TunRead::Interrupted);
        }
        return Err(e);
    }
    if n == 0 {
        return Ok(TunRead::Eof);
    }
    #[expect(
        clippy::expect_used,
        reason = "non-negative read(2) return value always fits usize"
    )]
    let n = usize::try_from(n).expect("non-negative read return fits usize");
    let mut go = true;
    if vnet_hdr {
        if crate::tun_offload::split_gro(&buf[..n], split_out, split_offs) {
            for &(s, l) in split_offs.iter() {
                ack.push(&split_out[s..s + l], |pkt| go &= emit(pkt));
                if !go {
                    break;
                }
            }
        } else if let Some(body) = buf.get(crate::tun_offload::VNET_HDR_LEN..n) {
            // Unparseable vnet_hdr framing (e.g. GSO_NONE with a non-IPv4/TCP
            // body, or any other read that isn't a segmentable TCP run):
            // feed the frame body as a single packet, same as the plain path.
            ack.push(body, |pkt| go &= emit(pkt));
        }
        // else: read shorter than the vnet_hdr prefix itself — drop it.
    } else {
        ack.push(&buf[..n], |pkt| go &= emit(pkt));
    }
    Ok(TunRead::Packets)
}

/// Pre-allocated vectorized I/O arena for `sendmmsg` and `recvmmsg`.
///
/// Holds the OS-level header structures (`mmsghdr`, `iovec`, `sockaddr_storage`,
/// and `socklen_t`) for up to [`MAX_DATAGRAM_BATCH`] datagrams. Pre-allocating and
/// boxing this arena once at initialization eliminates allocating and zeroing
/// ~27 KB on the stack on every I/O burst.
#[repr(C)]
pub struct MmsgBatchArena {
    pub msgs: [libc::mmsghdr; MAX_DATAGRAM_BATCH],
    pub iovecs: [libc::iovec; MAX_DATAGRAM_BATCH],
    pub storages: [libc::sockaddr_storage; MAX_DATAGRAM_BATCH],
    pub addrlens: [libc::socklen_t; MAX_DATAGRAM_BATCH],
    /// Errors of the receives made with this arena.
    recv_errors: RecvErrors,
}

impl MmsgBatchArena {
    /// Creates a zeroed `MmsgBatchArena` on the stack.
    ///
    /// For hot-path event loops, prefer [`MmsgBatchArena::new_boxed`] to avoid
    /// allocating ~27 KB on the stack even during startup.
    pub fn new() -> Self {
        // SAFETY: `MmsgBatchArena` consists entirely of plain-old-data structs
        // (`libc::mmsghdr`, `libc::iovec`, `libc::sockaddr_storage`, `libc::socklen_t`, `u32`)
        // where an all-zero byte pattern is a valid representation.
        unsafe { std::mem::zeroed() }
    }

    /// Allocates an `MmsgBatchArena` directly on the heap wrapped in a [`Box`].
    ///
    /// This bypasses stack allocation completely during creation.
    pub fn new_boxed() -> Box<Self> {
        let layout = std::alloc::Layout::new::<Self>();
        // SAFETY: `MmsgBatchArena` consists of plain-old-data structs for which
        // zeroed memory is valid. Allocating via `alloc_zeroed` guarantees zeroed
        // memory without creating a large stack temporary.
        let ptr = unsafe { std::alloc::alloc_zeroed(layout) }.cast::<Self>();
        if ptr.is_null() {
            std::alloc::handle_alloc_error(layout);
        }
        // SAFETY: `ptr` is a non-null, zeroed (valid, see above) allocation made with
        // `Layout::new::<Self>()` by the global allocator, so `Box` may own it.
        unsafe { Box::from_raw(ptr) }
    }
}

impl Default for MmsgBatchArena {
    fn default() -> Self {
        Self::new()
    }
}

/// Reusable scratch + latched capability for GSO sends on the poll path.
pub struct GsoScratch {
    /// Latched to `false` the first time a GSO send reports the feature
    /// unsupported (`EIO`/`EINVAL`); thereafter `flush_tx` uses plain sends only.
    pub enabled: bool,
    pub runs: Vec<crate::gso::GsoRun>,
    pub payload: Vec<u8>,
    pub plain_indices: Vec<usize>,
    pub recycle: Vec<EgressDatagram>,
    /// Pre-allocated arena for vectorized TX headers (`sendmmsg`).
    pub tx_arena: Box<MmsgBatchArena>,
    /// Pre-allocated arena for vectorized RX headers (`recvmmsg`).
    pub rx_arena: Box<MmsgBatchArena>,
}

impl GsoScratch {
    pub fn new() -> Self {
        Self {
            enabled: crate::gso::udp_gso_allowed(),
            runs: Vec::with_capacity(MAX_DATAGRAM_BATCH),
            payload: Vec::new(),
            plain_indices: Vec::with_capacity(MAX_DATAGRAM_BATCH),
            recycle: Vec::with_capacity(MAX_DATAGRAM_BATCH),
            tx_arena: MmsgBatchArena::new_boxed(),
            rx_arena: MmsgBatchArena::new_boxed(),
        }
    }
}

impl Default for GsoScratch {
    fn default() -> Self {
        Self::new()
    }
}

/// Plain-send `run` via `send_mmsg` (looping partial sends). A momentarily-full
/// send buffer drops the remainder of the run (same acceptable single-burst loss
/// as the old per-datagram send).
fn send_run_plain(
    udp_fd: RawFd,
    run: &[EgressDatagram],
    arena: &mut MmsgBatchArena,
) -> io::Result<()> {
    let mut sent = 0;
    while sent < run.len() {
        let n = send_mmsg(udp_fd, &run[sent..], arena)?;
        if n == 0 {
            count_dropped(DropReason::Buffer, run.len() - sent);
            break;
        }
        sent += n;
    }
    Ok(())
}

/// Plain-send non-contiguous datagrams referenced by `indices` via `send_mmsg_indexed`.
fn send_run_plain_indexed(
    udp_fd: RawFd,
    tx: &[EgressDatagram],
    mut indices: &[usize],
    arena: &mut MmsgBatchArena,
) -> io::Result<()> {
    while !indices.is_empty() {
        let n = send_mmsg_indexed(udp_fd, tx, indices, arena)?;
        if n == 0 {
            count_dropped(DropReason::Buffer, indices.len());
            break;
        }
        indices = &indices[n..];
    }
    Ok(())
}

/// Send everything queued in `tx`, then drain into `gso.recycle` (preserving datagram
/// buffer capacity). With GSO enabled, partitions `tx` into fate-safe runs and sends
/// each run of >=2 as one `UDP_SEGMENT` send (falling back to plain sends for singletons
/// and, after latching GSO off, on any "unsupported" result). Wire-identical to plain
/// `send_mmsg`; the datagram bytes, sizes, count, and destinations on the wire are unchanged.
pub fn flush_tx(
    udp_fd: RawFd,
    tx: &mut Vec<EgressDatagram>,
    gso: &mut GsoScratch,
) -> io::Result<()> {
    if tx.iter().any(|dg| dg.df_clear) {
        send_df_clear_datagrams(udp_fd, tx);
    }
    if tx.is_empty() {
        return Ok(());
    }
    let outcome = if !gso.enabled {
        send_run_plain(udp_fd, tx, &mut gso.tx_arena)
    } else {
        crate::gso::partition_fate_safe(tx, MAX_DATAGRAM_BATCH, &mut gso.runs);
        let GsoScratch {
            ref mut enabled,
            ref runs,
            ref mut tx_arena,
            ref mut plain_indices,
            ..
        } = *gso;
        plain_indices.clear();
        let mut res = Ok(());
        for run in runs {
            if *enabled && run.members.len() >= 2 && run.segment_size > 0 {
                if !plain_indices.is_empty() {
                    if let Err(e) = send_run_plain_indexed(udp_fd, tx, plain_indices, tx_arena) {
                        res = Err(e);
                        break;
                    }
                    plain_indices.clear();
                }
                let dst = tx[run.members[0]].dst;
                match send_gso_indexed(udp_fd, tx, &run.members, run.segment_size, dst) {
                    Ok(GsoSend::Done) => {}
                    Ok(GsoSend::Full) => {
                        count_dropped(DropReason::Buffer, run.members.len());
                    }
                    Ok(GsoSend::TooBig) => plain_indices.extend_from_slice(&run.members),
                    // The whole run has this one destination.
                    Ok(GsoSend::Refused(e)) => {
                        crate::send_error::note_dropped(&e, run.members.len());
                    }
                    Ok(GsoSend::Unsupported) => {
                        match retry_refused_gso(udp_fd, tx, run, dst, plain_indices) {
                            Ok(works) => *enabled = works,
                            Err(e) => {
                                res = Err(e);
                                break;
                            }
                        }
                    }
                    Err(e) => {
                        res = Err(e);
                        break;
                    }
                }
            } else {
                plain_indices.extend_from_slice(&run.members);
            }
        }
        if res.is_ok() && !plain_indices.is_empty() {
            res = send_run_plain_indexed(udp_fd, tx, plain_indices, tx_arena);
        }
        res
    };

    // Retain datagram buffer capacity in `gso.recycle` so subsequent packets do not reallocate heap buffers
    for mut dg in tx.drain(..) {
        dg.bytes.clear();
        if gso.recycle.len() < 512 {
            gso.recycle.push(dg);
        }
    }

    outcome
}

/// A GSO send of `run` was refused as if GSO were unsupported, which is also
/// what an address that is not usable right now gives (`EINVAL`). Send its
/// first datagram plain, to tell the two apart, and if that goes, the rest with
/// GSO once more. Datagrams left to send plain are added to `plain`. False when
/// GSO was refused again: it is not available here.
#[cold]
fn retry_refused_gso(
    udp_fd: RawFd,
    tx: &[EgressDatagram],
    run: &crate::gso::GsoRun,
    dst: SocketAddr,
    plain: &mut Vec<usize>,
) -> io::Result<bool> {
    let first = &tx[run.members[0]].bytes;
    match probe_plain(udp_fd, first, dst, run.members.len())? {
        PlainProbe::TooBig => plain.extend_from_slice(&run.members),
        PlainProbe::Dropped => {}
        PlainProbe::Sent => {
            let rest = &run.members[1..];
            match send_gso_indexed(udp_fd, tx, rest, run.segment_size, dst)? {
                GsoSend::Done => {}
                GsoSend::Full => count_dropped(DropReason::Buffer, rest.len()),
                GsoSend::TooBig => plain.extend_from_slice(rest),
                GsoSend::Refused(e) => crate::send_error::note_dropped(&e, rest.len()),
                GsoSend::Unsupported => {
                    plain.extend_from_slice(rest);
                    return Ok(false);
                }
            }
        }
    }
    Ok(true)
}

/// Send, one by one with DF clear, the datagrams of `tx` that ask for it
/// ([`EgressDatagram::df_clear`]), and take them out of `tx` (#538). They go
/// before the rest of `tx`. Rare: control-plane datagrams yip cannot cut, and
/// peers behind a path narrower than yip's smallest datagram (whose sessions
/// flag their datagrams). The flag alone decides: no lookup per datagram.
fn send_df_clear_datagrams(udp_fd: RawFd, tx: &mut Vec<EgressDatagram>) {
    tx.retain(|dg| {
        if !dg.df_clear {
            return true;
        }
        if let Err(e) = crate::local_mtu::send_df_clear(udp_fd, &dg.bytes, dg.dst) {
            crate::send_error::note_dropped(&e, 1);
        }
        false
    });
}

/// Write one packet to the TUN device.
///
/// Errors are logged and swallowed — a single failed TUN write should not
/// tear down the tunnel.
#[inline]
fn send_to_tun(tun_fd: RawFd, buf: &[u8]) {
    if buf.is_empty() {
        return;
    }
    // SAFETY: `buf` is a valid slice and `tun_fd` is a valid TUN fd.
    // `write` writes at most `buf.len()` bytes from `buf`; partial writes
    // are unusual on TUN devices (atomic for MTU-sized frames) but we do
    // not retry them here — a dropped inner frame is less harmful than a
    // busy-loop.
    let rc = unsafe { libc::write(tun_fd, buf.as_ptr().cast(), buf.len()) };
    if rc < 0 {
        eprintln!("poll: tun write error: {}", io::Error::last_os_error());
    }
}

/// `sendmmsg` failed with `e` on the first datagram of a batch going to
/// `dsts`: drop it like a lost datagram and return how many to go past, so the
/// caller goes on with the rest. When the destination cannot be reached that
/// takes in the datagrams right behind it for the same destination, so a batch
/// to one dead destination costs one failed call. An error of the socket
/// itself is returned.
#[cold]
fn skip_refused(e: io::Error, mut dsts: impl Iterator<Item = SocketAddr>) -> io::Result<usize> {
    if is_fatal_send(&e) {
        return Err(e);
    }
    let first = dsts.next();
    let same = if crate::send_error::is_unreachable(e.raw_os_error().unwrap_or(0)) {
        dsts.take_while(|&d| Some(d) == first).count()
    } else {
        0
    };
    crate::send_error::note_dropped(&e, 1 + same);
    Ok(1 + same)
}

/// Send up to `datagrams.len().min(MAX_DATAGRAM_BATCH)` datagrams in one
/// `sendmmsg(2)`, each to its own [`EgressDatagram::dst`]. Returns the count
/// done with, sent or dropped as unsendable (may be fewer; the caller loops the
/// remainder). Fails only when the socket itself is unusable.
pub fn send_mmsg(
    udp_fd: RawFd,
    datagrams: &[EgressDatagram],
    arena: &mut MmsgBatchArena,
) -> io::Result<usize> {
    if datagrams.is_empty() {
        return Ok(0);
    }
    let count = datagrams.len().min(MAX_DATAGRAM_BATCH);

    for (i, dg) in datagrams[..count].iter().enumerate() {
        let (storage, addr_len) = std_to_sockaddr(dg.dst);
        arena.storages[i] = storage;
        arena.addrlens[i] = addr_len;
        // SAFETY: Cast a shared slice pointer to `*mut c_void` as required by the
        // `libc::iovec` ABI. `sendmmsg(2)` only reads through `iov_base`.
        // Pointer provenance: `dg.bytes` belongs to `datagrams`, which is borrowed
        // for the duration of this function call.
        // Lifetime invariant: `datagrams` and its underlying payload buffers remain
        // valid and unmodified until `libc::sendmmsg` returns synchronously.
        arena.iovecs[i].iov_base = dg.bytes.as_ptr().cast_mut().cast::<libc::c_void>();
        arena.iovecs[i].iov_len = dg.bytes.len();
        // SAFETY: `arena.iovecs[i]` and `arena.storages[i]` belong to `arena`, which is
        // borrowed `&mut` for this function call and outlives the synchronous syscall.
        // `msg_iov` points to the corresponding element in `arena.iovecs`, and `msg_name`
        // points to `arena.storages[i]`. No pointer aliasing between distinct batch indices.
        arena.msgs[i].msg_hdr.msg_iov = &raw mut arena.iovecs[i];
        arena.msgs[i].msg_hdr.msg_iovlen = 1;
        arena.msgs[i].msg_hdr.msg_name =
            std::ptr::from_mut(&mut arena.storages[i]).cast::<libc::c_void>();
        arena.msgs[i].msg_hdr.msg_namelen = arena.addrlens[i];
        arena.msgs[i].msg_hdr.msg_control = std::ptr::null_mut();
        arena.msgs[i].msg_hdr.msg_controllen = 0;
        arena.msgs[i].msg_hdr.msg_flags = 0;
        arena.msgs[i].msg_len = 0;
    }

    #[expect(
        clippy::expect_used,
        reason = "count <= MAX_DATAGRAM_BATCH (128) fits u32"
    )]
    let count_u32 = u32::try_from(count).expect("count ≤ MAX_DATAGRAM_BATCH ≤ 128 fits u32");
    // SAFETY: `arena.msgs[..count]` is fully initialised; each msg_iov and msg_name
    // points to disjoint elements in `arena.iovecs` and `arena.storages` within `arena`.
    // Both `arena` and `datagrams` outlive the synchronous `libc::sendmmsg` syscall.
    // MSG_NOSIGNAL suppresses SIGPIPE on a closed peer socket.
    let ret = unsafe {
        libc::sendmmsg(
            udp_fd,
            arena.msgs.as_mut_ptr(),
            count_u32,
            libc::MSG_NOSIGNAL as crate::MsgFlags,
        )
    };
    if ret.is_negative() {
        let e = io::Error::last_os_error();
        let raw = e.raw_os_error().unwrap_or(0);
        // Transient full send buffer: report 0 sent (caller drops this burst's tail).
        #[expect(
            unreachable_patterns,
            reason = "EWOULDBLOCK and EAGAIN share numeric value on Linux"
        )]
        if matches!(raw, libc::EWOULDBLOCK | libc::EAGAIN | libc::ENOBUFS) {
            return Ok(0);
        }
        // The first datagram is larger than the interface MTU, and the socket
        // does not fragment (`set_no_fragment`): drop it like a lost datagram
        // and go on with the rest.
        if raw == libc::EMSGSIZE {
            crate::local_mtu::note_too_big(datagrams[0].dst);
            count_dropped(DropReason::TooBig, 1);
            return Ok(1);
        }
        return skip_refused(e, datagrams[..count].iter().map(|dg| dg.dst));
    }
    #[expect(
        clippy::expect_used,
        reason = "non-negative sendmmsg return value fits usize"
    )]
    Ok(usize::try_from(ret).expect("non-negative sendmmsg return fits usize"))
}

/// Send up to `indices.len().min(MAX_DATAGRAM_BATCH)` indexed datagrams from `tx` in one
/// `sendmmsg(2)`, each to its own [`EgressDatagram::dst`]. Returns the count
/// done with, as [`send_mmsg`] does.
pub fn send_mmsg_indexed(
    udp_fd: RawFd,
    tx: &[EgressDatagram],
    indices: &[usize],
    arena: &mut MmsgBatchArena,
) -> io::Result<usize> {
    if indices.is_empty() {
        return Ok(0);
    }
    let count = indices.len().min(MAX_DATAGRAM_BATCH);

    for (k, &i) in indices[..count].iter().enumerate() {
        let dg = &tx[i];
        let (storage, addr_len) = std_to_sockaddr(dg.dst);
        arena.storages[k] = storage;
        arena.addrlens[k] = addr_len;
        arena.iovecs[k].iov_base = dg.bytes.as_ptr().cast_mut().cast::<libc::c_void>();
        arena.iovecs[k].iov_len = dg.bytes.len();
        arena.msgs[k].msg_hdr.msg_iov = &raw mut arena.iovecs[k];
        arena.msgs[k].msg_hdr.msg_iovlen = 1;
        arena.msgs[k].msg_hdr.msg_name =
            std::ptr::from_mut(&mut arena.storages[k]).cast::<libc::c_void>();
        arena.msgs[k].msg_hdr.msg_namelen = arena.addrlens[k];
        arena.msgs[k].msg_hdr.msg_control = std::ptr::null_mut();
        arena.msgs[k].msg_hdr.msg_controllen = 0;
        arena.msgs[k].msg_hdr.msg_flags = 0;
        arena.msgs[k].msg_len = 0;
    }

    #[expect(
        clippy::expect_used,
        reason = "count <= MAX_DATAGRAM_BATCH (128) fits u32"
    )]
    let count_u32 = u32::try_from(count).expect("count ≤ MAX_DATAGRAM_BATCH ≤ 128 fits u32");
    // SAFETY: `arena.msgs[..count]` is fully initialised; each msg_iov and msg_name
    // points to disjoint elements in `arena.iovecs` and `arena.storages` within `arena`.
    // Both `arena` and `tx` outlive the synchronous `libc::sendmmsg` syscall.
    // MSG_NOSIGNAL suppresses SIGPIPE on a closed peer socket.
    let ret = unsafe {
        libc::sendmmsg(
            udp_fd,
            arena.msgs.as_mut_ptr(),
            count_u32,
            libc::MSG_NOSIGNAL as crate::MsgFlags,
        )
    };
    if ret.is_negative() {
        let e = io::Error::last_os_error();
        let raw = e.raw_os_error().unwrap_or(0);
        #[expect(
            unreachable_patterns,
            reason = "EWOULDBLOCK and EAGAIN share numeric value on Linux"
        )]
        if matches!(raw, libc::EWOULDBLOCK | libc::EAGAIN | libc::ENOBUFS) {
            return Ok(0);
        }
        // The first datagram is larger than the interface MTU, and the socket
        // does not fragment (`set_no_fragment`): drop it like a lost datagram
        // and go on with the rest.
        if raw == libc::EMSGSIZE {
            if let Some(&first) = indices.first() {
                crate::local_mtu::note_too_big(tx[first].dst);
            }
            count_dropped(DropReason::TooBig, 1);
            return Ok(1);
        }
        return skip_refused(e, indices[..count].iter().map(|&i| tx[i].dst));
    }
    #[expect(
        clippy::expect_used,
        reason = "non-negative sendmmsg return value fits usize"
    )]
    Ok(usize::try_from(ret).expect("non-negative sendmmsg return fits usize"))
}

/// Send an already-assembled `payload` (N × `segment_size` bytes) as ONE
/// Result of a `UDP_SEGMENT` send.
#[derive(Debug)]
enum GsoSend {
    /// Accepted.
    Done,
    /// The send buffer is momentarily full: the run is dropped (acceptable
    /// single-burst loss, as in `send_mmsg`).
    Full,
    /// Segments exceed the interface MTU: this run is sent plain, where each
    /// datagram too large to go is dropped on its own (or fragmented, on a
    /// socket that allows it).
    TooBig,
    /// The kernel will not send to this destination (now): the run is
    /// dropped, and GSO stays on.
    Refused(io::Error),
    /// The socket or path cannot do GSO, or the destination is refused with
    /// an error that looks the same.
    Unsupported,
}

impl GsoSend {
    fn from_error(e: io::Error) -> io::Result<Self> {
        match e.raw_os_error().unwrap_or(0) {
            libc::EWOULDBLOCK | libc::ENOBUFS => Ok(Self::Full),
            libc::EMSGSIZE => Ok(Self::TooBig),
            errno if may_be_gso_unsupported(errno) => Ok(Self::Unsupported),
            _ if is_fatal_send(&e) => Err(e),
            _ => Ok(Self::Refused(e)),
        }
    }
}

/// `sendmsg` with a `UDP_SEGMENT` cmsg to `dst`.
fn send_gso_payload(
    udp_fd: RawFd,
    payload: &[u8],
    segment_size: u16,
    dst: SocketAddr,
) -> io::Result<GsoSend> {
    let (mut storage, addr_len) = std_to_sockaddr(dst);
    let mut iov = libc::iovec {
        // SAFETY: cast a shared slice to *mut for the iovec ABI; sendmsg only
        // reads through iov_base. `payload` outlives the syscall.
        iov_base: payload.as_ptr().cast_mut().cast::<libc::c_void>(),
        iov_len: payload.len(),
    };
    let mut control = UdpSegmentCmsg::new();
    // SAFETY: msghdr is plain-old-data; zeroed is a valid initial state we fully
    // populate below before the syscall.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = std::ptr::from_mut(&mut storage).cast::<libc::c_void>();
    msg.msg_namelen = addr_len;
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    control.attach(&mut msg, segment_size);

    // SAFETY: `msg` is fully initialised; its iov/name/control point into this
    // frame's storage, valid until sendmsg returns. MSG_NOSIGNAL suppresses SIGPIPE.
    let ret = unsafe { libc::sendmsg(udp_fd, &raw const msg, libc::MSG_NOSIGNAL) };
    if ret < 0 {
        return GsoSend::from_error(io::Error::last_os_error());
    }
    Ok(GsoSend::Done)
}

/// Assemble `run`'s payloads into `payload` (reused) and GSO-send them.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "run-slice wrapper kept for its own unit test; flush_tx uses \
                  send_gso_indexed to avoid copying the run out of the egress batch"
    )
)]
fn send_gso(
    udp_fd: RawFd,
    run: &[EgressDatagram],
    segment_size: u16,
    dst: SocketAddr,
    payload: &mut Vec<u8>,
) -> io::Result<GsoSend> {
    payload.clear();
    for dg in run {
        payload.extend_from_slice(&dg.bytes);
    }
    send_gso_payload(udp_fd, payload, segment_size, dst)
}

/// Scatter-gather zero-copy GSO transmit: points an array of `iovec`s directly at
/// the datagram payloads in `tx[indices]`, eliminating memory copy in the hotpath.
fn send_gso_indexed(
    udp_fd: RawFd,
    tx: &[EgressDatagram],
    indices: &[usize],
    segment_size: u16,
    dst: SocketAddr,
) -> io::Result<GsoSend> {
    if indices.is_empty() {
        return Ok(GsoSend::Done);
    }
    debug_assert!(indices.len() <= MAX_DATAGRAM_BATCH);
    let count = indices.len().min(MAX_DATAGRAM_BATCH);
    let (mut storage, addr_len) = std_to_sockaddr(dst);
    let mut iovecs = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; MAX_DATAGRAM_BATCH];

    for (k, &i) in indices[..count].iter().enumerate() {
        iovecs[k].iov_base = tx[i].bytes.as_ptr().cast_mut().cast::<libc::c_void>();
        iovecs[k].iov_len = tx[i].bytes.len();
    }

    let mut control = UdpSegmentCmsg::new();
    // SAFETY: msghdr is plain-old-data; zeroed is a valid initial state.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = std::ptr::from_mut(&mut storage).cast::<libc::c_void>();
    msg.msg_namelen = addr_len;
    msg.msg_iov = iovecs.as_mut_ptr();
    msg.msg_iovlen = count as crate::IovLen;
    control.attach(&mut msg, segment_size);

    // SAFETY: `msg` is fully initialised; its iov points to `iovecs` which borrows from `tx`,
    // valid until sendmsg returns. MSG_NOSIGNAL suppresses SIGPIPE on closed peer.
    let ret = unsafe { libc::sendmsg(udp_fd, &raw const msg, libc::MSG_NOSIGNAL) };
    if ret < 0 {
        return GsoSend::from_error(io::Error::last_os_error());
    }
    Ok(GsoSend::Done)
}

/// Non-blocking `recvmmsg(2)`: drain up to `bufs.len().min(MAX_DATAGRAM_BATCH)`
/// queued datagrams in one syscall, writing each datagram's byte count into
/// `lens` and source address into `srcs`. Returns the count received (0 if the
/// socket is momentarily empty). Requires a non-blocking `udp_fd`.
pub fn recv_mmsg(
    udp_fd: RawFd,
    bufs: &mut [[u8; MAX_WIRE_DATAGRAM]],
    lens: &mut [usize],
    srcs: &mut [SocketAddr],
    arena: &mut MmsgBatchArena,
) -> io::Result<usize> {
    let count = bufs
        .len()
        .min(lens.len())
        .min(srcs.len())
        .min(MAX_DATAGRAM_BATCH);
    if count == 0 {
        return Ok(0);
    }
    #[expect(
        clippy::expect_used,
        reason = "size_of::<sockaddr_storage>() is a small constant fitting socklen_t"
    )]
    let default_socklen = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_storage>())
        .expect("size fits socklen_t");

    for (i, buf) in bufs[..count].iter_mut().enumerate() {
        arena.addrlens[i] = default_socklen;
        // SAFETY: Pointer provenance: `buf` is a unique mutable slice element from
        // the caller-provided `bufs` array; each index `i` points to disjoint memory.
        // Lifetime invariant: `bufs` and `arena` are borrowed `&mut` for the duration of
        // this call and remain valid and pinned in memory across `libc::recvmmsg`.
        arena.iovecs[i].iov_base = buf.as_mut_ptr().cast::<libc::c_void>();
        arena.iovecs[i].iov_len = MAX_WIRE_DATAGRAM;
        arena.msgs[i].msg_hdr.msg_iov = &raw mut arena.iovecs[i];
        arena.msgs[i].msg_hdr.msg_iovlen = 1;
        arena.msgs[i].msg_hdr.msg_name =
            std::ptr::from_mut(&mut arena.storages[i]).cast::<libc::c_void>();
        arena.msgs[i].msg_hdr.msg_namelen = arena.addrlens[i];
        arena.msgs[i].msg_hdr.msg_control = std::ptr::null_mut();
        arena.msgs[i].msg_hdr.msg_controllen = 0;
        arena.msgs[i].msg_hdr.msg_flags = 0;
        arena.msgs[i].msg_len = 0;
    }

    #[cfg(target_os = "linux")]
    let flags = (libc::MSG_DONTWAIT | libc::MSG_WAITFORONE) as crate::MsgFlags;
    #[cfg(not(target_os = "linux"))]
    let flags = libc::MSG_DONTWAIT as crate::MsgFlags;

    #[expect(
        clippy::expect_used,
        reason = "count <= MAX_DATAGRAM_BATCH (128) fits u32"
    )]
    let count_u32 = u32::try_from(count).expect("count ≤ MAX_DATAGRAM_BATCH ≤ 128 fits u32");
    // SAFETY: `arena.msgs[..count]` is fully initialised; msg_iov and msg_name point to
    // distinct disjoint buffers in `bufs` and `arena.storages`.
    // MSG_DONTWAIT guarantees non-blocking execution; on Linux, MSG_WAITFORONE ensures
    // the kernel harvests the available queue burst without blocking past the first datagram.
    // Timeout pointer is null for non-blocking poll-driven operation.
    let ret = unsafe {
        libc::recvmmsg(
            udp_fd,
            arena.msgs.as_mut_ptr(),
            count_u32,
            flags,
            std::ptr::null_mut(),
        )
    };
    if ret.is_negative() {
        let e = io::Error::last_os_error();
        // Nothing queued, or an error that leaves the socket usable: what is
        // queued is read on the next (level-triggered) wake.
        if arena.recv_errors.soft(&e) {
            return Ok(0);
        }
        return Err(e);
    }
    arena.recv_errors.received();
    #[expect(
        clippy::expect_used,
        reason = "non-negative recvmmsg return and msg_len always fit usize"
    )]
    let received = usize::try_from(ret).expect("non-negative recvmmsg return fits usize");
    for i in 0..received {
        #[expect(
            clippy::expect_used,
            reason = "u32 msg_len fits usize on 32/64-bit targets"
        )]
        {
            lens[i] = usize::try_from(arena.msgs[i].msg_len).expect("msg_len fits usize");
        }
        // recvmmsg writes the actual namelen back into each msg_hdr.
        srcs[i] = sockaddr_to_std(&arena.storages[i], arena.msgs[i].msg_hdr.msg_namelen)
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    }
    Ok(received)
}

// ── public entry point ────────────────────────────────────────────────────────

/// Run the epoll event loop until an I/O error is returned.
///
/// Both `udp_fd` and `tun_fd` are set non-blocking.  An `epoll` instance
/// watches both for `EPOLLIN`.  `epoll_wait` uses a 10 ms timeout so that
/// [`Dispatch::tick`] fires on cadence even when there is no network traffic.
///
/// The function returns when:
/// - `drain_udp` or `drain_tun` returns a fatal I/O error, OR
/// - `flush_tx` (via `send_mmsg`) returns a fatal I/O error (e.g. socket closed).
///
/// A datagram the kernel will not send (no route, network down) is dropped and
/// is not fatal: see [`crate::send_error`].
///
/// `vnet_hdr` must reflect whether `tun_fd` was actually opened with
/// `IFF_VNET_HDR` + kernel GSO/GRO offload (`TunTap::vnet_hdr_len().is_some()`
/// — see `yip-device`); passing `true` for a plain fd corrupts every TUN
/// read/write with a bogus `virtio_net_hdr` prefix.
/// `has_uso` indicates whether the TUN device was configured with `TUN_F_USO`
/// (UDP segmentation offload). When false, the coalescer emits UDP datagrams
/// as uncoalesced singletons (GSO_NONE).
pub fn run_poll<D: Dispatch>(
    udp_fd: RawFd,
    tun_fd: RawFd,
    vnet_hdr: bool,
    has_uso: bool,
    d: &mut D,
) -> io::Result<()> {
    set_nonblocking(udp_fd)?;
    set_nonblocking(tun_fd)?;

    // SAFETY: `epoll_create1` creates a new epoll instance.  EPOLL_CLOEXEC
    // is the only valid flag; passing it is safe.  We check the return value.
    let epoll_fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if epoll_fd < 0 {
        return Err(io::Error::last_os_error());
    }

    // Register `udp_fd` with the epoll instance.
    let mut ev_udp = libc::epoll_event {
        events: libc::EPOLLIN as u32,
        u64: udp_fd as u64,
    };
    // SAFETY: `epoll_fd` and `udp_fd` are valid fds.  `ev_udp` is a
    // correctly initialised `epoll_event` with EPOLLIN and `udp_fd` as the
    // user data so we can identify which fd is ready in the event loop.
    let rc = unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_ADD, udp_fd, &raw mut ev_udp) };
    if rc < 0 {
        // SAFETY: `epoll_fd` is a valid fd we just created.
        unsafe { libc::close(epoll_fd) };
        return Err(io::Error::last_os_error());
    }

    // Register `tun_fd` with the epoll instance.
    let mut ev_tun = libc::epoll_event {
        events: libc::EPOLLIN as u32,
        u64: tun_fd as u64,
    };
    // SAFETY: same rationale as for `ev_udp` above; `tun_fd` is a valid
    // open TUN device fd.
    let rc = unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_ADD, tun_fd, &raw mut ev_tun) };
    if rc < 0 {
        // SAFETY: `epoll_fd` is a valid fd we just created.
        unsafe { libc::close(epoll_fd) };
        return Err(io::Error::last_os_error());
    }

    let xsk_fd_opt = d.xsk_fd().filter(|&fd| fd >= 0);
    if let Some(xsk_fd) = xsk_fd_opt {
        set_nonblocking(xsk_fd)?;
        let mut ev_xsk = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: xsk_fd as u64,
        };
        // SAFETY: `epoll_fd` and `xsk_fd` are valid open file descriptors. `ev_xsk` is a stack-local epoll_event.
        let rc = unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_ADD, xsk_fd, &raw mut ev_xsk) };
        if rc < 0 {
            // SAFETY: `epoll_fd` is a valid fd we just created.
            unsafe { libc::close(epoll_fd) };
            return Err(io::Error::last_os_error());
        }
    }

    let aux_fd_opt = d.aux_fd().filter(|&fd| fd >= 0);
    if let Some(aux_fd) = aux_fd_opt {
        let mut ev_aux = libc::epoll_event {
            events: libc::EPOLLIN.cast_unsigned(),
            u64: u64::from(aux_fd.cast_unsigned()),
        };
        // SAFETY: `epoll_fd` and `aux_fd` are valid open file descriptors. `ev_aux` is a stack-local epoll_event.
        let rc = unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_ADD, aux_fd, &raw mut ev_aux) };
        if rc < 0 {
            let error = io::Error::last_os_error();
            // SAFETY: `epoll_fd` is a valid fd we just created.
            unsafe { libc::close(epoll_fd) };
            return Err(error);
        }
    }

    let start = Instant::now();
    // Stack-allocated event buffer: 8 events per wait is ample for udp_fd, tun_fd, xsk_fd and aux_fd.
    let mut events = [libc::epoll_event { events: 0, u64: 0 }; 8];

    // Reusable batch buffers (one allocation for the loop's lifetime).
    let mut rx_bufs = Box::new([[0u8; MAX_WIRE_DATAGRAM]; MAX_DATAGRAM_BATCH]);
    let mut rx_lens = [0usize; MAX_DATAGRAM_BATCH];
    let mut rx_srcs = [SocketAddr::from(([0, 0, 0, 0], 0)); MAX_DATAGRAM_BATCH];
    let mut tx_batch: Vec<EgressDatagram> = Vec::with_capacity(MAX_DATAGRAM_BATCH);
    let mut tun_batch: Vec<Vec<u8>> = Vec::new();
    let mut gso = GsoScratch::new();

    // TUN-offload state (active only when `vnet_hdr`): `coalescer` merges
    // decrypted packets into GSO super-frames on write; `split_out`/
    // `split_offs` are the per-read scratch for splitting a kernel-GRO'd read
    // into individual MTU packets. `tun_buf` is sized to hold a whole GSO
    // super-frame (`VNET_HDR_LEN + MAX_GSO_PAYLOAD`) when offload is active,
    // or `MAX_WIRE_DATAGRAM` — identical to today's stack buffer — otherwise.
    let mut coalescer = crate::tun_offload::Coalescer::new(has_uso);
    let mut split_out: Vec<u8> = Vec::new();
    let mut split_offs: Vec<(usize, usize)> = Vec::new();
    let mut tun_buf = vec![
        0u8;
        if vnet_hdr {
            crate::tun_offload::VNET_HDR_LEN + crate::tun_offload::MAX_GSO_PAYLOAD
        } else {
            MAX_WIRE_DATAGRAM
        }
    ];

    loop {
        if d.should_stop() {
            // SAFETY: `epoll_fd` is valid.
            unsafe { libc::close(epoll_fd) };
            return Ok(());
        }
        let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let timeout_ms = match d.next_timeout_ms(now_ms) {
            Some(delay_ms) => {
                let clamped = i32::try_from(delay_ms).unwrap_or(10);
                10.min(clamped)
            }
            None => 10,
        };

        #[expect(
            clippy::expect_used,
            reason = "fixed 8-entry epoll_event array length fits c_int"
        )]
        let max_events = libc::c_int::try_from(events.len()).expect("event array len fits c_int");
        // SAFETY: `epoll_fd` is a valid epoll fd.  `events` is a valid
        // stack-allocated array; we pass its length as `maxevents`.
        // A timeout of 10 ms (or clamped to soonest scheduled micro-jitter delay)
        // ensures `tick` fires on cadence and jittered egress drains promptly.
        let nfds =
            unsafe { libc::epoll_wait(epoll_fd, events.as_mut_ptr(), max_events, timeout_ms) };

        if nfds < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::EINTR) {
                // Interrupted by a signal — retry.
                continue;
            }
            // SAFETY: `epoll_fd` is valid.
            unsafe { libc::close(epoll_fd) };
            return Err(e);
        }

        #[expect(
            clippy::expect_used,
            reason = "non-negative epoll_wait return fits usize"
        )]
        let ready_count = usize::try_from(nfds).expect("non-negative nfds fits usize");
        for ev in &events[..ready_count] {
            // Read per event: a drain can take tens of ms, and the next one
            // must not start from the time before it.
            let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            let ready_fd = ev.u64 as RawFd;
            if ready_fd == udp_fd {
                if let Err(e) = drain_udp(
                    udp_fd,
                    tun_fd,
                    d,
                    now_ms,
                    &mut rx_bufs,
                    &mut rx_lens,
                    &mut rx_srcs,
                    &mut tx_batch,
                    &mut gso,
                    vnet_hdr,
                    &mut coalescer,
                ) {
                    // SAFETY: `epoll_fd` is valid.
                    unsafe { libc::close(epoll_fd) };
                    return Err(e);
                }
            } else if ready_fd == tun_fd {
                if let Err(e) = drain_tun(
                    tun_fd,
                    udp_fd,
                    d,
                    now_ms,
                    &mut tx_batch,
                    &mut gso,
                    vnet_hdr,
                    &mut tun_buf,
                    &mut split_out,
                    &mut split_offs,
                ) {
                    // SAFETY: `epoll_fd` is valid.
                    unsafe { libc::close(epoll_fd) };
                    return Err(e);
                }
            } else if Some(ready_fd) == aux_fd_opt {
                let prev_tx = tx_batch.len();
                d.on_aux(now_ms, &mut tx_batch);
                if tx_batch.len() > prev_tx {
                    if let Err(e) = flush_tx(udp_fd, &mut tx_batch, &mut gso) {
                        // SAFETY: `epoll_fd` is valid.
                        unsafe { libc::close(epoll_fd) };
                        return Err(e);
                    }
                    d.recycle(&mut gso.recycle);
                }
            } else if Some(ready_fd) == xsk_fd_opt {
                let prev_tx = tx_batch.len();
                let _count = d.on_xsk(now_ms, &mut tx_batch);
                if tx_batch.len() > prev_tx {
                    if let Err(e) = flush_tx(udp_fd, &mut tx_batch, &mut gso) {
                        // SAFETY: `epoll_fd` is valid.
                        unsafe { libc::close(epoll_fd) };
                        return Err(e);
                    }
                    d.recycle(&mut gso.recycle);
                }
            }
        }

        // Always tick — even on timeout with no events. The drains above can
        // take tens of ms, so read the clock again.
        let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let prev_len = tx_batch.len();
        d.tick(now_ms, &mut tx_batch);
        if tx_batch.len() > prev_len {
            if let Err(e) = flush_tx(udp_fd, &mut tx_batch, &mut gso) {
                // SAFETY: `epoll_fd` is valid.
                unsafe { libc::close(epoll_fd) };
                return Err(e);
            }
            d.recycle(&mut gso.recycle);
        }

        d.drain_tun(&mut tun_batch);
        for pkt in tun_batch.drain(..) {
            write_to_tun(tun_fd, &pkt, vnet_hdr, &mut coalescer);
        }
        if vnet_hdr {
            if let Some(frame) = coalescer.flush() {
                send_to_tun(tun_fd, frame);
            }
        }
    }
}

// ── tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;

    /// A minimal [`Dispatch`] that records received UDP payloads and counts
    /// calls.
    struct CountDispatch {
        received: Vec<Vec<u8>>,
        call_count: usize,
    }

    impl CountDispatch {
        fn new() -> Self {
            Self {
                received: Vec::new(),
                call_count: 0,
            }
        }
    }

    impl Dispatch for CountDispatch {
        fn on_udp(
            &mut self,
            _src: SocketAddr,
            dg: &[u8],
            _now_ms: u64,
            _out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            self.received.push(dg.to_vec());
            self.call_count += 1;
            DispatchOut::None
        }

        fn on_tun(&mut self, _inner: &[u8], _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}

        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}
    }

    /// Verify that `drain_udp` reads a datagram from a ready UDP socket and
    /// passes it to the `Dispatch::on_udp` callback.
    #[test]
    fn drain_udp_delivers_datagram() {
        // Two connected loopback sockets.
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        b.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        a.connect(b.local_addr().unwrap()).unwrap();
        b.connect(a.local_addr().unwrap()).unwrap();

        // Set `b` non-blocking so drain_udp can drain it without blocking.
        set_nonblocking(b.as_raw_fd()).unwrap();

        // Send a payload to `b` before draining.
        a.send(b"hello from drain_udp test").unwrap();

        // We need a throwaway tun_fd for drain_udp; use /dev/null (write-only
        // is fine — we never actually write for DispatchOut::None).
        let devnull = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap();
        let null_fd = devnull.as_raw_fd();

        let mut d = CountDispatch::new();
        let mut bufs = Box::new([[0u8; MAX_WIRE_DATAGRAM]; MAX_DATAGRAM_BATCH]);
        let mut lens = [0usize; MAX_DATAGRAM_BATCH];
        let mut srcs = [std::net::SocketAddr::from(([0, 0, 0, 0], 0)); MAX_DATAGRAM_BATCH];
        let mut tx = Vec::new();
        let mut gso = GsoScratch::new();
        let mut coalescer = crate::tun_offload::Coalescer::new(false);
        drain_udp(
            b.as_raw_fd(),
            null_fd,
            &mut d,
            0,
            &mut bufs,
            &mut lens,
            &mut srcs,
            &mut tx,
            &mut gso,
            false,
            &mut coalescer,
        )
        .unwrap();

        assert_eq!(d.call_count, 1, "on_udp must be called exactly once");
        assert_eq!(d.received[0], b"hello from drain_udp test");
    }

    /// Verify that `drain_udp` handles multiple queued datagrams in one call.
    #[test]
    fn drain_udp_drains_multiple_datagrams() {
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        b.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        a.connect(b.local_addr().unwrap()).unwrap();
        b.connect(a.local_addr().unwrap()).unwrap();
        set_nonblocking(b.as_raw_fd()).unwrap();

        a.send(b"first").unwrap();
        a.send(b"second").unwrap();
        a.send(b"third").unwrap();

        let devnull = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap();
        let null_fd = devnull.as_raw_fd();

        let mut d = CountDispatch::new();
        let mut bufs = Box::new([[0u8; MAX_WIRE_DATAGRAM]; MAX_DATAGRAM_BATCH]);
        let mut lens = [0usize; MAX_DATAGRAM_BATCH];
        let mut srcs = [std::net::SocketAddr::from(([0, 0, 0, 0], 0)); MAX_DATAGRAM_BATCH];
        let mut tx = Vec::new();
        let mut gso = GsoScratch::new();
        let mut coalescer = crate::tun_offload::Coalescer::new(false);
        drain_udp(
            b.as_raw_fd(),
            null_fd,
            &mut d,
            0,
            &mut bufs,
            &mut lens,
            &mut srcs,
            &mut tx,
            &mut gso,
            false,
            &mut coalescer,
        )
        .unwrap();

        assert_eq!(d.call_count, 3);
    }

    /// Verify that `set_nonblocking` idempotently works on a socket fd.
    #[test]
    fn set_nonblocking_is_idempotent() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        set_nonblocking(sock.as_raw_fd()).unwrap();
        set_nonblocking(sock.as_raw_fd()).unwrap(); // second call must not error
    }

    /// A [`Dispatch`] whose `on_udp` returns `DispatchOut::Udp` — i.e. it
    /// reflects the received datagram back out on the UDP socket (to the
    /// datagram's own source address), optionally replacing its payload.
    /// This exercises the forwarding arm and `flush_tx`/`send_mmsg` end-to-end
    /// via `drain_udp`.
    struct ForwardDispatch {
        /// Payload to send back. Cloned once per `on_udp` call.
        reply: Vec<u8>,
    }

    impl ForwardDispatch {
        fn new(reply: impl Into<Vec<u8>>) -> Self {
            Self {
                reply: reply.into(),
            }
        }
    }

    impl Dispatch for ForwardDispatch {
        fn on_udp(
            &mut self,
            src: SocketAddr,
            _dg: &[u8],
            _now_ms: u64,
            out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            out.push(EgressDatagram {
                fate: 0,
                dst: src,
                bytes: self.reply.clone(),
                df_clear: false,
            });
            DispatchOut::None
        }

        fn on_tun(&mut self, _inner: &[u8], _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}

        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}
    }

    /// Verify that `drain_udp` honours `DispatchOut::Udp`: a datagram arriving
    /// on socket `b` causes `on_udp` to return `DispatchOut::Udp`, whose
    /// payload is forwarded by `flush_tx`/`send_mmsg` and received on the peer
    /// socket `a`.
    #[test]
    fn drain_udp_forwards_dispatch_out_udp_to_peer() {
        // Two connected loopback sockets: a ↔ b.
        let a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = UdpSocket::bind("127.0.0.1:0").unwrap();
        b.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        a.connect(b.local_addr().unwrap()).unwrap();
        b.connect(a.local_addr().unwrap()).unwrap();

        // `b` must be non-blocking so drain_udp can drain it.
        set_nonblocking(b.as_raw_fd()).unwrap();
        // `a` must be non-blocking so we can do a best-effort receive check.
        set_nonblocking(a.as_raw_fd()).unwrap();

        // Send a trigger datagram from `a` → `b`.
        a.send(b"trigger").unwrap();

        // Use /dev/null as the TUN fd (DispatchOut::Udp never writes to TUN).
        let devnull = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap();
        let null_fd = devnull.as_raw_fd();

        // `ForwardDispatch` will reply with "forwarded" for each received dg.
        let mut d = ForwardDispatch::new(b"forwarded".as_slice());
        let mut bufs = Box::new([[0u8; MAX_WIRE_DATAGRAM]; MAX_DATAGRAM_BATCH]);
        let mut lens = [0usize; MAX_DATAGRAM_BATCH];
        let mut srcs = [std::net::SocketAddr::from(([0, 0, 0, 0], 0)); MAX_DATAGRAM_BATCH];
        let mut tx = Vec::new();
        let mut gso = GsoScratch::new();
        let mut coalescer = crate::tun_offload::Coalescer::new(false);
        drain_udp(
            b.as_raw_fd(),
            null_fd,
            &mut d,
            0,
            &mut bufs,
            &mut lens,
            &mut srcs,
            &mut tx,
            &mut gso,
            false,
            &mut coalescer,
        )
        .unwrap();

        // The forwarded datagram must now be readable on `a`.
        let mut recv_buf = [0u8; 64];
        let n = a
            .recv(&mut recv_buf)
            .expect("forwarded datagram must arrive on peer socket");
        assert_eq!(&recv_buf[..n], b"forwarded");
    }

    #[test]
    fn send_mmsg_delivers_each_datagram_to_its_own_dst() {
        use std::net::UdpSocket;
        // Two receiver sockets on distinct ports; one sender.
        let rx_a = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx_b = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx_a.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        rx_b.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dst_a = rx_a.local_addr().unwrap();
        let dst_b = rx_b.local_addr().unwrap();

        let batch = [
            EgressDatagram {
                fate: 0,
                dst: dst_a,
                bytes: b"to-a-1".to_vec(),
                df_clear: false,
            },
            EgressDatagram {
                fate: 0,
                dst: dst_b,
                bytes: b"to-b".to_vec(),
                df_clear: false,
            },
            EgressDatagram {
                fate: 0,
                dst: dst_a,
                bytes: b"to-a-2".to_vec(),
                df_clear: false,
            },
        ];
        let mut arena = MmsgBatchArena::new_boxed();
        let mut sent = 0;
        while sent < batch.len() {
            let n = send_mmsg(tx.as_raw_fd(), &batch[sent..], &mut arena).unwrap();
            assert!(n > 0, "send_mmsg made no progress");
            sent += n;
        }
        assert_eq!(sent, 3);

        let mut buf = [0u8; 64];
        // rx_a receives two datagrams (order preserved within a dst).
        let (n1, _) = rx_a.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n1], b"to-a-1");
        let (n2, _) = rx_a.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n2], b"to-a-2");
        // rx_b receives its one.
        let (n3, _) = rx_b.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n3], b"to-b");
    }

    #[test]
    fn recv_mmsg_returns_bytes_and_source_per_datagram() {
        use std::net::UdpSocket;
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx_addr = rx.local_addr().unwrap();
        let tx_addr = tx.local_addr().unwrap();
        tx.send_to(b"hello", rx_addr).unwrap();
        tx.send_to(b"world!!", rx_addr).unwrap();
        // Give the datagrams time to queue, then drain non-blocking.
        std::thread::sleep(std::time::Duration::from_millis(50));

        let mut bufs = [[0u8; MAX_WIRE_DATAGRAM]; 4];
        let mut lens = [0usize; 4];
        let mut srcs = [std::net::SocketAddr::from(([0, 0, 0, 0], 0)); 4];
        let mut arena = MmsgBatchArena::new_boxed();
        let n = recv_mmsg(rx.as_raw_fd(), &mut bufs, &mut lens, &mut srcs, &mut arena).unwrap();
        assert_eq!(n, 2);
        assert_eq!(&bufs[0][..lens[0]], b"hello");
        assert_eq!(&bufs[1][..lens[1]], b"world!!");
        assert_eq!(srcs[0], tx_addr);
        assert_eq!(srcs[1], tx_addr);
    }

    #[test]
    fn recv_mmsg_returns_zero_when_nothing_queued() {
        use std::net::UdpSocket;
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let mut bufs = [[0u8; MAX_WIRE_DATAGRAM]; 4];
        let mut lens = [0usize; 4];
        let mut srcs = [std::net::SocketAddr::from(([0, 0, 0, 0], 0)); 4];
        let mut arena = MmsgBatchArena::new_boxed();
        assert_eq!(
            recv_mmsg(rx.as_raw_fd(), &mut bufs, &mut lens, &mut srcs, &mut arena).unwrap(),
            0
        );
    }

    #[test]
    fn send_gso_delivers_each_segment_when_supported() {
        use std::net::UdpSocket;
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx_addr = rx.local_addr().unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_nonblocking(true).unwrap();

        let run = vec![
            EgressDatagram {
                fate: 1,
                dst: rx_addr,
                bytes: vec![0xAA; 1000],
                df_clear: false,
            },
            EgressDatagram {
                fate: 2,
                dst: rx_addr,
                bytes: vec![0xBB; 1000],
                df_clear: false,
            },
            EgressDatagram {
                fate: 3,
                dst: rx_addr,
                bytes: vec![0xCC; 1000],
                df_clear: false,
            },
        ];
        let mut payload = Vec::new();
        let accepted =
            send_gso(tx.as_raw_fd(), &run, 1000, rx_addr, &mut payload).expect("send_gso");
        if !matches!(accepted, GsoSend::Done) {
            return; // kernel lacks UDP_SEGMENT here — nothing to assert.
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut got = Vec::new();
        let mut buf = [0u8; 2048];
        while let Ok((n, _)) = rx.recv_from(&mut buf) {
            got.push(buf[..n].to_vec());
        }
        assert_eq!(got.len(), 3, "GSO must segment into 3 separate datagrams");
        assert!(got.iter().all(|d| d.len() == 1000));
    }

    #[test]
    fn flush_tx_delivers_all_datagrams_gso_or_fallback() {
        use std::net::UdpSocket;
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx_addr = rx.local_addr().unwrap();
        let tx_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_nonblocking(true).unwrap();

        // fates [1,2,3,1]: one 3-run (0,1,2) + a deferred singleton (3).
        let mut tx: Vec<EgressDatagram> = [1u16, 2, 3, 1]
            .iter()
            .map(|&f| EgressDatagram {
                fate: f,
                dst: rx_addr,
                bytes: vec![f as u8; 1000],
                df_clear: false,
            })
            .collect();
        let mut gso = GsoScratch::new();
        flush_tx(tx_sock.as_raw_fd(), &mut tx, &mut gso).expect("flush_tx");
        assert!(tx.is_empty(), "flush_tx must drain tx");

        std::thread::sleep(std::time::Duration::from_millis(50));
        let mut count = 0;
        let mut buf = [0u8; 2048];
        while let Ok((n, _)) = rx.recv_from(&mut buf) {
            assert_eq!(n, 1000);
            count += 1;
        }
        assert_eq!(
            count, 4,
            "all four datagrams must arrive (GSO or plain fallback)"
        );
    }

    /// Counts what it is given and answers every datagram with one to `reply`.
    struct Counter {
        tun: usize,
        udp: usize,
        reply: Option<SocketAddr>,
    }

    impl Dispatch for Counter {
        fn on_udp(
            &mut self,
            _src: SocketAddr,
            _dg: &[u8],
            _now_ms: u64,
            out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            self.udp += 1;
            out.extend(self.reply.map(|dst| EgressDatagram {
                fate: 0,
                dst,
                bytes: vec![1; 32],
                df_clear: false,
            }));
            DispatchOut::None
        }

        fn on_tun(&mut self, _inner: &[u8], _now_ms: u64, _out: &mut Vec<EgressDatagram>) {
            self.tun += 1;
        }

        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}
    }

    fn counter(reply: Option<SocketAddr>) -> Counter {
        Counter {
            tun: 0,
            udp: 0,
            reply,
        }
    }

    /// A burst of `packets` handled while a fake clock advances 1 ms every
    /// `per_ms` packets; returns each packet's stamp and the clock reads made.
    fn stamp_burst(packets: u32, per_ms: u32) -> (Vec<u64>, Vec<u64>, u32) {
        let start = std::time::Instant::now();
        let mut clock = BurstClock::new(start, 0);
        let mut now_ms = clock.read(start);
        let (mut stamps, mut truth, mut reads) = (Vec::new(), Vec::new(), 0);
        for i in 0..packets {
            let at = start + std::time::Duration::from_millis(u64::from(i / per_ms));
            if let Some(ms) = clock.after_packets(1, || {
                reads += 1;
                at
            }) {
                now_ms = ms;
            }
            stamps.push(now_ms);
            truth.push(u64::from(i / per_ms));
        }
        (stamps, truth, reads)
    }

    #[test]
    fn burst_clock_advances_within_one_long_burst() {
        // 10,000 packets at 20 per ms: 500 ms inside one wakeup.
        let (stamps, truth, reads) = stamp_burst(10_000, 20);
        let lag = stamps.iter().zip(&truth).map(|(s, t)| t - s).max().unwrap();
        // 64 packets at 20/ms is 3.2 ms: never more than 4 ms behind.
        assert!(lag <= 4, "clock lags {lag} ms");
        // The last read was at packet 9,983 (the 156th multiple of 64, less one).
        assert_eq!(*stamps.last().unwrap(), 9_983 / 20);
        assert_eq!(
            reads,
            10_000 / CLOCK_REFRESH_PACKETS,
            "one read per 64 packets"
        );
    }

    #[test]
    fn burst_clock_reads_only_after_enough_packets() {
        let start = std::time::Instant::now();
        let mut clock = BurstClock::new(start, 0);
        let later = start + std::time::Duration::from_millis(7);
        for _ in 1..CLOCK_REFRESH_PACKETS {
            assert_eq!(clock.after_packets(1, || panic!("read too early")), None);
        }
        assert_eq!(clock.after_packets(1, || later), Some(7));
        // The count starts over after a read, and after a wakeup's read.
        assert_eq!(clock.after_packets(1, || panic!("read too early")), None);
        assert_eq!(clock.read(later), 7);
        assert_eq!(
            clock.after_packets(CLOCK_REFRESH_PACKETS - 1, || panic!("read too early")),
            None
        );
        assert_eq!(clock.after_packets(1, || later), Some(7));
    }

    #[test]
    fn burst_clock_counts_from_its_origin_reading() {
        let origin = std::time::Instant::now();
        let mut clock = BurstClock::new(origin, 1_000);
        assert_eq!(clock.read(origin), 1_000);
        assert_eq!(
            clock.read(origin + std::time::Duration::from_millis(25)),
            1_025
        );
        // A reading from before the origin is the origin's.
        assert_eq!(
            BurstClock::new(origin + std::time::Duration::from_millis(5), 9).read(origin),
            9
        );
    }

    /// Takes `delay` over each packet and keeps the time each was handed.
    struct SlowStamps {
        delay: std::time::Duration,
        stamps: Vec<u64>,
        finish: Option<u64>,
    }

    impl Dispatch for SlowStamps {
        fn on_udp(
            &mut self,
            _src: SocketAddr,
            _dg: &[u8],
            now_ms: u64,
            _out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            std::thread::sleep(self.delay);
            self.stamps.push(now_ms);
            DispatchOut::None
        }

        fn on_tun(&mut self, _inner: &[u8], now_ms: u64, _out: &mut Vec<EgressDatagram>) {
            std::thread::sleep(self.delay);
            self.stamps.push(now_ms);
        }

        fn finish_tun(&mut self, now_ms: u64, _out: &mut Vec<EgressDatagram>) {
            self.finish = Some(now_ms);
        }

        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}
    }

    fn slow_stamps() -> SlowStamps {
        SlowStamps {
            delay: std::time::Duration::from_micros(300),
            stamps: Vec::new(),
            finish: None,
        }
    }

    /// The clock moves on through one long TUN burst: 256 packets at 0.3 ms
    /// each are ~77 ms, and the last ones (and `finish_tun`) see that.
    #[test]
    fn drain_tun_reads_the_clock_through_a_long_burst() {
        let tun = std::fs::File::open("/dev/zero").unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut d = slow_stamps();
        drain_tun(
            tun.as_raw_fd(),
            udp.as_raw_fd(),
            &mut d,
            5_000,
            &mut Vec::new(),
            &mut GsoScratch::new(),
            false,
            &mut [0u8; 64],
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(d.stamps.len(), MAX_TUN_READS_PER_WAKE);
        assert_eq!(d.stamps[0], 5_000);
        assert!(d.stamps.windows(2).all(|w| w[0] <= w[1]));
        let last = *d.stamps.last().unwrap();
        assert!(last >= 5_000 + 40, "last packet stamped {last}");
        assert!(d.finish.unwrap() >= last);
    }

    /// The same through one long receive drain.
    #[test]
    fn drain_udp_reads_the_clock_through_a_long_burst() {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_nonblocking(true).unwrap();
        crate::set_socket_buffers(&udp, 4 << 20).unwrap();
        let me = udp.local_addr().unwrap();
        for _ in 0..256 {
            udp.send_to(&[1; 32], me).unwrap();
        }
        let tun = std::fs::File::options()
            .write(true)
            .open("/dev/null")
            .unwrap();
        let mut d = slow_stamps();
        drain_udp(
            udp.as_raw_fd(),
            tun.as_raw_fd(),
            &mut d,
            5_000,
            &mut Box::new([[0u8; MAX_WIRE_DATAGRAM]; MAX_DATAGRAM_BATCH]),
            &mut [0; MAX_DATAGRAM_BATCH],
            &mut [me; MAX_DATAGRAM_BATCH],
            &mut Vec::new(),
            &mut GsoScratch::new(),
            false,
            &mut crate::tun_offload::Coalescer::new(false),
        )
        .unwrap();
        assert_eq!(d.stamps.len(), 256);
        assert_eq!(d.stamps[0], 5_000);
        assert!(d.stamps.windows(2).all(|w| w[0] <= w[1]));
        let last = *d.stamps.last().unwrap();
        assert!(last >= 5_000 + 40, "last datagram stamped {last}");
    }

    /// Records every time it is handed, and ends `run_poll` at its first tick:
    /// it replaces the UDP socket with one that cannot send
    /// (`send_error::make_sends_fail`), then queues a datagram.
    struct OneWakeup(SlowStamps, RawFd);

    impl Dispatch for OneWakeup {
        fn on_udp(
            &mut self,
            src: SocketAddr,
            dg: &[u8],
            now_ms: u64,
            out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            self.0.on_udp(src, dg, now_ms, out)
        }

        fn on_tun(&mut self, inner: &[u8], now_ms: u64, out: &mut Vec<EgressDatagram>) {
            self.0.on_tun(inner, now_ms, out);
        }

        fn finish_tun(&mut self, now_ms: u64, _out: &mut Vec<EgressDatagram>) {
            self.0.stamps.push(now_ms);
        }

        fn tick(&mut self, now_ms: u64, out: &mut Vec<EgressDatagram>) {
            self.0.stamps.push(now_ms);
            // The send below ends the loop.
            crate::send_error::make_sends_fail(self.1);
            out.push(EgressDatagram {
                fate: 0,
                dst: "127.0.0.1:9".parse().unwrap(),
                bytes: vec![0],
                df_clear: false,
            });
        }
    }

    /// The UDP and TUN drains of one wakeup: the second starts from the time
    /// the first ended at, not from the wakeup's, so times never go back.
    #[test]
    fn run_poll_times_never_go_back_across_one_wakeup() {
        use std::os::fd::IntoRawFd;
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        crate::set_socket_buffers(&sock, 4 << 20).unwrap();
        let me = sock.local_addr().unwrap();
        for _ in 0..256 {
            sock.send_to(&[1; 32], me).unwrap();
        }
        let udp_fd = sock.into_raw_fd();
        // A pipe stands in for the TUN device, holding more than one wakeup
        // reads (256 reads of up to `MAX_WIRE_DATAGRAM`).
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-element array.
        let made = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK) };
        assert_eq!(made, 0);
        let (tun_rd, tun_wr) = (fds[0], fds[1]);
        // SAFETY: `tun_wr` is an open pipe fd.
        unsafe { libc::fcntl(tun_wr, libc::F_SETPIPE_SZ, 1 << 20) };
        let chunk = [0u8; MAX_WIRE_DATAGRAM];
        let mut queued = 0;
        while queued < 300 * MAX_WIRE_DATAGRAM {
            // SAFETY: `tun_wr` is open and `chunk` is valid for its length.
            let n = unsafe { libc::write(tun_wr, chunk.as_ptr().cast(), chunk.len()) };
            if n <= 0 {
                break;
            }
            queued += usize::try_from(n).unwrap();
        }
        assert!(
            queued > 256 * MAX_WIRE_DATAGRAM,
            "pipe holds {queued} bytes"
        );

        let mut d = OneWakeup(slow_stamps(), udp_fd);
        assert!(run_poll(udp_fd, tun_rd, false, false, &mut d).is_err());
        for fd in [udp_fd, tun_rd, tun_wr] {
            // SAFETY: each fd is open, owned by this test, and closed once.
            unsafe { libc::close(fd) };
        }
        let stamps = &d.0.stamps;
        assert!(stamps.len() > 400, "{} stamps", stamps.len());
        let back = stamps.windows(2).position(|w| w[1] < w[0]);
        assert_eq!(back, None, "time went back: {stamps:?}");
        assert!(*stamps.last().unwrap() >= 100, "two ~77 ms drains");
    }

    /// A TUN device that always has another packet must not keep the driver from
    /// its UDP socket.
    #[test]
    fn drain_tun_returns_while_the_tun_still_has_packets() {
        let tun = std::fs::File::open("/dev/zero").unwrap();
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut d = counter(None);
        drain_tun(
            tun.as_raw_fd(),
            udp.as_raw_fd(),
            &mut d,
            0,
            &mut Vec::new(),
            &mut GsoScratch::new(),
            false,
            &mut [0u8; 64],
            &mut Vec::new(),
            &mut Vec::new(),
        )
        .unwrap();
        assert_eq!(d.tun, MAX_TUN_READS_PER_WAKE);
    }

    /// Nor must a socket that fills as fast as it is emptied.
    #[test]
    fn drain_udp_returns_while_the_socket_still_has_datagrams() {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        udp.set_nonblocking(true).unwrap();
        crate::set_socket_buffers(&udp, 4 << 20).unwrap();
        let me = udp.local_addr().unwrap();
        for _ in 0..MAX_DATAGRAM_BATCH {
            udp.send_to(&[1; 32], me).unwrap();
        }
        let tun = std::fs::File::options()
            .write(true)
            .open("/dev/null")
            .unwrap();
        let mut d = counter(Some(me));
        drain_udp(
            udp.as_raw_fd(),
            tun.as_raw_fd(),
            &mut d,
            0,
            &mut Box::new([[0u8; MAX_WIRE_DATAGRAM]; MAX_DATAGRAM_BATCH]),
            &mut [0; MAX_DATAGRAM_BATCH],
            &mut [me; MAX_DATAGRAM_BATCH],
            &mut Vec::new(),
            &mut GsoScratch::new(),
            false,
            &mut crate::tun_offload::Coalescer::new(false),
        )
        .unwrap();
        assert_eq!(d.udp, MAX_UDP_BATCHES_PER_WAKE * MAX_DATAGRAM_BATCH);
    }

    /// A run whose segments exceed the path MTU is refused by the kernel as a GSO
    /// send. It must go out as plain datagrams (which IP fragments) instead of
    /// failing the driver, and GSO must stay on for other runs.
    #[test]
    fn flush_tx_sends_segments_larger_than_the_mtu_without_gso() {
        use std::net::UdpSocket;
        let rx = UdpSocket::bind("[::1]:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let tx_sock = UdpSocket::bind("[::1]:0").unwrap();
        let mtu: libc::c_int = 1280;
        // SAFETY: `mtu` is a live c_int and its size is passed as the length.
        let rc = unsafe {
            libc::setsockopt(
                tx_sock.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU,
                std::ptr::from_ref(&mtu).cast(),
                libc::socklen_t::try_from(size_of::<libc::c_int>()).unwrap(),
            )
        };
        assert_eq!(rc, 0, "IPV6_MTU: {}", io::Error::last_os_error());

        let dst = rx.local_addr().unwrap();
        let mut gso = GsoScratch::new();
        let mut buf = [0u8; 2048];
        for len in [1400, 1000] {
            let mut tx = vec![
                EgressDatagram {
                    fate: 0,
                    dst,
                    bytes: vec![7; len],
                    df_clear: false,
                };
                3
            ];
            flush_tx(tx_sock.as_raw_fd(), &mut tx, &mut gso).expect("flush_tx");
            for _ in 0..3 {
                assert_eq!(rx.recv(&mut buf).expect("datagram arrives"), len);
            }
            assert!(gso.enabled, "GSO stays on for segments that fit");
        }
    }

    #[test]
    fn send_mmsg_with_reused_arena_bursts_and_empty_batches() {
        use std::net::UdpSocket;
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dst = rx.local_addr().unwrap();

        let mut arena = MmsgBatchArena::new_boxed();

        // 1. Zero-sized batch returns Ok(0)
        let empty: [EgressDatagram; 0] = [];
        let n0 = send_mmsg(tx.as_raw_fd(), &empty, &mut arena).unwrap();
        assert_eq!(n0, 0);

        // 2. Initial burst of 3 datagrams
        let burst1 = [
            EgressDatagram {
                fate: 1,
                dst,
                bytes: b"batch-1-msg-1".to_vec(),
                df_clear: false,
            },
            EgressDatagram {
                fate: 2,
                dst,
                bytes: b"batch-1-msg-2-extended".to_vec(),
                df_clear: false,
            },
            EgressDatagram {
                fate: 3,
                dst,
                bytes: b"batch-1-msg-3".to_vec(),
                df_clear: false,
            },
        ];
        let mut sent = 0;
        while sent < burst1.len() {
            let n = send_mmsg(tx.as_raw_fd(), &burst1[sent..], &mut arena).unwrap();
            assert!(n > 0, "send_mmsg made no progress");
            sent += n;
        }
        assert_eq!(sent, 3);

        // Receive burst 1
        let mut buf = [0u8; 128];
        for expected in &[
            b"batch-1-msg-1".as_slice(),
            b"batch-1-msg-2-extended".as_slice(),
            b"batch-1-msg-3".as_slice(),
        ] {
            let (n, _) = rx.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], *expected);
        }

        // 3. Reused arena with a partial / smaller burst of 1 datagram
        let burst2 = [EgressDatagram {
            fate: 4,
            dst,
            bytes: b"batch-2-single".to_vec(),
            df_clear: false,
        }];
        let n2 = send_mmsg(tx.as_raw_fd(), &burst2, &mut arena).unwrap();
        assert_eq!(n2, 1);

        let (n, _) = rx.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"batch-2-single");

        // 4. Zero-sized batch on reused arena
        assert_eq!(send_mmsg(tx.as_raw_fd(), &empty, &mut arena).unwrap(), 0);

        // 5. Subsequent larger burst on the same reused arena
        let burst3: Vec<EgressDatagram> = (0..8)
            .map(|i| EgressDatagram {
                fate: i as u16,
                dst,
                bytes: format!("batch-3-item-{}", i).into_bytes(),
                df_clear: false,
            })
            .collect();
        let mut sent = 0;
        while sent < burst3.len() {
            let n = send_mmsg(tx.as_raw_fd(), &burst3[sent..], &mut arena).unwrap();
            assert!(n > 0, "send_mmsg made no progress");
            sent += n;
        }
        assert_eq!(sent, 8);

        for i in 0..8 {
            let (n, _) = rx.recv_from(&mut buf).unwrap();
            assert_eq!(&buf[..n], format!("batch-3-item-{}", i).as_bytes());
        }
    }

    #[test]
    fn recv_mmsg_with_reused_arena_repeated_bursts_and_partial_batches() {
        use std::net::UdpSocket;
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx_addr = rx.local_addr().unwrap();
        let tx_addr = tx.local_addr().unwrap();

        let mut arena = MmsgBatchArena::new_boxed();
        let mut bufs = [[0u8; MAX_WIRE_DATAGRAM]; 8];
        let mut lens = [0usize; 8];
        let mut srcs = [std::net::SocketAddr::from(([0, 0, 0, 0], 0)); 8];

        // 1. Empty socket returns 0
        let n0 = recv_mmsg(rx.as_raw_fd(), &mut bufs, &mut lens, &mut srcs, &mut arena).unwrap();
        assert_eq!(n0, 0);

        // 2. First burst of 3 datagrams
        tx.send_to(b"burst-one-msg-1", rx_addr).unwrap();
        tx.send_to(b"burst-one-msg-2", rx_addr).unwrap();
        tx.send_to(b"burst-one-msg-3", rx_addr).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));

        let n1 = recv_mmsg(rx.as_raw_fd(), &mut bufs, &mut lens, &mut srcs, &mut arena).unwrap();
        assert_eq!(n1, 3);
        assert_eq!(&bufs[0][..lens[0]], b"burst-one-msg-1");
        assert_eq!(&bufs[1][..lens[1]], b"burst-one-msg-2");
        assert_eq!(&bufs[2][..lens[2]], b"burst-one-msg-3");
        assert_eq!(srcs[0], tx_addr);
        assert_eq!(srcs[1], tx_addr);
        assert_eq!(srcs[2], tx_addr);

        // 3. Empty socket immediately after drain returns 0 on reused arena
        let n_empty =
            recv_mmsg(rx.as_raw_fd(), &mut bufs, &mut lens, &mut srcs, &mut arena).unwrap();
        assert_eq!(n_empty, 0);

        // 4. Partial burst: smaller than previous (1 datagram).
        // Verifies no stale cross-contamination from slot 1 or 2 of previous burst.
        tx.send_to(b"burst-two-single", rx_addr).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));

        let n2 = recv_mmsg(rx.as_raw_fd(), &mut bufs, &mut lens, &mut srcs, &mut arena).unwrap();
        assert_eq!(n2, 1);
        assert_eq!(&bufs[0][..lens[0]], b"burst-two-single");
        assert_eq!(srcs[0], tx_addr);

        // 5. Larger burst of 5 datagrams of various lengths
        let payloads = [
            b"payload-alpha".as_slice(),
            b"p-beta".as_slice(),
            b"payload-gamma-longer-data-string".as_slice(),
            b"delta".as_slice(),
            b"epsilon-test-end".as_slice(),
        ];
        for p in &payloads {
            tx.send_to(p, rx_addr).unwrap();
        }
        std::thread::sleep(std::time::Duration::from_millis(50));

        let n3 = recv_mmsg(rx.as_raw_fd(), &mut bufs, &mut lens, &mut srcs, &mut arena).unwrap();
        assert_eq!(n3, 5);
        for i in 0..5 {
            assert_eq!(&bufs[i][..lens[i]], payloads[i]);
            assert_eq!(srcs[i], tx_addr);
        }
    }

    #[test]
    fn mmsg_batch_arena_pointer_integrity_across_bursts() {
        use std::net::UdpSocket;
        let mut arena = MmsgBatchArena::new_boxed();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dst = sock.local_addr().unwrap();

        let batch = [
            EgressDatagram {
                fate: 0,
                dst,
                bytes: b"test1".to_vec(),
                df_clear: false,
            },
            EgressDatagram {
                fate: 0,
                dst,
                bytes: b"test2".to_vec(),
                df_clear: false,
            },
        ];

        for _ in 0..5 {
            send_mmsg(sock.as_raw_fd(), &batch, &mut arena).unwrap();

            // Check that pointers within arena point to its own internal structs
            for i in 0..2 {
                let iov_ptr = arena.msgs[i].msg_hdr.msg_iov;
                let expected_iov_ptr = &raw mut arena.iovecs[i];
                assert_eq!(iov_ptr, expected_iov_ptr);

                let name_ptr = arena.msgs[i].msg_hdr.msg_name;
                let expected_name_ptr =
                    std::ptr::from_mut(&mut arena.storages[i]).cast::<libc::c_void>();
                assert_eq!(name_ptr, expected_name_ptr);
            }
        }
    }

    #[test]
    fn send_mmsg_indexed_sparse_and_empty() {
        use std::net::UdpSocket;
        let mut arena = MmsgBatchArena::new_boxed();
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let rx_addr = rx.local_addr().unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();

        let batch = [
            EgressDatagram {
                fate: 0,
                dst: rx_addr,
                bytes: b"zero".to_vec(),
                df_clear: false,
            },
            EgressDatagram {
                fate: 0,
                dst: rx_addr,
                bytes: b"one".to_vec(),
                df_clear: false,
            },
            EgressDatagram {
                fate: 0,
                dst: rx_addr,
                bytes: b"two".to_vec(),
                df_clear: false,
            },
            EgressDatagram {
                fate: 0,
                dst: rx_addr,
                bytes: b"three".to_vec(),
                df_clear: false,
            },
        ];

        // Empty indices returns 0
        let n_empty = send_mmsg_indexed(tx.as_raw_fd(), &batch, &[], &mut arena).unwrap();
        assert_eq!(n_empty, 0);

        // Sparse out-of-order dispatch: indices [3, 1]
        let n_sent = send_mmsg_indexed(tx.as_raw_fd(), &batch, &[3, 1], &mut arena).unwrap();
        assert_eq!(n_sent, 2);

        let mut buf = [0u8; 64];
        let (len1, _) = rx.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len1], b"three");

        let (len2, _) = rx.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len2], b"one");
    }

    #[test]
    fn send_run_plain_indexed_drainage() {
        use std::net::UdpSocket;
        let mut arena = MmsgBatchArena::new_boxed();
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let rx_addr = rx.local_addr().unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();

        let batch = [
            EgressDatagram {
                fate: 0,
                dst: rx_addr,
                bytes: b"alpha".to_vec(),
                df_clear: false,
            },
            EgressDatagram {
                fate: 0,
                dst: rx_addr,
                bytes: b"beta".to_vec(),
                df_clear: false,
            },
            EgressDatagram {
                fate: 0,
                dst: rx_addr,
                bytes: b"gamma".to_vec(),
                df_clear: false,
            },
        ];

        send_run_plain_indexed(tx.as_raw_fd(), &batch, &[0, 2], &mut arena).unwrap();

        let mut buf = [0u8; 64];
        let (len1, _) = rx.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len1], b"alpha");

        let (len2, _) = rx.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..len2], b"gamma");
    }

    /// A datagram the kernel refuses as too large (`EMSGSIZE`: past the
    /// interface MTU on a socket that does not fragment, or past 65507 bytes as
    /// here) is dropped on its own; the rest of the batch still goes (#536).
    #[test]
    fn flush_tx_drops_a_too_large_datagram_and_sends_the_rest() {
        for gso_on in [false, true] {
            let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
            rx.set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let dst = rx.local_addr().unwrap();
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            crate::set_no_fragment(&sock).unwrap();
            let mut gso = GsoScratch::new();
            gso.enabled = gso_on;
            let dg = |fate, bytes: Vec<u8>| EgressDatagram {
                fate,
                dst,
                bytes,
                df_clear: false,
            };
            let mut tx = vec![
                dg(0, vec![1; 1200]),
                dg(0, vec![2; 65_508]),
                dg(0, vec![3; 1200]),
                dg(0, vec![4; 1200]),
            ];
            let before = crate::send_error::dropped(DropReason::TooBig);
            flush_tx(sock.as_raw_fd(), &mut tx, &mut gso).expect("flush_tx");
            assert!(crate::send_error::dropped(DropReason::TooBig) > before);
            let mut got = Vec::new();
            let mut buf = vec![0u8; 70_000];
            for _ in 0..3 {
                let (n, _) = rx.recv_from(&mut buf).expect("datagram");
                got.push((buf[0], n));
            }
            got.sort_unstable();
            assert_eq!(got, [(1, 1200), (3, 1200), (4, 1200)], "gso {gso_on}");
        }
    }

    /// First bytes of the datagrams waiting on `rx`, in order.
    fn first_bytes(rx: &std::net::UdpSocket) -> Vec<u8> {
        rx.set_nonblocking(true).unwrap();
        let mut buf = [0u8; 2048];
        let mut got = Vec::new();
        while rx.recv(&mut buf).is_ok() {
            got.push(buf[0]);
        }
        got
    }

    /// Datagrams to addresses the kernel refuses cost only themselves: the
    /// rest of the batch goes, in order, and GSO stays on.
    #[test]
    fn flush_tx_skips_refused_destinations() {
        for gso_on in [false, true] {
            let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            let mut gso = GsoScratch::new();
            gso.enabled = gso_on;
            let before = crate::send_error::dropped(DropReason::Refused);
            let mut tx = crate::send_error::mixed_batch(rx.local_addr().unwrap());
            flush_tx(sock.as_raw_fd(), &mut tx, &mut gso).expect("not fatal");
            assert!(tx.is_empty());
            assert_eq!(first_bytes(&rx), [1, 2, 3, 4, 5, 6], "gso {gso_on}");
            assert_eq!(gso.enabled, gso_on, "an address must not turn GSO off");
            assert!(crate::send_error::dropped(DropReason::Refused) >= before + 9);
        }
    }

    /// A full send buffer drops the batch, and every datagram is counted:
    /// plain, GSO and DF-clear sends.
    #[test]
    fn flush_tx_counts_what_a_full_buffer_drops() {
        let (sock, _peer) = crate::send_error::full_socket();
        let fd = sock.as_raw_fd();
        for (gso_on, df_clear) in [(false, false), (true, false), (false, true)] {
            let mut gso = GsoScratch::new();
            gso.enabled = gso_on;
            let mut tx = crate::send_error::mixed_batch("127.0.0.1:9".parse().unwrap());
            for dg in &mut tx {
                dg.df_clear = df_clear;
            }
            let before = crate::send_error::dropped(DropReason::Buffer);
            flush_tx(fd, &mut tx, &mut gso).expect("not fatal");
            assert!(tx.is_empty());
            let n = crate::send_error::dropped(DropReason::Buffer) - before;
            assert!(n >= 15, "gso {gso_on}, DF clear {df_clear}: {n}");
        }
        // Datagrams that form no run go through the indexed plain send.
        let mut gso = GsoScratch::new();
        let mut tx = crate::send_error::mixed_batch("127.0.0.1:9".parse().unwrap());
        for (len, dg) in (100..).zip(&mut tx) {
            dg.bytes = vec![0; len];
        }
        let before = crate::send_error::dropped(DropReason::Buffer);
        flush_tx(fd, &mut tx, &mut gso).expect("not fatal");
        assert!(crate::send_error::dropped(DropReason::Buffer) >= before + 15);
    }

    /// A socket that cannot do GSO still turns it off, and the run it was
    /// found out with goes out whole.
    #[test]
    fn flush_tx_turns_gso_off_when_the_socket_refuses_it() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        crate::send_error::refuse_gso(&sock, true);
        let mut gso = GsoScratch::new();
        let mut tx = crate::send_error::mixed_batch(rx.local_addr().unwrap());
        flush_tx(sock.as_raw_fd(), &mut tx, &mut gso).expect("not fatal");
        assert!(!gso.enabled);
        assert_eq!(first_bytes(&rx), [1, 2, 3, 4, 5, 6]);
    }

    /// A refusal that is over when the run is retried leaves GSO on, and so
    /// does a run too large for the interface.
    #[test]
    fn a_passing_gso_refusal_keeps_gso_on() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dst = rx.local_addr().unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fd = sock.as_raw_fd();
        let tx = crate::send_error::mixed_batch(dst);
        let run = |segment_size| crate::gso::GsoRun {
            members: vec![0, 1, 2],
            segment_size,
        };
        let mut plain = Vec::new();
        assert!(retry_refused_gso(fd, &tx, &run(200), dst, &mut plain).unwrap());
        assert!(plain.is_empty());
        assert_eq!(first_bytes(&rx), [1, 2, 3]);

        crate::send_error::refuse_gso(&sock, true);
        assert!(!retry_refused_gso(fd, &tx, &run(200), dst, &mut plain).unwrap());
        assert_eq!(plain, [1, 2]);
        assert_eq!(first_bytes(&rx), [1]);

        let big: Vec<_> = (0..3)
            .map(|fate| EgressDatagram {
                fate,
                dst,
                bytes: vec![0; 65_508],
                df_clear: false,
            })
            .collect();
        plain.clear();
        assert!(retry_refused_gso(fd, &big, &run(65_508), dst, &mut plain).unwrap());
        assert_eq!(plain, [0, 1, 2]);
    }

    #[test]
    fn gso_send_errors() {
        let of = |errno| GsoSend::from_error(io::Error::from_raw_os_error(errno));
        for errno in [libc::EAGAIN, libc::ENOBUFS] {
            assert!(matches!(of(errno), Ok(GsoSend::Full)), "{errno}");
        }
        assert!(matches!(of(libc::EMSGSIZE), Ok(GsoSend::TooBig)));
        for errno in [libc::EINVAL, libc::EIO, libc::EOPNOTSUPP] {
            assert!(matches!(of(errno), Ok(GsoSend::Unsupported)), "{errno}");
        }
        for errno in [libc::ENETUNREACH, libc::EACCES, libc::EPERM] {
            assert!(matches!(of(errno), Ok(GsoSend::Refused(_))), "{errno}");
        }
        assert!(of(libc::EBADF).is_err());
    }

    /// One failed call goes past every datagram to the refused destination at
    /// the front, and no further.
    #[test]
    fn send_mmsg_goes_past_refused_datagrams() {
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fd = sock.as_raw_fd();
        let batch = crate::send_error::mixed_batch(rx.local_addr().unwrap());
        let mut arena = MmsgBatchArena::new_boxed();
        // 0..3 go; 3..6, 6..9 and 9..12 are refused; 12..15 go.
        for (from, n) in [(0, 3), (3, 3), (6, 3), (9, 3), (12, 3)] {
            assert_eq!(send_mmsg(fd, &batch[from..], &mut arena).unwrap(), n);
        }
        assert_eq!(first_bytes(&rx), [1, 2, 3, 4, 5, 6]);

        let indices = [3, 0, 4, 5, 6, 12];
        for (from, n) in [(0, 1), (1, 1), (2, 2), (4, 1), (5, 1)] {
            let sent = send_mmsg_indexed(fd, &batch, &indices[from..], &mut arena).unwrap();
            assert_eq!(sent, n, "from {from}");
        }
        assert_eq!(first_bytes(&rx), [1, 4]);
    }

    #[test]
    fn flush_tx_fails_when_the_socket_is_unusable() {
        let null = std::fs::File::open("/dev/null").unwrap();
        for gso_on in [false, true] {
            let mut gso = GsoScratch::new();
            gso.enabled = gso_on;
            let mut tx = crate::send_error::mixed_batch("127.0.0.1:9".parse().unwrap());
            let e = flush_tx(null.as_raw_fd(), &mut tx, &mut gso).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(libc::ENOTSOCK), "gso {gso_on}");
        }
    }

    /// An earlier send's error, reported by the next receive, does not end
    /// the loop.
    #[test]
    fn a_reported_send_error_does_not_fail_the_receive() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        // An address no other test binds.
        let closed = UdpSocket::bind("127.0.0.99:0").unwrap();
        let to = closed.local_addr().unwrap();
        drop(closed);
        sock.connect(to).unwrap();
        let mut bufs = [[0u8; MAX_WIRE_DATAGRAM]; 2];
        let mut lens = [0usize; 2];
        let mut srcs = [to; 2];
        let mut arena = MmsgBatchArena::new_boxed();
        sock.send(b"x").unwrap();
        let n = recv_mmsg(
            sock.as_raw_fd(),
            &mut bufs,
            &mut lens,
            &mut srcs,
            &mut arena,
        );
        assert_eq!(n.unwrap(), 0);

        // The error is there to be had: a plain receive reports it.
        sock.send(b"x").unwrap();
        let e = sock.recv(&mut bufs[0]).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ECONNREFUSED));

        sock.send(b"x").unwrap();
        let mut out = [crate::batch::ReceivedDatagram { len: 0, src: to }; 2];
        let n = crate::batch::BatchUdpSocket::new(&sock).recvmmsg_batch(&mut bufs, &mut out);
        assert_eq!(n.unwrap(), 0);
    }

    /// DF-clear datagrams go first and one by one; the rest keep their
    /// order and batching.
    #[test]
    fn flush_tx_sends_df_clear_datagrams_first() {
        let _serial = crate::local_mtu::DF_CLEAR_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let held = UdpSocket::bind("127.0.0.1:0").unwrap();
        held.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        crate::set_no_fragment(&sock).unwrap();
        let dg = |b: u8, dst, df_clear| EgressDatagram {
            fate: u16::from(b),
            dst,
            bytes: vec![b; 200],
            df_clear,
        };
        let to = rx.local_addr().unwrap();
        for gso_on in [false, true] {
            let mut gso = GsoScratch::new();
            gso.enabled = gso_on;
            let mut tx = vec![dg(1, to, false), dg(2, to, false), dg(3, to, true)];
            flush_tx(sock.as_raw_fd(), &mut tx, &mut gso).unwrap();
            let mut buf = [0u8; 512];
            let got: Vec<u8> = (0..3)
                .map(|_| {
                    rx.recv(&mut buf).unwrap();
                    buf[0]
                })
                .collect();
            assert_eq!(got, [3, 1, 2], "gso {gso_on}");
            assert!(crate::is_no_fragment(&sock).unwrap());
        }
        // A destination held DF-clear is the sessions' business: unflagged,
        // a datagram to it keeps DF set and its batch.
        let held_to = held.local_addr().unwrap();
        crate::local_mtu::hold_df_clear(held_to);
        let mut gso = GsoScratch::new();
        gso.enabled = false;
        let mut tx = vec![dg(4, to, false), dg(5, held_to, false)];
        let lookups = &crate::local_mtu::DF_CLEAR_LOOKUPS;
        let before = lookups.load(std::sync::atomic::Ordering::Relaxed);
        flush_tx(sock.as_raw_fd(), &mut tx, &mut gso).unwrap();
        let after = lookups.load(std::sync::atomic::Ordering::Relaxed);
        crate::local_mtu::release_df_clear(held_to);
        assert_eq!(after, before, "no lookup of the held set");
        let mut buf = [0u8; 512];
        rx.recv(&mut buf).unwrap();
        assert_eq!(buf[0], 4);
        held.recv(&mut buf).unwrap();
        assert_eq!(buf[0], 5);
    }

    /// A GSO run whose segments are larger than the interface MTU, on a
    /// socket that does not fragment, is refused with `EMSGSIZE` (checked on
    /// Linux 6.18), not `EINVAL`: the run goes plain, each too-large datagram
    /// is dropped, and GSO stays on for the next batch (#538).
    ///
    /// Needs a 1500-byte interface: the test re-runs itself in a fresh user
    /// and network namespace (`unshare -rn`) with `lo` at MTU 1500, and skips
    /// where that is not allowed.
    #[test]
    fn gso_run_above_the_interface_mtu_keeps_gso_enabled() {
        const CHILD: &str = "YIP_IO_GSO_MTU_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let exe = std::env::current_exe().expect("test binary");
            let script = format!(
                "ip link set lo mtu 1500 up || exit 77; exec '{}' --exact \
                 poll::tests::gso_run_above_the_interface_mtu_keeps_gso_enabled \
                 --nocapture --test-threads=1",
                exe.display()
            );
            let status = std::process::Command::new("unshare")
                .args(["-rn", "sh", "-c", &script])
                .env(CHILD, "1")
                .status();
            match status {
                Ok(s) if s.success() => {}
                Ok(s) if s.code() == Some(77) => {
                    eprintln!("skipped: cannot set the lo MTU in a namespace");
                }
                // libtest exits 101 when a test fails.
                Ok(s) if s.code() == Some(101) => panic!("child run failed: {s}"),
                Ok(s) => eprintln!("skipped: unshare -rn not allowed here ({s})"),
                Err(e) => eprintln!("skipped: no unshare ({e})"),
            }
            return;
        }
        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_millis(500)))
            .unwrap();
        let dst = rx.local_addr().unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        crate::set_no_fragment(&sock).unwrap();
        let mut gso = GsoScratch::new();
        assert!(gso.enabled);
        // Distinct fates, so the three form one GSO run.
        let dg = |b: u8, len: usize| EgressDatagram {
            fate: u16::from(b),
            dst,
            bytes: vec![b; len],
            df_clear: false,
        };
        let mut tx = vec![dg(1, 1600), dg(2, 1600), dg(3, 1600)];
        crate::gso::partition_fate_safe(&tx, MAX_DATAGRAM_BATCH, &mut gso.runs);
        assert_eq!(gso.runs.len(), 1, "one GSO run");
        flush_tx(sock.as_raw_fd(), &mut tx, &mut gso).expect("flush_tx");
        assert!(gso.enabled, "GSO stays on after an over-MTU run");
        // Exact, as this process runs no other test: each once, not again
        // for the refused run.
        assert_eq!(crate::send_error::dropped(DropReason::TooBig), 3);
        let mut buf = vec![0u8; 4096];
        assert!(rx.recv_from(&mut buf).is_err(), "nothing over the MTU goes");
        // GSO still carries runs that fit.
        let mut tx = vec![dg(4, 1400), dg(5, 1400), dg(6, 1400)];
        flush_tx(sock.as_raw_fd(), &mut tx, &mut gso).expect("flush_tx");
        assert!(gso.enabled, "GSO stays on for segments that fit");
        let mut got = Vec::new();
        for _ in 0..3 {
            let (n, _) = rx.recv_from(&mut buf).expect("datagram");
            got.push((buf[0], n));
        }
        got.sort_unstable();
        assert_eq!(got, [(4, 1400), (5, 1400), (6, 1400)]);
        // Too large to go whole, but sent with DF clear: not dropped, so not
        // counted.
        let mut tx = vec![dg(7, 1600)];
        tx[0].df_clear = true;
        flush_tx(sock.as_raw_fd(), &mut tx, &mut gso).expect("flush_tx");
        assert_eq!(rx.recv_from(&mut buf).expect("fragmented").0, 1600);
        // The same for a refused run whose datagrams then go one by one, on a
        // socket that may fragment.
        let fragmenting = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut tx = vec![dg(8, 1600), dg(9, 1600)];
        flush_tx(fragmenting.as_raw_fd(), &mut tx, &mut gso).expect("flush_tx");
        for _ in 0..2 {
            assert_eq!(rx.recv_from(&mut buf).expect("fragmented").0, 1600);
        }
        assert_eq!(crate::send_error::dropped(DropReason::TooBig), 3);
    }

    #[test]
    fn flush_tx_when_gso_disabled_skips_gso_partitioning() {
        let mut gso = GsoScratch::new();
        gso.enabled = false;
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let dst = sock.local_addr().unwrap();
        let mut tx = vec![
            EgressDatagram {
                fate: 0,
                dst,
                bytes: vec![1, 2, 3],
                df_clear: false,
            },
            EgressDatagram {
                fate: 1,
                dst,
                bytes: vec![4, 5, 6],
                df_clear: false,
            },
        ];
        flush_tx(sock.as_raw_fd(), &mut tx, &mut gso).unwrap();
        assert!(
            gso.runs.is_empty(),
            "gso.runs must not be populated when GSO is disabled"
        );
    }

    #[test]
    fn write_to_tun_and_send_to_tun_pipe() {
        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `fds` is a valid 2-element integer buffer passed to `pipe`.
        let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
        assert_eq!(rc, 0, "pipe creation succeeds");
        let (rd, wr) = (fds[0], fds[1]);
        // SAFETY: `rd` is a valid open file descriptor returned by `libc::pipe`.
        let flags = unsafe { libc::fcntl(rd, libc::F_GETFL) };
        // SAFETY: `rd` is still open; F_SETFL only changes its status flags.
        unsafe { libc::fcntl(rd, libc::F_SETFL, flags | libc::O_NONBLOCK) };

        // 1. send_to_tun with empty slice writes nothing
        send_to_tun(wr, &[]);
        let mut buf = [0u8; 64];
        // SAFETY: `rd` is open and `buf` is a valid mutable slice.
        let n = unsafe { libc::read(rd, buf.as_mut_ptr().cast(), buf.len()) };
        assert!(n < 0, "read on nonblocking empty pipe should fail");

        // 2. send_to_tun with data writes data
        let payload = b"hello tun test";
        send_to_tun(wr, payload);
        // SAFETY: `rd` is open and `buf` is a valid mutable slice.
        let n = unsafe { libc::read(rd, buf.as_mut_ptr().cast(), buf.len()) };
        assert_eq!(n, payload.len() as isize);
        assert_eq!(&buf[..payload.len()], payload);

        // 3. write_to_tun with empty slice writes nothing
        let mut coalescer = crate::tun_offload::Coalescer::new(false);
        write_to_tun(wr, &[], false, &mut coalescer);
        // SAFETY: `rd` is open and `buf` is a valid mutable slice.
        let n = unsafe { libc::read(rd, buf.as_mut_ptr().cast(), buf.len()) };
        assert!(n < 0);

        // 4. write_to_tun with data (vnet_hdr = false) writes directly
        let direct = b"direct packet";
        write_to_tun(wr, direct, false, &mut coalescer);
        // SAFETY: `rd` is open and `buf` is a valid mutable slice.
        let n = unsafe { libc::read(rd, buf.as_mut_ptr().cast(), buf.len()) };
        assert_eq!(n, direct.len() as isize);
        assert_eq!(&buf[..direct.len()], direct);

        // SAFETY: `rd` and `wr` are valid open file descriptors.
        unsafe { libc::close(rd) };
        // SAFETY: `wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(wr) };
    }

    #[test]
    fn test_dispatch_xsk_hooks_default() {
        struct DefaultDispatch;
        impl Dispatch for DefaultDispatch {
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
            fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}
        }

        let mut d = DefaultDispatch;
        assert_eq!(d.xsk_fd(), None);
        let mut out = Vec::new();
        assert_eq!(d.on_xsk(0, &mut out), 0);
        assert!(out.is_empty());
    }

    /// #547: a `Dispatch` with no flush deadline never has `flush_due` work,
    /// and its tick deadline is its timeout hint, whatever that is.
    #[test]
    fn flush_and_tick_deadlines_default_to_none_and_the_timeout() {
        struct Hinted(Option<u64>);
        impl Dispatch for Hinted {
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
            fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}
            fn next_timeout_ms(&self, _now_ms: u64) -> Option<u64> {
                self.0
            }
        }
        for hint in [None, Some(0), Some(1), Some(7), Some(50)] {
            let d = Hinted(hint);
            assert_eq!(d.next_flush_ms(100), None, "no flush deadline");
            assert_eq!(d.next_tick_ms(100), hint, "the tick follows the hint");
        }
    }

    #[test]
    fn nested_aux_wakes_poll_and_flushes_only_new_datagrams() {
        use crate::epoll::{Epoll, EventWake};
        use std::os::unix::net::UnixDatagram;
        struct Aux {
            fd: RawFd,
            dst: SocketAddr,
            emit: bool,
            ticks: usize,
            wakeups: usize,
            recycles: usize,
        }
        impl Dispatch for Aux {
            fn on_udp(
                &mut self,
                _: SocketAddr,
                _: &[u8],
                _: u64,
                _: &mut Vec<EgressDatagram>,
            ) -> DispatchOut<'_> {
                unreachable!()
            }
            fn on_tun(&mut self, _: &[u8], _: u64, _: &mut Vec<EgressDatagram>) {
                unreachable!()
            }
            fn aux_fd(&self) -> Option<RawFd> {
                Some(self.fd)
            }
            fn on_aux(&mut self, _: u64, out: &mut Vec<EgressDatagram>) {
                self.wakeups += 1;
                if self.emit {
                    out.push(EgressDatagram {
                        fate: 1,
                        dst: self.dst,
                        bytes: vec![4, 2],
                        df_clear: false,
                    });
                }
            }
            fn recycle(&mut self, batch: &mut Vec<EgressDatagram>) {
                self.recycles += 1;
                batch.clear();
            }
            fn tick(&mut self, _: u64, _: &mut Vec<EgressDatagram>) {
                self.ticks += 1;
            }
            fn should_stop(&self) -> bool {
                self.ticks != 0
            }
        }
        let endpoint = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        endpoint.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        let (tun, _tx) = UnixDatagram::pair().unwrap();
        tun.set_nonblocking(true).unwrap();
        let run = |d: &mut Aux| run_poll(endpoint.as_raw_fd(), tun.as_raw_fd(), false, false, d);
        let mut d = Aux {
            fd: -1,
            dst: peer.local_addr().unwrap(),
            emit: false,
            ticks: 0,
            wakeups: 0,
            recycles: 0,
        };
        run(&mut d).unwrap();
        assert_eq!((d.ticks, d.wakeups, d.recycles), (1, 0, 0));
        // Registering an already watched descriptor must surface the error.
        d.fd = endpoint.as_raw_fd();
        assert_eq!(run(&mut d).unwrap_err().raw_os_error(), Some(libc::EEXIST));
        let wake = EventWake::new().unwrap();
        let nested = Epoll::create().unwrap();
        nested.add(wake.fd(), 11).unwrap();
        d.fd = nested.as_raw_fd();
        for emit in [false, true] {
            d.ticks = 0;
            d.wakeups = 0;
            d.emit = emit;
            wake.wake();
            run(&mut d).unwrap();
            assert_eq!((d.ticks, d.wakeups, d.recycles), (1, 1, usize::from(emit)));
            let mut buf = [0; 8];
            if emit {
                let n = peer.recv(&mut buf).unwrap();
                assert_eq!(&buf[..n], &[4, 2]);
            }
            assert_eq!(
                peer.recv(&mut buf).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            wake.drain();
        }
    }

    #[test]
    fn test_run_poll_with_xsk_fd() {
        struct XskDispatch {
            xsk_fd: Option<RawFd>,
            udp_fd: RawFd,
            on_xsk_called: bool,
        }
        impl Dispatch for XskDispatch {
            fn on_udp(
                &mut self,
                _src: SocketAddr,
                _dg: &[u8],
                _now_ms: u64,
                _out: &mut Vec<EgressDatagram>,
            ) -> DispatchOut<'_> {
                DispatchOut::None
            }
            fn on_tun(&mut self, _inner: &[u8], _now_ms: u64, out: &mut Vec<EgressDatagram>) {
                if self.xsk_fd == Some(-1) {
                    out.push(EgressDatagram {
                        fate: 0,
                        dst: SocketAddr::from(([127, 0, 0, 1], 1234)),
                        bytes: vec![1, 2, 3],
                        df_clear: false,
                    });
                }
            }
            fn tick(&mut self, _now_ms: u64, out: &mut Vec<EgressDatagram>) {
                if self.xsk_fd == Some(-1) {
                    out.push(EgressDatagram {
                        fate: 0,
                        dst: SocketAddr::from(([127, 0, 0, 1], 1234)),
                        bytes: vec![1, 2, 3],
                        df_clear: false,
                    });
                    // Force exit for negative fd test
                    crate::send_error::make_sends_fail(self.udp_fd);
                }
            }
            fn xsk_fd(&self) -> Option<RawFd> {
                self.xsk_fd
            }
            fn on_xsk(&mut self, _now_ms: u64, out: &mut Vec<EgressDatagram>) -> usize {
                self.on_xsk_called = true;
                out.push(EgressDatagram {
                    fate: 0,
                    dst: SocketAddr::from(([127, 0, 0, 1], 1234)),
                    bytes: vec![1, 2, 3],
                    df_clear: false,
                });
                crate::send_error::make_sends_fail(self.udp_fd);
                1
            }
        }

        // 1. Negative xsk_fd is filtered and does not error in epoll_ctl
        {
            use std::os::fd::IntoRawFd;
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            let udp_fd = sock.into_raw_fd();
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: fds is a valid 2-element array; pipe2 creates non-blocking fds
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK) };
            let (tun_rd, tun_wr) = (fds[0], fds[1]);
            let byte = [42u8];
            // SAFETY: tun_wr is open
            unsafe { libc::write(tun_wr, byte.as_ptr().cast(), 1) };
            let mut d = XskDispatch {
                xsk_fd: Some(-1),
                udp_fd,
                on_xsk_called: false,
            };
            let _ = run_poll(udp_fd, tun_rd, false, false, &mut d);
            // SAFETY: all three are open and owned here
            unsafe { libc::close(udp_fd) };
            // SAFETY: `tun_rd` is likewise open, owned here, and closed only once.
            unsafe { libc::close(tun_rd) };
            // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
            unsafe { libc::close(tun_wr) };
        }

        // 2. Ready xsk_fd dispatches on_xsk and flushes tx
        {
            use std::os::fd::IntoRawFd;
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            let udp_fd = sock.into_raw_fd();
            let mut tun_fds = [0 as libc::c_int; 2];
            // SAFETY: valid non-blocking pipe
            unsafe { libc::pipe2(tun_fds.as_mut_ptr(), libc::O_NONBLOCK) };
            let (tun_rd, tun_wr) = (tun_fds[0], tun_fds[1]);

            let mut xsk_fds = [0 as libc::c_int; 2];
            // SAFETY: valid non-blocking pipe
            unsafe { libc::pipe2(xsk_fds.as_mut_ptr(), libc::O_NONBLOCK) };
            let (xsk_rd, xsk_wr) = (xsk_fds[0], xsk_fds[1]);

            // Write 1 byte to xsk pipe so epoll wakes up immediately with ready_fd == xsk_rd
            let byte = [42u8];
            // SAFETY: xsk_wr is open
            unsafe { libc::write(xsk_wr, byte.as_ptr().cast(), 1) };

            let mut d = XskDispatch {
                xsk_fd: Some(xsk_rd),
                udp_fd,
                on_xsk_called: false,
            };

            let res = run_poll(udp_fd, tun_rd, false, false, &mut d);
            assert!(
                res.is_err(),
                "run_poll should exit with error once sends fail"
            );
            assert!(d.on_xsk_called, "on_xsk must have been called");

            // SAFETY: all five are open and owned here
            unsafe { libc::close(udp_fd) };
            // SAFETY: `tun_rd` is likewise open, owned here, and closed only once.
            unsafe { libc::close(tun_rd) };
            // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
            unsafe { libc::close(tun_wr) };
            // SAFETY: `xsk_rd` is likewise open, owned here, and closed only once.
            unsafe { libc::close(xsk_rd) };
            // SAFETY: `xsk_wr` is likewise open, owned here, and closed only once.
            unsafe { libc::close(xsk_wr) };
        }
    }

    #[test]
    fn tun_read_once_covers_eof_dry_err_and_early_stop() {
        let mut fds = [0 as RawFd; 2];
        // SAFETY: `fds` is a valid 2-element fd array.
        let pipe_rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK) };
        assert_eq!(pipe_rc, 0);
        let (rd, wr) = (fds[0], fds[1]);
        let mut buf = [0u8; 256];
        let mut split_out = Vec::new();
        let mut split_offs = Vec::new();
        let mut ack = crate::ack_coalesce::AckCompressor::new();

        // Dry (EAGAIN)
        assert_eq!(
            tun_read_once(
                rd,
                false,
                &mut buf,
                &mut split_out,
                &mut split_offs,
                &mut ack,
                |_| true
            )
            .unwrap(),
            TunRead::Dry
        );

        // Plain packet with emit returning false -> go &= false
        // SAFETY: `b"abcd"` is a 4-byte live slice and `wr` is an open pipe write fd.
        let wr_rc = unsafe { libc::write(wr, b"abcd".as_ptr().cast(), 4) };
        assert_eq!(wr_rc, 4);
        let mut called = 0;
        assert_eq!(
            tun_read_once(
                rd,
                false,
                &mut buf,
                &mut split_out,
                &mut split_offs,
                &mut ack,
                |_| {
                    called += 1;
                    false
                }
            )
            .unwrap(),
            TunRead::Packets
        );
        assert_eq!(called, 1);

        // vnet_hdr unparseable fallback with emit returning false
        let frame = [0u8; crate::tun_offload::VNET_HDR_LEN + 4];
        // SAFETY: `frame` is a live stack array and `wr` is an open pipe write fd.
        let frame_rc = unsafe { libc::write(wr, frame.as_ptr().cast(), frame.len()) };
        assert_eq!(frame_rc, frame.len() as isize);
        assert_eq!(
            tun_read_once(
                rd,
                true,
                &mut buf,
                &mut split_out,
                &mut split_offs,
                &mut ack,
                |_| false
            )
            .unwrap(),
            TunRead::Packets
        );

        // EOF
        // SAFETY: `wr` is an open fd owned by this test.
        unsafe { libc::close(wr) };
        assert_eq!(
            tun_read_once(
                rd,
                false,
                &mut buf,
                &mut split_out,
                &mut split_offs,
                &mut ack,
                |_| true
            )
            .unwrap(),
            TunRead::Eof
        );
        // SAFETY: `rd` is an open fd owned by this test.
        unsafe { libc::close(rd) };

        // Invalid fd -> Err
        assert!(tun_read_once(
            -1,
            false,
            &mut buf,
            &mut split_out,
            &mut split_offs,
            &mut ack,
            |_| true
        )
        .is_err());
    }
}
