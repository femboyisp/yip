//! io_uring driver using one ring over UDP + TUN with provided-buffer receives.
//!
//! This backend keeps one ring alive and drives both fds from it. UDP is now
//! unconnected (the addressed socket seam, #33): receives use single-shot
//! `recvmsg`, each carrying its own dedicated buffer + `sockaddr_storage`, so
//! the driver recovers each datagram's source address; a fresh recv is
//! re-armed on the same slot after every completion. Sends use `sendmsg` with
//! an explicit per-datagram destination (see [`EgressDatagram::dst`]). TUN
//! uses a single pooled read that is re-submitted after each completion;
//! multishot `read` is not yet relied on.

use std::collections::VecDeque;
use std::io;
use std::net::SocketAddr;
use std::os::fd::RawFd;
use std::time::Instant;

use io_uring::{cqueue, opcode, squeue, types, IoUring};

use crate::gso::UdpSegmentCmsg;
use crate::poll::{Dispatch, DispatchOut, EgressDatagram};
use crate::send_error::{self, count_dropped, DropReason, PlainProbe, RecvErrors};
use crate::{sockaddr_to_std, std_to_sockaddr, MAX_DATAGRAM_BATCH, MAX_WIRE_DATAGRAM};

// io_uring SQ depth (CQ is 2x this = the kernel default). Sized to hold the
// deeper UDP recv queue (`UDP_RECV_DEPTH` = 256) plus in-flight sends
// (`SEND_SLOTS` = 256) and TUN reads without the SQ filling mid-iteration
// (which forces extra submit-retry syscalls) or the CQ overflowing into the
// (NODROP) kernel backlog. Raised 512 -> 1024 alongside the recv-depth bump.
const RING_ENTRIES: u32 = 1024;
const RING_BUFS: usize = 256;
const TUN_READ_DEPTH: usize = 16;
/// How many single-shot UDP `recvmsg` requests are kept outstanding at once.
/// Each has its own dedicated buffer + `sockaddr_storage` (no provided-buffer
/// pool, unlike TUN reads) — see the module doc for why UDP recv moved off
/// multishot `RecvMulti`/`BUFFER_SELECT`.
///
/// This also caps how many datagrams a single `poll_once` can harvest before it
/// must re-arm, so it bounds the UDP drain rate per wake cycle. The poll
/// fallback (`PlainIo::drain_udp`) drains the WHOLE socket backlog per wakeup
/// (`recvmmsg(64)` until a short read); a shallow depth here does not, so under
/// CPU contention the socket receive queue can outpace the driver and overflow
/// a clamped `net.core.rmem_max`, dropping datagrams the poll driver would not.
/// Measured on the CI runner (constrained container): the uring bulk flow
/// delivered 80-96% while poll held 99.3% in the same run — and the run did NOT
/// fall back to poll (no "falling back to PollDriver" log line), so it was this
/// drain-depth deficit, not a driver crash. Raised 16 -> 256 (matches
/// `RING_BUFS`; ~590 KB of slots) so one `poll_once` drains up to ~256 datagrams
/// (~51 ms of a 5000 pps flow), closing the gap to the poll driver. Total
/// outstanding (256 recv + up to 256 send + TUN) stays within the CQ — see
/// `RING_ENTRIES`.
const UDP_RECV_DEPTH: usize = 256;
const BUF_GROUP: u16 = 17;
const SEND_SLOTS: usize = 256;
/// TUN frames that may wait for a free send slot. Sized for the largest burst the
/// reorder buffer can release at once.
const MAX_TUN_BACKLOG: usize = 16_384;
/// Send slots TUN writes may hold; the rest stay free for UDP, so a TUN burst
/// cannot crowd out NACKs or repairs (control packets have
/// [`TICK_RESERVED_SLOTS`] besides).
const MAX_TUN_IN_FLIGHT: usize = SEND_SLOTS - 64;
/// Send slots only `tick`'s datagrams may take: keepalives, loss feedback and
/// MTU probes. Slots are freed only when their completions are reaped in the
/// next pass, so without this one burst of ARQ repairs (hundreds, after a loss
/// report) or data took every slot and the same pass's tick datagrams were
/// dropped. Probes lost that way made an MTU black-hole check read its rounds
/// as silent and give up (#538).
const TICK_RESERVED_SLOTS: usize = 32;
/// DF-clear datagrams that may wait for the ring's UDP sends to finish (see
/// [`UringDriver::queue_df_clear`]); past this they are dropped like a send
/// to a full buffer.
const MAX_DF_CLEAR_BACKLOG: usize = 1024;
/// Of those, how many data may take (a nonzero `fate`: FEC symbols and
/// repairs, and padding, [`crate::poll::PADDING_FATE`]). The rest stay for
/// control (`fate` 0: handshakes, rekeys, gossip, rendezvous, a session's
/// control), so one bulk DF-clear peer cannot crowd them out. A data symbol
/// of object 0 counts as control, which costs nothing.
const MAX_DF_CLEAR_BACKLOG_DATA: usize = 768;
/// How long a DF-clear datagram waits for the ring's UDP sends to finish
/// before it goes anyway: one tick timeout, checked before and after each
/// wait for completions, so it waits at most about twice that. Past it, it
/// goes anyway (the window
/// [`crate::local_mtu::send_df_clear`] describes): under sustained load to
/// other peers, or a send buffer kept full, the ring may never drain, and
/// handshakes, gossip and the DF-clear peer's data must not wait for it.
const MAX_DF_CLEAR_WAIT_MS: u64 = 10;
const TAG_SHIFT: u32 = 56;
const TAG_UDP_RECV: u64 = 1_u64 << TAG_SHIFT;
const TAG_TUN_RECV: u64 = 2_u64 << TAG_SHIFT;
const TAG_REPROVIDE: u64 = 3_u64 << TAG_SHIFT;
const TAG_SEND_SLOT: u64 = 4_u64 << TAG_SHIFT;
const TAG_KIND_MASK: u64 = 0xff_u64 << TAG_SHIFT;
const TAG_PAYLOAD_MASK: u64 = !TAG_KIND_MASK;
const SQE_FLAGS_BUFFER_SELECT: squeue::Flags = squeue::Flags::BUFFER_SELECT;
const MAX_WIRE_DATAGRAM_I32: i32 = 2048;
const MAX_WIRE_DATAGRAM_U32: u32 = 2048;
const RING_BUFS_U16: u16 = 256;
const MAX_GSO_DATAGRAMS: usize = MAX_DATAGRAM_BATCH;
const MAX_GSO_PAYLOAD: usize = MAX_WIRE_DATAGRAM * MAX_GSO_DATAGRAMS;
/// Cap on egress datagrams staged for GSO within one `poll_once`, bounding the
/// dedup pass in `flush_pending_gso`.
const MAX_PENDING_GSO_DATAGRAMS: usize = 512;
/// Completion-queue busy-poll budget: when busy-poll is enabled, how many times
/// `poll_once` spins checking for a completion before falling back to a blocking
/// wait. Spinning trades CPU for lower wakeup latency — measured to cut tunnel
/// RTT from ~0.46 ms (blocking) to ~0.26 ms, beating the epoll `PollDriver`.
/// This is a "burn CPU for latency" knob (yip's north star), off by default and
/// enabled with `YIP_URING_BUSYPOLL=1`. The value wants per-hardware tuning; it
/// is intentionally large because the spin must outlast a full intra-round-trip
/// event gap to catch the imminent reply completion.
const CQ_SPIN_BUDGET: u32 = 2_000_000;
/// Blocking-wait timeout so `tick` fires on cadence even when the tunnel is
/// idle (parity with poll.rs's 10 ms `epoll_wait` timeout). Requires the io_uring
/// `EXT_ARG` feature (kernel 5.11+); on older kernels the wait is unbounded.
const TICK_TIMEOUT_NS: u32 = 10_000_000;

/// The timed wait: [`TICK_TIMEOUT_NS`], or less if the `Dispatch` has
/// something due sooner (a FEC copy, #522), as `run_poll` clamps its
/// `epoll_wait`.
fn wait_ns(due_ms: Option<u64>) -> u32 {
    due_ms.map_or(TICK_TIMEOUT_NS, |ms| {
        u32::try_from(ms.saturating_mul(1_000_000))
            .map_or(TICK_TIMEOUT_NS, |ns| ns.min(TICK_TIMEOUT_NS))
    })
}

#[derive(Clone, Copy)]
struct GsoMeta {
    /// Sent again after a refusal that may not have been about GSO.
    retry: bool,
    segment_size: u16,
    datagram_count: usize,
    /// Shared destination of every datagram in this coalesced send —
    /// `can_coalesce_gso_tagged` guarantees every datagram in a GSO batch
    /// shares one `dst`, so recovering a fallback/unsent datagram (below)
    /// can reuse it directly.
    dst: SocketAddr,
}

/// Which fd an in-flight send slot targets, so completion-error handling can
/// mirror `PollDriver`: TUN writes are always dropped, UDP sends drop on
/// transient buffer pressure but propagate genuinely fatal errors.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SendKind {
    Udp,
    Tun,
}

/// Per-send-slot `sendmsg` context: the datagram's own destination
/// (`name`/`namelen`), its iovec, and (GSO sends only) the `UDP_SEGMENT`
/// control message. Every UDP send now goes through `sendmsg` (the socket is
/// unconnected — the addressed seam), so both plain and GSO sends need
/// `msg_name` populated; only GSO sends need the `control` cmsg.
struct GsoSendContext {
    iov: libc::iovec,
    msg: libc::msghdr,
    /// The `UDP_SEGMENT` cmsg; `msg.msg_control` points here for GSO sends.
    control: UdpSegmentCmsg,
    name: libc::sockaddr_storage,
}

impl GsoSendContext {
    fn new() -> Self {
        Self {
            iov: libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            },
            msg: crate::empty_msghdr(),
            control: UdpSegmentCmsg::new(),
            // SAFETY: `sockaddr_storage` is plain-old-data (integers/byte
            // arrays); the all-zero bit pattern is a valid value for it.
            // `set_destination` overwrites it before every send.
            name: unsafe { std::mem::zeroed() },
        }
    }

    /// Point `msg_name`/`msg_namelen` at this datagram's destination.
    fn set_destination(&mut self, dst: SocketAddr) {
        let (storage, len) = std_to_sockaddr(dst);
        self.name = storage;
        self.msg.msg_name = std::ptr::addr_of_mut!(self.name).cast::<libc::c_void>();
        self.msg.msg_namelen = len;
    }

    /// Prepare a plain (non-GSO) `sendmsg`: payload + destination, no cmsg.
    fn prepare_plain(&mut self, payload_ptr: *mut u8, payload_len: usize, dst: SocketAddr) {
        self.iov.iov_base = payload_ptr.cast::<libc::c_void>();
        self.iov.iov_len = payload_len;
        self.msg.msg_iov = std::ptr::addr_of_mut!(self.iov);
        self.msg.msg_iovlen = 1;
        self.msg.msg_control = std::ptr::null_mut();
        self.msg.msg_controllen = 0;
        self.msg.msg_flags = 0;
        self.set_destination(dst);
    }

    /// Prepare a GSO `sendmsg`: payload + destination + `UDP_SEGMENT` cmsg.
    fn prepare_gso(
        &mut self,
        payload_ptr: *mut u8,
        payload_len: usize,
        segment_size: u16,
        dst: SocketAddr,
    ) {
        self.iov.iov_base = payload_ptr.cast::<libc::c_void>();
        self.iov.iov_len = payload_len;
        self.msg.msg_iov = std::ptr::addr_of_mut!(self.iov);
        self.msg.msg_iovlen = 1;
        self.msg.msg_flags = 0;
        self.set_destination(dst);
        self.control.attach(&mut self.msg, segment_size);
    }
}

/// One outstanding single-shot UDP `recvmsg` request: its own dedicated
/// payload buffer + `sockaddr_storage`, plus the `iovec`/`msghdr` that
/// self-reference them.
///
/// These are allocated once into a `Box<[UdpRecvSlot]>` that is never resized
/// after `UringDriver::new` — so the addresses `iov`/`msg` point at (`buf`,
/// `name`, and `iov` itself) stay valid for the driver's whole lifetime,
/// exactly like `recv_pool`'s stable buffer addresses below.
struct UdpRecvSlot {
    buf: [u8; MAX_WIRE_DATAGRAM],
    name: libc::sockaddr_storage,
    iov: libc::iovec,
    msg: libc::msghdr,
}

impl UdpRecvSlot {
    /// A slot with every field zeroed and no pointers fixed up yet. Callers
    /// must fix up `iov`/`msg` to self-reference `buf`/`name` immediately
    /// after the slot reaches its final (never-to-move-again) address — see
    /// `UringDriver::new`.
    fn zeroed() -> Self {
        // SAFETY: every field is plain-old-data (byte array / integers /
        // pointers); the all-zero bit pattern is valid for all of them. Null
        // `iov`/`msg` pointers are never submitted to the kernel — they are
        // fixed up before the first `arm_udp_recv_slot` call.
        unsafe { std::mem::zeroed() }
    }
}

/// One-ring io_uring driver handling UDP + TUN.
pub struct UringDriver {
    ring: IoUring,
    udp_fd: RawFd,
    tun_fd: RawFd,
    recv_pool: Box<[[u8; MAX_WIRE_DATAGRAM]; RING_BUFS]>,
    /// Fixed pool of outstanding single-shot UDP `recvmsg` requests (see
    /// [`UdpRecvSlot`]); indexed by `TAG_UDP_RECV`'s payload bits.
    udp_recv_slots: Box<[UdpRecvSlot]>,
    in_flight: Vec<Option<Vec<u8>>>,
    gso_meta: Vec<Option<GsoMeta>>,
    gso_ctx: Vec<Option<GsoSendContext>>,
    send_kind: Vec<Option<SendKind>>,
    /// Reusable send-buffer pool: released in-flight buffers are recycled here
    /// instead of freed, so the hot send path does no per-packet allocation.
    free_bufs: Vec<Vec<u8>>,
    /// TUN frames waiting, in order, for a free send slot.
    tun_backlog: VecDeque<Vec<u8>>,
    /// Send slots held by TUN writes.
    tun_in_flight: usize,
    /// DF-clear datagrams waiting, in order, until no UDP send of the ring is
    /// queued or in flight (#538 follow-up).
    df_clear_backlog: VecDeque<(SocketAddr, Vec<u8>)>,
    /// When the oldest datagram in `df_clear_backlog` was queued.
    df_clear_waiting_since_ms: u64,
    /// Send slots held, of any kind.
    in_flight_used: usize,
    /// Set while `tick`'s datagrams are queued: they may take the
    /// [`TICK_RESERVED_SLOTS`].
    queuing_tick: bool,
    /// Reusable scratch for a received datagram, so recv dispatch does no
    /// per-packet allocation (poll.rs dispatches from a reused stack buffer).
    recv_scratch: Vec<u8>,
    /// Reusable completion-drain buffer, so `poll_once` does no per-iteration
    /// allocation.
    cqe_buf: Vec<(u64, i32, u32)>,
    /// Busy-poll the completion queue before blocking (opt-in via
    /// `YIP_URING_BUSYPOLL=1`) — lower RTT at the cost of CPU while active.
    busy_poll: bool,
    /// Adaptive-spin state: true while an exchange is active (recent completions),
    /// false once a wait times out. Gates whether `busy_poll` actually spins, so
    /// an idle tunnel does not burn CPU.
    active: bool,
    /// Egress datagrams staged this `poll_once`, tagged with their FEC fate
    /// group. Flushed by `flush_pending_gso` before `poll_once` returns, so no
    /// cross-call buffering / added latency.
    pending_gso: Vec<EgressDatagram>,
    /// Whether the kernel supports `EXT_ARG` (5.11+), i.e. a timed blocking wait.
    /// When true, the idle wait is bounded so `tick` fires on cadence.
    ext_arg: bool,
    gso_enabled: bool,
    recv_errors: RecvErrors,
    started: Instant,
    /// Count of sends dropped because the in-flight slot table (bounded by
    /// `SEND_SLOTS`) was momentarily exhausted. Surfaced in the drop logs and
    /// via a test-only accessor so aggregate drop pressure is observable.
    dropped_sends: u64,
    #[cfg(test)]
    gso_submission_count: usize,
    #[cfg(test)]
    force_gso_submit_failure: bool,
    /// Ring UDP sends that never finish. Always 0 outside tests, which set
    /// it to hold a send "in flight" without a real one. A plain field in
    /// every build, so the tests check the same `udp_in_flight` that runs.
    pinned_udp_sends: usize,
}

impl UringDriver {
    /// Build and arm a ring over the provided UDP and TUN file descriptors.
    pub fn new(udp_fd: RawFd, tun_fd: RawFd) -> io::Result<Self> {
        let ring = if std::env::var_os("YIP_URING_SQPOLL").is_some() {
            IoUring::builder()
                .setup_sqpoll(2000)
                .build(RING_ENTRIES)
                .or_else(|_| IoUring::new(RING_ENTRIES))?
        } else {
            IoUring::new(RING_ENTRIES)?
        };
        let ext_arg = ring.params().is_feature_ext_arg();
        let recv_pool = Box::new([[0_u8; MAX_WIRE_DATAGRAM]; RING_BUFS]);

        // Build the UDP recv slot pool, then fix up each slot's self-referencing
        // iovec/msghdr pointers now that every slot has reached its final,
        // never-to-move-again address inside the boxed slice.
        let mut udp_recv_slots: Box<[UdpRecvSlot]> = (0..UDP_RECV_DEPTH)
            .map(|_| UdpRecvSlot::zeroed())
            .collect::<Vec<_>>()
            .into_boxed_slice();
        #[expect(
            clippy::expect_used,
            reason = "size_of::<sockaddr_storage>() fits socklen_t"
        )]
        let namelen = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_storage>())
            .expect("size_of::<sockaddr_storage>() fits socklen_t");
        for slot in udp_recv_slots.iter_mut() {
            slot.iov = libc::iovec {
                iov_base: slot.buf.as_mut_ptr().cast::<libc::c_void>(),
                iov_len: slot.buf.len(),
            };
            slot.msg = crate::empty_msghdr();
            slot.msg.msg_name = std::ptr::addr_of_mut!(slot.name).cast::<libc::c_void>();
            slot.msg.msg_namelen = namelen;
            slot.msg.msg_iov = std::ptr::addr_of_mut!(slot.iov);
            slot.msg.msg_iovlen = 1;
        }

        let mut in_flight = Vec::with_capacity(SEND_SLOTS);
        let mut gso_meta = Vec::with_capacity(SEND_SLOTS);
        let mut gso_ctx = Vec::with_capacity(SEND_SLOTS);
        let mut send_kind = Vec::with_capacity(SEND_SLOTS);
        for _ in 0..SEND_SLOTS {
            in_flight.push(None);
            gso_meta.push(None);
            gso_ctx.push(None);
            send_kind.push(None);
        }

        let mut driver = Self {
            ring,
            udp_fd,
            tun_fd,
            recv_pool,
            udp_recv_slots,
            in_flight,
            gso_meta,
            gso_ctx,
            send_kind,
            free_bufs: Vec::with_capacity(SEND_SLOTS),
            tun_backlog: VecDeque::new(),
            df_clear_backlog: VecDeque::new(),
            df_clear_waiting_since_ms: 0,
            tun_in_flight: 0,
            in_flight_used: 0,
            queuing_tick: false,
            recv_scratch: Vec::with_capacity(MAX_WIRE_DATAGRAM),
            #[expect(
                clippy::expect_used,
                reason = "RING_ENTRIES is a small constant fitting usize"
            )]
            cqe_buf: Vec::with_capacity(
                usize::try_from(RING_ENTRIES).expect("RING_ENTRIES fits usize"),
            ),
            busy_poll: std::env::var_os("YIP_URING_BUSYPOLL").is_some(),
            active: false,
            pending_gso: Vec::with_capacity(MAX_PENDING_GSO_DATAGRAMS),
            ext_arg,
            gso_enabled: crate::gso::udp_gso_allowed(),
            recv_errors: RecvErrors::new(),
            started: Instant::now(),
            dropped_sends: 0,
            #[cfg(test)]
            gso_submission_count: 0,
            #[cfg(test)]
            force_gso_submit_failure: false,
            pinned_udp_sends: 0,
        };

        driver.provide_all_buffers()?;
        for i in 0..UDP_RECV_DEPTH {
            driver.arm_udp_recv_slot(i)?;
        }
        for _ in 0..TUN_READ_DEPTH {
            driver.arm_tun_read()?;
        }
        driver.ring.submit()?;
        Ok(driver)
    }

    fn push_entry(&mut self, entry: io_uring::squeue::Entry) -> io::Result<()> {
        // SAFETY: the SQE points to memory owned by `self` (recv pool or send slot
        // buffers) whose lifetime outlives kernel use until matching CQE processing.
        let first_try = unsafe { self.ring.submission().push(&entry) };
        if first_try.is_ok() {
            return Ok(());
        }

        self.ring.submit()?;
        // SAFETY: same as above; we retried after flushing SQ entries.
        unsafe {
            self.ring
                .submission()
                .push(&entry)
                .map_err(|_| io::Error::other("uring submission queue full"))?;
        }
        Ok(())
    }

    fn provide_all_buffers(&mut self) -> io::Result<()> {
        let base_ptr = self.recv_pool.as_mut_ptr().cast::<u8>();
        let entry = opcode::ProvideBuffers::new(
            base_ptr,
            MAX_WIRE_DATAGRAM_I32,
            RING_BUFS_U16,
            BUF_GROUP,
            0,
        )
        .build()
        .user_data(TAG_REPROVIDE);
        self.push_entry(entry)?;
        self.submit_and_wait_1()?;
        let cqe = self
            .ring
            .completion()
            .next()
            .ok_or_else(|| io::Error::other("missing provide-buffer completion"))?;
        if cqe.result() < 0 {
            return Err(io::Error::from_raw_os_error(-cqe.result()));
        }
        Ok(())
    }

    fn reprovide_buffer(&mut self, bid: u16) -> io::Result<()> {
        let idx = usize::from(bid);
        if idx >= RING_BUFS {
            return Err(io::Error::other("provided buffer id out of range"));
        }
        let ptr = self.recv_pool[idx].as_mut_ptr();
        let entry = opcode::ProvideBuffers::new(ptr, MAX_WIRE_DATAGRAM_I32, 1, BUF_GROUP, bid)
            .build()
            .user_data(TAG_REPROVIDE | u64::from(bid));
        self.push_entry(entry)
    }

    /// (Re-)arm one single-shot UDP `recvmsg` on slot `idx`. Unlike the old
    /// multishot `RecvMulti`, this surfaces the datagram's source address (via
    /// the slot's own `sockaddr_storage`) — the whole point of the addressed
    /// socket seam — at the cost of one submission per completion instead of
    /// one submission serving an unbounded burst. Acceptable: io_uring is
    /// opt-in and correctness (recovering `src`) comes first (see #33).
    #[expect(
        clippy::expect_used,
        reason = "size_of::<sockaddr_storage>() fits socklen_t and slot index fits u64"
    )]
    fn arm_udp_recv_slot(&mut self, idx: usize) -> io::Result<()> {
        // Restore `msg_namelen` to the full `sockaddr_storage` capacity before
        // re-submitting: `recvmsg` writes back the *actual* source address size
        // on completion (16 for a v4 sender, 28 for v6), so without this reset
        // a slot that last received a v4 datagram would offer only 16 bytes of
        // name capacity to the next `recvmsg`, truncating a v6 source address
        // to a wrong value on a dual-stack underlay.
        #[expect(
            clippy::expect_used,
            reason = "size_of::<sockaddr_storage>() fits socklen_t"
        )]
        let namelen = libc::socklen_t::try_from(std::mem::size_of::<libc::sockaddr_storage>())
            .expect("size_of::<sockaddr_storage>() fits socklen_t");
        self.udp_recv_slots[idx].msg.msg_namelen = namelen;
        let msg_ptr = std::ptr::addr_of_mut!(self.udp_recv_slots[idx].msg);
        let tag = TAG_UDP_RECV | u64::try_from(idx).expect("udp recv slot index fits u64");
        let entry = opcode::RecvMsg::new(types::Fd(self.udp_fd), msg_ptr)
            .build()
            .user_data(tag);
        self.push_entry(entry)
    }

    fn arm_tun_read(&mut self) -> io::Result<()> {
        // We intentionally use single-shot read + re-submit because multishot
        // read behavior can vary by fd type and kernel support.
        let entry = opcode::Read::new(
            types::Fd(self.tun_fd),
            std::ptr::null_mut(),
            MAX_WIRE_DATAGRAM_U32,
        )
        .buf_group(BUF_GROUP)
        .build()
        .flags(SQE_FLAGS_BUFFER_SELECT)
        .user_data(TAG_TUN_RECV);
        self.push_entry(entry)?;
        Ok(())
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    #[cfg(test)]
    fn gso_submission_count(&self) -> usize {
        self.gso_submission_count
    }

    #[cfg(test)]
    fn in_flight_used_count(&self) -> usize {
        self.in_flight.iter().filter(|slot| slot.is_some()).count()
    }

    #[cfg(test)]
    fn dropped_sends(&self) -> u64 {
        self.dropped_sends
    }

    #[cfg(test)]
    fn set_force_gso_submit_failure(&mut self, force: bool) {
        self.force_gso_submit_failure = force;
    }

    /// Free send slots that sends other than `tick`'s may take.
    fn free_slots_for_others(&self) -> usize {
        SEND_SLOTS
            .saturating_sub(self.in_flight_used)
            .saturating_sub(TICK_RESERVED_SLOTS)
    }

    /// Park a send buffer in a free in-flight slot, or recycle it and fail if
    /// the table is full. Only `tick`'s datagrams may take the last
    /// [`TICK_RESERVED_SLOTS`].
    fn store_in_flight(&mut self, buf: Vec<u8>) -> io::Result<usize> {
        let found = if self.queuing_tick || self.free_slots_for_others() > 0 {
            self.in_flight
                .iter_mut()
                .enumerate()
                .find(|(_, slot)| slot.is_none())
        } else {
            None
        };
        let Some((idx, slot)) = found else {
            self.recycle_buf(buf);
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "no free in-flight send slots available",
            ));
        };
        *slot = Some(buf);
        self.in_flight_used += 1;
        Ok(idx)
    }

    /// Take an owned buffer as an in-flight payload (used by the GSO coalescer,
    /// which builds its buffer directly).
    fn alloc_in_flight_slot(
        &mut self,
        payload: Vec<u8>,
        payload_limit: usize,
    ) -> io::Result<usize> {
        if payload.len() > payload_limit {
            self.recycle_buf(payload);
            return Err(io::Error::other("payload exceeds in-flight slot limit"));
        }
        self.store_in_flight(payload)
    }

    /// Copy `data` into a recycled send buffer and park it in an in-flight slot.
    /// No allocation once the pool is warm.
    fn alloc_in_flight_slot_copy(
        &mut self,
        data: &[u8],
        payload_limit: usize,
    ) -> io::Result<usize> {
        if data.len() > payload_limit {
            return Err(io::Error::other("payload exceeds in-flight slot limit"));
        }
        let mut buf = self.free_bufs.pop().unwrap_or_default();
        buf.clear();
        buf.extend_from_slice(data);
        self.store_in_flight(buf)
    }

    /// Return a spent send buffer to the pool for reuse (bounded so the pool
    /// never grows past the slot count).
    fn recycle_buf(&mut self, buf: Vec<u8>) {
        if self.free_bufs.len() < SEND_SLOTS {
            self.free_bufs.push(buf);
        }
    }

    /// Send slots held by UDP sends: queued, submitted or in flight.
    fn udp_in_flight(&self) -> usize {
        self.in_flight_used.saturating_sub(self.tun_in_flight) + self.pinned_udp_sends
    }

    /// Send a datagram with DF clear: a control datagram yip cannot cut, or
    /// one to a peer behind a path narrower than yip's smallest datagram
    /// (#538). It goes outside the ring, with the socket's DF mode switched
    /// for the one send ([`crate::local_mtu::send_df_clear`]), and only while
    /// no UDP send of the ring is queued or in flight: one the kernel runs
    /// inside that switch (retried from task work after a full buffer, which
    /// can run on return from the `setsockopt` itself, or submitted by an
    /// `SQPOLL` thread) would go with DF clear too. Until then it waits in
    /// [`Self::df_clear_backlog`], sent once the last such send is reaped,
    /// or after about [`MAX_DF_CLEAR_WAIT_MS`] if that does not come.
    fn queue_df_clear(&mut self, dst: SocketAddr, bytes: &[u8], fate: u16) {
        if self.udp_in_flight() == 0 && self.df_clear_backlog.is_empty() {
            self.send_df_clear_now(dst, bytes);
            return;
        }
        let cap = if fate == 0 {
            MAX_DF_CLEAR_BACKLOG
        } else {
            MAX_DF_CLEAR_BACKLOG_DATA
        };
        if self.df_clear_backlog.len() >= cap {
            self.dropped_sends += 1;
            count_dropped(DropReason::Buffer, 1);
            return;
        }
        if self.df_clear_backlog.is_empty() {
            self.df_clear_waiting_since_ms = self.now_ms();
        }
        let mut buf = self.free_bufs.pop().unwrap_or_default();
        buf.clear();
        buf.extend_from_slice(bytes);
        self.df_clear_backlog.push_back((dst, buf));
        self.flush_df_clear_backlog();
    }

    /// Send the waiting DF-clear datagrams, in order, if no UDP send of the
    /// ring is queued or in flight.
    fn flush_df_clear_backlog(&mut self) {
        while self.udp_in_flight() == 0 {
            let Some((dst, buf)) = self.df_clear_backlog.pop_front() else {
                return;
            };
            self.send_df_clear_now(dst, &buf);
            self.recycle_buf(buf);
        }
    }

    /// Send the waiting DF-clear datagrams if the oldest has waited
    /// [`MAX_DF_CLEAR_WAIT_MS`], whatever the ring holds. Called once a pass.
    fn expire_df_clear_backlog(&mut self, now_ms: u64) {
        if self.df_clear_backlog.is_empty()
            || now_ms.saturating_sub(self.df_clear_waiting_since_ms) < MAX_DF_CLEAR_WAIT_MS
        {
            return;
        }
        while let Some((dst, buf)) = self.df_clear_backlog.pop_front() {
            self.send_df_clear_now(dst, &buf);
            self.recycle_buf(buf);
        }
    }

    fn send_df_clear_now(&self, dst: SocketAddr, bytes: &[u8]) {
        if let Err(e) = crate::local_mtu::send_df_clear(self.udp_fd, bytes, dst) {
            send_error::note_dropped(&e, 1);
        }
    }

    #[cfg(test)]
    fn df_clear_waiting(&self) -> usize {
        self.df_clear_backlog.len()
    }

    /// Send one addressed datagram via `sendmsg` (the socket is unconnected —
    /// the addressed seam — so every UDP send needs an explicit destination).
    /// On an error the datagram is dropped, and counted. One larger than a send
    /// slot is dropped and counted alone, without an error, as one too large
    /// for the interface is.
    fn queue_udp_send(&mut self, dg: &EgressDatagram) -> io::Result<()> {
        if dg.df_clear {
            self.queue_df_clear(dg.dst, &dg.bytes, dg.fate);
            return Ok(());
        }
        let slot_id = match self.alloc_in_flight_slot_copy(&dg.bytes, MAX_WIRE_DATAGRAM) {
            Ok(slot_id) => slot_id,
            Err(_) if dg.bytes.len() > MAX_WIRE_DATAGRAM => {
                self.dropped_sends += 1;
                count_dropped(DropReason::TooBig, 1);
                return Ok(());
            }
            Err(e) => {
                count_dropped(DropReason::Buffer, 1);
                return Err(e);
            }
        };
        self.send_kind[slot_id] = Some(SendKind::Udp);
        let (payload_ptr, payload_len) = {
            let slot_buf = self.in_flight[slot_id]
                .as_mut()
                .ok_or_else(|| io::Error::other("missing in-flight buffer for udp send"))?;
            (slot_buf.as_mut_ptr(), slot_buf.len())
        };
        let ctx = self.gso_ctx[slot_id].get_or_insert_with(GsoSendContext::new);
        ctx.prepare_plain(payload_ptr, payload_len, dg.dst);
        #[expect(
            clippy::expect_used,
            reason = "slot_id fits u64 and MSG_NOSIGNAL is a non-negative constant fitting u32"
        )]
        let tag = TAG_SEND_SLOT | u64::try_from(slot_id).expect("slot id fits u64");
        let msg_ptr = std::ptr::from_ref(&ctx.msg);
        #[expect(
            clippy::expect_used,
            reason = "MSG_NOSIGNAL is a non-negative constant fitting u32"
        )]
        let entry = opcode::SendMsg::new(types::Fd(self.udp_fd), msg_ptr)
            .flags(u32::try_from(libc::MSG_NOSIGNAL).expect("MSG_NOSIGNAL fits u32"))
            .build()
            .user_data(tag);
        if let Err(e) = self.push_entry(entry) {
            self.release_in_flight_slot(slot_id);
            count_dropped(DropReason::Buffer, 1);
            return Err(e);
        }
        Ok(())
    }

    /// [`Self::queue_udp_send`] each of `datagrams`. On an error the rest are
    /// dropped too, and all of them counted.
    fn queue_udp_sends(&mut self, datagrams: &[EgressDatagram]) -> io::Result<()> {
        let mut left = datagrams.len();
        for dg in datagrams {
            left -= 1;
            self.queue_udp_send(dg)
                .inspect_err(|_| count_dropped(DropReason::Buffer, left))?;
        }
        Ok(())
    }

    /// Write `frame` to the TUN, or hold it until earlier writes complete. Fails
    /// only when [`MAX_TUN_BACKLOG`] frames are already held.
    fn queue_tun_write(&mut self, frame: &[u8]) -> io::Result<()> {
        if frame.is_empty() {
            return Ok(());
        }
        if frame.len() > MAX_WIRE_DATAGRAM {
            return Err(io::Error::other("payload exceeds in-flight slot limit"));
        }
        if self.tun_backlog.len() >= MAX_TUN_BACKLOG {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "tun backlog full",
            ));
        }
        let mut buf = self.free_bufs.pop().unwrap_or_default();
        buf.clear();
        buf.extend_from_slice(frame);
        // Through the backlog even when a slot is free, so frames stay in order.
        self.tun_backlog.push_back(buf);
        self.flush_tun_backlog()
    }

    /// Submit held TUN frames while slots are free.
    fn flush_tun_backlog(&mut self) -> io::Result<()> {
        while self.tun_in_flight < MAX_TUN_IN_FLIGHT && self.free_slots_for_others() > 0 {
            let Some(buf) = self.tun_backlog.pop_front() else {
                break;
            };
            self.submit_tun_write(buf)?;
        }
        Ok(())
    }

    #[expect(clippy::expect_used, reason = "slot_id fits u64")]
    fn submit_tun_write(&mut self, buf: Vec<u8>) -> io::Result<()> {
        let slot_id = self.alloc_in_flight_slot(buf, MAX_WIRE_DATAGRAM)?;
        self.send_kind[slot_id] = Some(SendKind::Tun);
        self.tun_in_flight += 1;
        let (ptr, len_u32) = {
            let slot_buf = self.in_flight[slot_id]
                .as_ref()
                .ok_or_else(|| io::Error::other("missing in-flight buffer for tun write"))?;
            let len_u32 = u32::try_from(slot_buf.len())
                .map_err(|_| io::Error::other("tun write buffer too large"))?;
            (slot_buf.as_ptr(), len_u32)
        };
        let tag = TAG_SEND_SLOT | u64::try_from(slot_id).expect("slot id fits u64");
        let entry = opcode::Write::new(types::Fd(self.tun_fd), ptr, len_u32)
            .build()
            .user_data(tag);
        if let Err(e) = self.push_entry(entry) {
            self.release_in_flight_slot(slot_id);
            return Err(e);
        }
        Ok(())
    }

    /// The destination of the datagram in send slot `slot_id`, if any.
    fn slot_destination(&self, slot_id: usize) -> Option<SocketAddr> {
        let ctx = self.gso_ctx.get(slot_id)?.as_ref()?;
        crate::sockaddr_to_std(&ctx.name, ctx.msg.msg_namelen).ok()
    }

    fn release_in_flight_slot(&mut self, slot_id: usize) {
        if slot_id >= self.in_flight.len() {
            return;
        }
        if let Some(buf) = self.in_flight[slot_id].take() {
            self.in_flight_used -= 1;
            self.recycle_buf(buf);
        }
        self.gso_meta[slot_id] = None;
        self.gso_ctx[slot_id] = None;
        match self.send_kind[slot_id].take() {
            Some(SendKind::Tun) => self.tun_in_flight -= 1,
            // A UDP send reaped: if it was the last, waiting DF-clear
            // datagrams go now (an empty backlog returns at once).
            Some(SendKind::Udp) => self.flush_df_clear_backlog(),
            _ => {}
        }
    }

    /// Rejects any batch that contains two datagrams of the same FEC fate
    /// group — the invariant that keeps a source symbol and its own repair
    /// out of the same (fate-shared) GSO skb — *or* mixed destinations, since
    /// a coalesced `UDP_SEGMENT` send has exactly one `msg_name` and would
    /// silently misdirect every datagram after the first to the wrong peer.
    /// This is the single correctness choke point for GSO+FEC(+addressing)
    /// safety.
    fn can_coalesce_gso_tagged(datagrams: &[EgressDatagram]) -> Option<u16> {
        crate::gso::can_coalesce(datagrams)
    }

    /// GSO-send a batch of fate-tagged, addressed datagrams. Only coalesces
    /// when `can_coalesce_gso_tagged` proves every datagram is the same
    /// length, a distinct fate group, *and* shares one destination;
    /// otherwise (or on any GSO submit failure) falls back to per-datagram
    /// sends.
    fn queue_udp_batch_tagged(
        &mut self,
        datagrams: &[EgressDatagram],
        allow_gso: bool,
    ) -> io::Result<()> {
        if datagrams.is_empty() {
            return Ok(());
        }
        // One destination per GSO run; a DF-clear datagram is sent alone.
        let df_clear = datagrams.iter().any(|dg| dg.df_clear);
        if allow_gso && self.gso_enabled && !df_clear {
            if let Some(segment_size) = Self::can_coalesce_gso_tagged(datagrams) {
                let max_chunk = Self::max_gso_datagrams_for_segment(segment_size);
                let mut left = datagrams.len();
                for chunk in datagrams.chunks(max_chunk) {
                    left -= chunk.len();
                    // Every datagram in `datagrams` shares one `dst` (proven by
                    // `can_coalesce_gso_tagged` above), so any chunk's dst is that
                    // same shared destination.
                    let dst = chunk[0].dst;
                    if self.queue_udp_gso(chunk, segment_size, dst, false)? {
                        continue;
                    }
                    eprintln!("uring: GSO submit failed, trying per-datagram sends");
                    self.queue_udp_sends(chunk)
                        .inspect_err(|_| count_dropped(DropReason::Buffer, left))?;
                }
                return Ok(());
            }
        }
        self.queue_udp_sends(datagrams)
    }

    /// Flush all datagrams staged this `poll_once` in fate-safe GSO batches.
    /// Each pass takes at most one datagram per distinct `(fate, dst)` pair
    /// (arrival order) — so a coalesced skb never carries two symbols of one
    /// FEC object *and* never mixes destinations — and defers the rest to the
    /// next pass. Bounded by `MAX_PENDING_GSO_DATAGRAMS`.
    ///
    /// Grouping by fate alone (pre-multipeer) let a batch mix `dst`s whenever
    /// two different peers happened to emit distinct-fate datagrams in the
    /// same `poll_once`; `queue_udp_batch_tagged`'s `can_coalesce_gso_tagged`
    /// check would then reject the *whole* mixed chunk and fall back to
    /// per-datagram sends, silently losing the GSO win for same-peer pairs
    /// that were incidentally batched with a different peer's datagram.
    /// Grouping by `(fate, dst)` keeps distinct peers in separate chunks so
    /// same-peer datagrams still coalesce.
    fn flush_pending_gso(&mut self) {
        while !self.pending_gso.is_empty() {
            let mut chunk: Vec<EgressDatagram> = Vec::with_capacity(self.pending_gso.len());
            let mut deferred: Vec<EgressDatagram> = Vec::with_capacity(self.pending_gso.len());
            for dg in self.pending_gso.drain(..) {
                let dst_conflict = chunk
                    .first()
                    .is_some_and(|c: &EgressDatagram| c.dst != dg.dst);
                let fate_conflict = chunk.iter().any(|c| c.fate == dg.fate);
                if dst_conflict || fate_conflict {
                    deferred.push(dg);
                } else {
                    chunk.push(dg);
                }
            }
            self.pending_gso = deferred;
            if let Err(e) = self.queue_udp_batch_tagged(&chunk, true) {
                self.dropped_sends += 1;
                eprintln!(
                    "uring: drop udp send batch from tun: {e} (dropped_sends={})",
                    self.dropped_sends
                );
            }
        }
    }

    fn max_gso_datagrams_for_segment(segment_size: u16) -> usize {
        crate::gso::max_gso_run_len(segment_size, MAX_GSO_DATAGRAMS)
    }

    fn queue_udp_gso<T: AsRef<[u8]>>(
        &mut self,
        datagrams: &[T],
        segment_size: u16,
        dst: SocketAddr,
        retry: bool,
    ) -> io::Result<bool> {
        if datagrams.len() > MAX_GSO_DATAGRAMS {
            return Ok(false);
        }
        let payload_len = usize::from(segment_size);
        let total_len = payload_len
            .checked_mul(datagrams.len())
            .ok_or_else(|| io::Error::other("GSO payload size overflow"))?;
        if total_len > MAX_GSO_PAYLOAD {
            return Ok(false);
        }
        let mut coalesced = self.free_bufs.pop().unwrap_or_default();
        coalesced.clear();
        coalesced.reserve(total_len);
        for datagram in datagrams {
            coalesced.extend_from_slice(datagram.as_ref());
        }
        let slot_id = match self.alloc_in_flight_slot(coalesced, MAX_GSO_PAYLOAD) {
            Ok(slot_id) => slot_id,
            Err(_) => return Ok(false),
        };
        self.send_kind[slot_id] = Some(SendKind::Udp);
        #[cfg(test)]
        if self.force_gso_submit_failure {
            self.release_in_flight_slot(slot_id);
            return Ok(false);
        }
        let payload_ptr = {
            let payload = self.in_flight[slot_id]
                .as_mut()
                .ok_or_else(|| io::Error::other("missing in-flight buffer for GSO send"))?;
            payload.as_mut_ptr()
        };
        let payload_len_now = self.in_flight[slot_id]
            .as_ref()
            .ok_or_else(|| io::Error::other("missing in-flight GSO payload"))?
            .len();
        let ctx = self.gso_ctx[slot_id].get_or_insert_with(GsoSendContext::new);
        ctx.prepare_gso(payload_ptr, payload_len_now, segment_size, dst);
        self.gso_meta[slot_id] = Some(GsoMeta {
            segment_size,
            datagram_count: datagrams.len(),
            dst,
            retry,
        });
        #[expect(
            clippy::expect_used,
            reason = "slot_id fits u64 and MSG_NOSIGNAL is a non-negative constant fitting u32"
        )]
        let tag = TAG_SEND_SLOT | u64::try_from(slot_id).expect("slot id fits u64");
        let msg_ptr = std::ptr::from_ref(&ctx.msg);
        #[expect(
            clippy::expect_used,
            reason = "MSG_NOSIGNAL is a non-negative constant fitting u32"
        )]
        let entry = opcode::SendMsg::new(types::Fd(self.udp_fd), msg_ptr)
            .flags(u32::try_from(libc::MSG_NOSIGNAL).expect("MSG_NOSIGNAL fits u32"))
            .build()
            .user_data(tag);
        if self.push_entry(entry).is_err() {
            self.release_in_flight_slot(slot_id);
            return Ok(false);
        }
        #[cfg(test)]
        {
            self.gso_submission_count = self.gso_submission_count.saturating_add(1);
        }
        Ok(true)
    }

    /// Recover a failed GSO send's datagrams for per-datagram retry. `fate` is
    /// not preserved (set to `0`) — these are always retried via
    /// `queue_udp_send`, which ignores `fate` (it's only consulted by the GSO
    /// coalescing decision, which this path has already abandoned); `dst` is
    /// `meta.dst`, the one destination `can_coalesce_gso_tagged` guaranteed
    /// every datagram in this send shared.
    fn recover_gso_fallback_datagrams(&self, slot_id: usize) -> Vec<EgressDatagram> {
        self.recover_gso_unsent_datagrams(slot_id, 0)
    }

    /// The datagrams of a GSO send past its first `bytes_sent` bytes (all of
    /// them for a failed send, the rest for a partial completion).
    #[expect(
        clippy::expect_used,
        reason = "GSO datagram_count * segment_size <= MAX_GSO_PAYLOAD cannot overflow usize"
    )]
    fn recover_gso_unsent_datagrams(
        &self,
        slot_id: usize,
        bytes_sent: usize,
    ) -> Vec<EgressDatagram> {
        let Some(meta) = self.gso_meta.get(slot_id).and_then(|meta| *meta) else {
            return Vec::new();
        };
        let Some(payload) = self.in_flight.get(slot_id).and_then(|slot| slot.as_ref()) else {
            return Vec::new();
        };
        let segment_len = usize::from(meta.segment_size);
        if segment_len == 0 || bytes_sent >= payload.len() {
            return Vec::new();
        }
        let sent_segments = bytes_sent / segment_len;
        if sent_segments >= meta.datagram_count {
            return Vec::new();
        }

        let mut datagrams = Vec::with_capacity(meta.datagram_count - sent_segments);
        for i in sent_segments..meta.datagram_count {
            let start = i
                .checked_mul(segment_len)
                .expect("segment index multiplication should not overflow");
            let end = start
                .checked_add(segment_len)
                .expect("segment end computation should not overflow");
            if end > payload.len() {
                break;
            }
            datagrams.push(EgressDatagram {
                fate: 0,
                dst: meta.dst,
                bytes: payload[start..end].to_vec(),
                // GSO runs never hold DF-clear datagrams.
                df_clear: false,
            });
        }
        datagrams
    }

    /// Transient UDP-send errno: the socket send buffer is momentarily full, or
    /// the datagram is too large. A GSO run that met one is retried per
    /// datagram.
    fn is_transient_send_errno(errno: i32) -> bool {
        // EMSGSIZE: larger than the interface MTU on a socket that does not
        // fragment (`set_no_fragment`); dropped like a lost datagram.
        // (`EWOULDBLOCK` is `EAGAIN` here.)
        matches!(errno, libc::EAGAIN | libc::ENOBUFS | libc::EMSGSIZE)
    }

    /// Wait for at least one completion, retrying on `EINTR`.
    ///
    /// `IoUring::submit_and_wait` wraps the blocking `io_uring_enter` syscall,
    /// which returns `EINTR` if a signal is delivered while it waits. The
    /// `io-uring` crate does not retry internally, so without this a signal
    /// would propagate out of `poll_once` and terminate the whole tunnel —
    /// parity with `poll.rs`, whose `epoll_wait` loop `continue`s on `EINTR`.
    fn submit_and_wait_1(&self) -> io::Result<()> {
        loop {
            match self.ring.submit_and_wait(1) {
                Ok(_) => return Ok(()),
                Err(e) if e.raw_os_error() == Some(libc::EINTR) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Block for at least one completion, but wake after `TICK_TIMEOUT_NS` so the
    /// caller can run `tick` on cadence even with no traffic (parity with
    /// poll.rs's `epoll_wait` timeout — fixes `tick` starving on an idle tunnel).
    /// Returns `true` if the wait timed out with no completion (caller should
    /// stop draining and let `tick` fire), `false` if a completion likely
    /// arrived. Falls back to an unbounded wait on kernels without `EXT_ARG`.
    fn wait_for_completions(&self, timeout_ns: u32) -> io::Result<bool> {
        if !self.ext_arg {
            self.submit_and_wait_1()?;
            return Ok(false);
        }
        let ts = types::Timespec::new().nsec(timeout_ns);
        let args = types::SubmitArgs::new().timespec(&ts);
        loop {
            match self.ring.submitter().submit_with_args(1, &args) {
                Ok(_) => return Ok(false),
                Err(e) if e.raw_os_error() == Some(libc::ETIME) => return Ok(true),
                Err(e) if e.raw_os_error() == Some(libc::EINTR) => continue,
                Err(e) => return Err(e),
            }
        }
    }

    fn handle_dispatch_udp(
        &mut self,
        d: &mut impl Dispatch,
        src: SocketAddr,
        datagram: &[u8],
        now_ms: u64,
    ) {
        let mut udp_pkts = Vec::new();
        match d.on_udp(src, datagram, now_ms, &mut udp_pkts) {
            DispatchOut::None => {}
            DispatchOut::Tun(inner) => {
                if let Err(e) = self.queue_tun_write(inner) {
                    self.dropped_sends += 1;
                    eprintln!(
                        "uring: drop tun write: {e} (dropped_sends={})",
                        self.dropped_sends
                    );
                }
            }
            DispatchOut::Udp(pkts) => {
                if udp_pkts.is_empty() && !pkts.is_empty() {
                    udp_pkts.extend(pkts.iter().cloned());
                }
            }
            DispatchOut::Both(inner, pkts) => {
                if let Err(e) = self.queue_tun_write(inner) {
                    self.dropped_sends += 1;
                    eprintln!(
                        "uring: drop tun write: {e} (dropped_sends={})",
                        self.dropped_sends
                    );
                }
                if udp_pkts.is_empty() && !pkts.is_empty() {
                    udp_pkts.extend(pkts.iter().cloned());
                }
            }
            DispatchOut::TunBatch(batch) => {
                for pkt in batch {
                    if let Err(e) = self.queue_tun_write(pkt) {
                        self.dropped_sends += 1;
                        eprintln!(
                            "uring: drop tun write: {e} (dropped_sends={})",
                            self.dropped_sends
                        );
                    }
                }
            }
            DispatchOut::TunBatchThenUdp(batch, pkts) => {
                for pkt in batch {
                    if let Err(e) = self.queue_tun_write(pkt) {
                        self.dropped_sends += 1;
                        eprintln!(
                            "uring: drop tun write: {e} (dropped_sends={})",
                            self.dropped_sends
                        );
                    }
                }
                if udp_pkts.is_empty() && !pkts.is_empty() {
                    udp_pkts.extend(pkts.iter().cloned());
                }
            }
        }
        if !udp_pkts.is_empty() {
            // `allow_gso=false`: control/ARQ-retransmit traffic is never
            // GSO-coalesced, matching pre-addressing behavior exactly.
            if let Err(e) = self.queue_udp_batch_tagged(&udp_pkts, false) {
                self.dropped_sends += 1;
                eprintln!(
                    "uring: drop udp send batch: {e} (dropped_sends={})",
                    self.dropped_sends
                );
            }
        }
        d.recycle(&mut udp_pkts);
    }

    fn handle_dispatch_tun(&mut self, d: &mut impl Dispatch, frame: &[u8], now_ms: u64) {
        // Stage this object's symbols; GSO batching across objects happens in
        // `flush_pending_gso` at the end of `poll_once`. Flush early if the
        // staging buffer fills mid-drain.
        d.on_tun(frame, now_ms, &mut self.pending_gso);
        d.finish_tun(now_ms, &mut self.pending_gso);
        if self.pending_gso.len() >= MAX_PENDING_GSO_DATAGRAMS {
            self.flush_pending_gso();
        }
    }

    /// Process at least one CQE and dispatch resulting I/O.
    pub fn poll_once<D: Dispatch>(&mut self, d: &mut D) -> io::Result<()> {
        // DF-clear datagrams that waited too long for the ring go now.
        self.expire_df_clear_backlog(self.now_ms());
        // Flush SQEs queued by the previous iteration's processing (re-armed
        // recvs, sends). Then reap completions, busy-polling the completion
        // queue for a bounded window before falling back to a blocking wait.
        self.ring.submit()?;
        // Drain into a reused buffer (no per-iteration allocation). Taken out of
        // `self` so the drain borrow of `self.ring` does not conflict with the
        // mutable `self` access while processing each CQE.
        let mut cqes = std::mem::take(&mut self.cqe_buf);
        cqes.clear();
        // Adaptive busy-poll: spin only while an exchange is active, so we catch
        // imminent completions at low latency but never burn CPU on an idle
        // tunnel. `self.active` carries "did the previous wait get real work"
        // across calls; it is set true when completions arrive and false when a
        // wait times out. With busy-poll off (default) the budget is always 0, so
        // the spin never runs and we block immediately — the prior behavior.
        let budget = if self.busy_poll && self.active {
            CQ_SPIN_BUDGET
        } else {
            0
        };
        let wait_ns = wait_ns(d.next_timeout_ms(self.now_ms()));
        let mut spins = 0_u32;
        loop {
            for cqe in &mut self.ring.completion() {
                cqes.push((cqe.user_data(), cqe.result(), cqe.flags()));
            }
            if !cqes.is_empty() {
                // Got work — stay hot so the next wait spins for the imminent
                // follow-up (e.g. the reply completion of this round trip).
                self.active = true;
                break;
            }
            if spins >= budget {
                // Nothing ready (spin budget exhausted, or busy-poll off/idle) —
                // block until a completion arrives or the tick timeout elapses.
                // On timeout, go cold (stop spinning next time) and fall through
                // so `tick` fires on cadence even with no traffic.
                if self.wait_for_completions(wait_ns)? {
                    self.active = false;
                    break;
                }
            } else {
                spins += 1;
                std::hint::spin_loop();
            }
        }

        let now_ms = self.now_ms();
        // And after the wait, which may have blocked a whole tick.
        self.expire_df_clear_backlog(now_ms);
        for &(user_data, result, flags) in &cqes {
            let kind = user_data & TAG_KIND_MASK;
            if kind == TAG_SEND_SLOT {
                let slot_id_u64 = user_data & TAG_PAYLOAD_MASK;
                #[expect(
                    clippy::expect_used,
                    reason = "slot_id was encoded from usize and fits usize"
                )]
                let slot_id =
                    usize::try_from(slot_id_u64).expect("send slot id user_data fits usize");
                if result < 0 {
                    let errno = -result;
                    if let Some(meta) = self.gso_meta.get(slot_id).and_then(|meta| *meta) {
                        let mut fallback_datagrams = self.recover_gso_fallback_datagrams(slot_id);
                        self.release_in_flight_slot(slot_id);
                        let err = io::Error::from_raw_os_error(errno);
                        if send_error::may_be_gso_unsupported(errno) {
                            // Also what an address that is not usable right
                            // now gives (`EINVAL`): one plain send tells
                            // which, and GSO gets one more try before it is
                            // turned off.
                            if let Some(first) = fallback_datagrams.first() {
                                match send_error::probe_plain(
                                    self.udp_fd,
                                    &first.bytes,
                                    first.dst,
                                    fallback_datagrams.len(),
                                )? {
                                    PlainProbe::Sent => {
                                        fallback_datagrams.remove(0);
                                        if !meta.retry {
                                            if fallback_datagrams.is_empty()
                                                || self.queue_udp_gso(
                                                    &fallback_datagrams,
                                                    meta.segment_size,
                                                    meta.dst,
                                                    true,
                                                )?
                                            {
                                                continue;
                                            }
                                        } else if self.gso_enabled {
                                            self.gso_enabled = false;
                                            eprintln!(
                                                "uring: UDP_SEGMENT unsupported ({errno}); disabling GSO and retrying per datagram"
                                            );
                                        }
                                    }
                                    PlainProbe::TooBig => {}
                                    PlainProbe::Dropped => fallback_datagrams.clear(),
                                }
                            }
                        } else if send_error::is_fatal_send(&err) {
                            return Err(err);
                        } else if !Self::is_transient_send_errno(errno) {
                            // The whole run has this one destination, which the
                            // kernel will not send to (now).
                            send_error::note_dropped(&err, fallback_datagrams.len());
                            continue;
                        }
                        // Any other error (EMSGSIZE: segments past the
                        // interface MTU on a socket that does not fragment):
                        // the per-datagram retry meets it again, one datagram
                        // at a time, and reports it there.
                        for datagram in &fallback_datagrams {
                            if let Err(e) = self.queue_udp_send(datagram) {
                                eprintln!("uring: drop GSO fallback datagram: {e}");
                            }
                        }
                        continue;
                    }
                    // Non-GSO send/write completion error. Mirror the
                    // PollDriver contract (poll.rs `send_to_tun`/`send_to_udp`):
                    // a failed TUN write is always dropped (a lost inner frame
                    // beats tearing down the tunnel), and so is a datagram the
                    // kernel will not send (full buffer, no route, network
                    // down). An error of the socket itself propagates so a
                    // supervisor can restart, rather than the tunnel going
                    // silently dark forever.
                    let kind = self.send_kind.get(slot_id).and_then(|k| *k);
                    let err = io::Error::from_raw_os_error(errno);
                    let too_big_to = if errno == libc::EMSGSIZE {
                        self.slot_destination(slot_id)
                    } else {
                        None
                    };
                    self.release_in_flight_slot(slot_id);
                    match kind {
                        Some(SendKind::Tun) => {
                            eprintln!("uring: tun write error on slot {slot_id} (dropped): {err}");
                            continue;
                        }
                        _ => {
                            if let Some(dst) = too_big_to {
                                // Larger than the interface takes, on a socket
                                // that does not fragment: dropped, and told to
                                // the MTU check. A too-large PLPMTUD probe
                                // fails this way on every re-probe.
                                crate::local_mtu::note_too_big(dst);
                            }
                            if send_error::is_fatal_send(&err) {
                                return Err(err);
                            }
                            send_error::note_dropped(&err, 1);
                            continue;
                        }
                    }
                } else if let Some(meta) = self.gso_meta.get(slot_id).and_then(|entry| *entry) {
                    #[expect(
                        clippy::expect_used,
                        reason = "non-negative CQE result and GSO payload size fit usize without overflow"
                    )]
                    let (bytes_sent, expected_len) = (
                        usize::try_from(result).expect("non-negative send result fits usize"),
                        usize::from(meta.segment_size)
                            .checked_mul(meta.datagram_count)
                            .expect("GSO expected payload length should not overflow"),
                    );
                    if bytes_sent < expected_len {
                        let unsent = self.recover_gso_unsent_datagrams(slot_id, bytes_sent);
                        self.release_in_flight_slot(slot_id);
                        eprintln!(
                            "uring: partial GSO completion ({bytes_sent}/{expected_len}); retrying {} datagrams",
                            unsent.len()
                        );
                        for datagram in &unsent {
                            if let Err(e) = self.queue_udp_send(datagram) {
                                eprintln!("uring: drop partial GSO retry datagram: {e}");
                            }
                        }
                        continue;
                    }
                }
                self.release_in_flight_slot(slot_id);
                continue;
            }

            if kind == TAG_REPROVIDE {
                if result < 0 {
                    eprintln!(
                        "uring: provide-buffer completion error: {}",
                        io::Error::from_raw_os_error(-result)
                    );
                }
                continue;
            }

            if kind == TAG_UDP_RECV {
                let slot_idx_u64 = user_data & TAG_PAYLOAD_MASK;
                #[expect(
                    clippy::expect_used,
                    reason = "udp recv slot_idx was encoded from usize and fits usize"
                )]
                let slot_idx =
                    usize::try_from(slot_idx_u64).expect("udp recv slot index fits usize");
                if slot_idx >= self.udp_recv_slots.len() {
                    return Err(io::Error::other(
                        "kernel returned udp recv slot out of range",
                    ));
                }
                if result < 0 {
                    let errno = -result;
                    // Transient, or an earlier send's error reported once:
                    // re-arm the same slot and keep going. Anything
                    // else is fatal — a permanently failing recv would otherwise
                    // silently blind the tunnel rather than propagating so a
                    // supervisor can restart (mirrors the TAG_TUN_RECV contract
                    // below and `poll.rs`'s `drain_udp`).
                    let err = io::Error::from_raw_os_error(errno);
                    if self.recv_errors.soft(&err) {
                        self.arm_udp_recv_slot(slot_idx)?;
                        continue;
                    }
                    return Err(io::Error::other(format!(
                        "udp recv completion error: {err}"
                    )));
                }
                self.recv_errors.received();
                #[expect(
                    clippy::expect_used,
                    reason = "non-negative CQE result always fits usize"
                )]
                let n = usize::try_from(result).expect("non-negative CQE result fits usize");
                if n > MAX_WIRE_DATAGRAM {
                    self.arm_udp_recv_slot(slot_idx)?;
                    return Err(io::Error::other("kernel returned oversized datagram"));
                }
                // Recover the sender's address from this slot's own
                // `sockaddr_storage`/`msg_namelen` — the whole point of moving
                // off multishot `RecvMulti` (see the module doc).
                let namelen = self.udp_recv_slots[slot_idx].msg.msg_namelen;
                let src = match sockaddr_to_std(&self.udp_recv_slots[slot_idx].name, namelen) {
                    Ok(addr) => addr,
                    Err(e) => {
                        eprintln!(
                            "uring: dropping udp datagram with unparseable source address: {e}"
                        );
                        self.arm_udp_recv_slot(slot_idx)?;
                        continue;
                    }
                };
                let mut scratch = std::mem::take(&mut self.recv_scratch);
                scratch.clear();
                scratch.extend_from_slice(&self.udp_recv_slots[slot_idx].buf[..n]);
                self.handle_dispatch_udp(d, src, &scratch, now_ms);
                self.recv_scratch = scratch;
                self.arm_udp_recv_slot(slot_idx)?;
                continue;
            }

            // Everything from here on is TAG_TUN_RECV: provided-buffer,
            // single-shot, re-armed after every completion.
            let bid_opt = cqueue::buffer_select(flags);
            if result < 0 {
                let errno = -result;
                let err = io::Error::from_raw_os_error(errno);
                if let Some(bid) = bid_opt {
                    self.reprovide_buffer(bid)?;
                }
                // ENOBUFS on a recv completion means the provided-buffer ring was
                // momentarily exhausted (no buffer for the kernel to place this
                // frame) — transient, not fatal: drop the frame and re-arm;
                // buffers are re-provided as other completions process.
                // (Treating ENOBUFS as fatal tore the driver down under burst and
                // flaked the uring unit tests on the CI runner.)
                if (errno == libc::EAGAIN || errno == libc::EWOULDBLOCK || errno == libc::ENOBUFS)
                    && kind == TAG_TUN_RECV
                {
                    self.arm_tun_read()?;
                    continue;
                }
                if kind == TAG_TUN_RECV {
                    return Err(io::Error::other(format!(
                        "tun recv completion error: {err}"
                    )));
                }
                return Err(io::Error::other(format!(
                    "unexpected completion kind 0x{kind:016x} with error {err}"
                )));
            }

            let bid = if kind == TAG_TUN_RECV {
                bid_opt.ok_or_else(|| {
                    io::Error::other(
                        "recv completion missing buffer_select; aborting to avoid pool-slot leak",
                    )
                })?
            } else {
                if let Some(bid) = bid_opt {
                    self.reprovide_buffer(bid)?;
                }
                return Err(io::Error::other(format!(
                    "unexpected completion kind 0x{kind:016x}"
                )));
            };

            let idx = usize::from(bid);
            if idx >= RING_BUFS {
                return Err(io::Error::other("kernel returned buffer id out of range"));
            }
            #[expect(
                clippy::expect_used,
                reason = "non-negative CQE result always fits usize"
            )]
            let n = usize::try_from(result).expect("non-negative CQE result fits usize");
            if n > MAX_WIRE_DATAGRAM {
                self.reprovide_buffer(bid)?;
                return Err(io::Error::other("kernel returned oversized datagram"));
            }

            let mut scratch = std::mem::take(&mut self.recv_scratch);
            scratch.clear();
            scratch.extend_from_slice(&self.recv_pool[idx][..n]);
            self.handle_dispatch_tun(d, &scratch, now_ms);
            self.recv_scratch = scratch;
            self.reprovide_buffer(bid)?;
            self.arm_tun_read()?;
        }

        // Flush TUN-egress datagrams staged this pass in fate-safe GSO batches.
        self.flush_pending_gso();

        let mut tick_pkts = Vec::new();
        d.tick(now_ms, &mut tick_pkts);
        self.queuing_tick = true;
        for pkt in &tick_pkts {
            if let Err(e) = self.queue_udp_send(pkt) {
                eprintln!("uring: drop tick packet: {e}");
            }
        }
        self.queuing_tick = false;
        d.recycle(&mut tick_pkts);

        let mut tun_batch = Vec::new();
        d.drain_tun(&mut tun_batch);
        for pkt in &tun_batch {
            if let Err(e) = self.queue_tun_write(pkt) {
                eprintln!("uring: drop drained tun packet: {e}");
            }
        }
        // Frames still held have all their slots in flight, so the next wait
        // returns as soon as one completes.
        if let Err(e) = self.flush_tun_backlog() {
            self.dropped_sends += 1;
            eprintln!(
                "uring: drop tun write: {e} (dropped_sends={})",
                self.dropped_sends
            );
        }

        // SQEs queued above (re-armed recvs, tick sends) are flushed by the
        // `submit()` at the top of the next `poll_once`, before the next wait.
        self.cqe_buf = cqes;
        Ok(())
    }
}

/// Run the io_uring loop until [`Dispatch::should_stop`], for production use.
///
/// The `tun_fd` here is always a plain device (`yipd` only opts into
/// `IFF_VNET_HDR`/GSO offload for the poll driver — see `bin/yipd/src/
/// tunnel.rs`), so every PollDriver fallback below passes `vnet_hdr = false`.
pub fn run_uring<D: Dispatch>(udp_fd: RawFd, tun_fd: RawFd, d: &mut D) -> io::Result<()> {
    // Fall back to the PollDriver on ANY UringDriver failure (init or runtime)
    // rather than killing the tunnel. The DataPlane state lives in `d` and the
    // fds are borrowed, so PollDriver takes over cleanly (it re-sets the fds
    // non-blocking). This makes io_uring safe to opt into even on kernels where
    // it is buggy or unsupported — e.g. the multishot-recv EINVAL on 6.12 (#25)
    // now degrades to poll instead of a fatal exit.
    let mut driver = match UringDriver::new(udp_fd, tun_fd) {
        Ok(driver) => driver,
        Err(e) => {
            eprintln!("uring: init failed ({e}); falling back to PollDriver");
            return fall_back_to_poll(udp_fd, tun_fd, d);
        }
    };
    if !driver.ext_arg {
        // Without it a wait has no timeout: an idle tunnel would neither tick
        // nor notice that it is to stop.
        eprintln!("uring: the kernel has no timed waits; falling back to PollDriver");
        drop(driver);
        return fall_back_to_poll(udp_fd, tun_fd, d);
    }
    loop {
        if d.should_stop() {
            return Ok(());
        }
        if let Err(e) = driver.poll_once(d) {
            eprintln!("uring: fatal driver error ({e}); falling back to PollDriver");
            drop(driver);
            return fall_back_to_poll(udp_fd, tun_fd, d);
        }
    }
}

#[cfg(test)]
thread_local! {
    /// How often `run_uring` gave up the ring for the poll loop on this
    /// thread, so a test can tell which loop ran.
    static POLL_FALLBACKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// `run_uring`'s way out to the poll loop.
fn fall_back_to_poll<D: Dispatch>(udp_fd: RawFd, tun_fd: RawFd, d: &mut D) -> io::Result<()> {
    #[cfg(test)]
    POLL_FALLBACKS.with(|c| c.set(c.get() + 1));
    crate::poll::run_poll(udp_fd, tun_fd, false, false, d)
}

/// Probe whether io_uring + provided-buffer registration is available.
pub fn uring_available() -> bool {
    let mut ring = match IoUring::new(8) {
        Ok(r) => r,
        Err(_) => return false,
    };
    let mut tiny = [0_u8; 64];
    let entry = opcode::ProvideBuffers::new(tiny.as_mut_ptr(), 64, 1, BUF_GROUP, 0)
        .build()
        .user_data(TAG_REPROVIDE);
    // SAFETY: `tiny` lives until completion and the entry references only that
    // stack buffer for the short probe.
    let push_res = unsafe { ring.submission().push(&entry) };
    if push_res.is_err() {
        return false;
    }
    if ring.submit_and_wait(1).is_err() {
        return false;
    }
    let Some(cqe) = ring.completion().next() else {
        return false;
    };
    cqe.result() >= 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use std::os::fd::AsRawFd;
    use std::sync::Mutex;
    use std::time::Duration;

    static URING_SERIAL: Mutex<()> = Mutex::new(());

    /// #547 review: the timed wait is the tick, or less when something is
    /// due sooner (a FEC copy), never more.
    #[test]
    fn wait_ns_is_the_tick_or_the_next_deadline() {
        assert_eq!(wait_ns(None), TICK_TIMEOUT_NS);
        assert_eq!(wait_ns(Some(0)), 0);
        assert_eq!(wait_ns(Some(2)), 2_000_000);
        assert_eq!(wait_ns(Some(9)), 9_000_000);
        assert_eq!(wait_ns(Some(10)), TICK_TIMEOUT_NS);
        assert_eq!(wait_ns(Some(11)), TICK_TIMEOUT_NS);
        assert_eq!(wait_ns(Some(u64::MAX)), TICK_TIMEOUT_NS);
    }

    struct EchoDispatch;

    impl EchoDispatch {
        fn new() -> Self {
            Self
        }
    }

    impl Dispatch for EchoDispatch {
        fn on_udp(
            &mut self,
            src: SocketAddr,
            dg: &[u8],
            _now_ms: u64,
            out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            out.push(EgressDatagram {
                fate: 0,
                dst: src,
                bytes: dg.to_vec(),
                df_clear: false,
            });
            DispatchOut::Udp(&[])
        }

        fn on_tun(&mut self, _inner: &[u8], _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}

        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}
    }

    /// Counts `tick` invocations; produces no I/O. Used to prove the idle wait
    /// still fires `tick` on cadence.
    struct TickCountDispatch {
        ticks: usize,
    }

    impl Dispatch for TickCountDispatch {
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
            self.ticks += 1;
        }
    }

    /// Stops its loop after three ticks.
    struct StopAfterTicks(u32);

    impl Dispatch for StopAfterTicks {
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
            self.0 += 1;
        }

        fn should_stop(&self) -> bool {
            self.0 >= 3
        }
    }

    /// The way out of the ring runs the poll loop on the same sockets, to
    /// the stop: no ring is needed to see it.
    #[test]
    #[cfg_attr(miri, ignore = "poll on sockets and pipes")]
    fn the_fall_back_runs_the_poll_loop_to_the_stop() {
        let udp = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let (tun_rd, tun_wr) = make_pipe().expect("tun placeholder pipe");
        let before = POLL_FALLBACKS.with(std::cell::Cell::get);
        let mut d = StopAfterTicks(0);
        fall_back_to_poll(udp.as_raw_fd(), tun_rd, &mut d).expect("poll loop");
        assert_eq!(d.0, 3, "the poll loop ticked to the stop");
        assert_eq!(POLL_FALLBACKS.with(std::cell::Cell::get), before + 1);
        // SAFETY: `tun_rd` came from `pipe2`, is open, and is closed once.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` likewise.
        unsafe { libc::close(tun_wr) };
    }

    /// A ring that can wait with a timeout is kept: `run_uring` runs its own
    /// loop to the stop, not the poll loop.
    #[test]
    #[cfg_attr(miri, ignore = "io_uring")]
    fn run_uring_keeps_a_ring_with_timed_waits() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let udp = UdpSocket::bind("127.0.0.1:0").expect("bind");
        let (tun_rd, tun_wr) = make_pipe().expect("tun placeholder pipe");
        let usable = matches!(UringDriver::new(udp.as_raw_fd(), tun_rd), Ok(d) if d.ext_arg);
        if usable {
            let before = POLL_FALLBACKS.with(std::cell::Cell::get);
            let mut d = StopAfterTicks(0);
            run_uring(udp.as_raw_fd(), tun_rd, &mut d).expect("run_uring");
            assert_eq!(d.0, 3);
            assert_eq!(
                POLL_FALLBACKS.with(std::cell::Cell::get),
                before,
                "fell back to poll"
            );
        } else {
            eprintln!("SKIP run_uring_keeps_a_ring_with_timed_waits: no io_uring with EXT_ARG");
        }
        // SAFETY: `tun_rd` came from `pipe2`, is open, and is closed once.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` likewise.
        unsafe { libc::close(tun_wr) };
    }

    /// Returns 5 same-length datagrams all tagged with ONE fate group, i.e. the
    /// symbols of a single FEC object (source + its repair). A GSO driver must
    /// NEVER coalesce these — losing them together would defeat FEC.
    struct GsoDispatch {
        dst: SocketAddr,
    }

    impl GsoDispatch {
        fn new(dst: SocketAddr) -> Self {
            Self { dst }
        }
    }

    impl Dispatch for GsoDispatch {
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
            for i in 0_u8..5_u8 {
                let mut datagram = vec![b'a'; 64];
                datagram[0] = b'0' + i;
                out.push(EgressDatagram {
                    fate: 7,
                    dst: self.dst,
                    bytes: datagram,
                    df_clear: false,
                });
            }
        }

        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}
    }

    /// Returns three same-length, distinct-fate datagrams (GSO could take
    /// them as one run); the last is DF-clear when `flag_last`.
    struct DfClearDispatch {
        dst: SocketAddr,
        flag_last: bool,
    }

    impl Dispatch for DfClearDispatch {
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
            for i in 1_u8..=3 {
                out.push(EgressDatagram {
                    fate: u16::from(i),
                    dst: self.dst,
                    bytes: vec![i; 200],
                    df_clear: self.flag_last && i == 3,
                });
            }
        }

        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}
    }

    /// Returns `datagram_count` same-length datagrams each tagged with a DISTINCT
    /// fate group, i.e. one symbol from each of N different FEC objects. A GSO
    /// driver may coalesce these (a dropped skb costs each object at most one
    /// symbol, recoverable from its repair in a different skb).
    struct GsoLargeBatchDispatch {
        dst: SocketAddr,
        datagram_count: usize,
        datagram_size: usize,
    }

    impl GsoLargeBatchDispatch {
        fn new(dst: SocketAddr, datagram_count: usize, datagram_size: usize) -> Self {
            Self {
                dst,
                datagram_count,
                datagram_size,
            }
        }
    }

    impl Dispatch for GsoLargeBatchDispatch {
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
            for i in 0..self.datagram_count {
                let mut datagram = vec![b'z'; self.datagram_size];
                datagram[0] = u8::try_from(i % 251).expect("modulo bound fits u8");
                out.push(EgressDatagram {
                    fate: u16::try_from(i).expect("datagram_count fits u16"),
                    dst: self.dst,
                    bytes: datagram,
                    df_clear: false,
                });
            }
        }

        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}
    }

    fn make_pipe() -> io::Result<(RawFd, RawFd)> {
        let mut fds = [0_i32; 2];
        // SAFETY: `fds` points to valid writable storage for two file descriptors.
        let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok((fds[0], fds[1]))
    }

    fn write_pipe_once(fd: RawFd, bytes: &[u8]) {
        // SAFETY: `fd` is the write-end of a valid pipe and `bytes` points to
        // initialized memory for the duration of this syscall.
        let wrote = unsafe { libc::write(fd, bytes.as_ptr().cast::<libc::c_void>(), bytes.len()) };
        assert!(wrote >= 0, "pipe write should succeed");
        assert_eq!(
            usize::try_from(wrote).expect("non-negative write count fits usize"),
            bytes.len(),
            "must write full trigger frame into pipe"
        );
    }

    fn test_dst() -> SocketAddr {
        "127.0.0.1:1".parse().expect("valid test address")
    }

    fn other_dst() -> SocketAddr {
        "127.0.0.1:2".parse().expect("valid test address")
    }

    fn dg(fate: u16, len: usize) -> EgressDatagram {
        dg_to(fate, len, test_dst())
    }

    fn dg_to(fate: u16, len: usize, dst: SocketAddr) -> EgressDatagram {
        EgressDatagram {
            fate,
            dst,
            bytes: vec![b'x'; len],
            df_clear: false,
        }
    }

    #[test]
    fn can_coalesce_gso_tagged_rejects_duplicate_fate() {
        // Two same-length datagrams of the SAME fate (an object's source + its
        // repair) must never be judged coalesceable.
        let dgs = [dg(3, 64), dg(3, 64)];
        assert!(UringDriver::can_coalesce_gso_tagged(&dgs).is_none());
    }

    #[test]
    fn can_coalesce_gso_tagged_accepts_distinct_fates_same_length() {
        let dgs = [dg(3, 64), dg(4, 64), dg(5, 64)];
        assert_eq!(UringDriver::can_coalesce_gso_tagged(&dgs), Some(64));
    }

    #[test]
    fn can_coalesce_gso_tagged_rejects_mismatched_length() {
        let dgs = [dg(3, 64), dg(4, 32)];
        assert!(UringDriver::can_coalesce_gso_tagged(&dgs).is_none());
    }

    #[test]
    fn can_coalesce_gso_tagged_rejects_mixed_destinations() {
        // Distinct fates and equal length would otherwise coalesce, but a
        // coalesced `UDP_SEGMENT` send has exactly one `msg_name` — datagrams
        // bound for different peers must never share a skb.
        let dgs = [dg_to(3, 64, test_dst()), dg_to(4, 64, other_dst())];
        assert!(UringDriver::can_coalesce_gso_tagged(&dgs).is_none());
    }

    #[test]
    fn uring_loopback_roundtrip_recycles_recv_buffers() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let a = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        let b = UdpSocket::bind("127.0.0.1:0").expect("bind uring peer");
        a.connect(b.local_addr().expect("sender local addr"))
            .expect("connect sender");
        b.connect(a.local_addr().expect("uring peer local addr"))
            .expect("connect uring peer");
        a.set_nonblocking(true).expect("set sender nonblocking");

        let (tun_rd, tun_wr) = make_pipe().expect("make tun placeholder pipe");
        let mut dispatch = EchoDispatch::new();

        let mut driver = match UringDriver::new(b.as_raw_fd(), tun_rd) {
            Ok(driver) => driver,
            Err(_) => {
                eprintln!(
                    "SKIP uring_loopback_roundtrip_recycles_recv_buffers: \
                     io_uring ring or buffer registration unavailable (RLIMIT_MEMLOCK)"
                );
                // SAFETY: these fds came from `pipe2` and are still open here.
                unsafe { libc::close(tun_rd) };
                // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
                unsafe { libc::close(tun_wr) };
                return;
            }
        };

        // Interleave send and drain so the kernel UDP receive buffer never has to
        // hold more than `WINDOW` datagrams at once. Recycling of the `RING_BUFS`
        // provided-buffer pool is proven by round-tripping far MORE than
        // `RING_BUFS` datagrams *through* the pool — not by buffering that many
        // simultaneously. Blasting all of them first relied on the kernel holding
        // `> RING_BUFS` at once, but the default `net.core.rmem_default` (~208 KB)
        // only holds ~230 small datagrams (per-skb truesize overhead), so that
        // pattern dropped below `RING_BUFS` and failed on stock-configured boxes.
        let total = 384_usize;
        const WINDOW: usize = 64;
        let mut sent_payloads = Vec::with_capacity(total);
        let mut got = Vec::with_capacity(total);
        let mut recv_buf = [0_u8; MAX_WIRE_DATAGRAM];
        let mut next_to_send = 0_usize;
        let mut stall = 0_usize;
        for _ in 0..8000 {
            // Refill the in-flight window: cap unacked datagrams at `WINDOW`
            // (far under the ~230 the recv buffer holds), so nothing is dropped.
            while next_to_send < total && next_to_send < got.len() + WINDOW {
                let payload = format!("uring-echo-{next_to_send}").into_bytes();
                a.send(&payload).expect("send test datagram");
                sent_payloads.push(payload);
                next_to_send += 1;
            }

            driver.poll_once(&mut dispatch).expect("poll_once succeeds");

            let before = got.len();
            loop {
                match a.recv(&mut recv_buf) {
                    Ok(n) => got.push(recv_buf[..n].to_vec()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("recv failed: {e}"),
                }
            }
            if got.len() >= total {
                break;
            }
            // No-progress early exit: once the window has filled, no further
            // `got` progress means a rare drop stalled it. Stop instead of
            // spinning the full poll budget — we still round-trip well over
            // `RING_BUFS` before any such stall, so the assert below holds.
            if got.len() == before {
                stall += 1;
                if stall >= 200 {
                    break;
                }
            } else {
                stall = 0;
            }
        }

        // SAFETY: these fds came from `pipe2` and are still open here.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };

        // Send and drain are interleaved (bounded `WINDOW`), so nothing is
        // dropped and `got` reaches `total` on any box. The test's real point is
        // recv-buffer *recycling*: round-tripping more datagrams than the
        // `RING_BUFS` provided-buffer pool holds proves buffers were reprovided
        // and reused. A genuine buffer leak stalls throughput at <= `RING_BUFS`,
        // so this still fails on it. (Integer comparison; no float, no `as`.)
        assert!(
            got.len() > RING_BUFS,
            "expected more than RING_BUFS={RING_BUFS} datagrams to round-trip \
             (proving recv buffers were recycled), got {}",
            got.len()
        );
        // Every datagram we did receive must be an intact echo of one we sent.
        for payload in &got {
            assert!(
                sent_payloads.contains(payload),
                "received a payload that was never sent"
            );
        }
        drop(driver);
        std::thread::sleep(Duration::from_millis(200));
    }

    #[test]
    fn uring_idle_poll_fires_tick_via_timeout() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // An idle driver: no UDP peer sends anything, nothing is written to the
        // TUN pipe, so no completion ever arrives.
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind idle udp");
        let (tun_rd, tun_wr) = make_pipe().expect("make tun placeholder pipe");
        let mut driver = match UringDriver::new(sock.as_raw_fd(), tun_rd) {
            Ok(driver) => driver,
            Err(_) => {
                eprintln!("SKIP uring_idle_poll_fires_tick_via_timeout: io_uring unavailable");
                // SAFETY: these fds came from `pipe2` and are still open here.
                unsafe { libc::close(tun_rd) };
                // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
                unsafe { libc::close(tun_wr) };
                return;
            }
        };

        let mut dispatch = TickCountDispatch { ticks: 0 };
        // With no traffic, `poll_once` must still return via the tick timeout and
        // fire `tick` — before this fix it blocked forever, starving `tick`.
        let started = std::time::Instant::now();
        driver
            .poll_once(&mut dispatch)
            .expect("idle poll_once returns via the tick timeout");
        assert!(
            dispatch.ticks >= 1,
            "tick must fire on the idle-timeout path (fired {})",
            dispatch.ticks
        );
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "idle poll_once must return promptly via timeout, not block"
        );

        drop(driver);
        // SAFETY: these fds came from `pipe2` and are still open here.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
    }

    #[test]
    fn uring_gso_same_object_datagrams_are_never_coalesced() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let a = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        let b = UdpSocket::bind("127.0.0.1:0").expect("bind uring peer");
        a.connect(b.local_addr().expect("sender local addr"))
            .expect("connect sender");
        b.connect(a.local_addr().expect("uring peer local addr"))
            .expect("connect uring peer");
        a.set_nonblocking(true).expect("set sender nonblocking");

        let (tun_rd, tun_wr) = make_pipe().expect("make tun placeholder pipe");
        // GsoDispatch returns 5 datagrams all sharing ONE fate (one FEC object),
        // all destined for `a` (the loopback peer that will receive them).
        let mut dispatch = GsoDispatch::new(a.local_addr().expect("sender local addr"));
        let mut driver = match UringDriver::new(b.as_raw_fd(), tun_rd) {
            Ok(driver) => driver,
            Err(_) => {
                eprintln!(
                    "SKIP uring_gso_same_object_datagrams_are_never_coalesced: \
                     io_uring ring or buffer registration unavailable (RLIMIT_MEMLOCK)"
                );
                // SAFETY: these fds came from `pipe2` and are still open here.
                unsafe { libc::close(tun_rd) };
                // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
                unsafe { libc::close(tun_wr) };
                return;
            }
        };

        write_pipe_once(tun_wr, b"trigger-gso");
        let mut got = Vec::new();
        let mut recv_buf = [0_u8; MAX_WIRE_DATAGRAM];
        for _ in 0..1024 {
            driver.poll_once(&mut dispatch).expect("poll_once succeeds");
            loop {
                match a.recv(&mut recv_buf) {
                    Ok(n) => got.push(recv_buf[..n].to_vec()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("recv failed: {e}"),
                }
            }
            if got.len() >= 5 {
                break;
            }
        }

        // The invariant: a source symbol and its own repair must never share a
        // GSO skb, so 5 same-fate datagrams must NEVER be coalesced — they go out
        // as individual sends.
        assert_eq!(
            driver.gso_submission_count(),
            0,
            "same-object (same-fate) datagrams must never be GSO-coalesced"
        );

        let expected: Vec<Vec<u8>> = (0_u8..5_u8)
            .map(|i| {
                let mut datagram = vec![b'a'; 64];
                datagram[0] = b'0' + i;
                datagram
            })
            .collect();
        assert_eq!(got.len(), expected.len(), "must receive all datagrams");
        for datagram in expected {
            assert!(got.contains(&datagram), "missing datagram from output");
        }

        // SAFETY: these fds came from `pipe2` and are still open here.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
        drop(driver);
        std::thread::sleep(Duration::from_millis(200));
    }

    /// Send errors dropped like a lost datagram, and the rest.
    #[test]
    fn transient_send_errnos() {
        for errno in [
            libc::EAGAIN,
            libc::EWOULDBLOCK,
            libc::ENOBUFS,
            libc::EMSGSIZE,
        ] {
            assert!(UringDriver::is_transient_send_errno(errno), "{errno}");
        }
        // Dropped too, but not retried per datagram when a GSO run meets them.
        for errno in [libc::EINVAL, libc::ENETUNREACH] {
            assert!(!UringDriver::is_transient_send_errno(errno), "{errno}");
            assert!(!send_error::is_fatal_send(&io::Error::from_raw_os_error(
                errno
            )));
        }
    }

    /// Sends [`send_error::mixed_batch`] to `dst` for every TUN packet.
    struct MixedDispatch {
        dst: SocketAddr,
    }

    impl Dispatch for MixedDispatch {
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
            out.extend(send_error::mixed_batch(self.dst));
        }

        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}
    }

    /// Datagrams to addresses the kernel refuses cost only themselves, with
    /// GSO, without it, and on a socket that refuses GSO (only that turns it
    /// off); a socket that is unusable still ends the driver.
    #[test]
    fn uring_skips_refused_destinations() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (gso_on, socket_refuses) in [(true, false), (false, false), (true, true)] {
            let rx = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
            rx.set_nonblocking(true).expect("nonblocking");
            let sock = UdpSocket::bind("127.0.0.1:0").expect("bind uring socket");
            if socket_refuses {
                send_error::refuse_gso(&sock, true);
            }
            let (tun_rd, tun_wr) = make_pipe().expect("tun placeholder pipe");
            let Ok(mut driver) = UringDriver::new(sock.as_raw_fd(), tun_rd) else {
                eprintln!("SKIP uring_skips_refused_destinations: no io_uring");
                return;
            };
            driver.gso_enabled = gso_on;
            let mut dispatch = MixedDispatch {
                dst: rx.local_addr().unwrap(),
            };
            // Twice: the second batch needs a driver still in order.
            for _ in 0..2 {
                let dropped = send_error::dropped(DropReason::Refused);
                write_pipe_once(tun_wr, b"go");
                let mut got = Vec::new();
                let mut buf = [0_u8; 2048];
                for _ in 0..1024 {
                    driver.poll_once(&mut dispatch).expect("poll_once goes on");
                    while rx.recv(&mut buf).is_ok() {
                        got.push(buf[0]);
                    }
                    if got.len() >= 6 && send_error::dropped(DropReason::Refused) >= dropped + 9 {
                        break;
                    }
                }
                got.sort_unstable();
                assert_eq!(got, [1, 2, 3, 4, 5, 6]);
                assert!(send_error::dropped(DropReason::Refused) >= dropped + 9);
                assert_eq!(driver.gso_enabled, gso_on && !socket_refuses);
            }
            send_error::make_sends_fail(sock.as_raw_fd());
            write_pipe_once(tun_wr, b"go");
            let e = (0..1024)
                .find_map(|_| driver.poll_once(&mut dispatch).err())
                .expect("an unusable socket ends the driver");
            assert_eq!(e.raw_os_error(), Some(libc::ENOTSOCK), "{e}");
            drop(driver);
            // SAFETY: these fds came from `pipe2` and are still open here.
            unsafe { libc::close(tun_rd) };
            // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
            unsafe { libc::close(tun_wr) };
        }
    }

    /// A full send buffer drops a DF-clear datagram, which is counted. Sends on
    /// the ring wait in the kernel for room instead, and go once there is some;
    /// those that find no slot meanwhile are dropped (next test).
    #[test]
    fn uring_full_buffer_drops_df_clear_and_holds_ring_sends() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let (sock, mut peer) = send_error::full_socket();
        let dst = "127.0.0.1:9".parse().unwrap();
        let (tun_rd, tun_wr) = make_pipe().expect("tun placeholder pipe");
        let Ok(mut driver) = UringDriver::new(sock.as_raw_fd(), tun_rd) else {
            eprintln!("SKIP uring_full_buffer_drops_df_clear_and_holds_ring_sends: no io_uring");
            return;
        };
        let mut large = send_error::mixed_batch(dst).remove(0);
        large.df_clear = true;
        let before = send_error::dropped(DropReason::Buffer);
        driver.queue_udp_send(&large).unwrap();
        assert!(send_error::dropped(DropReason::Buffer) > before);

        let mut dispatch = MixedDispatch { dst };
        write_pipe_once(tun_wr, b"go");
        let deadline = Instant::now() + Duration::from_secs(5);
        while driver.udp_in_flight() == 0 {
            assert!(Instant::now() < deadline, "nothing sent on the ring");
            driver.poll_once(&mut dispatch).expect("poll_once goes on");
        }
        for _ in 0..3 {
            driver.poll_once(&mut dispatch).expect("poll_once goes on");
        }
        assert!(driver.udp_in_flight() > 0, "waiting for room");
        peer.set_nonblocking(true).unwrap();
        let mut buf = vec![0_u8; 1 << 16];
        while driver.udp_in_flight() > 0 {
            assert!(Instant::now() < deadline, "still waiting");
            while std::io::Read::read(&mut peer, &mut buf).is_ok_and(|n| n > 0) {}
            driver.poll_once(&mut dispatch).expect("poll_once goes on");
        }
        drop(driver);
        // SAFETY: these fds came from `pipe2` and are still open here.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
    }

    /// A batch that finds no free send slot is dropped and counted, whether it
    /// was to go as GSO runs or one by one.
    #[test]
    fn uring_counts_what_finds_no_send_slot() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind uring socket");
        let (tun_rd, tun_wr) = make_pipe().expect("tun placeholder pipe");
        let Ok(mut driver) = UringDriver::new(sock.as_raw_fd(), tun_rd) else {
            eprintln!("SKIP uring_counts_what_finds_no_send_slot: no io_uring");
            return;
        };
        // One larger than a slot is too big, not short of room, and the rest
        // of its batch goes on.
        let before = send_error::dropped(DropReason::TooBig);
        let dropped = driver.dropped_sends();
        let mixed = [dg(0, MAX_WIRE_DATAGRAM + 1), dg(1, MAX_WIRE_DATAGRAM)];
        driver.queue_udp_batch_tagged(&mixed, false).unwrap();
        assert!(send_error::dropped(DropReason::TooBig) > before);
        assert_eq!(driver.dropped_sends(), dropped + 1);
        assert_eq!(driver.udp_in_flight(), 1, "the one that fits is queued");

        let batch: Vec<_> = (0..100).map(|i| dg(i, 100)).collect();
        while driver.free_slots_for_others() > 0 {
            driver.queue_udp_send(&batch[0]).unwrap();
        }
        // The largest that fits a slot lacks room.
        assert!(driver.queue_udp_send(&mixed[1]).is_err());
        for allow_gso in [false, true] {
            let before = send_error::dropped(DropReason::Buffer);
            assert!(driver.queue_udp_batch_tagged(&batch, allow_gso).is_err());
            let n = send_error::dropped(DropReason::Buffer) - before;
            assert!(n >= 100, "GSO {allow_gso}: {n}");
        }
        drop(driver);
        // SAFETY: these fds came from `pipe2` and are still open here.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
    }

    /// A GSO refusal that is over when the run is retried leaves GSO on.
    #[test]
    fn uring_passing_gso_refusal_keeps_gso_on() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let rx = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        rx.set_nonblocking(true).expect("nonblocking");
        let dst = rx.local_addr().unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind uring socket");
        let (tun_rd, tun_wr) = make_pipe().expect("tun placeholder pipe");
        let Ok(mut driver) = UringDriver::new(sock.as_raw_fd(), tun_rd) else {
            eprintln!("SKIP uring_passing_gso_refusal_keeps_gso_on: no io_uring");
            return;
        };
        let run = send_error::mixed_batch(dst);
        // Refused at submission, and no more when the completion is handled.
        send_error::refuse_gso(&sock, true);
        assert!(driver.queue_udp_gso(&run[..3], 200, dst, false).unwrap());
        driver.ring.submit().unwrap();
        send_error::refuse_gso(&sock, false);
        let mut dispatch = MixedDispatch { dst };
        let mut got = Vec::new();
        let mut buf = [0_u8; 2048];
        for _ in 0..1024 {
            driver.poll_once(&mut dispatch).expect("poll_once goes on");
            while rx.recv(&mut buf).is_ok() {
                got.push(buf[0]);
            }
            if got.len() >= 3 {
                break;
            }
        }
        assert_eq!(got, [1, 2, 3]);
        assert_eq!(driver.gso_submission_count(), 2, "sent with GSO again");
        assert!(driver.gso_enabled);
        drop(driver);
        // SAFETY: these fds came from `pipe2` and are still open here.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
    }

    /// An earlier send's error, reported by a receive, does not end the
    /// driver, and the receive is armed again.
    #[test]
    fn uring_goes_on_after_a_reported_send_error() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind uring socket");
        // An address no other test binds.
        let other = UdpSocket::bind("127.0.0.98:0").expect("bind other end");
        let to = other.local_addr().unwrap();
        drop(other);
        sock.connect(to).unwrap();
        let (tun_rd, tun_wr) = make_pipe().expect("tun placeholder pipe");
        let Ok(mut driver) = UringDriver::new(sock.as_raw_fd(), tun_rd) else {
            eprintln!("SKIP uring_goes_on_after_a_reported_send_error: no io_uring");
            return;
        };
        let mut dispatch = EchoDispatch::new();
        // Nobody is there: each of these reports an error to a receive, more
        // of them than there are receive slots.
        for _ in 0..UDP_RECV_DEPTH + 1 {
            let _ = sock.send(b"x");
            driver.poll_once(&mut dispatch).expect("poll_once goes on");
        }
        let other = UdpSocket::bind(to).expect("bind other end again");
        other.set_nonblocking(true).unwrap();
        other.send_to(b"hi", sock.local_addr().unwrap()).unwrap();
        let mut buf = [0_u8; 64];
        let echoed = (0..1024).any(|_| {
            driver.poll_once(&mut dispatch).expect("poll_once goes on");
            other.recv(&mut buf).is_ok_and(|n| &buf[..n] == b"hi")
        });
        assert!(echoed, "the driver no longer receives");
        drop(driver);
        // SAFETY: these fds came from `pipe2` and are still open here.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
    }

    /// Answers any datagram with one too large for a 1500-byte link and one
    /// that fits, both to `dst`.
    struct TooBigDispatch {
        dst: SocketAddr,
        out: Vec<EgressDatagram>,
    }

    impl Dispatch for TooBigDispatch {
        fn on_udp(
            &mut self,
            _src: SocketAddr,
            _dg: &[u8],
            _now_ms: u64,
            _out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            self.out.clear();
            for (b, len) in [(1_u8, 1600), (2, 200)] {
                self.out.push(EgressDatagram {
                    fate: 0,
                    dst: self.dst,
                    bytes: vec![b; len],
                    df_clear: false,
                });
            }
            DispatchOut::Udp(&self.out)
        }

        /// A GSO run (distinct fates) of segments too large for the link.
        fn on_tun(&mut self, _inner: &[u8], _now_ms: u64, out: &mut Vec<EgressDatagram>) {
            for i in 1_u16..=3 {
                out.push(EgressDatagram {
                    fate: i,
                    dst: self.dst,
                    bytes: vec![9; 1600],
                    df_clear: false,
                });
            }
        }

        fn tick(&mut self, _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}
    }

    /// A datagram larger than the interface MTU, on a socket that does not
    /// fragment, fails with `EMSGSIZE`: it is dropped, the MTU check is told
    /// its destination, and the driver goes on (#538). Needs a 1500-byte
    /// interface: re-runs itself in a fresh user and network namespace with
    /// `lo` at MTU 1500, and skips where that is not allowed.
    #[test]
    fn uring_too_large_datagram_is_noted_and_dropped() {
        const CHILD: &str = "YIP_IO_URING_MTU_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let exe = std::env::current_exe().expect("test binary");
            let script = format!(
                "ip link set lo mtu 1500 up || exit 77; exec '{}' --exact \
                 uring::tests::uring_too_large_datagram_is_noted_and_dropped \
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
        let a = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        let b = UdpSocket::bind("127.0.0.1:0").expect("bind uring socket");
        a.set_nonblocking(true).expect("nonblocking");
        crate::set_no_fragment(&b).unwrap();
        let (tun_rd, tun_wr) = make_pipe().expect("tun placeholder pipe");
        let Ok(mut driver) = UringDriver::new(b.as_raw_fd(), tun_rd) else {
            eprintln!("SKIP uring_too_large_datagram_is_noted_and_dropped: no io_uring");
            return;
        };
        let dst = a.local_addr().unwrap();
        let before = crate::local_mtu::too_big_seq_toward(dst);
        let mut dispatch = TooBigDispatch {
            dst,
            out: Vec::new(),
        };
        a.send_to(b"go", b.local_addr().unwrap()).unwrap();
        let mut got = Vec::new();
        let mut buf = [0_u8; 4096];
        for _ in 0..1024 {
            driver.poll_once(&mut dispatch).expect("poll_once goes on");
            while let Ok(n) = a.recv(&mut buf) {
                got.push((buf[0], n));
            }
            if !got.is_empty() && crate::local_mtu::too_big_seq_toward(dst) != before {
                break;
            }
        }
        assert_eq!(got, [(2, 200)], "only the one that fits");
        // Exact, as this process runs no other test.
        assert_eq!(send_error::dropped(DropReason::TooBig), 1);
        assert_ne!(crate::local_mtu::too_big_seq_toward(dst), before, "noted");
        // A GSO run of such segments fails as a whole; its datagrams are
        // retried one by one, which notes them too (and sends none).
        let before = crate::local_mtu::too_big_seq_toward(dst);
        write_pipe_once(tun_wr, b"go");
        for _ in 0..1024 {
            driver.poll_once(&mut dispatch).expect("poll_once goes on");
            if crate::local_mtu::too_big_seq_toward(dst) != before {
                break;
            }
        }
        assert_ne!(
            crate::local_mtu::too_big_seq_toward(dst),
            before,
            "GSO run noted"
        );
        assert!(a.recv(&mut buf).is_err(), "nothing over the MTU goes");
        for _ in 0..1024 {
            if send_error::dropped(DropReason::TooBig) >= 4 {
                break;
            }
            driver.poll_once(&mut dispatch).expect("poll_once goes on");
        }
        // Each of the three once, not again for the refused run.
        assert_eq!(send_error::dropped(DropReason::TooBig), 4);
        let mut large = dispatch.out[0].clone();
        large.df_clear = true;
        driver.queue_udp_send(&large).unwrap();
        assert_eq!(a.recv(&mut buf).expect("sent with DF clear"), 1600);
        assert_eq!(send_error::dropped(DropReason::TooBig), 4, "not dropped");
        // SAFETY: these fds came from `pipe2` and are still open here.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
    }

    /// A DF-clear datagram is never put in a GSO run: it goes outside the
    /// ring, after the UDP sends queued before it. A destination held
    /// DF-clear changes nothing here: sessions flag their datagrams.
    #[test]
    fn uring_df_clear_datagrams_skip_gso() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _held = crate::local_mtu::DF_CLEAR_TEST_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let a = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        let b = UdpSocket::bind("127.0.0.1:0").expect("bind uring socket");
        a.set_nonblocking(true).expect("nonblocking");
        crate::set_no_fragment(&b).unwrap();
        let (tun_rd, tun_wr) = make_pipe().expect("tun placeholder pipe");
        let mut driver = match UringDriver::new(b.as_raw_fd(), tun_rd) {
            Ok(driver) => driver,
            Err(_) => {
                eprintln!("SKIP uring_df_clear_datagrams_skip_gso: no io_uring");
                // SAFETY: these fds came from `pipe2` and are still open here.
                unsafe { libc::close(tun_rd) };
                // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
                unsafe { libc::close(tun_wr) };
                return;
            }
        };
        let dst = a.local_addr().unwrap();
        let run = |driver: &mut UringDriver, flag_last: bool| -> Vec<u8> {
            let mut dispatch = DfClearDispatch { dst, flag_last };
            write_pipe_once(tun_wr, b"go");
            let mut got = Vec::new();
            let mut buf = [0_u8; 512];
            for _ in 0..1024 {
                driver.poll_once(&mut dispatch).expect("poll_once");
                while let Ok(n) = a.recv(&mut buf) {
                    assert_eq!(n, 200);
                    got.push(buf[0]);
                }
                if got.len() >= 3 {
                    break;
                }
            }
            got
        };
        // The same run without a DF-clear datagram is coalesced, in order.
        let before = driver.gso_submission_count();
        assert_eq!(run(&mut driver, false), [1, 2, 3]);
        let gso = driver.gso_submission_count() > before;
        let before = driver.gso_submission_count();
        assert_eq!(run(&mut driver, true), [1, 2, 3]);
        assert_eq!(driver.gso_submission_count(), before, "no GSO run");
        assert_eq!(driver.df_clear_waiting(), 0);
        assert!(crate::is_no_fragment(&b).unwrap());
        crate::local_mtu::hold_df_clear(dst);
        let lookups = &crate::local_mtu::DF_CLEAR_LOOKUPS;
        let seen = lookups.load(std::sync::atomic::Ordering::Relaxed);
        let got = run(&mut driver, false);
        let after = lookups.load(std::sync::atomic::Ordering::Relaxed);
        crate::local_mtu::release_df_clear(dst);
        assert_eq!(got, [1, 2, 3]);
        assert_eq!(after, seen, "no lookup of the held set");
        assert_eq!(
            driver.gso_submission_count() > before,
            gso,
            "batched as without a hold"
        );
        if !gso {
            eprintln!("note: no UDP GSO here; the run was sent per datagram");
        }
        // SAFETY: these fds came from `pipe2` and are still open here.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
        drop(driver);
        std::thread::sleep(Duration::from_millis(200));
    }

    /// A DF-clear datagram waits while a UDP send of the ring is queued or
    /// in flight (that send would go with DF clear inside the switch), and
    /// goes once it is reaped; with none, at once.
    #[test]
    fn uring_df_clear_send_waits_for_the_ring() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let a = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        let b = UdpSocket::bind("127.0.0.1:0").expect("bind uring socket");
        a.set_nonblocking(true).expect("nonblocking");
        crate::set_no_fragment(&b).unwrap();
        let (tun_rd, tun_wr) = make_pipe().expect("tun placeholder pipe");
        let mut driver = match UringDriver::new(b.as_raw_fd(), tun_rd) {
            Ok(driver) => driver,
            Err(_) => {
                eprintln!("SKIP uring_df_clear_send_waits_for_the_ring: no io_uring");
                // SAFETY: these fds came from `pipe2` and are still open here.
                unsafe { libc::close(tun_rd) };
                // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
                unsafe { libc::close(tun_wr) };
                return;
            }
        };
        let dst = a.local_addr().unwrap();
        let dg = |b: u8, df_clear| EgressDatagram {
            fate: u16::from(b),
            dst,
            bytes: vec![b; 100],
            df_clear,
        };
        let recv_all = |driver: &mut UringDriver, want: usize| {
            let mut buf = [0_u8; 256];
            let mut got = Vec::new();
            let mut dispatch = DfClearDispatch {
                dst,
                flag_last: false,
            };
            for _ in 0..1024 {
                while let Ok(n) = a.recv(&mut buf) {
                    assert_eq!(n, 100);
                    got.push(buf[0]);
                }
                if got.len() >= want {
                    break;
                }
                driver.poll_once(&mut dispatch).expect("poll_once");
            }
            got
        };
        // Nothing of the ring's in flight: at once.
        driver.queue_udp_send(&dg(1, true)).unwrap();
        assert_eq!(driver.df_clear_waiting(), 0);
        assert_eq!(recv_all(&mut driver, 1), [1]);
        // A ring send queued: the DF-clear one waits for it, then follows.
        driver.queue_udp_send(&dg(2, false)).unwrap();
        driver.queue_udp_send(&dg(3, true)).unwrap();
        driver.queue_udp_send(&dg(4, true)).unwrap();
        assert_eq!(driver.df_clear_waiting(), 2);
        assert!(a.recv(&mut [0_u8; 256]).is_err(), "nothing sent yet");
        // Rule out the wait cap here: only reaping the ring send may let
        // them go.
        driver.df_clear_waiting_since_ms = u64::MAX;
        assert_eq!(recv_all(&mut driver, 3), [2, 3, 4]);
        assert_eq!(driver.df_clear_waiting(), 0);
        assert_eq!(driver.udp_in_flight(), 0);
        assert!(crate::is_no_fragment(&b).unwrap());
        // A full backlog drops, like a full send buffer; data fills only
        // its share, and control the rest.
        driver.queue_udp_send(&dg(5, false)).unwrap();
        let dropped = driver.dropped_sends();
        let counted = send_error::dropped(DropReason::Buffer);
        for _ in 0..MAX_DF_CLEAR_BACKLOG + 3 {
            driver.queue_udp_send(&dg(6, true)).unwrap();
        }
        assert_eq!(driver.df_clear_waiting(), MAX_DF_CLEAR_BACKLOG_DATA);
        let over = MAX_DF_CLEAR_BACKLOG + 3 - MAX_DF_CLEAR_BACKLOG_DATA;
        assert_eq!(driver.dropped_sends(), dropped + over as u64);
        let control = EgressDatagram {
            fate: 0,
            dst,
            bytes: vec![7; 100],
            df_clear: true,
        };
        for _ in 0..MAX_DF_CLEAR_BACKLOG - MAX_DF_CLEAR_BACKLOG_DATA + 2 {
            driver.queue_udp_send(&control).unwrap();
        }
        assert_eq!(driver.df_clear_waiting(), MAX_DF_CLEAR_BACKLOG);
        assert_eq!(driver.dropped_sends(), dropped + over as u64 + 2);
        assert!(send_error::dropped(DropReason::Buffer) >= counted + over as u64 + 2);
        // A ring send that never finishes (here: never submitted) holds
        // them only so long.
        let since = driver.df_clear_waiting_since_ms;
        driver.expire_df_clear_backlog(since + MAX_DF_CLEAR_WAIT_MS - 1);
        assert_eq!(driver.df_clear_waiting(), MAX_DF_CLEAR_BACKLOG);
        assert_eq!(driver.udp_in_flight(), 1, "the ring send still waits");
        driver.expire_df_clear_backlog(since + MAX_DF_CLEAR_WAIT_MS);
        assert_eq!(driver.df_clear_waiting(), 0);
        assert_eq!(recv_all(&mut driver, 1)[0], 6, "sent before the ring send");
        assert!(crate::is_no_fragment(&b).unwrap());
        // SAFETY: these fds came from `pipe2` and are still open here.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
        drop(driver);
        std::thread::sleep(Duration::from_millis(200));
    }

    /// The wait cap fires from `poll_once` itself: with a ring UDP send that
    /// never finishes, a DF-clear datagram still leaves within a few ticks.
    #[test]
    fn uring_poll_once_sends_a_df_clear_datagram_past_the_cap() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let a = UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
        let b = UdpSocket::bind("127.0.0.1:0").expect("bind uring socket");
        a.set_nonblocking(true).expect("nonblocking");
        let (tun_rd, tun_wr) = make_pipe().expect("tun placeholder pipe");
        let mut driver = match UringDriver::new(b.as_raw_fd(), tun_rd) {
            Ok(driver) if driver.ext_arg => driver,
            _ => {
                eprintln!("SKIP uring_poll_once_sends_a_df_clear_datagram_past_the_cap: no io_uring with EXT_ARG");
                // SAFETY: these fds came from `pipe2` and are still open here.
                unsafe { libc::close(tun_rd) };
                // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
                unsafe { libc::close(tun_wr) };
                return;
            }
        };
        let dst = a.local_addr().unwrap();
        // A ring send that never completes.
        driver.pinned_udp_sends = 1;
        let started = Instant::now();
        driver
            .queue_udp_send(&EgressDatagram {
                fate: 0,
                dst,
                bytes: vec![9; 50],
                df_clear: true,
            })
            .unwrap();
        assert_eq!(driver.df_clear_waiting(), 1);
        let mut dispatch = DfClearDispatch {
            dst,
            flag_last: false,
        };
        let mut buf = [0_u8; 64];
        let mut got = None;
        for _ in 0..50 {
            driver.poll_once(&mut dispatch).expect("poll_once");
            if let Ok(n) = a.recv(&mut buf) {
                got = Some(n);
                break;
            }
        }
        assert_eq!(got, Some(50), "sent past the cap");
        assert_eq!(driver.df_clear_waiting(), 0);
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(MAX_DF_CLEAR_WAIT_MS),
            "not before the cap: {waited:?}"
        );
        driver.pinned_udp_sends = 0;
        // SAFETY: these fds came from `pipe2` and are still open here.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
        drop(driver);
    }

    #[test]
    fn uring_gso_submit_fallback_uses_per_datagram_send() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let a = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        let b = UdpSocket::bind("127.0.0.1:0").expect("bind uring peer");
        a.connect(b.local_addr().expect("sender local addr"))
            .expect("connect sender");
        b.connect(a.local_addr().expect("uring peer local addr"))
            .expect("connect uring peer");
        a.set_nonblocking(true).expect("set sender nonblocking");

        let (tun_rd, tun_wr) = make_pipe().expect("make tun placeholder pipe");
        // Distinct fates so GSO is genuinely attempted (then forced to fail).
        let mut dispatch =
            GsoLargeBatchDispatch::new(a.local_addr().expect("sender local addr"), 5, 64);
        let mut driver = match UringDriver::new(b.as_raw_fd(), tun_rd) {
            Ok(driver) => driver,
            Err(_) => {
                eprintln!(
                    "SKIP uring_gso_submit_fallback_uses_per_datagram_send: \
                     io_uring ring or buffer registration unavailable (RLIMIT_MEMLOCK)"
                );
                // SAFETY: these fds came from `pipe2` and are still open here.
                unsafe { libc::close(tun_rd) };
                // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
                unsafe { libc::close(tun_wr) };
                return;
            }
        };
        driver.set_force_gso_submit_failure(true);

        write_pipe_once(tun_wr, b"trigger-gso-fallback");
        let mut got = Vec::new();
        let mut recv_buf = [0_u8; MAX_WIRE_DATAGRAM];
        for _ in 0..1024 {
            driver.poll_once(&mut dispatch).expect("poll_once succeeds");
            loop {
                match a.recv(&mut recv_buf) {
                    Ok(n) => got.push(recv_buf[..n].to_vec()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("recv failed: {e}"),
                }
            }
            if got.len() >= 5 {
                break;
            }
        }

        assert_eq!(
            driver.gso_submission_count(),
            0,
            "forced submit failure should prevent GSO send submissions"
        );
        let expected: Vec<Vec<u8>> = (0..5_usize)
            .map(|i| {
                let mut datagram = vec![b'z'; 64];
                datagram[0] = u8::try_from(i % 251).expect("fits u8");
                datagram
            })
            .collect();
        assert_eq!(
            got.len(),
            expected.len(),
            "must receive all fallback datagrams"
        );
        for datagram in expected {
            assert!(
                got.contains(&datagram),
                "missing datagram from fallback output"
            );
        }

        // SAFETY: these fds came from `pipe2` and are still open here.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
        drop(driver);
        std::thread::sleep(Duration::from_millis(200));
    }

    #[test]
    fn uring_gso_large_batch_chunks_payload_to_udp_limits() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let a = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        let b = UdpSocket::bind("127.0.0.1:0").expect("bind uring peer");
        a.connect(b.local_addr().expect("sender local addr"))
            .expect("connect sender");
        b.connect(a.local_addr().expect("uring peer local addr"))
            .expect("connect uring peer");
        a.set_nonblocking(true).expect("set sender nonblocking");

        let (tun_rd, tun_wr) = make_pipe().expect("make tun placeholder pipe");
        let datagram_count = 64usize;
        let datagram_size = 1400usize;
        let mut dispatch = GsoLargeBatchDispatch::new(
            a.local_addr().expect("sender local addr"),
            datagram_count,
            datagram_size,
        );
        let mut driver = match UringDriver::new(b.as_raw_fd(), tun_rd) {
            Ok(driver) => driver,
            Err(_) => {
                eprintln!(
                    "SKIP uring_gso_large_batch_chunks_payload_to_udp_limits: \
                     io_uring ring or buffer registration unavailable (RLIMIT_MEMLOCK)"
                );
                // SAFETY: these fds came from `pipe2` and are still open here.
                unsafe { libc::close(tun_rd) };
                // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
                unsafe { libc::close(tun_wr) };
                return;
            }
        };

        write_pipe_once(tun_wr, b"trigger-large-gso");
        for _ in 0..2048 {
            driver.poll_once(&mut dispatch).expect("poll_once succeeds");
            if driver.gso_submission_count() > 0 {
                break;
            }
        }
        assert!(
            driver.gso_submission_count() > 0,
            "driver must submit at least one GSO send"
        );

        let mut got = Vec::new();
        let mut recv_buf = [0_u8; MAX_WIRE_DATAGRAM];
        for _ in 0..4096 {
            loop {
                match a.recv(&mut recv_buf) {
                    Ok(n) => got.push(recv_buf[..n].to_vec()),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("recv failed: {e}"),
                }
            }
            if got.len() >= datagram_count {
                break;
            }
            driver.poll_once(&mut dispatch).expect("poll_once succeeds");
        }

        // Independently computed expected chunk count — deliberately does NOT
        // call `max_gso_datagrams_for_segment` (the function under test). These
        // literals mirror the module constants MAX_UDP_PAYLOAD (65507),
        // MAX_GSO_SEGMENTS_PER_SEND (32), and MAX_GSO_DATAGRAMS (128); keep them in
        // sync with the constants by hand if those change.
        let mtu_cap = 65_507_usize / datagram_size;
        let max_chunk = mtu_cap.min(32).min(128);
        let expected_submissions = datagram_count.div_ceil(max_chunk);
        assert!(expected_submissions >= 2, "test should exercise chunking");
        assert!(
            driver.gso_submission_count() >= expected_submissions,
            "driver must chunk large GSO batches into multiple submissions \
             ({} distinct-fate datagrams, expected >= {expected_submissions} sends, \
             got {})",
            datagram_count,
            driver.gso_submission_count()
        );
        assert_eq!(
            got.len(),
            datagram_count,
            "must receive all datagrams from a large GSO batch"
        );

        // SAFETY: these fds came from `pipe2` and are still open here.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
        drop(driver);
        std::thread::sleep(Duration::from_millis(200));
    }

    #[test]
    fn uring_in_flight_send_table_reuses_slots_after_completions() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let a = UdpSocket::bind("127.0.0.1:0").expect("bind sender");
        let b = UdpSocket::bind("127.0.0.1:0").expect("bind uring peer");
        a.connect(b.local_addr().expect("sender local addr"))
            .expect("connect sender");
        b.connect(a.local_addr().expect("uring peer local addr"))
            .expect("connect uring peer");
        a.set_nonblocking(true).expect("set sender nonblocking");

        let (tun_rd, tun_wr) = make_pipe().expect("make tun placeholder pipe");
        let mut dispatch = EchoDispatch::new();
        let mut driver = match UringDriver::new(b.as_raw_fd(), tun_rd) {
            Ok(driver) => driver,
            Err(_) => {
                eprintln!(
                    "SKIP uring_in_flight_send_table_reuses_slots_after_completions: \
                     io_uring ring or buffer registration unavailable (RLIMIT_MEMLOCK)"
                );
                // SAFETY: these fds came from `pipe2` and are still open here.
                unsafe { libc::close(tun_rd) };
                // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
                unsafe { libc::close(tun_wr) };
                return;
            }
        };

        // Interleave send and drain (bounded `WINDOW`) so the kernel UDP receive
        // buffer never has to hold more than `WINDOW` datagrams at once. Blasting
        // all `SEND_SLOTS * 3` first relied on the kernel buffering `> SEND_SLOTS`
        // simultaneously, but the default `net.core.rmem_default` (~208 KB) only
        // holds ~230 small datagrams, so that pattern dropped below `SEND_SLOTS`
        // and failed on stock-configured boxes.
        let total = SEND_SLOTS * 3;
        const WINDOW: usize = 64;
        let mut recv_buf = [0_u8; MAX_WIRE_DATAGRAM];
        let mut received = 0_usize;
        let mut next_to_send = 0_usize;
        let mut stall = 0_usize;
        for _ in 0..8000 {
            while next_to_send < total && next_to_send < received + WINDOW {
                let payload = format!("slot-reuse-{next_to_send}").into_bytes();
                a.send(&payload).expect("send test datagram");
                next_to_send += 1;
            }

            driver.poll_once(&mut dispatch).expect("poll_once succeeds");
            let before = received;
            loop {
                match a.recv(&mut recv_buf) {
                    Ok(_) => received += 1,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) => panic!("recv failed: {e}"),
                }
            }
            if received >= total {
                break;
            }
            // No-progress early exit: once the window has filled, no further
            // `received` progress means a rare drop stalled it. Stop instead of
            // spinning the full poll budget of idle 10 ms waits.
            if received == before {
                stall += 1;
                if stall >= 200 {
                    break;
                }
            } else {
                stall = 0;
            }
        }

        // Send and drain are interleaved (bounded `WINDOW`), so `received`
        // reaches `total` on any box. The test's real point is send-slot *reuse*:
        // round-tripping more datagrams than the fixed `SEND_SLOTS` table can hold
        // at once proves the table was reused, and the `in_flight_used_count() ==
        // 0` check below proves it drained. A genuine slot leak caps throughput at
        // <= `SEND_SLOTS` and leaves the table non-empty, so both asserts still
        // fail on it. (Integer comparison; no float, no `as`.)
        assert!(
            received > SEND_SLOTS,
            "expected more than SEND_SLOTS={SEND_SLOTS} datagrams to round-trip \
             (proving the send table was reused), got {received}"
        );

        // The echoed data can arrive at `a` before the driver reaps the matching
        // SEND completion CQE (observed on slower CI runners), so the loop above
        // can exit with send CQEs still pending. Drain them before asserting slot
        // hygiene. Because every echoed send physically completed, its CQE is
        // already queued, so `poll_once` (submit_and_wait(1)) returns without
        // blocking; a genuine slot leak would never reach 0 and still fail below.
        for _ in 0..1000 {
            if driver.in_flight_used_count() == 0 {
                break;
            }
            driver
                .poll_once(&mut dispatch)
                .expect("poll_once drains pending send completions");
        }
        assert_eq!(
            driver.in_flight_used_count(),
            0,
            "all in-flight slots must be released after completions"
        );

        // Any echoes not received should be reflected as bounded slot-exhaustion
        // drops; the counter can never exceed the total datagrams sent.
        assert!(
            driver.dropped_sends() <= u64::try_from(total).expect("total fits u64"),
            "dropped_sends must not exceed total sent"
        );

        // SAFETY: these fds came from `pipe2` and are still open here.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
        drop(driver);
        std::thread::sleep(Duration::from_millis(200));
    }

    #[test]
    fn uring_queue_tun_write_allocates_slot_and_empty_frame_noop() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind idle udp");
        let (tun_rd, tun_wr) = make_pipe().expect("make tun placeholder pipe");
        let mut driver = match UringDriver::new(sock.as_raw_fd(), tun_rd) {
            Ok(driver) => driver,
            Err(_) => {
                eprintln!(
                    "SKIP uring_queue_tun_write_allocates_slot_and_empty_frame_noop: io_uring unavailable"
                );
                // SAFETY: `tun_rd` and `tun_wr` are open pipe file descriptors.
                unsafe { libc::close(tun_rd) };
                // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
                unsafe { libc::close(tun_wr) };
                return;
            }
        };

        assert_eq!(driver.in_flight_used_count(), 0);
        // Empty frame is a no-op and does not allocate any in-flight slot
        driver.queue_tun_write(&[]).expect("queue empty tun write");
        assert_eq!(driver.in_flight_used_count(), 0);

        // Non-empty frame allocates an in-flight slot
        driver
            .queue_tun_write(b"tun test packet")
            .expect("queue non-empty tun write");
        assert_eq!(driver.in_flight_used_count(), 1);

        // SAFETY: `tun_rd` and `tun_wr` are open pipe file descriptors.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
        drop(driver);
        std::thread::sleep(Duration::from_millis(200));
    }

    /// One released reorder hole can hand over far more frames than there are
    /// in-flight slots. They must all reach the TUN, in order.
    #[test]
    fn uring_tun_burst_larger_than_slot_table_is_written_in_order() {
        use std::io::Read;
        use std::os::unix::net::UnixStream;

        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind idle udp");
        let (tun, mut reader) = UnixStream::pair().expect("make tun stand-in");
        reader.set_nonblocking(true).expect("nonblocking reader");
        let Ok(mut driver) = UringDriver::new(sock.as_raw_fd(), tun.as_raw_fd()) else {
            eprintln!(
                "SKIP uring_tun_burst_larger_than_slot_table_is_written_in_order: io_uring unavailable"
            );
            return;
        };

        let total = u32::try_from(SEND_SLOTS * 5 + 7).expect("fits u32");
        let mut expected = Vec::new();
        for i in 0..total {
            driver
                .queue_tun_write(&i.to_be_bytes())
                .expect("a burst must not be dropped");
            expected.extend_from_slice(&i.to_be_bytes());
        }

        let mut got = Vec::new();
        let mut buf = [0_u8; 4096];
        let mut dispatch = TickCountDispatch { ticks: 0 };
        for _ in 0..200 {
            driver.poll_once(&mut dispatch).expect("poll_once succeeds");
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&buf[..n]);
            }
            if got.len() >= expected.len() {
                break;
            }
        }
        assert_eq!(got.len(), expected.len(), "every frame is written");
        assert!(got == expected, "frames are written in order");
        assert!(driver.tun_backlog.is_empty());
        drop(driver);
        std::thread::sleep(Duration::from_millis(200));
    }

    #[test]
    fn uring_tun_backlog_is_bounded() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind idle udp");
        let (tun_rd, tun_wr) = make_pipe().expect("make tun placeholder pipe");
        if let Ok(mut driver) = UringDriver::new(sock.as_raw_fd(), tun_rd) {
            for _ in 0..MAX_TUN_IN_FLIGHT + MAX_TUN_BACKLOG {
                driver.queue_tun_write(b"x").expect("within the bound");
            }
            assert!(driver.queue_tun_write(b"x").is_err());
            assert_eq!(driver.tun_backlog.len(), MAX_TUN_BACKLOG);
            drop(driver);
            std::thread::sleep(Duration::from_millis(200));
        } else {
            eprintln!("SKIP uring_tun_backlog_is_bounded: io_uring unavailable");
        }
        // SAFETY: `tun_rd` and `tun_wr` are open pipe file descriptors.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
    }

    /// Answers one datagram with more sends than the slot table holds (an ARQ
    /// repair burst after a loss report), then has one control datagram to
    /// send from `tick`, in the same pass.
    struct RepairBurstDispatch {
        /// Where the burst goes, and where the tick datagram goes (apart, so
        /// the burst cannot overflow the receive buffer the tick's lands in).
        sink: SocketAddr,
        dst: SocketAddr,
        burst_sent: bool,
        tick_sent: bool,
    }

    impl Dispatch for RepairBurstDispatch {
        fn on_udp(
            &mut self,
            _src: SocketAddr,
            _dg: &[u8],
            _now_ms: u64,
            out: &mut Vec<EgressDatagram>,
        ) -> DispatchOut<'_> {
            if !self.burst_sent {
                self.burst_sent = true;
                for _ in 0..SEND_SLOTS + 50 {
                    out.push(EgressDatagram {
                        fate: 0,
                        dst: self.sink,
                        bytes: b"repair".to_vec(),
                        df_clear: false,
                    });
                }
            }
            DispatchOut::Udp(&[])
        }

        fn on_tun(&mut self, _inner: &[u8], _now_ms: u64, _out: &mut Vec<EgressDatagram>) {}

        fn tick(&mut self, _now_ms: u64, out: &mut Vec<EgressDatagram>) {
            if self.burst_sent && !self.tick_sent {
                self.tick_sent = true;
                out.push(EgressDatagram {
                    fate: 0,
                    dst: self.dst,
                    bytes: b"probe".to_vec(),
                    df_clear: false,
                });
            }
        }
    }

    /// A burst of sends that fills the slot table leaves room for the same
    /// pass's `tick` datagrams: MTU probes and loss feedback are not dropped
    /// behind ARQ repairs (#538).
    #[test]
    fn uring_tick_datagram_is_sent_after_a_burst_fills_the_slots() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let peer = UdpSocket::bind("127.0.0.1:0").expect("bind peer");
        let sink = UdpSocket::bind("127.0.0.1:0").expect("bind sink");
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind uring socket");
        sock.set_nonblocking(true).expect("nonblocking");
        let (tun_rd, tun_wr) = make_pipe().expect("make tun placeholder pipe");
        let Ok(mut driver) = UringDriver::new(sock.as_raw_fd(), tun_rd) else {
            eprintln!("SKIP uring_tick_datagram_is_sent_after_a_burst_fills_the_slots: io_uring unavailable");
            // SAFETY: `tun_rd` and `tun_wr` are open pipe file descriptors.
            unsafe { libc::close(tun_rd) };
            // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
            unsafe { libc::close(tun_wr) };
            return;
        };
        let mut dispatch = RepairBurstDispatch {
            sink: sink.local_addr().expect("sink addr"),
            dst: peer.local_addr().expect("peer addr"),
            burst_sent: false,
            tick_sent: false,
        };
        peer.send_to(b"nack", sock.local_addr().expect("uring addr"))
            .expect("send trigger");
        for _ in 0..200 {
            driver.poll_once(&mut dispatch).expect("poll_once succeeds");
            if dispatch.tick_sent {
                break;
            }
        }
        assert!(dispatch.tick_sent, "the burst and the tick ran");
        assert!(
            !driver.queuing_tick,
            "the reserve is the tick's only while it sends"
        );
        assert!(
            driver.in_flight_used_count() <= SEND_SLOTS,
            "slot accounting stays within the table"
        );
        assert_eq!(driver.in_flight_used_count(), driver.in_flight_used);

        // The burst took every slot but the reserved ones.
        assert_eq!(
            driver.in_flight_used_count(),
            SEND_SLOTS - TICK_RESERVED_SLOTS + 1,
            "the burst's sends and the tick's one"
        );
        // Queued sends are submitted with the next pass.
        peer.set_read_timeout(Some(Duration::from_millis(10)))
            .expect("read timeout");
        let mut buf = [0_u8; 64];
        let mut got = None;
        for _ in 0..100 {
            driver.poll_once(&mut dispatch).expect("poll_once succeeds");
            if let Ok(n) = peer.recv(&mut buf) {
                got = Some(buf[..n].to_vec());
                break;
            }
        }
        assert_eq!(
            got.as_deref(),
            Some(&b"probe"[..]),
            "the tick datagram was sent"
        );
        drop(driver);
        std::thread::sleep(Duration::from_millis(200));
        // SAFETY: `tun_rd` and `tun_wr` are open pipe file descriptors.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
    }

    /// TUN writes wait in the backlog rather than take the slots kept for
    /// `tick`'s datagrams.
    #[test]
    fn uring_tun_writes_leave_the_tick_slots_free() {
        let _guard = URING_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let sock = UdpSocket::bind("127.0.0.1:0").expect("bind uring socket");
        let sink = UdpSocket::bind("127.0.0.1:0").expect("bind sink");
        let (tun_rd, tun_wr) = make_pipe().expect("make tun placeholder pipe");
        if let Ok(mut driver) = UringDriver::new(sock.as_raw_fd(), tun_rd) {
            let dg = EgressDatagram {
                fate: 0,
                dst: sink.local_addr().expect("sink addr"),
                bytes: b"data".to_vec(),
                df_clear: false,
            };
            for _ in 0..100 {
                driver.queue_udp_send(&dg).expect("a free slot");
            }
            for _ in 0..MAX_TUN_IN_FLIGHT {
                driver.queue_tun_write(b"x").expect("held, not dropped");
            }
            assert_eq!(
                driver.in_flight_used_count(),
                SEND_SLOTS - TICK_RESERVED_SLOTS
            );
            assert_eq!(driver.tun_in_flight, SEND_SLOTS - TICK_RESERVED_SLOTS - 100);
            assert!(driver.queue_udp_send(&dg).is_err(), "only tick sends left");
            drop(driver);
            std::thread::sleep(Duration::from_millis(200));
        } else {
            eprintln!("SKIP uring_tun_writes_leave_the_tick_slots_free: io_uring unavailable");
        }
        // SAFETY: `tun_rd` and `tun_wr` are open pipe file descriptors.
        unsafe { libc::close(tun_rd) };
        // SAFETY: `tun_wr` is likewise open, owned here, and closed only once.
        unsafe { libc::close(tun_wr) };
    }
}
