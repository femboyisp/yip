//! Deterministic peer-to-shard mapping and consistent address hashing.
//!
//! In multi-core throughput sharding (Way A), each peer session is pinned to an
//! exclusive worker shard. To avoid cross-shard hops on the outbound path
//! whenever possible, inner TUN packet destination IPv6 addresses are mapped to
//! shards using the exact same hash as peer public keys.
//!
//! Because yip node addresses in `fd00::/8` are self-certifying addresses
//! generated via `crate::addr::node_addr(pubkey)`, hashing address octets `[1..9]`
//! yields the exact same shard as the peer's public key.

use std::net::Ipv6Addr;

/// Map an IPv6 address to a shard index deterministically in `0..num_shards`.
///
/// For mesh addresses in `fd00::/8` (where octet 0 is `0xfd`), octets `[1..9]`
/// (the first 8 bytes of the BLAKE3 identity digest) are converted to a 64-bit integer
/// and modulo-divided by `num_shards`.
///
/// For non-mesh IPv6 addresses (e.g., link-local, loopback, or global unicast),
/// the remaining host octets `[8..16]` are hashed to avoid panics and distribute
/// non-mesh traffic across shards.
///
/// Returns `0` if `num_shards <= 1`.
pub fn shard_for_addr(addr: Ipv6Addr, num_shards: usize) -> usize {
    if num_shards <= 1 {
        return 0;
    }
    let octets = addr.octets();
    let hash = if octets[0] == 0xfd {
        u64::from_be_bytes([
            octets[1], octets[2], octets[3], octets[4], octets[5], octets[6], octets[7], octets[8],
        ])
    } else {
        u64::from_be_bytes([
            octets[8], octets[9], octets[10], octets[11], octets[12], octets[13], octets[14],
            octets[15],
        ])
    };
    (hash % num_shards as u64) as usize
}

/// Map a peer's X25519 public key to its home shard index in `0..num_shards`.
///
/// This evaluates to `shard_for_addr(crate::addr::node_addr(pubkey), num_shards)`,
/// guaranteeing that outbound packets routed by destination IP match the owning
/// peer's shard.
///
/// Returns `0` if `num_shards <= 1`.
pub fn shard_for_pubkey(pubkey: &[u8; 32], num_shards: usize) -> usize {
    if num_shards <= 1 {
        return 0;
    }
    shard_for_addr(crate::addr::node_addr(pubkey), num_shards)
}

/// Deterministically map an incoming TUN packet to a target shard index in `0..num_shards`.
///
/// Uses inner 5-tuple symmetric flow hashing (`FlowTuple::extract` + `symmetric_flow_hash`)
/// to pin both directions of each connection to a single worker shard in strict FIFO sequence,
/// preventing TCP reordering and cross-core cache invalidation on TCP ACKs (Regime B+).
/// For non-IP packets or packets where flow extraction fails, falls back to destination
/// address hashing (`dst_for_packet` + `shard_for_addr`), or shard 0.
pub fn shard_for_packet(packet: &[u8], is_tap: bool, num_shards: usize) -> usize {
    if num_shards <= 1 {
        return 0;
    }
    let ip_payload = if is_tap {
        if packet.len() < 14 {
            return 0;
        }
        let ethertype = u16::from_be_bytes([packet[12], packet[13]]);
        if ethertype == 0x0800 || ethertype == 0x86dd {
            &packet[14..]
        } else {
            return 0;
        }
    } else {
        packet
    };

    if let Some(flow) = crate::flow::FlowTuple::extract(ip_payload) {
        (flow.symmetric_flow_hash() as usize) % num_shards
    } else if let Some(dst) = dst_for_packet(packet, is_tap) {
        shard_for_addr(dst, num_shards)
    } else {
        0
    }
}

/// Deterministically pin all source and repair symbols of an FEC object block
/// to a single worker shard to ensure Cauchy Reed-Solomon decoding remains hot in L1D cache (Regime B+).
///
/// Guarantees that 100% of source symbols ($0..K$) and repair symbols ($0..R$) for any given
/// `(conn_tag, object_id)` pair map to the identical worker core.
pub fn shard_for_fec_symbol(conn_tag: u64, object_id: u16, num_shards: usize) -> usize {
    yip_transport::fec::shard_for_fec_symbol(conn_tag, object_id, num_shards)
}

/// Demux an unmasked wire frame header by `(conn_tag, object_id)` to a target worker shard index in `0..num_shards`.
///
/// If `header` contains at least 10 bytes (8-byte `conn_tag` + 2-byte `object_id`),
/// demuxes via [`shard_for_fec_symbol`]. Returns `0` if `header.len() < 10` or `num_shards <= 1`.
pub fn shard_for_wire_header(header: &[u8], num_shards: usize) -> usize {
    if num_shards <= 1 || header.len() < 10 {
        return 0;
    }
    let conn_tag = u64::from_be_bytes([
        header[0], header[1], header[2], header[3], header[4], header[5], header[6], header[7],
    ]);
    let object_id = u16::from_be_bytes([header[8], header[9]]);
    shard_for_fec_symbol(conn_tag, object_id, num_shards)
}

/// Demux an incoming wire frame to its target worker shard index in `0..num_shards`.
pub fn shard_for_wire_frame(frame: &yip_wire::Frame, num_shards: usize) -> usize {
    shard_for_fec_symbol(frame.conn_tag, frame.object_id, num_shards)
}

/// Map an outer UDP datagram carrying a wire frame to a target shard index in `0..num_shards`.
///
/// When an outer UDP frame carries a Data packet (`PacketType::Data` as u8), extracts
/// the wire header starting at byte 1 and demuxes by `shard_for_fec_symbol`.
/// Returns `None` if the datagram is not a Data packet, is shorter than 11 bytes,
/// or `num_shards <= 1`.
pub fn shard_for_outer_udp(datagram: &[u8], num_shards: usize) -> Option<usize> {
    if num_shards <= 1 || datagram.len() < 11 {
        return None;
    }
    if datagram[0] == crate::handshake::PacketType::Data as u8 {
        Some(shard_for_wire_header(&datagram[1..11], num_shards))
    } else {
        None
    }
}

/// Deterministically map an incoming FEC Control datagram (`PacketType::Control`)
/// to its target encoder/worker shard by `(conn_tag, object_id)`.
///
/// Deprecated: In-band control frames carry `[type: 1B][counter: 8B][ciphertext: ...]`;
/// their inner payload is authenticated/encrypted and cannot be demuxed by cleartext object ID.
/// In-band control frames are processed directly on the receiving shard.
#[deprecated(
    note = "Control frames carry authenticated AEAD ciphertext and are processed directly on the receiving shard."
)]
pub fn shard_for_fec_control(payload: &[u8], num_shards: usize) -> Option<usize> {
    if num_shards <= 1 || payload.len() < 11 {
        return None;
    }
    if payload[0] == crate::handshake::PacketType::Control as u8 {
        let conn_tag = u64::from_be_bytes(payload[1..9].try_into().ok()?);
        let object_id = u16::from_be_bytes(payload[9..11].try_into().ok()?);
        Some(shard_for_fec_symbol(conn_tag, object_id, num_shards))
    } else {
        None
    }
}

/// Returns true if the outer datagram payload is a peer control frame destined
/// for Shard 0 (HandshakeInit, HandshakeResp, HandshakeFrag, HandshakeCookie,
/// HandshakeInitCookie, Gossip, or EncryptedControl).
#[inline]
pub fn is_peer_control(payload: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    let pt = payload[0];
    pt == crate::handshake::PacketType::HandshakeInit as u8
        || pt == crate::handshake::PacketType::HandshakeResp as u8
        || pt == crate::handshake::PacketType::HandshakeFrag as u8
        || pt == crate::handshake::PacketType::HandshakeCookie as u8
        || pt == crate::handshake::PacketType::HandshakeInitCookie as u8
        || pt == crate::handshake::PacketType::Gossip as u8
        || pt == crate::handshake::PacketType::EncryptedControl as u8
}

/// Route an inbound outer datagram received on a worker shard.
///
/// On non-zero shards (`shard_id != 0`), peer control frames must be forwarded to Shard 0
/// via [`ShardMsg::PeerDatagram`] rather than processed on the worker core's local dataplane or dropped.
///
/// Returns `Some(ShardMsg::PeerDatagram(payload, src))` if the datagram should be forwarded to Shard 0,
/// or `None` if it should be processed locally or treated as dataplane traffic.
pub fn forward_peer_datagram_to_shard0(
    shard_id: usize,
    payload: &[u8],
    src: std::net::SocketAddr,
) -> Option<ShardMsg> {
    if shard_id != 0 && is_peer_control(payload) {
        Some(ShardMsg::PeerDatagram(payload.to_vec(), src))
    } else {
        None
    }
}

use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use zeroize::Zeroize;

use yip_io::af_xdp::{
    open_xdp_data_path_counting, NextHopEvent, TxRingNote, TxStallCause, XdpCounters, XdpDataPath,
    XdpMonitor, XdpPath, XskBindMode, XskQueueConfig,
};

/// What the AF_XDP data path came up with, for the startup line and
/// `yipctl xdp status` (#531).
#[derive(Debug, Clone, PartialEq, Eq)]
struct XdpSummary {
    ifname: String,
    configured_mode: crate::control::XdpMode,
    bound_mode: XskBindMode,
    /// Queues bound zero-copy; some but not all is a mixed bind.
    zero_copy_queues: Vec<u32>,
    attached_mode: &'static str,
    /// Frames one TX kick sends.
    tx_budget: u32,
    queues: u32,
    /// RX queues owned by each shard.
    shard_queues: Vec<Vec<u32>>,
    chunk_size: usize,
    chunks_per_queue: usize,
    /// Sockets bound with `XDP_USE_SG` (#542).
    multi_buffer: bool,
    /// Sockets bound with `XDP_USE_NEED_WAKEUP`.
    need_wakeup: bool,
    /// Redirect program loaded with `BPF_F_XDP_HAS_FRAGS` (#542).
    frags_program: bool,
    /// Why the kernel refused the frags-aware program, when it was asked
    /// for (native mode).
    frags_refused: Option<String>,
    /// Why native mode was refused, when auto mode fell back to generic.
    native_refused: Option<String>,
    /// Why a zero-copy bind that was tried was refused (#540).
    zero_copy_refused: Option<String>,
    /// The kernel's id of the attached program (#564).
    prog_id: Option<u32>,
}

impl XdpSummary {
    /// Some queues bound zero-copy and the rest copy.
    fn mixed_bind(&self) -> bool {
        !self.zero_copy_queues.is_empty() && self.zero_copy_queues.len() < self.queues as usize
    }

    /// Why zero-copy is not in use on every queue, for `yipctl xdp status`:
    /// in a mixed bind, which queues have it and why the rest do not; else
    /// the refusal (or busy fallback), if zero-copy was tried.
    fn zero_copy_note(&self) -> Option<String> {
        if self.bound_mode == XskBindMode::ZeroCopy {
            return None;
        }
        if self.mixed_bind() {
            let q: Vec<String> = self.zero_copy_queues.iter().map(u32::to_string).collect();
            let rest = self
                .zero_copy_refused
                .as_ref()
                .map_or_else(String::new, |r| format!("; the rest: {r}"));
            return Some(format!("zero-copy on queues {} only{rest}", q.join(",")));
        }
        self.zero_copy_refused.clone()
    }

    /// The bind mode for every queue: "zero-copy", "copy", or "mixed".
    fn bound_text(&self) -> String {
        if self.mixed_bind() {
            "mixed".to_string()
        } else {
            self.bound_mode.to_string()
        }
    }

    /// How the sockets were bound beyond the mode: which queues are
    /// zero-copy in a mixed bind, "multi-buffer" or "single-buffer", and
    /// "need-wakeup" when set.
    fn bind_features(&self) -> String {
        let mut f = Vec::new();
        if self.mixed_bind() {
            let q: Vec<String> = self.zero_copy_queues.iter().map(u32::to_string).collect();
            f.push(format!(
                "zero-copy on queues {}, copy on the rest",
                q.join(",")
            ));
        }
        f.push(
            if self.multi_buffer {
                "multi-buffer"
            } else {
                "single-buffer"
            }
            .to_string(),
        );
        if self.need_wakeup {
            f.push("need-wakeup".to_string());
        }
        f.join(", ")
    }
}

/// The startup line for `driver=xdp`: the interface, and either what was
/// bound and attached, or why AF_XDP is not in use and the tunnel runs on the
/// kernel UDP socket (#529, #531).
fn xdp_startup_note(
    ifname: Option<&str>,
    mode: Option<&str>,
    outcome: Option<Result<&XdpSummary, &io::Error>>,
) -> String {
    let mode = mode.unwrap_or("auto");
    let failure = match (ifname, outcome) {
        (None, _) | (Some(_), None) => NO_XDP_IFNAME.to_string(),
        (Some(_), Some(Ok(s))) => {
            let shards = s
                .shard_queues
                .iter()
                .enumerate()
                .map(|(i, q)| match q.as_slice() {
                    [] => format!("shard {i}: none (kernel socket only)"),
                    q => format!(
                        "shard {i}: {}",
                        q.iter().map(u32::to_string).collect::<Vec<_>>().join(",")
                    ),
                })
                .collect::<Vec<_>>()
                .join("; ");
            return format!(
                "yipd: driver=xdp (xdp_mode={mode}): AF_XDP data path on {}: {} RX queue{}, \
                 {}-byte chunks, sockets bound in {} mode ({}), XDP program attached in {} \
                 mode ({}{}), {} frames per TX kick{}; queues by shard: {shards}",
                s.ifname,
                s.queues,
                if s.queues == 1 { "" } else { "s" },
                s.chunk_size,
                s.bound_text(),
                s.bind_features(),
                s.attached_mode,
                match (s.frags_program, &s.frags_refused) {
                    (true, _) => "frags-aware".to_string(),
                    (false, Some(e)) => format!("single-buffer program; frags-aware refused: {e}"),
                    (false, None) => "single-buffer program".to_string(),
                },
                match &s.native_refused {
                    Some(e) => format!("; native refused: {e}"),
                    None => String::new(),
                },
                s.tx_budget,
                match &s.zero_copy_refused {
                    Some(e) => format!(" (zero-copy bind refused: {e})"),
                    None => String::new(),
                },
            );
        }
        (Some(ifname), Some(Err(e))) => format!("AF_XDP setup on {ifname} failed: {e}"),
    };
    format!(
        "yipd: warning: driver=xdp (xdp_mode={mode}): {failure}; no XDP program is attached \
         and tunnel traffic uses the kernel UDP socket"
    )
}

/// The startup line when AF_XDP settings are given (`xdp_ifname=`, else
/// `YIP_XDP_IFNAME` from the environment, and `xdp_mode=`) but AF_XDP itself
/// is not switched on (`xdp` false), or `None` when there is nothing to say.
/// Before #529 an interface name alone attached the XDP redirect with
/// `shards > 1`; now only `driver=xdp` uses them, on any path, and yipd says
/// so. `tunnel::run` prints it before choosing the event loop.
pub(crate) fn xdp_settings_ignored_note(
    xdp: bool,
    xdp_ifname: Option<&str>,
    env_ifname: Option<&str>,
    xdp_mode: Option<&str>,
) -> Option<String> {
    if xdp {
        return None;
    }
    let mut ignored = Vec::new();
    if let Some(ifname) = xdp_ifname {
        ignored.push(format!("xdp_ifname={ifname}"));
    } else if let Some(ifname) = env_ifname {
        ignored.push(format!("YIP_XDP_IFNAME={ifname}"));
    }
    if let Some(mode) = xdp_mode {
        ignored.push(format!("xdp_mode={mode}"));
    }
    if ignored.is_empty() {
        return None;
    }
    Some(format!(
        "yipd: warning: {} ignored: AF_XDP is used only with driver=xdp (or xdp=true, \
         --xdp); no XDP program is attached and tunnel traffic uses the kernel UDP socket",
        ignored.join(", ")
    ))
}

/// How a next-hop change is logged.
fn next_hop_note(ifname: &str, ev: &NextHopEvent) -> String {
    match ev {
        NextHopEvent::Resolved { dst, via, mac, src } => {
            let mac = mac
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":");
            let via = via.map_or_else(|| "on-link".to_string(), |g| format!("via {g}"));
            format!("yipd: driver=xdp: frames to {dst} go to {mac} ({via}) on {ifname}, from {src}")
        }
        NextHopEvent::Unresolved { dst, reason } => format!(
            "yipd: driver=xdp: {dst} is not reachable through AF_XDP yet ({reason}); \
             using the kernel UDP socket for it"
        ),
    }
}

/// A TX ring stalled (traffic moves to the kernel socket) or drained
/// again (#545: the fallback is not silent).
fn tx_ring_note(ifname: &str, note: &TxRingNote) -> String {
    match note {
        TxRingNote::Stalled {
            queue,
            cause,
            stranded,
        } => {
            let why = match cause {
                TxStallCause::KickError(e) => format!("the TX kick failed: {e}"),
                TxStallCause::NoProgress => {
                    "the kernel completed nothing for 2 s, nor after a nudge".to_string()
                }
            };
            format!(
                "yipd: driver=xdp: TX ring of queue {queue} on {ifname} stalled ({why}); \
                 {stranded} datagrams left with the kernel; sending on the kernel UDP \
                 socket until it drains (noted at most once a minute)"
            )
        }
        TxRingNote::Draining { queue } => format!(
            "yipd: driver=xdp: TX ring of queue {queue} on {ifname} completes frames again; \
             back on AF_XDP"
        ),
        TxRingNote::ChunksLost { queue, chunks } => format!(
            "yipd: driver=xdp: the kernel never completed any of queue {queue}'s {chunks} TX \
             chunks on {ifname} (the driver keeps sent frames without completing them); \
             sending that queue's datagrams on the kernel UDP socket until one comes back"
        ),
    }
}

/// Send `tx` on the AF_XDP path when the shard has one, else on `fd`.
#[inline]
fn send_udp(
    xdp: &mut Option<XdpPath>,
    fd: RawFd,
    tx: &mut Vec<yip_io::poll::EgressDatagram>,
    gso: &mut yip_io::poll::GsoScratch,
) -> io::Result<()> {
    match xdp {
        Some(p) => p.send(tx, fd, gso),
        None => yip_io::poll::flush_tx(fd, tx, gso),
    }
}

/// [`send_udp`] when `tx` holds anything; an empty `tx` is not handed to the
/// AF_XDP path at all.
fn send_udp_if_any(
    xdp: &mut Option<XdpPath>,
    fd: RawFd,
    tx: &mut Vec<yip_io::poll::EgressDatagram>,
    gso: &mut yip_io::poll::GsoScratch,
) -> io::Result<()> {
    if tx.is_empty() {
        return Ok(());
    }
    send_udp(xdp, fd, tx, gso)
}

/// Whether the device carries L2 frames (TAP) rather than IP packets.
fn is_tap_device(kind: crate::mode::TunnelMode) -> bool {
    kind == crate::mode::TunnelMode::L2Tap
}

/// Whether TUN reads and writes carry a `virtio_net_hdr` (`vnet_len` bytes).
fn has_vnet_hdr(vnet_len: usize) -> bool {
    vnet_len > 0
}

/// Whether this shard handles a TUN packet for a peer with no session yet
/// (starting the handshake): only shard 0 does; the others pass it there.
fn starts_sessions(shard_id: usize) -> bool {
    shard_id == 0
}

/// Whether this shard runs the control socket, the DNS stub and mDNS, and
/// sleeps on the wake the other shards send it: only shard 0 does.
fn is_shard_zero(shard_id: usize) -> bool {
    shard_id == 0
}

/// Waits until every shard has finished, or until `signalled` says a stop
/// signal came: then the process has only seconds left, and the caller
/// goes on without the shards.
fn wait_for_shards<T>(handles: &[std::thread::JoinHandle<T>], signalled: impl Fn() -> bool) {
    while !signalled() && !handles.iter().all(std::thread::JoinHandle::is_finished) {
        std::thread::sleep(XDP_STOP_POLL);
    }
}

/// What a shard does with a packet read from TUN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TunPacketStep {
    /// The peer has a session: seal and send it.
    Send,
    /// No session yet, and this shard starts them: handshake.
    StartSession,
    /// No session yet: shard 0 starts it.
    PassToShardZero,
}

fn tun_packet_step(established: bool, shard_id: usize) -> TunPacketStep {
    if established {
        TunPacketStep::Send
    } else if starts_sessions(shard_id) {
        TunPacketStep::StartSession
    } else {
        TunPacketStep::PassToShardZero
    }
}

/// Counts `n` packets handled on the shard loop's clock, moving `now_ms` on
/// whenever the clock is read again (every [`CLOCK_REFRESH_PACKETS`]).
///
/// [`CLOCK_REFRESH_PACKETS`]: yip_io::poll::CLOCK_REFRESH_PACKETS
fn count_packets(
    clock: &mut yip_io::poll::BurstClock,
    n: u32,
    now_ms: &mut u64,
    now: impl FnOnce() -> std::time::Instant,
) {
    if let Some(ms) = clock.after_packets(n, now) {
        *now_ms = ms;
    }
}

/// Copies due on time alone (#522), into `batch` (cleared first): whether
/// there are any to send. Reads the clock (`now_ms`) only when a copy is
/// owed at all, so a pass with none costs one load.
pub(crate) fn send_due_copies(
    manager: &mut crate::peer_manager::PeerManager,
    now_ms: impl FnOnce() -> u64,
    batch: &mut Vec<yip_io::poll::EgressDatagram>,
) -> bool {
    if !manager.copies_owed() {
        return false;
    }
    let now_ms = now_ms();
    if manager.next_copy_delay_ms(now_ms) != Some(0) {
        return false;
    }
    batch.clear();
    manager.tick_copies(now_ms, batch);
    !batch.is_empty()
}

/// How long a shard waits for its fds: at most 10 ms, and no longer than
/// until scheduled egress or a copy owed on time alone (#522) falls due.
fn shard_wait_ms(scheduled_ms: Option<u64>, copy_ms: Option<u64>) -> i32 {
    let due = match (scheduled_ms, copy_ms) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    crate::tunnel::clamp_reactor_timeout_ms(10, due)
}

/// Whether a worker's batch of egress datagrams is due to be sent.
fn egress_batch_full(len: usize) -> bool {
    len >= yip_io::batch::BATCH_SIZE
}

/// How often the AF_XDP counters are copied into `yipctl xdp status`.
const XDP_STATS_PERIOD: std::time::Duration = std::time::Duration::from_secs(1);
/// How often `YIP_XDP_DEBUG=1` prints the AF_XDP counters.
const XDP_DEBUG_PERIOD: std::time::Duration = std::time::Duration::from_secs(10);

/// Whether the AF_XDP counters are due to be published, `since` the last time.
fn xdp_stats_due(since: std::time::Duration) -> bool {
    since >= XDP_STATS_PERIOD
}

/// Whether the `YIP_XDP_DEBUG` counters line is due, `since` the last one.
fn xdp_debug_due(debug: bool, since: std::time::Duration) -> bool {
    debug && since >= XDP_DEBUG_PERIOD
}

/// Whether the reactor spins (`wait(0)`) this turn: while busy polling, or
/// while frames are left on an AF_XDP TX ring (copy mode sends 32 per kick)
/// that need another kick.
fn reactor_spins(busy_polling: bool, xsk_tx_backlog: bool) -> bool {
    busy_polling || xsk_tx_backlog
}

/// How the AF_XDP sockets' epoll registration changes: `Some(true)` adds
/// `xsk_fds` back (the loop is about to sleep), `Some(false)` takes them out
/// (the loop spins and reads the rings itself), `None` leaves it. `armed` is
/// whether they are in the epoll set now; the caller stores the new value.
fn xsk_arm_change(spin: bool, armed: bool, xsk_fds: &[RawFd]) -> Option<bool> {
    if spin == armed && !xsk_fds.is_empty() {
        Some(!spin)
    } else {
        None
    }
}

/// True the first time it sees `flag` clear, and sets it: a warn-once latch.
fn first_time(flag: &mut bool) -> bool {
    !std::mem::replace(flag, true)
}

/// Add (`arm`) or remove every fd in `fds` with `op`, all of them even if
/// some fail; returns the first error.
fn rearm_xsk(
    arm: bool,
    fds: &[RawFd],
    mut op: impl FnMut(bool, RawFd) -> io::Result<()>,
) -> Option<io::Error> {
    let mut first = None;
    for &fd in fds {
        if let Err(e) = op(arm, fd) {
            first.get_or_insert(e);
        }
    }
    first
}

/// Whether the AF_XDP RX rings have something: epoll said so (`epoll_ready`),
/// else `ring_ready` (asked only then) looks at the rings.
fn xsk_rx_pending(epoll_ready: bool, ring_ready: impl FnOnce() -> bool) -> bool {
    epoll_ready || ring_ready()
}

/// One step [`drain_udp_rx`] asks of the worker's receive side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RxStep {
    /// Take a batch off the AF_XDP RX rings into the receive buffers;
    /// returns how many (0 with no AF_XDP path).
    Xsk,
    /// `recvmmsg` a batch from the kernel UDP socket into the receive
    /// buffers; returns how many.
    Kernel,
    /// Handle the first `n` datagrams in the receive buffers.
    Handle(usize),
}

/// Drain the AF_XDP RX rings (`xsk_ready`) and the kernel UDP socket
/// (`udp_ready`, which still gets whatever the redirect passes: fragments,
/// oversized frames, IPv6 with extension headers, the first datagrams of a
/// new peer), for at most `max_batches` rounds. Each round takes a batch
/// from each source that still has any, so a busy ring cannot starve the
/// kernel socket (whose buffer would overflow), and stops once neither has
/// more. `rx` does each [`RxStep`]. Returns the datagrams received, or
/// `None` when neither was ready.
fn drain_udp_rx(
    xsk_ready: bool,
    udp_ready: bool,
    max_batches: usize,
    mut rx: impl FnMut(RxStep) -> io::Result<usize>,
) -> io::Result<Option<u64>> {
    if !udp_ready && !xsk_ready {
        return Ok(None);
    }
    let mut packets: u64 = 0;
    let mut xsk_open = xsk_ready;
    let mut kernel_open = udp_ready;
    for _ in 0..max_batches {
        if !xsk_open && !kernel_open {
            break;
        }
        if xsk_open {
            let n = rx(RxStep::Xsk)?;
            xsk_open = n > 0;
            if n > 0 {
                packets = packets.wrapping_add(n as u64);
                rx(RxStep::Handle(n))?;
            }
        }
        if kernel_open {
            match rx(RxStep::Kernel) {
                Ok(0) => kernel_open = false,
                Ok(n) => {
                    packets = packets.wrapping_add(n as u64);
                    rx(RxStep::Handle(n))?;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => kernel_open = false,
                // Retried next round.
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }
    Ok(Some(packets))
}

/// Copy the AF_XDP counters into `yipctl xdp status`'s state.
fn publish_xdp_state(
    state: &mut crate::control::XdpState,
    summary: &XdpSummary,
    counters: &XdpCounters,
) {
    let k = counters.kernel_totals();
    state.configured_mode = summary.configured_mode;
    state.interface = Some(summary.ifname.clone());
    state.bound_mode = summary.bound_text();
    state.attached_mode = summary.attached_mode.to_string();
    state.zero_copy_supported = summary.bound_mode == XskBindMode::ZeroCopy;
    state.zero_copy_refused = summary.zero_copy_note();
    state.queues_count = summary.queues as usize;
    state.umem_slabs = summary.queues as usize;
    state.umem_chunk_size = summary.chunk_size;
    state.umem_total_chunks = summary.chunks_per_queue * summary.queues as usize;
    state.umem_free_chunks = counters
        .free_chunks_total()
        .map(|f| usize::try_from(f).unwrap_or(usize::MAX));
    state.prog_id = summary.prog_id;
    // The program was detached from outside, or the interface is gone
    // (checked once a second, #564): it is not attached, whatever the
    // summary says.
    state.inactive_reason = None;
    if counters.program_state() == yip_io::af_xdp::PROGRAM_GONE {
        // Nothing redirects to the sockets, if they are still bound at all
        // (the interface may be gone): zero-copy is not in use either, and
        // no reason for that is given beside this one.
        state.attached_mode = "none".to_string();
        state.prog_id = None;
        state.zero_copy_supported = false;
        state.zero_copy_refused = None;
        state.inactive_reason = Some(PROGRAM_GONE_REASON.to_string());
    }
    // No driver offloads this program (see `xdp_switch::offload_refusal`).
    state.hardware_offload_queues.clear();
    state.fill_ring_drops = k.rx_fill_ring_empty_descs;
    state.rx_ring_drops = k.rx_ring_full + k.rx_dropped;
    // Only what the kernel dropped: a datagram that found the TX ring full
    // went to the kernel socket instead (`tx_kernel_fallbacks`). The kernel
    // never completes an invalid TX descriptor, so each of these also took
    // a UMEM chunk out of the TX pool for good: the pool has shrunk by this
    // many (a ring bug if it is ever non-zero; yipd only writes descriptors
    // inside its UMEM).
    state.tx_ring_drops = k.tx_invalid_descs;
    // The kernel keeps no completion-ring counter, and the ring cannot
    // overflow: it is as large as the TX chunk pool.
    state.completion_ring_drops = 0;
    state.path.rx_invalid_descs = k.rx_invalid_descs;
    state.path.tx_ring_empty_descs = k.tx_ring_empty_descs;
    state.path.rx_malformed = counters.rx_malformed.load(Ordering::Relaxed);
    state.path.rx_not_local = counters.rx_not_local.load(Ordering::Relaxed);
    state.path.tx_kernel_fallbacks = counters.tx_kernel.load(Ordering::Relaxed);
    state.path.tx_ring_full = counters.tx_ring_full.load(Ordering::Relaxed);
    state.path.tx_build_errors = counters.tx_build_errors.load(Ordering::Relaxed);
    state.path.tx_stalled = counters.tx_stalled.load(Ordering::Relaxed);
    state.path.tx_errors = counters.tx_errors.load(Ordering::Relaxed);
    state.path.rx_multi_buffer = counters.rx_multi_buffer.load(Ordering::Relaxed);
    state.path.tx_multi_buffer = counters.tx_multi_buffer.load(Ordering::Relaxed);
    state.path.rx_martian = counters.rx_martian.load(Ordering::Relaxed);
    state.path.rx_bad_checksum = counters.rx_bad_checksum.load(Ordering::Relaxed);
    state.rx_packets = counters.rx_packets.load(Ordering::Relaxed);
    state.tx_packets = counters.tx_packets.load(Ordering::Relaxed);
    state.rx_bytes = counters.rx_bytes.load(Ordering::Relaxed);
    state.tx_bytes = counters.tx_bytes.load(Ordering::Relaxed);
}

/// Why status shows nothing attached once the program was found gone.
const PROGRAM_GONE_REASON: &str =
    "yipd's XDP program was detached from outside, or the interface is gone";
/// Why status shows nothing attached while a mode change runs.
const SWITCHING_REASON: &str = "a mode change (yipctl xdp set) is in progress";

/// `yipctl xdp status` with no AF_XDP path on `ifname` (a mode change in
/// progress, or one that failed both ways, #564): nothing attached for
/// `reason`, the kernel socket in use. The traffic counters keep what they
/// had.
fn publish_xdp_off(
    state: &mut crate::control::XdpState,
    ifname: &str,
    mode: crate::control::XdpMode,
    reason: &str,
) {
    let d = crate::control::XdpState::default();
    state.inactive_reason = Some(reason.to_string());
    state.interface = Some(ifname.to_string());
    state.configured_mode = mode;
    state.bound_mode = d.bound_mode;
    state.attached_mode = d.attached_mode;
    state.zero_copy_supported = false;
    // No sockets bound: no reason zero-copy is not in use on them.
    state.zero_copy_refused = None;
    state.prog_id = None;
    state.hardware_offload_queues.clear();
    state.umem_slabs = 0;
    state.umem_total_chunks = 0;
    state.umem_free_chunks = None;
}

/// One line of AF_XDP counters (`YIP_XDP_DEBUG=1` prints it every 10 s).
fn xdp_counters_note(c: &XdpCounters) -> String {
    let k = c.kernel_totals();
    format!(
        "yipd: driver=xdp: AF_XDP rx {} tx {} datagrams (multi-buffer rx {} tx {}); \
         kernel socket rx {} tx {} \
         (of which tx ring full {}, frame build failed {}, ring stalled {}); rx malformed {} \
         not local {} \
         martian {} bad checksum {}; \
         send errors {}; kernel: rx dropped {} rx_ring_full {} fill_empty {} \
         invalid rx {} tx {} (TX chunks lost) tx_ring_empty {}",
        c.rx_packets.load(Ordering::Relaxed),
        c.tx_packets.load(Ordering::Relaxed),
        c.rx_multi_buffer.load(Ordering::Relaxed),
        c.tx_multi_buffer.load(Ordering::Relaxed),
        c.rx_kernel.load(Ordering::Relaxed),
        c.tx_kernel.load(Ordering::Relaxed),
        c.tx_ring_full.load(Ordering::Relaxed),
        c.tx_build_errors.load(Ordering::Relaxed),
        c.tx_stalled.load(Ordering::Relaxed),
        c.rx_malformed.load(Ordering::Relaxed),
        c.rx_not_local.load(Ordering::Relaxed),
        c.rx_martian.load(Ordering::Relaxed),
        c.rx_bad_checksum.load(Ordering::Relaxed),
        c.tx_errors.load(Ordering::Relaxed),
        k.rx_dropped,
        k.rx_ring_full,
        k.rx_fill_ring_empty_descs,
        k.rx_invalid_descs,
        k.tx_invalid_descs,
        k.tx_ring_empty_descs,
    )
}

/// What an opened AF_XDP data path reports for [`XdpSummary`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct XdpOpened {
    bound_mode: XskBindMode,
    zero_copy_queues: Vec<u32>,
    attached_mode: &'static str,
    tx_budget: u32,
    queues: u32,
    shard_queues: Vec<Vec<u32>>,
    multi_buffer: bool,
    need_wakeup: bool,
    frags_program: bool,
    frags_refused: Option<String>,
    native_refused: Option<String>,
    zero_copy_refused: Option<String>,
    prog_id: Option<u32>,
}

impl XdpOpened {
    /// What `dp` came up with.
    fn of(dp: &XdpDataPath) -> Self {
        Self {
            prog_id: dp.filter.prog_id(),
            bound_mode: dp.bound_mode,
            zero_copy_queues: dp.zero_copy_queues.clone(),
            attached_mode: yip_io::bpf::xdp_mode_name(dp.filter.attached_flags()),
            tx_budget: dp.tx_budget,
            queues: dp.queues,
            shard_queues: dp.paths.iter().map(XdpPath::queue_ids).collect(),
            multi_buffer: dp.multi_buffer,
            need_wakeup: dp.need_wakeup,
            frags_program: dp.filter.frags(),
            frags_refused: dp.filter.frags_refused().map(str::to_string),
            native_refused: dp.filter.native_refused().map(str::to_string),
            zero_copy_refused: dp.zero_copy_refused.clone(),
        }
    }
}

/// The AF_XDP queue sizes: the defaults, with the chunk size from
/// `YIP_XDP_CHUNK_SIZE` (`env`) when it is 2048 or 4096. 2048-byte chunks
/// halve the UMEM (8 MiB per RX queue instead of 16); a frame longer than
/// one then spans two descriptors on a multi-buffer socket (#542), and goes
/// on the kernel socket on one without. Anything else is ignored, with a
/// warning to print.
fn xdp_queue_config(env: Option<&str>) -> (XskQueueConfig, Option<String>) {
    let mut cfg = XskQueueConfig::default();
    let warn = match env.map(str::trim) {
        None | Some("") => None,
        Some(v) => match v.parse::<usize>() {
            Ok(n @ (2048 | 4096)) => {
                cfg.chunk_size = n;
                None
            }
            _ => Some(format!(
                "yipd: warning: YIP_XDP_CHUNK_SIZE={v} ignored (2048 or 4096); using {}",
                cfg.chunk_size
            )),
        },
    };
    (cfg, warn)
}

/// The mode the AF_XDP sockets bind for: `xdp_mode` (`mode`), unless
/// `YIP_XDP_BIND=copy` (`env`) asks for a copy bind whatever the attach
/// mode, as on a driver without zero-copy (to compare the two on one NIC;
/// #540). `generic` binds copy only, every other mode tries zero-copy
/// first. Anything else in `env` is ignored, with a warning to print.
fn xdp_bind_mode<'a>(
    mode: Option<&'a str>,
    env: Option<&str>,
) -> (Option<&'a str>, Option<String>) {
    match env.map(str::trim) {
        None | Some("") => (mode, None),
        Some(v) if v.eq_ignore_ascii_case("copy") => (Some("generic"), None),
        Some(v) => (
            mode,
            Some(format!(
                "yipd: warning: YIP_XDP_BIND={v} ignored (only copy is known)"
            )),
        ),
    }
}

/// UMEM chunks each AF_XDP socket gets: one fill ring's worth for receive
/// and one TX ring's worth for send.
fn chunks_per_queue(cfg: &XskQueueConfig) -> usize {
    cfg.ring_size as usize * 2
}

/// The interface `driver=xdp` runs on: `xdp_ifname=`, else
/// `YIP_XDP_IFNAME`, else the default route's.
fn xdp_ifname(config: &Config) -> Option<String> {
    config
        .xdp_ifname
        .clone()
        .or_else(|| std::env::var("YIP_XDP_IFNAME").ok())
        .or_else(yip_io::find_default_gateway_interface)
}

/// What [`open_xdp`] opens with: the interface, `xdp_mode` (as configured,
/// or as asked for by `yipctl xdp set`), its `XDP_FLAGS_*`, the queue sizes.
type XdpOpen<'a, D> =
    dyn FnMut(&str, Option<&str>, u32, XskQueueConfig) -> io::Result<(D, XdpOpened)> + 'a;

/// Open the AF_XDP data path on `ifname` in `mode` with `open`
/// ([`open_xdp_data_path_counting`] in the daemon), with the chunk size and
/// bind mode the environment asks for. `xdp_mode=offload` is refused (see
/// [`crate::xdp_switch::offload_refusal`]).
fn open_xdp<D>(
    ifname: &str,
    mode: Option<&str>,
    open: &mut XdpOpen<'_, D>,
) -> io::Result<(D, XdpSummary)> {
    let configured_mode = mode
        .and_then(|m| m.parse::<crate::control::XdpMode>().ok())
        .unwrap_or(crate::control::XdpMode::Auto);
    if configured_mode == crate::control::XdpMode::Offload {
        let driver = yip_io::af_xdp::nexthop::driver_name(ifname);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            crate::xdp_switch::offload_refusal(ifname, driver.as_deref()),
        ));
    }
    let flags = configured_mode.to_flags();
    let (cfg, warn) = xdp_queue_config(std::env::var("YIP_XDP_CHUNK_SIZE").ok().as_deref());
    if let Some(w) = warn {
        eprintln!("{w}");
    }
    let (bind_mode, warn) = xdp_bind_mode(mode, std::env::var("YIP_XDP_BIND").ok().as_deref());
    if let Some(w) = warn {
        eprintln!("{w}");
    }
    let (dp, opened) = open(ifname, bind_mode, flags, cfg)?;
    let summary = XdpSummary {
        ifname: ifname.to_string(),
        configured_mode,
        bound_mode: opened.bound_mode,
        zero_copy_queues: opened.zero_copy_queues,
        attached_mode: opened.attached_mode,
        tx_budget: opened.tx_budget,
        queues: opened.queues,
        shard_queues: opened.shard_queues,
        chunk_size: cfg.chunk_size,
        chunks_per_queue: chunks_per_queue(&cfg),
        multi_buffer: opened.multi_buffer,
        need_wakeup: opened.need_wakeup,
        frags_program: opened.frags_program,
        frags_refused: opened.frags_refused,
        native_refused: opened.native_refused,
        zero_copy_refused: opened.zero_copy_refused,
        prog_id: opened.prog_id,
    };
    Ok((dp, summary))
}

/// Bring up the AF_XDP data path for `driver=xdp`, or say why not. `open`
/// opens it ([`open_xdp_data_path_counting`] in the daemon) on an interface,
/// with the configured `xdp_mode`, its `XDP_FLAGS_*` and the queue sizes.
fn setup_xdp<D>(
    config: &Config,
    mut open: impl FnMut(&str, Option<&str>, u32, XskQueueConfig) -> io::Result<(D, XdpOpened)>,
) -> Result<(D, XdpSummary), String> {
    let mode = config.xdp_mode.as_deref();
    let Some(ifname) = xdp_ifname(config) else {
        eprintln!("{}", xdp_startup_note(None, mode, None));
        return Err(NO_XDP_IFNAME.to_string());
    };
    match open_xdp(&ifname, mode, &mut open) {
        Ok((dp, summary)) => {
            eprintln!(
                "{}",
                xdp_startup_note(Some(&ifname), mode, Some(Ok(&summary)))
            );
            Ok((dp, summary))
        }
        Err(e) => {
            eprintln!("{}", xdp_startup_note(Some(&ifname), mode, Some(Err(&e))));
            // Why nothing is attached, for `yipctl xdp status` (#564).
            Err(format!("AF_XDP setup on {ifname} failed at startup: {e}"))
        }
    }
}

/// Why AF_XDP is not in use when no interface is set or found.
const NO_XDP_IFNAME: &str = "no xdp_ifname set and no default-route interface found";

use crate::config::Config;

/// How often `run` looks for the stop while an XDP program is attached.
const XDP_STOP_POLL: std::time::Duration = std::time::Duration::from_millis(100);

/// Receive batches a worker handles before its TUN queue gets its turn: as many
/// datagrams as the poll driver handles.
const MAX_UDP_BATCHES: usize = yip_io::poll::MAX_UDP_BATCHES_PER_WAKE * yip_io::MAX_DATAGRAM_BATCH
    / yip_io::batch::BATCH_SIZE_64;

/// The core worker shard `shard_id` is pinned to: counted from `offset`, and
/// wrapped to the machine's `cores` rather than asking for one that does not
/// exist.
fn shard_core(offset: usize, shard_id: usize, cores: usize) -> usize {
    offset.saturating_add(shard_id) % cores.max(1)
}

fn available_cores() -> usize {
    std::thread::available_parallelism().map_or(1, std::num::NonZero::get)
}

/// Mesh IPv4s with their directory owner (`None`: contested), sorted;
/// shared, as [`ShardMsg::CtrlYieldV4`] carries it to every worker.
pub type V4Owners = std::sync::Arc<Vec<(std::net::Ipv4Addr, Option<[u8; 32]>)>>;

/// Message passed across worker shards via lock-free SPSC ring buffers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShardMsg {
    /// Inner TUN/TAP packet to be processed or routed.
    Packet(Vec<u8>),
    /// Session epoch replication message broadcast from Shard 0 to worker shards.
    /// Boxed, so a queue slot it passed through holds only a stale pointer.
    SessionEpoch(Box<SessionEpochMsg>),
    /// Peer datagram (handshake, gossip, encrypted control) received on non-0 worker forwarded to Shard 0.
    PeerDatagram(Vec<u8>, std::net::SocketAddr),
    /// Handshake/control datagram received on non-0 worker forwarded to Shard 0.
    HandshakeForward(Vec<u8>, std::net::SocketAddr),
    /// Control packet opened by another shard, for this one to act on as well.
    SharedControl(SharedControlMsg),
    /// Path RTT and loss hint measured by another shard on this epoch (#625),
    /// so idle shards start new flows with accurate proactive protection and
    /// retry timing.
    PathHint(PathHintMsg),
    /// Another shard saw the peer use a rekey's new epoch: switch to it.
    EpochConfirmed {
        peer_pk: [u8; 32],
        conn_tag: u64,
        /// The packet that confirmed it came directly, not over the relay.
        direct: bool,
    },
    /// Another shard found the step clock of epoch `conn_tag` out of line
    /// with the peer's, or its data unanswered (#618): shard 0 rekeys.
    ForceRekey { peer_pk: [u8; 32], conn_tag: u64 },
    /// A worker got the peer's data from `addr`, which is not where its
    /// traffic goes: shard 0 may ask whether the peer is there.
    DataFrom {
        peer_pk: [u8; 32],
        addr: std::net::SocketAddr,
    },
    /// Shard 0 moved the peer's traffic to `addr`, which it answered from.
    PeerRoamed {
        peer_pk: [u8; 32],
        addr: std::net::SocketAddr,
    },
    /// Peer removal broadcast from Shard 0 to worker shards.
    PeerRemoval([u8; 32]),
    /// Peer removal broadcast alias.
    RemovePeer([u8; 32]),
    /// Peer session teardown (e.g. cert expiry/revocation) broadcast from Shard 0 to worker shards.
    SessionDropped([u8; 32]),
    /// Dynamic config reload broadcast from Shard 0 to worker shards: the
    /// config as shard 0 read and checked it.
    ConfigReload(std::sync::Arc<ShardReload>),
    /// Dynamic config reload broadcast alias.
    ReloadConfig(std::sync::Arc<ShardReload>),
    /// `yip-ctrl` netmap delta broadcast from Shard 0 to worker shards (#370).
    NetmapDelta(Box<ShardDelta>),
    /// Shard 0 picked the relay at `addr` for the relayed peer `peer_pk`
    /// (#386): worker shards send its relayed egress there.
    RelayVia {
        peer_pk: [u8; 32],
        addr: std::net::SocketAddr,
    },
    /// Shard 0's relay list changed (#386, the controller's list): worker
    /// shards forward datagrams from these addresses to shard 0 and send
    /// relayed egress to them. Sent before any `RelayVia` that names one.
    RelayAddrs(Vec<std::net::SocketAddr>),
    /// The primary relay's other addresses, which answer NAT probes (#568):
    /// worker shards forward datagrams from them to shard 0.
    NatProbeAddrs(Vec<std::net::SocketAddr>),
    /// Shard 0 changed a peer's cert routes after the directory moved a
    /// mesh IPv4's owner: worker shards, which hold no directory, take the
    /// new set as is (a superseded or expired holder's `/32` withdrawn).
    CertRoutesV4 {
        peer_pk: [u8; 32],
        routes: Vec<(std::net::Ipv4Addr, u8)>,
        /// The check took a mesh IPv4 from them: IPv4 routing is in use
        /// for this peer even if no route is left.
        withheld: bool,
    },
    /// Shard 0 changed which of a controller peer's IPv4 routes it may use
    /// (the directory moved a mesh IPv4's owner): workers take the set as
    /// is, in place of the one that came with the peer's last delta.
    CtrlRoutesV4 {
        peer_pk: [u8; 32],
        routes: Vec<(std::net::Ipv4Addr, u8)>,
    },
    /// Shard 0's mesh IPv4 owners (`None`: contested), which a controller
    /// route yields to. The whole set, shared, sent when it changes. It
    /// depends on no route message, but they depend on it: a newer
    /// non-empty set takes the place of one still owed, an empty one goes
    /// last.
    CtrlYieldV4(V4Owners),
    /// Shard 0 handed a controller peer back (the controller released it,
    /// the operator added it, a reload lists it, or it became a root):
    /// worker shards drop its controller state too, keep the peer, and
    /// point it at `endpoint` (the root set's) if given. A full worker
    /// queue owes it in order with the rest ([`share_with_shards`]), so it
    /// never lands after a later delta.
    CtrlPeerReleased {
        peer_pk: [u8; 32],
        endpoint: Option<std::net::SocketAddr>,
        /// The alias and PQ key shard 0 left it with (its own from before
        /// the controller, or the operator's): workers take them as they
        /// are, whatever they had.
        alias: Option<String>,
        pq_public_key: Option<Vec<u8>>,
    },
    /// Shard 0's traffic defence (`yipctl daita set`, a reload) for every
    /// worker shard to apply (#559).
    TrafficDefense(Box<crate::config::TrafficDefenseConfig>),
    /// Shard 0's FEC settings (`yipctl fec set`, a reload) (#559).
    FecConfig(crate::control::FecConfig),
    /// Shard 0's split-tunnel rules (`yipctl split set`), already checked
    /// (#559).
    SplitTunnel(crate::control::SplitTunnelConfig),
}

/// Apply a settings message from shard 0 on a worker shard (#559),
/// without queueing it again. Returns whether `msg` was one.
pub(crate) fn apply_shard_config(
    manager: &mut crate::peer_manager::PeerManager,
    msg: &ShardMsg,
) -> bool {
    match msg {
        ShardMsg::TrafficDefense(cfg) => manager.apply_traffic_defense((**cfg).clone()),
        ShardMsg::FecConfig(cfg) => manager.apply_fec_config(*cfg),
        ShardMsg::SplitTunnel(cfg) => manager.apply_split_tunnel(cfg.clone()),
        _ => return false,
    }
    true
}

/// Set by shard 0 while a worker is too far behind on peer-table messages
/// to pass traffic ([`share_with_shards`]); one per worker.
pub type TrafficHold = std::sync::Arc<std::sync::atomic::AtomicBool>;

/// A controller delta as shard 0 vetted and applied it, for the workers
/// ([`ShardMsg::NetmapDelta`]): only its upserts, each with the IPv4
/// routes the directory lets that peer use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShardDelta {
    pub delta: yip_proto::ctrl::NetmapDelta,
    pub checked_v4: Vec<CheckedV4>,
    /// Shard 0 has a verified map for this delta. Workers that have not yet
    /// been told the policy open on it. `delta.ingress == None` then means
    /// the map names no grants, not "leave the previous list alone".
    pub policy_known: bool,
}

/// A controller peer and the IPv4 routes shard 0's check lets it use.
pub type CheckedV4 = ([u8; 32], Vec<(std::net::Ipv4Addr, u8)>);

/// A config reload shard 0 read and checked, for the workers to apply as
/// is ([`ShardMsg::ConfigReload`]).
pub struct ShardReload {
    pub path: std::path::PathBuf,
    pub config: crate::config::Config,
}

/// The path only: the config holds the node's private key.
impl std::fmt::Debug for ShardReload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShardReload")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

/// Two reloads are the same only if they are the same one.
impl PartialEq for ShardReload {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self, other)
    }
}
impl Eq for ShardReload {}

/// Established session epoch parameters replicated across worker shards.
/// Its keys are wiped when it is dropped.
#[derive(Clone)]
pub struct SessionEpochMsg {
    pub peer_pk: [u8; 32],
    pub send_key: [u8; 32],
    pub recv_key: [u8; 32],
    pub auth_key: [u8; 16],
    pub hp_key: [u8; 16],
    pub endpoint: Option<std::net::SocketAddr>,
    /// The endpoint a handshake or the configuration last set: differs from
    /// `endpoint` after a roam.
    pub confirmed_endpoint: Option<std::net::SocketAddr>,
    /// Whether the peer is known to have this epoch. If not, it is only used for
    /// receiving until the peer is seen to use it.
    pub confirmed: bool,
    /// Replay window of the epoch, shared by all shards.
    pub replay: yip_crypto::SharedReplay,
    /// Whether this peer is currently routed through the rendezvous relay.
    pub relay: bool,
    /// Verified IPv4 routes from the peer's mesh certificate (`node_ipv4` +
    /// `advertised_routes_v4`), replicated from Shard 0 so worker shards can
    /// route outbound IPv4 packets and pass `verify_ingress_ipv4` RPF checks.
    pub cert_routes_v4: Vec<(std::net::Ipv4Addr, u8)>,
    /// Shard 0's ownership check took a mesh IPv4 from `cert_routes_v4`:
    /// IPv4 routing is in use for this peer even if none are left.
    pub cert_routes_v4_withheld: bool,
}

impl Drop for SessionEpochMsg {
    fn drop(&mut self) {
        self.send_key.zeroize();
        self.recv_key.zeroize();
        self.auth_key.zeroize();
        self.hp_key.zeroize();
    }
}

/// Without the keys.
impl std::fmt::Debug for SessionEpochMsg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionEpochMsg")
            .field("peer_pk", &self.peer_pk)
            .field("endpoint", &self.endpoint)
            .field("confirmed", &self.confirmed)
            .field("relay", &self.relay)
            .finish_non_exhaustive()
    }
}

impl PartialEq for SessionEpochMsg {
    fn eq(&self, other: &Self) -> bool {
        self.peer_pk == other.peer_pk
            && self.send_key == other.send_key
            && self.recv_key == other.recv_key
            && self.auth_key == other.auth_key
            && self.hp_key == other.hp_key
            && self.endpoint == other.endpoint
            && self.confirmed_endpoint == other.confirmed_endpoint
            && self.confirmed == other.confirmed
            && self.relay == other.relay
            && self.cert_routes_v4 == other.cert_routes_v4
            && self.cert_routes_v4_withheld == other.cert_routes_v4_withheld
            && self.replay.same_window(&other.replay)
    }
}

impl Eq for SessionEpochMsg {}

/// A control packet opened by one shard and handed to the others decrypted: each
/// acts on it, but opening it again would be a replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedControlMsg {
    pub peer_pk: [u8; 32],
    pub conn_tag: u64,
    pub counter: u64,
    pub payload: Vec<u8>,
    pub src: std::net::SocketAddr,
}

/// Path RTT and loss observations measured by one shard and shared with the
/// other shards on the same peer epoch (#625).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathHintMsg {
    pub peer_pk: [u8; 32],
    pub conn_tag: u64,
    pub hint: crate::dataplane::PathHint,
}

/// Backwards-compatible alias for cross-shard packet messages.
pub type OutboundPacket = ShardMsg;

/// Global atomic counter for cross-shard SPSC ring drops on queue overflow.
pub static SPSC_QUEUE_DROPS: AtomicU64 = AtomicU64::new(0);

#[inline]
pub(crate) fn push_spsc<const CAP: usize>(
    tx: &yip_io::spsc::SpscProducer<OutboundPacket, CAP>,
    msg: OutboundPacket,
) -> bool {
    match tx.push(msg) {
        Ok(()) => true,
        Err(_) => {
            SPSC_QUEUE_DROPS.fetch_add(1, Ordering::Relaxed);
            false
        }
    }
}

/// Forward a datagram a worker shard does not handle to shard 0, and wake
/// shard 0 for it unless it came from a relay: relayed bulk data takes this
/// path too and must not wake shard 0 per packet (#558). Whether it was
/// queued.
fn forward_to_shard0<const CAP: usize>(
    tx: &yip_io::spsc::SpscProducer<OutboundPacket, CAP>,
    msg: OutboundPacket,
    from_relay: bool,
    wake: &yip_io::epoll::EventWake,
) -> bool {
    let pushed = push_spsc(tx, msg);
    if pushed && !from_relay {
        wake.wake();
    }
    pushed
}

/// On shard 0, consume a worker's wake (its fd reported ready as `other`)
/// before the inboxes are read, so nothing it forwarded is missed and the
/// next wake writes again.
fn take_shard0_wake(shard_id: usize, other_ready: bool, wake: &yip_io::epoll::EventWake) {
    if shard_id == 0 && other_ready {
        wake.drain();
    }
}

/// Coalesced timer for 20 Hz cadence ticks under multi-core packet traffic.
#[derive(Debug, Clone)]
pub struct CoalescedTimer {
    interval: std::time::Duration,
    packet_batch_mask: u64,
    last_tick: std::time::Instant,
    packet_count: u64,
    last_check_packets: u64,
}

impl CoalescedTimer {
    pub const DEFAULT_INTERVAL: std::time::Duration = std::time::Duration::from_millis(50);
    pub const DEFAULT_BATCH_MASK: u64 = 2047; // 2048 packets

    pub fn new() -> Self {
        Self::with_interval_and_mask(Self::DEFAULT_INTERVAL, Self::DEFAULT_BATCH_MASK)
    }

    pub fn with_interval_and_mask(interval: std::time::Duration, packet_batch_mask: u64) -> Self {
        Self {
            interval,
            packet_batch_mask,
            last_tick: std::time::Instant::now(),
            packet_count: 0,
            last_check_packets: 0,
        }
    }

    /// Record `n` processed packets.
    #[inline]
    pub fn on_packets(&mut self, n: u64) {
        self.packet_count = self.packet_count.wrapping_add(n);
    }

    /// Current cumulative packet count.
    #[inline]
    pub fn packet_count(&self) -> u64 {
        self.packet_count
    }

    /// Batch mask for traffic accounting.
    #[inline]
    pub fn packet_batch_mask(&self) -> u64 {
        self.packet_batch_mask
    }

    /// Check whether a clock query (`Instant::now()`) should be performed.
    ///
    /// Throttles clock queries to eliminate per-batch vDSO invocations under high packet rates:
    /// returns `true` when idle (`packets_this_iter == 0`), OR when packet count has advanced
    /// past the batch mask threshold (e.g. `accumulated_packets >= 2048` or `total_packets & 2047 == 0`).
    #[inline]
    pub fn should_check_time(&self, packets_this_iter: u64) -> bool {
        packets_this_iter == 0
            || (self.packet_count & self.packet_batch_mask == 0)
            || self.packet_count.wrapping_sub(self.last_check_packets) > self.packet_batch_mask
    }

    /// Check whether a timer tick should fire given the current time and packets processed
    /// in this loop iteration. Updates the last check packet count.
    pub fn should_tick(&mut self, now: std::time::Instant, _packets_this_iter: u64) -> bool {
        self.last_check_packets = self.packet_count;
        if now.duration_since(self.last_tick) >= self.interval {
            self.last_tick = now;
            true
        } else {
            false
        }
    }
}

impl Default for CoalescedTimer {
    fn default() -> Self {
        Self::new()
    }
}

/// Dynamic auto-tuned busy-polling engine tracking inter-arrival jitter (Regime E).
///
/// Under active traffic bursts, busy-polls descriptor and socket queues with zero
/// syscalls / zero sleep-wakeup overhead. The spin duration is dynamically scaled
/// between `min_spin` (default 10 µs) and `max_spin` (default 200 µs) using an EWMA
/// of packet inter-arrival intervals and observed jitter, gracefully yielding to
/// `epoll_wait(10)` when traffic subsides.
#[derive(Debug, Clone)]
pub struct AutoTunedPoller {
    min_spin: std::time::Duration,
    max_spin: std::time::Duration,
    ewma_us: f64,
    jitter_us: f64,
    current_window: std::time::Duration,
    last_active: std::time::Instant,
    last_burst: Option<std::time::Instant>,
}

impl AutoTunedPoller {
    /// Default minimum spin duration in microseconds.
    pub const DEFAULT_MIN_US: u64 = 10;
    /// Default maximum spin duration in microseconds.
    pub const DEFAULT_MAX_US: u64 = 200;
    /// Default initial spin duration in microseconds.
    pub const DEFAULT_INITIAL_US: u64 = 50;
    /// Maximum inter-arrival interval (in microseconds) considered for burst tracking.
    /// Arrivals spaced further than 2 ms represent idle intervals and are excluded from EWMA updates.
    pub const MAX_BURST_INTERVAL_US: f64 = 2000.0;

    /// Create a new `AutoTunedPoller` with specified minimum and maximum spin bounds in microseconds.
    pub fn new(min_spin_us: u64, max_spin_us: u64) -> Self {
        let max_spin_us = max_spin_us.max(min_spin_us);
        let initial_us = Self::DEFAULT_INITIAL_US.clamp(min_spin_us, max_spin_us);
        Self {
            min_spin: std::time::Duration::from_micros(min_spin_us),
            max_spin: std::time::Duration::from_micros(max_spin_us),
            ewma_us: initial_us as f64,
            jitter_us: 0.0,
            current_window: std::time::Duration::from_micros(initial_us),
            last_active: std::time::Instant::now()
                .checked_sub(std::time::Duration::from_secs(1))
                .unwrap_or_else(std::time::Instant::now),
            last_burst: None,
        }
    }

    /// Return the currently adapted spin window in microseconds.
    #[inline]
    pub fn current_spin_window_us(&self) -> u64 {
        self.current_window.as_micros() as u64
    }

    /// Record a packet burst of `packet_count` packets at `now`, updating inter-arrival EWMA and jitter.
    pub fn record_packet_burst(&mut self, now: std::time::Instant, packet_count: u64) {
        if packet_count == 0 {
            return;
        }
        if let Some(last_burst) = self.last_burst {
            let dt_us = now.saturating_duration_since(last_burst).as_micros() as f64;
            if dt_us <= Self::MAX_BURST_INTERVAL_US {
                self.ewma_us = 0.875 * self.ewma_us + 0.125 * dt_us;
                self.jitter_us = 0.75 * self.jitter_us + 0.25 * (dt_us - self.ewma_us).abs();
                let min_us = self.min_spin.as_micros() as f64;
                let max_us = self.max_spin.as_micros() as f64;
                let target = (self.ewma_us + 2.0 * self.jitter_us).clamp(min_us, max_us);
                self.current_window = std::time::Duration::from_micros(target as u64);
            }
        }
        self.last_burst = Some(now);
        self.last_active = now;
    }

    /// Check whether the worker should busy-poll (spin loop with non-blocking wait(0)).
    #[inline]
    pub fn should_busy_poll(&self, now: std::time::Instant) -> bool {
        now.saturating_duration_since(self.last_active) < self.current_window
    }

    /// Record that packets were processed at `now`, resetting the busy-polling window.
    #[inline]
    pub fn record_active(&mut self, now: std::time::Instant) {
        self.record_packet_burst(now, 1);
    }
}

/// Adaptive busy-polling engine for sub-microsecond latency.
///
/// Backwards-compatible wrapper around [`AutoTunedPoller`] with a fixed busy-polling window.
#[derive(Debug, Clone)]
pub struct AdaptivePoller {
    inner: AutoTunedPoller,
}

impl AdaptivePoller {
    /// Create a new `AdaptivePoller` with a busy-poll duration of `busy_poll_us` microseconds.
    ///
    /// Initializes `last_active` 1 second in the past so the poller does not busy-poll
    /// on initial startup before any packets arrive.
    pub fn new(busy_poll_us: u64) -> Self {
        let mut poller = AutoTunedPoller::new(busy_poll_us, busy_poll_us);
        poller.current_window = std::time::Duration::from_micros(busy_poll_us);
        poller.ewma_us = busy_poll_us as f64;
        Self { inner: poller }
    }

    /// Check whether the worker should busy-poll (spin loop with non-blocking wait(0)).
    #[inline]
    pub fn should_busy_poll(&self, now: std::time::Instant) -> bool {
        self.inner.should_busy_poll(now)
    }

    /// Record that packets were processed at `now`, resetting the busy-polling window.
    #[inline]
    pub fn record_active(&mut self, now: std::time::Instant) {
        self.inner.record_active(now);
    }

    /// Record a packet burst of `packet_count` packets at `now`.
    #[inline]
    pub fn record_packet_burst(&mut self, now: std::time::Instant, packet_count: u64) {
        self.inner.record_packet_burst(now, packet_count);
    }
}

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

/// Signal all worker shard loops to stop gracefully.
pub fn request_shutdown() {
    SHUTDOWN.store(true, Ordering::Relaxed);
}

fn stopping() -> bool {
    SHUTDOWN.load(Ordering::Relaxed) || yip_io::signal::stop_requested()
}

/// Reset the shutdown state (for test cleanup).
pub fn reset_shutdown() {
    SHUTDOWN.store(false, Ordering::Relaxed);
}

#[inline]
/// Send what `manager` has for the other shards to each of them.
///
/// A `RelayVia` that a full worker queue drops is handed back to
/// `manager`
/// ([`PeerManager::relay_via_lost`](crate::peer_manager::PeerManager::relay_via_lost)),
/// so it is announced again instead of leaving that worker sending to the
/// old relay.
///
/// The peer-table stream reaches each worker
/// whole, once, and in the order shard 0 queued it: a message a worker's
/// full queue refuses is owed to that worker alone
/// (`PeerManager::worker_backlog`), and what comes after it for that
/// worker waits behind it, sent from the next call on ([`owe`]). Other
/// workers are not held back, and get nothing twice. While a worker is
/// owed messages, a `PeerRoamed` or `CertRoutesV4` replaces any older one
/// for its peer, and datagrams and control frames for it are dropped.
pub(crate) fn share_with_shards<const CAP: usize>(
    manager: &mut crate::peer_manager::PeerManager,
    tx_channels: &[Option<yip_io::spsc::SpscProducer<OutboundPacket, CAP>>],
) {
    if tx_channels.iter().all(Option::is_none) {
        // No workers to give the epochs to (`driver=xdp` runs one shard
        // here).
        drop(manager.drain_new_epochs());
    }
    let mut backlog = std::mem::take(&mut manager.worker_backlog);
    // Indexed like `tx_channels`, which are the same on every call.
    backlog.resize_with(tx_channels.len(), std::collections::VecDeque::new);
    // What each worker is owed goes first, in order.
    for (i, (owed, tx)) in backlog.iter_mut().zip(tx_channels).enumerate() {
        let Some(tx) = tx else { continue };
        while let Some(msg) = owed.pop_front() {
            if let Err(msg) = tx.push(msg) {
                owed.push_front(msg);
                break;
            }
        }
        if owed.is_empty() {
            set_hold(&manager.worker_holds, i, false);
        }
    }
    // Allocates only when a message is dropped.
    let mut lost_relay: Vec<[u8; 32]> = Vec::new();
    let mut stuck: Vec<usize> = Vec::new();
    for msg in manager.drain_shard_msgs() {
        for (i, (owed, tx)) in backlog.iter_mut().zip(tx_channels).enumerate() {
            let Some(tx) = tx else { continue };
            let refused = if owed.is_empty() {
                match tx.push(msg.clone()) {
                    Ok(()) => continue,
                    Err(m) => m,
                }
            } else {
                msg.clone()
            };
            match refused {
                // Sent again later as they stand then, behind whatever the
                // worker is owed.
                ShardMsg::RelayVia { peer_pk, .. } => lost_relay.push(peer_pk),
                // Peer-table state: never dropped, in order (an epoch not
                // before an older removal or teardown of its peer, nor a
                // removal after a reload that adds it back, nor a
                // `RelayVia` before the `RelayAddrs` naming its relay).
                m @ (ShardMsg::SessionEpoch(_)
                | ShardMsg::EpochConfirmed { .. }
                | ShardMsg::PeerRemoval(_)
                | ShardMsg::RemovePeer(_)
                | ShardMsg::SessionDropped(_)
                | ShardMsg::ConfigReload(_)
                | ShardMsg::ReloadConfig(_)
                | ShardMsg::NetmapDelta(_)
                | ShardMsg::RelayAddrs(_)
                | ShardMsg::CtrlRoutesV4 { .. }
                | ShardMsg::CtrlPeerReleased { .. }
                // Settings from shard 0 (#559): in order with the reload
                // that precedes them, never dropped, once per worker.
                | ShardMsg::TrafficDefense(_)
                | ShardMsg::FecConfig(_)
                | ShardMsg::SplitTunnel(_)) => {
                    if owe(owed, m) {
                        stuck.push(i);
                    }
                }
                // Only the newest set of owners counts. Route messages
                // depend on it: a non-empty set takes the place of an older
                // one still owed, so the worker yields no later than it
                // would have; an empty set (no controller route left) goes
                // last, so the yielding ends only after the route messages
                // owed before it.
                m @ ShardMsg::CtrlYieldV4(_) => {
                    let empty = matches!(&m, ShardMsg::CtrlYieldV4(s) if s.is_empty());
                    let older = owed
                        .iter()
                        .position(|o| matches!(o, ShardMsg::CtrlYieldV4(_)));
                    match older {
                        Some(at) if !empty => owed[at] = m,
                        _ => {
                            owed.retain(|o| !matches!(o, ShardMsg::CtrlYieldV4(_)));
                            if owe(owed, m) {
                                stuck.push(i);
                            }
                        }
                    }
                }
                // Only the latest list counts.
                ShardMsg::NatProbeAddrs(addrs) => {
                    owed.retain(|o| !matches!(o, ShardMsg::NatProbeAddrs(_)));
                    if owe(owed, ShardMsg::NatProbeAddrs(addrs)) {
                        stuck.push(i);
                    }
                }
                // Only the latest address, or set of cert routes, counts:
                // it replaces any older one still owed, and goes last.
                m @ (ShardMsg::PeerRoamed { .. } | ShardMsg::CertRoutesV4 { .. }) => {
                    if let Some(key) = latest_key(&m) {
                        owed.retain(|o| latest_key(o) != Some(key));
                    }
                    if owe(owed, m) {
                        stuck.push(i);
                    }
                }
                // Datagrams and control frames: stale by the time the
                // worker catches up.
                ShardMsg::Packet(_)
                | ShardMsg::PeerDatagram(..)
                | ShardMsg::HandshakeForward(..)
                | ShardMsg::SharedControl(_)
                | ShardMsg::PathHint(_)
                // Said again while data keeps coming from there.
                | ShardMsg::DataFrom { .. }
                | ShardMsg::ForceRekey { .. } => {
                    SPSC_QUEUE_DROPS.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }
    manager.worker_backlog = backlog;
    // Once per peer, however many workers lost it.
    lost_relay.sort_unstable();
    lost_relay.dedup();
    for i in stuck {
        set_hold(&manager.worker_holds, i, true);
    }
    for peer_pk in lost_relay {
        manager.relay_via_lost(&peer_pk);
    }
}

/// Shard 0 gets every worker's hold, to set while that worker is too far
/// behind; a worker gets its own, to obey.
pub(crate) fn wire_traffic_holds(
    manager: &mut crate::peer_manager::PeerManager,
    shard_id: usize,
    holds: &[TrafficHold],
) {
    if shard_id == 0 {
        manager.worker_holds = holds.iter().skip(1).map(|h| Some(h.clone())).collect();
        manager.worker_holds.insert(0, None);
    } else {
        manager.set_traffic_hold(holds[shard_id].clone());
    }
}

/// How many messages shard 0 may owe one worker before it compacts them
/// ([`owe`]). A queue holds 8192, and only a worker that stopped draining
/// falls this far behind.
pub(crate) const MAX_WORKER_BACKLOG: usize = 65_536;

/// How many owed messages a worker may have before [`owe`] first compacts
/// them; it compacts again at each power of two. Each owed session epoch
/// pins its replay windows until delivered, so they are compacted long
/// before the hold at [`MAX_WORKER_BACKLOG`].
pub(crate) const COMPACT_FROM: usize = 1024;

/// The peer a per-peer session message is about: what a later teardown or
/// removal of that peer makes redundant.
fn session_peer(msg: &ShardMsg) -> Option<[u8; 32]> {
    match msg {
        ShardMsg::SessionEpoch(e) => Some(e.peer_pk),
        ShardMsg::EpochConfirmed { peer_pk, .. } | ShardMsg::PeerRoamed { peer_pk, .. } => {
            Some(*peer_pk)
        }
        _ => None,
    }
}

/// What a newer message replaces among those owed: a peer's address, or
/// its cert routes (each a full replacement).
fn latest_key(msg: &ShardMsg) -> Option<(bool, [u8; 32])> {
    match msg {
        ShardMsg::PeerRoamed { peer_pk, .. } => Some((false, *peer_pk)),
        ShardMsg::CertRoutesV4 { peer_pk, .. } => Some((true, *peer_pk)),
        _ => None,
    }
}

/// A worker holds at most a peer's previous, current and next epoch: older
/// ones still owed are replaced by the time it installs these, so at the
/// cap only this many of a peer's newest epochs (and confirmations) are
/// kept. One peer, however often it rekeys, then holds a bounded share of
/// the backlog.
const EPOCHS_KEPT_PER_PEER: usize = 3;

/// `(peer, is_epoch)` for a session epoch or an epoch confirmation.
fn epoch_or_confirm(msg: &ShardMsg) -> Option<([u8; 32], bool)> {
    match msg {
        ShardMsg::SessionEpoch(e) => Some((e.peer_pk, true)),
        ShardMsg::EpochConfirmed { peer_pk, .. } => Some((*peer_pk, false)),
        _ => None,
    }
}

fn ends_session(msg: &ShardMsg) -> Option<[u8; 32]> {
    match msg {
        ShardMsg::SessionDropped(pk) | ShardMsg::PeerRemoval(pk) | ShardMsg::RemovePeer(pk) => {
            Some(*pk)
        }
        _ => None,
    }
}

/// Owe `msg` to a worker. From [`COMPACT_FROM`] messages on, at each power
/// of two and each multiple of [`MAX_WORKER_BACKLOG`], the owed messages
/// are compacted: an epoch, confirmation or roam of a peer whose session a
/// later teardown or removal ends is dropped (a dropped epoch's cert routes
/// stay, as a cert routes message, unless a later one replaces them or
/// the peer is removed), as is
/// a teardown with a
/// later teardown or removal of the same peer, and of the rest only a
/// peer's [`EPOCHS_KEPT_PER_PEER`] newest epochs and confirmations stay
/// (a roam is already the latest only). Removals, a peer's last teardown,
/// releases, reloads and controller updates are never dropped, so a worker
/// that catches up is in step however long it took. Returns whether the
/// worker is still owed at least [`MAX_WORKER_BACKLOG`] after compacting:
/// it must then pass no traffic until it has caught up.
pub(crate) fn owe(owed: &mut std::collections::VecDeque<ShardMsg>, msg: ShardMsg) -> bool {
    owed.push_back(msg);
    // From [`COMPACT_FROM`] on, at each power of two and each multiple of
    // the cap, so what owed epochs pin stays small and a worker stuck far
    // behind is not rescanned on every message.
    let n = owed.len();
    if !(n >= COMPACT_FROM && n.is_power_of_two()) && !n.is_multiple_of(MAX_WORKER_BACKLOG) {
        return false;
    }
    let mut ended: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
    // Peers a later message still owed removes.
    let mut removed: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
    // Peers whose cert routes a later message still owed sets.
    let mut routes_later: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
    // Per peer, how many of its newest epochs and confirmations are kept.
    let mut newest: std::collections::HashMap<([u8; 32], bool), usize> =
        std::collections::HashMap::new();
    let mut kept: std::collections::VecDeque<ShardMsg> = std::collections::VecDeque::new();
    for m in owed.drain(..).rev() {
        if let ShardMsg::SessionDropped(pk) = m {
            // A later teardown or removal of the peer covers this one.
            if !ended.insert(pk) {
                continue;
            }
        } else if let Some(pk) = ends_session(&m) {
            ended.insert(pk);
            removed.insert(pk);
        } else if session_peer(&m).is_some_and(|pk| ended.contains(&pk)) {
            // A dropped epoch's cert routes still go, unless a later set
            // replaces them or the peer is removed: the worker must not
            // keep the peer's old ones.
            if let ShardMsg::SessionEpoch(e) = &m {
                if !removed.contains(&e.peer_pk) && routes_later.insert(e.peer_pk) {
                    kept.push_front(ShardMsg::CertRoutesV4 {
                        peer_pk: e.peer_pk,
                        routes: e.cert_routes_v4.clone(),
                        withheld: e.cert_routes_v4_withheld,
                    });
                }
            }
            continue;
        } else if let Some(key) = epoch_or_confirm(&m) {
            let n = newest.entry(key).or_insert(0);
            if *n == EPOCHS_KEPT_PER_PEER {
                continue;
            }
            *n += 1;
        }
        match &m {
            ShardMsg::SessionEpoch(e) => {
                routes_later.insert(e.peer_pk);
            }
            ShardMsg::CertRoutesV4 { peer_pk, .. } => {
                routes_later.insert(*peer_pk);
            }
            _ => {}
        }
        kept.push_front(m);
    }
    *owed = kept;
    if owed.len() < MAX_WORKER_BACKLOG {
        return false;
    }
    eprintln!(
        "yipd: a worker shard is {} peer-table messages behind; it passes no traffic until it catches up",
        owed.len()
    );
    true
}

/// Set or clear worker `i`'s traffic hold, if it has one.
fn set_hold(holds: &[Option<TrafficHold>], i: usize, held: bool) {
    if let Some(Some(h)) = holds.get(i) {
        h.store(held, Ordering::Release);
    }
}

/// A worker shard applies a peer-table message from shard 0: a session
/// epoch, a removal, a config reload, a vetted controller delta, or a
/// controller peer handed back. Ownership is shard 0's to decide; this only follows it.
pub(crate) fn apply_peer_msg(
    manager: &mut crate::peer_manager::PeerManager,
    msg: &ShardMsg,
    now_ms: u64,
) {
    match msg {
        ShardMsg::SessionEpoch(epoch) => manager.install_shard_epoch(epoch, now_ms),
        ShardMsg::SessionDropped(pk) => manager.drop_shard_session(pk, now_ms),
        ShardMsg::EpochConfirmed {
            peer_pk,
            conn_tag,
            direct,
        } => {
            manager.confirm_shard_epoch(peer_pk, *conn_tag, *direct, now_ms);
        }
        ShardMsg::PeerRoamed { peer_pk, addr } => manager.follow_roam(peer_pk, *addr),
        ShardMsg::PeerRemoval(pk) | ShardMsg::RemovePeer(pk) => {
            let _ = manager.remove_peer(pk);
        }
        ShardMsg::ConfigReload(reload) | ShardMsg::ReloadConfig(reload) => {
            let report = manager.apply_shard_reload(reload);
            eprintln!(
                "yipd: shard {}: {}",
                manager.shard_id(),
                report.follower_summary()
            );
        }
        ShardMsg::CtrlRoutesV4 { peer_pk, routes } => {
            manager.set_shard_ctrl_routes_v4(*peer_pk, routes.clone());
        }
        ShardMsg::CtrlYieldV4(owners) => manager.set_shard_ctrl_yield(owners),
        ShardMsg::NetmapDelta(delta) => manager.apply_shard_delta(delta),
        ShardMsg::CtrlPeerReleased {
            peer_pk,
            endpoint,
            alias,
            pq_public_key,
        } => {
            manager.apply_ctrl_peer_released(peer_pk, *endpoint, alias, pq_public_key);
        }
        ShardMsg::TrafficDefense(_) | ShardMsg::FecConfig(_) | ShardMsg::SplitTunnel(_) => {
            apply_shard_config(manager, msg);
        }
        ShardMsg::RelayVia { peer_pk, addr } => manager.set_relay_via(*peer_pk, *addr),
        ShardMsg::RelayAddrs(addrs) => manager.set_rdv_server_addrs(addrs.clone()),
        ShardMsg::NatProbeAddrs(addrs) => manager.set_nat_probe_addrs(addrs.clone()),
        ShardMsg::CertRoutesV4 {
            peer_pk,
            routes,
            withheld,
        } => manager.set_shard_cert_routes(*peer_pk, routes.clone(), *withheld),
        // Traffic, handled by the worker loop where it can send.
        ShardMsg::Packet(_)
        | ShardMsg::PeerDatagram(..)
        | ShardMsg::HandshakeForward(..)
        | ShardMsg::SharedControl(_)
        | ShardMsg::PathHint(_)
        | ShardMsg::DataFrom { .. }
        | ShardMsg::ForceRekey { .. } => {}
    }
}

fn handle_dispatch_out(
    out: yip_io::poll::DispatchOut<'_>,
    tun_fd: RawFd,
    vnet_hdr: bool,
    coalescer: &mut yip_io::tun_offload::Coalescer,
    (udp_fd, xdp): (RawFd, &mut Option<XdpPath>),
    gso: &mut yip_io::poll::GsoScratch,
    udp_scratch: &mut Vec<yip_io::poll::EgressDatagram>,
) {
    match out {
        yip_io::poll::DispatchOut::None => {}
        yip_io::poll::DispatchOut::Tun(inner) => {
            write_tun(tun_fd, inner, vnet_hdr, coalescer);
        }
        yip_io::poll::DispatchOut::Udp(dgs) => {
            if !dgs.is_empty() {
                udp_scratch.clear();
                udp_scratch.extend_from_slice(dgs);
                let _ = send_udp(xdp, udp_fd, udp_scratch, gso);
            }
        }
        yip_io::poll::DispatchOut::Both(inner, dgs) => {
            write_tun(tun_fd, inner, vnet_hdr, coalescer);
            if !dgs.is_empty() {
                udp_scratch.clear();
                udp_scratch.extend_from_slice(dgs);
                let _ = send_udp(xdp, udp_fd, udp_scratch, gso);
            }
        }
        yip_io::poll::DispatchOut::TunBatch(batch) => {
            for inner in batch {
                write_tun(tun_fd, inner, vnet_hdr, coalescer);
            }
        }
        yip_io::poll::DispatchOut::TunBatchThenUdp(batch, dgs) => {
            for inner in batch {
                write_tun(tun_fd, inner, vnet_hdr, coalescer);
            }
            if !dgs.is_empty() {
                udp_scratch.clear();
                udp_scratch.extend_from_slice(dgs);
                let _ = send_udp(xdp, udp_fd, udp_scratch, gso);
            }
        }
    }
}

/// The sockets per shard that `YIP_EGRESS_POOL` asks for, if it is set.
fn egress_pool_size() -> Option<usize> {
    std::env::var_os("YIP_EGRESS_POOL")?;
    let size = std::env::var("YIP_EGRESS_POOL_SIZE").ok();
    Some(size.and_then(|s| s.parse().ok()).unwrap_or(4))
}

/// One shard's egress pool. With `obf_psk` there is none: only data may leave
/// from it, so the source port would tell data from control packets and cover
/// traffic, which `obf_psk` hides.
fn bind_egress_pool(
    listen: std::net::SocketAddr,
    size: Option<usize>,
    obf_psk: bool,
) -> Vec<std::net::UdpSocket> {
    let Some(size) = size.filter(|_| !obf_psk) else {
        return Vec::new();
    };
    let any = if listen.is_ipv6() {
        std::net::SocketAddr::from(([0u8; 16], 0))
    } else {
        std::net::SocketAddr::from(([0u8; 4], 0))
    };
    crate::port::bind_udp_egress_pool(any, size).unwrap_or_default()
}

/// The socket to send `batch` from. Only a batch that is all direct data to
/// established peers uses the egress pool: a peer answers a handshake at the
/// address it came from, nothing reads the pool's sockets, and a relay drops
/// what does not come from the address a node registered from.
pub(crate) fn select_egress_socket<'a>(
    default_sock: &'a std::net::UdpSocket,
    pool: &'a [std::net::UdpSocket],
    pkt: &[u8],
    is_tap: bool,
    batch: &[yip_io::poll::EgressDatagram],
) -> &'a std::net::UdpSocket {
    let is_data = |dg: &yip_io::poll::EgressDatagram| {
        dg.bytes.first().is_some_and(|&t| {
            t == crate::handshake::PacketType::Data as u8
                || t == crate::handshake::PacketType::SteeredData as u8
        })
    };
    if pool.is_empty() || batch.is_empty() || !batch.iter().all(is_data) {
        return default_sock;
    }
    let ip_pkt = if is_tap {
        if pkt.len() >= 14
            && ((pkt[12] == 0x08 && pkt[13] == 0x00) || (pkt[12] == 0x86 && pkt[13] == 0xdd))
        {
            &pkt[14..]
        } else {
            &[]
        }
    } else {
        pkt
    };

    let flow_hash = crate::flow::FlowTuple::extract(ip_pkt)
        .map(|f| f.symmetric_flow_hash())
        .unwrap_or(0);
    let chosen = &pool[(flow_hash as usize) % pool.len()];
    if let Ok(chosen_local) = chosen.local_addr() {
        if batch
            .iter()
            .any(|dg| dg.dst.is_ipv6() != chosen_local.is_ipv6())
        {
            return default_sock;
        }
    }
    chosen
}

fn write_tun(
    tun_fd: std::os::fd::RawFd,
    inner: &[u8],
    vnet_hdr: bool,
    coalescer: &mut yip_io::tun_offload::Coalescer,
) {
    if inner.is_empty() {
        return;
    }
    if vnet_hdr {
        if let Some(frame) = coalescer.push(inner) {
            if let Err(e) = yip_io::epoll::write_fd(tun_fd, frame) {
                eprintln!("sharded: tun write error: {e}");
            }
        }
    } else if let Err(e) = yip_io::epoll::write_fd(tun_fd, inner) {
        eprintln!("sharded: tun write error: {e}");
    }
}

fn dst_for_packet(pkt: &[u8], is_tap: bool) -> Option<Ipv6Addr> {
    let ip_data = if is_tap {
        if pkt.len() >= 14 && pkt[12] == 0x86 && pkt[13] == 0xdd {
            &pkt[14..]
        } else {
            return None;
        }
    } else {
        pkt
    };

    if ip_data.len() >= 40 && (ip_data[0] >> 4) == 6 {
        let octets: [u8; 16] = ip_data[24..40].try_into().ok()?;
        Some(Ipv6Addr::from(octets))
    } else if ip_data.len() >= 20 && (ip_data[0] >> 4) == 4 {
        let octets: [u8; 4] = ip_data[16..20].try_into().ok()?;
        Some(std::net::Ipv4Addr::from(octets).to_ipv6_mapped())
    } else {
        None
    }
}

/// `relay_addrs`: `config`'s relays as resolved once for every shard
/// ([`crate::tunnel::resolve_relays`]).
fn create_peer_manager(
    config: &Config,
    peers: &[crate::config::PeerConfig],
    shard_id: usize,
    relay_addrs: &crate::tunnel::RelayAddrs,
) -> io::Result<crate::peer_manager::PeerManager> {
    let rendezvous = crate::tunnel::primary_relay(config, relay_addrs);

    // Only shard 0 owns the directory, loads its journal and runs its writer.
    // Workers still need to know whether mesh routing is configured.
    let shard_membership = if shard_id == 0 {
        crate::tunnel::build_membership(config)?
    } else {
        None
    };

    let relay_only = matches!(
        config.rendezvous,
        Some(crate::config::Rendezvous::Tls { .. } | crate::config::Rendezvous::Reality { .. })
    );

    // The secondary relay (#386, UDP only): shard 0 registers with and
    // relays through both; every shard learns both addresses.
    let secondary = crate::tunnel::secondary_relay(config, relay_addrs);
    let mut rdv_server_addrs: Vec<std::net::SocketAddr> =
        rendezvous.iter().map(|r| r.server_addr()).collect();
    rdv_server_addrs.extend(secondary.iter().map(|(_, r)| r.server_addr()));
    let shard_rendezvous = if shard_id == 0 { rendezvous } else { None };

    let mut manager = crate::peer_manager::PeerManager::new(
        config.local_private,
        config.local_public,
        peers,
        config.device_kind,
        shard_rendezvous,
        shard_membership,
        relay_only,
    );
    if shard_id == 0 {
        if let Some(primary) = &config.rendezvous {
            manager.set_primary_relay_id(crate::tunnel::relay_id(primary));
        }
        if let Some((id, rdv)) = secondary {
            manager.add_relay(id, rdv);
        }
    }
    manager.set_rdv_server_addrs(rdv_server_addrs);
    if shard_id != 0 {
        manager.set_has_membership(crate::tunnel::membership_credentials(config).is_some());
    }
    // Shard 0 holds the membership, so it alone renews the certificate.
    crate::tunnel::configure_manager(&mut manager, config, shard_id == 0)?;
    Ok(manager)
}

/// Shard `shard_id` of `num_shards`, counting into the registry `metrics`
/// all of them share. It knows which shard it is before it gets the
/// registry: only shard 0 writes the node-wide figures there.
fn create_shard_manager(
    config: &Config,
    peers: &[crate::config::PeerConfig],
    (shard_id, num_shards): (usize, usize),
    relay_addrs: &crate::tunnel::RelayAddrs,
    metrics: std::sync::Arc<crate::metrics::MetricsRegistry>,
) -> io::Result<crate::peer_manager::PeerManager> {
    let mut manager = create_peer_manager(config, peers, shard_id, relay_addrs)?;
    manager.set_num_shards(num_shards);
    manager.set_shard_id(shard_id);
    manager.set_metrics(metrics);
    Ok(manager)
}

#[cfg(test)]
fn should_forward_to_shard0(
    shard_id: usize,
    manager: &crate::peer_manager::PeerManager,
    src: std::net::SocketAddr,
    payload: &[u8],
) -> bool {
    shard_id != 0 && manager.is_shard0_control_datagram(src, payload)
}

/// What the thread running the shards tells a shard about its AF_XDP
/// sockets during a mode change (#564).
enum ShardXdpCmd {
    /// Send new datagrams on the kernel socket, let the rings drain (within
    /// [`crate::xdp_switch::DRAIN`]), close the sockets, then say so on the
    /// sender.
    Release(std::sync::mpsc::Sender<()>),
    /// Take new sockets (see [`XdpInstall`]).
    Install(Box<XdpInstall>),
}

/// What [`ShardXdpCmd::Install`] hands a shard: these sockets (`None`: the
/// kernel socket only), as `summary` says. Shard 0 publishes them for
/// `yipctl xdp status`; then the shard says so on `ack`.
struct XdpInstall {
    path: Option<XdpPath>,
    summary: Option<XdpSummary>,
    /// The shared counters, when a data path is open.
    counters: Option<std::sync::Arc<XdpCounters>>,
    ifname: String,
    mode: crate::control::XdpMode,
    /// Why nothing is attached, when `path` is none.
    inactive: Option<String>,
    ack: std::sync::mpsc::Sender<()>,
}

/// The open AF_XDP data path's program and netlink thread; dropping them
/// detaches the program and stops the thread.
struct XdpLive {
    filter: yip_io::bpf::XdpRedirectFilter,
    _monitor: XdpMonitor,
    /// The interface's index, for the program check: a rename keeps it.
    ifindex: u32,
}

/// Changes the XDP mode at runtime (#564, see [`crate::xdp_switch`]), on the
/// thread that started the shards.
struct XdpCoordinator {
    ifname: Option<String>,
    shards: usize,
    listen: std::net::SocketAddr,
    v6only: bool,
    counters: std::sync::Arc<XdpCounters>,
    live: Option<XdpLive>,
    /// The mode the open data path was opened in (`None`: none is open).
    current: Option<crate::control::XdpMode>,
    /// Each shard's command channel, by shard id.
    cmds: Vec<std::sync::mpsc::Sender<ShardXdpCmd>>,
    /// SIGTERM/SIGINT stop the shards (so the program is detached).
    term_handled: bool,
    /// How long to wait for the shards to close their sockets, and to take
    /// new ones ([`crate::xdp_switch::RELEASE_WAIT`]).
    release_wait: std::time::Duration,
    /// When the program was last checked to be attached.
    last_check: Option<std::time::Instant>,
    /// How often this switch's opens checked for a stop while waiting on a
    /// busy queue: [`yip_io::af_xdp::retry_busy`] checks once before each
    /// 20 ms pause and once per 10 ms of it, so about 3 per retry. For the
    /// log only.
    busy_checks: std::cell::Cell<u32>,
}

impl XdpCoordinator {
    /// Stop the shards on SIGTERM/SIGINT, before a program is attached.
    fn handle_term(&mut self) {
        if self.term_handled {
            return;
        }
        self.term_handled = true;
        // `tunnel::run` installed the handlers already; this covers a caller
        // that enters `run_sharded` directly. A second install changes
        // nothing, so a signal that came during start-up still has its
        // second signal end the process at once.
        if let Err(e) = yip_io::signal::install() {
            eprintln!(
                "yipd: warning: driver=xdp: cannot handle SIGTERM/SIGINT ({e}); \
                 a signal will leave the XDP program attached until the link is closed"
            );
        }
    }

    /// Open the data path in `mode`. A queue the shards just closed and the
    /// kernel has not freed yet is bound again
    /// within [`crate::xdp_switch::OPEN_BUDGET`] from now
    /// ([`crate::xdp_switch::busy_retry`]), unless yipd stops.
    fn open_path(&self, mode: crate::control::XdpMode) -> io::Result<(XdpDataPath, XdpSummary)> {
        let Some(ifname) = self.ifname.as_deref() else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no xdp_ifname set and no default-route interface found",
            ));
        };
        open_xdp(ifname, Some(mode.as_str()), &mut |ifn, m, flags, cfg| {
            let dp = open_xdp_data_path_counting(
                ifn,
                self.shards,
                m,
                flags,
                self.listen,
                self.v6only,
                cfg,
                std::sync::Arc::clone(&self.counters),
                &crate::xdp_switch::busy_retry(std::time::Instant::now()),
                &|| {
                    self.busy_checks
                        .set(self.busy_checks.get().saturating_add(1));
                    stopping()
                },
            )?;
            let opened = XdpOpened::of(&dp);
            Ok((dp, opened))
        })
    }

    /// Once a second: whether the open program is still attached (someone
    /// may have detached it, or the interface may be gone), for
    /// `yipctl xdp status`.
    fn tick(&mut self) {
        let now = std::time::Instant::now();
        if !crate::xdp_switch::check_due(self.last_check, now) {
            return;
        }
        self.last_check = Some(now);
        let state = match &self.live {
            Some(live) => crate::xdp_switch::program_state(
                self.counters.program_state(),
                live.filter.prog_id(),
                &yip_io::af_xdp::nexthop::xdp_prog_ids(live.ifindex),
            ),
            None => yip_io::af_xdp::PROGRAM_UNKNOWN,
        };
        self.counters.set_program_state(state);
    }

    /// `yipctl xdp set` (see [`crate::xdp_switch::run_switch`]).
    fn switch(&mut self, req: crate::xdp_switch::SwitchRequest) {
        let crate::xdp_switch::SwitchRequest { mode, reply, slot } = req;
        let Some(ifname) = self.ifname.clone() else {
            drop(slot);
            let _ = reply.send(crate::control::ControlResponse::err(
                "driver=xdp has no interface (no xdp_ifname set and no default-route \
                 interface found): set xdp_ifname and restart yipd",
            ));
            return;
        };
        let prev = self.current;
        self.busy_checks.set(0);
        let done = crate::xdp_switch::run_switch(self, &ifname, mode, prev);
        for w in &done.warnings {
            eprintln!("yipd: warning: driver=xdp: {w}");
        }
        eprintln!(
            "yipd: driver=xdp: xdp set {mode}: {}",
            crate::xdp_switch::switch_note(&done.answer)
        );
        eprintln!(
            "yipd: driver=xdp: xdp set {mode}: steps: {} (about {} busy-queue retries)",
            done.phases,
            self.busy_checks.get().div_ceil(3)
        );
        // Given back first, so a set sent right after this answer is not
        // refused as a third.
        drop(slot);
        let _ = reply.send(done.answer);
    }
}

/// What an open data path is, for a switch's answer.
fn opened_as(s: &XdpSummary) -> crate::xdp_switch::OpenedAs {
    crate::xdp_switch::OpenedAs {
        mode: s.configured_mode,
        attached_mode: s.attached_mode,
        bound_mode: s.bound_mode.to_string(),
        prog_id: s.prog_id,
        multi_buffer: s.multi_buffer,
        native_refused: s.native_refused.clone(),
        zero_copy_refused: s.zero_copy_refused.clone(),
        frags_refused: s.frags_refused.clone(),
    }
}

impl crate::xdp_switch::SwitchOps for XdpCoordinator {
    type Opened = (XdpDataPath, XdpSummary);

    fn driver(&self) -> io::Result<String> {
        yip_io::af_xdp::nexthop::driver_name(self.ifname.as_deref().unwrap_or_default())
    }

    fn stopping(&self) -> bool {
        stopping()
    }

    fn detach(&mut self) -> io::Result<()> {
        if let Some(live) = self.live.as_mut() {
            live.filter.detach()?;
        }
        // Detached: the netlink thread goes with it.
        self.live = None;
        self.counters
            .set_program_state(yip_io::af_xdp::PROGRAM_UNKNOWN);
        Ok(())
    }

    /// Ask every shard to close its AF_XDP sockets and wait (at most
    /// `release_wait`) until they have.
    fn release(&mut self) -> crate::xdp_switch::Released {
        let (ack_tx, ack_rx) = std::sync::mpsc::channel();
        let asked = self
            .cmds
            .iter()
            .filter(|c| c.send(ShardXdpCmd::Release(ack_tx.clone())).is_ok())
            .count();
        drop(ack_tx);
        let late = crate::xdp_switch::wait_acks(
            asked,
            self.release_wait,
            stopping,
            std::time::Instant::now,
            |d| ack_rx.recv_timeout(d),
        );
        crate::xdp_switch::Released {
            late,
            stopped: stopping(),
        }
    }

    fn open(&mut self, mode: crate::control::XdpMode) -> io::Result<Self::Opened> {
        // Before any program is attached: a signal must detach it.
        self.handle_term();
        self.open_path(mode)
    }

    fn opened_as(o: &Self::Opened) -> crate::xdp_switch::OpenedAs {
        opened_as(&o.1)
    }

    fn install(
        &mut self,
        opened: Result<Self::Opened, String>,
        mode: crate::control::XdpMode,
    ) -> usize {
        let (paths, summary, counters, inactive) = match opened {
            Ok((dp, summary)) => {
                let XdpDataPath {
                    paths,
                    filter,
                    monitor,
                    ifindex,
                    ..
                } = dp;
                self.current = Some(summary.configured_mode);
                self.live = Some(XdpLive {
                    filter,
                    _monitor: monitor,
                    ifindex,
                });
                let c = std::sync::Arc::clone(&self.counters);
                (paths, Some(summary), Some(c), None)
            }
            Err(why) => {
                self.current = None;
                (Vec::new(), None, None, Some(why))
            }
        };
        let ifname = self.ifname.clone().unwrap_or_default();
        let (ack_tx, ack_rx) = std::sync::mpsc::channel();
        let per_shard = crate::xdp_switch::sockets_per_shard(paths, self.cmds.len());
        let asked = per_shard
            .into_iter()
            .zip(&self.cmds)
            .map(|(path, tx)| {
                let cmd = ShardXdpCmd::Install(Box::new(XdpInstall {
                    path,
                    summary: summary.clone(),
                    counters: counters.clone(),
                    ifname: ifname.clone(),
                    mode,
                    inactive: inactive.clone(),
                    ack: ack_tx.clone(),
                }));
                tx.send(cmd).is_ok()
            })
            .filter(|&sent| sent)
            .count();
        drop(ack_tx);
        crate::xdp_switch::wait_acks(
            asked,
            self.release_wait,
            stopping,
            std::time::Instant::now,
            |d| ack_rx.recv_timeout(d),
        )
    }
}

/// Shard 0 publishes what a switch handed it, for `yipctl xdp status`: the
/// open data path (`summary`, `counters`), or that none is open and why
/// (`inactive`).
fn publish_installed(
    shard_id: usize,
    state: &mut crate::control::XdpState,
    summary: Option<&XdpSummary>,
    counters: Option<&std::sync::Arc<XdpCounters>>,
    ifname: &str,
    mode: crate::control::XdpMode,
    inactive: Option<&str>,
) {
    if shard_id != 0 {
        return;
    }
    match (summary, counters) {
        (Some(s), Some(c)) => publish_xdp_state(state, s, c),
        _ => publish_xdp_off(state, ifname, mode, inactive.unwrap_or("nothing attached")),
    }
}

/// A shard asked to close its sockets (#564): it sends new datagrams on
/// the kernel socket from now on, and shard 0 shows the data path as off
/// at once (and forgets its summary, so its once-a-second refresh does not
/// show the old sockets again). Returns the pending release.
fn start_release<A>(
    shard_id: usize,
    path: Option<&mut XdpPath>,
    summary: &mut Option<XdpSummary>,
    state: &mut crate::control::XdpState,
    ifname: &str,
    now: std::time::Instant,
    ack: A,
) -> crate::xdp_switch::PendingRelease<A> {
    if let Some(p) = path {
        p.drain();
    }
    if shard_id == 0 {
        let mode = summary
            .take()
            .map_or(state.configured_mode, |s| s.configured_mode);
        publish_xdp_off(state, ifname, mode, SWITCHING_REASON);
    }
    crate::xdp_switch::PendingRelease::new(now, ack)
}

/// Run the sharded multi-core tunnel event loop across `num_shards` worker threads.
///
/// Allocates a multi-queue TUN/TAP device, binds `num_shards` `SO_REUSEPORT` UDP sockets,
/// sets up an N x (N - 1) SPSC ring buffer matrix for lock-free cross-shard routing,
/// partitions configured peers across shards, and spawns `num_shards` core-pinned threads.
pub fn run_sharded(config: Config, num_shards: usize) -> io::Result<()> {
    if egress_pool_size().is_some() && config.obf_psk.is_some() {
        eprintln!("yipd: warning: YIP_EGRESS_POOL is ignored with obf_psk: separate source ports for data would show which datagrams are data");
    }
    if num_shards == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "num_shards must be at least 1",
        ));
    }

    if config.transport != crate::config::TransportMode::RawUdp {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "sharded multi-core mode currently only supports raw UDP transport",
        ));
    }

    let mode = config.device_kind;
    let device_kind = match mode {
        crate::mode::TunnelMode::L3Tun => yip_device::DeviceKind::Tun,
        crate::mode::TunnelMode::L2Tap => yip_device::DeviceKind::Tap,
    };
    let want_vnet_hdr = true;

    let mut tun_queues = yip_device::TunTap::create_multi_queue(
        &config.device,
        device_kind,
        num_shards,
        want_vnet_hdr,
    )
    .map_err(io::Error::other)?;

    let mtu = config.mtu.unwrap_or(crate::tunnel::DEFAULT_TUN_MTU);
    if let Some(first_queue) = tun_queues.first() {
        if let Err(e) = first_queue.set_mtu(mtu) {
            eprintln!("warning: failed to set mtu {mtu} on {}: {e}", config.device);
        }
    }

    let local_addr = crate::addr::node_addr(&config.local_public);
    let local_ipv4 = config
        .node_ipv4
        .or_else(|| config.cert.as_ref().and_then(|c| c.node_ipv4()));
    crate::tunnel::assign_mesh_addresses(&config.device, local_addr, local_ipv4);

    let mut sockets =
        crate::port::bind_udp_reuseport(config.listen, config.listen_port_auto, num_shards)?;
    // The bound address from here on (the 8443 fallback, #467): shard 0's
    // controller client and every shard's own-address check use it.
    let configured_listen = config.listen;
    let mut config = config;
    config.listen = sockets[0].local_addr()?;
    if let Err(e) = yip_io::reuseport::steer_by_counter(
        &sockets[0],
        crate::handshake::PacketType::SteeredData as u8,
        u32::try_from(num_shards).unwrap_or(u32::MAX),
    ) {
        eprintln!("yipd: cannot steer packets to shards ({e}); one shard will receive all of a peer's traffic");
    }

    // Worker shards wake shard 0 when they forward it a peer control frame,
    // so it answers and times echo probes at once, not at its next poll
    // timeout (#558).
    let shard0_wake = std::sync::Arc::new(yip_io::epoll::EventWake::new()?);

    // Set up N x (N - 1) SPSC ring buffer matrix
    let mut tx_matrix: Vec<Vec<Option<yip_io::spsc::SpscProducer<OutboundPacket, 8192>>>> = (0
        ..num_shards)
        .map(|_| (0..num_shards).map(|_| None).collect())
        .collect();
    let mut rx_matrix: Vec<Vec<yip_io::spsc::SpscConsumer<OutboundPacket, 8192>>> = (0..num_shards)
        .map(|_| Vec::with_capacity(num_shards.saturating_sub(1)))
        .collect();

    for (i, row) in tx_matrix.iter_mut().enumerate() {
        for k in 0..num_shards {
            if i != k {
                let (tx, rx) = yip_io::spsc::spsc_pair::<OutboundPacket, 8192>();
                row[k] = Some(tx);
                rx_matrix[k].push(rx);
            }
        }
    }

    // Configure all peers in all shard managers so IP routing tables are valid on all workers.
    let all_peers = config.peers.clone();
    // Resolve the relays once, for every shard (#455): a shard resolving
    // on its own could get another address from round-robin DNS than
    // shard 0, which owns the relay clients.
    let relay_addrs = crate::tunnel::resolve_relays(&config)?;

    struct ShutdownGuard;
    impl Drop for ShutdownGuard {
        fn drop(&mut self) {
            request_shutdown();
        }
    }

    // AF_XDP (#531): one socket per RX queue of the interface, queue q to
    // shard q % N, and a redirect program that passes anything it does not
    // take (another port, a fragment, an oversized frame, a queue without a
    // socket) to the kernel stack. Every shard keeps reading its kernel UDP
    // socket too. If any of that fails, `driver=xdp` runs on the kernel socket
    // and says why (#529).
    let mut xdp_paths: Vec<Option<XdpPath>> = (0..num_shards).map(|_| None).collect();
    let mut xdp_summary: Option<XdpSummary> = None;
    // Why AF_XDP is not in use when its setup failed at startup (#564).
    let mut xdp_inactive: Option<String> = None;
    // The coordinator holds the program and the netlink thread: dropping it
    // detaches the program and stops the thread. It serves `yipctl xdp set`,
    // which reaches it through shard 0 (#564), until the shards stop, and is
    // dropped before they are joined: once every shard has finished, or at
    // once after a SIGTERM or SIGINT, so a signal detaches the program
    // instead of the process ending with it attached.
    let mut xdp_coord = None;
    let mut xdp_cmd_rxs: Vec<Option<std::sync::mpsc::Receiver<ShardXdpCmd>>> =
        (0..num_shards).map(|_| None).collect();
    let mut xdp_switch: Option<(
        std::sync::mpsc::Sender<crate::xdp_switch::SwitchRequest>,
        std::sync::mpsc::Receiver<crate::xdp_switch::SwitchRequest>,
    )> = None;
    if config.xdp {
        let v6only = yip_io::af_xdp::socket_is_v6only(&sockets[0]);
        let listen = config.listen;
        let counters = std::sync::Arc::new(XdpCounters::new(num_shards));
        let mut cmds = Vec::with_capacity(num_shards);
        for slot in &mut xdp_cmd_rxs {
            let (tx, rx) = std::sync::mpsc::channel();
            cmds.push(tx);
            *slot = Some(rx);
        }
        let mut coord = XdpCoordinator {
            ifname: xdp_ifname(&config),
            shards: num_shards,
            listen,
            v6only,
            counters,
            live: None,
            current: None,
            cmds,
            term_handled: false,
            release_wait: crate::xdp_switch::RELEASE_WAIT,
            last_check: None,
            busy_checks: std::cell::Cell::new(0),
        };
        // Before the program is attached: a signal must detach it.
        coord.handle_term();
        let opened = setup_xdp(&config, |ifname, mode, flags, cfg| {
            let dp = open_xdp_data_path_counting(
                ifname,
                num_shards,
                mode,
                flags,
                listen,
                v6only,
                cfg,
                std::sync::Arc::clone(&coord.counters),
                &{
                    let mut retry = yip_io::af_xdp::BusyRetry::STARTUP;
                    retry.deadline =
                        Some(std::time::Instant::now() + yip_io::af_xdp::STARTUP_BIND_DEADLINE);
                    retry
                },
                // SIGTERM is handled already (`handle_term` above): a stop
                // ends the busy retries instead of waiting them out.
                &|| stopping(),
            )?;
            let opened = XdpOpened::of(&dp);
            Ok((dp, opened))
        });
        if let Err(why) = &opened {
            xdp_inactive = Some(why.clone());
        }
        if let Ok((dp, summary)) = opened {
            for (slot, path) in xdp_paths.iter_mut().zip(dp.paths) {
                *slot = Some(path);
            }
            coord.live = Some(XdpLive {
                filter: dp.filter,
                _monitor: dp.monitor,
                ifindex: dp.ifindex,
            });
            coord.current = Some(summary.configured_mode);
            xdp_summary = Some(summary);
        }
        xdp_coord = Some(coord);
        xdp_switch = Some(std::sync::mpsc::channel());
    }

    let mut handles = Vec::with_capacity(num_shards);
    // One registry for every shard (#514): the data plane of any shard counts
    // into it, and shard 0's control socket reports the whole node.
    let shared_metrics = std::sync::Arc::new(crate::metrics::MetricsRegistry::new());

    // Shard 0 sets a worker's while it is too far behind to pass traffic.
    let holds: Vec<TrafficHold> = (0..num_shards).map(|_| TrafficHold::default()).collect();

    for shard_id in 0..num_shards {
        let shard_metrics = std::sync::Arc::clone(&shared_metrics);
        let holds = holds.clone();
        let sock = sockets.remove(0);
        let tun_dev = tun_queues.remove(0);
        let tx_channels = std::mem::take(&mut tx_matrix[shard_id]);
        let rx_channels = std::mem::take(&mut rx_matrix[shard_id]);
        let peers = all_peers.clone();
        let cfg = config.clone();
        let relay_addrs = relay_addrs.clone();
        let mut xdp_path = xdp_paths[shard_id].take();
        let mut xdp_summary = xdp_summary.clone();
        let xdp_startup_inactive = xdp_inactive.clone();
        let xdp_cmds = xdp_cmd_rxs[shard_id].take();
        let switch_tx =
            crate::xdp_switch::switch_sender_for(shard_id, xdp_switch.as_ref().map(|(tx, _)| tx));
        let shard0_wake = std::sync::Arc::clone(&shard0_wake);

        let handle = std::thread::Builder::new()
            .name(format!("yipd-shard-{shard_id}"))
            .spawn(move || -> io::Result<()> {
                let _guard = ShutdownGuard;

                let core = shard_core(cfg.shard_cpu_offset, shard_id, available_cores());
                if let Err(e) = yip_io::pin_current_thread(core) {
                    eprintln!(
                        "warning: sched_setaffinity(core={core}) failed: {e} -- continuing unpinned"
                    );
                }

                let mut manager = create_shard_manager(
                    &cfg,
                    &peers,
                    (shard_id, num_shards),
                    &relay_addrs,
                    shard_metrics,
                )?;
                wire_traffic_holds(&mut manager, shard_id, &holds);
                // `reload` compares the configured port; the rest uses
                // the bound one (#467).
                manager.set_listen_addr(configured_listen);
                manager.set_bound_listen_addr(cfg.listen);
                manager.start_route_sync(
                    &cfg.device,
                    crate::tunnel::exit_listen(&cfg),
                    crate::tunnel::should_install_mesh_prefix(&cfg),
                );
                if is_shard_zero(shard_id) {
                    let control_handle = crate::control::ControlHandle::open_configured(&cfg)?;
                    manager.set_control(
                        control_handle,
                        cfg.device.clone(),
                        std::time::Instant::now(),
                    );
                    manager.set_xdp_switch(switch_tx);
                    crate::tunnel::start_dns_if_enabled(&mut manager, &cfg);
                    crate::tunnel::start_mdns_if_enabled(&mut manager, &cfg);
                }
                let derived_symbol_size = u16::try_from(mtu.saturating_add(48)).unwrap_or(u16::MAX);
                manager.set_data_symbol_size(derived_symbol_size);
                let tun_fd = tun_dev.as_raw_fd();

                let sock_fd = sock.as_raw_fd();
                let poller = yip_io::epoll::Epoll::new(sock_fd, tun_fd)?;
                let mut xdp_counters = xdp_path
                    .as_ref()
                    .map(|p| std::sync::Arc::clone(p.counters()));
                let mut xsk_fds = xdp_path.as_ref().map(XdpPath::fds).unwrap_or_default();
                // A mode change asked this shard to close its sockets (#564):
                // until when it may still drain them, and whom to tell.
                let mut xdp_release: Option<
                    crate::xdp_switch::PendingRelease<std::sync::mpsc::Sender<()>>,
                > = None;
                for &fd in &xsk_fds {
                    poller.add(fd, fd as u64)?;
                }
                if is_shard_zero(shard_id) {
                    poller.add(shard0_wake.fd(), shard0_wake.fd() as u64)?;
                }
                // Whether the AF_XDP sockets are in the epoll set. While the
                // loop spins (wait(0)) it reads the RX rings directly, so
                // they are taken out: a socket nobody sleeps on costs the
                // kernel no wakeup per received frame (generic XDP wakes the
                // socket for every frame). They go back in before the loop
                // sleeps; adding a socket that is already readable reports it
                // at once, so nothing that arrived meanwhile is missed.
                let mut xsk_armed = true;
                let mut rearm_warned = false;
                let mut xdp_ifname = xdp_summary
                    .as_ref()
                    .map(|s| s.ifname.clone())
                    .unwrap_or_default();
                let xdp_debug = std::env::var_os("YIP_XDP_DEBUG").is_some();
                let mut xdp_last_stats = std::time::Instant::now();
                let mut xdp_last_debug = std::time::Instant::now();
                // Every shard reports its free chunks at once: until all
                // have, status shows them as unknown (#564).
                if let Some(p) = xdp_path.as_mut() {
                    p.publish_kernel_stats();
                }
                if let (0, Some(summary), Some(c)) = (shard_id, &xdp_summary, &xdp_counters) {
                    publish_xdp_state(&mut manager.xdp_state, summary, c);
                }
                if shard_id == 0 {
                    manager
                        .xdp_state
                        .inactive_reason
                        .clone_from(&xdp_startup_inactive);
                }
                let vnet_len = tun_dev.vnet_hdr_len().unwrap_or(0);
                let is_tap = is_tap_device(cfg.device_kind);
                let egress_pool =
                    bind_egress_pool(cfg.listen, egress_pool_size(), cfg.obf_psk.is_some());
                let mut coalescer = yip_io::tun_offload::Coalescer::new(tun_dev.has_uso());
                let mut coalesced_timer = CoalescedTimer::new();
                let (min_spin_us, max_spin_us) = if let Some(fixed) =
                    std::env::var("YIP_BUSY_POLL_US")
                        .ok()
                        .and_then(|s| s.parse::<u64>().ok())
                {
                    (fixed, fixed)
                } else {
                    let min_spin_us = std::env::var("YIP_MIN_BUSY_POLL_US")
                        .ok()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(AutoTunedPoller::DEFAULT_MIN_US);
                    let max_spin_us = std::env::var("YIP_MAX_BUSY_POLL_US")
                        .ok()
                        .and_then(|s| s.parse::<u64>().ok())
                        .unwrap_or(AutoTunedPoller::DEFAULT_MAX_US);
                    (min_spin_us, max_spin_us)
                };
                let mut auto_poller = AutoTunedPoller::new(min_spin_us, max_spin_us);

                let mut batch_sock = yip_io::batch::BatchUdpSocket::new(&sock);
                let mut rx_buffers =
                    Box::new([[0u8; yip_io::MAX_WIRE_DATAGRAM]; yip_io::batch::BATCH_SIZE_64]);
                let mut rx_datagrams = Box::new(
                    [const { yip_io::batch::ReceivedDatagram::empty() };
                        yip_io::batch::BATCH_SIZE_64],
                );
                let tun_buf_len = if vnet_len > 0 {
                    vnet_len + 65536
                } else {
                    yip_io::MAX_WIRE_DATAGRAM
                };
                let mut tun_buf = vec![0u8; tun_buf_len];
                let mut split_out = Vec::new();
                let mut split_offs = Vec::new();
                let start = std::time::Instant::now();
                let mut cached_now_ms: u64 = 0;
                let mut clock = yip_io::poll::BurstClock::new(start, 0);
                let mut spsc_batch = Vec::with_capacity(128);
                let mut tun_batch = Vec::new();
                let mut drained_jitter = Vec::with_capacity(32);
                let mut egress_batch = Vec::with_capacity(32);
                let mut udp_scratch = Vec::with_capacity(32);
                let mut gso = yip_io::poll::GsoScratch::new();
                let mut ack_compressor = yip_io::ack_coalesce::AckCompressor::new();

                loop {
                    if stopping() {
                        break;
                    }

                    // A mode change (#564): close the AF_XDP sockets once
                    // their rings are drained, or take the new ones.
                    if let Some(cmds) = &xdp_cmds {
                        while let Ok(cmd) = cmds.try_recv() {
                            match cmd {
                                ShardXdpCmd::Release(ack) => {
                                    xdp_release = Some(start_release(
                                        shard_id,
                                        xdp_path.as_mut(),
                                        &mut xdp_summary,
                                        &mut manager.xdp_state,
                                        &xdp_ifname,
                                        std::time::Instant::now(),
                                        ack,
                                    ));
                                }
                                ShardXdpCmd::Install(install) => {
                                    let XdpInstall {
                                        path,
                                        summary,
                                        counters,
                                        ifname,
                                        mode,
                                        inactive,
                                        ack,
                                    } = *install;
                                    // A release still pending would close
                                    // the new sockets.
                                    xdp_release = None;
                                    xdp_path = path;
                                    xsk_fds =
                                        xdp_path.as_ref().map(XdpPath::fds).unwrap_or_default();
                                    for &fd in &xsk_fds {
                                        if let Err(e) = poller.add(fd, fd as u64) {
                                            eprintln!(
                                                "yipd: warning: driver=xdp: shard {shard_id}: \
                                                 cannot wait on AF_XDP socket {fd}: {e}"
                                            );
                                        }
                                    }
                                    xsk_armed = true;
                                    xdp_counters = xdp_path
                                        .as_ref()
                                        .map(|p| std::sync::Arc::clone(p.counters()));
                                    xdp_ifname.clone_from(&ifname);
                                    xdp_summary = summary;
                                    if let Some(p) = xdp_path.as_mut() {
                                        p.publish_kernel_stats();
                                    }
                                    publish_installed(
                                        shard_id,
                                        &mut manager.xdp_state,
                                        xdp_summary.as_ref(),
                                        counters.as_ref(),
                                        &ifname,
                                        mode,
                                        inactive.as_deref(),
                                    );
                                    let _ = ack.send(());
                                }
                            }
                        }
                    }
                    if xdp_release.is_some() {
                        let (rx_ready, in_flight) = xdp_path.as_mut().map_or((false, false), |p| {
                            p.service();
                            (p.rx_ready(), p.tx_in_flight())
                        });
                        if xdp_release
                            .as_ref()
                            .is_some_and(|r| r.due(rx_ready, in_flight, std::time::Instant::now()))
                        {
                            if let Some(mut p) = xdp_path.take() {
                                for &fd in &xsk_fds {
                                    let _ = poller.disarm(fd);
                                }
                                p.publish_kernel_stats();
                                // Dropping the path closes the sockets.
                            }
                            xsk_fds.clear();
                            xdp_counters = None;
                            if let Some(r) = xdp_release.take() {
                                let _ = r.ack.send(());
                            }
                        }
                    }

                    let is_busy_polling = auto_poller.should_busy_poll(std::time::Instant::now());
                    // Frames left on an AF_XDP TX ring (copy mode sends 32 per
                    // kick) need another kick: do not sleep on them.
                    let xsk_tx_backlog = xdp_path.as_mut().is_some_and(XdpPath::tx_pending);
                    let spin = reactor_spins(is_busy_polling, xsk_tx_backlog);
                    if let Some(arm) = xsk_arm_change(spin, xsk_armed, &xsk_fds) {
                        // A failed re-arm is retried by the next change and
                        // must not stop the shard: say so once.
                        if let Some(e) = rearm_xsk(arm, &xsk_fds, |a, fd| {
                            if a {
                                poller.rearm(fd, fd as u64)
                            } else {
                                poller.disarm(fd)
                            }
                        }) {
                            if first_time(&mut rearm_warned) {
                                eprintln!(
                                    "yipd: warning: driver=xdp: shard {shard_id}: epoll \
                                     re-arm of the AF_XDP sockets failed: {e}; continuing"
                                );
                            }
                        }
                        xsk_armed = arm;
                    }
                    let ready = if spin {
                        std::hint::spin_loop();
                        poller.wait(0)?
                    } else {
                        let timeout_ms = shard_wait_ms(
                            manager.next_scheduled_egress_delay_ms(cached_now_ms),
                            manager.next_copy_delay_ms(cached_now_ms),
                        );
                        poller.wait(timeout_ms)?
                    };

                    if stopping() {
                        break;
                    }

                    // Consume a worker's wake before the inboxes are read
                    // below (step 3), so nothing it forwarded is missed.
                    take_shard0_wake(shard_id, ready.other, &shard0_wake);

                    // Refresh cached_now_ms upon reactor wakeup
                    cached_now_ms = clock.read(std::time::Instant::now());

                    // AF_XDP: return completed TX chunks, kick a TX ring the
                    // kernel has not emptied.
                    if let Some(p) = xdp_path.as_mut() {
                        p.service();
                    }

                    // Drain scheduled micro-jitter datagrams due on wakeup and transmit to socket
                    drained_jitter.clear();
                    manager.drain_scheduled_egress(cached_now_ms, &mut drained_jitter);
                    let _ = send_udp_if_any(&mut xdp_path, sock_fd, &mut drained_jitter, &mut gso);

                    let xsk_rx_ready = xsk_rx_pending(ready.other, || {
                        xdp_path.as_mut().is_some_and(XdpPath::rx_ready)
                    });
                    let ready_none = !ready.udp && !ready.tun && !xsk_rx_ready;
                    let mut packets_this_iter: u64 = 0;

                    // 1. Drain the AF_XDP RX rings and the kernel UDP socket
                    // (which still gets whatever the redirect passes) via on_udp
                    let received = drain_udp_rx(
                        xsk_rx_ready,
                        ready.udp,
                        MAX_UDP_BATCHES,
                        |step| match step {
                            RxStep::Xsk => Ok(xdp_path.as_mut().map_or(0, |p| {
                                p.recv_into(&mut rx_buffers[..], &mut rx_datagrams[..])
                            })),
                            RxStep::Kernel => {
                                let r =
                                    batch_sock.recvmmsg_batch(&mut rx_buffers, &mut rx_datagrams);
                                if let (Ok(n), Some(c)) = (&r, &xdp_counters) {
                                    c.rx_kernel.fetch_add(*n as u64, Ordering::Relaxed);
                                }
                                r
                            }
                            RxStep::Handle(count) => {
                                for i in 0..count {
                                    let dg = &rx_datagrams[i];
                                    let payload = &rx_buffers[i][..dg.len];

                                    count_packets(
                                        &mut clock,
                                        1,
                                        &mut cached_now_ms,
                                        std::time::Instant::now,
                                    );
                                    let out = match manager.on_udp_for_shard(
                                        shard_id,
                                        dg.src,
                                        payload,
                                        cached_now_ms,
                                    ) {
                                        crate::peer_manager::ShardUdpOutcome::ForwardToShard0 => {
                                            if let Some(Some(ref tx)) = tx_channels.first() {
                                                let _ = forward_to_shard0(
                                                    tx,
                                                    ShardMsg::PeerDatagram(
                                                        payload.to_vec(),
                                                        dg.src,
                                                    ),
                                                    manager.is_rendezvous_src(dg.src),
                                                    &shard0_wake,
                                                );
                                            }
                                            continue;
                                        }
                                        crate::peer_manager::ShardUdpOutcome::Local(out) => out,
                                    };
                                    handle_dispatch_out(
                                        out,
                                        tun_fd,
                                        has_vnet_hdr(vnet_len),
                                        &mut coalescer,
                                        (sock_fd, &mut xdp_path),
                                        &mut gso,
                                        &mut udp_scratch,
                                    );
                                    share_with_shards(&mut manager, &tx_channels);
                                }
                                Ok(0)
                            }
                        },
                    )?;
                    if let Some(n) = received {
                        packets_this_iter = n;
                        if has_vnet_hdr(vnet_len) {
                            if let Some(frame) = coalescer.flush() {
                                let _ = yip_io::epoll::write_fd(tun_fd, frame);
                            }
                        }
                    }

                    share_with_shards(&mut manager, &tx_channels);

                    // 2. Drain local TUN queue fd
                    if ready.tun {
                        let dispatch_pkt =
                            |pkt: &[u8],
                             now_ms: u64,
                             mgr: &mut crate::peer_manager::PeerManager,
                             tx_chans: &[Option<
                                yip_io::spsc::SpscProducer<OutboundPacket, 8192>,
                            >],
                             egress_buf: &mut Vec<yip_io::poll::EgressDatagram>,
                             gso_scratch: &mut yip_io::poll::GsoScratch,
                             xdp: &mut Option<XdpPath>| {
                                match tun_packet_step(mgr.is_tun_target_established(pkt), shard_id)
                                {
                                    TunPacketStep::StartSession => {
                                        let egress = mgr.on_tun(pkt, now_ms);
                                        egress_buf.clear();
                                        egress_buf.extend_from_slice(egress);
                                        let send_fd = select_egress_socket(
                                            &sock,
                                            &egress_pool,
                                            pkt,
                                            is_tap,
                                            egress_buf,
                                        )
                                        .as_raw_fd();
                                        let _ = send_udp(xdp, send_fd, egress_buf, gso_scratch);
                                        mgr.recycle(&mut gso_scratch.recycle);
                                        share_with_shards(mgr, tx_chans);
                                        return;
                                    }
                                    TunPacketStep::PassToShardZero => {
                                        if let Some(Some(ref tx)) = tx_chans.first() {
                                            push_spsc(tx, ShardMsg::Packet(pkt.to_vec()));
                                        }
                                        return;
                                    }
                                    TunPacketStep::Send => {}
                                }

                                mgr.on_tun_into(pkt, now_ms, egress_buf);
                                if egress_buf.len() >= yip_io::batch::BATCH_SIZE {
                                    let send_fd = select_egress_socket(
                                        &sock,
                                        &egress_pool,
                                        pkt,
                                        is_tap,
                                        egress_buf,
                                    )
                                    .as_raw_fd();
                                    let _ = send_udp(xdp, send_fd, egress_buf, gso_scratch);
                                    mgr.recycle(&mut gso_scratch.recycle);
                                }
                            };

                        for _ in 0..yip_io::poll::MAX_TUN_READS_PER_WAKE {
                            match yip_io::epoll::read_fd(tun_fd, &mut tun_buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    if n > vnet_len {
                                        if vnet_len > 0
                                            && yip_io::tun_offload::split_gro(
                                                &tun_buf[..n],
                                                &mut split_out,
                                                &mut split_offs,
                                            )
                                        {
                                            for &(s, l) in &split_offs {
                                                packets_this_iter =
                                                    packets_this_iter.wrapping_add(1);
                                                count_packets(
                                                    &mut clock,
                                                    1,
                                                    &mut cached_now_ms,
                                                    std::time::Instant::now,
                                                );
                                                let now_ms = cached_now_ms;
                                                ack_compressor.push(&split_out[s..s + l], |p| {
                                                    dispatch_pkt(
                                                        p,
                                                        now_ms,
                                                        &mut manager,
                                                        &tx_channels,
                                                        &mut egress_batch,
                                                        &mut gso,
                                                        &mut xdp_path,
                                                    );
                                                });
                                            }
                                        } else {
                                            packets_this_iter = packets_this_iter.wrapping_add(1);
                                            count_packets(
                                                &mut clock,
                                                1,
                                                &mut cached_now_ms,
                                                std::time::Instant::now,
                                            );
                                            let now_ms = cached_now_ms;
                                            ack_compressor.push(&tun_buf[vnet_len..n], |p| {
                                                dispatch_pkt(
                                                    p,
                                                    now_ms,
                                                    &mut manager,
                                                    &tx_channels,
                                                    &mut egress_batch,
                                                    &mut gso,
                                                    &mut xdp_path,
                                                );
                                            });
                                        }
                                    }
                                }
                                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(e) => {
                                    eprintln!("yipd-shard-{shard_id}: tun read error: {e}");
                                    break;
                                }
                            }
                        }

                        let now_ms = cached_now_ms;
                        ack_compressor.flush(|p| {
                            dispatch_pkt(
                                p,
                                now_ms,
                                &mut manager,
                                &tx_channels,
                                &mut egress_batch,
                                &mut gso,
                                &mut xdp_path,
                            );
                        });
                        manager.finish_tun(cached_now_ms, &mut egress_batch);
                        if !egress_batch.is_empty() {
                            let send_fd = select_egress_socket(
                                &sock,
                                &egress_pool,
                                &tun_buf[vnet_len..],
                                is_tap,
                                &egress_batch,
                            )
                            .as_raw_fd();
                            let _ = send_udp(&mut xdp_path, send_fd, &mut egress_batch, &mut gso);
                            manager.recycle(&mut gso.recycle);
                        }
                    }

                    // 3. Drain incoming SPSC inboxes
                    for rx in &rx_channels {
                        let mut drained_total: usize = 0;
                        while drained_total < 512 {
                            spsc_batch.clear();
                            let count = rx.drain_batch(&mut spsc_batch, 128);
                            if count == 0 {
                                break;
                            }
                            drained_total = drained_total.saturating_add(count);
                            packets_this_iter = packets_this_iter.wrapping_add(count as u64);
                            count_packets(
                                &mut clock,
                                u32::try_from(count).unwrap_or(u32::MAX),
                                &mut cached_now_ms,
                                std::time::Instant::now,
                            );
                            for msg in &spsc_batch {
                                match msg {
                                    ShardMsg::Packet(pkt) => {
                                        match tun_packet_step(
                                            manager.is_tun_target_established(pkt),
                                            shard_id,
                                        ) {
                                            TunPacketStep::StartSession => {
                                                let egress = manager.on_tun(pkt, cached_now_ms);
                                                egress_batch.clear();
                                                egress_batch.extend_from_slice(egress);
                                                let send_fd = select_egress_socket(
                                                    &sock,
                                                    &egress_pool,
                                                    pkt,
                                                    is_tap,
                                                    &egress_batch,
                                                )
                                                .as_raw_fd();
                                                let _ = send_udp(
                                                    &mut xdp_path,
                                                    send_fd,
                                                    &mut egress_batch,
                                                    &mut gso,
                                                );
                                                manager.recycle(&mut gso.recycle);
                                                share_with_shards(&mut manager, &tx_channels);
                                            }
                                            // Only shard 0 starts sessions, and only it is sent such packets.
                                            TunPacketStep::PassToShardZero => {}
                                            TunPacketStep::Send => {
                                                manager.on_tun_into(
                                                    pkt,
                                                    cached_now_ms,
                                                    &mut egress_batch,
                                                );
                                                if egress_batch_full(egress_batch.len()) {
                                                    let send_fd = select_egress_socket(
                                                        &sock,
                                                        &egress_pool,
                                                        pkt,
                                                        is_tap,
                                                        &egress_batch,
                                                    )
                                                    .as_raw_fd();
                                                    let _ = send_udp(
                                                        &mut xdp_path,
                                                        send_fd,
                                                        &mut egress_batch,
                                                        &mut gso,
                                                    );
                                                    manager.recycle(&mut gso.recycle);
                                                }
                                            }
                                        }
                                        share_with_shards(&mut manager, &tx_channels);
                                    }
                                    ShardMsg::SessionEpoch(_) => {
                                        apply_peer_msg(&mut manager, msg, cached_now_ms);
                                    }
                                    ShardMsg::DataFrom { peer_pk, addr } => {
                                        manager.data_from(peer_pk, *addr, cached_now_ms);
                                    }
                                    ShardMsg::PeerRoamed { .. }
                                    | ShardMsg::EpochConfirmed { .. }
                                    | ShardMsg::SessionDropped(_) => {
                                        apply_peer_msg(&mut manager, msg, cached_now_ms);
                                    }
                                    ShardMsg::ForceRekey { peer_pk, conn_tag } => {
                                        manager.force_shard_rekey(
                                            peer_pk,
                                            *conn_tag,
                                            cached_now_ms,
                                        );
                                    }
                                    ShardMsg::PeerDatagram(bytes, src)
                                    | ShardMsg::HandshakeForward(bytes, src) => {
                                        let out = manager.on_udp(*src, bytes, cached_now_ms);
                                        handle_dispatch_out(
                                            out,
                                            tun_fd,
                                            vnet_len > 0,
                                            &mut coalescer,
                                            (sock_fd, &mut xdp_path),
                                            &mut gso,
                                            &mut udp_scratch,
                                        );
                                        share_with_shards(&mut manager, &tx_channels);
                                    }
                                    ShardMsg::SharedControl(msg) => {
                                        let out = manager.on_shared_control(msg, cached_now_ms);
                                        handle_dispatch_out(
                                            out,
                                            tun_fd,
                                            vnet_len > 0,
                                            &mut coalescer,
                                            (sock_fd, &mut xdp_path),
                                            &mut gso,
                                            &mut udp_scratch,
                                        );
                                        share_with_shards(&mut manager, &tx_channels);
                                    }
                                    ShardMsg::PathHint(msg) => {
                                        manager.on_shared_path_hint(msg, cached_now_ms);
                                    }
                                    ShardMsg::PeerRemoval(_)
                                    | ShardMsg::RemovePeer(_)
                                    | ShardMsg::ConfigReload(_)
                                    | ShardMsg::ReloadConfig(_)
                                    | ShardMsg::CtrlRoutesV4 { .. }
                                    | ShardMsg::CtrlYieldV4(_)
                                    | ShardMsg::NetmapDelta(_)
                                    | ShardMsg::CtrlPeerReleased { .. }
                                    | ShardMsg::TrafficDefense(_)
                                    | ShardMsg::FecConfig(_)
                                    | ShardMsg::SplitTunnel(_) => {
                                        apply_peer_msg(&mut manager, msg, cached_now_ms);
                                    }
                                    ShardMsg::RelayVia { .. }
                                    | ShardMsg::RelayAddrs(_)
                                    | ShardMsg::NatProbeAddrs(_)
                                    | ShardMsg::CertRoutesV4 { .. } => {
                                        apply_peer_msg(&mut manager, msg, cached_now_ms);
                                    }
                                }
                            }
                        }
                        manager.finish_tun(cached_now_ms, &mut egress_batch);
                        if !egress_batch.is_empty() {
                            let send_fd = select_egress_socket(
                                &sock,
                                &egress_pool,
                                &tun_buf[vnet_len..],
                                is_tap,
                                &egress_batch,
                            )
                            .as_raw_fd();
                            let _ = send_udp(&mut xdp_path, send_fd, &mut egress_batch, &mut gso);
                            manager.recycle(&mut gso.recycle);
                        }
                        if vnet_len > 0 {
                            if let Some(frame) = coalescer.flush() {
                                let _ = yip_io::epoll::write_fd(tun_fd, frame);
                            }
                        }
                    }

                    if packets_this_iter > 0 {
                        auto_poller
                            .record_packet_burst(std::time::Instant::now(), packets_this_iter);
                    }

                    share_with_shards(&mut manager, &tx_channels);

                    // Copies due on time alone go now, on every pass (busy or
                    // idle), not at the 50 ms tick: late, the peer has
                    // NACKed the gap first. The clock is read only when a
                    // copy is owed.
                    let copy_clock =
                        || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
                    if send_due_copies(&mut manager, copy_clock, &mut egress_batch) {
                        let _ = send_udp(&mut xdp_path, sock_fd, &mut egress_batch, &mut gso);
                        manager.recycle(&mut gso.recycle);
                    }

                    // 4. Cadence tick (feedback / keepalive / retransmit / cover)
                    // Coalesced to 20 Hz (50 ms interval) or every 2048 packets.
                    // Clock queries are throttled: only queried when idle (ready_none / packets_this_iter == 0)
                    // or when packet count advances past the batch mask threshold.
                    coalesced_timer.on_packets(packets_this_iter);
                    if (ready_none && packets_this_iter == 0)
                        || coalesced_timer.should_check_time(packets_this_iter)
                    {
                        let now = std::time::Instant::now();
                        cached_now_ms = u64::try_from(now.duration_since(start).as_millis())
                            .unwrap_or(u64::MAX);

                        if coalesced_timer.should_tick(now, packets_this_iter) {
                            if let Some(p) = xdp_path.as_mut() {
                                for ev in p.drain_events() {
                                    eprintln!("{}", next_hop_note(&xdp_ifname, &ev));
                                }
                                for note in p.drain_tx_notes() {
                                    eprintln!("{}", tx_ring_note(&xdp_ifname, &note));
                                }
                                if xdp_stats_due(now.duration_since(xdp_last_stats)) {
                                    xdp_last_stats = now;
                                    p.publish_kernel_stats();
                                    if let (0, Some(summary), Some(c)) =
                                        (shard_id, &xdp_summary, &xdp_counters)
                                    {
                                        publish_xdp_state(&mut manager.xdp_state, summary, c);
                                        if xdp_debug_due(
                                            xdp_debug,
                                            now.duration_since(xdp_last_debug),
                                        ) {
                                            xdp_last_debug = now;
                                            eprintln!("{}", xdp_counters_note(c));
                                        }
                                    }
                                }
                            }
                            if let Some(egress) = manager.tick(cached_now_ms) {
                                if !egress.is_empty() {
                                    egress_batch.clear();
                                    egress_batch.extend_from_slice(egress);
                                    let _ = send_udp(
                                        &mut xdp_path,
                                        sock_fd,
                                        &mut egress_batch,
                                        &mut gso,
                                    );
                                    manager.recycle(&mut gso.recycle);
                                }
                            }
                            manager.drain_tun(&mut tun_batch);
                            for inner in tun_batch.drain(..) {
                                write_tun(tun_fd, &inner, vnet_len > 0, &mut coalescer);
                            }
                            if vnet_len > 0 {
                                if let Some(frame) = coalescer.flush() {
                                    let _ = yip_io::epoll::write_fd(tun_fd, frame);
                                }
                            }
                            share_with_shards(&mut manager, &tx_channels);
                        }
                    }

                    manager.recycle(&mut gso.recycle);
                }

                Ok(())
            })?;
        handles.push(handle);
    }

    // `yipctl xdp set` (#564) is served here until the shards stop: only
    // shard 0 holds a sender, so its exit ends the loop too.
    if let (Some(coord), Some((tx, rx))) = (xdp_coord.as_mut(), xdp_switch) {
        drop(tx);
        crate::xdp_switch::serve(
            &rx,
            std::time::Duration::from_millis(200),
            stopping,
            || handles.iter().any(|h| h.is_finished()),
            |req| match req {
                Some(req) => coord.switch(req),
                None => coord.tick(),
            },
        );
    }

    // Detach before joining the shards, once they have finished or a stop
    // signal came: shard 0 puts the host's DNS back as it stops, which can
    // take longer than the process has.
    if xdp_coord.is_some() {
        wait_for_shards(&handles, yip_io::signal::stop_requested);
        drop(xdp_coord.take());
    }
    for handle in handles {
        match handle.join() {
            Ok(res) => res?,
            Err(_) => return Err(io::Error::other("shard worker panicked")),
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::str::FromStr;

    /// The peer a session message is about, and whether it is an epoch or
    /// a confirmation: teardowns, removals and other messages are about no
    /// peer's session here.
    #[test]
    fn session_messages_name_their_peer() {
        let p = [7u8; 32];
        let confirm = ShardMsg::EpochConfirmed {
            peer_pk: p,
            conn_tag: 3,
            direct: true,
        };
        let roam = ShardMsg::PeerRoamed {
            peer_pk: p,
            addr: "198.51.100.3:443".parse().unwrap(),
        };
        assert_eq!(session_peer(&confirm), Some(p));
        assert_eq!(session_peer(&roam), Some(p));
        assert_eq!(session_peer(&ShardMsg::SessionDropped(p)), None);
        assert_eq!(session_peer(&ShardMsg::PeerRemoval(p)), None);
        assert_eq!(epoch_or_confirm(&confirm), Some((p, false)));
        assert_eq!(epoch_or_confirm(&roam), None);
        assert_eq!(epoch_or_confirm(&ShardMsg::SessionDropped(p)), None);
        let epoch = ShardMsg::SessionEpoch(Box::new(SessionEpochMsg {
            peer_pk: p,
            send_key: [1; 32],
            recv_key: [1; 32],
            auth_key: [1; 16],
            hp_key: [1; 16],
            endpoint: None,
            confirmed_endpoint: None,
            confirmed: true,
            replay: yip_crypto::SharedReplay::for_peer_shards(2),
            relay: false,
            cert_routes_v4: Vec::new(),
            cert_routes_v4_withheld: false,
        }));
        assert_eq!(session_peer(&epoch), Some(p));
        assert_eq!(epoch_or_confirm(&epoch), Some((p, true)));
    }

    /// Whether `wake`'s fd is readable now (a wake is pending).
    fn woken(wake: &yip_io::epoll::EventWake) -> bool {
        let ep = yip_io::epoll::Epoll::create().unwrap();
        ep.add(wake.fd(), 1).unwrap();
        let mut ready = Vec::new();
        ep.wait_tokens(0, &mut ready).unwrap();
        !ready.is_empty()
    }

    /// A worker's forward wakes shard 0, unless it came from a relay or
    /// was not queued (#558).
    #[test]
    fn a_forward_to_shard0_wakes_it_unless_relayed() {
        let src: SocketAddr = "192.0.2.1:9".parse().unwrap();
        let msg = || ShardMsg::PeerDatagram(vec![1, 2, 3], src);
        let (tx, rx) = yip_io::spsc::spsc_channel::<OutboundPacket, 2>();
        let wake = yip_io::epoll::EventWake::new().unwrap();
        assert!(forward_to_shard0(&tx, msg(), true, &wake));
        assert!(!woken(&wake), "relayed: no wake");
        assert!(forward_to_shard0(&tx, msg(), false, &wake));
        assert!(woken(&wake), "direct: wakes shard 0");
        wake.drain();
        // The ring (capacity 2) is full now: not queued, no wake.
        assert!(!forward_to_shard0(&tx, msg(), false, &wake));
        assert!(!woken(&wake), "not queued: no wake");
        drop(rx);
    }

    /// Only shard 0, and only when its wake fd was reported, consumes it.
    #[test]
    fn only_shard0_consumes_a_reported_wake() {
        let wake = yip_io::epoll::EventWake::new().unwrap();
        wake.wake();
        take_shard0_wake(1, true, &wake);
        assert!(woken(&wake), "a worker shard leaves it");
        take_shard0_wake(0, false, &wake);
        assert!(woken(&wake), "not reported: left for the next wait");
        take_shard0_wake(0, true, &wake);
        assert!(!woken(&wake), "consumed");
        wake.wake();
        assert!(woken(&wake), "the next wake writes again");
    }

    #[test]
    fn xdp_startup_note_names_what_was_bound_or_why_not() {
        // #531: a working data path names the interface, queues, bind and
        // attach modes, and which shard reads which queue.
        let summary = XdpSummary {
            ifname: "ens5".to_string(),
            configured_mode: crate::control::XdpMode::Native,
            bound_mode: XskBindMode::Copy,
            zero_copy_queues: vec![],
            attached_mode: "native",
            tx_budget: 2048,
            queues: 2,
            shard_queues: vec![vec![0], vec![1], vec![]],
            chunk_size: 4096,
            chunks_per_queue: 4096,
            multi_buffer: true,
            need_wakeup: true,
            frags_program: true,
            frags_refused: None,
            native_refused: None,
            zero_copy_refused: None,
            prog_id: None,
        };
        let up = xdp_startup_note(Some("ens5"), Some("native"), Some(Ok(&summary)));
        assert_eq!(
            up,
            "yipd: driver=xdp (xdp_mode=native): AF_XDP data path on ens5: 2 RX queues, \
             4096-byte chunks, sockets bound in copy mode (multi-buffer, need-wakeup), XDP \
             program attached in native mode (frags-aware), 2048 frames per TX kick; queues \
             by shard: shard 0: 0; shard 1: 1; shard 2: none (kernel socket only)"
        );
        // A kernel without multi-buffer or need-wakeup, and a program
        // loaded without frags: the line says so.
        let old = XdpSummary {
            multi_buffer: false,
            need_wakeup: false,
            frags_program: false,
            frags_refused: None,
            queues: 1,
            chunk_size: 2048,
            configured_mode: crate::control::XdpMode::Generic,
            attached_mode: "generic",
            ..summary.clone()
        };
        let up = xdp_startup_note(Some("ens5"), Some("generic"), Some(Ok(&old)));
        assert!(
            up.contains(
                "1 RX queue, 2048-byte chunks, sockets bound in copy mode (single-buffer), \
                 XDP program attached in generic mode (single-buffer program),"
            ),
            "{up}"
        );
        // A refused frags-aware program is named.
        let no_frags = XdpSummary {
            frags_program: false,
            frags_refused: Some("Invalid argument (os error 22)".to_string()),
            ..summary.clone()
        };
        let up = xdp_startup_note(Some("ens5"), Some("native"), Some(Ok(&no_frags)));
        assert!(
            up.contains(
                "(single-buffer program; frags-aware refused: Invalid argument (os error 22))"
            ),
            "{up}"
        );
        // Auto mode that fell back to generic says why native was refused.
        let fell_back = XdpSummary {
            configured_mode: crate::control::XdpMode::Auto,
            attached_mode: "generic",
            frags_program: false,
            native_refused: Some("Numerical result out of range (os error 34)".to_string()),
            ..summary.clone()
        };
        let up = xdp_startup_note(Some("ens5"), None, Some(Ok(&fell_back)));
        assert!(
            up.contains(
                "XDP program attached in generic mode (single-buffer program; native refused: \
                 Numerical result out of range (os error 34)), 2048 frames"
            ),
            "{up}"
        );
        // A mixed bind says so and names the zero-copy queues, not the
        // last queue's mode.
        let mixed = XdpSummary {
            zero_copy_queues: vec![1],
            ..summary.clone()
        };
        let up = xdp_startup_note(Some("ens5"), Some("native"), Some(Ok(&mixed)));
        assert!(
            up.contains(
                "sockets bound in mixed mode (zero-copy on queues 1, copy on the rest, \
                 multi-buffer"
            ),
            "{up}"
        );
        let all_zc = XdpSummary {
            bound_mode: XskBindMode::ZeroCopy,
            zero_copy_queues: vec![0, 1],
            ..summary.clone()
        };
        let up = xdp_startup_note(Some("ens5"), Some("native"), Some(Ok(&all_zc)));
        assert!(
            up.contains("sockets bound in zero-copy mode (multi-buffer"),
            "{up}"
        );
        // A zero-copy bind that stayed busy: said once, not "zero-copy
        // bind refused: zero-copy bind busy".
        let busy = XdpSummary {
            zero_copy_refused: Some(
                "busy (Device or resource busy (os error 16)), so bound in copy mode".to_string(),
            ),
            ..summary.clone()
        };
        let up = xdp_startup_note(Some("ens5"), Some("native"), Some(Ok(&busy)));
        assert!(
            up.contains(
                "(zero-copy bind refused: busy (Device or resource busy (os error 16)), so \
                 bound in copy mode)"
            ),
            "{up}"
        );
        assert_eq!(up.matches("zero-copy").count(), 1, "{up}");
        // A refused zero-copy bind is named.
        let refused = XdpSummary {
            zero_copy_refused: Some("Invalid argument (os error 22)".to_string()),
            ..summary.clone()
        };
        let up = xdp_startup_note(Some("ens5"), Some("native"), Some(Ok(&refused)));
        assert!(
            up.contains(
                "2048 frames per TX kick (zero-copy bind refused: Invalid argument (os error \
                 22)); queues by shard:"
            ),
            "{up}"
        );

        // #529: when it cannot come up, the line says why and that the tunnel
        // runs on the kernel UDP socket.
        let err = io::Error::new(
            io::ErrorKind::PermissionDenied,
            "queue 0: socket(AF_XDP): denied",
        );
        let failed = xdp_startup_note(Some("ens5"), None, Some(Err(&err)));
        assert!(
            failed.starts_with("yipd: warning: driver=xdp (xdp_mode=auto): "),
            "{failed}"
        );
        assert!(
            failed.contains("AF_XDP setup on ens5 failed: queue 0: socket(AF_XDP): denied"),
            "{failed}"
        );

        let no_if = xdp_startup_note(None, Some("native"), None);
        assert!(no_if.contains("no xdp_ifname set"), "{no_if}");

        let ifname_only =
            xdp_settings_ignored_note(false, Some("a0"), Some("eth1"), None).expect("a note");
        assert!(
            ifname_only.starts_with("yipd: warning: xdp_ifname=a0 ignored: "),
            "{ifname_only}"
        );
        let env_only =
            xdp_settings_ignored_note(false, None, Some("eth1"), Some("generic")).expect("a note");
        assert!(
            env_only.starts_with("yipd: warning: YIP_XDP_IFNAME=eth1, xdp_mode=generic ignored: "),
            "{env_only}"
        );
        // Nothing set, or AF_XDP switched on (the startup note covers it):
        // no ignored-settings line.
        assert_eq!(xdp_settings_ignored_note(false, None, None, None), None);
        assert_eq!(
            xdp_settings_ignored_note(true, Some("a0"), None, Some("native")),
            None
        );

        for note in [&failed, &no_if, &ifname_only, &env_only] {
            assert!(note.contains("no XDP program is attached"), "{note}");
            assert!(
                note.ends_with("tunnel traffic uses the kernel UDP socket"),
                "{note}"
            );
        }
    }

    #[test]
    fn tx_ring_notes_name_the_queue_the_cause_and_the_stranded_datagrams() {
        let kick = TxRingNote::Stalled {
            queue: 3,
            cause: TxStallCause::KickError("Network is down (os error 100)".to_string()),
            stranded: 7,
        };
        assert_eq!(
            tx_ring_note("ens5", &kick),
            "yipd: driver=xdp: TX ring of queue 3 on ens5 stalled (the TX kick failed: \
             Network is down (os error 100)); 7 datagrams left with the kernel; sending on \
             the kernel UDP socket until it drains (noted at most once a minute)"
        );
        let wedged = TxRingNote::Stalled {
            queue: 0,
            cause: TxStallCause::NoProgress,
            stranded: 0,
        };
        assert!(tx_ring_note("ens5", &wedged).contains(
            "queue 0 on ens5 stalled (the kernel completed nothing for 2 s, nor after a \
             nudge); 0 datagrams"
        ));
        assert!(tx_ring_note(
            "ens5",
            &TxRingNote::ChunksLost {
                queue: 1,
                chunks: 2048
            }
        )
        .contains("never completed any of queue 1's 2048 TX chunks on ens5"));
        assert_eq!(
            tx_ring_note("ens5", &TxRingNote::Draining { queue: 3 }),
            "yipd: driver=xdp: TX ring of queue 3 on ens5 completes frames again; back on AF_XDP"
        );
    }

    #[test]
    fn next_hop_notes_name_the_mac_and_the_way() {
        let resolved = NextHopEvent::Resolved {
            dst: "198.51.100.2".parse().unwrap(),
            via: Some("10.51.1.1".parse().unwrap()),
            mac: [0x02, 0, 0, 0, 0, 0x0a],
            src: "10.51.1.2".parse().unwrap(),
        };
        assert_eq!(
            next_hop_note("a0", &resolved),
            "yipd: driver=xdp: frames to 198.51.100.2 go to 02:00:00:00:00:0a (via 10.51.1.1) \
             on a0, from 10.51.1.2"
        );
        let pending = NextHopEvent::Unresolved {
            dst: "198.51.100.2".parse().unwrap(),
            reason: "no neighbour entry for next hop 10.51.1.1 yet".to_string(),
        };
        assert!(next_hop_note("a0", &pending).ends_with("using the kernel UDP socket for it"));
    }

    fn pseudo_key(seed: u64) -> [u8; 32] {
        let mut key = [0u8; 32];
        let mut state = seed;
        for i in 0..4 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            key[i * 8..(i + 1) * 8].copy_from_slice(&state.to_le_bytes());
        }
        key
    }

    /// A worker handles as many datagrams per turn as the poll driver:
    /// `MAX_UDP_BATCHES_PER_WAKE * MAX_DATAGRAM_BATCH`, in batches of 64.
    #[test]
    fn a_worker_receives_as_many_datagrams_per_turn_as_the_poll_driver() {
        use yip_io::{
            batch::BATCH_SIZE_64, poll::MAX_UDP_BATCHES_PER_WAKE as B, MAX_DATAGRAM_BATCH as D,
        };
        assert_ne!(B * D, B + D);
        assert_eq!(MAX_UDP_BATCHES * BATCH_SIZE_64, B * D);
    }

    #[test]
    fn shard_cores_start_at_the_offset_and_wrap() {
        assert_eq!(shard_core(0, 3, 12), 3);
        assert_eq!(shard_core(6, 3, 12), 9);
        assert_eq!(shard_core(6, 7, 12), 1);
        assert_eq!(shard_core(0, 5, 4), 1, "more shards than cores");
        assert_eq!(shard_core(usize::MAX, 2, 0), 0);
    }

    #[test]
    fn test_boundary_conditions() {
        let key = [42u8; 32];
        let mesh_addr = crate::addr::node_addr(&key);
        let non_mesh_addr = Ipv6Addr::from_str("2001:db8::1").unwrap();

        for shards in [0, 1] {
            assert_eq!(shard_for_pubkey(&key, shards), 0);
            assert_eq!(shard_for_addr(mesh_addr, shards), 0);
            assert_eq!(shard_for_addr(non_mesh_addr, shards), 0);
        }
    }

    #[test]
    fn test_pubkey_always_equals_node_addr() {
        let shard_counts = [2, 3, 4, 7, 8, 16, 32, 64];

        for i in 0..1000 {
            let key = pseudo_key(i);
            let addr = crate::addr::node_addr(&key);

            for &shards in &shard_counts {
                let pk_shard = shard_for_pubkey(&key, shards);
                let addr_shard = shard_for_addr(addr, shards);

                assert_eq!(
                    pk_shard, addr_shard,
                    "mismatch for seed {i} with {shards} shards"
                );
                assert!(
                    pk_shard < shards,
                    "shard index {pk_shard} out of bounds for {shards} shards"
                );
            }
        }
    }

    #[test]
    fn test_determinism() {
        let key = pseudo_key(999);
        let addr = crate::addr::node_addr(&key);

        for _ in 0..10 {
            assert_eq!(shard_for_pubkey(&key, 4), shard_for_pubkey(&key, 4));
            assert_eq!(shard_for_addr(addr, 4), shard_for_addr(addr, 4));
        }
    }

    #[test]
    fn test_uniformity_distribution() {
        let total = 10_000;
        let num_shards = 4;
        let mut counts = vec![0; num_shards];

        for i in 0..total {
            let key = pseudo_key(i as u64);
            let shard = shard_for_pubkey(&key, num_shards);
            counts[shard] += 1;
        }

        let expected = total / num_shards;
        for (shard, &count) in counts.iter().enumerate() {
            let diff = (count as isize - expected as isize).abs();
            // With 10,000 samples across 4 shards, expected is 2500 with std dev ~43.
            // 400 is ~9.3 std deviations, virtually impossible to fail randomly if uniform.
            assert!(
                diff < 400,
                "shard {shard} count {count} deviated too far from expected {expected}"
            );
        }

        // Test with 8 shards
        let num_shards = 8;
        let mut counts8 = vec![0; num_shards];
        for i in 0..total {
            let key = pseudo_key(i as u64);
            let shard = shard_for_pubkey(&key, num_shards);
            counts8[shard] += 1;
        }

        let expected8 = total / num_shards;
        for (shard, &count) in counts8.iter().enumerate() {
            let diff = (count as isize - expected8 as isize).abs();
            assert!(
                diff < 300,
                "shard {shard} count {count} deviated too far from expected {expected8}"
            );
        }
    }

    #[test]
    fn test_non_mesh_addresses_graceful_handling() {
        let non_mesh_addrs = [
            Ipv6Addr::from_str("::1").unwrap(),
            Ipv6Addr::from_str("::").unwrap(),
            Ipv6Addr::from_str("2001:db8::1").unwrap(),
            Ipv6Addr::from_str("fe80::1234:5678:9abc:def0").unwrap(),
            Ipv6Addr::from_str("ff02::1").unwrap(),
        ];

        for &addr in &non_mesh_addrs {
            assert_eq!(shard_for_addr(addr, 0), 0);
            assert_eq!(shard_for_addr(addr, 1), 0);

            for shards in [2, 4, 8, 16] {
                let shard = shard_for_addr(addr, shards);
                assert!(
                    shard < shards,
                    "shard index {shard} out of bounds for {shards} shards"
                );
            }
        }
    }

    #[test]
    fn test_dst_for_packet_parsing() {
        // Test IPv6 packet parsing
        let mut v6_pkt = vec![0u8; 40];
        v6_pkt[0] = 0x60; // IPv6 version
        let target_v6: [u8; 16] = [
            0xfd, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0, 0, 0, 0, 0, 0, 1,
        ];
        v6_pkt[24..40].copy_from_slice(&target_v6);

        let parsed = dst_for_packet(&v6_pkt, false);
        assert_eq!(parsed, Some(Ipv6Addr::from(target_v6)));

        // Test IPv4 packet parsing
        let mut v4_pkt = vec![0u8; 20];
        v4_pkt[0] = 0x45; // IPv4 version
        let target_v4: [u8; 4] = [10, 0, 0, 2];
        v4_pkt[16..20].copy_from_slice(&target_v4);

        let parsed_v4 = dst_for_packet(&v4_pkt, false);
        assert_eq!(
            parsed_v4,
            Some(std::net::Ipv4Addr::from(target_v4).to_ipv6_mapped())
        );

        // Test TAP Ethernet framing with IPv6
        let mut tap_pkt = vec![0u8; 14 + 40];
        tap_pkt[12] = 0x86;
        tap_pkt[13] = 0xdd;
        tap_pkt[14] = 0x60;
        tap_pkt[14 + 24..14 + 40].copy_from_slice(&target_v6);

        let parsed_tap = dst_for_packet(&tap_pkt, true);
        assert_eq!(parsed_tap, Some(Ipv6Addr::from(target_v6)));
    }

    #[test]
    fn test_run_sharded_validation() {
        let text = "device=yip0\nlisten=127.0.0.1:0\n\
                    local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
                    peer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    peer_endpoint=127.0.0.1:51820\n";
        let config = Config::parse(text).unwrap();

        // 0 shards should fail
        assert!(run_sharded(config.clone(), 0).is_err());

        // Non-RawUdp transport should fail
        let quic_text = format!("{text}transport=quic\n");
        let quic_config = Config::parse(&quic_text).unwrap();
        assert!(run_sharded(quic_config, 2).is_err());
    }

    fn have_root() -> bool {
        std::process::Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim() == "0")
            .unwrap_or(false)
    }

    /// Serializes the tests that set the process-wide shutdown flag.
    static SHUTDOWN_FLAG: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn a_shutdown_request_stops_the_shards_until_it_is_reset() {
        let _flag = SHUTDOWN_FLAG
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_shutdown();
        assert!(!yip_io::signal::stop_requested(), "no signal in this test");
        assert!(!stopping());
        request_shutdown();
        assert!(stopping(), "a shutdown request alone stops them");
        reset_shutdown();
        assert!(!stopping());
    }

    #[test]
    fn only_shard_zero_runs_the_control_socket_and_takes_wakes() {
        assert!(is_shard_zero(0));
        assert!(!is_shard_zero(1));
        assert!(!is_shard_zero(7));
    }

    /// `wait_for_shards` on its own thread; `None` if it has not returned
    /// within `limit`.
    fn waited(
        handles: Vec<std::thread::JoinHandle<()>>,
        signalled: &'static std::sync::atomic::AtomicBool,
        limit: std::time::Duration,
    ) -> Option<std::time::Duration> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let start = std::time::Instant::now();
            wait_for_shards(&handles, || signalled.load(Ordering::Relaxed));
            let _ = tx.send(start.elapsed());
        });
        rx.recv_timeout(limit).ok()
    }

    #[test]
    fn the_shards_are_waited_for_until_they_finish_or_a_signal_comes() {
        use std::sync::atomic::AtomicBool;
        use std::time::Duration;
        static NEVER: AtomicBool = AtomicBool::new(false);
        static SIGNAL: AtomicBool = AtomicBool::new(false);
        let limit = Duration::from_secs(10);

        // Finished shards: no wait.
        let done = std::thread::spawn(|| {});
        while !done.is_finished() {
            std::thread::yield_now();
        }
        assert!(waited(vec![done], &NEVER, limit).is_some());

        // A shard still stopping is waited for: timed from before it
        // starts, so a late start of the waiting thread cannot hide it.
        let start = std::time::Instant::now();
        let slow = std::thread::spawn(|| std::thread::sleep(Duration::from_millis(300)));
        waited(vec![slow], &NEVER, limit).expect("returns once the shard is done");
        let took = start.elapsed();
        assert!(
            took >= Duration::from_millis(300),
            "returned after {took:?}"
        );

        // A shard that never stops is left behind once a signal comes.
        let (release, hold) = std::sync::mpsc::channel::<()>();
        let stuck = std::thread::spawn(move || {
            let _ = hold.recv();
        });
        SIGNAL.store(true, Ordering::Relaxed);
        assert!(waited(vec![stuck], &SIGNAL, limit).is_some());
        drop(release);
    }

    #[test]
    fn test_run_sharded_smoke_launch() {
        if !have_root() {
            eprintln!("skipping root-gated test_run_sharded_smoke_launch");
            return;
        }

        let _flag = SHUTDOWN_FLAG
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        reset_shutdown();

        let text = "device=yiptest_sh%d\nlisten=127.0.0.1:0\n\
                    local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
                    local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
                    peer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
                    peer_endpoint=127.0.0.1:51820\n";
        let config = Config::parse(text).unwrap();

        let handle = std::thread::spawn(move || run_sharded(config, 2));

        std::thread::sleep(std::time::Duration::from_millis(150));
        request_shutdown();

        let res = handle.join().expect("thread join");
        assert!(res.is_ok(), "run_sharded should exit cleanly on shutdown");
        reset_shutdown();
    }

    #[test]
    fn test_shard_for_packet_flow_pinning() {
        let mut pkt1 = vec![0u8; 40];
        pkt1[0] = 0x45; // IPv4
        pkt1[9] = 6; // TCP
        pkt1[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt1[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt1[20..22].copy_from_slice(&8080u16.to_be_bytes());
        pkt1[22..24].copy_from_slice(&443u16.to_be_bytes());

        let flow1 = crate::flow::FlowTuple::extract(&pkt1).unwrap();
        let expected_shard = (flow1.symmetric_flow_hash() as usize) % 4;

        assert_eq!(shard_for_packet(&pkt1, false, 4), expected_shard);
        assert_eq!(shard_for_packet(&pkt1, false, 1), 0);
        assert_eq!(shard_for_packet(&pkt1, false, 0), 0);

        // Different port pair -> different flow
        let mut pkt2 = pkt1.clone();
        pkt2[20..22].copy_from_slice(&9090u16.to_be_bytes());
        let flow2 = crate::flow::FlowTuple::extract(&pkt2).unwrap();
        assert_eq!(
            shard_for_packet(&pkt2, false, 4),
            (flow2.symmetric_flow_hash() as usize) % 4
        );
    }

    #[test]
    fn test_shard_for_packet_tap() {
        let mut tap_pkt = vec![0u8; 14 + 40];
        tap_pkt[12] = 0x08; // EtherType IPv4
        tap_pkt[13] = 0x00;
        tap_pkt[14] = 0x45; // IPv4
        tap_pkt[14 + 9] = 6; // TCP
        tap_pkt[14 + 12..14 + 16].copy_from_slice(&[192, 168, 1, 10]);
        tap_pkt[14 + 16..14 + 20].copy_from_slice(&[192, 168, 1, 20]);
        tap_pkt[14 + 20..14 + 22].copy_from_slice(&12345u16.to_be_bytes());
        tap_pkt[14 + 22..14 + 24].copy_from_slice(&80u16.to_be_bytes());

        let inner_flow = crate::flow::FlowTuple::extract(&tap_pkt[14..]).unwrap();
        let expected_shard = (inner_flow.symmetric_flow_hash() as usize) % 4;
        assert_eq!(shard_for_packet(&tap_pkt, true, 4), expected_shard);
    }

    #[test]
    fn test_shard_for_packet_bidirectional_symmetric() {
        let mut pkt_fwd = vec![0u8; 40];
        pkt_fwd[0] = 0x45;
        pkt_fwd[9] = 6; // TCP
        pkt_fwd[12..16].copy_from_slice(&[192, 168, 1, 10]);
        pkt_fwd[16..20].copy_from_slice(&[10, 0, 0, 1]);
        pkt_fwd[20..22].copy_from_slice(&54321u16.to_be_bytes());
        pkt_fwd[22..24].copy_from_slice(&443u16.to_be_bytes());

        let mut pkt_rev = vec![0u8; 40];
        pkt_rev[0] = 0x45;
        pkt_rev[9] = 6; // TCP
        pkt_rev[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt_rev[16..20].copy_from_slice(&[192, 168, 1, 10]);
        pkt_rev[20..22].copy_from_slice(&443u16.to_be_bytes());
        pkt_rev[22..24].copy_from_slice(&54321u16.to_be_bytes());

        for shards in [2, 3, 4, 7, 8, 16, 32] {
            assert_eq!(
                shard_for_packet(&pkt_fwd, false, shards),
                shard_for_packet(&pkt_rev, false, shards),
                "forward and reverse packets must route to identical shard for {shards} shards"
            );
        }
    }

    #[test]
    fn test_shard_for_packet_fallback() {
        // Non-IP packet (e.g. ARP or truncated)
        let arp_pkt = vec![0u8; 28];
        assert_eq!(shard_for_packet(&arp_pkt, false, 4), 0);

        // Fallback to destination IP if flow extraction fails (e.g. invalid IHL)
        let mut bad_v4 = vec![0u8; 20];
        bad_v4[0] = 0x44; // IPv4 with invalid IHL = 4 (16 bytes < 20)
        bad_v4[16..20].copy_from_slice(&[10, 0, 0, 2]);
        let dst_mapped = std::net::Ipv4Addr::new(10, 0, 0, 2).to_ipv6_mapped();
        let expected_shard = shard_for_addr(dst_mapped, 4);
        assert_eq!(shard_for_packet(&bad_v4, false, 4), expected_shard);
    }

    #[test]
    fn test_coalesced_timer_idle_and_traffic() {
        let mut timer =
            CoalescedTimer::with_interval_and_mask(std::time::Duration::from_millis(50), 2047);

        let t0 = std::time::Instant::now();
        // Initially at t0 with 0 packets -> 0 ms elapsed, should not tick
        assert!(!timer.should_tick(t0, 0));

        // Advance 40 ms while idle (< 50 ms) -> should not tick
        let t40 = t0 + std::time::Duration::from_millis(40);
        assert!(!timer.should_tick(t40, 0));

        // Advance 51 ms while idle (>= 50 ms) -> should tick at 20 Hz
        let t51 = t0 + std::time::Duration::from_millis(51);
        assert!(timer.should_tick(t51, 0));

        // Immediately after ticking, should not tick again
        assert!(!timer.should_tick(t51, 0));

        // Under traffic: packets arriving (unaligned count, e.g. 500 packets)
        let t_traffic_start = t51;
        timer.on_packets(500); // packet_count = 500 (not a multiple of 2048)
        let t_traffic_before_interval = t_traffic_start + std::time::Duration::from_millis(25);
        // < 50ms elapsed -> should not tick
        assert!(!timer.should_tick(t_traffic_before_interval, 500));

        // Advance past 50ms under active traffic (unaligned packet count)
        let t_traffic_after = t_traffic_start + std::time::Duration::from_millis(55);
        // Once >= 50ms elapsed, should tick reliably regardless of packet count or alignment
        assert!(timer.should_tick(t_traffic_after, 500));

        // Immediately after ticking, should not tick again
        assert!(!timer.should_tick(t_traffic_after, 500));

        // Additional traffic check: batch that skips multiple of 2048 (e.g. 2049 packets)
        timer.on_packets(2049);
        let t_traffic_next = t_traffic_after + std::time::Duration::from_millis(52);
        assert!(timer.should_tick(t_traffic_next, 2049));

        // Next check right after should not tick
        assert!(!timer.should_tick(t_traffic_next, 1));
    }

    /// A burst of `packets` handled while a fake clock advances 1 ms every
    /// `per_ms` packets; returns each packet's stamp and the clock reads made.
    fn stamp_burst(packets: u32, per_ms: u32) -> (Vec<u64>, Vec<u64>, u32) {
        let start = std::time::Instant::now();
        let mut clock = yip_io::poll::BurstClock::new(start, 0);
        let mut now_ms = clock.read(start);
        let (mut stamps, mut truth, mut reads) = (Vec::new(), Vec::new(), 0);
        for i in 0..packets {
            let at = start + std::time::Duration::from_millis(u64::from(i / per_ms));
            count_packets(&mut clock, 1, &mut now_ms, || {
                reads += 1;
                at
            });
            stamps.push(now_ms);
            truth.push(u64::from(i / per_ms));
        }
        (stamps, truth, reads)
    }

    /// Inbox batches count as their packets: a full one reads the clock, a
    /// small one waits for the next to make up the count.
    #[test]
    fn count_packets_moves_the_time_on_per_batch() {
        let start = std::time::Instant::now();
        let later = |ms| start + std::time::Duration::from_millis(ms);
        let mut clock = yip_io::poll::BurstClock::new(start, 1_000);
        let mut now_ms = clock.read(start);
        count_packets(&mut clock, 128, &mut now_ms, || later(7));
        assert_eq!(now_ms, 1_007);
        count_packets(&mut clock, 32, &mut now_ms, || later(9));
        assert_eq!(now_ms, 1_007, "32 packets do not read the clock");
        count_packets(&mut clock, 32, &mut now_ms, || later(12));
        assert_eq!(now_ms, 1_012, "64 do");
    }

    #[test]
    fn burst_clock_keeps_round_trip_samples_true() {
        // A sender's 300 ms burst inside one wakeup on a 62 ms path. Each
        // packet's feedback arrives 62 ms after it truly left; the sample is
        // taken against its stamp.
        let (stamps, truth, _) = stamp_burst(6_000, 20);
        let mut rtt = yip_transport::RttEstimator::new();
        let mut fed = 0;
        for (counter, (&stamp, &sent)) in (1u64..).zip(stamps.iter().zip(&truth)) {
            rtt.on_send(counter, stamp);
            // Feedback for every 100th packet.
            if counter % 100 == 0 {
                rtt.on_feedback(counter, sent + 62);
                fed += 1;
            }
        }
        assert!(fed > 50);
        let srtt = rtt.srtt_ms().unwrap();
        assert!(
            (62..=66).contains(&srtt),
            "srtt {srtt} ms on a 62 ms path; a clock frozen for the burst reads up to 362"
        );
        assert!(rtt.has_headroom(), "no queueing seen");
    }

    /// #547: the sharded loop sends due copies on every pass, ahead of the
    /// time check that throttles the cadence tick. Read from the source:
    /// moving the call back under `should_check_time` fails here.
    #[test]
    fn shard_loop_sends_copies_outside_the_time_check() {
        let src = include_str!("sharding.rs");
        let body = &src[..src.find("#[cfg(test)]\nmod tests").expect("test module")];
        let call = "if send_due_copies(&mut manager, copy_clock, &mut egress_batch)";
        assert_eq!(body.matches(call).count(), 1, "one call in the loop");
        let at = body.find(call).expect("the call");
        // The last drain of the pass is the one right before the call.
        let drained = body[..at]
            .rfind("share_with_shards(&mut manager, &tx_channels);")
            .expect("the drain");
        let check = at
            + body[at..]
                .find("coalesced_timer.should_check_time(packets_this_iter)")
                .expect("the time check after it");
        assert!(drained < at && at < check);
        // No time check between the drain and the call, and the cadence
        // tick's block only opens after it.
        assert!(!body[drained..at].contains("should_check_time"));
        assert!(
            body[at..check].contains("// 4. Cadence tick"),
            "the call sits before the cadence tick"
        );
    }

    #[test]
    fn test_coalesced_timer_should_check_time() {
        let mut timer =
            CoalescedTimer::with_interval_and_mask(std::time::Duration::from_millis(50), 2047);

        // When idle (0 packets in this iteration), should check time
        assert!(timer.should_check_time(0));

        // When traffic arrives in sub-batch amounts (< 2048), should NOT check time
        timer.on_packets(500);
        assert!(!timer.should_check_time(500));

        timer.on_packets(1547); // total 2047
        assert_eq!(timer.packet_count(), 2047);
        assert!(!timer.should_check_time(1547));

        // Exactly hits or crosses 2048 -> should check time
        timer.on_packets(1); // total 2048
        assert_eq!(timer.packet_count(), 2048);
        assert!(timer.should_check_time(1));

        // After should_tick updates last_check_packets, next packet should NOT check time
        let now = std::time::Instant::now();
        let _ = timer.should_tick(now, 1);
        timer.on_packets(1);
        assert!(!timer.should_check_time(1));

        // A large batch crossing 2048 threshold (e.g. 2049 packets)
        timer.on_packets(2049);
        assert!(timer.should_check_time(2049));
    }

    fn data(dst: SocketAddr) -> yip_io::poll::EgressDatagram {
        yip_io::poll::EgressDatagram {
            fate: 0,
            dst,
            bytes: vec![crate::handshake::PacketType::Data as u8, 0],
            df_clear: false,
        }
    }

    /// The peer answers a handshake where it came from, and nothing reads the
    /// pool's sockets.
    #[test]
    fn only_data_leaves_from_the_egress_pool() {
        let default = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pool =
            crate::port::bind_udp_egress_pool(SocketAddr::from(([127, 0, 0, 1], 0)), 2).unwrap();
        let dst: SocketAddr = "192.0.2.1:51820".parse().unwrap();
        let port = |s: &std::net::UdpSocket| s.local_addr().unwrap().port();
        for t in [
            crate::handshake::PacketType::HandshakeInit,
            crate::handshake::PacketType::HandshakeResp,
            crate::handshake::PacketType::HandshakeFrag,
            crate::handshake::PacketType::Control,
            crate::handshake::PacketType::EncryptedControl,
        ] {
            let mut dg = data(dst);
            dg.bytes[0] = t as u8;
            let chosen = select_egress_socket(&default, &pool, &[], false, &[dg.clone()]);
            assert_eq!(port(chosen), port(&default), "{t:?}");
        }
        // Both kinds of data: a peer with as many shards gets the steered one.
        for t in [
            crate::handshake::PacketType::Data,
            crate::handshake::PacketType::SteeredData,
        ] {
            let mut dg = data(dst);
            dg.bytes[0] = t as u8;
            let chosen = select_egress_socket(&default, &pool, &[], false, &[dg.clone()]);
            assert_ne!(port(chosen), port(&default), "{t:?}");
        }
    }

    /// A relay takes a node's packets only from the address it registered
    /// from, so a batch with one of them leaves from the listen port whole.
    #[test]
    fn a_batch_with_anything_for_a_relay_leaves_from_the_listen_port() {
        let default = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let pool =
            crate::port::bind_udp_egress_pool(SocketAddr::from(([127, 0, 0, 1], 0)), 2).unwrap();
        let direct = data("192.0.2.1:51820".parse().unwrap());
        let mut steered = direct.clone();
        steered.bytes[0] = crate::handshake::PacketType::SteeredData as u8;
        let mut relayed = data("192.0.2.2:51821".parse().unwrap());
        relayed.bytes.clear();
        yip_rendezvous::encode(
            &yip_rendezvous::Message::RelaySend {
                src: [1; 16],
                dst: [2; 16],
                payload: direct.bytes.clone(),
            },
            &mut relayed.bytes,
        );
        let from_pool = |batch: &[yip_io::poll::EgressDatagram]| {
            let chosen = select_egress_socket(&default, &pool, &[], false, batch);
            chosen.as_raw_fd() != default.as_raw_fd()
        };
        assert!(from_pool(&[
            direct.clone(),
            steered.clone(),
            direct.clone()
        ]));
        assert!(!from_pool(&[direct.clone(), relayed.clone()]));
        assert!(!from_pool(&[relayed, direct.clone(), steered]));
        assert!(!from_pool(&[]));
        // One address family does for all of it, too.
        let v6 = data("[2001:db8::1]:51820".parse().unwrap());
        assert!(!from_pool(&[direct, v6]));
    }

    /// Obfuscated datagrams all leave from the listen port, whatever their
    /// first byte happens to be.
    #[test]
    fn nothing_obfuscated_leaves_from_the_egress_pool() {
        let listen = SocketAddr::from(([127, 0, 0, 1], 0));
        let default = std::net::UdpSocket::bind(listen).unwrap();
        let pool = bind_egress_pool(listen, Some(2), true);
        let key = yip_obf::derive_key(&[7; 32]);
        let mut dg = data("192.0.2.1:51820".parse().unwrap());
        for _ in 0..8_192 {
            assert!(yip_obf::obfuscate_into(
                &key,
                crate::handshake::PacketType::Data as u8,
                &[0; 40],
                0,
                &mut dg.bytes,
            ));
            let chosen = select_egress_socket(&default, &pool, &[], false, &[dg.clone()]);
            assert_eq!(chosen.as_raw_fd(), default.as_raw_fd());
        }

        let pool = bind_egress_pool(listen, Some(2), false);
        assert_eq!(pool.len(), 2);
        assert!(pool.iter().all(|s| s.local_addr().unwrap().is_ipv4()));
        assert!(bind_egress_pool(listen, None, false).is_empty());
    }

    #[test]
    fn test_select_egress_socket_address_family_matching() {
        let v4_default = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind v4 default");
        let v4_pool = crate::port::bind_udp_egress_pool(SocketAddr::from(([127, 0, 0, 1], 0)), 2)
            .expect("bind v4 pool");

        let v6_dst: SocketAddr = "[2001:db8::1]:51820".parse().unwrap();
        let v4_dst: SocketAddr = "192.0.2.1:51820".parse().unwrap();

        // 1. When pool is IPv4 and peer destination is IPv6 -> safely falls back to default socket
        let selected = select_egress_socket(&v4_default, &v4_pool, &[], false, &[data(v6_dst)]);
        assert_eq!(
            selected.local_addr().unwrap().port(),
            v4_default.local_addr().unwrap().port(),
            "must fallback to default socket when destination is IPv6 but pool is IPv4"
        );

        // 2. When pool is IPv4 and peer destination is IPv4 -> selects socket from pool
        let selected = select_egress_socket(&v4_default, &v4_pool, &[], false, &[data(v4_dst)]);
        let selected_port = selected.local_addr().unwrap().port();
        assert!(
            selected_port == v4_pool[0].local_addr().unwrap().port()
                || selected_port == v4_pool[1].local_addr().unwrap().port(),
            "must select socket from pool when address families match"
        );

        // 3. When pool is IPv6 and peer destination is IPv6 -> selects socket from pool
        if let Ok(v6_default) = std::net::UdpSocket::bind("[::1]:0") {
            if let Ok(v6_pool) =
                crate::port::bind_udp_egress_pool(SocketAddr::from(([0u8; 16], 0)), 2)
            {
                let selected_v6 =
                    select_egress_socket(&v6_default, &v6_pool, &[], false, &[data(v6_dst)]);
                assert!(selected_v6.local_addr().unwrap().is_ipv6());
                let selected_v6_port = selected_v6.local_addr().unwrap().port();
                assert!(
                    selected_v6_port == v6_pool[0].local_addr().unwrap().port()
                        || selected_v6_port == v6_pool[1].local_addr().unwrap().port()
                );

                // 4. When pool is IPv6 and destination is IPv4 -> safely falls back to default socket
                let fallback_v4 =
                    select_egress_socket(&v6_default, &v6_pool, &[], false, &[data(v4_dst)]);
                assert_eq!(
                    fallback_v4.local_addr().unwrap().port(),
                    v6_default.local_addr().unwrap().port()
                );
            }
        }
    }

    #[test]
    fn test_10000_tcp_packets_monotonic_ordering() {
        let num_shards = 4;
        let mut queues: Vec<Vec<u32>> = vec![Vec::new(); num_shards];

        let mut pkt = vec![0u8; 44];
        pkt[0] = 0x45;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[10, 0, 0, 1]);
        pkt[16..20].copy_from_slice(&[10, 0, 0, 2]);
        pkt[20..22].copy_from_slice(&12345u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&80u16.to_be_bytes());

        let target_shard = shard_for_packet(&pkt, false, num_shards);

        // Send 10,000 packets of this flow
        for seq in 0..10_000u32 {
            pkt[24..28].copy_from_slice(&seq.to_be_bytes());
            pkt[40..44].copy_from_slice(&seq.to_be_bytes());

            let shard = shard_for_packet(&pkt, false, num_shards);
            assert_eq!(shard, target_shard, "all packets must pin to target shard");
            queues[shard].push(seq);
        }

        // Verify target shard queue received all 10,000 packets in strict monotonic order
        assert_eq!(queues[target_shard].len(), 10_000);
        for (i, &seq) in queues[target_shard].iter().enumerate() {
            assert_eq!(seq, i as u32, "monotonic order preserved at index {i}");
        }

        // Verify all other shards received 0 packets
        for (idx, q) in queues.iter().enumerate() {
            if idx != target_shard {
                assert_eq!(q.len(), 0, "other shard {idx} must receive 0 packets");
            }
        }
    }

    #[test]
    fn test_shard_for_fec_symbol_boundary() {
        let conn_tag = 0xdead_beef_1234_5678;
        assert_eq!(shard_for_fec_symbol(conn_tag, 42, 0), 0);
        assert_eq!(shard_for_fec_symbol(conn_tag, 42, 1), 0);
        assert_eq!(shard_for_wire_header(&[], 4), 0);
        assert_eq!(shard_for_wire_header(&[0u8; 9], 4), 0); // too short (< 10)
    }

    #[test]
    fn test_shard_for_fec_symbol_affinity() {
        let conn_tag = 0xfeed_face_cafe_babe;
        let num_shards = 8;

        for object_id in 0..100u16 {
            let expected_shard = shard_for_fec_symbol(conn_tag, object_id, num_shards);
            assert!(expected_shard < num_shards);
            for _ in 0..5 {
                assert_eq!(
                    shard_for_fec_symbol(conn_tag, object_id, num_shards),
                    expected_shard,
                    "all symbols for object_id {object_id} must pin to shard {expected_shard}"
                );
            }
        }
    }

    #[test]
    fn test_shard_for_wire_header_and_frame() {
        let conn_tag = 0x1122_3344_5566_7788u64;
        let object_id = 99u16;
        let num_shards = 4;

        let frame = yip_wire::Frame {
            conn_tag,
            object_id,
            payload_id: [1, 0, 0, 0],
            flags: 0,
            payload: vec![1, 2, 3],
        };

        let expected_shard = shard_for_fec_symbol(conn_tag, object_id, num_shards);
        assert_eq!(shard_for_wire_frame(&frame, num_shards), expected_shard);

        let mut header = [0u8; 10];
        header[0..8].copy_from_slice(&conn_tag.to_be_bytes());
        header[8..10].copy_from_slice(&object_id.to_be_bytes());
        assert_eq!(shard_for_wire_header(&header, num_shards), expected_shard);
    }

    #[test]
    fn test_shard_for_outer_udp() {
        let conn_tag = 0x0102_0304_0506_0708u64;
        let object_id = 123u16;
        let num_shards = 8;
        let expected = shard_for_fec_symbol(conn_tag, object_id, num_shards);

        // Valid Data datagram: [PacketType::Data, conn_tag (8b), object_id (2b), ...]
        let mut data_dg = vec![crate::handshake::PacketType::Data as u8];
        data_dg.extend_from_slice(&conn_tag.to_be_bytes());
        data_dg.extend_from_slice(&object_id.to_be_bytes());
        data_dg.extend_from_slice(&[0u8; 20]); // payload
        assert_eq!(shard_for_outer_udp(&data_dg, num_shards), Some(expected));

        // Non-Data packet (e.g. HandshakeInit) -> None
        let mut hs_dg = data_dg.clone();
        hs_dg[0] = crate::handshake::PacketType::HandshakeInit as u8;
        assert_eq!(shard_for_outer_udp(&hs_dg, num_shards), None);

        // Short datagram (< 11 bytes) -> None
        assert_eq!(shard_for_outer_udp(&data_dg[..10], num_shards), None);

        // num_shards <= 1 -> None
        assert_eq!(shard_for_outer_udp(&data_dg, 1), None);
        assert_eq!(shard_for_outer_udp(&data_dg, 0), None);
    }

    #[test]
    #[expect(deprecated)]
    fn test_shard_for_fec_control() {
        let conn_tag = 0x0102_0304_0506_0708u64;
        let object_id = 123u16;
        let num_shards = 8;
        let expected = shard_for_fec_symbol(conn_tag, object_id, num_shards);

        // Valid Control datagram: [PacketType::Control, conn_tag (8b), object_id (2b), ...]
        let mut ctrl_dg = vec![crate::handshake::PacketType::Control as u8];
        ctrl_dg.extend_from_slice(&conn_tag.to_be_bytes());
        ctrl_dg.extend_from_slice(&object_id.to_be_bytes());
        ctrl_dg.extend_from_slice(&[0u8; 20]); // payload
        assert_eq!(shard_for_fec_control(&ctrl_dg, num_shards), Some(expected));

        // Non-Control packet (e.g. Data or HandshakeInit) -> None
        let mut data_dg = ctrl_dg.clone();
        data_dg[0] = crate::handshake::PacketType::Data as u8;
        assert_eq!(shard_for_fec_control(&data_dg, num_shards), None);

        let mut hs_dg = ctrl_dg.clone();
        hs_dg[0] = crate::handshake::PacketType::HandshakeInit as u8;
        assert_eq!(shard_for_fec_control(&hs_dg, num_shards), None);

        // Short datagram (< 11 bytes) -> None
        assert_eq!(shard_for_fec_control(&ctrl_dg[..10], num_shards), None);

        // num_shards <= 1 -> None
        assert_eq!(shard_for_fec_control(&ctrl_dg, 1), None);
        assert_eq!(shard_for_fec_control(&ctrl_dg, 0), None);
    }

    #[test]
    fn test_adaptive_poller_initial_state_does_not_busy_poll() {
        let poller = AdaptivePoller::new(50);
        let now = std::time::Instant::now();
        assert!(
            !poller.should_busy_poll(now),
            "poller must not busy poll initially before traffic is recorded"
        );
    }

    #[test]
    fn test_adaptive_poller_record_active_and_window_expiry() {
        let mut poller = AdaptivePoller::new(100);
        let t0 = std::time::Instant::now();
        poller.record_active(t0);

        // Within busy-poll window (50 µs < 100 µs)
        let t1 = t0 + std::time::Duration::from_micros(50);
        assert!(poller.should_busy_poll(t1));

        // Exactly at window boundary (100 µs not < 100 µs)
        let t2 = t0 + std::time::Duration::from_micros(100);
        assert!(!poller.should_busy_poll(t2));

        // Past window boundary (150 µs > 100 µs)
        let t3 = t0 + std::time::Duration::from_micros(150);
        assert!(!poller.should_busy_poll(t3));

        // Re-activating traffic at t3 extends the window
        poller.record_active(t3);
        assert!(poller.should_busy_poll(t3));
        assert!(poller.should_busy_poll(t3 + std::time::Duration::from_micros(80)));
        assert!(!poller.should_busy_poll(t3 + std::time::Duration::from_micros(101)));
    }

    #[test]
    fn test_adaptive_poller_zero_duration() {
        let mut poller = AdaptivePoller::new(0);
        let now = std::time::Instant::now();
        poller.record_active(now);
        assert!(
            !poller.should_busy_poll(now),
            "0-microsecond poller should never busy poll"
        );
    }

    #[test]
    fn test_auto_tuned_poller_unit_behavior() {
        let mut poller = AutoTunedPoller::new(10, 200);
        assert_eq!(poller.current_spin_window_us(), 50);

        let t0 = std::time::Instant::now();
        assert!(!poller.should_busy_poll(t0));

        poller.record_packet_burst(t0, 5);
        assert_eq!(poller.current_spin_window_us(), 50);
        assert!(poller.should_busy_poll(t0));

        // 0 count does not alter state
        poller.record_packet_burst(t0 + std::time::Duration::from_micros(10), 0);
        assert_eq!(poller.current_spin_window_us(), 50);

        // Gap > 2ms (e.g. 3000 µs) is ignored by jitter tracker
        let t1 = t0 + std::time::Duration::from_micros(3000);
        poller.record_packet_burst(t1, 1);
        assert_eq!(poller.current_spin_window_us(), 50);

        // Subsequent burst within 2ms updates jitter
        let t2 = t1 + std::time::Duration::from_micros(100);
        poller.record_packet_burst(t2, 2);
        assert!(poller.current_spin_window_us() > 50);
    }

    #[test]
    fn test_spsc_ring_8192_capacity_and_drop_telemetry() {
        let (tx, rx) = yip_io::spsc::spsc_pair::<OutboundPacket, 8192>();
        let initial_drops = SPSC_QUEUE_DROPS.load(Ordering::Relaxed);

        // Fill ring buffer to capacity (8192 items)
        for i in 0..8192 {
            let ok = push_spsc(&tx, ShardMsg::Packet(vec![i as u8]));
            assert!(ok, "push should succeed up to capacity: failed at {i}");
        }

        // Pushing beyond capacity must fail and increment SPSC_QUEUE_DROPS
        let dropped_1 = push_spsc(&tx, ShardMsg::Packet(vec![99]));
        assert!(!dropped_1, "push beyond capacity must fail");
        assert_eq!(
            SPSC_QUEUE_DROPS.load(Ordering::Relaxed),
            initial_drops.saturating_add(1)
        );

        let dropped_2 = push_spsc(&tx, ShardMsg::Packet(vec![100]));
        assert!(!dropped_2, "push beyond capacity must fail");
        assert_eq!(
            SPSC_QUEUE_DROPS.load(Ordering::Relaxed),
            initial_drops.saturating_add(2)
        );

        // Multi-batch draining up to 512 per iteration
        let mut spsc_batch = Vec::with_capacity(128);
        let mut drained_total: usize = 0;
        while drained_total < 512 {
            spsc_batch.clear();
            let count = rx.drain_batch(&mut spsc_batch, 128);
            if count == 0 {
                break;
            }
            drained_total = drained_total.saturating_add(count);
            assert_eq!(spsc_batch.len(), count);
        }
        assert_eq!(drained_total, 512);

        // After draining 512, 512 slots should be available again
        for i in 0..512 {
            let ok = push_spsc(&tx, ShardMsg::Packet(vec![i as u8]));
            assert!(ok, "push should succeed for drained slots: failed at {i}");
        }

        let dropped_3 = push_spsc(&tx, ShardMsg::Packet(vec![101]));
        assert!(!dropped_3, "push beyond capacity must fail again");
        assert_eq!(
            SPSC_QUEUE_DROPS.load(Ordering::Relaxed),
            initial_drops.saturating_add(3)
        );
    }

    #[test]
    fn test_sharded_encrypted_control_routing() {
        let worker_shard_id = 1;
        let src_addr: SocketAddr = "192.0.2.1:51820".parse().unwrap();

        // 1. PacketType::EncryptedControl on worker shard must be forwarded to Shard 0 as PeerDatagram
        let encrypted_ctrl_dg = vec![
            crate::handshake::PacketType::EncryptedControl as u8,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
        ];
        let forwarded =
            forward_peer_datagram_to_shard0(worker_shard_id, &encrypted_ctrl_dg, src_addr);
        assert_eq!(
            forwarded,
            Some(ShardMsg::PeerDatagram(encrypted_ctrl_dg.clone(), src_addr)),
            "EncryptedControl on worker shard must be forwarded to Shard 0 as PeerDatagram"
        );

        // 2. HandshakeInit, HandshakeResp, HandshakeFrag, the cookie types and Gossip on worker shard must also be forwarded to Shard 0
        for pt in [
            crate::handshake::PacketType::HandshakeInit,
            crate::handshake::PacketType::HandshakeResp,
            crate::handshake::PacketType::HandshakeFrag,
            crate::handshake::PacketType::HandshakeCookie,
            crate::handshake::PacketType::HandshakeInitCookie,
            crate::handshake::PacketType::Gossip,
        ] {
            let dg = vec![pt as u8, 10, 20, 30];
            assert_eq!(
                forward_peer_datagram_to_shard0(worker_shard_id, &dg, src_addr),
                Some(ShardMsg::PeerDatagram(dg.clone(), src_addr)),
                "PacketType::{pt:?} on worker shard must be forwarded to Shard 0 as PeerDatagram"
            );
        }

        // 3. Shard 0 receiving peer control datagram does not forward to itself
        assert_eq!(
            forward_peer_datagram_to_shard0(0, &encrypted_ctrl_dg, src_addr),
            None,
            "Shard 0 must process EncryptedControl locally, not forward"
        );

        // 4. Data packet (PacketType::Data) must not be classified as peer control
        let data_dg = vec![
            crate::handshake::PacketType::Data as u8,
            0,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            10,
        ];
        assert_eq!(
            forward_peer_datagram_to_shard0(worker_shard_id, &data_dg, src_addr),
            None,
            "Data packet must not be forwarded as peer control"
        );

        // 5. Verify lock-free SPSC channel forwarding and delivery to Shard 0
        let (tx_to_0, rx_on_0) = yip_io::spsc::spsc_pair::<ShardMsg, 8192>();
        let msg = forward_peer_datagram_to_shard0(worker_shard_id, &encrypted_ctrl_dg, src_addr)
            .expect("should produce ShardMsg::PeerDatagram");
        assert!(push_spsc(&tx_to_0, msg));

        let mut drained = Vec::with_capacity(16);
        let count = rx_on_0.drain_batch(&mut drained, 16);
        assert_eq!(count, 1);
        match &drained[0] {
            ShardMsg::PeerDatagram(bytes, addr) => {
                assert_eq!(bytes, &encrypted_ctrl_dg);
                assert_eq!(*addr, src_addr);
                assert_eq!(
                    bytes[0],
                    crate::handshake::PacketType::EncryptedControl as u8
                );
            }
            other => panic!("expected ShardMsg::PeerDatagram, got {other:?}"),
        }
    }

    #[test]
    fn session_epoch_msg_partial_eq_checks_all_fields() {
        let replay = yip_crypto::SharedReplay::for_peer_shards(2);
        let base = SessionEpochMsg {
            peer_pk: [1u8; 32],
            send_key: [2u8; 32],
            recv_key: [3u8; 32],
            auth_key: [4u8; 16],
            hp_key: [5u8; 16],
            endpoint: Some("127.0.0.1:5000".parse().unwrap()),
            confirmed_endpoint: Some("127.0.0.1:5000".parse().unwrap()),
            confirmed: true,
            replay: replay.clone(),
            relay: false,
            cert_routes_v4: Vec::new(),
            cert_routes_v4_withheld: false,
        };
        assert_eq!(base, base.clone());
        let mut diff_confirmed_ep = base.clone();
        diff_confirmed_ep.confirmed_endpoint = None;
        assert_ne!(base, diff_confirmed_ep);
        let mut diff_withheld = base.clone();
        diff_withheld.cert_routes_v4_withheld = true;
        assert_ne!(base, diff_withheld);
        let mut diff_relay = base.clone();
        diff_relay.relay = true;
        assert_ne!(base, diff_relay);
        let mut diff_pk = base.clone();
        diff_pk.peer_pk = [9u8; 32];
        assert_ne!(base, diff_pk);
        let mut diff_routes = base.clone();
        diff_routes
            .cert_routes_v4
            .push((std::net::Ipv4Addr::new(10, 42, 0, 2), 32));
        assert_ne!(base, diff_routes);
    }

    #[test]
    fn session_epoch_msg_debug_names_the_peer_and_no_keys() {
        let msg = SessionEpochMsg {
            peer_pk: [201u8; 32],
            send_key: [202u8; 32],
            recv_key: [203u8; 32],
            auth_key: [204u8; 16],
            hp_key: [205u8; 16],
            endpoint: None,
            confirmed_endpoint: None,
            confirmed: true,
            replay: yip_crypto::SharedReplay::for_peer_shards(1),
            relay: false,
            cert_routes_v4: Vec::new(),
            cert_routes_v4_withheld: false,
        };
        let shown = format!("{msg:?}");
        assert!(shown.contains("201"));
        for key_byte in ["202", "203", "204", "205"] {
            assert!(!shown.contains(key_byte), "{shown}");
        }
    }

    /// `cfg`'s relay addresses (`ip:port` entries only: no DNS).
    fn resolved(cfg: &crate::config::Config) -> crate::tunnel::RelayAddrs {
        crate::tunnel::resolve_relays(cfg).expect("ip:port relays")
    }

    /// A worker starts with a name table of its own, which counts only the
    /// collisions it can see: it leaves shard 0's figure in the shared
    /// registry alone.
    #[test]
    fn a_starting_worker_leaves_the_collision_count_to_shard_0() {
        let cfg = crate::config::Config::parse(
            "local_private=0101010101010101010101010101010101010101010101010101010101010101\n\
             local_public=0202020202020202020202020202020202020202020202020202020202020202\n\
             peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
             peer_endpoint=127.0.0.1:51820\n\
             listen=127.0.0.1:51821\ndevice=yip0\n",
        )
        .expect("valid config");
        let registry = std::sync::Arc::new(crate::metrics::MetricsRegistry::new());
        registry.set_naming_collisions(9);
        for (shard, want) in [(1, 9), (0, 0)] {
            let _ = create_shard_manager(
                &cfg,
                &cfg.peers,
                (shard, 2),
                &resolved(&cfg),
                std::sync::Arc::clone(&registry),
            )
            .expect("starts");
            assert_eq!(registry.naming_collisions(), want, "after shard {shard}");
        }
    }

    #[test]
    fn every_shard_gets_the_addresses_resolved_once() {
        let cfg = crate::config::Config::parse(
            "local_private=0101010101010101010101010101010101010101010101010101010101010101\n\
             local_public=0202020202020202020202020202020202020202020202020202020202020202\n\
             peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
             peer_endpoint=127.0.0.1:51820\n\
             listen=127.0.0.1:51821\ndevice=yip0\n\
             rendezvous=relay-a.test:51822\n\
             rendezvous_secondary=relay-b.test:51824\n",
        )
        .expect("valid config");
        // Resolved once, for every shard: no shard does its own lookup.
        let addrs = crate::tunnel::RelayAddrs {
            primary: Some("192.0.2.31:51822".parse().unwrap()),
            secondary: Some("192.0.2.32:51824".parse().unwrap()),
        };
        let mut m0 = create_peer_manager(&cfg, &cfg.peers, 0, &addrs).expect("shard 0");
        let m1 = create_peer_manager(&cfg, &cfg.peers, 1, &addrs).expect("shard 1");
        let out0 = m0.tick(0).map(<[_]>::to_vec).unwrap_or_default();
        let junk = [0xFFu8, 0, 1];
        for relay in [addrs.primary.unwrap(), addrs.secondary.unwrap()] {
            assert!(
                out0.iter().any(|d| d.dst == relay),
                "shard 0 registers with {relay}"
            );
            assert!(
                should_forward_to_shard0(1, &m1, relay, &junk),
                "the worker knows {relay}"
            );
        }
        let status = m0.relay_status();
        assert_eq!(status[0].id, "relay-a.test:51822");
        assert_eq!(status[1].id, "relay-b.test:51824");
    }

    /// The sharded start-up wiring (#567): shard 0 reloads on `SIGHUP` and
    /// reports a changed `rendezvous` against what it started with; the
    /// worker shards follow shard 0's reload and do not take the signal.
    #[test]
    fn create_peer_manager_wires_reload_on_shard0_only() {
        let text =
            "local_private=0101010101010101010101010101010101010101010101010101010101010101\n\
             local_public=0202020202020202020202020202020202020202020202020202020202020202\n\
             peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
             peer_endpoint=127.0.0.1:51820\n\
             listen=127.0.0.1:51821\ndevice=yip0\nshards=2\n\
             rendezvous=127.0.0.1:51822\n";
        let cfg = crate::config::Config::parse(text).expect("valid config");
        let mut m0 = create_peer_manager(&cfg, &cfg.peers, 0, &resolved(&cfg)).expect("shard 0");
        let mut m1 = create_peer_manager(&cfg, &cfg.peers, 1, &resolved(&cfg)).expect("shard 1");
        assert!(m0.reloads_on_signal(), "shard 0 takes SIGHUP");
        assert!(!m1.reloads_on_signal(), "a worker does not");

        let dir = std::env::temp_dir().join(format!("yipd-shard-reload-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let conf = dir.join("yipd.conf");
        std::fs::write(&conf, text).unwrap();
        let same = m0.reload_config(Some(conf.to_str().unwrap()));
        std::fs::write(&conf, text.replace("51822", "51829")).unwrap();
        let moved = m0.reload_config(Some(conf.to_str().unwrap()));
        // A worker follows the same file and leaves the report to shard 0.
        // The shard thread sets its id after create_peer_manager.
        m1.set_shard_id(1);
        let followed = m1.reload_config(Some(conf.to_str().unwrap()));
        let _ = std::fs::remove_dir_all(&dir);
        assert!(same.unwrap().restart_required.is_empty());
        assert!(moved.unwrap().restart_required.contains(&"rendezvous"));
        assert!(followed.unwrap().restart_required.is_empty());
    }

    #[test]
    fn create_peer_manager_wires_the_secondary_relay() {
        let cfg = crate::config::Config::parse(
            "local_private=0101010101010101010101010101010101010101010101010101010101010101\n\
             local_public=0202020202020202020202020202020202020202020202020202020202020202\n\
             peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
             peer_endpoint=127.0.0.1:51820\n\
             listen=127.0.0.1:51821\ndevice=yip0\n\
             rendezvous=127.0.0.1:51822\n\
             rendezvous_secondary=127.0.0.1:51824\n",
        )
        .expect("valid config");
        let primary: std::net::SocketAddr = "127.0.0.1:51822".parse().unwrap();
        let secondary: std::net::SocketAddr = "127.0.0.1:51824".parse().unwrap();
        let mut m0 = create_peer_manager(&cfg, &cfg.peers, 0, &resolved(&cfg)).expect("shard 0");
        let mut m1 = create_peer_manager(&cfg, &cfg.peers, 1, &resolved(&cfg)).expect("shard 1");
        let out0 = m0.tick(0).map(<[_]>::to_vec).unwrap_or_default();
        let out1 = m1.tick(0).map(<[_]>::to_vec).unwrap_or_default();
        for relay in [primary, secondary] {
            assert!(
                out0.iter().any(|d| d.dst == relay),
                "shard 0 registers with {relay}"
            );
            assert!(
                !out1.iter().any(|d| d.dst == relay),
                "worker: no relay client"
            );
            let junk = [0xFFu8, 0, 1];
            assert!(should_forward_to_shard0(1, &m1, relay, &junk));
        }
    }

    #[test]
    fn sharding_helpers_and_create_peer_manager_boundaries() {
        let mut cfg = crate::config::Config::parse(
            "local_private=0101010101010101010101010101010101010101010101010101010101010101\n\
             local_public=0202020202020202020202020202020202020202020202020202020202020202\n\
             peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
             peer_endpoint=127.0.0.1:51820\n\
             listen=127.0.0.1:51821\ndevice=yip0\n\
             rendezvous=127.0.0.1:51822\n",
        )
        .expect("valid config");
        let peer_pk = [3u8; 32];
        cfg.peer_allowed_ips
            .insert(peer_pk, vec![(std::net::Ipv4Addr::new(10, 99, 0, 2), 32)]);

        let mut m0 = create_peer_manager(&cfg, &cfg.peers, 0, &resolved(&cfg)).expect("shard 0");
        let mut m1 = create_peer_manager(&cfg, &cfg.peers, 1, &resolved(&cfg)).expect("shard 1");
        let rdv_addr: std::net::SocketAddr = "127.0.0.1:51822".parse().unwrap();
        let out0 = m0.tick(1000).unwrap_or(&[]);
        let out1 = m1.tick(1000).unwrap_or(&[]);
        assert!(
            out0.iter().any(|d| d.dst == rdv_addr),
            "shard 0 owns rendezvous registration"
        );
        assert!(
            !out1.iter().any(|d| d.dst == rdv_addr),
            "worker shard must not own rendezvous client"
        );

        let init_dg = vec![crate::handshake::PacketType::HandshakeInit as u8, 0, 1, 2];
        let src: std::net::SocketAddr = "127.0.0.1:51820".parse().unwrap();
        assert!(!should_forward_to_shard0(0, &m0, src, &init_dg));
        assert!(should_forward_to_shard0(1, &m1, src, &init_dg));
        let data_dg = vec![crate::handshake::PacketType::Data as u8, 0, 1, 2];
        assert!(!should_forward_to_shard0(1, &m1, src, &data_dg));

        // Verify peer_allowed_ips were applied to the created PeerManager (kills delete ! on 767).
        // With 2 peers and `10.99.0.2/32` mapped to peer 1, an Idle peer 1 emits HandshakeInit
        // on `on_tun` only when `set_peer_allowed_ips` populated the v4 route table.
        let peer2_pk = [0x04u8; 32];
        let two_peers = vec![
            cfg.peers[0].clone(),
            crate::config::PeerConfig {
                public_key: peer2_pk,
                endpoint: Some("127.0.0.1:51823".parse().unwrap()),
                alias: None,
                kem: None,
                pq_public_key: None,
            },
        ];
        cfg.peer_allowed_ips
            .insert(peer2_pk, vec![(std::net::Ipv4Addr::new(10, 99, 0, 22), 32)]);
        cfg.peer_allowed_ips_v6
            .insert(peer2_pk, vec![("fdcd:edcb:d76f::".parse().unwrap(), 64)]);
        let mut m2 =
            create_peer_manager(&cfg, &two_peers, 0, &resolved(&cfg)).expect("2-peer shard 0");
        let mut pkt_to_peer2 = vec![0x45, 0x00, 0x00, 0x28];
        pkt_to_peer2.extend_from_slice(&[0u8; 12]);
        pkt_to_peer2.extend_from_slice(&[10, 99, 0, 22]);
        pkt_to_peer2.resize(40, 0);
        assert!(
            !m2.on_tun(&pkt_to_peer2, 1000).is_empty(),
            "IPv4 packet matching peer 1's allowed_ips must route and trigger HandshakeInit"
        );
        let mut m2_v6 =
            create_peer_manager(&cfg, &two_peers, 0, &resolved(&cfg)).expect("2-peer shard 0 v6");
        let mut pkt6_to_peer2 = vec![0u8; 40];
        pkt6_to_peer2[0] = 0x60;
        pkt6_to_peer2[24..40]
            .copy_from_slice(&"fdcd:edcb:d76f::55".parse::<Ipv6Addr>().unwrap().octets());
        assert!(
            !m2_v6.on_tun(&pkt6_to_peer2, 1000).is_empty(),
            "IPv6 packet matching peer 1's allowed_ips_v6 must route and trigger HandshakeInit"
        );

        // Verify shard_id == 0 gets membership while shard_id == 1 does not (kills == -> != on 750).
        use ed25519_dalek::{Signer, SigningKey};
        let ca = SigningKey::from_bytes(&[0x11u8; 32]);
        let ca_pub = ca.verifying_key().to_bytes();
        let sign_priv = [0x22u8; 32];
        let sign_pub = SigningKey::from_bytes(&sign_priv)
            .verifying_key()
            .to_bytes();
        let net_id = [0x42u8; 16];
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut cert = yip_membership::Cert {
            version: 1,
            member_pubkey: cfg.local_public,
            member_sign_pubkey: sign_pub,
            network_id: net_id,
            not_before: now_secs - 60,
            not_after: now_secs + 3600,
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        cert.ca_sig = ca
            .sign(&yip_membership::cert::cert_signing_body(&cert))
            .to_bytes();
        let root_addr: std::net::SocketAddr = "127.0.0.1:51899".parse().unwrap();
        let mut roots = yip_membership::RootSet {
            pq_keys: Default::default(),
            roots: vec![(ca_pub, root_addr)],
            version: 1,
            ca_sig: [0u8; 64],
        };
        roots.ca_sig = ca
            .sign(&yip_membership::cert::rootset_signing_body(&roots))
            .to_bytes();
        cfg.ca_public = vec![ca_pub];
        cfg.member_sign_private = Some(sign_priv);
        cfg.network_id = Some(net_id);
        cfg.cert = Some(cert);
        cfg.roots = Some(roots);
        let mut mm0 =
            create_peer_manager(&cfg, &cfg.peers, 0, &resolved(&cfg)).expect("shard 0 mesh");
        let mut mm1 =
            create_peer_manager(&cfg, &cfg.peers, 1, &resolved(&cfg)).expect("shard 1 mesh");
        let mout0 = mm0.tick(1000).unwrap_or(&[]);
        let mout1 = mm1.tick(1000).unwrap_or(&[]);
        assert!(
            mout0.iter().any(|d| d.dst == root_addr),
            "shard 0 must own membership gossip"
        );
        assert!(
            !mout1.iter().any(|d| d.dst == root_addr),
            "worker shard must not own membership gossip"
        );

        // A broken journal must stop shard 0, but workers should never
        // open it or start a writer for a directory they don't own.
        let dir = std::env::temp_dir().join(format!("yipd-shard-journal-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        cfg.cert_path = Some(dir.join("cert"));
        cfg.peer_allowed_ips_v6.clear();
        std::fs::write(dir.join("cert.revocations"), b"invalid journal").unwrap();
        let owner = create_peer_manager(&cfg, &cfg.peers, 0, &resolved(&cfg));
        let worker = create_peer_manager(&cfg, &cfg.peers, 1, &resolved(&cfg));
        std::fs::remove_dir_all(dir).unwrap();
        assert!(matches!(owner, Err(e) if e.kind() == io::ErrorKind::InvalidData));
        let mut worker = worker.expect("worker skips the journal");
        assert!(worker.membership().is_none());
        // The worker must still know it is in mesh mode. Otherwise it
        // routes every unknown IPv6 destination to the sole static peer.
        assert!(worker.on_tun(&pkt6_to_peer2, 1000).is_empty());
        cfg.ca_public.clear();
        let mut plain = create_peer_manager(&cfg, &cfg.peers, 1, &resolved(&cfg)).unwrap();
        assert!(!plain.on_tun(&pkt6_to_peer2, 1000).is_empty());
    }

    /// Every shard takes the node's settings from the same function as the
    /// single-shard path (#431): `kem=` reached no shard, and
    /// `threshold_ca_server` not shard 0, so default multi-core mesh nodes
    /// ignored the KEM choice and never renewed their certificate.
    #[test]
    fn every_shard_gets_the_configured_kem_and_shard_0_the_ca() {
        let cfg = crate::config::Config::parse(
            "local_private=0101010101010101010101010101010101010101010101010101010101010101\n\
             local_public=0202020202020202020202020202020202020202020202020202020202020202\n\
             peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
             peer_endpoint=127.0.0.1:51820\n\
             listen=127.0.0.1:51821\ndevice=yip0\n\
             kem=mlkem1024\n\
             threshold_ca_server=127.0.0.1:4443\n",
        )
        .expect("valid config");
        let ca: std::net::SocketAddr = "127.0.0.1:4443".parse().unwrap();
        for shard_id in 0..3 {
            let m =
                create_peer_manager(&cfg, &cfg.peers, shard_id, &resolved(&cfg)).expect("shard");
            assert_eq!(
                m.default_kem(),
                yip_crypto::PqKemAlgorithm::MlKem1024,
                "shard {shard_id} must use kem="
            );
            assert_eq!(
                m.threshold_ca_server,
                (shard_id == 0).then_some(ca),
                "only shard 0 renews (shard {shard_id})"
            );
        }
    }

    /// `advertise=` pins the endpoints a mesh member publishes, so peers'
    /// reports of its address never replace them (#527). The single-shard
    /// path ([`crate::tunnel::build_membership`]) and every sharded manager
    /// must agree, as for `kem=` (#431).
    #[test]
    fn advertise_fixes_the_published_endpoints_on_both_setup_paths() {
        use ed25519_dalek::{Signer, SigningKey};
        let ca = SigningKey::from_bytes(&[0x11u8; 32]);
        let ca_pub = ca.verifying_key().to_bytes();
        let sign_priv = [0x22u8; 32];
        let net_id = [0x42u8; 16];
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mesh_cfg = |extra: &str| {
            let mut cfg = crate::config::Config::parse(&format!(
                "local_private=0101010101010101010101010101010101010101010101010101010101010101\n\
                 local_public=0202020202020202020202020202020202020202020202020202020202020202\n\
                 peer_public=0303030303030303030303030303030303030303030303030303030303030303\n\
                 peer_endpoint=127.0.0.1:51820\n\
                 listen=127.0.0.1:51821\ndevice=yip0\n{extra}"
            ))
            .expect("valid config");
            let mut cert = yip_membership::Cert {
                version: 1,
                member_pubkey: cfg.local_public,
                member_sign_pubkey: SigningKey::from_bytes(&sign_priv)
                    .verifying_key()
                    .to_bytes(),
                network_id: net_id,
                not_before: now_secs - 60,
                not_after: now_secs + 3600,
                tags: vec![],
                ca_sig: [0u8; 64],
            };
            cert.ca_sig = ca
                .sign(&yip_membership::cert::cert_signing_body(&cert))
                .to_bytes();
            let mut roots = yip_membership::RootSet {
                pq_keys: Default::default(),
                roots: vec![(ca_pub, "127.0.0.1:51899".parse().unwrap())],
                version: 1,
                ca_sig: [0u8; 64],
            };
            roots.ca_sig = ca
                .sign(&yip_membership::cert::rootset_signing_body(&roots))
                .to_bytes();
            cfg.ca_public = vec![ca_pub];
            cfg.member_sign_private = Some(sign_priv);
            cfg.network_id = Some(net_id);
            cfg.cert = Some(cert);
            cfg.roots = Some(roots);
            cfg
        };
        // A private advertised address: published only because it is fixed.
        for (extra, fixed) in [("advertise=10.0.0.5:443\n", true), ("", false)] {
            let cfg = mesh_cfg(extra);
            let single = crate::tunnel::build_membership(&cfg)
                .expect("build_membership")
                .expect("mesh membership");
            assert_eq!(
                single.publishes_endpoints(),
                fixed,
                "single shard, {extra:?}"
            );
            let shard0 =
                create_peer_manager(&cfg, &cfg.peers, 0, &resolved(&cfg)).expect("shard 0");
            assert_eq!(
                shard0
                    .membership()
                    .expect("shard 0 membership")
                    .publishes_endpoints(),
                fixed,
                "sharded, {extra:?}"
            );
        }
        // No trusted CA: no membership, whatever else is configured.
        let mut cfg = mesh_cfg("");
        cfg.ca_public.clear();
        assert!(crate::tunnel::build_membership(&cfg)
            .expect("build_membership")
            .is_none());
    }

    /// A loopback receiver with a read timeout, and a sender socket.
    fn udp_pair() -> (std::net::UdpSocket, std::net::UdpSocket) {
        let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        (rx, tx)
    }

    fn dg_to(dst: SocketAddr, bytes: &[u8]) -> yip_io::poll::EgressDatagram {
        yip_io::poll::EgressDatagram {
            fate: 0,
            dst,
            bytes: bytes.to_vec(),
            df_clear: false,
        }
    }

    /// Nothing waits on `sock` (it reads nonblocking).
    fn assert_nothing_waiting_udp(sock: &std::net::UdpSocket) {
        sock.set_nonblocking(true).unwrap();
        let mut buf = [0u8; 64];
        let err = sock.recv(&mut buf).expect_err("nothing was sent");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
        sock.set_nonblocking(false).unwrap();
    }

    fn recv_udp(sock: &std::net::UdpSocket) -> Vec<u8> {
        let mut buf = [0u8; 256];
        let n = sock.recv(&mut buf).expect("a datagram arrives");
        buf[..n].to_vec()
    }

    #[test]
    fn send_udp_sends_on_the_kernel_socket_without_af_xdp() {
        let (rx, tx) = udp_pair();
        let dst = rx.local_addr().unwrap();
        let mut gso = yip_io::poll::GsoScratch::new();
        let mut batch = vec![dg_to(dst, b"hello")];
        send_udp(&mut None, tx.as_raw_fd(), &mut batch, &mut gso).expect("sent");
        assert_eq!(recv_udp(&rx), b"hello");

        // A send error surfaces.
        let mut batch = vec![dg_to(dst, b"lost")];
        assert!(send_udp(&mut None, -1, &mut batch, &mut gso).is_err());
        assert_nothing_waiting_udp(&rx);
    }

    #[test]
    fn send_udp_if_any_sends_only_a_non_empty_batch() {
        let (rx, tx) = udp_pair();
        let dst = rx.local_addr().unwrap();
        let mut gso = yip_io::poll::GsoScratch::new();
        let mut empty = Vec::new();
        // An empty batch is not sent, not even to a bad fd.
        send_udp_if_any(&mut None, -1, &mut empty, &mut gso).expect("nothing to send");
        let mut batch = vec![dg_to(dst, b"jitter")];
        send_udp_if_any(&mut None, tx.as_raw_fd(), &mut batch, &mut gso).expect("sent");
        assert_eq!(recv_udp(&rx), b"jitter");
        let mut batch = vec![dg_to(dst, b"lost")];
        assert!(send_udp_if_any(&mut None, -1, &mut batch, &mut gso).is_err());
    }

    /// Each kind of dispatch result goes to the TUN fd, the UDP socket, or
    /// both, in order.
    #[test]
    fn handle_dispatch_out_routes_to_tun_and_udp() {
        use std::os::unix::net::UnixDatagram;
        let (tun_app, tun_dev) = UnixDatagram::pair().unwrap();
        tun_app
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let (rx, tx) = udp_pair();
        let dst = rx.local_addr().unwrap();
        let mut coalescer = yip_io::tun_offload::Coalescer::new(false);
        let mut gso = yip_io::poll::GsoScratch::new();
        let mut scratch = Vec::new();
        let mut xdp: Option<XdpPath> = None;
        let tun_fd = tun_dev.as_raw_fd();
        let udp_fd = tx.as_raw_fd();
        let mut run = |out: yip_io::poll::DispatchOut<'_>| {
            handle_dispatch_out(
                out,
                tun_fd,
                false,
                &mut coalescer,
                (udp_fd, &mut xdp),
                &mut gso,
                &mut scratch,
            );
        };
        let recv_tun = || {
            let mut buf = [0u8; 256];
            let n = tun_app.recv(&mut buf).expect("a TUN write arrives");
            buf[..n].to_vec()
        };
        let assert_no_tun = || {
            tun_app.set_nonblocking(true).unwrap();
            let mut buf = [0u8; 64];
            let err = tun_app.recv(&mut buf).expect_err("nothing was written");
            assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
            tun_app.set_nonblocking(false).unwrap();
        };

        run(yip_io::poll::DispatchOut::None);
        assert_no_tun();
        assert_nothing_waiting_udp(&rx);

        run(yip_io::poll::DispatchOut::Tun(b"inner-1"));
        assert_eq!(recv_tun(), b"inner-1");
        assert_nothing_waiting_udp(&rx);

        let dgs = [dg_to(dst, b"arq-1")];
        run(yip_io::poll::DispatchOut::Udp(&dgs));
        assert_eq!(recv_udp(&rx), b"arq-1");
        assert_no_tun();

        run(yip_io::poll::DispatchOut::Udp(&[]));
        assert_nothing_waiting_udp(&rx);

        let dgs = [dg_to(dst, b"arq-2")];
        run(yip_io::poll::DispatchOut::Both(b"inner-2", &dgs));
        assert_eq!(recv_tun(), b"inner-2");
        assert_eq!(recv_udp(&rx), b"arq-2");

        let batch = vec![b"inner-3".to_vec(), b"inner-4".to_vec()];
        run(yip_io::poll::DispatchOut::TunBatch(&batch));
        assert_eq!(recv_tun(), b"inner-3");
        assert_eq!(recv_tun(), b"inner-4");
        assert_nothing_waiting_udp(&rx);

        let batch = vec![b"inner-5".to_vec()];
        let dgs = [dg_to(dst, b"arq-3")];
        run(yip_io::poll::DispatchOut::TunBatchThenUdp(&batch, &dgs));
        assert_eq!(recv_tun(), b"inner-5");
        assert_eq!(recv_udp(&rx), b"arq-3");
        assert_no_tun();
    }

    #[test]
    fn small_run_sharded_decisions() {
        use std::time::Duration;
        assert!(is_tap_device(crate::mode::TunnelMode::L2Tap));
        assert!(!is_tap_device(crate::mode::TunnelMode::L3Tun));

        assert!(!has_vnet_hdr(0));
        assert!(has_vnet_hdr(1));
        assert!(has_vnet_hdr(12));

        assert!(starts_sessions(0));
        assert!(!starts_sessions(1));
        assert!(!starts_sessions(3));
        assert_eq!(tun_packet_step(true, 0), TunPacketStep::Send);
        assert_eq!(tun_packet_step(true, 2), TunPacketStep::Send);
        assert_eq!(tun_packet_step(false, 0), TunPacketStep::StartSession);
        assert_eq!(tun_packet_step(false, 2), TunPacketStep::PassToShardZero);
        assert_eq!(shard_wait_ms(None, None), 10);
        assert_eq!(shard_wait_ms(Some(4), None), 4);
        assert_eq!(shard_wait_ms(None, Some(2)), 2, "a copy due in 2 ms");
        assert_eq!(shard_wait_ms(Some(7), Some(1)), 1);
        assert_eq!(shard_wait_ms(Some(1), Some(7)), 1);
        assert_eq!(shard_wait_ms(Some(50), Some(30)), 10);

        let full = yip_io::batch::BATCH_SIZE;
        assert_eq!(full, 32);
        assert!(!egress_batch_full(0));
        assert!(!egress_batch_full(full - 1));
        assert!(egress_batch_full(full));
        assert!(egress_batch_full(full + 1));

        assert!(!xdp_stats_due(Duration::ZERO));
        assert!(!xdp_stats_due(Duration::from_millis(999)));
        assert!(xdp_stats_due(Duration::from_secs(1)));
        assert!(xdp_stats_due(Duration::from_millis(1001)));

        assert!(!xdp_debug_due(true, Duration::from_millis(9_999)));
        assert!(xdp_debug_due(true, Duration::from_secs(10)));
        assert!(xdp_debug_due(true, Duration::from_secs(11)));
        assert!(!xdp_debug_due(false, Duration::from_secs(10)));
        assert!(!xdp_debug_due(false, Duration::from_secs(11)));
        assert!(!xdp_debug_due(false, Duration::ZERO));

        assert!(!reactor_spins(false, false));
        assert!(reactor_spins(true, false));
        assert!(reactor_spins(false, true));
        assert!(reactor_spins(true, true));

        // The rings are looked at only when epoll did not report them.
        let mut asked = 0;
        assert!(xsk_rx_pending(true, || {
            asked += 1;
            false
        }));
        assert_eq!(asked, 0);
        assert!(xsk_rx_pending(false, || {
            asked += 1;
            true
        }));
        assert!(!xsk_rx_pending(false, || {
            asked += 1;
            false
        }));
        assert_eq!(asked, 2);
    }

    /// The AF_XDP sockets leave the epoll set when the loop starts spinning
    /// and come back when it goes back to sleeping; nothing changes without
    /// sockets or when they are already where they should be.
    #[test]
    fn xsk_sockets_follow_the_spin_state() {
        let fds: [RawFd; 2] = [7, 8];
        // (spin, armed) -> change
        assert_eq!(xsk_arm_change(true, true, &fds), Some(false));
        assert_eq!(xsk_arm_change(false, false, &fds), Some(true));
        assert_eq!(xsk_arm_change(true, false, &fds), None);
        assert_eq!(xsk_arm_change(false, true, &fds), None);
        for spin in [false, true] {
            for armed in [false, true] {
                assert_eq!(xsk_arm_change(spin, armed, &[]), None, "{spin} {armed}");
            }
        }
    }

    /// Scripted receive side for [`drain_udp_rx`]: per-source batch sizes
    /// (or errors), and every step taken.
    struct FakeRx {
        xsk: Vec<usize>,
        kernel: Vec<io::Result<usize>>,
        steps: Vec<RxStep>,
        handle_err: bool,
    }

    impl FakeRx {
        fn new(xsk: &[usize], kernel: Vec<io::Result<usize>>) -> Self {
            Self {
                xsk: xsk.iter().rev().copied().collect(),
                kernel: kernel.into_iter().rev().collect(),
                steps: Vec::new(),
                handle_err: false,
            }
        }

        fn run(&mut self, xsk_ready: bool, udp_ready: bool, max: usize) -> io::Result<Option<u64>> {
            drain_udp_rx(xsk_ready, udp_ready, max, |step| {
                self.steps.push(step);
                match step {
                    RxStep::Xsk => Ok(self.xsk.pop().expect("an AF_XDP batch was scripted")),
                    RxStep::Kernel => self.kernel.pop().expect("a kernel batch was scripted"),
                    RxStep::Handle(_) if self.handle_err => Err(io::Error::other("handle")),
                    RxStep::Handle(_) => Ok(0),
                }
            })
        }
    }

    #[test]
    fn first_time_is_true_once() {
        let mut warned = false;
        assert!(first_time(&mut warned));
        assert!(warned);
        assert!(!first_time(&mut warned));
        assert!(!first_time(&mut warned));
    }

    #[test]
    fn rearm_xsk_tries_every_fd_and_keeps_the_first_error() {
        let mut seen = Vec::new();
        let err = rearm_xsk(true, &[3, 4, 5], |arm, fd| {
            seen.push((arm, fd));
            if fd == 3 {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(fd))
            }
        });
        assert_eq!(seen, [(true, 3), (true, 4), (true, 5)]);
        assert_eq!(err.and_then(|e| e.raw_os_error()), Some(4));
        let mut seen = Vec::new();
        assert!(rearm_xsk(false, &[7], |arm, fd| {
            seen.push((arm, fd));
            Ok(())
        })
        .is_none());
        assert_eq!(seen, [(false, 7)]);
        assert!(rearm_xsk(true, &[], |_, _| Err(io::Error::other("x"))).is_none());
    }

    #[test]
    fn drain_udp_rx_reads_nothing_when_nothing_is_ready() {
        let mut rx = FakeRx::new(&[], vec![]);
        assert_eq!(rx.run(false, false, 8).unwrap(), None);
        assert!(rx.steps.is_empty());
    }

    #[test]
    fn drain_udp_rx_takes_a_batch_from_each_source_every_round() {
        use RxStep::{Handle, Kernel, Xsk};
        // Both ready: a ring batch, then a kernel batch, each round, until
        // both are empty.
        let mut rx = FakeRx::new(&[3, 2, 0], vec![Ok(4), Ok(0)]);
        assert_eq!(rx.run(true, true, 8).unwrap(), Some(9));
        assert_eq!(
            rx.steps,
            [
                Xsk,
                Handle(3),
                Kernel,
                Handle(4),
                Xsk,
                Handle(2),
                Kernel,
                Xsk
            ]
        );

        // Only the rings: an empty ring ends it without touching the socket.
        let mut rx = FakeRx::new(&[5, 0], vec![]);
        assert_eq!(rx.run(true, false, 8).unwrap(), Some(5));
        assert_eq!(rx.steps, [Xsk, Handle(5), Xsk]);

        // Only the kernel socket: the rings are not asked.
        let mut rx = FakeRx::new(&[], vec![Ok(1), Ok(2), Ok(0)]);
        assert_eq!(rx.run(false, true, 8).unwrap(), Some(3));
        assert_eq!(rx.steps, [Kernel, Handle(1), Kernel, Handle(2), Kernel]);

        // Once the rings come up empty they are not asked again this wake.
        let mut rx = FakeRx::new(&[0], vec![Ok(2), Ok(1), Ok(0)]);
        assert_eq!(rx.run(true, true, 8).unwrap(), Some(3));
        assert_eq!(
            rx.steps,
            [Xsk, Kernel, Handle(2), Kernel, Handle(1), Kernel]
        );

        // Busy rings do not starve the kernel socket: it gets a batch every
        // round while it has any.
        let mut rx = FakeRx::new(&[1, 1], vec![Ok(5), Ok(6)]);
        assert_eq!(rx.run(true, true, 2).unwrap(), Some(13));
        assert_eq!(
            rx.steps,
            [
                Xsk,
                Handle(1),
                Kernel,
                Handle(5),
                Xsk,
                Handle(1),
                Kernel,
                Handle(6)
            ]
        );

        // At most `max_batches` batches.
        let mut rx = FakeRx::new(&[], vec![Ok(7), Ok(7), Ok(7)]);
        assert_eq!(rx.run(false, true, 2).unwrap(), Some(14));
        assert_eq!(rx.steps, [Kernel, Handle(7), Kernel, Handle(7)]);
    }

    #[test]
    fn drain_udp_rx_handles_kernel_socket_errors() {
        use RxStep::{Handle, Kernel, Xsk};
        // WouldBlock closes the socket for this wake.
        let would_block = || Err(io::Error::from(io::ErrorKind::WouldBlock));
        let mut rx = FakeRx::new(&[], vec![would_block()]);
        assert_eq!(rx.run(false, true, 8).unwrap(), Some(0));
        assert_eq!(rx.steps, [Kernel]);
        // With the rings empty too, the wake is done.
        let mut rx = FakeRx::new(&[0], vec![would_block()]);
        assert_eq!(rx.run(true, true, 8).unwrap(), Some(0));
        assert_eq!(rx.steps, [Xsk, Kernel]);

        // Interrupted retries, using up a batch.
        let interrupted = || Err(io::Error::from(io::ErrorKind::Interrupted));
        let mut rx = FakeRx::new(&[], vec![interrupted(), Ok(3), Ok(0)]);
        assert_eq!(rx.run(false, true, 8).unwrap(), Some(3));
        assert_eq!(rx.steps, [Kernel, Kernel, Handle(3), Kernel]);
        let mut rx = FakeRx::new(&[], vec![interrupted(), interrupted(), Ok(3)]);
        assert_eq!(rx.run(false, true, 2).unwrap(), Some(0));
        assert_eq!(rx.steps, [Kernel, Kernel]);

        // Anything else is the worker's error.
        let mut rx = FakeRx::new(&[], vec![Ok(1), Err(io::Error::other("boom"))]);
        let err = rx.run(false, true, 8).unwrap_err();
        assert_eq!(err.to_string(), "boom");
        assert_eq!(rx.steps, [Kernel, Handle(1), Kernel]);

        // So is an error handling a batch.
        let mut rx = FakeRx::new(&[2], vec![]);
        rx.handle_err = true;
        assert_eq!(rx.run(true, false, 8).unwrap_err().to_string(), "handle");
        assert_eq!(rx.steps, [Xsk, Handle(2)]);
    }

    fn summary(bound_mode: XskBindMode) -> XdpSummary {
        XdpSummary {
            ifname: "eth7".to_string(),
            configured_mode: crate::control::XdpMode::Native,
            zero_copy_queues: if bound_mode == XskBindMode::ZeroCopy {
                vec![0, 1, 2]
            } else {
                vec![]
            },
            bound_mode,
            attached_mode: "native",
            tx_budget: 32,
            queues: 3,
            shard_queues: vec![vec![0, 2], vec![1]],
            chunk_size: 4096,
            chunks_per_queue: 4096,
            multi_buffer: true,
            need_wakeup: false,
            frags_program: true,
            frags_refused: None,
            native_refused: None,
            zero_copy_refused: None,
            prog_id: Some(77),
        }
    }

    /// Counters with a distinct value everywhere; kernel statistics on two
    /// shards, so the totals are sums.
    fn counters() -> XdpCounters {
        let c = XdpCounters::new(2);
        let set = |a: &AtomicU64, v: u64| a.store(v, Ordering::Relaxed);
        set(&c.rx_packets, 101);
        set(&c.rx_bytes, 102);
        set(&c.tx_packets, 103);
        set(&c.tx_bytes, 104);
        set(&c.rx_kernel, 105);
        set(&c.tx_kernel, 106);
        set(&c.rx_malformed, 107);
        set(&c.rx_not_local, 108);
        set(&c.tx_ring_full, 109);
        set(&c.tx_build_errors, 110);
        set(&c.tx_errors, 111);
        set(&c.rx_multi_buffer, 112);
        set(&c.tx_multi_buffer, 113);
        set(&c.rx_martian, 114);
        set(&c.rx_bad_checksum, 115);
        set(&c.tx_stalled, 116);
        // rx_dropped, rx_invalid, tx_invalid, rx_ring_full, fill_empty, tx_ring_empty
        for (i, v) in [3u64, 20, 30, 11, 50, 60].into_iter().enumerate() {
            set(&c.kernel[0][i], v);
            set(&c.kernel[1][i], v * 100);
        }
        // Sockets a mode change closed (#564) still count.
        set(&c.kernel_closed[0], 1_000_000);
        set(&c.free_chunks[0], 4_000);
        set(&c.free_chunks[1], 321);
        c
    }

    #[test]
    fn publish_xdp_state_copies_the_summary_and_counters() {
        let c = counters();
        let mut state = crate::control::XdpState::default();
        publish_xdp_state(&mut state, &summary(XskBindMode::Copy), &c);
        let mut want = crate::control::XdpState {
            interface: Some("eth7".to_string()),
            configured_mode: crate::control::XdpMode::Native,
            bound_mode: "copy".to_string(),
            attached_mode: "native".to_string(),
            zero_copy_supported: false,
            queues_count: 3,
            umem_slabs: 3,
            umem_chunk_size: 4096,
            umem_total_chunks: 12_288,
            umem_free_chunks: Some(4_321),
            prog_id: Some(77),
            fill_ring_drops: 5_050,
            // rx_ring_full 1_111 + rx_dropped 1_000_303
            rx_ring_drops: 1_001_414,
            tx_ring_drops: 3_030,
            completion_ring_drops: 0,
            rx_packets: 101,
            tx_packets: 103,
            rx_bytes: 102,
            tx_bytes: 104,
            path: yip_proto::control::XdpPathCounters {
                rx_invalid_descs: 2_020,
                tx_ring_empty_descs: 6_060,
                rx_malformed: 107,
                rx_not_local: 108,
                tx_kernel_fallbacks: 106,
                tx_ring_full: 109,
                tx_build_errors: 110,
                tx_errors: 111,
                rx_multi_buffer: 112,
                tx_multi_buffer: 113,
                rx_martian: 114,
                rx_bad_checksum: 115,
                tx_stalled: 116,
            },
            ..crate::control::XdpState::default()
        };
        assert_eq!(state, want);

        publish_xdp_state(&mut state, &summary(XskBindMode::ZeroCopy), &c);
        want.bound_mode = "zero-copy".to_string();
        want.zero_copy_supported = true;
        assert_eq!(state, want);

        // Checked and still attached: as the summary says.
        c.set_program_state(yip_io::af_xdp::PROGRAM_ATTACHED);
        publish_xdp_state(&mut state, &summary(XskBindMode::ZeroCopy), &c);
        assert_eq!(state, want);
        // Detached from outside, or the interface is gone (#564).
        c.set_program_state(yip_io::af_xdp::PROGRAM_GONE);
        publish_xdp_state(&mut state, &summary(XskBindMode::ZeroCopy), &c);
        assert_eq!(
            (state.attached_mode.as_str(), state.prog_id),
            ("none", None)
        );
        assert_eq!(state.inactive_reason.as_deref(), Some(PROGRAM_GONE_REASON));
        // Nothing attached: not zero-copy either, and no reason beside it.
        assert!(!state.zero_copy_supported);
        assert_eq!(state.zero_copy_refused, None);
        let copy = XdpSummary {
            zero_copy_refused: Some("refused".to_string()),
            ..summary(XskBindMode::Copy)
        };
        publish_xdp_state(&mut state, &copy, &c);
        assert_eq!(state.zero_copy_refused, None);
        c.set_program_state(yip_io::af_xdp::PROGRAM_UNKNOWN);
        // A shard whose sockets have not reported yet: free chunks unknown.
        c.free_chunks[1].store(yip_io::af_xdp::FREE_UNPUBLISHED, Ordering::Relaxed);
        publish_xdp_state(&mut state, &summary(XskBindMode::ZeroCopy), &c);
        assert_eq!(state.umem_free_chunks, None);
        c.free_chunks[1].store(321, Ordering::Relaxed);
        publish_xdp_state(&mut state, &summary(XskBindMode::ZeroCopy), &c);
        assert_eq!(state, want);

        // Mixed: reported as such, and not as zero-copy.
        let mixed = XdpSummary {
            zero_copy_queues: vec![2],
            ..summary(XskBindMode::Copy)
        };
        publish_xdp_state(&mut state, &mixed, &c);
        want.bound_mode = "mixed".to_string();
        want.zero_copy_supported = false;
        want.zero_copy_refused = Some("zero-copy on queues 2 only".to_string());
        assert_eq!(state, want);
        // With the rest's reason.
        let mixed = XdpSummary {
            zero_copy_queues: vec![0, 2],
            zero_copy_refused: Some("busy".to_string()),
            ..summary(XskBindMode::Copy)
        };
        publish_xdp_state(&mut state, &mixed, &c);
        want.zero_copy_refused = Some("zero-copy on queues 0,2 only; the rest: busy".to_string());
        assert_eq!(state, want);
        // Copy on every queue: the refusal itself; zero-copy: none.
        let copy = XdpSummary {
            zero_copy_refused: Some("busy (x), so bound in copy mode".to_string()),
            ..summary(XskBindMode::Copy)
        };
        publish_xdp_state(&mut state, &copy, &c);
        want.bound_mode = "copy".to_string();
        want.zero_copy_refused = Some("busy (x), so bound in copy mode".to_string());
        assert_eq!(state, want);
        let zc = XdpSummary {
            zero_copy_refused: Some("stale".to_string()),
            ..summary(XskBindMode::ZeroCopy)
        };
        publish_xdp_state(&mut state, &zc, &c);
        want.bound_mode = "zero-copy".to_string();
        want.zero_copy_supported = true;
        want.zero_copy_refused = None;
        assert_eq!(state, want);

        // A mode change that failed both ways (#564): nothing attached, the
        // traffic counters kept, and no zero-copy reason left from the
        // sockets closed.
        publish_xdp_state(&mut state, &copy, &c);
        want.bound_mode = "copy".to_string();
        want.zero_copy_supported = false;
        want.zero_copy_refused = Some("busy (x), so bound in copy mode".to_string());
        assert_eq!(state, want);
        publish_xdp_off(
            &mut state,
            "eth7",
            crate::control::XdpMode::Native,
            "both failed",
        );
        let off = crate::control::XdpState {
            bound_mode: "fallback-recvmmsg".to_string(),
            attached_mode: "none".to_string(),
            zero_copy_supported: false,
            prog_id: None,
            inactive_reason: Some("both failed".to_string()),
            zero_copy_refused: None,
            umem_slabs: 0,
            umem_total_chunks: 0,
            umem_free_chunks: None,
            ..want.clone()
        };
        assert_eq!(state, off);
        // Open again: the reason is cleared, the zero-copy one back.
        publish_xdp_state(&mut state, &copy, &c);
        assert_eq!(state.inactive_reason, None);
        assert_eq!(state, want);
    }

    #[test]
    fn only_shard_0_publishes_what_a_switch_installed() {
        let c = std::sync::Arc::new(counters());
        let s = summary(XskBindMode::Copy);
        let mode = crate::control::XdpMode::Native;
        let mut want = crate::control::XdpState::default();
        publish_xdp_state(&mut want, &s, &c);

        let mut state = crate::control::XdpState::default();
        publish_installed(1, &mut state, Some(&s), Some(&c), "eth7", mode, None);
        assert_eq!(
            state,
            crate::control::XdpState::default(),
            "shard 1 published"
        );
        publish_installed(0, &mut state, Some(&s), Some(&c), "eth7", mode, None);
        assert_eq!(state, want);
        // Nothing opened: shard 0 says so, and why.
        publish_installed(0, &mut state, None, None, "eth7", mode, Some("refused"));
        publish_xdp_off(&mut want, "eth7", mode, "refused");
        assert_eq!(state, want);
        assert_eq!(state.prog_id, None);
        assert_eq!(state.inactive_reason.as_deref(), Some("refused"));
        // Without a reason: a generic one, never none.
        publish_installed(0, &mut state, None, None, "eth7", mode, None);
        assert_eq!(state.inactive_reason.as_deref(), Some("nothing attached"));
    }

    /// A coordinator over `shards` command channels, with no interface and
    /// nothing attached.
    fn coordinator(shards: usize) -> (XdpCoordinator, Vec<std::sync::mpsc::Receiver<ShardXdpCmd>>) {
        let (cmds, rxs) = (0..shards).map(|_| std::sync::mpsc::channel()).unzip();
        let coord = XdpCoordinator {
            ifname: None,
            shards,
            listen: SocketAddr::from_str("127.0.0.1:4500").unwrap(),
            v6only: false,
            counters: std::sync::Arc::new(XdpCounters::new(shards)),
            live: None,
            current: None,
            cmds,
            term_handled: false,
            release_wait: std::time::Duration::from_millis(50),
            last_check: None,
            busy_checks: std::cell::Cell::new(0),
        };
        (coord, rxs)
    }

    /// Answer the first release `rx` gets, on another thread.
    fn acks(rx: std::sync::mpsc::Receiver<ShardXdpCmd>) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            if let Ok(ShardXdpCmd::Release(ack)) = rx.recv() {
                let _ = ack.send(());
            }
        })
    }

    #[test]
    fn the_coordinator_counts_shards_that_did_not_close_their_sockets() {
        // Reads the process-wide stop flag (`stopping()`).
        let _flag = SHUTDOWN_FLAG
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        use crate::xdp_switch::SwitchOps;
        let (mut coord, rxs) = coordinator(2);
        let threads: Vec<_> = rxs.into_iter().map(acks).collect();
        assert_eq!(
            coord.release(),
            crate::xdp_switch::Released {
                late: 0,
                stopped: false
            }
        );
        for t in threads {
            t.join().unwrap();
        }

        // Shard 0 answers, shard 1 has exited (nobody to ask), shard 2
        // never answers.
        let (mut coord, mut rxs) = coordinator(3);
        let silent = rxs.pop().unwrap();
        drop(rxs.pop());
        let t = acks(rxs.pop().unwrap());
        assert_eq!(coord.release().late, 1);
        t.join().unwrap();
        assert!(matches!(silent.try_recv(), Ok(ShardXdpCmd::Release(_))));
    }

    #[test]
    #[cfg_attr(miri, ignore = "makes syscalls")]
    fn the_coordinator_asks_the_kernel_for_its_interfaces_driver() {
        use crate::xdp_switch::SwitchOps;
        let (mut coord, _rxs) = coordinator(1);
        coord.ifname = Some("yip-nosuch0".to_string());
        assert!(coord.driver().is_err(), "no such interface");
    }

    /// Take the first install `rx` gets, on another thread, and ack it.
    fn takes_install(
        rx: std::sync::mpsc::Receiver<ShardXdpCmd>,
    ) -> std::thread::JoinHandle<Option<(String, crate::control::XdpMode, bool)>> {
        std::thread::spawn(move || match rx.recv() {
            Ok(ShardXdpCmd::Install(i)) => {
                let _ = i.ack.send(());
                Some((
                    i.ifname.clone(),
                    i.mode,
                    i.path.is_none()
                        && i.summary.is_none()
                        && i.inactive.as_deref() == Some("both failed"),
                ))
            }
            _ => None,
        })
    }

    #[test]
    fn installing_nothing_tells_every_shard_and_waits_for_each() {
        // Reads the process-wide stop flag (`stopping()`).
        let _flag = SHUTDOWN_FLAG
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        use crate::xdp_switch::SwitchOps;
        let (mut coord, rxs) = coordinator(2);
        coord.ifname = Some("a0".to_string());
        coord.current = Some(crate::control::XdpMode::Generic);
        let threads: Vec<_> = rxs.into_iter().map(takes_install).collect();
        assert_eq!(
            coord.install(
                Err("both failed".to_string()),
                crate::control::XdpMode::Native
            ),
            0
        );
        for t in threads {
            assert_eq!(
                t.join().unwrap(),
                Some(("a0".to_string(), crate::control::XdpMode::Native, true))
            );
        }
        assert_eq!(coord.current, None, "nothing open now");

        // A shard that never takes its sockets is late; one that exited is
        // not asked.
        let (mut coord, mut rxs) = coordinator(3);
        let silent = rxs.pop().unwrap();
        drop(rxs.pop());
        let t = takes_install(rxs.pop().unwrap());
        assert_eq!(
            coord.install(
                Err("both failed".to_string()),
                crate::control::XdpMode::Generic
            ),
            1
        );
        assert!(t.join().unwrap().is_some());
        assert!(matches!(silent.try_recv(), Ok(ShardXdpCmd::Install(_))));
    }

    #[test]
    fn detaching_with_nothing_attached_succeeds_and_forgets_the_program_state() {
        // Reads the process-wide stop flag (`stopping()`).
        let _flag = SHUTDOWN_FLAG
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        use crate::xdp_switch::SwitchOps;
        reset_shutdown();
        let (mut coord, _rxs) = coordinator(1);
        coord
            .counters
            .set_program_state(yip_io::af_xdp::PROGRAM_GONE);
        coord.detach().unwrap();
        assert_eq!(
            coord.counters.program_state(),
            yip_io::af_xdp::PROGRAM_UNKNOWN
        );
        assert!(!coord.stopping());
    }

    /// A switch stops with the shards: the coordinator sees a shutdown
    /// request.
    #[test]
    fn the_coordinator_stops_on_a_shutdown_request() {
        let _flag = SHUTDOWN_FLAG
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        use crate::xdp_switch::SwitchOps;
        reset_shutdown();
        let (coord, _rxs) = coordinator(1);
        assert!(!coord.stopping());
        request_shutdown();
        let stopped = coord.stopping();
        reset_shutdown();
        assert!(stopped, "a shutdown request stops a switch");
    }

    #[test]
    fn a_release_drains_and_shard_0_shows_the_path_off_at_once() {
        let mut state = crate::control::XdpState::default();
        let c = counters();
        publish_xdp_state(&mut state, &summary(XskBindMode::Copy), &c);
        let mut kept = Some(summary(XskBindMode::Copy));
        // Shard 1 changes nothing shown.
        let before = state.clone();
        let t0 = std::time::Instant::now();
        let r = start_release(1, None, &mut kept, &mut state, "eth7", t0, ());
        assert!(r.due(false, false, t0));
        assert!(!r.due(true, false, t0), "draining for DRAIN");
        assert_eq!(state, before);
        assert!(kept.is_some());
        // Shard 0: off, in the mode the summary had, and the summary gone.
        start_release(0, None, &mut kept, &mut state, "eth7", t0, ());
        let mut off = before.clone();
        publish_xdp_off(
            &mut off,
            "eth7",
            crate::control::XdpMode::Native,
            SWITCHING_REASON,
        );
        assert_eq!(state, off);
        assert_eq!(state.inactive_reason.as_deref(), Some(SWITCHING_REASON));
        assert!(kept.is_none());
        // Without a summary, the mode shown stays.
        state.configured_mode = crate::control::XdpMode::Generic;
        start_release(0, None, &mut kept, &mut state, "eth7", t0, ());
        assert_eq!(state.configured_mode, crate::control::XdpMode::Generic);
    }

    #[test]
    fn the_coordinator_checks_its_program_once_a_second() {
        let (mut coord, _rxs) = coordinator(1);
        coord
            .counters
            .set_program_state(yip_io::af_xdp::PROGRAM_GONE);
        // Nothing attached: unknown.
        coord.tick();
        assert_eq!(
            coord.counters.program_state(),
            yip_io::af_xdp::PROGRAM_UNKNOWN
        );
        assert!(coord.last_check.is_some());
        // Not due again yet: left alone.
        coord
            .counters
            .set_program_state(yip_io::af_xdp::PROGRAM_GONE);
        coord.tick();
        assert_eq!(coord.counters.program_state(), yip_io::af_xdp::PROGRAM_GONE);
    }

    #[test]
    fn a_switch_with_no_interface_is_refused_and_changes_nothing() {
        let (mut coord, rxs) = coordinator(2);
        let (reply, answer) = std::sync::mpsc::channel();
        coord.switch(crate::xdp_switch::SwitchRequest {
            mode: crate::control::XdpMode::Native,
            reply,
            slot: crate::xdp_switch::SwitchSlot::take(&std::sync::Arc::default()).unwrap(),
        });
        let r = answer.try_recv().expect("answered at once");
        assert!(
            matches!(&r, crate::control::ControlResponse::Err { error, .. }
                if error.contains("driver=xdp has no interface")),
            "{r:?}"
        );
        assert!(
            rxs.iter().all(|rx| rx.try_recv().is_err()),
            "a shard was told something"
        );
        assert_eq!(coord.current, None);
    }

    #[test]
    fn xdp_counters_note_lists_every_counter() {
        assert_eq!(
            xdp_counters_note(&counters()),
            "yipd: driver=xdp: AF_XDP rx 101 tx 103 datagrams (multi-buffer rx 112 tx 113); \
             kernel socket rx 105 tx 106 \
             (of which tx ring full 109, frame build failed 110, ring stalled 116); rx \
             malformed 107 not local 108 martian 114 bad checksum 115; send errors 111; kernel: rx dropped 1000303 rx_ring_full 1111 fill_empty 5050 \
             invalid rx 2020 tx 3030 (TX chunks lost) tx_ring_empty 6060"
        );
    }

    fn xdp_config(extra: &str) -> Config {
        Config::parse(&format!(
            "device=yip0\nlisten=127.0.0.1:0\n\
             local_private=00000000000000000000000000000000000000000000000000000000000000ff\n\
             local_public=00000000000000000000000000000000000000000000000000000000000000aa\n\
             peer_public=00000000000000000000000000000000000000000000000000000000000000bb\n\
             peer_endpoint=127.0.0.1:51820\n{extra}"
        ))
        .unwrap()
    }

    fn opened() -> XdpOpened {
        XdpOpened {
            bound_mode: XskBindMode::Copy,
            zero_copy_queues: vec![],
            attached_mode: "native",
            tx_budget: 32,
            queues: 3,
            shard_queues: vec![vec![0, 2], vec![1]],
            multi_buffer: true,
            need_wakeup: false,
            frags_program: true,
            frags_refused: None,
            native_refused: None,
            zero_copy_refused: None,
            prog_id: Some(77),
        }
    }

    #[test]
    fn the_bind_mode_follows_xdp_mode_unless_copy_is_forced() {
        assert_eq!(xdp_bind_mode(Some("native"), None), (Some("native"), None));
        assert_eq!(xdp_bind_mode(None, Some(" ")), (None, None));
        assert_eq!(
            xdp_bind_mode(Some("native"), Some("copy")),
            (Some("generic"), None)
        );
        assert_eq!(xdp_bind_mode(None, Some(" COPY ")), (Some("generic"), None));
        assert_eq!(
            xdp_bind_mode(Some("auto"), Some("zc")),
            (
                Some("auto"),
                Some("yipd: warning: YIP_XDP_BIND=zc ignored (only copy is known)".to_string())
            )
        );
    }

    #[test]
    fn the_chunk_size_comes_from_the_environment_when_valid() {
        let d = XskQueueConfig::default();
        assert_eq!(xdp_queue_config(None), (d, None));
        assert_eq!(xdp_queue_config(Some("")), (d, None));
        for n in [2048usize, 4096] {
            let (c, w) = xdp_queue_config(Some(&format!(" {n} ")));
            assert_eq!(w, None);
            assert_eq!(c.chunk_size, n);
            assert_eq!(c.ring_size, d.ring_size);
        }
        for bad in ["1024", "8192", "4095", "big"] {
            let (c, w) = xdp_queue_config(Some(bad));
            assert_eq!(c, d, "{bad}");
            assert_eq!(
                w.as_deref(),
                Some(
                    format!(
                        "yipd: warning: YIP_XDP_CHUNK_SIZE={bad} ignored (2048 or 4096); \
                         using 4096"
                    )
                    .as_str()
                )
            );
        }
    }

    #[test]
    fn setup_xdp_opens_the_configured_interface_and_sums_it_up() {
        assert_eq!(chunks_per_queue(&XskQueueConfig::default()), 4096);
        assert_eq!(
            chunks_per_queue(&XskQueueConfig {
                ring_size: 512,
                chunk_size: 2048
            }),
            1024
        );

        let config = xdp_config("xdp=true\nxdp_ifname=eth7\nxdp_mode=native\n");
        let mut seen = None;
        let (dp, s) = setup_xdp(&config, |ifname, mode, flags, cfg| {
            seen = Some((ifname.to_string(), mode.map(str::to_string), flags, cfg));
            Ok(("the data path", opened()))
        })
        .expect("the data path opened");
        assert_eq!(dp, "the data path");
        assert_eq!(s, summary(XskBindMode::Copy));
        assert_eq!(
            seen,
            Some((
                "eth7".to_string(),
                Some("native".to_string()),
                4,
                XskQueueConfig::default()
            ))
        );

        // No mode: auto (flags 0).
        let config = xdp_config("xdp=true\nxdp_ifname=eth7\n");
        let (_, s) = setup_xdp(&config, |_, mode, flags, _| {
            assert_eq!((mode, flags), (None, 0));
            Ok(((), opened()))
        })
        .expect("the data path opened");
        assert_eq!(s.configured_mode, crate::control::XdpMode::Auto);

        // A failure to open leaves the kernel socket.
        let config = xdp_config("xdp=true\nxdp_ifname=eth7\nxdp_mode=native\n");
        let r = setup_xdp::<()>(&config, |_, _, _, _| {
            Err(io::Error::other("no such device"))
        });
        assert_eq!(
            r.err().as_deref(),
            Some("AF_XDP setup on eth7 failed at startup: no such device"),
            "the reason status shows"
        );

        // Offload is refused before anything is opened (#564).
        let mut called = false;
        let e = open_xdp::<()>("yip-no-such0", Some("offload"), &mut |_, _, _, _| {
            called = true;
            Ok(((), opened()))
        })
        .unwrap_err();
        assert!(!called);
        assert_eq!(e.kind(), io::ErrorKind::Unsupported);
        assert!(
            e.to_string()
                .starts_with("xdp_mode=offload is not supported by the driver of yip-no-such0 ("),
            "{e}"
        );
    }

    #[test]
    fn egress_pool_size_reads_env() {
        let orig_pool = std::env::var_os("YIP_EGRESS_POOL");
        let orig_size = std::env::var_os("YIP_EGRESS_POOL_SIZE");
        std::env::remove_var("YIP_EGRESS_POOL");
        std::env::remove_var("YIP_EGRESS_POOL_SIZE");
        assert_eq!(egress_pool_size(), None);
        std::env::set_var("YIP_EGRESS_POOL", "1");
        assert_eq!(egress_pool_size(), Some(4));
        std::env::set_var("YIP_EGRESS_POOL_SIZE", "7");
        assert_eq!(egress_pool_size(), Some(7));
        match orig_pool {
            Some(v) => std::env::set_var("YIP_EGRESS_POOL", v),
            None => std::env::remove_var("YIP_EGRESS_POOL"),
        }
        match orig_size {
            Some(v) => std::env::set_var("YIP_EGRESS_POOL_SIZE", v),
            None => std::env::remove_var("YIP_EGRESS_POOL_SIZE"),
        }
    }

    /// The cert routes of a dropped epoch stay owed, unless a later epoch of
    /// the peer brings its own.
    #[test]
    fn a_later_epoch_replaces_the_routes_of_a_dropped_one() {
        let peer_pk = [7; 32];
        let epoch = |net: u8| {
            ShardMsg::SessionEpoch(Box::new(SessionEpochMsg {
                peer_pk,
                send_key: [1; 32],
                recv_key: [1; 32],
                auth_key: [1; 16],
                hp_key: [1; 16],
                endpoint: None,
                confirmed_endpoint: None,
                confirmed: true,
                replay: yip_crypto::SharedReplay::for_peer_shards(2),
                relay: false,
                cert_routes_v4: vec![(std::net::Ipv4Addr::new(10, net, 0, 0), 16)],
                cert_routes_v4_withheld: false,
            }))
        };
        for again in [false, true] {
            let mut owed = std::collections::VecDeque::new();
            owe(&mut owed, epoch(1));
            owe(&mut owed, ShardMsg::SessionDropped(peer_pk));
            if again {
                owe(&mut owed, epoch(2));
            }
            // Compacted once there are enough of them.
            for _ in 0..COMPACT_FROM.next_power_of_two() {
                owe(&mut owed, ShardMsg::SessionDropped([9; 32]));
            }
            let routes = owed
                .iter()
                .filter(|m| matches!(m, ShardMsg::CertRoutesV4 { .. }))
                .count();
            let epochs = owed
                .iter()
                .filter(|m| matches!(m, ShardMsg::SessionEpoch(_)))
                .count();
            assert_eq!((routes, epochs), if again { (0, 1) } else { (1, 0) });
        }
    }

    #[test]
    fn shard_for_addr_hashes_fd00_and_non_fd_distinctly() {
        // fd00::/8 hashes octets[1..9] (low byte = octet[8] = 1 -> shard 1);
        // non-fd00 hashes octets[8..16] (low byte = octet[15] = 2 -> shard 2).
        let mesh = Ipv6Addr::new(0xfd00, 0, 0, 0, 0x0100, 0, 0, 0x0002);
        let non_mesh = Ipv6Addr::new(0xfe80, 0, 0, 0, 0x0100, 0, 0, 0x0002);
        assert_eq!(shard_for_addr(mesh, 4), 1);
        assert_eq!(shard_for_addr(non_mesh, 4), 2);
    }
}
