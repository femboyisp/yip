#![deny(clippy::print_stderr, clippy::print_stdout)]

//! Mutex-free data plane: owns the AEAD session, FEC transport, wire codec,
//! and auxiliary buffers.  Driven by the epoll event loop in `yip_io::poll`.

use std::collections::{BTreeSet, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::Arc;

use yip_crypto::session::ChaCha20Poly1305Cipher;
use yip_crypto::{rekey_transport_key, split_wire_counter, PHASE_BIT};
use yip_transport::{
    ControlFrame, FecCodec, FlowClass, LossDetector, PlpmtuController, PmtuManager, RetxBuffer,
    RttEstimator, Transport, MAX_NACK,
};
use yip_wire::{Codec, WireCodec as _};
use zeroize::{Zeroize, Zeroizing};

/// When a lone copy falls due on time alone, after its packet (tests).
#[cfg(test)]
const ONE_COPY: u64 = crate::copy_line::COPY_GAP_MS + 1;
use crate::copy_line::{CopyLine, PendingCopy};
use crate::crypto_pool::outbound::{
    EncryptTask, OutboundCryptoPool, MAX_PACKET_LEN as MAX_OUTBOUND_LEN,
};
use crate::handshake::{Established, PacketType};
use crate::mac_table::{
    LearnOrigin, MacTable, DEFAULT_MAC_TABLE_CAPACITY, DEFAULT_MAC_TABLE_TTL_MS,
};
use crate::mode::TunnelMode;
use crate::rlnc_glue::{self, SourceRing};
use crate::wire_glue;

/// Lock-free atomic counters for data-plane ingress and egress error conditions.
#[derive(Debug, Default)]
pub struct DataPlaneCounters {
    pub ingress_deframe_errors: AtomicU64,
    pub ingress_frame_to_symbol_errors: AtomicU64,
    pub ingress_open_errors: AtomicU64,
    pub ingress_control_short_errors: AtomicU64,
    pub ingress_control_malformed_errors: AtomicU64,
    pub ingress_seal_errors: AtomicU64,
    pub tick_seal_errors: AtomicU64,
    /// Times the MTU black-hole detector dropped the symbol size (#536).
    pub mtu_blackhole_fallbacks: AtomicU64,
    /// Times the symbol size was cut to fit the local interface MTU (#538).
    pub mtu_local_fits: AtomicU64,
    /// Times a peer went to DF-clear sends: even floor-size probes needed
    /// router fragmentation (#538).
    pub mtu_df_clear: AtomicU64,
    /// Times a peer went back to DF set: the raise timer's floor-size probe
    /// passed with DF set (#538 follow-up).
    pub mtu_df_clear_recoveries: AtomicU64,
}

// ── constants (wired into DataPlane::new; tunnel.rs keeps its own copies until
//    Task 3 replaces the two-thread loop with this DataPlane) ─────────────────

/// How often a node with several shards tells its peer how many it has.
const SHARDS_INTERVAL_MS: u64 = 5_000;
/// How long a peer's shard count is believed, so that one that restarts with
/// another count, or an older version, is noticed.
const PEER_SHARDS_TTL_MS: u64 = 20_000;

/// How many times an epoch sends `Capabilities` again, after its first tick,
/// to a peer that has not said it received them. An older peer never will.
const CAPS_RESENDS: u8 = 3;
/// One RLC announcement and two spaced retries per active hybrid epoch.
/// Even an announcement from the peer cannot acknowledge ours, so a lost
/// announcement in one direction does not suppress the retries.
const RLC_ANNOUNCEMENTS: u8 = 3;
/// Space retries of matching sliding offers and RLC announcements.
const CODEC_RETRY_MS: u64 = 250;

/// How often an epoch's keys step on the clock, before the per-session spread
/// of [`crate::epoch::rekey_interval_for`] (96–120 s).
pub(crate) const RATCHET_MS: u64 = 120_000;
/// How long either side of a step boundary both keys are accepted: the old
/// one after it, the new one (derived on demand) before it.
pub(crate) const PHASE_GRACE_MS: u64 = 15_000;
/// The furthest the keys step: 72-91 days of steps. An epoch is replaced
/// every 10 minutes long before then; the cap only bounds what a wrong
/// clock can cost, since each step is one key derivation per chain.
pub(crate) const MAX_RATCHET_STEP: u64 = 1 << 16;
/// How many packets from the peer must fail to open, over at least
/// [`DESYNC_SPAN_MS`] and with none opening between, before a ratcheting
/// epoch takes its step clock to be out of line with the peer's and asks for
/// a new handshake.
const DESYNC_FAILURES: u32 = 3;
/// See [`DESYNC_FAILURES`].
const DESYNC_SPAN_MS: u64 = 2_000;

/// Packets from the peer that reached the AEAD and failed to open, since the
/// last one that opened.
#[derive(Debug, Clone, Copy, Default)]
struct OpenFailures {
    /// When the first of them arrived.
    since_ms: Option<u64>,
    count: u32,
    /// This epoch has asked for a new handshake and been granted one: it asks
    /// once.
    asked: bool,
}

impl OpenFailures {
    /// One more failure at `now_ms`. Whether the failures now ask for a new
    /// handshake. They keep asking, failure after failure, until
    /// [`Self::granted`].
    fn fail(&mut self, now_ms: u64) -> bool {
        let since = *self.since_ms.get_or_insert(now_ms);
        self.count = self.count.saturating_add(1);
        !self.asked
            && self.count >= DESYNC_FAILURES
            && now_ms.saturating_sub(since) >= DESYNC_SPAN_MS
    }

    /// A new handshake was granted: ask no more in this epoch.
    fn granted(&mut self) {
        self.asked = true;
    }

    /// A packet opened: the count starts again.
    fn opened(&mut self) {
        self.since_ms = None;
        self.count = 0;
    }
}

/// What an epoch knows of the peer's capabilities.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct PeerCapabilities {
    /// The peer steps its keys on the clock.
    ratchets: bool,
    /// The peer has received this epoch's `Capabilities`.
    acked: bool,
    /// How many shards the peer sends from, if it said.
    shards: Option<u8>,
    /// Peer offer for this epoch. Only matching modes enable sliding repairs.
    codec: FecCodec,
    /// The peer advertised RLC-v1. This may arrive before its hybrid offer.
    rlc: bool,
}

/// The codec field offered by new sessions, RS by default.
static FEC_OFFER: AtomicU8 = AtomicU8::new(FecCodec::Rs.offer_flags());

/// RLNC repairs this process sent, and packets RLNC repairs recovered here
/// (opened), over every session (#570): `yip_rlnc_*` in the metrics.
static RLNC_REPAIRS_SENT: AtomicU64 = AtomicU64::new(0);
static RLNC_RECOVERED: AtomicU64 = AtomicU64::new(0);
static RLC_REPAIRS_SENT: AtomicU64 = AtomicU64::new(0);
static RLC_RECOVERED: AtomicU64 = AtomicU64::new(0);

// Process-wide decisions on authenticated Default NACKs across all peers
// and epochs. Each repeated request counts again.
static DEFAULT_NO_HISTORY: AtomicU64 = AtomicU64::new(0);
static DEFAULT_PATH: AtomicU64 = AtomicU64::new(0);
static DEFAULT_WINDOW: AtomicU64 = AtomicU64::new(0);
static DEFAULT_BUDGET: AtomicU64 = AtomicU64::new(0);
static DEFAULT_CREDIT: AtomicU64 = AtomicU64::new(0);
static DEFAULT_SCHEDULED: AtomicU64 = AtomicU64::new(0);

pub(crate) fn default_retry_totals() -> [(&'static str, u64); 6] {
    [
        ("no_history", &DEFAULT_NO_HISTORY),
        ("path", &DEFAULT_PATH),
        ("window", &DEFAULT_WINDOW),
        ("budget", &DEFAULT_BUDGET),
        ("credit", &DEFAULT_CREDIT),
        ("scheduled", &DEFAULT_SCHEDULED),
    ]
    .map(|(name, count)| (name, count.load(Ordering::Relaxed)))
}

/// RLC-v1 repairs sent and authenticated recoveries, across all sessions.
pub fn rlc_totals() -> (u64, u64) {
    (
        RLC_REPAIRS_SENT.load(Ordering::Relaxed),
        RLC_RECOVERED.load(Ordering::Relaxed),
    )
}

/// RLNC repairs sent and packets recovered by them, by this process.
pub fn rlnc_totals() -> (u64, u64) {
    (
        RLNC_REPAIRS_SENT.load(Ordering::Relaxed),
        RLNC_RECOVERED.load(Ordering::Relaxed),
    )
}

/// Set once at startup. An epoch retains its offer for its lifetime.
pub fn set_fec_offer(codec: FecCodec) {
    FEC_OFFER.store(codec.offer_flags(), Ordering::Relaxed);
}

fn fec_offer_now() -> FecCodec {
    FecCodec::from_offer_flags(FEC_OFFER.load(Ordering::Relaxed))
}

const SENT_LOG_CAPACITY: usize = 32_768;

/// The receiver's least reordering grace: a gap younger than this is not yet
/// reported, and one an original fills at 80% of it or later widens it (a
/// copy never does).
const BASE_REORDER_GRACE_MS: u64 = 5;

// Copies are timed to fill a gap before it is reported (#522): on time one
// leaves at most `MAX_COPY_WAIT_US` after its packet, which the receiver's
// floored ms clock reads up to 1 ms longer. A late wake can push it further;
// that costs at most one spurious NACK and never widens the grace, as the
// receiver reads a copy as a repair.
const _: () =
    assert!(crate::copy_line::MAX_COPY_WAIT_US + 1_000 <= BASE_REORDER_GRACE_MS * 1_000 * 4 / 5);

// ── MTU black-hole detection (RFC 8899 §4.3, §5.2, #536) ─────────────────────
// Loss reports only raise the suspicion: at high rates the peer gives up on
// most of a burst's gaps without naming them, so the NACKs cannot measure how
// much of each size was lost. Probes settle it: in each round one probe as
// large as the data being lost and one at the PLPMTUD floor go out together,
// each acknowledged by its id. Large probes lost while floor probes get
// through, round after round, is a black hole; anything else is not.

/// Ciphertext at or above this is a large packet: above the floor's reach.
const BH_LARGE_LEN: u16 = 1200;
/// First-time NACKs of large packets that make the path suspect.
const BH_SUSPECT_LARGE: u32 = 4;
/// Rounds whose large probe was lost and floor probe acknowledged, none of
/// them with the large probe acknowledged, that confirm a black hole.
const BH_CONFIRM_ROUNDS: u8 = 3;
/// Rounds with both probes lost (the path is down, not narrow) before the
/// check gives up.
const BH_MAX_SILENT_ROUNDS: u8 = 3;
/// Wait for a round's acks, on top of the RTT bound, and its limits.
const BH_ROUND_EXTRA_MS: u64 = 50;
const BH_ROUND_MIN_MS: u64 = 100;
const BH_ROUND_MAX_MS: u64 = 1_000;
/// The wait with no round-trip sample yet. An ack that comes later still
/// counts: a late large ack ends the check, and a late floor ack only makes
/// a round inconclusive, so a short guess cannot cause a fallback.
const BH_ROUND_NO_RTT_MS: u64 = 300;
/// Hold-off after a check ends. Fixed, not growing: a hold-off left by
/// checks that found only congestion delays the fallback for a black hole
/// that starts during it, and growing it to 8 s held real black holes off
/// for seconds after congested ones (#538). A check that finds congestion
/// ends after one round, so this costs at most one probe pair a second, and
/// only while large packets keep being lost.
const BH_HOLDOFF_MS: u64 = 1_000;
/// Probe ids of the check, apart from PLPMTUD's (which count up from 1).
const BH_PROBE_ID_BASE: u16 = 0xF000;
/// How long a DF-clear fallback lasts before a floor-size probe with DF set
/// checks whether the path still needs it: RFC 8899's `PMTU_RAISE_TIMER`
/// (600 s). A false positive, or a narrow hop that has gone, would otherwise
/// keep the peer at the floor, one `sendto` a datagram, for the session.
const DF_CLEAR_RAISE_MS: u64 = 600_000;
/// Tries of that probe, a round wait apart, before another
/// [`DF_CLEAR_RAISE_MS`]: one lost to congestion does not cost ten minutes.
const DF_CLEAR_RAISE_TRIES: u8 = 3;
/// Least time between reads of the local interface MTU after refusals.
const LOCAL_MTU_MIN_INTERVAL_MS: u64 = 1_000;
/// Smallest symbol size a local interface MTU cuts to: the IPv4 minimum
/// reassembly size (576) less the headers, with room to spare.
const LOCAL_MTU_MIN_SYMBOL: u16 = 512;

/// The underlay tier [`PmtuManager`] clamps TCP MSS for, given a symbol size
/// PLPMTUD confirmed.
fn plpmtu_wire_mtu(symbol_size: u16) -> u16 {
    match symbol_size {
        s if s >= 1436 => 1500,
        s if s >= 1320 => 1280,
        _ => 1184,
    }
}

/// An MTU black-hole fallback, for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlackholeFallback {
    pub peer: SocketAddr,
    /// Symbol size before and after.
    pub from: u16,
    pub to: u16,
    /// Wire length of the probes that were lost, and of those that were not;
    /// for a local cut, of the largest data datagram before and after.
    pub lost_len: u16,
    pub passed_len: u16,
    /// Set when the cut came from the local interface's MTU (this value)
    /// rather than from probes.
    pub local_mtu: Option<u32>,
    /// Set when even floor-size probes needed DF clear to get through: the
    /// peer is now sent to with DF clear, for routers to fragment.
    pub df_clear: bool,
}

/// The black-hole check's progress.
#[derive(Debug, Clone, Copy, Default)]
struct BlackholeCheck {
    /// First-time NACKs of large packets since the last check.
    suspect_large: u32,
    /// Largest symbol among them (the object, or the symbol size if smaller).
    suspect_sym: u16,
    /// The current round, if a check is running.
    round: Option<BlackholeRound>,
    /// Rounds so far: large lost and floor acknowledged; both lost.
    confirmed: u8,
    silent: u8,
    /// No new check before this.
    holdoff_until_ms: u64,
    next_id: u16,
    /// Large probe ids of this check's earlier rounds, to catch a late ack.
    earlier_large: [Option<u16>; BH_CONFIRM_ROUNDS as usize + BH_MAX_SILENT_ROUNDS as usize],
    /// One of them was acknowledged after its round ended.
    late_large_ack: bool,
    /// This check runs with DF clear toward the peer: the last one lost even
    /// the floor-size probes (#538).
    df_clear_trial: bool,
}

/// The raise timer of a DF-clear fallback (see [`DF_CLEAR_RAISE_MS`]).
#[derive(Debug, Clone, Copy, Default)]
struct DfClearRaise {
    /// When the next floor-size DF-set probe is due.
    next_ms: u64,
    /// The probe out now: its id and when it went.
    probe: Option<(u16, u64)>,
    /// Probes sent since the timer last fired.
    tries: u8,
    /// Ids of this cycle's probes: an ack of any, however late, proves the
    /// path carries the floor with DF set. Kept until the next cycle starts.
    ids: [Option<u16>; DF_CLEAR_RAISE_TRIES as usize],
    /// A cycle of tries is under way (its first probe has gone).
    in_cycle: bool,
}

#[derive(Debug, Clone, Copy)]
struct BlackholeRound {
    /// Symbol size the large probe stands for.
    sym: u16,
    large_id: u16,
    floor_id: u16,
    /// When its probes went out.
    sent_ms: u64,
    large_acked: bool,
    floor_acked: bool,
}

// Must cover a repair round trip of sending: 1 Gbit/s of 1400-byte packets for
// ~360 ms. A NACK for an evicted entry cannot be served.
const RETX_BUFFER_MAX: usize = 32_768;
const RETX_BUFFER_TTL_MS: u64 = 2000;

// A retransmission is the whole object plus this many repair symbols, so it
// survives losses of its own: alone, a lost retransmission holds the inner
// TCP's data for another round trip (#522).
// A repeat means the last one did not get through. For a one-symbol object the
// repair symbols are copies, and go on the copy line rather than right behind it.
// With FEC off (`fec_preset=off`) it is the object alone.
const RETX_REPAIR_FIRST: u32 = 1;
const RETX_REPAIR_REPEAT: u32 = 2;

// Retransmission budget: at most 2/5 of the symbols originally sent, plus a
// burst. The inner TCP flow never sees a loss that ARQ repairs, so without a
// cap a congested bottleneck would be answered with ever more traffic. Past the
// budget, losses reach TCP and it backs off.
const RETX_EARN_PER_SYMBOL: u32 = 2;
const RETX_COST_PER_SYMBOL: u32 = 5;
const RETX_BUDGET_MAX: u32 = 16_384 * RETX_COST_PER_SYMBOL;
const RETX_BUDGET_START: u32 = 256 * RETX_COST_PER_SYMBOL;

// NACK repeat interval before the path's round trip is known, and its floor.
const NACK_RETRY_DEFAULT_MS: u64 = 100;
const NACK_RETRY_MIN_MS: u64 = 20;

// Round trip above which waiting for a repair costs the inner TCP flow more than
// sending parity up front, as long as the path has room for it.
const PROACTIVE_MIN_RTT_MS: u64 = 40;

// Round trip above which a gap is not held open for repair at all. The wait reads
// as a doubling of path delay, which makes CUBIC leave slow start hundreds of
// megabits early; on such paths up-front parity carries the load alone.
const MAX_REPAIR_RTT_MS: u64 = 150;

// Below this smallest round trip (ms) a path that has been clean skips the
// per-packet retransmit copy (see `DataPlane::short_path`).
const CLEAN_RETX_SKIP_MAX_RTT_MS: u64 = 10;

// Longest the end of a TUN burst waits for the crypto pool.
const MAX_SEAL_WAIT: std::time::Duration = std::time::Duration::from_millis(100);

// Longest a TCP gap is held open for repair, whatever the round trip.
const MAX_REPAIR_HOLD_MS: u64 = 1_000;
// Base detection grace plus feedback pacing, added to the repair round trips.
// The detector's grace beyond its base (widened by observed reordering) is
// added on top: a gap is declared lost, and its repair asked for, that much
// later.
const REPAIR_HOLD_SLACK_MS: u64 = 30;

// How often (in milliseconds of elapsed tunnel time) the ingress side emits
// a loss-feedback Control packet to the peer.
const FEEDBACK_INTERVAL_MS: u64 = 30;
/// Periodic feedback continues this long after the session last sent or
/// received data, which covers tail-loss recovery (the receiver's feedback is
/// what tells the sender a final flight was lost). After that an idle session
/// sends only a keepalive every [`IDLE_KEEPALIVE_MS`], instead of a feedback
/// packet every 30 ms for as long as it exists.
pub(crate) const FEEDBACK_LINGER_MS: u64 = 2_000;
/// Data unanswered for this long means the peer no longer has the session: see
/// [`DataPlane::unanswered`].
pub(crate) const UNANSWERED_REKEY_MS: u64 = 15_000;
/// Keepalive interval for an idle session: holds NAT and firewall mappings
/// open (they commonly expire after 30 s or more of silence).
pub(crate) const IDLE_KEEPALIVE_MS: u64 = 25_000;
/// With obfuscation on, each idle keepalive interval is drawn from
/// `MIN_IDLE_KEEPALIVE_MS..=IDLE_KEEPALIVE_MS`, so that keepalives carry no
/// fixed period for traffic analysis to match. Jittered only downward, to stay
/// inside the NAT timeouts above.
const MIN_IDLE_KEEPALIVE_MS: u64 = 20_000;

/// From this long after the last traffic on, feedback draws the gap to the
/// first keepalive: before [`FEEDBACK_LINGER_MS`] ends, but not all the time.
const EARLY_KEEPALIVE_ROLL_MS: u64 = 1_000;

/// A value drawn uniformly from `lo..=hi` (`lo <= hi`) with the OS RNG.
#[expect(clippy::expect_used, reason = "OS RNG failure is unrecoverable")]
fn random_in(lo: u64, hi: u64) -> u64 {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("OS RNG");
    lo + u64::from_le_bytes(b) % (hi - lo + 1)
}
// Minimum interval between gap-triggered immediate loss feedback emissions.
const MIN_GAP_FEEDBACK_INTERVAL_MS: u64 = 5;
// The same, when the last emission was full and more losses are waiting.
const MIN_BACKLOG_FEEDBACK_INTERVAL_MS: u64 = 1;
// Reports sent in one emission while each is full.
const MAX_REPORTS_PER_EMISSION: usize = 4;

// How often to sweep the MAC table for expired entries. `tick` fires on every
// epoll iteration (≥100 Hz), so an unconditional O(n) sweep would scan the whole
// table on every loop pass; gate it to ~1 s (TTL is independently enforced on
// lookup, so a coarse sweep only bounds memory).
const MAC_SWEEP_INTERVAL_MS: u64 = 1_000;
const SINGLE_REMOTE_PEER_ID: u64 = 1;
const LOCAL_TAP_PEER_ID: u64 = 0;
const ETHERNET_HEADER_LEN: usize = 14;
const ETHERNET_SOURCE_MAC_OFFSET: usize = 6;
const DRAINED_SCRATCH_CAP: usize = 32;

/// Put `pkt` at `bufs[*count]`, reusing a buffer there or adding one, and
/// count it.
fn push_drained(bufs: &mut Vec<Vec<u8>>, count: &mut usize, pkt: &[u8]) {
    if *count < bufs.len() {
        bufs[*count].clear();
        bufs[*count].extend_from_slice(pkt);
    } else {
        bufs.push(pkt.to_vec());
    }
    *count += 1;
}

/// Give every drain scratch buffer its 2 KB on first use, so draining stays
/// allocation-free afterwards without idle sessions holding the buffers.
fn warm_drained(bufs: &mut [Vec<u8>]) {
    if bufs.first().is_some_and(|b| b.capacity() == 0) {
        for b in bufs.iter_mut() {
            b.reserve(2048);
        }
    }
}
const SCRATCH_BUFFER_MAX_CAP: usize = 65_536 + 256;

// ── SentLog ───────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ClassCounts {
    pub realtime: u32,
    pub bulk: u32,
    pub default: u32,
}

/// Sized packet breakdown across recent transmission windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SizeCounts {
    pub large: u32,
    pub small: u32,
}

/// A bounded ring-log that maps sealed-packet counters to their [`FlowClass`] and wire byte size.
///
/// Entries are inserted in arrival order (monotone counter sequence from the
/// AEAD) and evicted oldest-first once `capacity` is reached. Lookup is
/// O(1) via the `HashMap`; eviction is O(1) via the `VecDeque`.
pub struct SentLog {
    capacity: usize,
    map: yip_transport::counter_map::CounterMap<(FlowClass, u16)>,
    order: VecDeque<(u64, FlowClass, u16)>,
    /// Whole-map counts for repeated reports and other shards' watermarks.
    /// Keep Ack separate from Default, as the original map scan did.
    class_totals: [usize; 4],
    /// Counters sent without parity, ascending, bounded like `order`.
    bare: VecDeque<u64>,
}

impl SentLog {
    /// `capacity` bounds the log. Storage is reserved on the first insert,
    /// not here: an idle session (most of a large mesh) holds none, and a
    /// sending one is allocation-free from its first packet on.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            map: yip_transport::counter_map::counter_map_with_capacity(0),
            order: VecDeque::new(),
            class_totals: [0; 4],
            bare: VecDeque::new(),
        }
    }

    pub fn insert(&mut self, counter: u64, class: FlowClass, len: u16) {
        if self.order.capacity() == 0 {
            self.map.reserve(self.capacity);
            self.order.reserve(self.capacity);
            self.bare.reserve(self.capacity);
        }
        if self.map.len() >= self.capacity {
            if let Some((oldest, _, _)) = self.order.pop_front() {
                if let Some((removed, _)) = self.map.remove(&oldest) {
                    self.class_totals[usize::from(wire_glue::class_to_flags(removed))] -= 1;
                }
            }
        }
        if let Some((previous, _)) = self.map.insert(counter, (class, len)) {
            self.class_totals[usize::from(wire_glue::class_to_flags(previous))] -= 1;
        }
        self.class_totals[usize::from(wire_glue::class_to_flags(class))] += 1;
        self.order.push_back((counter, class, len));
    }

    /// Note that `counter`, a Bulk packet or a feedback report, carries no parity.
    /// Counters arrive in order except around packets still in the crypto pool.
    pub fn mark_bare(&mut self, counter: u64) {
        if self.bare.len() >= self.capacity {
            self.bare.pop_front();
        }
        let at = match self.bare.back() {
            Some(&last) if last > counter => self.bare.partition_point(|&c| c < counter),
            _ => self.bare.len(),
        };
        self.bare.insert(at, counter);
    }

    /// Whether `counter` was sent without parity.
    pub fn is_bare(&self, counter: u64) -> bool {
        self.bare.binary_search(&counter).is_ok()
    }

    /// Packets sent without parity with counters in `start..=end`.
    pub fn count_bare(&self, start: u64, end: u64) -> u32 {
        let from = self.bare.partition_point(|&c| c < start);
        let to = self.bare.partition_point(|&c| c <= end);
        u32::try_from(to.saturating_sub(from)).unwrap_or(u32::MAX)
    }

    pub fn get(&self, counter: u64) -> Option<FlowClass> {
        self.map.get(&counter).map(|&(c, _)| c)
    }

    pub fn get_len(&self, counter: u64) -> Option<u16> {
        self.map.get(&counter).map(|&(_, l)| l)
    }

    /// Number of entries in the log whose `FlowClass` matches `class`.
    pub fn count_class(&self, class: FlowClass) -> u32 {
        u32::try_from(self.class_totals[usize::from(wire_glue::class_to_flags(class))])
            .unwrap_or(u32::MAX)
    }

    pub fn count_classes_in_range(&self, start: u64, end: u64) -> ClassCounts {
        if start > end {
            return ClassCounts::default();
        }
        let (s1, s2) = self.order.as_slices();
        let mut counts = ClassCounts::default();

        let count_slice = |slice: &[(u64, FlowClass, u16)], counts: &mut ClassCounts| {
            if slice.is_empty() {
                return;
            }
            let left = slice.partition_point(|&(c, _, _)| c < start);
            let right = slice.partition_point(|&(c, _, _)| c <= end);
            if left < right {
                for &(_, class, _) in &slice[left..right] {
                    match class {
                        FlowClass::Realtime => counts.realtime = counts.realtime.saturating_add(1),
                        FlowClass::Bulk => counts.bulk = counts.bulk.saturating_add(1),
                        FlowClass::Default | FlowClass::Ack => {
                            counts.default = counts.default.saturating_add(1)
                        }
                    }
                }
            }
        };

        count_slice(s1, &mut counts);
        count_slice(s2, &mut counts);
        counts
    }

    pub fn count_sizes_in_range(&self, start: u64, end: u64) -> SizeCounts {
        if start > end {
            return SizeCounts::default();
        }
        let (s1, s2) = self.order.as_slices();
        let mut counts = SizeCounts::default();

        let count_slice = |slice: &[(u64, FlowClass, u16)], counts: &mut SizeCounts| {
            if slice.is_empty() {
                return;
            }
            let left = slice.partition_point(|&(c, _, _)| c < start);
            let right = slice.partition_point(|&(c, _, _)| c <= end);
            if left < right {
                for &(_, _, len) in &slice[left..right] {
                    if len >= 1200 {
                        counts.large = counts.large.saturating_add(1);
                    } else if len <= 256 {
                        counts.small = counts.small.saturating_add(1);
                    }
                }
            }
        };

        count_slice(s1, &mut counts);
        count_slice(s2, &mut counts);
        counts
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "introspection helper"))]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    #[cfg_attr(not(test), expect(dead_code, reason = "introspection helper"))]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

// ── Outcome ───────────────────────────────────────────────────────────────────

/// What the caller must do after `on_udp_datagram` returns.
///
/// Borrows of internal reused buffers — the caller must consume them before
/// calling any other `&mut self` method.
pub enum Outcome<'a> {
    /// Nothing to do (e.g. partial FEC object, unknown packet type, auth error).
    None,
    /// Write this slice to the TUN device (data path: decoded inner packet).
    TunWrite(&'a [u8]),
    /// Send these datagrams to the peer (control path: ARQ retransmits).
    Send(&'a [yip_io::poll::EgressDatagram]),
    /// Write to TUN *and* send datagrams (e.g. decoded inner packet + immediate loss feedback).
    TunWriteThenSend(&'a [u8], &'a [yip_io::poll::EgressDatagram]),
    /// Write a contiguous batch of packets to the TUN device.
    TunWriteBatch(&'a [Vec<u8>]),
    /// Write a contiguous batch of packets to the TUN device and send datagrams.
    TunWriteBatchThenSend(&'a [Vec<u8>], &'a [yip_io::poll::EgressDatagram]),
}

// ── DataPlane ─────────────────────────────────────────────────────────────────

/// Encoded length of a path challenge: an `MtuProbe` with no padding, which
/// its acknowledgement echoes.
const PATH_CHALLENGE_LEN: u16 = 6;

/// An authenticated control packet, for the peer manager to weigh its source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ControlHeard {
    /// The [`DataPlane::path_challenge`] it acknowledges.
    pub(crate) path_ack: Option<u16>,
}

/// Minimum interval between path RTT/loss hints broadcast from one shard to
/// the other shards on the same peer epoch (#625).
const PATH_HINT_MIN_INTERVAL_MS: u64 = 100;

/// How long a shard's own feedback stays fresh before it accepts another
/// shard's loss hint into its FEC controllers (#625).
const OWN_FEEDBACK_FRESH_MS: u64 = 200;

/// Path RTT and loss summary measured by one shard and shared with other
/// shards on the same peer epoch (#625).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathHint {
    /// Peer address this hint was measured on, so a pre-roam hint cannot
    /// poison a sibling shard that already moved to a new path (#625).
    pub peer_addr: SocketAddr,
    /// Newly measured feedback round trip in milliseconds, if any.
    pub rtt_sample_ms: Option<u64>,
    /// Observed channel/bulk loss fraction in parts per million (`0..=1_000_000`),
    /// when the report carried send/loss evidence for the sending shard.
    pub loss_ppm: Option<u32>,
    /// Unprotected (bare) bulk packets lost and sent in the sending shard's window.
    pub bare_lost: u32,
    pub bare_sent: u32,
    /// Whether the sending shard observed any new loss in this report.
    pub saw_loss: bool,
}

/// Mutex-free, I/O-free data-plane state machine.
///
/// Owns the AEAD [`yip_crypto::Session`], the FEC [`Transport`], the
/// [`yip_wire::WireCodec`], and the two auxiliary logs ([`SentLog`], [`RetxBuffer`]).
/// All methods take `&mut self`; no locks are acquired.
///
/// Framed egress datagrams are returned as a borrow of an internal reused
/// `Vec<EgressDatagram>` scratch buffer (each tagged with its FEC fate group) —
/// the caller must consume or clone them before calling any other `&mut self`
/// method.
pub struct DataPlane {
    pub counters: Arc<DataPlaneCounters>,
    session: yip_crypto::Session,
    raw_send_key: [u8; 32],
    raw_recv_key: [u8; 32],
    auth_key: [u8; 16],
    hp_key: [u8; 16],
    /// In-session encrypted control codec (#207).
    pub ctrl_codec: crate::control_codec::ControlCodec,
    /// Outbound control frame sequence nonce (#207).
    pub ctrl_send_nonce: u64,
    /// Anti-replay sliding window for inbound control frames (#207).
    pub ctrl_replay: yip_crypto::ReplayWindow,
    transport: Transport,
    /// Frames what this side sends; the peer's `recv_codec`.
    send_codec: Codec,
    /// Opens what the peer sends. Its keys are not `send_codec`'s, so a
    /// datagram of this side's own that comes back does not authenticate.
    recv_codec: Codec,
    conn_tag: u64,
    l2: bool,
    /// This (single) peer's UDP endpoint, stamped as `dst` on every egress
    /// datagram (data, ARQ retransmit, and feedback/tick alike). Multipeer
    /// 2a seam (#33): `on_udp`'s `src` is ignored here — the `PeerManager`
    /// arriving in Task 5 is what actually routes by address; until then,
    /// one peer must behave exactly as it did when the socket was connected.
    peer_addr: SocketAddr,
    /// Set by an authenticated control packet, until taken.
    control_heard: Option<ControlHeard>,
    /// Set by data that authenticated and that the replay window lets by,
    /// until taken.
    data_heard: bool,
    sent_log: SentLog,
    retx: RetxBuffer,
    detector: LossDetector,
    mac_table: MacTable,
    last_loss_report_high: u64,

    // Feedback / log timers (mirror what ingress thread holds in tunnel.rs).
    last_feedback_ms: u64,
    /// See [`Self::keepalive_now`].
    keepalive_wanted: bool,
    /// When this session last sent or received DATA (not control: counting
    /// control would let two idle peers keep each other's feedback going).
    last_traffic_ms: u64,
    /// The first and the newest data sent since anything the peer sealed was
    /// last heard; see [`Self::unanswered`].
    unanswered: Option<(u64, u64)>,
    last_sweep_ms: u64,
    /// Whether obfuscation is on for this session (`PeerManager::obf_key.is_some()`
    /// at construction). Gates whether the feedback cadence is jittered (3b Task 5).
    obf_on: bool,
    /// 16-byte data-plane obfuscation key, derived from hp_key if obfuscation is enabled.
    obf_key: Option<[u8; 16]>,
    /// Current feedback emission interval, in ms. Starts at `FEEDBACK_INTERVAL_MS`
    /// and is re-rolled after each emission: jittered ±25% when `obf_on`, held at
    /// the constant otherwise (3a's stored-jittered-interval pattern, e.g. `retry_ms`).
    feedback_interval_ms: u64,
    /// Current idle keepalive interval, in ms: [`IDLE_KEEPALIVE_MS`], re-rolled
    /// after each idle keepalive into `MIN_IDLE_KEEPALIVE_MS..=IDLE_KEEPALIVE_MS`
    /// when `obf_on`.
    keepalive_interval_ms: u64,
    /// Where in its range the next of the first keepalives after traffic
    /// falls: see [`Self::keepalive_gap`].
    early_keepalive_permille: u64,
    /// Count of ARQ retransmits emitted (for observability / periodic log).
    arq_retx_count: u64,
    /// This shard, and how many there are.
    shard: (usize, usize),
    /// The peer's shard count, and when it last said so.
    peer_shards: Option<(u8, u64)>,
    /// The peer shard count the replay windows were sized for, if any.
    replay_sized_for: Option<u8>,
    /// When this node last told the peer its shard count.
    shards_sent_ms: Option<u64>,
    /// Whether this node steps its keys on the clock. Always on; off only to
    /// stand in for an older peer in tests.
    ratchet_supported: bool,
    /// What this epoch knows of the peer's capabilities. Each epoch learns
    /// them afresh: a new handshake may come from a peer that restarted as an
    /// older version.
    caps: PeerCapabilities,
    /// How many times this epoch has sent its `Capabilities` unprompted, and
    /// when it last did.
    caps_sends: u8,
    caps_sent_ms: Option<u64>,
    /// The peer needs to hear that its `Capabilities` arrived.
    caps_reply_due: bool,
    /// RLC announcements are independent of ratchet and shard negotiation.
    rlc_sends: u8,
    next_rlc_ms: u64,
    /// This epoch's local codec offer.
    fec_offer: FecCodec,
    /// Recent one-symbol objects sent, for RLNC repairs over them.
    rlnc_tx: SourceRing,
    /// Recent one-symbol objects received, to take out of RLNC repairs.
    rlnc_rx: SourceRing,
    /// The next RLNC repair's seed (12 bits).
    rlnc_seed: u16,
    /// Scratch for coding an RLNC repair.
    rlnc_scratch: Vec<u8>,
    /// The ciphertext a one-symbol copy delivered, for the receive ring.
    rlnc_copy_ct: Vec<u8>,
    /// The newest counter opened here (data or control, any path): what
    /// `replay_latest` says, without locking every replay class.
    rx_newest: u64,
    /// See [`FallbackCipher`].
    fallback_cipher: FallbackCipher,
    /// Counter of a control packet opened here that other shards need.
    opened_control: Option<u64>,
    /// Path RTT/loss hint just measured here for other shards (#625).
    pending_path_hint: Option<PathHint>,
    /// When this shard last emitted a `PathHint` (#625).
    last_path_hint_ms: Option<u64>,
    /// When this shard last processed feedback for its own counters (#625).
    last_own_feedback_ms: Option<u64>,
    /// When this epoch began, on the clock its key steps follow (see
    /// [`Self::set_clock_offset`]). Unset (no stepping) until the epoch is
    /// installed as current.
    created_ms: Option<u64>,
    /// Time the system has spent suspended, added to `now_ms` for the key
    /// steps alone: the peer's clock ran on while ours stopped.
    clock_offset_ms: u64,
    /// When, on the ratchet clock, [`Self::step_keys`] next has anything to
    /// do: the next step's boundary, or the end of the previous step's grace.
    /// Before it, a packet's key check is one compare. 0 when unknown.
    next_key_event: u64,
    /// The first counter sealed under the current send step, and the phase of
    /// the step before it: a retransmission goes out under the phase its
    /// packet was sealed with.
    send_step_from: u64,
    prev_send_phase: bool,
    /// Counter of a packet that proved the peer steps its keys, opened under
    /// a stepped key before its `Capabilities` arrived: the other shards need
    /// to hear of it.
    caps_learned_at: Option<u64>,
    /// How the last packet [`Self::on_udp_datagram`] took went: `Some(true)`
    /// opened, `Some(false)` reached the AEAD and failed, `None` neither.
    last_open: Option<bool>,
    open_failures: OpenFailures,
    /// In-band PLPMTUD state machine.
    pub plpmtu: PlpmtuController,
    /// Dynamic underlay path MTU and TCP MSS clamping manager.
    pub pmtu: PmtuManager,
    /// The MTU black-hole check (#536).
    bh: BlackholeCheck,
    /// Whether the check may run: only on the raw UDP path, whose datagram
    /// sizes [`yip_transport::plpmtu::probe_len`] models. QUIC (quinn caps
    /// datagram sizes itself) and relay-wrapped paths turn it off.
    bh_enabled: bool,
    /// The peer is sent to with DF clear ([`yip_io::local_mtu::hold_df_clear`]
    /// holds it), because a path narrower than the floor lies on the way and
    /// only router fragmentation carries it. IPv4 only.
    df_clear: bool,
    /// Whether this session stamps its datagrams DF-clear: it holds the peer
    /// DF-clear, or another session does (another shard's, or the epoch a
    /// rekey replaced). Looked up through `df_clear_cache` once per call that
    /// builds egress, never per datagram; the send paths read only the flag.
    egress_df_clear: bool,
    df_clear_cache: yip_io::local_mtu::DfClearCache,
    /// The raise timer of this session's DF-clear fallback.
    df_raise: DfClearRaise,
    /// The symbol size this session was created with: the TUN MTU + 48.
    configured_symbol_size: u16,
    /// Local MTU signal (#538): the [`yip_io::local_mtu`] refusal counts last
    /// seen (any destination; this peer), the address the interface MTU was
    /// last read for, when, and whether a refusal is waiting to be looked at.
    too_big_seen: u64,
    too_big_peer_seen: u64,
    local_mtu_for: Option<SocketAddr>,
    local_mtu_read_ms: u64,
    local_mtu_pending: bool,
    /// Reads the interface MTU toward an address; a stand-in in tests.
    local_mtu_lookup: fn(SocketAddr) -> std::io::Result<u32>,
    /// Whether the local MTU is watched at all (not under QUIC).
    local_mtu_enabled: bool,
    /// Where datagrams really go and the bytes a wrap adds, when that is not
    /// the peer itself: a relay server and its `RelaySend` header.
    local_mtu_via: Option<(SocketAddr, u32)>,
    /// See [`DataPlane::take_blackhole_note`].
    blackhole_note: Option<BlackholeFallback>,
    /// The symbol size is fixed for life ([`Self::pin_symbol_size`]): no
    /// PLPMTUD probes, and neither a black hole nor a roam drops it to the floor.
    symbol_pinned: bool,
    /// Optional DAITA probabilistic state machine engine for traffic analysis defense.
    pub daita_engine: Option<yip_obf::DaitaEngine>,

    // ── reused per-call scratch buffers ──────────────────────────────────────
    /// Reused per-call scratch: each element holds one framed egress datagram
    /// tagged with its FEC object id (fate group) for GSO-safe coalescing.
    egress_scratch: Vec<yip_io::poll::EgressDatagram>,
    /// Pool of recycled egress datagrams retained for zero-allocation dispatch.
    egress_pool: Vec<yip_io::poll::EgressDatagram>,
    /// Pool of reusable byte buffers for ARQ retx buffering.
    retx_buf_pool: Vec<Vec<u8>>,
    /// Reused scratch for the decoded inner packet (TUN write target).
    inner_scratch: Vec<u8>,
    /// Reused scratch for decrypted control frames.
    pub(crate) control_scratch: Vec<u8>,
    /// Reused scratch for ARQ retransmit datagrams (control-path sends).
    retx_scratch: Vec<yip_io::poll::EgressDatagram>,
    /// Earliest time (ms) any copy may fall due, shared with the other data
    /// planes of a `PeerManager`: lowered whenever a copy is owed, so the
    /// manager reads it instead of scanning every peer (#522). A lower bound
    /// only: copies sent by count leave it stale low, and the manager rescans
    /// once it has passed. `u64::MAX` is nothing owed.
    copy_hint: Arc<AtomicU64>,
    /// Copies of one-symbol objects owed to the peer, spaced from their
    /// packets (#522).
    copy_line: CopyLine,
    /// Copies due and built, for the caller to send (see
    /// [`DataPlane::take_copies`]).
    copy_out: Vec<yip_io::poll::EgressDatagram>,
    /// Reused scratch: `(counter, copies owed)` of the packets
    /// `collect_sealed` framed.
    sealed_sent: Vec<(u64, u32)>,
    /// Reused scratch holding exactly one entry: the sealed feedback Control
    /// packet built by `tick`, addressed to `peer_addr`.
    tick_scratch: Vec<yip_io::poll::EgressDatagram>,
    /// Reused scratch for the tx hot-path AEAD seal (`Session::seal_into`):
    /// avoids a per-packet allocation in `seal` itself. Its contents are
    /// moved (not cloned) into `retx` when a packet is buffered for ARQ, so
    /// this only amortizes across calls that don't hit the retx path (still
    /// cleared+refilled every call otherwise).
    seal_buf: Vec<u8>,
    /// Reused scratch for wire frame construction in `on_tun_into`.
    wire_payload_scratch: Vec<u8>,
    /// Reused scratch for TCP SYN MSS clamping on the egress tunnel dispatch hotpath.
    syn_clamp_buf: Vec<u8>,
    reorder_buffer: yip_transport::reorder::ReorderBuffer,
    /// Set on an epoch a rekey has superseded: its inner packets go out
    /// unordered, for the current epoch's reorder buffer to place.
    reorder_passthrough: bool,
    /// The superseded epoch still waits on repairs, so gaps it left in the
    /// (shared) reorder buffer deserve a full repair hold.
    held_for_previous: bool,
    /// Feedback round trip to the peer.
    rtt: RttEstimator,
    /// Minimum gap before the next loss-triggered feedback report.
    gap_feedback_interval_ms: u64,
    /// Counters the peer has already reported missing, so a repeated NACK is
    /// not counted as fresh loss. Bounded to `SENT_LOG_CAPACITY`.
    reported_missing: BTreeSet<u64>,
    /// Delayed bare losses awaiting a window of sent packets on this path.
    bare_lost: u32,
    /// The current queue has a separate loss estimate and pending count.
    queued_bare_lost: u32,
    /// Remaining retransmission budget, in `RETX_COST_PER_SYMBOL` units.
    retx_budget: u32,
    /// The part earned by ordinary traffic, including the full starting burst.
    /// Only the original ARQ classes may draw on these symbols.
    retx_reserved: u32,
    /// Last timestamp (`now_ms`) when a feedback report reported missing packets
    /// (used to skip per-packet `retx` copies on sustained 0%-loss flows).
    last_loss_seen_ms: Option<u64>,
    tun_drained: Vec<Vec<u8>>,
    tun_drained_count: usize,
    tick_tun_drained: Vec<Vec<u8>>,
    tick_tun_drained_count: usize,
    /// The current send step's cipher, for the outbound crypto pool.
    pub send_cipher: Arc<ChaCha20Poly1305Cipher>,
    /// The previous send step's cipher (kept only during `PHASE_GRACE_MS` when
    /// `retx` holds deferred-seal plaintext entries, then cleared for forward secrecy).
    prev_send_cipher: Option<Arc<ChaCha20Poly1305Cipher>>,
    /// Lowest send counter sealed under `prev_send_cipher` (entries below this
    /// belong to an even older step whose cipher was already erased).
    prev_send_step_from: u64,
    /// The current receive step's cipher, for the pipeline inbound worker.
    pub recv_cipher: Arc<ChaCha20Poly1305Cipher>,
    pub outbound_pool: Option<OutboundCryptoPool>,
    pub crypto_workers: usize,
}

/// Keep an eligible one-symbol packet just sent in `ring`, for RLNC
/// repairs over it (#570), while repairs flow: `owed` copies mark that.
/// `bytes` is its ciphertext, or its plaintext when `!sealed`. The caller has
/// checked RLNC is in use with the peer.
#[expect(
    clippy::too_many_arguments,
    reason = "disjoint field borrows inside the pool's drain closure"
)]
fn rlnc_keep_into(
    ring: &mut SourceRing,
    codec: FecCodec,
    counter: u64,
    phase: bool,
    class: FlowClass,
    bytes: &[u8],
    sealed: bool,
    eligible: bool,
    fallback_oid: Option<u16>,
    symbol_size: u16,
    now_ms: u64,
) {
    // The shared Default rate budget also covers packets without a copy.
    if !eligible
        || !codec.codes_copies(class)
        || !rlnc_glue::fits_one_symbol(rlnc_glue::ct_len(bytes.len(), sealed), symbol_size)
    {
        return;
    }
    let class_idx = wire_glue::class_to_flags(class) & 0x03;
    ring.mark_active(now_ms);
    if let Some(source) = ring.keep(counter, phase, class_idx, bytes, sealed, 0) {
        source.copy_layout = fallback_oid.map(|oid| (oid, symbol_size));
    }
}

/// Write a source or repair into its final datagram buffer.
fn frame_symbol(
    bytes: &mut Vec<u8>,
    codec: &Codec,
    data_type: PacketType,
    conn_tag: u64,
    sym: &yip_transport::Symbol,
    wire_counter: u64,
    class: FlowClass,
) {
    bytes.clear();
    let header_offset = 1;
    let payload_offset = header_offset + yip_wire::HEADER_LEN;
    bytes.reserve(payload_offset + 12 + sym.data.len() + yip_wire::TAG_LEN);
    bytes.push(data_type as u8);
    bytes.resize(payload_offset, 0);
    bytes.extend_from_slice(&wire_counter.to_be_bytes());
    bytes.extend_from_slice(&sym.object_size.to_be_bytes());
    bytes.extend_from_slice(&sym.data);
    codec.frame_in_place(
        bytes,
        header_offset,
        conn_tag,
        sym.object_id,
        sym.payload_id,
        wire_glue::class_to_flags(class),
    );
}

#[expect(
    clippy::too_many_arguments,
    reason = "disjoint field borrows for zero-allocation framing"
)]
fn frame_symbols_with_class_into(
    transport: &mut Transport,
    sent_log: &mut SentLog,
    retx: &mut RetxBuffer,
    retx_buf_pool: &mut Vec<Vec<u8>>,
    egress_pool: &mut Vec<yip_io::poll::EgressDatagram>,
    wire_payload_scratch: &mut Vec<u8>,
    codec: &Codec,
    conn_tag: u64,
    peer_addr: SocketAddr,
    data_type: PacketType,
    wire_counter: u64,
    ciphertext: &[u8],
    class: FlowClass,
    df_clear: bool,
    now_ms: u64,
    out: &mut Vec<yip_io::poll::EgressDatagram>,
) -> (u32, Option<u16>) {
    // Everything but the frame itself keeps the plain counter.
    let (counter, _) = split_wire_counter(wire_counter);
    let sent_symbol_size = transport.params_for(class).symbol_size;
    // Copies owed rather than framed now; the caller schedules them.
    let (deferred, symbols) = transport.encode_scratch_deferring(ciphertext, class);
    let pkt_wire_len = u16::try_from(ciphertext.len()).unwrap_or(u16::MAX);
    sent_log.insert(counter, class, pkt_wire_len);
    let source_symbols = symbols
        .iter()
        .scan(0, |covered, s| {
            let more = *covered < ciphertext.len();
            *covered += s.data.len();
            Some(more)
        })
        .filter(|&more| more)
        .count();
    if class == FlowClass::Bulk && symbols.len() == source_symbols && deferred == 0 {
        sent_log.mark_bare(counter);
    }

    let first_oid = symbols.first().map(|s| s.object_id);
    for sym in symbols {
        let mut dg = egress_pool
            .pop()
            .unwrap_or_else(|| yip_io::poll::EgressDatagram {
                fate: sym.object_id,
                dst: peer_addr,
                bytes: Vec::with_capacity(1500),
                df_clear,
            });
        dg.fate = sym.object_id;
        dg.dst = peer_addr;
        dg.df_clear = df_clear;
        frame_symbol(
            &mut dg.bytes,
            codec,
            data_type,
            conn_tag,
            sym,
            wire_counter,
            class,
        );
        let _ = &wire_payload_scratch;
        out.push(dg);
    }
    // The source ring also keeps a scheduled Default copy when retry
    // history has no spare slot.
    let timely = transport.retain_sliding_default();
    if class.params().arq || deferred > 0 || timely {
        if let Some(oid) = first_oid {
            let mut buf = retx_buf_pool
                .pop()
                .unwrap_or_else(|| Vec::with_capacity(ciphertext.len()));
            buf.clear();
            buf.extend_from_slice(ciphertext);
            let recycled = if timely {
                retx.put_sliding_default(counter, buf, oid, now_ms, false)
            } else {
                retx.put(counter, buf, class, oid, now_ms)
            };
            if let Some(mut recycled) = recycled {
                recycled.clear();
                if retx_buf_pool.len() < 512 {
                    retx_buf_pool.push(recycled);
                }
            }
            retx.set_symbol_size(counter, sent_symbol_size);
        }
    }

    (deferred, first_oid.filter(|_| deferred > 0))
}

#[expect(
    clippy::too_many_arguments,
    reason = "disjoint field borrows for zero-allocation framing"
)]
fn frame_symbols_into(
    transport: &mut Transport,
    sent_log: &mut SentLog,
    retx: &mut RetxBuffer,
    retx_buf_pool: &mut Vec<Vec<u8>>,
    egress_pool: &mut Vec<yip_io::poll::EgressDatagram>,
    wire_payload_scratch: &mut Vec<u8>,
    codec: &Codec,
    conn_tag: u64,
    l2: bool,
    peer_addr: SocketAddr,
    data_type: PacketType,
    wire_counter: u64,
    ciphertext: &[u8],
    effective_inner: &[u8],
    df_clear: bool,
    now_ms: u64,
    out: &mut Vec<yip_io::poll::EgressDatagram>,
) -> (FlowClass, u32, Option<u16>) {
    let class = transport.classify(effective_inner, l2, now_ms);
    let (deferred, copy_oid) = frame_symbols_with_class_into(
        transport,
        sent_log,
        retx,
        retx_buf_pool,
        egress_pool,
        wire_payload_scratch,
        codec,
        conn_tag,
        peer_addr,
        data_type,
        wire_counter,
        ciphertext,
        class,
        df_clear,
        now_ms,
        out,
    );
    (class, deferred, copy_oid)
}

impl DataPlane {
    /// 32-byte raw Noise send key.
    pub fn raw_send_key(&self) -> &[u8; 32] {
        &self.raw_send_key
    }

    /// 32-byte raw Noise receive key.
    pub fn raw_recv_key(&self) -> &[u8; 32] {
        &self.raw_recv_key
    }

    /// 16-byte authentication key.
    pub fn auth_key(&self) -> &[u8; 16] {
        &self.auth_key
    }

    /// 16-byte header-protection key.
    pub fn hp_key(&self) -> &[u8; 16] {
        &self.hp_key
    }

    /// 16-byte data-plane obfuscation key, if obfuscation is enabled.
    pub fn obf_key(&self) -> Option<[u8; 16]> {
        self.obf_key
    }

    /// Returns a reference to the optional DAITA engine.
    pub fn daita_engine(&self) -> Option<&yip_obf::DaitaEngine> {
        self.daita_engine.as_ref()
    }

    /// Returns a mutable reference to the optional DAITA engine.
    pub fn daita_engine_mut(&mut self) -> Option<&mut yip_obf::DaitaEngine> {
        self.daita_engine.as_mut()
    }

    /// Configure the DAITA profile for this session.
    pub fn set_daita_profile(
        &mut self,
        profile: yip_obf::DaitaProfile,
        now: std::time::Instant,
    ) -> Result<(), yip_obf::DaitaError> {
        if profile == yip_obf::DaitaProfile::Off {
            self.daita_engine = None;
            Ok(())
        } else {
            let engine = yip_obf::DaitaEngine::new(profile, now)?;
            self.daita_engine = Some(engine);
            Ok(())
        }
    }

    /// Access the underlying AEAD session.
    pub fn session(&self) -> &yip_crypto::Session {
        &self.session
    }

    /// The current send counter of the underlying AEAD session.
    pub fn send_counter(&self) -> u64 {
        self.session.send_counter()
    }

    /// The highest counter seen by the AEAD replay window.
    pub fn replay_latest(&self) -> u64 {
        self.session.replay_latest()
    }

    /// The anti-replay window floor counter below which packets are dropped.
    pub fn replay_floor(&self) -> u64 {
        self.session.replay_floor()
    }

    /// Mutable access to the underlying AEAD session.
    pub fn session_mut(&mut self) -> &mut yip_crypto::Session {
        &mut self.session
    }

    /// Build a [`DataPlane`] from an already-established session.
    ///
    /// The wire codec keys are derived from the same channel-binding sub-keys
    /// that were derived during the handshake (`established.auth_key` /
    /// `established.hp_key`) and the data keys, so each side's receive codec
    /// is the other's send codec.
    ///
    /// `peer_addr` is this (single) peer's UDP endpoint; it is stamped as
    /// `dst` on every egress datagram this `DataPlane` produces.
    ///
    /// `symbol_size` is threaded straight into `Transport::new`, overriding
    /// every flow class's default RaptorQ symbol size. Raw/obf mode passes
    /// `1200` (byte-identical to the pre-3c.1 hardcode); QUIC mode (3c.1
    /// Tasks 4/5) will pass a different value.
    pub fn new(
        mut established: Established,
        conn_tag: u64,
        mode: TunnelMode,
        peer_addr: SocketAddr,
        obf_on: bool,
        symbol_size: u16,
    ) -> Self {
        let auth_key = established.auth_key;
        let hp_key = established.hp_key;
        let raw_send_key = established.raw_send_key;
        let raw_recv_key = established.raw_recv_key;
        established.raw_send_key.zeroize();
        established.raw_recv_key.zeroize();
        let send_cipher = Arc::new(ChaCha20Poly1305Cipher::new(*established.session.send_key()));
        let recv_cipher = Arc::new(ChaCha20Poly1305Cipher::new(*established.session.recv_key()));
        let mut ctrl_codec = established.ctrl_codec;
        // The control keys come from `auth_key`, kept all epoch: the data
        // keys, erased at their first step, cut the control chain off from it.
        ctrl_codec.mix_into_first_step(
            established.session.send_key(),
            established.session.recv_key(),
        );
        let codec = |data_key: &[u8; 32]| {
            let (auth, hp) = wire_glue::derive_direction_keys(&auth_key, &hp_key, data_key);
            Codec::new(auth, hp)
        };
        let send_codec = codec(established.session.send_key());
        let recv_codec = codec(established.session.recv_key());
        Self {
            counters: Arc::default(),
            session: established.session,
            raw_send_key,
            raw_recv_key,
            auth_key,
            hp_key,
            ctrl_codec,
            ctrl_send_nonce: established.ctrl_send_nonce,
            ctrl_replay: established.ctrl_replay,
            transport: {
                let mut t = Transport::new(vec![], symbol_size);
                t.set_defer_copies(true);
                t
            },
            configured_symbol_size: symbol_size,
            too_big_seen: 0,
            too_big_peer_seen: 0,
            local_mtu_for: None,
            local_mtu_read_ms: 0,
            local_mtu_pending: false,
            local_mtu_lookup: yip_io::local_mtu::interface_mtu_toward,
            local_mtu_enabled: true,
            local_mtu_via: None,
            send_codec,
            recv_codec,
            conn_tag,
            l2: matches!(mode, TunnelMode::L2Tap),
            peer_addr,
            sent_log: SentLog::new(SENT_LOG_CAPACITY),
            retx: RetxBuffer::new(RETX_BUFFER_MAX, RETX_BUFFER_TTL_MS),
            detector: {
                let mut detector = LossDetector::new(BASE_REORDER_GRACE_MS, SENT_LOG_CAPACITY);
                detector.set_retry_ms(NACK_RETRY_DEFAULT_MS);
                detector
            },
            mac_table: MacTable::new(DEFAULT_MAC_TABLE_CAPACITY, DEFAULT_MAC_TABLE_TTL_MS),
            last_loss_report_high: 0,
            last_feedback_ms: 0,
            keepalive_wanted: false,
            last_traffic_ms: 0,
            unanswered: None,
            last_sweep_ms: 0,
            obf_on,
            obf_key: if obf_on {
                Some(yip_obf::derive_key(&established.hp_key))
            } else {
                None
            },
            feedback_interval_ms: FEEDBACK_INTERVAL_MS,
            keepalive_interval_ms: IDLE_KEEPALIVE_MS,
            early_keepalive_permille: 1_000,
            arq_retx_count: 0,
            shard: (0, 1),
            control_heard: None,
            data_heard: false,
            peer_shards: None,
            replay_sized_for: None,
            shards_sent_ms: None,
            ratchet_supported: true,
            caps: PeerCapabilities::default(),
            caps_sends: 0,
            caps_sent_ms: None,
            caps_reply_due: false,
            rlc_sends: 0,
            next_rlc_ms: 0,
            // Tests set `fec_offer` per data plane: a test that sets the
            // process-wide flag cannot leak into the others.
            #[cfg(not(test))]
            fec_offer: fec_offer_now(),
            #[cfg(test)]
            fec_offer: FecCodec::Rs,
            rlnc_tx: SourceRing::default(),
            rlnc_rx: SourceRing::default(),
            rlnc_seed: 0,
            rlnc_scratch: Vec::new(),
            rlnc_copy_ct: Vec::new(),
            rx_newest: 0,
            fallback_cipher: None,
            opened_control: None,
            pending_path_hint: None,
            last_path_hint_ms: None,
            last_own_feedback_ms: None,
            created_ms: None,
            clock_offset_ms: 0,
            next_key_event: 0,
            send_step_from: 0,
            prev_send_phase: false,
            caps_learned_at: None,
            last_open: None,
            open_failures: OpenFailures::default(),
            plpmtu: PlpmtuController::new(),
            pmtu: PmtuManager::new(),
            bh: BlackholeCheck::default(),
            bh_enabled: true,
            df_clear: false,
            egress_df_clear: false,
            df_clear_cache: yip_io::local_mtu::DfClearCache::new(),
            df_raise: DfClearRaise::default(),
            blackhole_note: None,
            symbol_pinned: false,
            daita_engine: None,
            egress_scratch: Vec::new(),
            egress_pool: Vec::new(),
            retx_buf_pool: Vec::new(),
            inner_scratch: Vec::new(),
            copy_hint: Arc::new(AtomicU64::new(u64::MAX)),
            control_scratch: Vec::new(),
            retx_scratch: Vec::new(),
            copy_line: CopyLine::new(),
            copy_out: Vec::new(),
            sealed_sent: Vec::new(),
            tick_scratch: Vec::new(),
            seal_buf: Vec::new(),
            wire_payload_scratch: Vec::new(),
            syn_clamp_buf: Vec::new(),
            reorder_buffer: yip_transport::reorder::ReorderBuffer::default(),
            reorder_passthrough: false,
            held_for_previous: false,
            rtt: RttEstimator::new(),
            gap_feedback_interval_ms: MIN_GAP_FEEDBACK_INTERVAL_MS,
            reported_missing: BTreeSet::new(),
            bare_lost: 0,
            queued_bare_lost: 0,
            retx_budget: RETX_BUDGET_START,
            retx_reserved: RETX_BUDGET_START,
            last_loss_seen_ms: None,
            // Scratch buffers are sized on first use (`warm_drained`) and then
            // reused, so a session that never receives holds no 2 KB buffers.
            tun_drained: (0..DRAINED_SCRATCH_CAP).map(|_| Vec::new()).collect(),
            tun_drained_count: 0,
            tick_tun_drained: (0..DRAINED_SCRATCH_CAP).map(|_| Vec::new()).collect(),
            tick_tun_drained_count: 0,
            send_cipher,
            prev_send_cipher: None,
            prev_send_step_from: 0,
            recv_cipher,
            outbound_pool: None,
            crypto_workers: 0,
        }
    }

    /// The wire `conn_tag` this session's frames carry (both peers derive the
    /// same value from the handshake channel binding — see
    /// [`conn_tag_from_keys`]). Used by `PeerManager` to register this peer
    /// in its `conn_tag -> peer` map once the handshake completes.
    pub fn conn_tag(&self) -> u64 {
        self.conn_tag
    }

    /// Where this data plane sends.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Whether `dg` can be this epoch's. Settles it for data at the cost of a
    /// hash; a control packet names nothing, so only opening it tells. This
    /// only picks a session to try: it authenticates and changes nothing.
    pub(crate) fn may_open(&self, dg: &[u8]) -> bool {
        match dg.split_first() {
            Some((&t, wire))
                if t == PacketType::Data as u8 || t == PacketType::SteeredData as u8 =>
            {
                self.recv_codec.names_conn_tag(wire, self.conn_tag)
            }
            _ => true,
        }
    }

    /// The control packet the last [`Self::on_udp_datagram`] or
    /// [`Self::on_shared_control`] took, if it was one and authenticated. Those
    /// mostly return [`Outcome::None`] for it, as for a packet that failed.
    pub(crate) fn take_control_heard(&mut self) -> Option<ControlHeard> {
        self.control_heard.take()
    }

    /// Whether the last inbound call took data that authenticated, even if it
    /// completed no packet. That is no proof of where the peer is.
    pub(crate) fn take_data_heard(&mut self) -> bool {
        std::mem::take(&mut self.data_heard)
    }

    /// A sealed challenge `id` for the peer to acknowledge, addressed to `dst`
    /// rather than to where this data plane sends.
    pub(crate) fn path_challenge(
        &mut self,
        id: u16,
        dst: SocketAddr,
        now_ms: u64,
    ) -> Option<yip_io::poll::EgressDatagram> {
        let probe = ControlFrame::MtuProbe {
            probe_id: id,
            target_symbol_size: PATH_CHALLENGE_LEN,
            padding: Vec::new(),
        };
        let mut dg = self.emit_control(&probe, now_ms)?.first()?.clone();
        dg.dst = dst;
        Some(dg)
    }

    /// Redirect this data plane's egress to a new peer address, after the peer
    /// answered a challenge there. Every subsequently-built egress datagram
    /// (data, ARQ retransmit, tick feedback) is stamped with `addr`.
    pub fn set_peer_addr(&mut self, addr: SocketAddr) {
        if self.peer_addr != addr {
            let is_initial = self.peer_addr.port() == 0 && self.peer_addr.ip().is_unspecified();
            if !is_initial {
                if !self.symbol_pinned {
                    let floor = self.plpmtu.reset_to_floor();
                    self.transport.set_symbol_size(floor);
                    self.pmtu.on_blackhole_detected();
                    self.pmtu.update_confirmed_symbol_size(floor);
                }
                self.bh = BlackholeCheck::default();
                // A new path: back to DF set; the check finds out again.
                self.set_df_clear(false);
                self.df_raise = DfClearRaise::default();
                self.transport.reset_sliding_path();
                self.retx.clear_sliding_default();
                self.rtt.reset();
                self.bare_lost = 0;
                self.refresh_bulk_protection();
                self.detector.set_retry_ms(NACK_RETRY_DEFAULT_MS);
                self.detector.reset_reorder();
                self.pending_path_hint = None;
                self.last_path_hint_ms = None;
                self.last_own_feedback_ms = None;
            }
            self.peer_addr = addr;
            self.refresh_egress_df_clear();
        }
    }

    /// Current FEC bulk repair ratio (0.0 = no proactive parity, 0.2 = 20% parity).
    pub fn bulk_repair_ratio(&self) -> f32 {
        self.transport.bulk_repair_ratio()
    }

    /// Apply `config`'s parity floor, or drop back to fully adaptive parity when
    /// it has none (see [`yip_proto::control::FecConfig::parity_floor_pct`]).
    ///
    /// A fresh session already starts fully adaptive, so `None` is only an
    /// effective change when a floor had been set earlier.
    pub fn apply_fec_config(&mut self, config: &yip_proto::control::FecConfig) {
        self.retx.clear_sliding_default();
        match config.parity_floor_pct() {
            Some(pct) => self.transport.set_fec_repair_ratio(f32::from(pct) / 100.0),
            None => {
                // Fresh controllers have no pending loss history. Restore
                // the live path's backoff before another window can open.
                self.transport.clear_fec_repair_floor();
                self.bare_lost = 0;
                self.queued_bare_lost = 0;
                self.refresh_bulk_protection();
            }
        }
        // `off` is a ceiling of zero (#560), not a floor loss can raise.
        if config.is_off() {
            self.transport.set_fec_off();
        }
    }

    /// Whether FEC is off on this session ([`Self::apply_fec_config`]).
    pub fn fec_off(&self) -> bool {
        self.transport.fec_off()
    }

    /// Total count of FEC symbols produced and transmitted.
    pub fn total_symbols_tx(&self) -> u64 {
        self.transport.total_symbols_tx()
    }

    /// Total count of FEC objects reconstructed via repair shards.
    pub fn fec_recovered_count(&self) -> u64 {
        self.transport.fec_recovered_count()
    }

    /// Total count of objects retransmitted in answer to a NACK.
    pub fn arq_retransmit_count(&self) -> u64 {
        self.arq_retx_count
    }

    /// Total count of FEC objects dropped due to expiration or capacity eviction.
    pub fn fec_unrecoverable_count(&self) -> u64 {
        self.transport.fec_unrecoverable_count()
    }

    /// The adaptive FEC controller's state for this session (#522).
    pub fn fec_adaptive_status(&self) -> yip_proto::control::FecAdaptiveStatus {
        yip_proto::control::FecAdaptiveStatus {
            source_symbols_tx: self.transport.source_symbols_planned(),
            repair_symbols_tx: self.transport.repair_symbols_planned(),
            retransmits_tx: Some(self.arq_retx_count),
            bulk_raw_loss_pct: (self.transport.bulk_raw_loss() * 100.0) as f32,
            bulk_proactive: self.transport.bulk_proactive(),
            retransmit_symbols_tx: Some(self.transport.retransmit_symbols()),
        }
    }

    /// The FEC transport, for tests that need to put it in a given state.
    #[cfg(test)]
    pub(crate) fn transport_mut(&mut self) -> &mut Transport {
        &mut self.transport
    }

    /// Reconfigure shard start object id and stride increment for multi-core scaling.
    pub fn set_shard(&mut self, shard_id: usize, num_shards: usize) {
        if num_shards > 1 {
            let _ = self.session.set_stride(shard_id as u64, num_shards as u64);
        }
        self.shard = (shard_id, num_shards);
        self.transport.set_shard(shard_id, num_shards);
        self.detector.set_stride(num_shards as u64);
    }

    #[cfg(test)]
    pub(crate) fn shard_info(&self) -> (usize, usize) {
        self.shard
    }

    /// Keep what `old`, the previous epoch, knew of the peer's shards.
    pub fn inherit_peer_shards(&mut self, old: &Self) {
        self.peer_shards = old.peer_shards;
    }

    /// How many shards the peer sends from: what it said in this epoch's
    /// `Capabilities`, else the count this epoch's replay state was sized for.
    pub fn peer_shard_count(&self) -> Option<u8> {
        self.caps.shards.or(self.replay_sized_for)
    }

    /// Give this epoch, before it opens anything, replay windows sized for a
    /// peer that sends from `shards` shards (see `SharedReplay::for_peer_shards`).
    /// `None`, a peer that never said, keeps the layout that suits any count.
    pub fn size_replay_for_peer(&mut self, shards: Option<u8>) {
        if let Some(count) = shards {
            // Shared, the windows would be replaced here and not elsewhere:
            // one counter could then be accepted once on each side.
            debug_assert!(
                !self.session.replay_is_shared(),
                "replay windows are sized before they are shared"
            );
            self.session
                .use_replay(yip_crypto::session::SharedReplay::for_peer_shards(count));
            self.replay_sized_for = Some(count);
        }
    }

    /// Whether the peer said a shard count other than the one this epoch's
    /// replay state was sized for: a slow shard's packets would be dropped as
    /// too old until a rekey sizes it again.
    pub fn replay_mismatched(&self) -> bool {
        matches!(
            (self.replay_sized_for, self.caps.shards),
            (Some(sized), Some(said)) if sized != said
        )
    }

    /// Heap bytes of this epoch's replay windows.
    pub fn replay_heap_bytes(&self) -> usize {
        self.session.replay_heap_bytes()
    }

    /// As if the peer's `Capabilities` had said `shards`.
    #[cfg(test)]
    pub(crate) fn hear_peer_shards(&mut self, shards: u8) {
        self.caps.shards = Some(shards);
    }

    /// Take over from the epoch a rekey supersedes. Keys change; the path and
    /// the inner flows do not. The reorder buffer comes across with whatever
    /// the old epoch holds behind a gap, so the new epoch's packets queue
    /// behind it instead of overtaking it (TCP would take the overtaken window
    /// for lost, #312), and the round-trip estimate comes across so holds and
    /// protection are sized to the path from the first packet. So does what
    /// the old epoch learned of the path MTU: without it every rekey sent
    /// full-size symbols into a known black hole again (#536).
    pub fn adopt_path_state(&mut self, old: &mut Self) {
        self.inherit_peer_shards(old);
        std::mem::swap(&mut self.reorder_buffer, &mut old.reorder_buffer);
        // Another address, another path: from a relay to direct, say.
        if old.peer_addr == self.peer_addr {
            self.rtt = old.rtt.for_new_counters();
            self.detector.adopt_reorder_from(&old.detector);
            self.refresh_nack_interval();
            self.last_own_feedback_ms = old.last_own_feedback_ms;
            self.last_path_hint_ms = old.last_path_hint_ms;
        }
        self.transport.adopt_controllers_from(&old.transport);
        if old.peer_addr != self.peer_addr {
            self.transport.reset_sliding_path();
        }
        // The cloned controllers may describe a different path.
        self.refresh_bulk_protection();
        // The loss runs carry over; copies owed under the old keys do not.
        self.copy_line.adopt_from(&mut old.copy_line);
        old.copy_out.clear();
        self.transport.set_symbol_size(old.transport.symbol_size());
        self.plpmtu = old.plpmtu.clone();
        self.pmtu = old.pmtu.clone();
        self.bh.holdoff_until_ms = old.bh.holdoff_until_ms;
        // A check under way starts over here: the old epoch no longer ticks
        // it, so its round would never be judged. Losses it had seen count.
        self.bh.suspect_large = old.bh.suspect_large;
        self.bh.suspect_sym = old.bh.suspect_sym;
        if let Some(round) = old.bh.round.take() {
            self.bh.suspect_large = self.bh.suspect_large.max(BH_SUSPECT_LARGE);
            self.bh.suspect_sym = self.bh.suspect_sym.max(round.sym);
        }
        // DF clear toward the peer carries over, and so does its raise
        // timer: rekeys come more often than it fires, so restarting it each
        // epoch would keep it from ever firing. A probe out now is sent again
        // from here (its ack would reach this epoch's id check too late).
        // The hold moves: the old epoch's would outlive a recovery seen here.
        // Probe ids go on from the old epoch's, so a probe of this epoch
        // never reuses the id of one still out (a resent raise probe too).
        self.bh.next_id = old.bh.next_id;
        if old.df_clear && old.peer_addr == self.peer_addr {
            self.set_df_clear(true);
            self.df_raise = std::mem::take(&mut old.df_raise);
            if self.df_raise.probe.take().is_some() {
                self.df_raise.tries = self.df_raise.tries.saturating_sub(1);
            }
            old.set_df_clear(false);
        }
        // A fallback the old epoch has not reported yet is reported from here.
        if self.blackhole_note.is_none() {
            self.blackhole_note = old.blackhole_note.take();
        }
        self.gap_feedback_interval_ms = old.gap_feedback_interval_ms;
        self.last_loss_seen_ms = old.last_loss_seen_ms;
        old.transport.reset_sliding_path();
        old.retx.clear_sliding_default();
        old.reorder_passthrough = true;
        self.held_for_previous = false;
        self.set_held_for_previous(old.has_outstanding_repairs());
    }

    /// The tick of an epoch a rekey has superseded: only ask for repairs of
    /// what it is still missing, so gaps it left behind get filled.
    pub fn tick_feedback(&mut self, now_ms: u64) -> Option<&[yip_io::poll::EgressDatagram]> {
        self.step_keys(now_ms);
        self.refresh_egress_df_clear();
        if now_ms.saturating_sub(self.last_feedback_ms) >= self.gap_feedback_interval_ms
            && self.detector.has_expired_pending(now_ms)
            && self.emit_feedback_into_scratch(now_ms)
        {
            Some(&self.tick_scratch)
        } else {
            None
        }
    }

    /// Whether this epoch still waits on repairs for something it has seen.
    pub fn has_outstanding_repairs(&self) -> bool {
        self.detector.has_outstanding()
    }

    /// See [`Self::held_for_previous`].
    pub fn set_held_for_previous(&mut self, held: bool) {
        if self.held_for_previous != held {
            self.held_for_previous = held;
            self.refresh_reorder_hold();
        }
    }

    /// Place inner packets another epoch decoded (see [`Self::adopt_path_state`])
    /// in this epoch's reorder buffer; returns what is now ready for the TUN.
    pub fn reorder_inner(&mut self, pkts: Vec<Vec<u8>>, now_ms: u64) -> Vec<Vec<u8>> {
        self.refresh_reorder_hold();
        let mut out = Vec::with_capacity(pkts.len());
        for pkt in &pkts {
            self.reorder_buffer
                .process(pkt, self.l2, now_ms, |p| out.push(p.to_vec()));
        }
        out
    }

    /// The type to send data under: steered when the peer has as many shards as
    /// this node, so that each of its shards receives one of ours.
    fn data_type(&self, now_ms: u64) -> PacketType {
        match self.peer_shards {
            Some((count, at))
                if self.shard.1 > 1
                    && usize::from(count) == self.shard.1
                    && now_ms.saturating_sub(at) < PEER_SHARDS_TTL_MS =>
            {
                PacketType::SteeredData
            }
            _ => PacketType::Data,
        }
    }

    /// Whether the peer steps its keys on the clock: it sent `Capabilities`
    /// saying so under this epoch.
    pub fn peer_ratchets(&self) -> bool {
        self.caps.ratchets
    }

    /// When this epoch began, if it is current.
    #[cfg(test)]
    pub(crate) fn created_ms(&self) -> Option<u64> {
        self.created_ms
    }

    /// Set when this epoch began, at `ms` on the clock every other timer
    /// reads; its key steps count from here.
    pub fn set_created_ms(&mut self, ms: u64) {
        self.set_created_on_ratchet_clock(self.ratchet_clock(ms));
    }

    /// Set when this epoch began, on the clock its key steps follow: a time
    /// [`Self::ratchet_clock`] gave.
    pub(crate) fn set_created_on_ratchet_clock(&mut self, ms: u64) {
        self.created_ms = Some(ms);
        self.next_key_event = 0;
    }

    /// Keep the current symbol size for this session's life, for a transport
    /// whose datagram budget is fixed and always carries a full symbol (QUIC,
    /// #533). PLPMTUD stops: nothing larger fits, and its probes would only be
    /// refused. Neither a black hole nor a roam drops the size to the floor,
    /// which would leave this side's size different from the peer's. The TCP
    /// MSS clamp is set from the symbol, for IPv6 too (below RFC 8200's 1220
    /// if need be), so a full-size TCP segment the clamped side's peer sends
    /// seals into one symbol (K = 1) instead of two. L2/TAP frames are not
    /// clamped.
    pub fn pin_symbol_size(&mut self) {
        self.symbol_pinned = true;
        self.pmtu
            .update_confirmed_symbol_size(self.transport.symbol_size());
        self.pmtu.allow_ipv6_mss_below_minimum();
    }

    /// How long the system has spent suspended (see [`yip_io::clock`]). The
    /// key steps alone count it.
    pub fn set_clock_offset(&mut self, ms: u64) {
        self.clock_offset_ms = ms;
    }

    /// `now_ms` on the clock the key steps follow: it runs on through a
    /// suspend, as the peer's clock does.
    pub(crate) fn ratchet_clock(&self, now_ms: u64) -> u64 {
        now_ms.saturating_add(self.clock_offset_ms)
    }

    /// The step this epoch's keys are at by the clock: whole ratchet intervals
    /// since it began. 0 unless the peer ratchets too.
    ///
    /// Only the local clock moves it, never anything a packet says: each step
    /// costs a hash, so a step taken from the wire would be a way to burn CPU.
    pub fn ratchet_step(&self, now_ms: u64) -> u64 {
        if self.ratcheting() {
            self.clock_step(now_ms).unwrap_or(0)
        } else {
            0
        }
    }

    /// Whether both sides step this epoch's keys.
    fn ratcheting(&self) -> bool {
        self.ratchet_supported && self.caps.ratchets
    }

    /// This session's step interval: [`RATCHET_MS`], spread by `conn_tag` the
    /// way the rekey interval is.
    fn ratchet_interval(&self) -> u64 {
        crate::epoch::rekey_interval_for(RATCHET_MS, self.conn_tag).max(1)
    }

    /// Whole intervals since this epoch began, whether or not the peer steps,
    /// up to [`MAX_RATCHET_STEP`].
    fn clock_step(&self, now_ms: u64) -> Option<u64> {
        let created = self.created_ms?;
        let step = self.ratchet_clock(now_ms).saturating_sub(created) / self.ratchet_interval();
        Some(step.min(MAX_RATCHET_STEP))
    }

    /// When step `step` begins.
    fn boundary(&self, step: u64) -> u64 {
        let created = self.created_ms.unwrap_or(0);
        created.saturating_add(step.saturating_mul(self.ratchet_interval()))
    }

    /// Whether a packet under the step after the receive key's may be opened:
    /// within [`PHASE_GRACE_MS`] of that step's boundary, since the peer's
    /// clock may run a little ahead. The control codec's receive step moves
    /// with the session's, so this serves both.
    pub(crate) fn allow_next(&self, now_ms: u64) -> bool {
        self.ratcheting()
            && self.created_ms.is_some()
            && self
                .boundary(self.session.recv_step().saturating_add(1))
                .saturating_sub(self.ratchet_clock(now_ms))
                <= PHASE_GRACE_MS
    }

    /// Step the data and control keys, both ways, to where the clock says,
    /// and erase the receive keys of the step before once its grace is over.
    pub(crate) fn step_keys(&mut self, now_ms: u64) {
        let clock = self.ratchet_clock(now_ms);
        if clock < self.next_key_event {
            return;
        }
        let step = self.ratchet_step(now_ms);
        // Only an epoch that steps keeps a deadline: one that starts to (its
        // peer's capability learned) must not find a stale one in the way.
        self.next_key_event = if self.ratcheting() && self.created_ms.is_some() {
            let grace_end = self.boundary(step).saturating_add(PHASE_GRACE_MS);
            if step > 0 && clock < grace_end {
                grace_end
            } else {
                self.boundary(step.saturating_add(1))
            }
        } else {
            0
        };
        if step > self.session.send_step() {
            let prev_step = self.session.send_step();
            self.prev_send_phase = prev_step & 1 == 1;
            self.prev_send_step_from = self.send_step_from;
            // Only retain the immediately preceding step's cipher; if the clock
            // jumped >= 2 steps, the old cipher is already stale.
            self.prev_send_cipher = if step == prev_step + 1 && self.retx.has_plaintext() {
                Some(Arc::clone(&self.send_cipher))
            } else {
                None
            };
            self.session.advance_send_to(step);
            self.ctrl_codec.advance_send_to(step);
            self.send_step_from = self.session.send_counter();
            let mut key = *self.session.send_key();
            let cipher = ChaCha20Poly1305Cipher::new(key);
            key.zeroize();
            self.send_cipher = Arc::new(cipher);
            // Copies of the first keys, kept only to give a new epoch to the
            // other shards, go with them.
            self.raw_send_key.zeroize();
            self.raw_recv_key.zeroize();
        }
        if step > self.session.recv_step() {
            self.session.advance_recv_to(step);
            self.refresh_recv_cipher();
            // See [`FallbackCipher`]: it goes once the receive step moves.
            self.fallback_cipher = None;
        }
        // Does nothing unless `step` is ahead.
        self.ctrl_codec.advance_recv_to(step);
        // At step 0 there is no step before, and so nothing to erase.
        if self.ratchet_clock(now_ms) >= self.boundary(step).saturating_add(PHASE_GRACE_MS) {
            self.session.drop_previous_recv();
            self.ctrl_codec.drop_previous_recv();
            self.prev_send_cipher = None;
        }
    }

    /// Rebuild the pipeline workers' receive cipher from the session's
    /// current receive key.
    fn refresh_recv_cipher(&mut self) {
        let mut key = *self.session.recv_key();
        let cipher = ChaCha20Poly1305Cipher::new(key);
        key.zeroize();
        self.recv_cipher = Arc::new(cipher);
    }

    /// The wire counter of `counter`, sent earlier from this shard: with the
    /// phase of the step it was sealed under, which may be the one before.
    fn sent_wire_counter(&self, counter: u64) -> u64 {
        let phase = if counter >= self.send_step_from {
            self.session.send_step() & 1 == 1
        } else {
            self.prev_send_phase
        };
        if phase {
            counter | PHASE_BIT
        } else {
            counter
        }
    }

    /// The step to try a packet under that failed under the current key,
    /// while the peer is not known to step its keys: it may step them and
    /// its `Capabilities` were lost. Only a step the clock allows, with the
    /// packet's phase: the one the clock gives, or within [`PHASE_GRACE_MS`]
    /// of a boundary the one on the side the phase points to.
    fn fallback_step(&self, now_ms: u64, phase: bool) -> Option<u64> {
        if !self.ratchet_supported || self.caps.ratchets {
            return None;
        }
        let k = self.clock_step(now_ms)?;
        let since = self.ratchet_clock(now_ms).saturating_sub(self.boundary(k));
        let step = if (k & 1 == 1) == phase {
            k
        } else if since < PHASE_GRACE_MS {
            k.checked_sub(1)?
        } else if self.ratchet_interval().saturating_sub(since) <= PHASE_GRACE_MS {
            k + 1
        } else {
            return None;
        };
        (step > self.session.recv_step()).then_some(step)
    }

    /// A packet opened under a stepped key: the peer steps its keys, and so
    /// has our `Capabilities`. Step now, tell the peer we have its, and the
    /// other shards that it steps.
    ///
    /// `step` is the one the packet opened under: the keys go there first,
    /// so that when the clock is one on, that step's key stays as the
    /// previous one for the rest of its packets.
    fn learn_peer_ratchets(&mut self, counter: u64, step: u64, now_ms: u64) {
        self.caps.ratchets = true;
        self.caps.acked = true;
        self.caps_reply_due = true;
        if self.session.stride() > 1 {
            self.caps_learned_at = Some(counter);
        }
        let to = step.min(self.ratchet_step(now_ms));
        // A no-op unless `to` is ahead of the receive step.
        self.session.advance_recv_to(to);
        // The pipeline workers open with `recv_cipher`: `step_keys` below
        // finds the step already moved and would not refresh it. Rebuilt
        // even when the step did not move: this runs once per lesson (it
        // drops the fallback key that makes a packet open stepped).
        self.refresh_recv_cipher();
        self.ctrl_codec.advance_recv_to(to);
        // No fallback from here on: its key goes.
        self.fallback_cipher = None;
        self.step_keys(now_ms);
    }

    /// Note how a packet that reached the AEAD went: one that opened starts
    /// the failure count again.
    fn record_open(&mut self, counter: u64, opened: &Opened) {
        self.last_open = match opened {
            Opened::Current | Opened::Stepped(_) => {
                self.open_failures.opened();
                self.rx_newest = self.rx_newest.max(counter);
                Some(true)
            }
            Opened::Failed => Some(false),
            Opened::No => None,
        };
    }

    /// Whether the last packet [`Self::on_udp_datagram`] took opened.
    pub(crate) fn last_opened(&self) -> bool {
        self.last_open == Some(true)
    }

    /// The last packet [`Self::on_udp_datagram`] took failed to open here and
    /// under no other epoch of the peer's: count it. Whether this epoch's
    /// step clock now looks out of line with the peer's, which only a new
    /// handshake mends: [`DESYNC_FAILURES`] such packets over at least
    /// [`DESYNC_SPAN_MS`], none opening between, in an epoch that steps its
    /// keys. It asks on each later failure until [`Self::desync_rekey_granted`].
    pub(crate) fn count_failed_open(&mut self, now_ms: u64) -> bool {
        self.last_open == Some(false) && self.ratcheting() && self.open_failures.fail(now_ms)
    }

    /// The new handshake [`Self::count_failed_open`] asked for was granted:
    /// this epoch asks no more.
    pub(crate) fn desync_rekey_granted(&mut self) {
        self.open_failures.granted();
    }

    /// Whether the peer has received this epoch's `Capabilities`.
    pub fn peer_acked(&self) -> bool {
        self.caps.acked
    }

    /// Mark this epoch as past the `Capabilities` exchange with a peer that
    /// ratchets, so that its ticks carry only what a test is about.
    #[cfg(test)]
    pub(crate) fn settle_capabilities(&mut self) {
        self.caps = PeerCapabilities {
            ratchets: true,
            acked: true,
            ..self.caps
        };
    }

    /// Off stands in for an older peer: it never sends `Capabilities` and
    /// ignores the peer's.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "emulates an older peer in tests")
    )]
    pub fn set_ratchet_supported(&mut self, supported: bool) {
        self.ratchet_supported = supported;
    }

    /// Whether this shard should send `Capabilities`: in reply to the peer's,
    /// or unprompted on this epoch's first tick and then at most
    /// [`CAPS_RESENDS`] more times until the peer says it has ours.
    /// While idle, only in place of a keepalive that is due, so that an
    /// idle session sends nothing more than it did.
    fn capabilities_due(&self, now_ms: u64) -> bool {
        self.shard.0 == 0
            && self.ratchet_supported
            && (self.caps_reply_due || self.capabilities_resend_due(now_ms))
            && (self.is_active(now_ms) || self.keepalive_due(now_ms))
    }

    /// Only shard zero sends the extension. An idle keepalive on its own
    /// should never start the exchange or consume a retry.
    fn rlc_announcement_due(&self, now_ms: u64) -> bool {
        self.transport.fec_codec() == FecCodec::Hybrid
            && self.shard.0 == 0
            && self.rlc_sends < RLC_ANNOUNCEMENTS
            && now_ms >= self.next_rlc_ms
            && self.is_active(now_ms)
            && self.carried_data()
    }

    /// Whether an idle session's keepalive is due.
    fn keepalive_due(&self, now_ms: u64) -> bool {
        self.keepalive_wanted
            || now_ms.saturating_sub(self.last_feedback_ms) >= self.keepalive_gap()
    }

    /// Send a keepalive with the next tick, whenever the last one went.
    pub(crate) fn keepalive_now(&mut self) {
        self.keepalive_wanted = true;
    }

    /// The time from the last feedback or keepalive to the next keepalive.
    ///
    /// The keepalive interval, but at first no longer than the session had
    /// been idle when that one was sent. A peer whose traffic stopped because
    /// its own network was away for a while (#576) is then heard from its new
    /// address after about as long again, not only 25 s later. Each of these
    /// first gaps is a random half to whole of that time, so that they form
    /// no pattern to recognise.
    fn keepalive_gap(&self) -> u64 {
        let idle = self
            .last_feedback_ms
            .saturating_sub(self.last_traffic_ms)
            .max(FEEDBACK_LINGER_MS);
        if self.last_traffic_ms == 0 || idle >= IDLE_KEEPALIVE_MS {
            return self.keepalive_interval_ms;
        }
        (idle.saturating_mul(self.early_keepalive_permille) / 1_000).min(self.keepalive_interval_ms)
    }

    /// Draw the next early gap. Not while traffic flows: only what the last
    /// feedback before the session goes idle, and those after it, draw counts.
    fn roll_early_keepalive(&mut self, now_ms: u64) {
        let idle = now_ms.saturating_sub(self.last_traffic_ms);
        if (EARLY_KEEPALIVE_ROLL_MS..IDLE_KEEPALIVE_MS).contains(&idle) {
            self.early_keepalive_permille = random_in(500, 1_000);
        }
    }

    /// Set the next early gap, in thousandths of the idle time so far, for
    /// runs that have to keep one schedule: `u64::MAX` makes it a whole
    /// interval. Feedback draws again.
    #[cfg(test)]
    pub(crate) fn pin_early_keepalive(&mut self, permille: u64) {
        self.early_keepalive_permille = permille;
    }

    /// When an idle session's next keepalive is due.
    pub(crate) fn keepalive_at(&self) -> u64 {
        self.last_feedback_ms.saturating_add(self.keepalive_gap())
    }

    fn codec_ack_pending(&self) -> bool {
        self.rlnc_negotiated() && self.transport.fec_codec() == FecCodec::Rs
    }

    fn capabilities_resend_due(&self, now_ms: u64) -> bool {
        if self.caps_sends > CAPS_RESENDS {
            return false;
        }
        // Only accelerate retries after an explicit, matching offer.
        // Other peers keep the existing keepalive cadence.
        let gap = if self.codec_ack_pending() {
            CODEC_RETRY_MS
        } else if !self.caps.acked {
            self.keepalive_interval_ms
        } else {
            return false;
        };
        self.caps_sent_ms
            .is_none_or(|at| now_ms.saturating_sub(at) >= gap)
    }

    /// Whether this shard should tell the peer how many there are.
    fn shards_due(&self, now_ms: u64) -> bool {
        let (id, count) = self.shard;
        id == 0
            && count > 1
            && self
                .shards_sent_ms
                .is_none_or(|at| now_ms.saturating_sub(at) >= SHARDS_INTERVAL_MS)
    }

    /// Configure dedicated worker threads for sealing outbound packets.
    ///
    /// Inbound packets are opened inline: each must be opened before it can be
    /// delivered, so handing one to another thread and waiting only adds the cost
    /// of the hand-off.
    pub fn set_crypto_workers(&mut self, workers: usize) {
        self.crypto_workers = workers;
        if let Some(pool) = self.outbound_pool.take() {
            pool.shutdown();
        }
        if workers > 0 {
            self.outbound_pool = Some(OutboundCryptoPool::new(
                workers,
                self.session.send_counter(),
            ));
        }
    }

    /// Seal `inner`, FEC-encode, frame each symbol, and return the resulting
    /// egress datagrams as a borrow of an internal reused scratch buffer.
    ///
    /// Each returned datagram starts with `PacketType::Data as u8`.
    ///
    /// # Errors
    ///
    /// Returns an empty slice if the AEAD seal step fails (which is only
    /// possible after counter exhaustion — practically impossible in testing).
    /// Seal `inner`, FEC-encode, and write framed datagrams directly into `out`.
    /// Performs zero heap allocations during steady-state dispatch.
    pub fn on_tun_into(
        &mut self,
        inner: &[u8],
        now_ms: u64,
        out: &mut Vec<yip_io::poll::EgressDatagram>,
    ) {
        self.refresh_egress_df_clear();
        self.seal_and_frame(inner, now_ms, out);
        // Copies this packet made due go out behind it.
        out.append(&mut self.copy_out);
    }

    /// All sends still pay into the same 2/5 budget. A high-rate Default
    /// flow may spend only its own share, even when a feedback report
    /// names its missing packets before Bulk. Ordinary ARQ can spend both.
    fn earn_retx(&mut self, symbols: u32, fast: u32) {
        let ordinary = symbols
            .saturating_sub(fast)
            .saturating_mul(RETX_EARN_PER_SYMBOL);
        let funded = self
            .retx_budget
            .saturating_add(ordinary)
            .min(RETX_BUDGET_MAX);
        self.retx_reserved = self.retx_reserved.saturating_add(ordinary).min(funded);
        let fresh = fast.min(symbols).saturating_mul(RETX_EARN_PER_SYMBOL);
        let room = RETX_BUDGET_MAX - funded;
        self.retx_budget = funded + fresh.min(room);

        // A long queued period can fill the entire budget with ordinary
        // credit. Once that history is gone, let otherwise discarded
        // earnings replace at most one startup allowance of stale credit.
        // Neither the total budget nor the byte limit increases.
        const FLOOR: u32 = RETX_BUDGET_MAX - RETX_BUDGET_START;
        let replaceable = self.retx_reserved.saturating_sub(FLOOR);
        if !self.retx.has_arq_history() {
            self.retx_reserved -= fresh.saturating_sub(room).min(replaceable);
        }
    }

    /// An object went to the peer owing `copies` copies: schedule them on the
    /// copy line, and build any copies now due.
    fn object_sent(&mut self, counter: u64, copies: u32, now_ms: u64) {
        self.copy_line.on_sent(1);
        // Even a bare packet can release an older copy or need to wake the
        // sender for an already framed one. An idle line has neither.
        if copies == 0 && self.copy_line.is_empty() && self.copy_out.is_empty() {
            return;
        }
        for now in self.copy_line.schedule(counter, copies, false, now_ms) {
            self.emit_copy(now, now_ms);
        }
        self.release_copies(now_ms);
        self.note_copies();
    }

    /// Share the time copies may next fall due with the `PeerManager`.
    fn note_copies(&self) {
        if let Some(due) = self.next_copy_due_ms() {
            // One thread drives a PeerManager and its data planes: a plain
            // load and store, not a locked read-modify-write. (An atomic only
            // so the data plane stays `Send`.)
            let hint = self.copy_hint.load(Ordering::Relaxed);
            self.copy_hint.store(hint.min(due), Ordering::Relaxed);
        }
    }

    /// Owe `copies` retransmission copies of `counter`, as a NACK does.
    #[cfg(test)]
    pub(crate) fn owe_copies(&mut self, counter: u64, copies: u32, now_ms: u64) {
        for due in self.copy_line.schedule(counter, copies, true, now_ms) {
            self.emit_copy(due, now_ms);
        }
        self.note_copies();
    }

    /// Report owed copies through `hint` (the manager's, shared by its peers).
    pub fn share_copy_hint(&mut self, hint: Arc<AtomicU64>) {
        self.copy_hint = hint;
        self.note_copies();
    }

    /// Build every copy due at `now_ms` into `copy_out`.
    fn release_copies(&mut self, now_ms: u64) {
        let mut df_read = false;
        while let Some(copy) = self.copy_line.pop_due(now_ms) {
            // A copy goes with DF as its packet would now (#538): read once
            // per release, and only when a copy is due.
            if !df_read {
                self.refresh_egress_df_clear();
                df_read = true;
            }
            self.emit_copy(copy, now_ms);
        }
    }

    /// Build `copy` from the retransmit buffer or, for a proactive
    /// Default copy, the same bounded window already kept for coding.
    ///
    /// With RLNC in use (#570), a proactive copy goes out as an RLNC repair
    /// over the packet and the shorter one-symbol packets sent after it
    /// instead, in the same bytes; see [`Self::emit_rlnc_repair`].
    fn emit_copy(&mut self, copy: PendingCopy, now_ms: u64) {
        if !copy.retransmit && self.emit_rlnc_repair(copy.counter, now_ms) {
            return;
        }
        let (ct, class, oid, size) =
            if let Some((ct, class, oid)) = self.sealed_for_resend(copy.counter, now_ms) {
                let size = self
                    .retx
                    .symbol_size(copy.counter)
                    .unwrap_or_else(|| self.transport.params_for(class).symbol_size);
                (ct, class, oid, size)
            } else {
                // Ordinary ARQ owns its slots even when this source owes a
                // repair. The last packet in a burst has no following member
                // to code with. Use its original RS layout from the window.
                if copy.retransmit {
                    return;
                }
                let Some(source) = self.rlnc_tx.get(copy.counter) else {
                    return;
                };
                let Some((oid, size)) = source.copy_layout else {
                    return;
                };
                let mut ct = rlnc_glue::copy_with_tag_room(&source.bytes);
                if !source.sealed && !self.seal_sent_plaintext(copy.counter, &mut ct) {
                    return;
                }
                (ct, FlowClass::Default, oid, size)
            };
        let Some(sym) = self
            .transport
            .copy_symbol_at(&ct, class, oid, copy.index, size)
        else {
            return;
        };
        if copy.retransmit {
            self.transport.note_retransmit_symbols(1);
        }
        let wire_counter = self.sent_wire_counter(copy.counter);
        self.queue_copy(&sym, wire_counter, class, now_ms);
    }

    /// Both codecs use the same send direction, DF policy and buffer pool.
    fn queue_copy(
        &mut self,
        sym: &yip_transport::Symbol,
        wire_counter: u64,
        class: FlowClass,
        now_ms: u64,
    ) {
        let mut bytes = self
            .egress_pool
            .pop()
            .map(|dg| dg.bytes)
            .unwrap_or_default();
        frame_symbol(
            &mut bytes,
            &self.send_codec,
            self.data_type(now_ms),
            self.conn_tag,
            sym,
            wire_counter,
            class,
        );
        self.copy_out.push(yip_io::poll::EgressDatagram {
            fate: sym.object_id,
            dst: self.peer_addr,
            bytes,
            df_clear: self.egress_df_clear,
        });
    }

    /// The sealed packet `counter` as first sent, with its class and object
    /// id, from the retransmit buffer: resealed under its own step's key when
    /// the buffer kept the plaintext. `None` once the buffer has let it go or
    /// its key is gone.
    fn sealed_for_resend(
        &mut self,
        counter: u64,
        now_ms: u64,
    ) -> Option<(Vec<u8>, FlowClass, u16)> {
        let (mut ct, class, oid, is_plaintext) = self
            .retx
            .get_with_kind(counter, now_ms)
            .map(|(b, cls, oid, is_pt)| (rlnc_glue::copy_with_tag_room(b), cls, oid, is_pt))?;
        if !is_plaintext {
            return Some((ct, class, oid));
        }
        if !self.seal_sent_plaintext(counter, &mut ct) {
            return None;
        }
        Some((ct, class, oid))
    }

    /// Seal `buf`, the plaintext of packet `counter` as first sent, again
    /// under its own step's key and phase: the ciphertext that went on the
    /// wire. `false`, `buf` wiped, once that key is gone.
    fn seal_sent_plaintext(&self, counter: u64, buf: &mut Vec<u8>) -> bool {
        let pt_len = buf.len();
        let wire_counter = self.sent_wire_counter(counter);
        let cipher = if counter >= self.send_step_from {
            &self.send_cipher
        } else if counter >= self.prev_send_step_from {
            let Some(prev) = self.prev_send_cipher.as_ref() else {
                buf.zeroize();
                return false;
            };
            prev
        } else {
            buf.zeroize();
            return false;
        };
        // Grown here, the old buffer would be freed holding the plaintext.
        rlnc_glue::reserve_tag_zeroizing(buf);
        buf.resize(rlnc_glue::ct_len(pt_len, false), 0);
        let Ok(ct_len) = cipher.seal_in_place(wire_counter, buf, pt_len) else {
            buf.zeroize();
            return false;
        };
        buf.truncate(ct_len);
        true
    }

    /// Whether repairs to the peer go out as RLNC (#570). The peer has
    /// confirmed our offer, the counters' stride fits a repair header, and the
    /// peer hands each repair to the shard that holds its members. That is
    /// the case when it has one shard, or when it steers packets by counter
    /// (`SteeredData`); otherwise it picks the shard from the header, which
    /// an RLNC repair does not share with its members.
    fn rlnc_send_ok(&self, now_ms: u64) -> bool {
        rlnc_glue::send_allowed(
            self.fec_offer != FecCodec::Rs,
            self.transport.fec_codec() == self.fec_offer,
            self.session.stride(),
            self.caps.shards,
            self.peer_shards.map(|(c, _)| c),
            || self.data_type(now_ms) == PacketType::SteeredData,
        )
    }

    /// Keep an eligible one-symbol packet just sent for RLNC
    /// repairs over it. A deferred copy carries its original object id.
    /// `bytes` is its ciphertext, or its plaintext when `!sealed`.
    fn rlnc_keep_sent(
        &mut self,
        counter: u64,
        class: FlowClass,
        bytes: &[u8],
        sealed: bool,
        copy_oid: Option<u16>,
        now_ms: u64,
    ) {
        let eligible = copy_oid.is_some()
            || (class == FlowClass::Default && self.transport.default_sliding_source());
        if !eligible || !self.rlnc_send_ok(now_ms) {
            return;
        }
        let phase = self.sent_wire_counter(counter) & PHASE_BIT != 0;
        let symbol_size = self.transport.params_for(class).symbol_size;
        rlnc_keep_into(
            &mut self.rlnc_tx,
            self.fec_offer,
            counter,
            phase,
            class,
            bytes,
            sealed,
            eligible,
            copy_oid.filter(|_| self.transport.retain_sliding_default()),
            symbol_size,
            now_ms,
        );
    }

    /// Send the copy owed to `counter` as an RLNC repair. Realtime combines
    /// the target with preceding packets. Other classes look forward.
    /// Return `false` for a single member or any unmet constraint so the
    /// caller sends the ordinary RS-v1 copy instead.
    ///
    /// Only packets no longer than this one are members, so the repair, as
    /// long as its longest member, costs the bytes of the copy it replaces: a
    /// small packet is never padded up to a full-size one. Longer packets are
    /// covered by the windows of packets that can pay for them.
    #[expect(
        clippy::expect_used,
        reason = "the window was planned from entries the ring holds"
    )]
    fn emit_rlnc_repair(&mut self, counter: u64, now_ms: u64) -> bool {
        use yip_transport::rlnc_window::{
            encode_repair, plan_window, realtime_mask, source_meta, RepairHeader, MAX_WINDOW,
        };
        if !self.rlnc_send_ok(now_ms) {
            return false;
        }
        let Some(target) = self.rlnc_tx.get(counter) else {
            return false;
        };
        let class = wire_glue::flags_to_class(target.class);
        let limit = target.ct_len();
        if !rlnc_glue::fits_one_symbol(limit, self.transport.params_for(class).symbol_size) {
            return false;
        }
        let stride = self.session.stride();
        let mut members = [0u64; MAX_WINDOW];
        let ring = &self.rlnc_tx;
        // Adaptive Default credit may cover other members too. Keep a hybrid
        // window within its class so a Default repair never expands the
        // Realtime window. A short packet cannot pay for a longer member.
        let eligible = |c| {
            ring.get(c).is_some_and(|e| {
                e.ct_len() <= limit
                    && (self.fec_offer != FecCodec::Hybrid || e.class == target.class)
            })
        };
        let seed = self.rlnc_seed;
        let (newest, mask, n) = if class == FlowClass::Realtime {
            (counter, realtime_mask(counter, stride, eligible), None)
        } else {
            let (newest, mask, n) = plan_window(
                counter,
                stride,
                self.session.send_counter(),
                &mut members,
                eligible,
            );
            (newest, mask, Some(n))
        };
        let Some(header) = RepairHeader::new(newest, mask, stride, seed) else {
            return false;
        };
        let n = n.unwrap_or_else(|| header.members(&mut members));
        if !rlnc_glue::worth_coding(n) {
            return false;
        }
        // RLC can represent a consecutive Default window. A gap or any
        // other class retains the existing RLNC mask and coefficients.
        let header = if self.caps.rlc && class == FlowClass::Default {
            header.prefer_rlc()
        } else {
            header
        };
        // Seal again what is kept as plaintext (the pipeline's), once.
        for &m in &members[..n] {
            let needs_seal = self.rlnc_tx.get(m).is_some_and(|e| !e.sealed);
            if needs_seal {
                let mut buf = std::mem::take(&mut self.rlnc_tx.get_mut(m).expect("planned").bytes);
                if !self.seal_sent_plaintext(m, &mut buf) {
                    self.rlnc_tx.forget(m);
                    return false;
                }
                let e = self.rlnc_tx.get_mut(m).expect("planned");
                e.bytes = buf;
                e.sealed = true;
            }
        }
        let mut sources: [(&[u8], [u8; 4]); MAX_WINDOW] = [(&[], [0; 4]); MAX_WINDOW];
        for (slot, &m) in sources.iter_mut().zip(&members[..n]) {
            let e = self.rlnc_tx.get(m).expect("planned");
            *slot = (
                e.bytes.as_slice(),
                source_meta(e.bytes.len(), e.phase, e.class),
            );
        }
        let mut coded = std::mem::take(&mut self.rlnc_scratch);
        let Some(coded_meta) = encode_repair(&header, &sources[..n], &mut coded) else {
            self.rlnc_scratch = coded;
            return false;
        };
        let newest_phase = self.rlnc_tx.get(newest).is_some_and(|e| e.phase);
        self.rlnc_seed = rlnc_glue::next_seed(seed);
        let (object_id, payload_id) = header.to_wire();
        let sym = yip_transport::Symbol {
            object_id,
            object_size: u32::from_be_bytes(coded_meta),
            payload_id,
            data: coded,
        };
        let wire_counter = rlnc_glue::with_phase(newest, newest_phase);
        self.queue_copy(&sym, wire_counter, class, now_ms);
        self.rlnc_scratch = sym.data;
        if header.is_rlc() {
            self.transport.note_rlc_repair();
            RLC_REPAIRS_SENT.fetch_add(1, Ordering::Relaxed);
        } else {
            self.transport.note_rlnc_repair();
            RLNC_REPAIRS_SENT.fetch_add(1, Ordering::Relaxed);
        }
        true
    }

    /// Copies due by `now_ms`, built and moved to `out`: the end of a TUN
    /// burst and the tick send them, since a copy owed to the last packet of
    /// a flight has no later packet to go behind.
    pub fn take_copies(&mut self, now_ms: u64, out: &mut Vec<yip_io::poll::EgressDatagram>) {
        self.release_copies(now_ms);
        out.append(&mut self.copy_out);
    }

    /// When the earliest owed copy falls due on time alone.
    pub fn next_copy_due_ms(&self) -> Option<u64> {
        if self.copy_out.is_empty() {
            self.copy_line.next_due_ms()
        } else {
            Some(0)
        }
    }

    /// Whether the smallest measured round trip is under
    /// `CLEAN_RETX_SKIP_MAX_RTT_MS`. Unknown counts as long. A reroute that
    /// keeps the peer address keeps the old minimum until its window ages out
    /// (up to two `MIN_WINDOW_MS`); an address change resets it.
    fn short_path(&self) -> bool {
        self.rtt
            .min_ms()
            .is_some_and(|m| m < CLEAN_RETX_SKIP_MAX_RTT_MS)
    }

    /// Pipeline-mode outbound planner: performs all stateful per-packet work
    /// (key stepping, MAC learning, SYN MSS clamping, flow classification,
    /// counter reservation, RTT tracking, FEC planning, `sent_log`, and ARQ
    /// `retx` buffering), returning an [`OutboundWorkItem`] for a worker thread
    /// to AEAD-seal, FEC-encode, and wire-frame.
    pub fn prepare_outbound_item(
        &mut self,
        inner: &[u8],
        buf_idx: usize,
        now_ms: u64,
    ) -> Option<crate::pipeline_work::OutboundWorkItem> {
        self.prepare_outbound_with_symbols(inner, buf_idx, now_ms)
            .map(|(item, _)| item)
    }

    /// Include the symbol count already computed for retransmission credit.
    /// Deferred copies are counted only when they leave the copy line.
    pub(crate) fn prepare_outbound_with_symbols(
        &mut self,
        inner: &[u8],
        buf_idx: usize,
        now_ms: u64,
    ) -> Option<(crate::pipeline_work::OutboundWorkItem, u32)> {
        self.step_keys(now_ms);
        self.refresh_egress_df_clear();
        if !inner.is_empty() {
            self.last_traffic_ms = now_ms;
            self.note_data();
            self.note_sent(now_ms);
        }
        self.transport
            .set_sliding_default(self.caps.rlc && self.rlnc_send_ok(now_ms));
        let data_type = self.data_type(now_ms) as u8;
        if self.l2 {
            if let Some(src_mac) = source_mac_from_ethernet_frame(inner) {
                self.mac_table
                    .learn(src_mac, LOCAL_TAP_PEER_ID, LearnOrigin::LocalTap, now_ms);
            }
        }

        let clamped_syn = if !self.l2 {
            let effective = self.pmtu.clamp_syn(inner, &mut self.syn_clamp_buf);
            if effective.as_ptr() == self.syn_clamp_buf.as_ptr() {
                Some(self.syn_clamp_buf.clone())
            } else {
                None
            }
        } else {
            None
        };
        let pt_len = clamped_syn.as_ref().map_or(inner.len(), Vec::len);
        let effective_inner = clamped_syn.as_deref().unwrap_or(inner);

        let counter = self.session.reserve_counters(1).ok()?;
        self.rtt.on_send(counter, now_ms);
        let wire_counter = self.session.wire_counter(counter);
        let class = self.transport.classify(effective_inner, self.l2, now_ms);
        let ct_len = pt_len.saturating_add(16);
        let (object_id, repair, params) = self.transport.plan_encode_with_class(ct_len, class);
        // Copies owed rather than framed by the worker; see `object_sent`.
        let deferred = self.transport.take_deferred_copies();
        let source_symbols = ct_len.div_ceil(usize::from(params.symbol_size)).max(1);
        let total_symbols = source_symbols.saturating_add(repair as usize);

        let pkt_wire_len = u16::try_from(ct_len).unwrap_or(u16::MAX);
        self.sent_log.insert(counter, class, pkt_wire_len);
        if class == FlowClass::Bulk && repair == 0 && deferred == 0 {
            self.sent_log.mark_bare(counter);
        }

        // Keep a copy of every ARQ packet for retransmission, except on a short
        // path that has been clean: there the per-packet copy is what limits a
        // multi-gigabit flow on the serialized `Ordered` thread, and the inner
        // TCP recovers from an unrepaired loss in a few milliseconds. On a long
        // path a loss nothing can repair costs the inner TCP its window for
        // seconds, and the first loss after a clean spell is exactly the one no
        // copy was kept for (#522: clean, then 1% at 62 ms, left 4 of 10 new
        // connections at 10-48 Mbit/s).
        const CLEAN_RETX_WARMUP_PACKETS: u64 = 1024;
        const CLEAN_RETX_COOLDOWN_MS: u64 = 10_000;
        // The source ring also keeps a scheduled Default copy when retry
        // history has no spare slot.
        let timely = self.transport.retain_sliding_default();
        let buffer_retx = deferred > 0
            || timely
            || (class.params().arq
                && (!self.short_path()
                    || counter < CLEAN_RETX_WARMUP_PACKETS
                    || repair > 0
                    || self
                        .last_loss_seen_ms
                        .is_some_and(|t| now_ms.saturating_sub(t) <= CLEAN_RETX_COOLDOWN_MS)));
        if buffer_retx {
            let mut buf = self
                .retx_buf_pool
                .pop()
                .unwrap_or_else(|| Vec::with_capacity(ct_len));
            buf.clear();
            buf.extend_from_slice(effective_inner);
            let recycled = if timely {
                self.retx
                    .put_sliding_default(counter, buf, object_id, now_ms, true)
            } else {
                self.retx
                    .put_plaintext(counter, buf, class, object_id, now_ms)
            };
            if let Some(mut recycled) = recycled {
                recycled.clear();
                if self.retx_buf_pool.len() < 512 {
                    self.retx_buf_pool.push(recycled);
                }
            }
            self.retx.set_symbol_size(counter, params.symbol_size);
        }

        let sym_count = u32::try_from(total_symbols).unwrap_or(u32::MAX);
        self.earn_retx(sym_count, u32::from(self.transport.fast_sliding_default()));
        // The worker seals it; kept as plaintext (one symbol only, which
        // `rlnc_keep_into` checks), sealed again only if a repair covers it.
        self.rlnc_keep_sent(
            counter,
            class,
            effective_inner,
            false,
            (deferred > 0).then_some(object_id),
            now_ms,
        );
        self.object_sent(counter, deferred, now_ms);

        let item = crate::pipeline_work::OutboundWorkItem {
            buf_idx,
            pt_len,
            clamped_syn,
            wire_counter,
            dst: self.peer_addr,
            df_clear: self.egress_df_clear,
            conn_tag: self.conn_tag,
            data_type,
            class,
            object_id,
            repair,
            params,
            codec: self.send_codec,
            cipher: Arc::clone(&self.send_cipher),
        };
        Some((item, sym_count))
    }

    /// Snapshot of keys and symbol sizes needed by inbound pipeline workers.
    pub fn inbound_worker_keys(&self) -> (Codec, Arc<ChaCha20Poly1305Cipher>, bool) {
        let current_phase = self.session.recv_step() & 1 == 1;
        (
            self.recv_codec,
            Arc::clone(&self.recv_cipher),
            current_phase,
        )
    }

    fn seal_and_frame(
        &mut self,
        inner: &[u8],
        now_ms: u64,
        out: &mut Vec<yip_io::poll::EgressDatagram>,
    ) {
        self.step_keys(now_ms);
        // An empty payload (the frame a rekey sends to confirm its new
        // epoch) carries nothing, so it is neither traffic (#393) nor data
        // that would make the new epoch due for a rekey (#390).
        if !inner.is_empty() {
            self.last_traffic_ms = now_ms;
            self.note_data();
            self.note_sent(now_ms);
        }
        self.transport
            .set_sliding_default(self.caps.rlc && self.rlnc_send_ok(now_ms));
        let data_type = self.data_type(now_ms);
        if self.l2 {
            if let Some(src_mac) = source_mac_from_ethernet_frame(inner) {
                self.mac_table
                    .learn(src_mac, LOCAL_TAP_PEER_ID, LearnOrigin::LocalTap, now_ms);
            }
        }

        let effective_inner = if !self.l2 {
            self.pmtu.clamp_syn(inner, &mut self.syn_clamp_buf)
        } else {
            inner
        };

        let inner_len = effective_inner.len();
        if self.outbound_pool.is_some() && inner_len.saturating_add(16) <= MAX_OUTBOUND_LEN {
            let class = self.transport.classify(effective_inner, self.l2, now_ms);
            let counter = match self.session.reserve_counters(1) {
                Ok(c) => c,
                Err(_) => return,
            };
            self.rtt.on_send(counter, now_ms);
            // The task carries the step's cipher and the counter's phase, so
            // a step taken while it is in flight does not change them.
            let mut task = EncryptTask {
                peer_id: 0,
                seq: 0,
                counter: self.session.wire_counter(counter),
                dst: self.peer_addr,
                fate: 0,
                conn_tag: self.conn_tag,
                cipher: Arc::clone(&self.send_cipher),
                class,
                protection: self.transport.take_packet_protection(),
                len: inner_len,
                payload: [0u8; MAX_OUTBOUND_LEN],
            };
            task.payload[..inner_len].copy_from_slice(effective_inner);
            // The counter is spent, so the packet must go through the pool; if that
            // is full, collect finished packets to make room.
            while let Some(pool) = self.outbound_pool.as_mut() {
                match pool.dispatch_encrypt(task) {
                    Ok(()) => break,
                    Err(rejected) => task = rejected,
                }
                self.collect_sealed(now_ms, out);
                std::thread::yield_now();
            }
            self.collect_sealed(now_ms, out);
            return;
        }

        // ── 1. Seal (no-alloc: writes into the reused `seal_buf`) ──────────────
        let counter = match self.session.seal_into(effective_inner, &mut self.seal_buf) {
            Ok(c) => c,
            Err(_) => return,
        };
        self.rtt.on_send(counter, now_ms);
        let wire_counter = self.session.wire_counter(counter);
        let start = out.len();
        let (class, deferred, copy_oid) = frame_symbols_into(
            &mut self.transport,
            &mut self.sent_log,
            &mut self.retx,
            &mut self.retx_buf_pool,
            &mut self.egress_pool,
            &mut self.wire_payload_scratch,
            &self.send_codec,
            self.conn_tag,
            self.l2,
            self.peer_addr,
            data_type,
            wire_counter,
            &self.seal_buf,
            effective_inner,
            self.egress_df_clear,
            now_ms,
            out,
        );
        if self.fec_offer != FecCodec::Rs {
            let sealed = std::mem::take(&mut self.seal_buf);
            self.rlnc_keep_sent(counter, class, &sealed, true, copy_oid, now_ms);
            self.seal_buf = sealed;
        }
        self.object_sent(counter, deferred, now_ms);
        let symbols = u32::try_from(out.len().saturating_sub(start)).unwrap_or(u32::MAX);
        self.earn_retx(symbols, u32::from(self.transport.fast_sliding_default()));
    }

    /// Frame every packet the outbound crypto pool has finished, in order.
    fn collect_sealed(&mut self, now_ms: u64, out: &mut Vec<yip_io::poll::EgressDatagram>) {
        let data_type = self.data_type(now_ms);
        let rlnc_on = self.rlnc_send_ok(now_ms);
        let Some(ref mut pool) = self.outbound_pool else {
            return;
        };
        // Steering can expire between dispatch and finish_tun. Plan from
        // the same state that decides whether the ring can keep a source.
        self.transport.set_sliding_default(self.caps.rlc && rlnc_on);
        let mut fast = 0u32;
        let transport = &mut self.transport;
        let sent_log = &mut self.sent_log;
        let retx = &mut self.retx;
        let retx_buf_pool = &mut self.retx_buf_pool;
        let egress_pool = &mut self.egress_pool;
        let wire_payload_scratch = &mut self.wire_payload_scratch;
        let codec = &self.send_codec;
        let conn_tag = self.conn_tag;
        let peer_addr = self.peer_addr;
        let df_clear = self.egress_df_clear;
        let start = out.len();
        let mut sent = std::mem::take(&mut self.sealed_sent);
        let rlnc_tx = &mut self.rlnc_tx;
        pool.drain_completed(|dg| {
            transport.restore_packet_protection(dg.protection, now_ms);
            let (deferred, copy_oid) = frame_symbols_with_class_into(
                transport,
                sent_log,
                retx,
                retx_buf_pool,
                egress_pool,
                wire_payload_scratch,
                codec,
                conn_tag,
                peer_addr,
                data_type,
                // The wire counter the pool sealed under.
                dg.counter,
                &dg.bytes[..dg.len],
                dg.class,
                df_clear,
                now_ms,
                out,
            );
            fast = fast.saturating_add(u32::from(transport.fast_sliding_default()));
            let (counter, phase) = split_wire_counter(dg.counter);
            if rlnc_on {
                let symbol_size = transport.params_for(dg.class).symbol_size;
                rlnc_keep_into(
                    rlnc_tx,
                    self.fec_offer,
                    counter,
                    phase,
                    dg.class,
                    &dg.bytes[..dg.len],
                    true,
                    deferred > 0
                        || (dg.class == FlowClass::Default && transport.default_sliding_source()),
                    copy_oid.filter(|_| transport.retain_sliding_default()),
                    symbol_size,
                    now_ms,
                );
            }
            sent.push((counter, deferred));
        });
        crate::wire_glue::defer_repeats(out, start);
        for &(counter, deferred) in &sent {
            self.object_sent(counter, deferred, now_ms);
        }
        sent.clear();
        self.sealed_sent = sent;
        // Completions drained at the end of a burst earn the same credit as
        // completions collected when accepting the next packet. Count each
        // batch once and exclude packets already in the output buffer.
        let symbols = u32::try_from(out.len().saturating_sub(start)).unwrap_or(u32::MAX);
        self.earn_retx(symbols, fast);
    }

    /// End of a TUN burst: wait for the outbound crypto pool to finish what was
    /// handed to it, and frame it. Nothing else would send a burst's last packets
    /// until the next burst arrives.
    pub fn finish_tun(&mut self, now_ms: u64, out: &mut Vec<yip_io::poll::EgressDatagram>) {
        self.refresh_egress_df_clear();
        let start = std::time::Instant::now();
        while self
            .outbound_pool
            .as_ref()
            .is_some_and(|pool| pool.in_flight() > 0)
        {
            self.collect_sealed(now_ms, out);
            if start.elapsed() > MAX_SEAL_WAIT {
                return;
            }
            std::thread::yield_now();
        }
    }

    /// Recycle flushed datagram buffers back into the pool to preserve capacities.
    pub fn recycle(&mut self, batch: &mut Vec<yip_io::poll::EgressDatagram>) {
        for mut dg in batch.drain(..) {
            dg.bytes.clear();
            if self.egress_pool.len() < 512 {
                self.egress_pool.push(dg);
            }
        }
    }

    /// Seal `inner`, FEC-encode, frame each symbol, and return the resulting
    /// egress datagrams as a borrow of an internal reused scratch buffer.
    ///
    /// Each returned datagram starts with `PacketType::Data as u8`.
    ///
    /// # Errors
    ///
    /// Returns an empty slice if the AEAD seal step fails (which is only
    /// possible after counter exhaustion — practically impossible in testing).
    pub fn on_tun_packet(&mut self, inner: &[u8], now_ms: u64) -> &[yip_io::poll::EgressDatagram] {
        let mut out = std::mem::take(&mut self.egress_scratch);
        self.recycle(&mut out);
        self.on_tun_into(inner, now_ms, &mut out);
        self.finish_tun(now_ms, &mut out);
        self.egress_scratch = out;
        &self.egress_scratch
    }

    /// Process one received UDP datagram and return what the caller must do.
    ///
    /// The `Outcome` borrows internal reused buffers; the caller must consume
    /// them before making the next `&mut self` call.
    ///
    /// Read-only replay-window check (used before committing via `on_preopened_single_symbol`).
    pub(crate) fn check_replay(&self, counter: u64) -> bool {
        self.session.check_replay(counter)
    }

    /// Deliver a single-symbol (`K == 1`) data packet that was already
    /// deframed and AEAD-opened on a pipeline worker thread, under receive
    /// key `phase`.
    pub fn on_preopened_single_symbol<'a>(
        &'a mut self,
        counter: u64,
        phase: bool,
        class: FlowClass,
        plaintext: &'a [u8],
        now_ms: u64,
    ) -> Outcome<'a> {
        self.last_open = None;
        self.step_keys(now_ms);
        self.refresh_egress_df_clear();
        if !self.session.try_commit_replay(counter) {
            return Outcome::None;
        }
        self.data_heard = true;
        self.unanswered = None;
        self.record_open(counter, &Opened::Current);
        self.detector.on_seen(counter, now_ms);
        self.detector.on_delivered(counter);
        // Kept as plaintext for RLNC, sealed again if a repair needs it
        // (#570); only under the current receive step's key, so not if the
        // keys stepped since the worker opened it.
        let current = rlnc_glue::is_current_phase(phase, self.session.recv_step());
        if current && self.rlnc_on_source(counter, phase, class, plaintext, false, now_ms) {
            self.tun_drained_count = 0;
            self.append_delivered(plaintext, now_ms);
            return self.finish_recovered_source(class, now_ms);
        }
        let (has_fb, single_is_inner) =
            self.process_opened_plaintext_slice(plaintext, class, now_ms);
        if single_is_inner {
            return if has_fb {
                Outcome::TunWriteThenSend(plaintext, &self.tick_scratch)
            } else {
                Outcome::TunWrite(plaintext)
            };
        }
        self.tun_outcome(has_fb)
    }

    /// Whether RLNC repairs may come from the peer: both sides said they
    /// support it (#570).
    fn rlnc_negotiated(&self) -> bool {
        self.fec_offer != FecCodec::Rs && self.fec_offer == self.caps.codec
    }

    /// Take a sliding RLC-v1 or RLNC-v1 repair. Subtract the members kept, add the
    /// rest to the decoder as unknowns, and deliver every member that
    /// determines, each opened under the AEAD and committed to the replay
    /// window like any packet.
    #[expect(
        clippy::expect_used,
        reason = "the entry was found in the ring just before"
    )]
    fn on_rlnc_repair(
        &mut self,
        sym: &yip_transport::Symbol,
        wire_counter: u64,
        now_ms: u64,
    ) -> Outcome<'_> {
        use yip_transport::rlnc_window::{
            source_meta, Member, RepairHeader, RepairOutcome, MAX_WINDOW,
        };
        if !self.rlnc_negotiated() {
            // Ignore repairs until matching offers have been exchanged.
            return Outcome::None;
        }
        let (newest, _) = split_wire_counter(wire_counter);
        let Some(header) = RepairHeader::from_wire(newest, sym.object_id, sym.payload_id) else {
            self.counters
                .ingress_frame_to_symbol_errors
                .fetch_add(1, Ordering::Relaxed);
            return Outcome::None;
        };
        // Seal again the members kept as plaintext (the pipeline's), once.
        let mut members = [0u64; MAX_WINDOW];
        let n = header.members(&mut members);
        // The common case on a low-loss link. Every source was delivered,
        // so avoid resealing pipeline plaintext and coding a redundant row.
        if members[..n].iter().all(|&m| self.rlnc_rx.get(m).is_some()) {
            if !sym.data.is_empty()
                && sym.data.len() <= yip_transport::rlnc_window::MAX_CODED_LEN
                && (!header.is_rlc() || sym.object_size.to_be_bytes()[0] == 0)
                && rlnc_glue::repair_is_recent(newest, self.rx_newest, u64::from(header.stride()))
            {
                self.rlnc_rx.mark_active(now_ms);
            }
            return Outcome::None;
        }
        for &m in &members[..n] {
            let Some((phase, step)) = self
                .rlnc_rx
                .get(m)
                .filter(|e| !e.sealed)
                .map(|e| (e.phase, e.step))
            else {
                continue;
            };
            let mut buf = std::mem::take(&mut self.rlnc_rx.get_mut(m).expect("kept").bytes);
            if self.seal_received_plaintext(m, phase, step, &mut buf) {
                let e = self.rlnc_rx.get_mut(m).expect("kept");
                e.bytes = buf;
                e.sealed = true;
            } else {
                self.rlnc_rx.forget(m);
            }
        }
        let ring = &self.rlnc_rx;
        let session = &self.session;
        let outcome = self.transport.rlnc_decoder_mut().on_repair(
            &header,
            sym.object_size.to_be_bytes(),
            &sym.data,
            now_ms,
            // Every member kept as plaintext was sealed or forgotten above.
            |c| match ring.get(c) {
                Some(e) => Member::Known {
                    meta: source_meta(e.bytes.len(), e.phase, e.class),
                    data: &e.bytes,
                },
                // Neither kept nor delivered: lost (or still on its way).
                None if session.check_replay(c) => Member::Missing,
                // Delivered while nothing was kept, or too old to deliver.
                None => Member::Unusable,
            },
        );
        // The peer is sending repairs: keep what arrives, so the next ones
        // can be used. Not for a malformed repair, nor an old one replayed.
        if !matches!(outcome, RepairOutcome::Malformed)
            && rlnc_glue::repair_is_recent(newest, self.rx_newest, u64::from(header.stride()))
        {
            self.rlnc_rx.mark_active(now_ms);
        }
        if matches!(outcome, RepairOutcome::Recovered(_)) {
            // If none opens, nothing is drained: `Outcome::None`.
            self.tun_drained_count = 0;
            self.deliver_rlnc_recovered(now_ms);
            return self.tun_outcome(false);
        }
        Outcome::None
    }

    /// A one-symbol source arrived and opened: keep it for RLNC repairs
    /// while they flow, and give it to the decoder if a repair waits on it.
    /// `bytes` is its ciphertext, or its plaintext when `!sealed`. Whether
    /// that recovered members, now waiting in the decoder.
    fn rlnc_on_source(
        &mut self,
        counter: u64,
        phase: bool,
        class: FlowClass,
        bytes: &[u8],
        sealed: bool,
        now_ms: u64,
    ) -> bool {
        if !self.rlnc_negotiated() || !self.fec_offer.codes_copies(class) {
            return false;
        }
        let class_idx = wire_glue::class_to_flags(class) & 0x03;
        // No symbol size to hold it to here: only MAX_CODED_LEN.
        if !rlnc_glue::fits_one_symbol(rlnc_glue::ct_len(bytes.len(), sealed), u16::MAX) {
            return false;
        }
        let step = self.session.recv_step();
        if self.rlnc_rx.is_active(now_ms) {
            self.rlnc_rx
                .keep(counter, phase, class_idx, bytes, sealed, step);
        }
        if self.transport.rlnc_decoder().pending() == 0 {
            return false;
        }
        // The ordered receive path can run between ticks. A late source
        // must not complete a row that has already timed out.
        self.transport.rlnc_decoder_mut().expire(now_ms);
        if !self.transport.rlnc_decoder().is_waiting_on(counter) {
            return false;
        }
        let mut ct = rlnc_glue::copy_with_tag_room(bytes);
        if !sealed && !self.seal_received_plaintext(counter, phase, step, &mut ct) {
            return false;
        }
        let meta = yip_transport::rlnc_window::source_meta(ct.len(), phase, class_idx);
        self.transport
            .rlnc_decoder_mut()
            .on_source(counter, meta, &ct)
            > 0
    }

    /// Open and deliver, behind what `tun_drained` holds, every member the
    /// RLNC decoder recovered.
    fn deliver_rlnc_recovered(&mut self, now_ms: u64) {
        while let Some(r) = self.transport.rlnc_decoder_mut().pop_recovered() {
            let allow_next = self.allow_next(now_ms);
            let mut pt = std::mem::take(&mut self.inner_scratch);
            // Checks and commits the replay window: a member that arrived
            // meanwhile is not delivered twice.
            let opened = self
                .session
                .open_phased_into(r.counter, r.phase, &r.data, allow_next, &mut pt);
            if let Err(yip_crypto::CryptoError::Decrypt) = opened {
                // A solved member that does not open: a corrupt equation.
                self.counters
                    .ingress_open_errors
                    .fetch_add(1, Ordering::Relaxed);
            }
            if opened.is_ok() {
                if r.is_rlc {
                    self.transport.note_rlc_recovered();
                    RLC_RECOVERED.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.transport.note_rlnc_recovered();
                    RLNC_RECOVERED.fetch_add(1, Ordering::Relaxed);
                }
                self.data_heard = true;
                self.unanswered = None;
                self.record_open(r.counter, &Opened::Current);
                // A repaired loss, never reordering, however late (#522).
                self.detector.on_seen_repair(r.counter, now_ms);
                self.detector.on_delivered(r.counter);
                if self.rlnc_rx.is_active(now_ms) {
                    self.rlnc_rx
                        .keep(r.counter, r.phase, r.class, &r.data, true, 0);
                }
                self.append_delivered(&pt, now_ms);
            }
            pt.clear();
            self.inner_scratch = pt;
        }
    }

    /// Seal `buf`, the plaintext of received packet `counter`, again under
    /// the receive key of `step`: the ciphertext the peer sent, for an RLNC
    /// repair to subtract. Only the current step's key is at hand; `false`,
    /// `buf` wiped, for another.
    fn seal_received_plaintext(
        &self,
        counter: u64,
        phase: bool,
        step: u64,
        buf: &mut Vec<u8>,
    ) -> bool {
        if step != self.session.recv_step() {
            buf.zeroize();
            return false;
        }
        let pt_len = buf.len();
        // Grown here, the old buffer would be freed holding the plaintext.
        rlnc_glue::reserve_tag_zeroizing(buf);
        buf.resize(rlnc_glue::ct_len(pt_len, false), 0);
        let nonce = rlnc_glue::with_phase(counter, phase);
        match self.recv_cipher.seal_in_place(nonce, buf, pt_len) {
            Ok(len) => {
                buf.truncate(len);
                true
            }
            Err(_) => {
                buf.zeroize();
                false
            }
        }
    }

    /// Deliver `inner` behind what `tun_drained` holds, through the reorder
    /// buffer, as [`Self::process_opened_plaintext_slice`] does for one
    /// packet: for a datagram that releases several (#570).
    fn append_delivered(&mut self, inner: &[u8], now_ms: u64) {
        self.note_ingress(inner, now_ms);
        warm_drained(&mut self.tun_drained);
        let tun_drained = &mut self.tun_drained;
        let count = &mut self.tun_drained_count;
        let mut push = |pkt: &[u8]| push_drained(tun_drained, count, pkt);
        if self.reorder_passthrough {
            push(inner);
        } else {
            self.reorder_buffer.process(inner, self.l2, now_ms, push);
        }
    }

    /// Note a delivered inner packet: traffic (when not empty), the
    /// classifier, the MAC table (L2) and the reorder hold.
    fn note_ingress(&mut self, inner: &[u8], now_ms: u64) {
        if !inner.is_empty() {
            self.last_traffic_ms = now_ms;
            self.note_data();
        }
        self.transport.observe_ingress(inner, self.l2, now_ms);
        if self.l2 {
            if let Some(src_mac) = source_mac_from_ethernet_frame(inner) {
                self.mac_table
                    .learn(src_mac, SINGLE_REMOTE_PEER_ID, LearnOrigin::Peer, now_ms);
            }
        }
        self.refresh_reorder_hold();
    }

    fn deliver_opened_plaintext(&mut self, class: FlowClass, now_ms: u64) -> Outcome<'_> {
        let mut scratch = std::mem::take(&mut self.inner_scratch);
        let (has_fb, single_is_inner) =
            self.process_opened_plaintext_slice(&scratch, class, now_ms);
        if single_is_inner {
            self.inner_scratch = scratch;
            return if has_fb {
                Outcome::TunWriteThenSend(&self.inner_scratch, &self.tick_scratch)
            } else {
                Outcome::TunWrite(&self.inner_scratch)
            };
        }
        scratch.clear();
        self.inner_scratch = scratch;
        self.tun_outcome(has_fb)
    }

    fn process_opened_plaintext_slice(
        &mut self,
        inner: &[u8],
        class: FlowClass,
        now_ms: u64,
    ) -> (bool, bool) {
        self.note_ingress(inner, now_ms);
        self.tun_drained_count = 0;
        let mut single_is_inner = false;
        if self.reorder_passthrough {
            single_is_inner = true;
            self.tun_drained_count = 1;
        } else {
            warm_drained(&mut self.tun_drained);
            let l2 = self.l2;
            let tun_drained = &mut self.tun_drained;
            let tun_drained_count = &mut self.tun_drained_count;
            let emit = |pkt: &[u8]| {
                if *tun_drained_count == 0 && std::ptr::eq(pkt, inner) {
                    single_is_inner = true;
                    *tun_drained_count = 1;
                    return;
                }
                if single_is_inner {
                    if !tun_drained.is_empty() {
                        tun_drained[0].clear();
                        tun_drained[0].extend_from_slice(inner);
                    } else {
                        tun_drained.push(inner.to_vec());
                    }
                    single_is_inner = false;
                }
                push_drained(tun_drained, tun_drained_count, pkt);
            };
            self.reorder_buffer.process(inner, l2, now_ms, emit);
        }

        (self.emit_gap_feedback(class, now_ms), single_is_inner)
    }

    fn finish_recovered_source(&mut self, class: FlowClass, now_ms: u64) -> Outcome<'_> {
        // Resolve the whole batch first so only outstanding gaps get NACKs.
        self.deliver_rlnc_recovered(now_ms);
        let has_fb = self.emit_gap_feedback(class, now_ms);
        self.tun_outcome(has_fb)
    }

    fn emit_gap_feedback(&mut self, class: FlowClass, now_ms: u64) -> bool {
        (class == FlowClass::Bulk || class == FlowClass::Default)
            && now_ms.saturating_sub(self.last_feedback_ms) >= self.gap_feedback_interval_ms
            && self.detector.has_expired_pending(now_ms)
            && self.emit_feedback_into_scratch(now_ms)
    }

    fn tun_outcome(&self, has_fb: bool) -> Outcome<'_> {
        match (self.tun_drained_count, has_fb) {
            (0, true) => Outcome::Send(&self.tick_scratch),
            (0, false) => Outcome::None,
            (1, true) => Outcome::TunWriteThenSend(&self.tun_drained[0], &self.tick_scratch),
            (1, false) => Outcome::TunWrite(&self.tun_drained[0]),
            (_, true) => Outcome::TunWriteBatchThenSend(
                &self.tun_drained[..self.tun_drained_count],
                &self.tick_scratch,
            ),
            (_, false) => Outcome::TunWriteBatch(&self.tun_drained[..self.tun_drained_count]),
        }
    }

    /// # Data path (`dg[0] == PacketType::Data`)
    ///
    /// Deframes → parses symbol → updates detector → FEC-decodes →
    /// on object completion: marks delivered, AEAD-opens → `TunWrite`.
    ///
    /// # Control path (`dg[0] == PacketType::Control`)
    ///
    /// AEAD-opens FIRST (auth before any side-effect) → updates detector →
    /// decodes `LossReport` → per-class `observe_loss` → ARQ retransmit
    /// for eligible NACKed counters → `Send`.
    pub fn on_udp_datagram(&mut self, dg: &[u8], now_ms: u64) -> Outcome<'_> {
        self.last_open = None;
        self.control_heard = None;
        self.data_heard = false;
        self.refresh_egress_df_clear();
        if dg.is_empty() {
            return Outcome::None;
        }
        // A packet may arrive past a boundary before the next tick.
        self.step_keys(now_ms);

        match dg[0] {
            b if b == PacketType::Data as u8 || b == PacketType::SteeredData as u8 => {
                let wire = &dg[1..];

                // Deframe (auth + header-deprotect). On failure, drop the packet.
                let frame = match self.recv_codec.deframe_borrowed(wire) {
                    Ok(f) => f,
                    Err(_) => {
                        self.counters
                            .ingress_deframe_errors
                            .fetch_add(1, Ordering::Relaxed);
                        return Outcome::None;
                    }
                };

                // Parse the FEC symbol + counter + class out of the frame.
                let (sym, wire_counter, class) = match wire_glue::frame_ref_to_symbol(&frame) {
                    Some(t) => t,
                    None => {
                        self.counters
                            .ingress_frame_to_symbol_errors
                            .fetch_add(1, Ordering::Relaxed);
                        return Outcome::None;
                    }
                };

                // Both sliding repairs reuse the newest member's counter.
                // Only authenticated recovered members enter the replay
                // window or count as delivered in the loss detector.
                match sym.payload_id[0] {
                    yip_transport::CODEC_RLNC_V1 => {
                        return self.on_rlnc_repair(&sym, wire_counter, now_ms);
                    }
                    yip_transport::CODEC_RLC_V1 => {
                        // The peer may have received our announcement even
                        // when its own announcement was lost.
                        if self.fec_offer != FecCodec::Hybrid || class != FlowClass::Default {
                            return Outcome::None;
                        }
                        return self.on_rlnc_repair(&sym, wire_counter, now_ms);
                    }
                    _ => {}
                }

                // Only the AEAD nonce carries the phase; everything else
                // keeps the plain counter.
                let (counter, phase) = split_wire_counter(wire_counter);
                if !self.session.check_replay(counter) {
                    return Outcome::None;
                }
                self.data_heard = true;
                self.unanswered = None;
                let allow_next = self.allow_next(now_ms);
                let fallback = self.fallback_step(now_ms, phase);

                // Notify the loss detector that we saw this counter. A copy or
                // parity filling a gap is a repaired loss, never reordering,
                // however late it comes (#522).
                if sym.is_repair() {
                    self.detector.on_seen_repair(counter, now_ms);
                } else {
                    self.detector.on_seen(counter, now_ms);
                }

                // A copy of a one-symbol object that decodes delivers its
                // packet: kept for RLNC like the packet itself (#570).
                let copy_for_rlnc = rlnc_glue::keep_rs_copy(
                    self.rlnc_negotiated(),
                    sym.is_repair(),
                    sym.data.len(),
                    sym.object_size,
                );

                // Feed the symbol to the FEC reassembler; continue until an object decodes.
                let ciphertext = match self
                    .transport
                    .decode_zero_copy(counter, &sym, class, now_ms)
                {
                    Some(ct) => ct,
                    None => {
                        if self.emit_gap_feedback(class, now_ms) {
                            return Outcome::Send(&self.tick_scratch);
                        }
                        return Outcome::None;
                    }
                };

                // The object decoded: tell the detector it was delivered.
                self.detector.on_delivered(counter);
                if copy_for_rlnc {
                    self.rlnc_copy_ct.clear();
                    self.rlnc_copy_ct.extend_from_slice(ciphertext);
                }

                // Open the AEAD ciphertext directly into inner_scratch.
                self.inner_scratch.clear();
                let opened = match self.session.open_phased_into(
                    counter,
                    phase,
                    ciphertext,
                    allow_next,
                    &mut self.inner_scratch,
                ) {
                    Ok(()) => Opened::Current,
                    Err(yip_crypto::CryptoError::Decrypt) => {
                        fallback.map_or(Opened::Failed, |step| {
                            open_at_step(
                                &mut self.session,
                                &mut self.fallback_cipher,
                                step,
                                counter,
                                phase,
                                ciphertext,
                                &mut self.inner_scratch,
                            )
                        })
                    }
                    Err(_) => Opened::No,
                };
                self.record_open(counter, &opened);
                match opened {
                    Opened::No | Opened::Failed => {
                        self.counters
                            .ingress_open_errors
                            .fetch_add(1, Ordering::Relaxed);
                        return Outcome::None;
                    }
                    Opened::Stepped(step) => self.learn_peer_ratchets(counter, step, now_ms),
                    Opened::Current => {}
                }

                // A one-symbol source is kept for RLNC repairs over it, and
                // may complete one waiting on it (#570). Only a source
                // symbol is the object's ciphertext: a copy is coded.
                let source =
                    rlnc_glue::is_source_symbol(sym.payload_id, sym.data.len(), sym.object_size);
                let recovered = if source {
                    self.rlnc_on_source(counter, phase, class, &sym.data, true, now_ms)
                } else if copy_for_rlnc {
                    let ct = std::mem::take(&mut self.rlnc_copy_ct);
                    let r = self.rlnc_on_source(counter, phase, class, &ct, true, now_ms);
                    self.rlnc_copy_ct = ct;
                    r
                } else {
                    false
                };
                if recovered {
                    let pt = std::mem::take(&mut self.inner_scratch);
                    self.tun_drained_count = 0;
                    self.append_delivered(&pt, now_ms);
                    self.inner_scratch = pt;
                    return self.finish_recovered_source(class, now_ms);
                }

                // Traffic is a delivered, non-empty inner packet: a rekey's
                // empty confirm frame is not (#393), and symbols still
                // waiting on FEC are covered by `detector.has_outstanding`.
                self.deliver_opened_plaintext(class, now_ms)
            }

            b if b == PacketType::Control as u8 => {
                // Control packet layout:
                //   [1-byte type][8-byte counter BE][ciphertext...]
                if dg.len() < 9 {
                    self.counters
                        .ingress_control_short_errors
                        .fetch_add(1, Ordering::Relaxed);
                    return Outcome::None;
                }
                let wire_counter =
                    u64::from_be_bytes([dg[1], dg[2], dg[3], dg[4], dg[5], dg[6], dg[7], dg[8]]);
                let (counter, phase) = split_wire_counter(wire_counter);
                let ct = &dg[9..];

                // Decrypt the control payload FIRST — authenticate before any
                // side-effect. A forged packet with a bogus counter must not
                // poison the loss detector's high_counter.
                self.control_scratch.clear();
                let allow_next = self.allow_next(now_ms);
                let opened = match self.session.open_phased_into(
                    counter,
                    phase,
                    ct,
                    allow_next,
                    &mut self.control_scratch,
                ) {
                    Ok(()) => Opened::Current,
                    Err(yip_crypto::CryptoError::Decrypt) => self
                        .fallback_step(now_ms, phase)
                        .map_or(Opened::Failed, |step| {
                            open_at_step(
                                &mut self.session,
                                &mut self.fallback_cipher,
                                step,
                                counter,
                                phase,
                                ct,
                                &mut self.control_scratch,
                            )
                        }),
                    Err(_) => Opened::No,
                };
                self.record_open(counter, &opened);
                match opened {
                    Opened::No | Opened::Failed => {
                        self.counters
                            .ingress_open_errors
                            .fetch_add(1, Ordering::Relaxed);
                        return Outcome::None;
                    }
                    Opened::Stepped(step) => self.learn_peer_ratchets(counter, step, now_ms),
                    Opened::Current => {}
                }

                if self.session.stride() > 1 {
                    self.opened_control = Some(counter);
                }
                self.on_opened_control(counter, now_ms)
            }

            _ => Outcome::None,
        }
    }

    /// The control packet opened by the last [`Self::on_udp_datagram`], if the
    /// other shards need to be given it: each of them acts on every control
    /// packet, but only one may open it.
    ///
    /// After a packet proved that the peer steps its keys (see
    /// [`Self::fallback_step`]), the next call gives a `Capabilities` that
    /// says so, as if the peer had sent it, for the other shards to learn it
    /// the way they learn a real one.
    pub fn take_opened_control(&mut self) -> Option<(u64, Vec<u8>)> {
        if let Some(counter) = self.opened_control.take() {
            return Some((counter, self.control_scratch.clone()));
        }
        let counter = self.caps_learned_at.take()?;
        // Says nothing of RLNC: a flag only ever turns it on (see
        // `on_opened_control`), so this cannot turn it off.
        let caps = ControlFrame::Capabilities {
            ratchet: true,
            seen: true,
            shards: None,
            codec: FecCodec::Rs,
        };
        Some((counter, caps.encode()))
    }

    /// Take a path RTT/loss hint measured here for other shards (#625).
    pub fn take_path_hint(&mut self) -> Option<PathHint> {
        self.pending_path_hint.take()
    }

    /// Apply a path RTT/loss hint measured by another shard on this epoch (#625).
    ///
    /// Keeps idle shards warmed up with the path's round-trip time, proactive
    /// protection, and loss estimates so a new flow hashing onto an idle shard
    /// starts protected instead of exiting slow start on the first drop.
    pub fn on_shared_path_hint(&mut self, hint: &PathHint, now_ms: u64) {
        if hint.peer_addr != self.peer_addr {
            return;
        }
        if let Some(sample_ms) = hint.rtt_sample_ms {
            self.rtt.observe_sample(sample_ms, now_ms);
            self.apply_rtt_tuning();
        }
        if hint.saw_loss {
            self.last_loss_seen_ms = Some(now_ms);
        }
        let own_fresh = self
            .last_own_feedback_ms
            .is_some_and(|t| now_ms.saturating_sub(t) < OWN_FEEDBACK_FRESH_MS);
        if !own_fresh {
            if let Some(loss_ppm) = hint.loss_ppm {
                let loss = (loss_ppm as f32) / 1_000_000.0;
                self.transport
                    .observe_loss_at(FlowClass::Realtime, loss, now_ms);
                self.transport
                    .observe_loss_at(FlowClass::Bulk, loss, now_ms);
                self.transport
                    .observe_loss_at(FlowClass::Default, loss, now_ms);
            }
            self.transport
                .observe_unprotected(FlowClass::Bulk, hint.bare_lost, hint.bare_sent);
        }
    }

    /// Process a control packet that another shard opened.
    pub fn on_shared_control(&mut self, counter: u64, payload: &[u8], now_ms: u64) -> Outcome<'_> {
        self.refresh_egress_df_clear();
        self.control_scratch.clear();
        self.control_scratch.extend_from_slice(payload);
        // A probe is acknowledged once, by the shard that opened it: an ack
        // from every shard multiplied each probe by the shard count.
        if matches!(
            ControlFrame::decode(payload),
            Some(ControlFrame::MtuProbe { .. })
        ) {
            self.detector.on_control(counter, now_ms);
            self.control_heard = Some(ControlHeard { path_ack: None });
            self.unanswered = None;
            return Outcome::None;
        }
        self.on_opened_control(counter, now_ms)
    }

    /// Act on the authenticated control packet in `control_scratch`.
    fn on_opened_control(&mut self, counter: u64, now_ms: u64) -> Outcome<'_> {
        // The detector saw this control counter; it is immediately resolved.
        self.detector.on_control(counter, now_ms);
        self.control_heard = Some(ControlHeard { path_ack: None });
        self.unanswered = None;

        // Decode the ControlFrame.
        let frame = match ControlFrame::decode(&self.control_scratch) {
            Some(f) => f,
            None => {
                self.counters
                    .ingress_control_malformed_errors
                    .fetch_add(1, Ordering::Relaxed);
                return Outcome::None;
            }
        };

        match frame {
            // Far below any MTU probe's size, so it can only answer a
            // `path_challenge`.
            ControlFrame::MtuProbeAck {
                probe_id,
                accepted_symbol_size: PATH_CHALLENGE_LEN,
            } => {
                self.control_heard = Some(ControlHeard {
                    path_ack: Some(probe_id),
                });
                Outcome::None
            }

            ControlFrame::Feedback(report) => {
                // Reports reach every shard, but a counter only means
                // something to the shard whose sequence it belongs to.
                let own_high = self.is_own_counter(report.high_counter);
                let rtt_sample_ms = if own_high {
                    self.on_feedback_rtt(report.high_counter, now_ms)
                } else {
                    None
                };

                // Attribute missing counters to flow classes and size buckets via the sent-log.
                // Only inspect counters belonging to this shard's stride (#625):
                // another shard's missing counters are not in our sent_log and
                // must not be counted as unmapped loss against our traffic.
                let mut missing_rt: u32 = 0;
                let mut missing_bulk: u32 = 0;
                let mut missing_default: u32 = 0;
                let mut unmapped_missing: u32 = 0;
                let mut missing_bare: u32 = 0;
                let mut own_missing_any = false;
                let mut own_missing_counters = Vec::new();

                for &c in &report.missing {
                    if !self.is_own_counter(c) {
                        continue;
                    }
                    own_missing_any = true;
                    own_missing_counters.push(c);
                    // A repeated NACK asks again; it is not new loss.
                    if !self.reported_missing.insert(c) {
                        continue;
                    }
                    if self.sent_log.is_bare(c) {
                        missing_bare = missing_bare.saturating_add(1);
                    }
                    if let Some(&(class, len)) = self.sent_log.map.get(&c) {
                        if len >= BH_LARGE_LEN {
                            self.bh.suspect_large = self.bh.suspect_large.saturating_add(1);
                            self.bh.suspect_sym = self.bh.suspect_sym.max(len);
                        }
                        match class {
                            FlowClass::Realtime => {
                                missing_rt = missing_rt.saturating_add(1);
                            }
                            FlowClass::Bulk => {
                                missing_bulk = missing_bulk.saturating_add(1);
                            }
                            FlowClass::Default => {
                                missing_default = missing_default.saturating_add(1);
                            }
                            FlowClass::Ack => {
                                // Pure TCP ACKs are proactive-only; ARQ retransmission is not performed.
                            }
                        }
                    } else {
                        unmapped_missing = unmapped_missing.saturating_add(1);
                    }
                }

                // Ignore reports that neither advance this shard's high counter
                // (excluding high_counter == 0 keepalives and stale repeats
                // from an idle shard) nor name any missing counter from our
                // stride (#625).
                let advanced_high = own_high && report.high_counter > self.last_loss_report_high;
                if !advanced_high && !own_missing_any {
                    return Outcome::None;
                }
                self.last_own_feedback_ms = Some(now_ms);

                while self.reported_missing.len() > SENT_LOG_CAPACITY {
                    self.reported_missing.pop_first();
                }

                let mut sent_bare: u32 = 0;
                let (sent_rt, sent_bulk, sent_default) =
                    if own_high && report.high_counter > self.last_loss_report_high {
                        let start = if self.last_loss_report_high == 0 {
                            self.sent_log.order.front().map(|(c, _, _)| *c).unwrap_or(0)
                        } else {
                            self.last_loss_report_high.saturating_add(1)
                        };
                        self.last_loss_report_high = report.high_counter;
                        sent_bare = self.sent_log.count_bare(start, report.high_counter);
                        let window_counts = self
                            .sent_log
                            .count_classes_in_range(start, report.high_counter);
                        (
                            window_counts.realtime,
                            window_counts.bulk,
                            window_counts.default,
                        )
                    } else {
                        (
                            self.sent_log.count_class(FlowClass::Realtime),
                            self.sent_log.count_class(FlowClass::Bulk),
                            self.sent_log.count_class(FlowClass::Default),
                        )
                    };

                if unmapped_missing > 0 {
                    let total_class_sent = sent_default
                        .saturating_add(sent_bulk)
                        .saturating_add(sent_rt);
                    if total_class_sent > 0 {
                        let default_share = ((unmapped_missing as u64) * (sent_default as u64)
                            / (total_class_sent as u64))
                            as u32;
                        let bulk_share = ((unmapped_missing as u64) * (sent_bulk as u64)
                            / (total_class_sent as u64))
                            as u32;
                        let rt_share = unmapped_missing
                            .saturating_sub(default_share)
                            .saturating_sub(bulk_share);
                        missing_default = missing_default.saturating_add(default_share);
                        missing_bulk = missing_bulk.saturating_add(bulk_share);
                        missing_rt = missing_rt.saturating_add(rt_share);
                    } else {
                        missing_default = missing_default.saturating_add(unmapped_missing);
                    }
                }

                let total_sent = sent_rt
                    .saturating_add(sent_bulk)
                    .saturating_add(sent_default);
                let total_missing = missing_rt
                    .saturating_add(missing_bulk)
                    .saturating_add(missing_default);
                let channel_loss = if total_sent > 0 || total_missing > 0 {
                    fraction_f32(total_missing, total_sent.max(total_missing).max(1))
                } else {
                    0.0
                };

                let compute_frac = |missing: u32, sent: u32| -> f32 {
                    if sent > 0 || missing > 0 {
                        let denom = sent.max(missing).max(1);
                        fraction_f32(missing, denom)
                    } else {
                        0.0
                    }
                };

                let frac_rt = compute_frac(missing_rt, sent_rt);
                let frac_bulk = compute_frac(missing_bulk, sent_bulk);
                let frac_default = compute_frac(missing_default, sent_default);

                if own_missing_any {
                    self.last_loss_seen_ms = Some(now_ms);
                }
                // A gap in any class updates the shared channel estimate
                // for all three. Clean reports update active classes only.
                if sent_rt != 0 || total_missing != 0 {
                    self.transport.observe_loss_at(
                        FlowClass::Realtime,
                        frac_rt.max(channel_loss),
                        now_ms,
                    );
                }
                if sent_bulk != 0 || total_missing != 0 {
                    self.transport.observe_loss_at(
                        FlowClass::Bulk,
                        frac_bulk.max(channel_loss),
                        now_ms,
                    );
                }
                if sent_default != 0 || total_missing != 0 {
                    self.transport.observe_loss_at(
                        FlowClass::Default,
                        frac_default.max(channel_loss),
                        now_ms,
                    );
                }

                // A late NACK can name more bare losses than this window sent.
                // Charge the remainder only to windows of the same estimate.
                let pending = if self.rtt.queue_standing() {
                    &mut self.queued_bare_lost
                } else {
                    &mut self.bare_lost
                };
                *pending = pending.saturating_add(missing_bare);
                let lost = (*pending).min(sent_bare);
                *pending -= lost;
                self.transport
                    .observe_unprotected(FlowClass::Bulk, lost, sent_bare);

                // Share fresh path RTT and loss evidence with idle sibling
                // shards so a new flow hashing onto one starts protected (#625).
                if self.session.stride() > 1 {
                    let saw_new_loss = total_missing > 0;
                    let loss_ppm = if (advanced_high && total_sent > 0) || saw_new_loss {
                        let bulk_or_chan = frac_bulk.max(channel_loss).clamp(0.0, 1.0);
                        Some((bulk_or_chan * 1_000_000.0).round() as u32)
                    } else {
                        None
                    };
                    let due = self
                        .last_path_hint_ms
                        .is_none_or(|t| now_ms.saturating_sub(t) >= PATH_HINT_MIN_INTERVAL_MS);
                    if (rtt_sample_ms.is_some() || loss_ppm.is_some()) && (due || saw_new_loss) {
                        self.last_path_hint_ms = Some(now_ms);
                        self.pending_path_hint = Some(PathHint {
                            peer_addr: self.peer_addr,
                            rtt_sample_ms,
                            loss_ppm,
                            bare_lost: lost,
                            bare_sent: sent_bare,
                            saw_loss: saw_new_loss,
                        });
                    }
                }

                // ARQ: for each missing counter reported by the peer,
                // generate fresh repair symbols if the entry is still in the
                // retransmit buffer and the class has ARQ enabled.
                self.retx_scratch.clear();

                // A NACK repeated sooner than a repair could have landed
                // is the receiver guarding against a lost report.
                let min_gap_ms = self.rtt.srtt_ms().unwrap_or(0).saturating_mul(3) / 4;

                // How long the peer's loss runs are sets how far copies
                // are spaced from their packets.
                self.copy_line
                    .observe_missing(&own_missing_counters, self.session.stride());
                // Copies already due go now, so only those still ahead of
                // their time hold a NACK back.
                self.release_copies(now_ms);
                // A copy that may go out as an RLNC repair does not promise
                // its own packet: it holds no NACK back (#570).
                let rlnc_copies = self.rlnc_send_ok(now_ms);
                let hybrid = self.caps.rlc
                    && rlnc_copies
                    && self.transport.fec_codec() == FecCodec::Hybrid
                    && !self.reorder_passthrough;

                for &missing_counter in &own_missing_counters {
                    if self
                        .retx
                        .recently_retransmitted(missing_counter, now_ms, min_gap_ms)
                    {
                        continue;
                    }
                    // A copy still on the line is about to answer this NACK.
                    if rlnc_glue::pending_copy_answers_nack(
                        self.copy_line.is_pending(missing_counter),
                        self.copy_line.is_retransmit_pending(missing_counter),
                        rlnc_copies && self.rlnc_tx.get(missing_counter).is_some(),
                    ) {
                        continue;
                    }
                    let Some((ct_len_raw, cls, oid, is_plaintext)) = self
                        .retx
                        .get_with_kind(missing_counter, now_ms)
                        .map(|(ct, cls, oid, is_pt)| (ct.len(), cls, oid, is_pt))
                    else {
                        // The send log can outlive retry history. It also
                        // excludes control frames and other shards' NACKs.
                        if hybrid {
                            if let Some(FlowClass::Default) = self.sent_log.get(missing_counter) {
                                DEFAULT_NO_HISTORY.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        continue;
                    };
                    // Default is normally proactive-only. A negotiated
                    // high-rate session can answer an authenticated gap
                    // while the original one-symbol source remains useful.
                    let timed_default = cls == FlowClass::Default && hybrid;
                    if timed_default {
                        if !self.rtt.has_headroom() || self.rtt.queue_standing() {
                            DEFAULT_PATH.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let in_window = self.rtt.srtt_ms().is_some_and(|rtt| {
                            self.retx.default_retry_timely(missing_counter, now_ms, rtt)
                                && !self.retx.recently_retransmitted(
                                    missing_counter,
                                    now_ms,
                                    rtt.max(1),
                                )
                        });
                        if !in_window {
                            DEFAULT_WINDOW.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    } else if !cls.params().arq {
                        continue;
                    }
                    if is_plaintext
                        && missing_counter < self.send_step_from
                        && (self.prev_send_cipher.is_none()
                            || missing_counter < self.prev_send_step_from)
                    {
                        continue;
                    }

                    // FEC off (#560): the resend is the object alone.
                    let extra_repair = if timed_default || self.transport.fec_off() {
                        0
                    } else if self.retx.was_retransmitted(missing_counter) {
                        RETX_REPAIR_REPEAT
                    } else {
                        RETX_REPAIR_FIRST
                    };
                    let wire_len = if is_plaintext {
                        ct_len_raw.saturating_add(16)
                    } else {
                        ct_len_raw
                    };
                    // Cut as first sent: the peer may hold part of it already.
                    let sym = self
                        .retx
                        .symbol_size(missing_counter)
                        .unwrap_or_else(|| self.transport.params_for(cls).symbol_size);
                    let source = u32::try_from(wire_len.div_ceil(usize::from(sym).max(1)))
                        .unwrap_or(u32::MAX);
                    let cost = source
                        .saturating_add(extra_repair)
                        .saturating_mul(RETX_COST_PER_SYMBOL);
                    let Some(left) = self.retx_budget.checked_sub(cost) else {
                        if timed_default {
                            DEFAULT_BUDGET.fetch_add(1, Ordering::Relaxed);
                        }
                        break;
                    };
                    let retry_len = if timed_default {
                        let Ok(len) = u16::try_from(wire_len) else {
                            continue;
                        };
                        if source != 1 || len > self.transport.params_for(cls).symbol_size {
                            continue;
                        }
                        if left < self.retx_reserved {
                            DEFAULT_BUDGET.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if !self.transport.can_slide_retry(len, now_ms) {
                            DEFAULT_CREDIT.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        Some(len)
                    } else {
                        None
                    };
                    let Some((ct, _, _)) = self.sealed_for_resend(missing_counter, now_ms) else {
                        continue;
                    };
                    // Commit both charges only after a successful seal.
                    if let Some(len) = retry_len {
                        if !self.transport.take_sliding_retry(len, now_ms) {
                            continue;
                        }
                        DEFAULT_SCHEDULED.fetch_add(1, Ordering::Relaxed);
                    } else {
                        self.retx_reserved = self.retx_reserved.saturating_sub(cost);
                    }
                    self.retx_budget = left;
                    self.retx.mark_retransmitted(missing_counter, now_ms);

                    // Count this retransmit for observability.
                    self.arq_retx_count = self.arq_retx_count.saturating_add(1);

                    // A one-symbol packet goes again now and its extra
                    // copies go on the copy line: framed right behind it, a
                    // burst that took the packet takes them too (#522).
                    let inline_repair = if source == 1 {
                        for due in
                            self.copy_line
                                .schedule(missing_counter, extra_repair, true, now_ms)
                        {
                            self.emit_copy(due, now_ms);
                        }
                        self.note_copies();
                        0
                    } else {
                        extra_repair
                    };
                    // Generate fresh repair symbols with the original object_id.
                    let repair_syms =
                        self.transport
                            .repair_object_at(&ct, cls, oid, inline_repair, sym);

                    // Frame and collect all repair datagrams, under the
                    // phase the packet was sealed with.
                    let wire_counter = self.sent_wire_counter(missing_counter);
                    for sym in &repair_syms {
                        let frame =
                            wire_glue::symbol_to_frame(self.conn_tag, sym, wire_counter, cls);
                        let dg_bytes = self.send_codec.frame(&frame);
                        let mut pkt = Vec::with_capacity(1 + dg_bytes.len());
                        pkt.push(self.data_type(now_ms) as u8);
                        pkt.extend_from_slice(&dg_bytes);
                        self.retx_scratch.push(yip_io::poll::EgressDatagram {
                            fate: oid,
                            dst: self.peer_addr,
                            bytes: pkt,
                            df_clear: self.egress_df_clear,
                        });
                    }
                }

                crate::wire_glue::defer_repeats(&mut self.retx_scratch, 0);
                if self.retx_scratch.is_empty() {
                    Outcome::None
                } else {
                    Outcome::Send(&self.retx_scratch)
                }
            }

            ControlFrame::RlcV1 => {
                // The announcement may overtake Capabilities. The transmit
                // path still requires a confirmed, matching hybrid offer.
                if self.fec_offer == FecCodec::Hybrid {
                    self.caps.rlc = true;
                }
                Outcome::None
            }

            ControlFrame::Shards(count) => {
                self.peer_shards = Some((count, now_ms));
                Outcome::None
            }

            ControlFrame::Capabilities {
                ratchet,
                seen,
                shards,
                codec,
            } => {
                if shards.is_some() {
                    self.caps.shards = shards;
                }
                // Latched for the epoch: a peer does not stop supporting RLNC
                // within one, and a `Capabilities` another shard passes on
                // (`take_opened_control`) does not say.
                if codec != FecCodec::Rs && self.caps.codec == FecCodec::Rs {
                    self.caps.codec = codec;
                    if self.fec_offer == codec {
                        // Receive immediately. The peer may get our reply
                        // before its acknowledgement reaches us.
                        self.rlnc_rx.mark_active(now_ms);
                    }
                }
                // Wait to replace ordinary copies until the peer explicitly
                // acknowledges this epoch's offer in a matching frame. The
                // ratchet alone can be inferred from a stepped packet.
                if seen && codec == self.caps.codec && self.rlnc_negotiated() {
                    self.transport.set_fec_codec(codec);
                }
                if self.ratchet_supported && ratchet {
                    // Say we heard theirs when the peer has not heard ours,
                    // and when this is the first we hear of it: the peer may
                    // have sent it in reply to ours, already marked seen, and
                    // then it only learns we have it from us.
                    self.caps_reply_due |= !seen || !self.caps.ratchets;
                    self.caps.ratchets = true;
                    self.caps.acked |= seen;
                    // Learned late, the keys jump straight to the clock's step.
                    self.step_keys(now_ms);
                }
                Outcome::None
            }

            ControlFrame::MtuProbe {
                probe_id,
                target_symbol_size,
                ..
            } => {
                let ack = ControlFrame::MtuProbeAck {
                    probe_id,
                    accepted_symbol_size: target_symbol_size,
                };
                let ack_bytes = ack.encode();
                let sealed = match self.session.seal(&ack_bytes) {
                    Ok(s) => s,
                    Err(_) => {
                        self.counters
                            .ingress_seal_errors
                            .fetch_add(1, Ordering::Relaxed);
                        return Outcome::None;
                    }
                };
                self.rtt.on_send(sealed.counter, now_ms);
                self.retx_scratch.clear();
                let mut pkt = Vec::with_capacity(1 + 8 + sealed.ciphertext.len());
                pkt.push(PacketType::Control as u8);
                pkt.extend_from_slice(&self.session.wire_counter(sealed.counter).to_be_bytes());
                pkt.extend_from_slice(&sealed.ciphertext);
                self.retx_scratch.push(yip_io::poll::EgressDatagram {
                    fate: 0,
                    dst: self.peer_addr,
                    bytes: pkt,
                    df_clear: self.egress_df_clear,
                });
                Outcome::Send(&self.retx_scratch)
            }

            ControlFrame::MtuProbeAck {
                probe_id,
                accepted_symbol_size,
            } => {
                if self.df_clear && self.df_raise.ids.contains(&Some(probe_id)) {
                    self.df_clear_recovered();
                    return Outcome::None;
                }
                if let Some(round) = self.bh.round.as_mut() {
                    if probe_id == round.large_id {
                        round.large_acked = true;
                        return Outcome::None;
                    }
                    if probe_id == round.floor_id {
                        round.floor_acked = true;
                        return Outcome::None;
                    }
                    if self.bh.earlier_large.contains(&Some(probe_id)) {
                        self.bh.late_large_ack = true;
                        return Outcome::None;
                    }
                }
                if self.symbol_pinned {
                    // We send no probes; an ack can only be stale or forged.
                } else if let Some(new_sym) = self.plpmtu.on_ack(probe_id, accepted_symbol_size) {
                    if new_sym > self.transport.symbol_size() {
                        self.transport.set_symbol_size(new_sym);
                    }
                    self.pmtu.on_probe_confirmed(plpmtu_wire_mtu(new_sym));
                    self.pmtu.update_confirmed_symbol_size(new_sym);
                }
                Outcome::None
            }
        }
    }

    /// Seal each of `frames` into a control datagram of its own, in
    /// `tick_scratch`, with DF set (they are the black-hole check's probes).
    /// False if any failed to seal (none is sent then).
    fn emit_controls(&mut self, frames: &[ControlFrame], now_ms: u64) -> bool {
        self.tick_scratch.truncate(frames.len());
        while self.tick_scratch.len() < frames.len() {
            self.tick_scratch.push(yip_io::poll::EgressDatagram {
                fate: 0,
                dst: self.peer_addr,
                bytes: Vec::new(),
                df_clear: false,
            });
        }
        for (i, frame) in frames.iter().enumerate() {
            let Ok(sealed) = self.session.seal(&frame.encode()) else {
                self.counters
                    .tick_seal_errors
                    .fetch_add(1, Ordering::Relaxed);
                self.tick_scratch.clear();
                return false;
            };
            self.rtt.on_send(sealed.counter, now_ms);
            let wire_counter = self.session.wire_counter(sealed.counter);
            let dg = &mut self.tick_scratch[i];
            dg.fate = 0;
            dg.dst = self.peer_addr;
            dg.df_clear = false;
            dg.bytes.clear();
            dg.bytes.push(PacketType::Control as u8);
            dg.bytes.extend_from_slice(&wire_counter.to_be_bytes());
            dg.bytes.extend_from_slice(&sealed.ciphertext);
        }
        true
    }

    /// Seal `frame` into a single control datagram, DF-clear as the
    /// session's other datagrams are.
    fn emit_control(
        &mut self,
        frame: &ControlFrame,
        now_ms: u64,
    ) -> Option<&[yip_io::poll::EgressDatagram]> {
        self.emit_control_df(frame, self.egress_df_clear, now_ms)
    }

    /// Seal `frame` into a single control datagram, sent with DF clear if
    /// `df_clear` (a probe: never).
    fn emit_control_df(
        &mut self,
        frame: &ControlFrame,
        df_clear: bool,
        now_ms: u64,
    ) -> Option<&[yip_io::poll::EgressDatagram]> {
        let sealed = match self.session.seal(&frame.encode()) {
            Ok(s) => s,
            Err(_) => {
                self.counters
                    .tick_seal_errors
                    .fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        self.rtt.on_send(sealed.counter, now_ms);
        if self.tick_scratch.is_empty() {
            self.tick_scratch.push(yip_io::poll::EgressDatagram {
                fate: 0,
                dst: self.peer_addr,
                bytes: Vec::new(),
                df_clear: false,
            });
        }
        self.tick_scratch.truncate(1);
        let wire_counter = self.session.wire_counter(sealed.counter);
        let dg = &mut self.tick_scratch[0];
        dg.dst = self.peer_addr;
        dg.df_clear = df_clear;
        dg.bytes.clear();
        dg.bytes.push(PacketType::Control as u8);
        dg.bytes.extend_from_slice(&wire_counter.to_be_bytes());
        dg.bytes.extend_from_slice(&sealed.ciphertext);
        Some(&self.tick_scratch)
    }

    /// A lost last packet leaves no gap until a higher counter arrives.
    /// Bring one report forward after a lossy Default burst, leaving room
    /// for another attempt if that report is lost too. Any intervening
    /// control advances the counter and disarms this early report.
    fn tail_feedback_due(&self, now_ms: u64) -> bool {
        // Use the session's existing jitter. The last packet must have
        // qualified for a coded window, so clean links keep their cadence.
        if !self.transport.default_sliding_source()
            || self.retx_budget.saturating_sub(self.retx_reserved) < RETX_COST_PER_SYMBOL
        {
            return false;
        }
        let Some(last) = self
            .session
            .send_counter()
            .checked_sub(self.session.stride())
        else {
            return false;
        };
        let Some(len) = self.sent_log.get_len(last) else {
            return false;
        };
        // The report, detector grace and NACK precede the full RTT
        // reserved for the retry itself. This spends no retry credit.
        self.transport.can_slide_retry(len, now_ms)
            && self.rtt.srtt_ms().is_some_and(|rtt| {
                let needed = rtt.saturating_mul(2).saturating_add(BASE_REORDER_GRACE_MS);
                self.retx.default_retry_in_window(
                    last,
                    now_ms,
                    self.feedback_interval_ms / 3,
                    needed,
                )
            })
    }

    /// Periodic tick: emit a feedback `Control` packet if enough time has elapsed,
    /// and drive the periodic diagnostic logs.
    ///
    /// Returns `Some(&[EgressDatagram])` — a borrow of the internal
    /// single-element tick scratch buffer, addressed to `peer_addr` — when a
    /// feedback packet was built (the caller must send it to the peer).
    /// Returns `None` if no feedback interval has elapsed.
    pub fn tick(&mut self, now_ms: u64) -> Option<&[yip_io::poll::EgressDatagram]> {
        // Before anything that may return early: an idle session's keys step
        // on the clock whatever it sends.
        self.step_keys(now_ms);
        self.refresh_egress_df_clear();
        // Also before: an interface too narrow for the data must not wait.
        self.check_local_mtu(now_ms);
        if self.tun_drained.len() > DRAINED_SCRATCH_CAP {
            self.tun_drained.truncate(DRAINED_SCRATCH_CAP);
            self.tun_drained.shrink_to_fit();
        }
        if self.tick_tun_drained.len() > DRAINED_SCRATCH_CAP {
            self.tick_tun_drained.truncate(DRAINED_SCRATCH_CAP);
            self.tick_tun_drained.shrink_to_fit();
        }
        if self.inner_scratch.capacity() > SCRATCH_BUFFER_MAX_CAP {
            self.inner_scratch.shrink_to(SCRATCH_BUFFER_MAX_CAP);
        }
        if self.control_scratch.capacity() > SCRATCH_BUFFER_MAX_CAP {
            self.control_scratch.shrink_to(SCRATCH_BUFFER_MAX_CAP);
        }
        if self.wire_payload_scratch.capacity() > SCRATCH_BUFFER_MAX_CAP {
            self.wire_payload_scratch.shrink_to(SCRATCH_BUFFER_MAX_CAP);
        }
        if self.syn_clamp_buf.capacity() > SCRATCH_BUFFER_MAX_CAP {
            self.syn_clamp_buf.shrink_to(SCRATCH_BUFFER_MAX_CAP);
        }

        // RLNC windows let go of what they kept once repairs stop (#570).
        self.rlnc_tx.sweep(now_ms);
        self.rlnc_rx.sweep(now_ms);
        self.retx.sweep_sliding_default(now_ms);
        if self.transport.rlnc_decoder().pending() != 0 {
            self.transport.rlnc_decoder_mut().expire(now_ms);
        }

        self.refresh_reorder_hold();
        self.tick_tun_drained_count = 0;
        warm_drained(&mut self.tick_tun_drained);
        let tick_drained = &mut self.tick_tun_drained;
        let tick_drained_count = &mut self.tick_tun_drained_count;
        self.reorder_buffer.poll_timeouts(now_ms, |pkt| {
            if *tick_drained_count < tick_drained.len() {
                tick_drained[*tick_drained_count].clear();
                tick_drained[*tick_drained_count].extend_from_slice(pkt);
            } else {
                tick_drained.push(pkt.to_vec());
            }
            *tick_drained_count += 1;
        });

        if now_ms.saturating_sub(self.last_sweep_ms) >= MAC_SWEEP_INTERVAL_MS {
            self.last_sweep_ms = now_ms;
            self.mac_table.sweep(now_ms);
        }

        // ── shard count ────────────────────────────────────────────────────────
        if self.shards_due(now_ms) {
            self.shards_sent_ms = Some(now_ms);
            let count = u8::try_from(self.shard.1).unwrap_or(u8::MAX);
            return self.emit_control(&ControlFrame::Shards(count), now_ms);
        }

        // ── capabilities ───────────────────────────────────────────────────────
        if self.capabilities_due(now_ms) {
            if !self.is_active(now_ms) {
                // Sent in place of the keepalive: the next one is a full
                // interval away. The peer takes either as a sign of life the
                // same way: an authenticated control packet.
                self.last_feedback_ms = now_ms;
                self.roll_early_keepalive(now_ms);
            }
            if self.capabilities_resend_due(now_ms) {
                self.caps_sends += 1;
                self.caps_sent_ms = Some(now_ms);
            }
            // If our peer's final acknowledgement went missing, repeating
            // a seen offer would never prompt another answer. On a retry
            // request a reply, while always acknowledging a pending reply.
            let request_ack = !self.caps_reply_due && self.codec_ack_pending();
            self.caps_reply_due = false;
            let caps = ControlFrame::Capabilities {
                ratchet: true,
                // A stepped packet alone carries neither codec nor shard
                // count. Ask for the actual offer before confirming it.
                seen: self.caps.ratchets
                    && !request_ack
                    && (self.fec_offer == FecCodec::Rs
                        || self.caps.codec != FecCodec::Rs
                        || self.caps.shards.is_some()),
                // The stride the counters really step by.
                shards: u8::try_from(self.session.stride()).ok(),
                codec: self.fec_offer,
            };
            return self.emit_control(&caps, now_ms);
        }

        if self.rlc_announcement_due(now_ms) {
            self.rlc_sends += 1;
            self.next_rlc_ms = now_ms.saturating_add(CODEC_RETRY_MS);
            return self.emit_control(&ControlFrame::RlcV1, now_ms);
        }

        // ── MTU black-hole check ───────────────────────────────────────────────
        if let Some(probes) = self.blackhole_check(now_ms) {
            if self.emit_controls(&probes, now_ms) {
                // In a DF-clear trial the floor probe alone goes with DF
                // clear; the other, the same size, keeps DF set.
                self.tick_scratch[1].df_clear = self.bh.df_clear_trial;
                return Some(&self.tick_scratch);
            }
        }

        // ── DF-clear raise timer ───────────────────────────────────────────────
        if let Some(probe) = self.df_clear_raise(now_ms) {
            // With DF set: it passes only if the path no longer needs DF clear.
            return self.emit_control_df(&probe, false, now_ms);
        }

        // ── gap-triggered loss feedback emission ───────────────────────────────
        if now_ms.saturating_sub(self.last_feedback_ms) >= self.gap_feedback_interval_ms
            && self.detector.has_expired_pending(now_ms)
            && self.emit_feedback_into_scratch(now_ms)
        {
            return Some(&self.tick_scratch);
        }

        // ── periodic feedback emission ─────────────────────────────────────────
        let since_feedback = now_ms.saturating_sub(self.last_feedback_ms);
        let quiet = !self.is_active(now_ms) && since_feedback < self.keepalive_gap();
        let periodic_due =
            since_feedback >= self.feedback_interval_ms || self.tail_feedback_due(now_ms);
        if !self.keepalive_wanted && (!periodic_due || quiet) {
            // Check if PLPMTUD has an in-band probe to emit between feedback ticks
            let (probing, probe) = if self.symbol_pinned {
                (None, None)
            } else {
                (
                    self.plpmtu.candidate_symbol_size(),
                    self.plpmtu.on_tick(now_ms),
                )
            };
            if let Some(failed) = probing.filter(|_| self.plpmtu.is_converged()) {
                self.plpmtu_tier_failed(failed);
            }
            // While the peer is sent to with DF clear the path is narrower
            // than the floor: no tier fits, so none is probed (the raise
            // timer checks the floor).
            if let Some((probe_id, symbol_size, pad_len)) = probe.filter(|_| !self.egress_df_clear)
            {
                let probe = ControlFrame::MtuProbe {
                    probe_id,
                    target_symbol_size: yip_transport::plpmtu::probe_len(symbol_size),
                    padding: vec![0u8; pad_len],
                };
                return self.emit_control_df(&probe, false, now_ms);
            }
            return None;
        }

        if self.emit_feedback_into_scratch(now_ms) {
            Some(&self.tick_scratch)
        } else {
            None
        }
    }

    /// How long a TCP gap is worth holding open for the peer to repair: the
    /// first repair round, plus two retries in case a NACK or repair is lost.
    /// Whether this session moved data within [`FEEDBACK_LINGER_MS`], or still
    /// has repairs outstanding. Idle sessions get no periodic feedback, and
    /// `PeerManager::tick` visits them less often.
    pub fn is_active(&self, now_ms: u64) -> bool {
        now_ms.saturating_sub(self.last_traffic_ms) < FEEDBACK_LINGER_MS
            || self.detector.has_outstanding()
    }

    /// Whether data (not control) moved under this epoch's keys, sent or
    /// received, on any shard. An epoch that carried none is not rekeyed.
    pub fn carried_data(&self) -> bool {
        self.session.carried_data()
    }

    /// Data went to the peer.
    fn note_sent(&mut self, now_ms: u64) {
        // After a pause as long as the wait itself the count starts afresh.
        let first = self
            .unanswered
            .filter(|&(_, newest)| now_ms.saturating_sub(newest) < UNANSWERED_REKEY_MS)
            .map_or(now_ms, |(first, _)| first);
        self.unanswered = Some((first, now_ms));
    }

    /// Whether the peer seems to have lost this session (it restarted, say):
    /// data has gone out for [`UNANSWERED_REKEY_MS`] and still does, and nothing
    /// of the peer's has come back. A peer that has the session answers data
    /// with feedback within a few round trips.
    pub(crate) fn unanswered(&self, now_ms: u64) -> bool {
        self.unanswered.is_some_and(|(first, newest)| {
            now_ms.saturating_sub(first) >= UNANSWERED_REKEY_MS
                && now_ms.saturating_sub(newest) < UNANSWERED_REKEY_MS
        })
    }

    /// Another handshake was asked for because of it: count afresh.
    pub(crate) fn unanswered_told(&mut self) {
        self.unanswered = None;
    }

    /// Record that data moved under this epoch's keys (see
    /// [`carried_data`](Self::carried_data)).
    pub(crate) fn note_data(&self) {
        self.session.note_data();
    }

    fn repair_hold_ms(&self) -> u64 {
        let floor = yip_transport::reorder::DEFAULT_REORDER_DEADLINE_MS;
        if self.too_long_to_repair() {
            return floor;
        }
        match (self.rtt.srtt_ms(), self.rtt.upper_ms()) {
            (Some(srtt), Some(upper)) => srtt
                .saturating_add(upper.max(NACK_RETRY_MIN_MS).saturating_mul(2))
                .saturating_add(REPAIR_HOLD_SLACK_MS)
                .saturating_add(self.detector.excess_grace_ms())
                .clamp(floor, MAX_REPAIR_HOLD_MS),
            _ => floor,
        }
    }

    fn too_long_to_repair(&self) -> bool {
        self.rtt.min_ms().is_some_and(|m| m > MAX_REPAIR_RTT_MS)
    }

    /// Hold gaps for a full repair only while something repairable is missing.
    /// Otherwise the hole was lost before the tunnel (or given up on), no repair
    /// is coming, and the inner TCP sender should hear about it promptly.
    fn refresh_reorder_hold(&mut self) {
        let hold = if self.detector.has_outstanding() || self.held_for_previous {
            self.repair_hold_ms()
        } else {
            yip_transport::reorder::DEFAULT_REORDER_DEADLINE_MS
        };
        self.reorder_buffer.set_deadline_ms(hold);
    }

    /// Advance the MTU black-hole check (RFC 8899 §4.3, #536); returns the
    /// probe pair to send, if a round starts now.
    ///
    /// Starts once loss reports have named [`BH_SUSPECT_LARGE`] large packets
    /// lost while the symbol size is above the floor, outside the hold-off.
    /// Each round sends a probe as large as the largest of those packets and
    /// one at the floor. [`BH_CONFIRM_ROUNDS`] rounds of the large one lost
    /// and the floor one acknowledged fall back to the floor. A large probe
    /// acknowledged ends the check: the path carries that size, and the
    /// losses were something else (congestion).
    fn blackhole_check(&mut self, now_ms: u64) -> Option<[ControlFrame; 2]> {
        // A pinned size (QUIC, #533) never moves, whatever is lost.
        if !self.bh_enabled || self.symbol_pinned {
            return None;
        }
        let floor = yip_transport::plpmtu::PLPMTU_LADDER[0];
        if let Some(round) = self.bh.round {
            let sent_ms = round.sent_ms;
            let wait = self.bh_round_wait();
            let large_acked = round.large_acked || self.bh.late_large_ack;
            if !large_acked && now_ms.saturating_sub(sent_ms) < wait {
                return None;
            }
            self.bh.round = None;
            if large_acked {
                // Congestion, not size. In a DF-clear trial the "large"
                // probe is the floor-size one with DF set: the path carries
                // the floor without fragmentation.
                self.blackhole_check_done(now_ms);
                return None;
            }
            if round.floor_acked {
                self.bh.confirmed += 1;
            } else {
                self.bh.silent += 1;
            }
            if self.bh.confirmed >= BH_CONFIRM_ROUNDS {
                if self.bh.df_clear_trial {
                    // Floor-size probes got through only with DF clear: a
                    // path narrower than the floor, which routers fragment
                    // for. Stay DF-clear.
                    self.df_clear_fallback(round.sym, now_ms);
                } else {
                    self.mtu_blackhole_fallback(round.sym, floor);
                }
                self.blackhole_check_done(now_ms);
                return None;
            }
            if self.bh.silent >= BH_MAX_SILENT_ROUNDS {
                if !self.bh.df_clear_trial && self.can_clear_df() {
                    // Nothing at the floor with DF set. Before giving up, try
                    // the floor with DF set and with DF clear side by side:
                    // an IPv4 path narrower than the floor still carries
                    // datagrams routers fragment (#538). Side by side, so
                    // that probes late or lost to congestion, which both
                    // suffer alike, prove nothing.
                    self.bh.df_clear_trial = true;
                    self.bh.confirmed = 0;
                    self.bh.silent = 0;
                    self.bh.late_large_ack = false;
                    self.bh.earlier_large =
                        [None; BH_CONFIRM_ROUNDS as usize + BH_MAX_SILENT_ROUNDS as usize];
                    return Some(self.blackhole_round(floor, now_ms));
                }
                // Nothing at all: the path is down, not narrow.
                self.blackhole_check_done(now_ms);
                return None;
            }
            return Some(self.blackhole_round(round.sym, now_ms));
        }
        if self.bh.suspect_large < BH_SUSPECT_LARGE || now_ms < self.bh.holdoff_until_ms {
            return None;
        }
        // The symbol a lost packet's object was cut to.
        let mut sym = self.bh.suspect_sym.min(self.transport.symbol_size());
        if sym <= floor {
            // At the floor, large losses are still checked on an IPv4 path
            // that could be narrower than the floor (both probes floor-size
            // then); otherwise there is nothing to fall back to.
            if !self.can_clear_df() {
                self.bh.suspect_large = 0;
                self.bh.suspect_sym = 0;
                return None;
            }
            sym = floor;
        }
        self.bh.confirmed = 0;
        self.bh.silent = 0;
        self.bh.df_clear_trial = false;
        self.bh.late_large_ack = false;
        self.bh.earlier_large = [None; BH_CONFIRM_ROUNDS as usize + BH_MAX_SILENT_ROUNDS as usize];
        Some(self.blackhole_round(sym, now_ms))
    }

    /// How long a check round, or a raise-timer probe, waits for its acks.
    fn bh_round_wait(&self) -> u64 {
        self.rtt
            .upper_ms()
            .unwrap_or(BH_ROUND_NO_RTT_MS)
            .saturating_add(BH_ROUND_EXTRA_MS)
            .clamp(BH_ROUND_MIN_MS, BH_ROUND_MAX_MS)
    }

    /// PLPMTUD gave up on tier `failed`. If the symbol size is at or above it,
    /// the data may not fit either: check the size the data really uses now,
    /// before a flow finds out by losing packets (#536). On a path narrower
    /// than the configured size from the start, this is how the fallback
    /// comes before any loss.
    fn plpmtu_tier_failed(&mut self, failed: u16) {
        if !self.bh_enabled {
            return;
        }
        let sym = self.transport.symbol_size();
        if failed > sym {
            return;
        }
        let largest = self.largest_object();
        self.bh.suspect_large = self.bh.suspect_large.max(BH_SUSPECT_LARGE);
        self.bh.suspect_sym = self.bh.suspect_sym.max(largest.min(sym));
    }

    /// Largest object the TUN can hand over: the device MTU (the configured
    /// symbol size less 48) plus the AEAD tag, plus the Ethernet header in L2
    /// mode; or a larger one actually sent. Scans the sent log: for rare
    /// events only.
    fn largest_object(&self) -> u16 {
        let tun_largest = self
            .configured_symbol_size
            .saturating_sub(if self.l2 { 18 } else { 32 });
        let sent_largest = self
            .sent_log
            .map
            .values()
            .map(|&(_, len)| len)
            .max()
            .unwrap_or(0);
        tun_largest.max(sent_largest)
    }

    /// Open a check round for symbol size `sym`: its probe pair.
    fn blackhole_round(&mut self, sym: u16, now_ms: u64) -> [ControlFrame; 2] {
        let floor = yip_transport::plpmtu::PLPMTU_LADDER[0];
        let large_id = self.next_bh_probe_id();
        let floor_id = self.next_bh_probe_id();
        let slot = usize::from(self.bh.confirmed + self.bh.silent) % self.bh.earlier_large.len();
        self.bh.earlier_large[slot] = Some(large_id);
        self.bh.round = Some(BlackholeRound {
            sym,
            large_id,
            floor_id,
            sent_ms: now_ms,
            large_acked: false,
            floor_acked: false,
        });
        let probe = |probe_id, size| ControlFrame::MtuProbe {
            probe_id,
            target_symbol_size: yip_transport::plpmtu::probe_len(size),
            padding: vec![0u8; yip_transport::plpmtu::probe_padding_len(size)],
        };
        [probe(large_id, sym), probe(floor_id, floor)]
    }

    /// End a check, and hold the next one off [`BH_HOLDOFF_MS`].
    fn blackhole_check_done(&mut self, now_ms: u64) {
        self.bh.holdoff_until_ms = now_ms.saturating_add(BH_HOLDOFF_MS);
        self.bh.suspect_large = 0;
        self.bh.suspect_sym = 0;
        self.bh.round = None;
        self.bh.late_large_ack = false;
        self.bh.df_clear_trial = false;
    }

    /// Whether a check that finds even floor-size probes lost may go on with
    /// DF clear: an IPv4 peer (IPv6 routers do not fragment) not already sent
    /// to that way.
    fn can_clear_df(&self) -> bool {
        !self.df_clear && self.peer_addr.ip().to_canonical().is_ipv4()
    }

    /// Start (`true`) or stop sending to the peer with DF clear.
    fn set_df_clear(&mut self, on: bool) {
        if on == self.df_clear {
            return;
        }
        if on {
            yip_io::local_mtu::hold_df_clear(self.peer_addr);
        } else {
            yip_io::local_mtu::release_df_clear(self.peer_addr);
        }
        self.df_clear = on;
        self.refresh_egress_df_clear();
    }

    /// Look again whether this session's datagrams go DF-clear: one atomic
    /// load unless the held set or the peer address changed.
    fn refresh_egress_df_clear(&mut self) {
        self.egress_df_clear = self.df_clear || self.df_clear_cache.is_held(self.peer_addr);
    }

    /// Whether datagrams to the peer go with DF clear now: for what others
    /// send it (padding, cover traffic), which must look like the data.
    pub fn egress_df_clear(&mut self) -> bool {
        self.refresh_egress_df_clear();
        self.egress_df_clear
    }

    /// A probe id of the black-hole check's: 0xF000 | shard (4 bits) |
    /// sequence (8 bits). Shards of one peer never reuse each other's ids, so
    /// an ack another shard's check is waiting for is not taken for this
    /// one's.
    fn next_bh_probe_id(&mut self) -> u16 {
        let shard_bits = u16::try_from(self.shard.0 % 16).unwrap_or(0) << 8;
        self.bh.next_id = (self.bh.next_id + 1) % 256;
        BH_PROBE_ID_BASE + shard_bits + self.bh.next_id
    }

    /// Advance the raise timer of a DF-clear fallback (RFC 8899 §5.1.1's
    /// `PMTU_RAISE_TIMER`); returns the probe to send now, if one is due.
    ///
    /// [`DF_CLEAR_RAISE_MS`] after the fallback, a floor-size probe goes with
    /// DF set. Acknowledged, the path carries the floor unfragmented again
    /// ([`Self::df_clear_recovered`]); an ack of any of the cycle's tries
    /// counts, late ones too. Not acknowledged within a round wait, it is
    /// tried again, [`DF_CLEAR_RAISE_TRIES`] times in all, and then the timer
    /// starts over with DF clear kept.
    fn df_clear_raise(&mut self, now_ms: u64) -> Option<ControlFrame> {
        if !self.df_clear || !self.bh_enabled {
            return None;
        }
        if let Some((_, sent_ms)) = self.df_raise.probe {
            if now_ms.saturating_sub(sent_ms) < self.bh_round_wait() {
                return None;
            }
            self.df_raise.probe = None;
            if self.df_raise.tries >= DF_CLEAR_RAISE_TRIES {
                // Still narrow: DF clear stays, for another full interval.
                self.df_raise.tries = 0;
                self.df_raise.in_cycle = false;
                self.df_raise.next_ms = now_ms.saturating_add(DF_CLEAR_RAISE_MS);
                return None;
            }
        } else if now_ms < self.df_raise.next_ms {
            return None;
        }
        let id = self.next_bh_probe_id();
        if !self.df_raise.in_cycle {
            self.df_raise.ids = [None; DF_CLEAR_RAISE_TRIES as usize];
            self.df_raise.in_cycle = true;
        }
        // The first free slot: a rekey takes back the try it resent, so
        // `tries` would point at the slot of the probe still out. All full
        // (a rekey after the last try): the oldest id makes room.
        let ids = &mut self.df_raise.ids;
        if let Some(free) = ids.iter_mut().find(|slot| slot.is_none()) {
            *free = Some(id);
        } else {
            ids.rotate_left(1);
            if let Some(last) = ids.last_mut() {
                *last = Some(id);
            }
        }
        self.df_raise.tries += 1;
        self.df_raise.probe = Some((id, now_ms));
        let floor = yip_transport::plpmtu::PLPMTU_LADDER[0];
        Some(ControlFrame::MtuProbe {
            probe_id: id,
            target_symbol_size: yip_transport::plpmtu::probe_len(floor),
            padding: vec![0u8; yip_transport::plpmtu::probe_padding_len(floor)],
        })
    }

    /// The raise timer's DF-set floor probe was acknowledged: the path no
    /// longer needs DF clear. Back to DF set, and PLPMTUD probes up from the
    /// floor again (it stopped probing while DF was clear). A symbol size a
    /// local interface cut below the floor stays.
    ///
    /// Counted once the peer leaves the held set. Another session (another
    /// shard's) that holds it keeps its datagrams DF-clear until its own
    /// raise timer finds the same; that one counts then.
    fn df_clear_recovered(&mut self) {
        self.df_raise = DfClearRaise::default();
        self.set_df_clear(false);
        if !self.symbol_pinned {
            let _ = self.plpmtu.reset_to_floor();
        }
        if !self.egress_df_clear {
            self.counters
                .mtu_df_clear_recoveries
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Floor-size probes passed only with DF clear: keep DF clear for this
    /// peer, use the floor symbol size, and say so once. The raise timer
    /// checks again in [`DF_CLEAR_RAISE_MS`].
    fn df_clear_fallback(&mut self, lost: u16, now_ms: u64) {
        self.set_df_clear(true);
        self.df_raise = DfClearRaise {
            next_ms: now_ms.saturating_add(DF_CLEAR_RAISE_MS),
            ..DfClearRaise::default()
        };
        let floor = yip_transport::plpmtu::PLPMTU_LADDER[0];
        let from = self.transport.symbol_size();
        let _ = self.plpmtu.on_blackhole();
        // Not below the floor (an interface narrower than it, which the
        // local check cut to): that stays.
        if from >= floor {
            self.transport.set_symbol_size(floor);
            self.pmtu.on_blackhole_detected();
            self.pmtu.update_confirmed_symbol_size(floor);
        }
        self.counters.mtu_df_clear.fetch_add(1, Ordering::Relaxed);
        let wire = |sym: u16| {
            yip_transport::plpmtu::probe_len(sym).saturating_add(
                u16::try_from(yip_transport::plpmtu::CONTROL_DATAGRAM_OVERHEAD).unwrap_or(0),
            )
        };
        self.blackhole_note = Some(BlackholeFallback {
            peer: self.peer_addr,
            from,
            to: floor.min(from),
            lost_len: wire(lost),
            passed_len: wire(floor),
            local_mtu: None,
            df_clear: true,
        });
    }

    /// Drop the symbol size to the PLPMTUD floor after a confirmed black hole,
    /// and restart probing upward from there. `lost` is the symbol size whose
    /// probes were lost, `passed` the one whose probes got through.
    fn mtu_blackhole_fallback(&mut self, lost: u16, passed: u16) {
        let from = self.transport.symbol_size();
        let confirmed = self.plpmtu.current_symbol_size();
        let floor = yip_transport::plpmtu::PLPMTU_LADDER[0];
        // A tier PLPMTUD confirmed below the size that was lost is kept (1320
        // after 1436 is lost, say): it went through, and the floor probes say
        // the path is up. If it has stopped fitting too, its losses start the
        // next check. Otherwise drop to the floor and probe up again. (A
        // confirmed tier is never below the floor; at the floor it is kept as
        // is, which is the floor.)
        let to = if confirmed < lost {
            confirmed
        } else {
            self.plpmtu.on_blackhole();
            floor
        };
        if from <= to {
            return;
        }
        self.transport.set_symbol_size(to);
        // At the floor this is the floor tier, as `on_blackhole_detected` sets.
        self.pmtu.on_probe_confirmed(plpmtu_wire_mtu(to));
        self.pmtu.update_confirmed_symbol_size(to);
        self.counters
            .mtu_blackhole_fallbacks
            .fetch_add(1, Ordering::Relaxed);
        let wire = |sym: u16| {
            yip_transport::plpmtu::probe_len(sym).saturating_add(
                u16::try_from(yip_transport::plpmtu::CONTROL_DATAGRAM_OVERHEAD).unwrap_or(0),
            )
        };
        self.blackhole_note = Some(BlackholeFallback {
            peer: self.peer_addr,
            from,
            to,
            lost_len: wire(lost),
            passed_len: wire(passed),
            local_mtu: None,
            df_clear: false,
        });
    }

    /// React to what the local host says about size (#538): when a datagram
    /// to the peer was refused as too large (`EMSGSIZE`), or the peer address
    /// is new, read the MTU of the interface toward the peer and cut the
    /// symbol size to fit it at once. Without fragmentation a larger datagram
    /// cannot leave this host at all, so this needs no probing and cannot be
    /// forged (RFC 8899 §4.4). Refusals are looked at once a second at most.
    fn check_local_mtu(&mut self, now_ms: u64) {
        if !self.local_mtu_enabled || self.symbol_pinned {
            return;
        }
        let (dst, extra) = self.local_mtu_via.unwrap_or((self.peer_addr, 0));
        let seq = yip_io::local_mtu::too_big_seq();
        if seq != self.too_big_seen {
            self.too_big_seen = seq;
            let mine = yip_io::local_mtu::too_big_seq_toward(dst);
            if mine != self.too_big_peer_seen {
                self.too_big_peer_seen = mine;
                self.local_mtu_pending = true;
            }
        }
        let new_addr = self.local_mtu_for != Some(dst);
        let due = self.local_mtu_pending
            && now_ms.saturating_sub(self.local_mtu_read_ms) >= LOCAL_MTU_MIN_INTERVAL_MS;
        if !(new_addr || due) || dst.ip().is_unspecified() {
            return;
        }
        self.local_mtu_for = Some(dst);
        self.local_mtu_read_ms = now_ms;
        self.local_mtu_pending = false;
        if let Ok(mtu) = (self.local_mtu_lookup)(dst) {
            self.fit_local_mtu(mtu, dst, extra);
        }
    }

    /// Cut the symbol size so a data datagram, with `extra` wrap bytes, fits
    /// an interface MTU of `mtu` toward `dst`. Below the PLPMTUD floor too:
    /// the local interface is a hard limit, and the receiver takes any symbol
    /// size (#535). True if cut.
    fn fit_local_mtu(&mut self, mtu: u32, dst: SocketAddr, extra: u32) -> bool {
        let ip_header: u32 = if dst.ip().to_canonical().is_ipv4() {
            28
        } else {
            48
        };
        let overhead = ip_header
            + extra
            + u32::try_from(yip_transport::plpmtu::DATA_DATAGRAM_OVERHEAD).unwrap_or(36);
        let fit = u16::try_from(mtu.saturating_sub(overhead))
            .unwrap_or(u16::MAX)
            .max(LOCAL_MTU_MIN_SYMBOL);
        let from = self.transport.symbol_size();
        // Nothing to do while no datagram can be larger than the interface
        // takes: a 1448-byte symbol size on a 1500-byte IPv4 link carries
        // 1416-byte objects at most, which fit.
        let largest = from.min(self.largest_object());
        if largest <= fit {
            return false;
        }
        self.transport.set_symbol_size(fit);
        // At or below the floor this is the floor tier.
        self.pmtu.on_probe_confirmed(plpmtu_wire_mtu(fit));
        self.pmtu.update_confirmed_symbol_size(fit);
        self.counters.mtu_local_fits.fetch_add(1, Ordering::Relaxed);
        let wire = |sym: u16| u16::try_from(u32::from(sym) + overhead).unwrap_or(u16::MAX);
        self.blackhole_note = Some(BlackholeFallback {
            peer: dst,
            from,
            to: fit,
            lost_len: wire(largest),
            passed_len: wire(fit),
            local_mtu: Some(mtu),
            df_clear: false,
        });
        true
    }

    /// Watch the local interface MTU (the default) or not (QUIC, where quinn
    /// sizes datagrams). `via` is where datagrams really go and the bytes the
    /// wrap adds, when that is not the peer itself (a relay server and its
    /// header); a change has the MTU read again.
    pub fn set_local_mtu_check(&mut self, on: bool, via: Option<(SocketAddr, u32)>) {
        self.local_mtu_enabled = on;
        if via != self.local_mtu_via {
            self.local_mtu_via = via;
            self.local_mtu_for = None;
        }
    }

    /// Turn the MTU black-hole check on (the raw UDP path, the default) or
    /// off (QUIC, relay). Turning it off drops a check in progress.
    pub fn set_blackhole_check(&mut self, on: bool) {
        if self.bh_enabled && !on {
            self.bh.round = None;
            self.bh.suspect_large = 0;
            self.bh.suspect_sym = 0;
        }
        self.bh_enabled = on;
    }

    /// Whether the black-hole and local MTU checks are on, and where the
    /// local one looks.
    #[cfg(test)]
    pub(crate) fn mtu_checks(&self) -> (bool, bool, Option<(SocketAddr, u32)>) {
        (self.bh_enabled, self.local_mtu_enabled, self.local_mtu_via)
    }

    /// Stand in a fallback for the caller to report.
    #[cfg(test)]
    pub(crate) fn set_blackhole_note(&mut self, note: BlackholeFallback) {
        self.blackhole_note = Some(note);
    }

    /// The last MTU fallback not yet reported, for the caller to log (this
    /// module does not print).
    pub fn take_blackhole_note(&mut self) -> Option<BlackholeFallback> {
        self.blackhole_note.take()
    }

    /// Whether `counter` belongs to this shard's send sequence.
    fn is_own_counter(&self, counter: u64) -> bool {
        let stride = self.session.stride().max(1);
        counter % stride == self.session.send_counter() % stride
    }

    /// Take a round-trip sample, then retune the NACK retry timer, the loss
    /// detector's reordering grace and whether to protect bulk traffic ahead
    /// of loss. Returns the measured sample in milliseconds if one was taken.
    fn on_feedback_rtt(&mut self, high_counter: u64, now_ms: u64) -> Option<u64> {
        let sample = self.rtt.on_feedback(high_counter, now_ms);
        self.apply_rtt_tuning();
        sample
    }

    /// Apply current `self.rtt` estimates to the loss detector and FEC
    /// controller (shared by own feedback and cross-shard `PathHint`s, #625).
    fn apply_rtt_tuning(&mut self) {
        self.refresh_nack_interval();
        // Tells a reordered packet from a repair, so the detector can widen
        // its grace instead of NACKing packets that were only overtaken.
        self.detector
            .set_round_trip(self.rtt.min_ms(), self.rtt.srtt_ms());
        self.refresh_bulk_protection();
    }

    fn refresh_nack_interval(&mut self) {
        if let Some(upper) = self.rtt.upper_ms() {
            self.detector.set_retry_ms(upper.max(NACK_RETRY_MIN_MS));
        }
    }

    fn refresh_bulk_protection(&mut self) {
        let long_path = self.rtt.min_ms().is_some_and(|m| m >= PROACTIVE_MIN_RTT_MS);
        self.transport
            .set_proactive(long_path && self.rtt.has_headroom());
        let too_long = self.too_long_to_repair();
        self.transport.set_too_long_to_repair(too_long);
        let queued = self.rtt.queue_standing();
        self.transport.set_queue_standing(queued);
        if !queued {
            self.queued_bare_lost = 0;
        }
    }

    /// Construct and seal a `ControlFrame::Feedback` packet into `tick_scratch`.
    fn emit_feedback_into_scratch(&mut self, now_ms: u64) -> bool {
        self.keepalive_wanted = false;
        self.last_feedback_ms = now_ms;
        self.roll_early_keepalive(now_ms);
        // Re-roll the interval for the NEXT emission (3a's stored-jittered-interval
        // pattern, e.g. `retry_ms`): ±25% when obf is on, held exactly at the
        // constant when off — this only reshuffles WHEN the report is emitted,
        // never a data packet, and the bound (23-37 ms) keeps ARQ feedback timely.
        self.feedback_interval_ms = if self.obf_on {
            crate::peer_manager::jitter_ms(FEEDBACK_INTERVAL_MS)
        } else {
            FEEDBACK_INTERVAL_MS
        };
        // An idle session's feedback is its keepalive: re-roll the next one's
        // interval (see `MIN_IDLE_KEEPALIVE_MS`).
        if self.obf_on && !self.is_active(now_ms) {
            self.keepalive_interval_ms = random_in(MIN_IDLE_KEEPALIVE_MS, IDLE_KEEPALIVE_MS);
        }

        self.gap_feedback_interval_ms = MIN_BACKLOG_FEEDBACK_INTERVAL_MS;
        let mut built = 0;
        while built < MAX_REPORTS_PER_EMISSION {
            // Build the report from the current detector state.
            let report = self.detector.report(now_ms);
            // Loss reported: the peer's copies, and so its RLNC repairs,
            // follow. Keep what arrives for them to be taken out of (#570).
            if rlnc_glue::report_wakes_ring(report.missing.len(), self.rlnc_negotiated()) {
                self.rlnc_rx.mark_active(now_ms);
            }
            let full = report.missing.len() >= MAX_NACK;
            let report_bytes = ControlFrame::Feedback(report).encode();

            // Seal the report. The counter comes from the unified session sequence;
            // the peer's detector will call on_seen for it.
            let sealed = match self.session.seal(&report_bytes) {
                Ok(s) => s,
                Err(_) => {
                    self.counters
                        .tick_seal_errors
                        .fetch_add(1, Ordering::Relaxed);
                    break;
                }
            };

            self.rtt.on_send(sealed.counter, now_ms);
            self.sent_log.mark_bare(sealed.counter);

            // Build:  [type:1][counter:8be][ciphertext] into a reused tick-scratch
            // entry (allocated once, then just cleared/refilled).
            if self.tick_scratch.len() <= built {
                self.tick_scratch.push(yip_io::poll::EgressDatagram {
                    fate: 0,
                    dst: self.peer_addr,
                    bytes: Vec::new(),
                    df_clear: false,
                });
            }
            let wire_counter = self.session.wire_counter(sealed.counter);
            let dg = &mut self.tick_scratch[built];
            dg.dst = self.peer_addr;
            dg.df_clear = self.egress_df_clear;
            dg.bytes.clear();
            dg.bytes.push(PacketType::Control as u8);
            dg.bytes.extend_from_slice(&wire_counter.to_be_bytes());
            dg.bytes.extend_from_slice(&sealed.ciphertext);
            built += 1;

            if !full {
                self.gap_feedback_interval_ms = MIN_GAP_FEEDBACK_INTERVAL_MS;
                break;
            }
        }
        self.tick_scratch.truncate(built);
        built > 0
    }

    /// Drain any pending packets (e.g. flushed due to expired reorder deadlines).
    pub fn drain_tun(&mut self, out: &mut Vec<Vec<u8>>) {
        for pkt in &self.tick_tun_drained[..self.tick_tun_drained_count] {
            out.push(pkt.clone());
        }
        self.tick_tun_drained_count = 0;
    }
}

/// How a received packet opened.
enum Opened {
    /// Under the session's own keys.
    Current,
    /// Under the key of a receive step the session has not reached: see
    /// [`open_at_step`].
    Stepped(u64),
    /// The AEAD rejected it under every key tried.
    Failed,
    /// Not opened for another reason (a replay).
    No,
}

/// Open a packet under receive step `step`, ahead of `session`'s, with the
/// key derived for it alone and erased after; replay is checked and recorded
/// on the plain `counter`. The session's keys do not move.
fn open_at_step(
    session: &mut yip_crypto::Session,
    cache: &mut FallbackCipher,
    step: u64,
    counter: u64,
    phase: bool,
    ciphertext: &[u8],
    out: &mut Vec<u8>,
) -> Opened {
    if !session.check_replay(counter) {
        return Opened::No;
    }
    if !open_under_step(session, cache, step, counter, phase, ciphertext, out) {
        return Opened::Failed;
    }
    commit_stepped(session, step, counter, out)
}

/// The receive cipher of one step ahead of the session's, derived for the
/// fallback and kept while the clock stays in that step, so that a run of
/// packets the fallback tries (spoofed ones among them) costs one derivation
/// rather than one each. Cleared, and so erased, once the session's receive
/// step moves.
type FallbackCipher = Option<(u64, ChaCha20Poly1305Cipher)>;

/// The AEAD half of [`open_at_step`]: open into `out` under the key of
/// receive step `step`, without recording the counter. The key comes from
/// `cache` when it holds that step's, else is derived into it.
fn open_under_step(
    session: &yip_crypto::Session,
    cache: &mut FallbackCipher,
    step: u64,
    counter: u64,
    phase: bool,
    ciphertext: &[u8],
    out: &mut Vec<u8>,
) -> bool {
    let cipher = match cache {
        Some((cached, cipher)) if *cached == step => cipher,
        _ => {
            let mut key = Zeroizing::new(*session.recv_key());
            for _ in session.recv_step()..step {
                let mut next = rekey_transport_key(&key);
                key.copy_from_slice(&next);
                next.zeroize();
            }
            &cache.insert((step, ChaCha20Poly1305Cipher::new(*key))).1
        }
    };
    let wire_counter = if phase { counter | PHASE_BIT } else { counter };
    out.clear();
    out.extend_from_slice(ciphertext);
    match cipher.open_in_place(wire_counter, out, ciphertext.len()) {
        Ok(len) => {
            out.truncate(len);
            true
        }
        Err(_) => {
            out.clear();
            false
        }
    }
}

/// The replay half of [`open_at_step`]: record `counter` for a packet opened
/// into `out` under receive step `step`. It may fail even though the check
/// before the AEAD passed: another shard sharing the window may have recorded
/// it since the check, and then this copy is dropped, as the normal open path
/// drops it.
fn commit_stepped(
    session: &mut yip_crypto::Session,
    step: u64,
    counter: u64,
    out: &mut Vec<u8>,
) -> Opened {
    if session.try_commit_replay(counter) {
        Opened::Stepped(step)
    } else {
        out.clear();
        Opened::No
    }
}

// ── conn_tag derivation ───────────────────────────────────────────────────────

/// Derive the per-session `conn_tag` from the first 8 bytes of
/// `auth_key || hp_key`.  Both peers compute the same keys from the Noise
/// channel binding, so they end up with the same tag.
pub fn conn_tag_from_keys(auth_key: &[u8; 16], _hp_key: &[u8; 16]) -> u64 {
    u64::from_be_bytes([
        auth_key[0],
        auth_key[1],
        auth_key[2],
        auth_key[3],
        auth_key[4],
        auth_key[5],
        auth_key[6],
        auth_key[7],
    ])
}

/// Compute `numerator / denominator` as an `f32` loss fraction ∈ [0.0, 1.0].
///
/// Both operands are narrowed to `u16` (saturating) so that `f32::from`
/// can accept them without any numeric `as` cast.  For the small counts
/// that arise from the bounded sent-log (capacity 4096) and MAX_NACK (64),
/// u16 is always large enough.
#[inline]
fn fraction_f32(numerator: u32, denominator: u32) -> f32 {
    if denominator == 0 {
        return 0.0_f32;
    }
    let n = f32::from(u16::try_from(numerator).unwrap_or(u16::MAX));
    let d = f32::from(u16::try_from(denominator).unwrap_or(u16::MAX));
    (n / d).clamp(0.0_f32, 1.0_f32)
}

impl Drop for DataPlane {
    fn drop(&mut self) {
        self.set_df_clear(false);
        // The session, its ciphers and the control codec wipe their own, and
        // the worker pool stops its threads. Taking the pool out here would
        // leave a slot's worth of old stack bytes in its place.
        self.raw_send_key.zeroize();
        self.raw_recv_key.zeroize();
        self.auth_key.zeroize();
        self.hp_key.zeroize();
    }
}

#[inline]
fn source_mac_from_ethernet_frame(inner: &[u8]) -> Option<[u8; 6]> {
    if inner.len() < ETHERNET_HEADER_LEN {
        return None;
    }
    let mut src = [0u8; 6];
    src.copy_from_slice(&inner[ETHERNET_SOURCE_MAC_OFFSET..ETHERNET_SOURCE_MAC_OFFSET + 6]);
    Some(src)
}

// ── Dispatch impl ─────────────────────────────────────────────────────────────

impl yip_io::poll::Dispatch for DataPlane {
    /// `src` is ignored: this `DataPlane` has exactly one peer (`peer_addr`,
    /// fixed at construction), so it behaves exactly as it did when the
    /// socket was `connect`-ed. The Task 5 `PeerManager` is what will
    /// actually route ingress by `src`.
    fn on_udp(
        &mut self,
        _src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
        out: &mut Vec<yip_io::poll::EgressDatagram>,
    ) -> yip_io::poll::DispatchOut<'_> {
        match self.on_udp_datagram(dg, now_ms) {
            Outcome::None => yip_io::poll::DispatchOut::None,
            Outcome::TunWrite(buf) => yip_io::poll::DispatchOut::Tun(buf),
            Outcome::Send(pkts) => {
                out.extend(pkts.iter().cloned());
                yip_io::poll::DispatchOut::Udp(&[])
            }
            Outcome::TunWriteThenSend(buf, pkts) => {
                out.extend(pkts.iter().cloned());
                yip_io::poll::DispatchOut::Both(buf, &[])
            }
            Outcome::TunWriteBatch(batch) => yip_io::poll::DispatchOut::TunBatch(batch),
            Outcome::TunWriteBatchThenSend(batch, pkts) => {
                out.extend(pkts.iter().cloned());
                yip_io::poll::DispatchOut::TunBatchThenUdp(batch, &[])
            }
        }
    }

    fn on_tun(&mut self, inner: &[u8], now_ms: u64, out: &mut Vec<yip_io::poll::EgressDatagram>) {
        self.on_tun_into(inner, now_ms, out);
    }

    fn finish_tun(&mut self, now_ms: u64, out: &mut Vec<yip_io::poll::EgressDatagram>) {
        self.finish_tun(now_ms, out);
    }

    fn tick(&mut self, now_ms: u64, out: &mut Vec<yip_io::poll::EgressDatagram>) {
        if let Some(pkts) = self.tick(now_ms) {
            out.extend(pkts.iter().cloned());
        }
    }

    fn drain_tun(&mut self, out: &mut Vec<Vec<u8>>) {
        self.drain_tun(out);
    }

    fn recycle(&mut self, batch: &mut Vec<yip_io::poll::EgressDatagram>) {
        self.recycle(batch);
    }
}

/// Build two [`DataPlane`]s whose sessions can talk to each other, by
/// running a full in-process Noise-IK handshake.
#[cfg_attr(not(test), expect(dead_code, reason = "integration test helper"))]
#[expect(clippy::unwrap_used, reason = "integration test helper")]
pub fn test_dataplane_pair(mode: crate::mode::TunnelMode, obf_on: bool) -> (DataPlane, DataPlane) {
    let resp_kp = yip_crypto::generate_keypair();
    let init_kp = yip_crypto::generate_keypair();

    // Run the handshake in-process (no sockets needed).
    let mut ini = yip_crypto::Handshake::initiator(&init_kp.private, &resp_kp.public).unwrap();
    let mut res = yip_crypto::Handshake::responder(&resp_kp.private).unwrap();

    let m1 = ini.write_message(&[]).unwrap();
    let _ = res.read_message(&m1).unwrap();
    let m2 = res.write_message(&[]).unwrap();
    let _ = ini.read_message(&m2).unwrap();

    assert!(ini.is_finished() && res.is_finished());

    // Both channel bindings are identical (verified in yip-crypto tests).
    let cb_i = ini.channel_binding();
    let cb_r = res.channel_binding();
    assert_eq!(cb_i, cb_r);

    let (auth_key, hp_key) = crate::wire_glue::derive_wire_keys(&cb_i);
    let (ini_send_k, ini_recv_k) = ini.raw_split_keys();
    let (res_send_k, res_recv_k) = res.raw_split_keys();

    let (init_ctrl, resp_ctrl) = crate::control_codec::derive_control_keys(&auth_key);

    // Build Established structs directly (mirrors what handshake.rs does).
    let est_i = crate::handshake::Established {
        session: ini.into_session().unwrap(),
        auth_key,
        hp_key,
        raw_send_key: ini_send_k,
        raw_recv_key: ini_recv_k,
        ctrl_codec: crate::control_codec::ControlCodec::new(init_ctrl, resp_ctrl),
        ctrl_send_nonce: 0,
        ctrl_replay: yip_crypto::ReplayWindow::new(),
    };
    let est_r = crate::handshake::Established {
        session: res.into_session().unwrap(),
        auth_key,
        hp_key,
        raw_send_key: res_send_k,
        raw_recv_key: res_recv_k,
        ctrl_codec: crate::control_codec::ControlCodec::new(resp_ctrl, init_ctrl),
        ctrl_send_nonce: 0,
        ctrl_replay: yip_crypto::ReplayWindow::new(),
    };

    // Both peers derive the same conn_tag from the same keys.
    let conn_tag = conn_tag_from_keys(&auth_key, &hp_key);

    let mut pair = (
        DataPlane::new(
            est_i,
            conn_tag,
            mode,
            "203.0.113.2:51820".parse().unwrap(),
            obf_on,
            1200,
        ),
        DataPlane::new(
            est_r,
            conn_tag,
            mode,
            "203.0.113.1:51820".parse().unwrap(),
            obf_on,
            1200,
        ),
    );
    // Not the host's interfaces: tests do not depend on where they run.
    pair.0.local_mtu_lookup = no_local_mtu;
    pair.1.local_mtu_lookup = no_local_mtu;
    pair
}

/// The local MTU lookup of [`test_dataplane_pair`]: none known.
#[cfg_attr(not(test), expect(dead_code, reason = "integration test helper"))]
pub fn no_local_mtu(_: SocketAddr) -> std::io::Result<u32> {
    Err(std::io::Error::other("no local MTU in tests"))
}

// ── tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
#[path = "rlnc_dataplane_tests.rs"]
mod rlnc_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mode::TunnelMode;
    use yip_crypto::{generate_keypair, Handshake};

    use crate::wire_glue::derive_wire_keys;

    /// `a`'s configured peer address (i.e. `b`'s endpoint) in [`dataplane_pair`].
    const TEST_ADDR_B: &str = "203.0.113.2:51820";
    /// `b`'s configured peer address (i.e. `a`'s endpoint) in [`dataplane_pair`].
    const TEST_ADDR_A: &str = "203.0.113.1:51820";

    /// Build two [`DataPlane`]s whose sessions can talk to each other, by
    /// running a full in-process Noise-IK handshake. `a`'s `peer_addr` is
    /// [`TEST_ADDR_B`] and `b`'s is [`TEST_ADDR_A`] — distinct, so tests can
    /// assert that each stamps the *other*'s address as `dst`.
    ///
    /// `obf_on` is threaded straight into `DataPlane::new` for both peers —
    /// most tests want `false` (the byte-identical, obf-off invariant); the
    /// feedback-jitter tests (3b Task 5) pass `true`.
    fn dataplane_pair(mode: TunnelMode, obf_on: bool) -> (DataPlane, DataPlane) {
        test_dataplane_pair(mode, obf_on)
    }

    /// #522: the adaptive status reports this session's transport: its planned
    /// symbol counters, the Bulk raw loss in percent, and the proactive switch.
    #[test]
    fn fec_adaptive_status_reports_the_transport() {
        let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.transport.set_fec_repair_ratio(0.5);
        for i in 0..4u8 {
            let _ = a.on_tun_packet(&[i; 1400], u64::from(i));
        }
        let s = a.fec_adaptive_status();
        assert!(s.source_symbols_tx > 0);
        assert!(s.repair_symbols_tx > 0);
        assert_eq!(s.source_symbols_tx, a.transport.source_symbols_planned());
        assert_eq!(s.repair_symbols_tx, a.transport.repair_symbols_planned());
        // The fresh 1% raw-loss prior, as a percentage.
        assert!(
            (s.bulk_raw_loss_pct - 1.0).abs() < 1e-4,
            "{}",
            s.bulk_raw_loss_pct
        );
        assert!(!s.bulk_proactive);
        a.transport.set_proactive(true);
        assert!(a.fec_adaptive_status().bulk_proactive);
    }

    /// The round trips of a relay say nothing about the direct path after it.
    #[test]
    fn round_trips_carry_over_only_on_the_same_path() {
        let (mut old, mut same) = dataplane_pair(TunnelMode::L3Tun, false);
        let (mut other, _) = dataplane_pair(TunnelMode::L3Tun, false);
        old.rtt.on_send(1, 0);
        old.rtt.on_feedback(1, 40);
        same.peer_addr = old.peer_addr;
        other.peer_addr = "198.51.100.9:9".parse().unwrap();
        same.adopt_path_state(&mut old);
        assert_eq!(same.rtt.min_ms(), Some(40));
        other.adopt_path_state(&mut old);
        assert_eq!(other.rtt.min_ms(), None);
    }

    #[test]
    fn rekey_uses_the_learned_nack_interval_only_on_the_same_path() {
        for (rtt, interval) in [(5, 20), (40, 120)] {
            let (mut old, mut same) = dataplane_pair(TunnelMode::L3Tun, false);
            let (mut other, _) = dataplane_pair(TunnelMode::L3Tun, false);
            old.rtt.on_send(1, 0);
            old.on_feedback_rtt(1, rtt);
            same.peer_addr = old.peer_addr;
            other.peer_addr = "198.51.100.9:9".parse().unwrap();
            for (dp, gap) in [(&mut same, interval), (&mut other, 100)] {
                dp.adopt_path_state(&mut old);
                for counter in [0, 2] {
                    dp.detector.on_control(counter, 100);
                }
                assert_eq!(dp.detector.report(105).missing, [1]);
                assert_eq!(dp.detector.report(115).missing, [1]);
                assert!(!dp.detector.has_expired_pending(104 + gap));
                assert_eq!(dp.detector.report(105 + gap).missing, [1]);
            }
        }
    }

    fn establish_long_queued_path(a: &mut DataPlane) {
        a.rtt.on_send(1, 0);
        a.on_feedback_rtt(1, 200);
        a.rtt.on_send(2, 201);
        a.on_feedback_rtt(2, 461);
        assert!(a.rtt.queue_standing());
        assert!(a.too_long_to_repair());
        // The newest sample detects the queue before the smoothed RTT
        // turns off proactive copies.
        assert!(a.transport.bulk_proactive());
    }

    fn assert_sliding_retry(a: &mut DataPlane, expected: bool) {
        a.transport.set_fec_codec(FecCodec::Hybrid);
        a.transport.set_sliding_default(true);
        for _ in 0..64 {
            a.transport.plan_encode_with_class(500, FlowClass::Default);
        }
        assert_eq!(a.transport.fast_sliding_default(), expected);
        assert_eq!(a.transport.can_slide_retry(500, 1), expected);
    }

    #[test]
    fn hybrid_rekey_keeps_only_recent_same_path_loss() {
        for case in ["same", "new", "roam", "stale", "pending", "queued"] {
            let (mut old, mut next) = dataplane_pair(TunnelMode::L3Tun, false);
            old.transport.set_fec_codec(FecCodec::Hybrid);
            old.transport.set_sliding_default(true);
            next.peer_addr = old.peer_addr;
            let changed = "198.51.100.9:9".parse().unwrap();
            if case == "new" {
                next.peer_addr = changed;
            }
            let class = FlowClass::Default;
            if case != "pending" && case != "queued" {
                old.transport.observe_loss_at(class, 0.125, 100);
            }
            // Leave both a partial repair and whole retries on the old path.
            old.transport
                .restore_packet_protection(Default::default(), 100);
            for _ in 0..63 {
                old.transport.plan_encode_with_class(500, class);
            }
            assert!(old.transport.can_slide_retry(500, 100));
            next.adopt_path_state(&mut old);
            assert!(!old.transport.can_slide_retry(1, 100));
            if case == "roam" {
                next.set_peer_addr(changed);
            }
            // The fresh epoch has yet to negotiate. Ordinary sends while
            // waiting for the peer must leave the estimate intact.
            if case == "pending" || case == "queued" {
                next.transport.set_queue_standing(case == "queued");
                next.transport.observe_loss_at(class, 0.125, 110);
                next.transport.set_queue_standing(false);
            }
            next.transport.set_sliding_default(false);
            assert!(!next.transport.default_sliding_source());
            next.transport.set_fec_codec(FecCodec::Hybrid);
            next.transport.set_sliding_default(true);
            assert!(!next.transport.can_slide_retry(1, 120));
            let now = if case == "stale" { 1_100 } else { 120 };
            for _ in 0..50 {
                next.transport
                    .restore_packet_protection(Default::default(), now);
                next.transport.plan_encode_with_class(500, class);
                assert!(!next.transport.fast_sliding_default());
            }
            let expected = case == "same" || case == "pending";
            for i in 1..=16 {
                next.transport.plan_encode_with_class(500, class);
                assert!(next.transport.fast_sliding_default());
                assert_eq!(next.transport.default_sliding_source(), expected, "{case}");
                assert_eq!(
                    next.transport.take_deferred_copies(),
                    u32::from(expected && i % 4 == 0),
                    "{case} packet {i}"
                );
            }
        }
    }

    #[test]
    fn hybrid_queue_state_follows_the_path_across_rekey_and_roam() {
        let (mut old, mut same) = dataplane_pair(TunnelMode::L3Tun, false);
        let (mut other, _) = dataplane_pair(TunnelMode::L3Tun, false);
        establish_long_queued_path(&mut old);
        same.peer_addr = old.peer_addr;
        other.peer_addr = "198.51.100.9:9".parse().unwrap();
        same.adopt_path_state(&mut old);
        assert_sliding_retry(&mut same, false);
        other.adopt_path_state(&mut old);
        same.set_peer_addr(other.peer_addr);
        for dp in [&mut same, &mut other] {
            assert_sliding_retry(dp, true);
            assert!(!dp.transport.bulk_proactive());
            // Heavy loss alone cannot force copies on an unmeasured path.
            dp.transport
                .observe_unprotected(FlowClass::Bulk, 100, 1_000);
            assert!(dp.transport.bulk_raw_loss() > 0.05);
            assert!(!dp.transport.bulk_proactive());
        }
    }

    #[test]
    fn hybrid_queue_state_survives_an_adaptive_controller_reset() {
        let (mut a, _) = dataplane_pair(TunnelMode::L3Tun, false);
        establish_long_queued_path(&mut a);
        a.bare_lost = 3;
        a.queued_bare_lost = 5;
        a.apply_fec_config(&yip_proto::control::FecConfig::default());
        assert_eq!((a.bare_lost, a.queued_bare_lost), (0, 0));
        assert!(a.transport.bulk_proactive());
        assert_sliding_retry(&mut a, false);

        a.rtt.on_send(3, 462);
        a.on_feedback_rtt(3, 662);
        assert!(!a.rtt.queue_standing());
        assert_sliding_retry(&mut a, true);
    }

    #[test]
    fn delayed_queue_losses_do_not_restart_copies_after_drain() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.transport.observe_unprotected(FlowClass::Bulk, 0, 10_000);
        for c in 1..=100 {
            a.sent_log.insert(c, FlowClass::Bulk, 1000);
            a.sent_log.mark_bare(c);
        }
        a.rtt.on_send(34, 0);
        feed_report(&mut a, &mut b, 34, vec![], 100);
        let clean = a.transport.bulk_raw_loss();
        assert!(!a.transport.bulk_proactive());

        // Only one new bare packet. The gaps are from the previous window.
        a.rtt.on_send(35, 101);
        feed_report(&mut a, &mut b, 35, (2..33).collect(), 231);
        assert!(a.rtt.queue_standing());
        assert_eq!(a.queued_bare_lost, 30);

        a.rtt.on_send(100, 232);
        feed_report(&mut a, &mut b, 100, vec![], 332);
        assert!(!a.rtt.queue_standing());
        assert_eq!(a.queued_bare_lost, 0);
        assert!(a.transport.bulk_raw_loss() <= clean);
        assert!(!a.transport.bulk_proactive());
    }

    #[test]
    fn delayed_path_losses_wait_for_an_unqueued_window() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        for c in 1..=100 {
            a.sent_log.insert(c, FlowClass::Bulk, 1000);
            a.sent_log.mark_bare(c);
        }
        a.rtt.on_send(34, 0);
        feed_report(&mut a, &mut b, 34, vec![], 100);
        let clean = a.transport.bulk_raw_loss();
        feed_report(&mut a, &mut b, 34, (2..18).collect(), 101);

        a.rtt.on_send(66, 102);
        feed_report(&mut a, &mut b, 66, vec![], 232);
        assert!(a.rtt.queue_standing());
        assert_eq!(a.transport.bulk_raw_loss(), clean);

        a.rtt.on_send(100, 233);
        feed_report(&mut a, &mut b, 100, vec![], 333);
        assert!(!a.rtt.queue_standing());
        assert!(a.transport.bulk_raw_loss() > clean);
    }

    /// #522: the controller learns from the round trips whether a queue stands,
    /// also from one report that is late on its own.
    #[test]
    fn loss_under_a_standing_queue_is_not_the_paths() {
        let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);
        let (mut counter, mut now) = (0, 0);
        let mut round_trips = |a: &mut DataPlane, n: u64, rtt: u64| {
            for _ in 0..n {
                counter += 1;
                a.rtt.on_send(counter, now);
                now += rtt;
                a.on_feedback_rtt(counter, now);
            }
        };
        round_trips(&mut a, 20, 200);
        let clean = a.transport.bulk_raw_loss();
        round_trips(&mut a, 1, 400);
        a.transport
            .observe_unprotected(FlowClass::Bulk, 800, 10_000);
        assert_eq!(a.transport.bulk_raw_loss(), clean, "a queue of 200 ms");
        round_trips(&mut a, 60, 200);
        a.transport
            .observe_unprotected(FlowClass::Bulk, 800, 10_000);
        assert!(a.transport.bulk_raw_loss() > 0.05, "the path's own loss");
    }

    /// Full round-trip: A encodes a TUN packet, B decodes it via `on_udp_datagram`,
    /// and the recovered inner bytes equal the original.
    #[test]
    fn on_tun_packet_produces_decodable_egress() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        let inner = vec![0x11u8; 200];
        let dgrams = a.on_tun_packet(&inner, 0).to_vec();

        assert!(
            !dgrams.is_empty(),
            "on_tun_packet must produce at least one datagram"
        );

        for (i, dg) in dgrams.iter().enumerate() {
            assert!(!dg.bytes.is_empty(), "datagram {i} must not be empty");
            assert_eq!(
                dg.bytes[0],
                PacketType::Data as u8,
                "datagram {i} must begin with PacketType::Data"
            );
        }
        // All symbols of one inner packet share one FEC object id (fate group).
        let fate = dgrams[0].fate;
        assert!(
            dgrams.iter().all(|dg| dg.fate == fate),
            "all symbols of one object must share one fate"
        );
        // A's DataPlane stamps every egress datagram with its configured peer
        // address (TEST_ADDR_B) — the Task 3 addressed-seam contract.
        let expected_dst: SocketAddr = TEST_ADDR_B.parse().unwrap();
        assert!(
            dgrams.iter().all(|dg| dg.dst == expected_dst),
            "every egress datagram must be stamped with the configured peer_addr"
        );

        // Full round-trip: feed all datagrams to B's ingress; at least one must
        // produce a TunWrite with the original inner bytes.
        let mut recovered: Option<Vec<u8>> = None;
        for dg in &dgrams {
            if let Outcome::TunWrite(payload) = b.on_udp_datagram(&dg.bytes, 1) {
                recovered = Some(payload.to_vec());
                break;
            }
        }
        let recovered = recovered.expect("at least one datagram must decode to a TunWrite");
        assert_eq!(recovered, inner, "recovered inner must equal the original");
    }

    /// A simulated gap causes B's loss detector to report a missing counter;
    /// B's `tick` produces a Control feedback packet; A ingests it and (for
    /// Bulk traffic) emits ARQ retransmit datagrams.
    #[test]
    fn control_packet_drives_observe_loss_and_arq() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        // A sends 3 objects; drop the middle datagram so B sees a gap.
        let d0 = a.on_tun_packet(&[0u8; 100], 0).to_vec();
        let _d1 = a.on_tun_packet(&[1u8; 100], 0).to_vec(); // dropped
        let d2 = a.on_tun_packet(&[2u8; 100], 1).to_vec();
        for dg in d0.iter().chain(d2.iter()) {
            let _ = b.on_udp_datagram(&dg.bytes, 2);
        }
        // After grace+feedback-interval, B's tick emits a Control feedback
        // with the missing counter.  now_ms=50 exceeds both the 5 ms grace
        // and the 30 ms FEEDBACK_INTERVAL_MS, so a packet is guaranteed.
        let fb = b.tick(50).expect("feedback emitted").to_vec();
        assert_eq!(fb.len(), 1, "tick emits exactly one feedback datagram");
        let expected_dst: SocketAddr = TEST_ADDR_A.parse().unwrap();
        assert_eq!(
            fb[0].dst, expected_dst,
            "B's tick stamps its configured peer_addr (A's address)"
        );
        // A ingests the control packet → attributes loss + (for Bulk) retransmits.
        if let Outcome::Send(s) = a.on_udp_datagram(&fb[0].bytes, 51) {
            assert!(!s.is_empty());
        }
        // (Exact retransmit depends on class; at minimum assert the control packet
        //  parses and does not panic, and observe_loss was called — see below.)
    }

    /// A forged Control packet must fail authentication and produce no side-effects.
    #[test]
    fn forged_control_packet_is_rejected() {
        let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);
        let mut forged = vec![PacketType::Control as u8];
        forged.extend_from_slice(&7u64.to_be_bytes());
        forged.extend_from_slice(&[0xAB; 32]); // garbage ciphertext
                                               // Must not panic; auth fails so no observe_loss / retransmit.
        let _ = a.on_udp_datagram(&forged, 0);
        assert_eq!(a.counters.ingress_open_errors.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn control_packet_length_bounds_distinguish_short_from_decrypt_failure() {
        let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);

        // 8 bytes: shorter than 9 bytes (missing counter) -> short error
        let short = vec![PacketType::Control as u8; 8];
        let _ = a.on_udp_datagram(&short, 0);
        assert_eq!(
            a.counters
                .ingress_control_short_errors
                .load(Ordering::Relaxed),
            1
        );
        assert_eq!(a.counters.ingress_open_errors.load(Ordering::Relaxed), 0);

        // Exactly 9 bytes: [1-byte type][8-byte counter] with empty ciphertext -> passes length gate, fails open
        let mut exact_9 = vec![PacketType::Control as u8];
        exact_9.extend_from_slice(&1u64.to_be_bytes());
        let _ = a.on_udp_datagram(&exact_9, 0);
        assert_eq!(
            a.counters
                .ingress_control_short_errors
                .load(Ordering::Relaxed),
            1,
            "exactly 9 bytes must not trigger ingress_control_short_errors"
        );
        assert_eq!(
            a.counters.ingress_open_errors.load(Ordering::Relaxed),
            1,
            "exactly 9 bytes must proceed past length check to session.open"
        );
    }

    #[test]
    fn tunnel_mode_controls_l2_encode_hint() {
        // Ethernet + IPv4 header with DSCP EF should classify as Realtime only
        // when the classifier is told this is an L2 frame (l2=true).
        let mut l2_inner = vec![0u8; 14 + 24];
        l2_inner[12] = 0x08;
        l2_inner[13] = 0x00; // EtherType IPv4
        l2_inner[14] = 0x45; // v4, IHL 5
        l2_inner[15] = 46 << 2; // DSCP EF
        l2_inner[23] = 17; // UDP protocol
        l2_inner[36] = 0x13;
        l2_inner[37] = 0x88; // dport 5000

        let (mut tun_dp, _) = dataplane_pair(TunnelMode::L3Tun, false);
        tun_dp.on_tun_packet(&l2_inner, 0);
        let tun_counter = tun_dp
            .sent_log
            .order
            .back()
            .map(|&(c, _, _)| c)
            .expect("TUN dataplane inserts a sent-log entry");
        assert_eq!(
            tun_dp.sent_log.get(tun_counter),
            Some(FlowClass::Default),
            "TUN mode passes l2=false and keeps Ethernet payload as Default"
        );

        let (mut tap_dp, _) = dataplane_pair(TunnelMode::L2Tap, false);
        tap_dp.on_tun_packet(&l2_inner, 0);
        let tap_counter = tap_dp
            .sent_log
            .order
            .back()
            .map(|&(c, _, _)| c)
            .expect("TAP dataplane inserts a sent-log entry");
        assert_eq!(
            tap_dp.sent_log.get(tap_counter),
            Some(FlowClass::Realtime),
            "TAP mode passes l2=true and classifies inner IPv4 DSCP EF"
        );
    }

    // ── 3b Task 5: feedback-cadence jitter ──────────────────────────────────

    /// With obf on, the feedback emission interval is re-rolled after every
    /// emission and takes more than one distinct value, always within
    /// `jitter_ms`'s ±25% band for base 30 (i.e. `[23, 37]`).
    #[test]
    fn feedback_interval_jitters_when_obf_on() {
        let (_a, mut b) = dataplane_pair(TunnelMode::L3Tun, true);
        let mut seen = std::collections::HashSet::new();
        let mut now_ms = 0u64;
        while seen.len() < 3 && now_ms < 2_000 {
            now_ms += 1;
            if b.tick(now_ms).is_some() {
                let interval = b.feedback_interval_ms;
                assert!(
                    (23..=37).contains(&interval),
                    "feedback_interval_ms out of the ±25% band for base 30: {interval}"
                );
                seen.insert(interval);
            }
        }
        assert!(
            seen.len() > 1,
            "obf-on feedback_interval_ms must take more than one distinct value \
             across emissions, got {seen:?}"
        );
    }

    /// With obf off, the feedback emission interval stays exactly
    /// `FEEDBACK_INTERVAL_MS` (30) forever — the byte-identical, obf-off
    /// invariant that the existing feedback tests (e.g.
    /// `control_packet_drives_observe_loss_and_arq`, which drives `tick` at
    /// the 30 ms cadence via `dataplane_pair(.., false)`) already exercise.
    #[test]
    fn feedback_interval_stays_exact_when_obf_off() {
        let (_a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        let mut now_ms = 0u64;
        let mut emissions = 0;
        while emissions < 5 && now_ms < 500 {
            now_ms += 1;
            if b.tick(now_ms).is_some() {
                assert_eq!(
                    b.feedback_interval_ms, FEEDBACK_INTERVAL_MS,
                    "obf-off feedback_interval_ms must stay exactly the constant"
                );
                emissions += 1;
            }
        }
        assert_eq!(
            emissions, 5,
            "expected 5 obf-off feedback emissions at the exact 30 ms cadence"
        );
    }

    /// The times an idle `b` sends a keepalive (a small control packet; MTU
    /// probes are padded to 1,000 bytes or more) over `ms`, ticked every 10 ms.
    fn idle_keepalive_times(b: &mut DataPlane, ms: u64) -> Vec<u64> {
        let start = FEEDBACK_LINGER_MS + 1;
        let mut times = Vec::new();
        let mut t = start;
        while t < start + ms {
            if b.tick(t)
                .is_some_and(|out| out.iter().any(|d| d.bytes.len() < 1_000))
            {
                times.push(t);
            }
            t += 10;
        }
        times
    }

    /// With obf on, an idle session's keepalives come 20-25 s apart, re-rolled
    /// after each, so they carry no fixed period. Never later than 25 s: NAT
    /// mappings commonly expire after 30 s of silence.
    #[test]
    fn idle_keepalive_jitters_down_when_obf_on() {
        let (_a, mut b) = dataplane_pair(TunnelMode::L3Tun, true);
        let times = idle_keepalive_times(&mut b, 12 * IDLE_KEEPALIVE_MS);
        let gaps: Vec<u64> = times.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(gaps.len() >= 10, "too few keepalives: {times:?}");
        for &gap in &gaps {
            assert!(
                (MIN_IDLE_KEEPALIVE_MS..IDLE_KEEPALIVE_MS + 10).contains(&gap),
                "keepalive gap {gap} out of 20-25 s"
            );
        }
        let distinct: std::collections::HashSet<_> = gaps.iter().collect();
        assert!(distinct.len() > 1, "keepalive gaps never vary: {gaps:?}");
    }

    #[test]
    fn random_in_draws_every_value_of_the_range_and_nothing_else() {
        assert_eq!(random_in(5, 5), 5);
        let drawn: std::collections::HashSet<u64> = (0..200).map(|_| random_in(1, 2)).collect();
        assert_eq!(drawn, [1, 2].into_iter().collect());
    }

    /// With obf off, keepalives stay exactly `IDLE_KEEPALIVE_MS` apart.
    #[test]
    fn idle_keepalive_stays_exact_when_obf_off() {
        let (_a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        let times = idle_keepalive_times(&mut b, 5 * IDLE_KEEPALIVE_MS);
        let gaps: Vec<u64> = times.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(gaps.len() >= 3, "too few keepalives: {times:?}");
        assert!(gaps.iter().all(|&g| g == IDLE_KEEPALIVE_MS), "{gaps:?}");
    }

    fn test_established() -> Established {
        let resp_kp = generate_keypair();
        let init_kp = generate_keypair();

        let mut ini = Handshake::initiator(&init_kp.private, &resp_kp.public).unwrap();
        let mut res = Handshake::responder(&resp_kp.private).unwrap();

        let m1 = ini.write_message(&[]).unwrap();
        let _ = res.read_message(&m1).unwrap();
        let m2 = res.write_message(&[]).unwrap();
        let _ = ini.read_message(&m2).unwrap();

        let cb_i = ini.channel_binding();
        let (auth_key, hp_key) = derive_wire_keys(&cb_i);
        let (ini_send_k, ini_recv_k) = ini.raw_split_keys();
        let (init_ctrl, resp_ctrl) = crate::control_codec::derive_control_keys(&auth_key);

        Established {
            session: ini.into_session().unwrap(),
            auth_key,
            hp_key,
            raw_send_key: ini_send_k,
            raw_recv_key: ini_recv_k,
            ctrl_codec: crate::control_codec::ControlCodec::new(init_ctrl, resp_ctrl),
            ctrl_send_nonce: 0,
            ctrl_replay: yip_crypto::ReplayWindow::new(),
        }
    }

    #[test]
    fn dataplane_derives_and_exposes_obf_key_when_obf_on() {
        let established = test_established();
        let expected_obf = yip_obf::derive_key(&established.hp_key);
        let dp_obf = DataPlane::new(
            established,
            123,
            TunnelMode::L3Tun,
            "127.0.0.1:1234".parse().unwrap(),
            true, // obf_on
            1200,
        );
        assert_eq!(dp_obf.obf_key(), Some(expected_obf));

        let established_plain = test_established();
        let dp_plain = DataPlane::new(
            established_plain,
            123,
            TunnelMode::L3Tun,
            "127.0.0.1:1234".parse().unwrap(),
            false, // obf_off
            1200,
        );
        assert_eq!(dp_plain.obf_key(), None);
    }

    #[test]
    fn replayed_counter_dropped_before_reassembly_allocation() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        let inner = vec![0x11u8; 100];
        let dgrams = a.on_tun_packet(&inner, 0).to_vec();
        assert!(
            !dgrams.is_empty(),
            "on_tun_packet must produce at least one datagram"
        );
        let dg = &dgrams[0].bytes;

        // First call succeeds and returns Outcome::TunWrite with inner bytes.
        let outcome1 = b.on_udp_datagram(dg, 100);
        match outcome1 {
            Outcome::TunWrite(payload) => assert_eq!(payload, &inner[..]),
            _ => panic!("expected Outcome::TunWrite, got other outcome"),
        }

        // Replaying the exact same datagram is dropped before reassembly allocation.
        let outcome2 = b.on_udp_datagram(dg, 101);
        assert!(
            matches!(outcome2, Outcome::None),
            "replayed counter must produce Outcome::None"
        );
    }

    #[test]
    fn ingress_packet_observed_in_classifier() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);

        let make_pkt = |src_ip: [u8; 4], dst_ip: [u8; 4], sport: u16, dport: u16| {
            let mut p = vec![0u8; 100];
            p[0] = 0x45; // IPv4, IHL 5
            p[9] = 17; // UDP
            p[12..16].copy_from_slice(&src_ip);
            p[16..20].copy_from_slice(&dst_ip);
            p[20..22].copy_from_slice(&sport.to_be_bytes());
            p[22..24].copy_from_slice(&dport.to_be_bytes());
            p
        };

        let fwd = make_pkt([10, 0, 0, 1], [10, 0, 0, 2], 1111, 2222);
        let rev = make_pkt([10, 0, 0, 2], [10, 0, 0, 1], 2222, 1111);

        // Feed 3 forward packets from A to B as ingress datagrams.
        for t in [0, 10, 20] {
            let dgrams = a.on_tun_packet(&fwd, t).to_vec();
            let mut decoded = false;
            for dg in &dgrams {
                if let Outcome::TunWrite(_) = b.on_udp_datagram(&dg.bytes, t) {
                    decoded = true;
                }
            }
            assert!(decoded, "each TUN packet from A must decode on B");
        }

        // B now transmits a reverse packet on TUN.
        // Because B observed the 3 ingress packets in its transport classifier,
        // this 4th packet completes the flow heuristic warmup (4 packets within 30ms,
        // small packets < 256 bytes) and classifies it as Realtime.
        b.on_tun_packet(&rev, 30);
        let b_counter = b
            .sent_log
            .order
            .back()
            .map(|&(c, _, _)| c)
            .expect("b inserts sent-log entry");
        assert_eq!(
            b.sent_log.get(b_counter),
            Some(FlowClass::Realtime),
            "ingress packets must be observed in B's transport classifier"
        );
    }

    #[test]
    fn plpmtu_roaming_resets_symbol_size_to_floor() {
        let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);
        // Advance PLPMTU tier to 1320
        let ack_sym = a.plpmtu.on_ack(1, 1320);
        if let Some(sz) = ack_sym {
            a.transport.set_symbol_size(sz);
        }
        assert_eq!(a.transport.symbol_size(), 1320);
        assert_eq!(a.plpmtu.current_symbol_size(), 1320);

        // Roaming to new address resets to floor 1120 and TUN MTU to 1184
        let new_addr: SocketAddr = "203.0.113.99:51820".parse().unwrap();
        a.set_peer_addr(new_addr);
        assert_eq!(a.peer_addr, new_addr);
        assert_eq!(a.transport.symbol_size(), 1120);
        assert_eq!(a.plpmtu.current_symbol_size(), 1120);
        assert_eq!(a.pmtu.tun_mtu(), 1184);
    }

    /// #533: a pinned data plane (QUIC mode) keeps its symbol size for life:
    /// no PLPMTUD probes, no climb on a probe ack, no drop to the floor on a
    /// roam (the floor is 1120 too, but a raw-path roam also resets the PMTU
    /// state), and the MSS clamp follows the symbol so a full-size TCP segment
    /// seals into one symbol.
    #[test]
    fn pinned_symbol_size_never_moves_and_clamps_mss_to_it() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.transport.set_symbol_size(1120);
        a.pin_symbol_size();
        assert_eq!(a.pmtu.confirmed_symbol_size(), 1120);
        // 1120 - 28 (seal) = 1092-byte inner packets: IPv4 MSS 1052.
        assert_eq!(a.pmtu.max_mss_for_packet(false), 1052);
        // IPv6 too, below RFC 8200's 1220 floor, so a full segment is one symbol.
        assert_eq!(a.pmtu.max_mss_for_packet(true), 1032);

        // An idle minute of ticks: the unpinned peer sends PLPMTUD probes
        // (padded to their tier, so over 1000 B), the pinned one none.
        let mut largest = [0usize; 2];
        for now in (1_000..61_000u64).step_by(10) {
            for (i, dp) in [&mut a, &mut b].into_iter().enumerate() {
                if let Some(out) = dp.tick(now) {
                    for d in out {
                        largest[i] = largest[i].max(d.bytes.len());
                    }
                }
            }
        }
        assert!(
            largest[1] > 1_000,
            "premise: the unpinned side probes ({largest:?})"
        );
        assert!(
            largest[0] < 1_000,
            "the pinned side sent a probe ({largest:?})"
        );

        // A probe ack (stale or forged: we sent none) does not raise it.
        let ack = ControlFrame::MtuProbeAck {
            probe_id: 1,
            accepted_symbol_size: 1320,
        };
        let sealed = b.session.seal(&ack.encode()).unwrap();
        let mut dg = vec![PacketType::Control as u8];
        dg.extend_from_slice(&sealed.counter.to_be_bytes());
        dg.extend_from_slice(&sealed.ciphertext);
        let _ = a.on_udp_datagram(&dg, 61_000);
        assert_eq!(a.transport.symbol_size(), 1120);

        // A roam does not drop it to the 1120 floor.
        a.set_peer_addr("203.0.113.99:51820".parse().unwrap());
        assert_eq!(a.transport.symbol_size(), 1120);
        assert_eq!(a.pmtu.confirmed_symbol_size(), 1120);
    }

    /// #533: a black hole the check confirms (#536) drops an unpinned plane
    /// to the PLPMTUD floor; a pinned one keeps its size, so it never differs
    /// from the peer's.
    #[test]
    fn pinned_symbol_size_survives_a_black_hole() {
        for pinned in [false, true] {
            let (mut a, mut b) = pair_for_black_hole();
            if pinned {
                a.pin_symbol_size();
            }
            report_large_lost(&mut a, &mut b, 64, 1416, 100);
            let _ = run_black_hole_check(&mut a, &mut b, 100, 1400, 4);
            let want = if pinned { 1448 } else { 1120 };
            assert_eq!(a.transport.symbol_size(), want, "pinned={pinned}");
        }
    }

    /// Nor does a narrow local interface move a pinned size (QUIC sizes its
    /// own datagrams).
    #[test]
    fn pinned_symbol_size_ignores_the_local_mtu() {
        for pinned in [false, true] {
            let (mut a, _b) = pair_at_configured_symbol_size();
            a.local_mtu_lookup = mtu_1450;
            if pinned {
                a.pin_symbol_size();
            }
            let _ = a.tick(10);
            let want = if pinned { 1448 } else { 1450 - 28 - 36 };
            assert_eq!(a.transport.symbol_size(), want, "pinned={pinned}");
        }
    }

    #[test]
    fn test_set_peer_addr_from_unspecified_preserves_configured_symbol_size() {
        let est = test_established();
        let unspec: SocketAddr = "0.0.0.0:0".parse().unwrap();
        let configured_symbol_size = 1450;
        let mut dp = DataPlane::new(
            est,
            0x12345678,
            TunnelMode::L3Tun,
            unspec,
            false,
            configured_symbol_size,
        );

        assert_eq!(dp.peer_addr, unspec);
        assert_eq!(dp.transport.symbol_size(), 1450);

        // First transition from 0.0.0.0:0 (initial binding) must preserve configured symbol size
        let peer_addr: SocketAddr = "203.0.113.10:51820".parse().unwrap();
        dp.set_peer_addr(peer_addr);
        assert_eq!(dp.peer_addr, peer_addr);
        assert_eq!(
            dp.transport.symbol_size(),
            1450,
            "initial peer address resolution must not drop configured symbol size to floor"
        );

        // Subsequent transition from a known peer endpoint (actual roaming) must drop to floor
        let roam_addr: SocketAddr = "203.0.113.20:51820".parse().unwrap();
        dp.set_peer_addr(roam_addr);
        assert_eq!(dp.peer_addr, roam_addr);
        assert_eq!(
            dp.transport.symbol_size(),
            1120,
            "subsequent roam must safely reset symbol size to floor"
        );
    }

    #[test]
    fn test_dataplane_on_tun_into_clamps_tcp_syn_mss() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        let mut out = Vec::new();

        // Craft IPv4 TCP SYN with MSS 1460
        let mut syn = vec![0u8; 44];
        syn[0] = 0x45;
        syn[2..4].copy_from_slice(&(44u16).to_be_bytes());
        syn[8] = 64;
        syn[9] = 6; // TCP
        syn[12..16].copy_from_slice(&[10, 0, 0, 1]);
        syn[16..20].copy_from_slice(&[10, 0, 0, 2]);
        syn[20..22].copy_from_slice(&(12345u16).to_be_bytes());
        syn[22..24].copy_from_slice(&(80u16).to_be_bytes());
        syn[32] = 0x60; // 24B TCP
        syn[33] = 0x02; // SYN
        syn[40] = 2; // MSS
        syn[41] = 4;
        syn[42..44].copy_from_slice(&(1460u16).to_be_bytes());

        // Baseline MTU is 1420 -> max IPv4 MSS = 1420 - 40 = 1380
        a.on_tun_into(&syn, 100, &mut out);
        assert!(!out.is_empty());

        // Deliver datagrams to peer B and verify decrypted packet has clamped MSS = 1380
        let mut decrypted_syn = None;
        for dg in out.drain(..) {
            if let Outcome::TunWrite(payload) = b.on_udp_datagram(&dg.bytes, 100) {
                decrypted_syn = Some(payload.to_vec());
                break;
            }
        }

        let frame = decrypted_syn.expect("peer B must decrypt and reassemble SYN frame");
        assert_eq!(frame.len(), 44);
        let clamped_mss = u16::from_be_bytes([frame[42], frame[43]]);
        assert_eq!(
            clamped_mss, 1380,
            "MSS option must be clamped from 1460 down to 1380"
        );
    }

    #[test]
    fn test_dataplane_mtu_probe_ack_maps_symbol_to_underlay_tier() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        // Step plpmtu forward: tick at 1000 sends probe 1 for Tier 1 (1320)
        let (p1_id, p1_size, _) = a.plpmtu.on_tick(1000).expect("probe tier 1");
        assert_eq!(p1_id, 1);
        assert_eq!(p1_size, 1320);
        assert_eq!(a.plpmtu.on_ack(p1_id, 1320), Some(1320));

        // Tick at 2000 sends probe 2 for Tier 2 (1436)
        let (p2_id, p2_size, _) = a.plpmtu.on_tick(2000).expect("probe tier 2");
        assert_eq!(p2_id, 2);
        assert_eq!(p2_size, 1436);

        let ack_frame = ControlFrame::MtuProbeAck {
            probe_id: p2_id,
            accepted_symbol_size: 1436,
        };
        let sealed_ack = b.session.seal(&ack_frame.encode()).unwrap();
        let mut dg = vec![PacketType::Control as u8];
        dg.extend_from_slice(&sealed_ack.counter.to_be_bytes());
        dg.extend_from_slice(&sealed_ack.ciphertext);

        let outcome = a.on_udp_datagram(&dg, 2100);
        assert!(matches!(outcome, Outcome::None));
        assert_eq!(a.transport.symbol_size(), 1436);
        assert_eq!(a.pmtu.tun_mtu(), 1420);
        assert_eq!(a.pmtu.confirmed_symbol_size(), 1436);
        assert_eq!(a.pmtu.max_mss_for_packet(false), 1368);
    }

    /// #388: periodic feedback only while data moves, plus a keepalive.
    #[test]
    fn idle_sessions_stop_periodic_feedback_and_keep_alive() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        // Past the capabilities exchange, which would take a tick.
        b.settle_capabilities();
        let dgs: Vec<Vec<u8>> = a
            .on_tun_packet(&[0x45u8; 200], 100)
            .iter()
            .map(|d| d.bytes.clone())
            .collect();
        assert!(a.is_active(100), "sending makes a session active");
        for dg in &dgs {
            let _ = b.on_udp_datagram(dg, 100);
        }
        assert!(b.is_active(100), "receiving data makes a session active");
        assert!(b.is_active(100 + FEEDBACK_LINGER_MS - 1));
        assert!(
            !b.is_active(100 + FEEDBACK_LINGER_MS),
            "linger is exclusive"
        );
        // Within the linger window, feedback flows on its 30 ms cadence.
        assert!(b.tick(200).is_some(), "active receiver sends feedback");
        // Exactly every feedback interval while active.
        let small = |out: Option<&[yip_io::poll::EgressDatagram]>| {
            out.is_some_and(|o| o.iter().any(|d| d.bytes.len() < 1_000))
        };
        let interval = b.feedback_interval_ms;
        assert!(!small(b.tick(200 + interval - 1)));
        assert!(small(b.tick(200 + interval)), "feedback on the interval");
        // After that only keepalives.
        let gaps = keepalive_gaps(&mut b, 100, 200 + interval);
        assert!(gaps.len() > 8, "{gaps:?}");
        assert!(gaps[8..].iter().all(|g| (25_000..25_020).contains(g)));
    }

    /// Tick `b`, idle since its last data at `data_ms`, up to 300 s; the gaps
    /// between its keepalives, from its last feedback at `last` on. Checks
    /// that each is half to whole the time it had been idle, or the interval.
    fn keepalive_gaps(b: &mut DataPlane, data_ms: u64, mut last: u64) -> Vec<u64> {
        let mut gaps = Vec::new();
        for t in (data_ms + FEEDBACK_LINGER_MS..300_000).step_by(10) {
            // MTU probes, padded to the probed size, may still go out.
            let sent = b.tick(t);
            if sent.is_none_or(|o| o.iter().all(|d| d.bytes.len() >= 1_000)) {
                continue;
            }
            let idle = (last - data_ms).max(FEEDBACK_LINGER_MS);
            let least = match idle < IDLE_KEEPALIVE_MS {
                true => idle / 2,
                false => MIN_IDLE_KEEPALIVE_MS,
            };
            let gap = t - last;
            let most = idle.min(IDLE_KEEPALIVE_MS) + 20;
            assert!((least..most).contains(&gap), "{gap} after {idle} idle");
            gaps.push(gap);
            last = t;
        }
        gaps
    }

    /// Data is told by its header, steered or not; control may be anyone's.
    #[test]
    fn a_session_knows_its_data_by_the_header() {
        let (mut a, b) = dataplane_pair(TunnelMode::L3Tun, false);
        let (_, other) = dataplane_pair(TunnelMode::L3Tun, false);
        let mut dg = a.on_tun_packet(&[0x45u8; 200], 100)[0].bytes.clone();
        for t in [PacketType::Data, PacketType::SteeredData] {
            dg[0] = t as u8;
            assert!(b.may_open(&dg) && !other.may_open(&dg));
        }
        dg[0] = PacketType::Control as u8;
        assert!(other.may_open(&dg));
        assert!(!b.may_open(&[PacketType::Data as u8]));
    }

    /// The first keepalives after traffic stops come at times of their own in
    /// every session, whether or not there is obfuscation.
    #[test]
    fn the_first_keepalives_after_traffic_have_no_fixed_times() {
        for obf in [false, true] {
            let mut seen = [(); 3].map(|()| std::collections::HashSet::new());
            for _ in 0..12 {
                let (_a, mut b) = dataplane_pair(TunnelMode::L3Tun, obf);
                b.settle_capabilities();
                let _ = b.on_tun_packet(&[0x45u8; 200], 100);
                let mut last = 100;
                for t in (110..100 + FEEDBACK_LINGER_MS).step_by(10) {
                    let sent = b.tick(t);
                    if sent.is_some_and(|o| o.iter().any(|d| d.bytes.len() < 1_000)) {
                        last = t;
                    }
                }
                let gaps = keepalive_gaps(&mut b, 100, last);
                for (seen, gap) in seen.iter_mut().zip(gaps) {
                    seen.insert(gap);
                }
            }
            for (n, seen) in seen.iter().enumerate() {
                assert!(seen.len() >= 6, "keepalive {n}, obf {obf}: {seen:?}");
            }
        }
    }

    /// #390/#393: the empty frame a rekey sends to confirm its new epoch is
    /// neither traffic nor data on either side: otherwise every rekey would
    /// mark the new epoch as carrying data, and an idle session would rekey
    /// on the short interval forever.
    #[test]
    fn an_empty_confirm_frame_is_not_traffic_or_data() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        let confirm: Vec<Vec<u8>> = a
            .on_tun_packet(&[], 100_000)
            .iter()
            .map(|d| d.bytes.clone())
            .collect();
        assert!(!confirm.is_empty(), "the confirm frame is sent");
        assert!(!a.is_active(100_000) && !a.carried_data());
        for dg in &confirm {
            let _ = b.on_udp_datagram(dg, 100_001);
        }
        assert!(!b.is_active(100_001) && !b.carried_data());
        let data: Vec<Vec<u8>> = a
            .on_tun_packet(&[0x45u8; 60], 200_000)
            .iter()
            .map(|d| d.bytes.clone())
            .collect();
        assert!(a.is_active(200_000) && a.carried_data());
        for dg in &data {
            let _ = b.on_udp_datagram(dg, 200_001);
        }
        assert!(b.is_active(200_001) && b.carried_data());
    }

    /// #388: received control (feedback, keepalives) is not activity, so two
    /// idle peers cannot keep each other's feedback going.
    #[test]
    fn control_packets_do_not_make_a_session_active() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        let keepalive: Vec<Vec<u8>> = a
            .tick(IDLE_KEEPALIVE_MS)
            .expect("first keepalive")
            .iter()
            .map(|d| d.bytes.clone())
            .collect();
        assert!(
            !a.is_active(IDLE_KEEPALIVE_MS),
            "sending a keepalive is not activity"
        );
        for dg in &keepalive {
            let _ = b.on_udp_datagram(dg, IDLE_KEEPALIVE_MS);
        }
        assert!(
            !b.is_active(IDLE_KEEPALIVE_MS),
            "receiving one is not activity either"
        );
    }

    #[test]
    fn sent_log_class_totals_match_live_entries_after_replacements_and_evictions() {
        let classes = [
            FlowClass::Realtime,
            FlowClass::Bulk,
            FlowClass::Default,
            FlowClass::Ack,
        ];
        for capacity in [1, 3, 16] {
            let mut log = SentLog::new(capacity);
            for i in 0..256_u16 {
                // Counters from shard 2 of 4. Repeat some with a new class
                // so an eviction must use the value actually removed.
                let n = if i % 7 == 3 { i - 1 } else { i };
                let counter = 2 + 4 * u64::from(n);
                log.insert(counter, classes[usize::from(i % 4)], i);
                for class in classes {
                    let scan = log.map.values().filter(|&&(c, _)| c == class).count();
                    assert_eq!(log.count_class(class), u32::try_from(scan).unwrap());
                }
            }
        }
    }

    #[test]
    fn sent_log_repeated_or_other_shard_counts_keep_ack_separate() {
        let mut log = SentLog::new(8);
        log.insert(1, FlowClass::Realtime, 100);
        log.insert(5, FlowClass::Default, 200);
        log.insert(9, FlowClass::Ack, 60);
        log.insert(13, FlowClass::Bulk, 1_200);
        // Advancing own-shard reports fold Ack into the range's Default.
        assert_eq!(log.count_classes_in_range(1, 13).default, 2);
        for _ in 0..3 {
            // Other shards and repeated high counters take whole-map counts.
            assert_eq!(log.count_class(FlowClass::Default), 1);
            assert_eq!(log.count_class(FlowClass::Ack), 1);
            assert_eq!(log.count_class(FlowClass::Realtime), 1);
            assert_eq!(log.count_class(FlowClass::Bulk), 1);
        }
    }

    #[test]
    fn sent_log_reserves_its_bound_on_the_first_insert() {
        let mut log = SentLog::new(64);
        assert_eq!(log.order.capacity(), 0, "an idle session holds no log");
        assert_eq!(log.bare.capacity(), 0);
        log.insert(1, FlowClass::Bulk, 100);
        assert!(log.order.capacity() >= 64);
        assert!(log.bare.capacity() >= 64);
        assert!(log.map.capacity() >= 64);
        let cap = log.order.capacity();
        for c in 2..200 {
            log.insert(c, FlowClass::Bulk, 100);
        }
        assert_eq!(log.order.capacity(), cap, "bounded, no regrowth");
    }

    #[test]
    fn push_drained_reuses_buffers_then_adds_them() {
        let mut bufs = vec![vec![9u8; 4]];
        let mut count = 0;
        push_drained(&mut bufs, &mut count, b"ab");
        assert_eq!((bufs.len(), count, bufs[0].as_slice()), (1, 1, &b"ab"[..]));
        push_drained(&mut bufs, &mut count, b"cde");
        assert_eq!((bufs.len(), count, bufs[1].as_slice()), (2, 2, &b"cde"[..]));
    }

    #[test]
    fn warm_drained_sizes_every_buffer_once() {
        let mut bufs: Vec<Vec<u8>> = (0..4).map(|_| Vec::new()).collect();
        warm_drained(&mut bufs);
        assert!(bufs.iter().all(|b| b.capacity() >= 2048));
        // Already warm: a buffer that was given back smaller is left alone.
        bufs[1] = Vec::with_capacity(8);
        warm_drained(&mut bufs);
        assert!(bufs[1].capacity() < 2048);
        warm_drained(&mut []);
    }

    #[test]
    fn sent_log_count_classes_in_range_works() {
        // 1. Empty log / range
        let mut log = SentLog::new(4);
        assert!(log.is_empty());
        assert_eq!(log.count_classes_in_range(0, 10), ClassCounts::default());

        // 2. Out-of-order bounds (start > end)
        assert_eq!(log.count_classes_in_range(10, 5), ClassCounts::default());

        // 3. Single class
        log.insert(1, FlowClass::Realtime, 1400);
        log.insert(2, FlowClass::Realtime, 1400);
        assert_eq!(
            log.count_classes_in_range(1, 2),
            ClassCounts {
                realtime: 2,
                bulk: 0,
                default: 0,
            }
        );
        assert_eq!(
            log.count_classes_in_range(1, 1),
            ClassCounts {
                realtime: 1,
                bulk: 0,
                default: 0,
            }
        );
        assert_eq!(log.count_classes_in_range(3, 10), ClassCounts::default());

        // 4. Mixed classes
        log.insert(3, FlowClass::Bulk, 1400);
        log.insert(4, FlowClass::Default, 200);
        assert_eq!(
            log.count_classes_in_range(1, 4),
            ClassCounts {
                realtime: 2,
                bulk: 1,
                default: 1,
            }
        );
        assert_eq!(
            log.count_classes_in_range(2, 3),
            ClassCounts {
                realtime: 1,
                bulk: 1,
                default: 0,
            }
        );

        // 5. Eviction: capacity is 4, inserting 5th entry evicts counter 1 (Realtime)
        log.insert(5, FlowClass::Bulk, 1400);
        assert_eq!(log.get(1), None);
        assert_eq!(log.get(5), Some(FlowClass::Bulk));
        assert_eq!(
            log.count_classes_in_range(1, 5),
            ClassCounts {
                realtime: 1, // counter 2
                bulk: 2,     // counters 3 and 5
                default: 1,  // counter 4
            }
        );
        // Out-of-order bounds with populated log
        assert_eq!(log.count_classes_in_range(5, 2), ClassCounts::default());
    }

    #[test]
    fn sent_log_tracks_bare_packets() {
        let mut log = SentLog::new(4);
        assert_eq!(log.count_bare(0, 100), 0);
        for c in [2, 5, 6, 9] {
            log.mark_bare(c);
        }
        assert!(log.is_bare(5));
        assert!(!log.is_bare(4));
        assert_eq!(log.count_bare(2, 9), 4, "inclusive");
        assert_eq!(log.count_bare(3, 8), 2);
        assert_eq!(log.count_bare(8, 3), 0, "inverted range");
        log.mark_bare(12);
        assert!(!log.is_bare(2), "oldest evicted at capacity");
        assert_eq!(log.count_bare(0, 100), 4);
        log.mark_bare(11);
        assert!(
            log.is_bare(11) && log.is_bare(12),
            "late counter keeps order"
        );
        assert_eq!(log.count_bare(11, 12), 2);
    }

    /// Only packets without repair symbols reveal the raw loss rate.
    #[test]
    fn only_unprotected_packets_are_logged_as_bare() {
        // 1400-byte IPv4 TCP segments: Bulk, two symbols each.
        let mut inner = vec![0u8; 1400];
        inner[0] = 0x45;
        inner[2..4].copy_from_slice(&1400u16.to_be_bytes());
        inner[9] = 6;
        inner[32] = 5 << 4;
        inner[33] = 0x10;

        let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);
        for _ in 0..200 {
            a.transport.observe_loss(FlowClass::Bulk, 0.0);
        }
        let mut out = Vec::new();
        a.on_tun_into(&inner, 1, &mut out);
        assert_eq!(out.len(), 2, "two source symbols, no parity");
        assert_eq!(a.sent_log.bare.len(), 1);

        a.transport.set_fec_repair_ratio(1.0);
        out.clear();
        a.on_tun_into(&inner, 2, &mut out);
        assert!(out.len() > 2);
        assert_eq!(a.sent_log.bare.len(), 1, "protected: not logged");
        assert!(a.emit_feedback_into_scratch(100));
        assert_eq!(a.sent_log.bare.len(), 2, "feedback is always bare");
    }

    #[test]
    fn sent_log_binary_search_under_churn_with_wrapped_ring() {
        let mut log = SentLog::new(10);
        // Insert 25 monotonic counters (1..=25). This forces the VecDeque to wrap around its ring buffer.
        for i in 1..=25 {
            let class = match i % 3 {
                0 => FlowClass::Realtime,
                1 => FlowClass::Bulk,
                _ => FlowClass::Default,
            };
            log.insert(i, class, 1400);
        }
        assert_eq!(log.len(), 10);
        // Surviving counters in log are 16..=25.
        // Check partial ranges spanning across slices:
        let counts = log.count_classes_in_range(18, 22);
        // 18 (%3 == 0) -> Realtime
        // 19 (%3 == 1) -> Bulk
        // 20 (%3 == 2) -> Default
        // 21 (%3 == 0) -> Realtime
        // 22 (%3 == 1) -> Bulk
        assert_eq!(
            counts,
            ClassCounts {
                realtime: 2,
                bulk: 2,
                default: 1,
            }
        );

        // Entire surviving range:
        let full = log.count_classes_in_range(16, 25);
        assert_eq!(full.realtime + full.bulk + full.default, 10);

        // Subrange below surviving:
        assert_eq!(log.count_classes_in_range(1, 15), ClassCounts::default());

        // Subrange above surviving:
        assert_eq!(log.count_classes_in_range(26, 100), ClassCounts::default());

        // Subrange overlapping lower edge:
        let overlap_low = log.count_classes_in_range(10, 17);
        // counters 16 (%3==1 -> Bulk) and 17 (%3==2 -> Default)
        assert_eq!(
            overlap_low,
            ClassCounts {
                realtime: 0,
                bulk: 1,
                default: 1,
            }
        );

        // Subrange overlapping upper edge:
        let overlap_high = log.count_classes_in_range(24, 30);
        // counters 24 (%3==0 -> Realtime) and 25 (%3==1 -> Bulk)
        assert_eq!(
            overlap_high,
            ClassCounts {
                realtime: 1,
                bulk: 1,
                default: 0,
            }
        );
    }

    /// Deliver a feedback report from `b` to `a`, returning how many datagrams
    /// `a` answers with.
    fn feed_report(
        a: &mut DataPlane,
        b: &mut DataPlane,
        high_counter: u64,
        missing: Vec<u64>,
        now_ms: u64,
    ) -> usize {
        report_datagrams(a, b, high_counter, missing, now_ms).len()
    }

    /// [`feed_report`], returning what `a` answers with.
    fn report_datagrams(
        a: &mut DataPlane,
        b: &mut DataPlane,
        high_counter: u64,
        missing: Vec<u64>,
        now_ms: u64,
    ) -> Vec<yip_io::poll::EgressDatagram> {
        let frame = ControlFrame::Feedback(yip_transport::LossReport {
            delivered_count: 0,
            high_counter,
            missing,
        });
        let sealed = b.session.seal(&frame.encode()).unwrap();
        let mut dg = vec![PacketType::Control as u8];
        dg.extend_from_slice(&b.session.wire_counter(sealed.counter).to_be_bytes());
        dg.extend_from_slice(&sealed.ciphertext);
        match a.on_udp_datagram(&dg, now_ms) {
            Outcome::Send(pkts) => pkts.to_vec(),
            _ => Vec::new(),
        }
    }

    /// Queue `count` one-symbol Bulk objects for retransmission.
    fn stock_retx(a: &mut DataPlane, count: u64, now_ms: u64) {
        for c in 0..count {
            let oid = u16::try_from(c).unwrap().saturating_add(1);
            a.sent_log.insert(c, FlowClass::Bulk, 1000);
            a.retx
                .put(c, vec![0xA5; 1000], FlowClass::Bulk, oid, now_ms);
        }
    }

    /// #312: a NACK repeated to survive report loss must not be answered twice
    /// while the first repair is in flight, but must be once it is overdue.
    #[test]
    fn repeated_nack_is_answered_once_per_round_trip() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        stock_retx(&mut a, 2, 0);
        a.rtt.on_send(1, 0);
        // Round trip of 100 ms, and the first NACK for counter 0.
        assert_eq!(
            feed_report(&mut a, &mut b, 1, vec![0], 100),
            1,
            "k=1 now..."
        );
        assert_eq!(a.copy_line.len(), 1, "...and one copy owed behind it");
        let mut first = Vec::new();
        a.take_copies(100 + ONE_COPY, &mut first);
        assert_eq!(first.len(), 1);
        assert_eq!(a.rtt.srtt_ms(), Some(100));
        assert_eq!(feed_report(&mut a, &mut b, 1, vec![0], 110), 0);
        assert_eq!(feed_report(&mut a, &mut b, 1, vec![0], 174), 0);
        assert_eq!(
            feed_report(&mut a, &mut b, 1, vec![0], 175),
            1,
            "overdue repair is re-sent at once..."
        );
        assert_eq!(a.copy_line.len(), 2, "...with two copies owed behind it");
        assert!(a.copy_line.is_pending(0));
        // A NACK while the copies are owed waits for them.
        a.retx.mark_retransmitted(0, 0);
        assert_eq!(feed_report(&mut a, &mut b, 1, vec![0], 176), 0);
        let mut out = Vec::new();
        a.take_copies(crate::copy_line::copy_due_ms(175, 1, 2), &mut out);
        assert_eq!(out.len(), 1, "the first copy after half the gap...");
        a.take_copies(175 + ONE_COPY, &mut out);
        assert_eq!(
            out.len(),
            2,
            "...the second all of it, inside the peer's grace"
        );
        assert!(out.iter().all(|d| d.fate == 1), "copies of object 1");
        assert_eq!(a.arq_retx_count, 2);
        assert_eq!(
            a.transport.retransmit_symbols(),
            5,
            "1 + 1 copy, then 1 + 2 copies"
        );
    }

    /// #570: a copy on the line holds a NACK back only if it goes out as a
    /// plain copy; one that may go out as an RLNC repair does not promise
    /// its packet, so the NACK is answered.
    #[test]
    fn a_pending_copy_that_may_go_out_as_rlnc_holds_no_nack_back() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        stock_retx(&mut a, 1, 0);
        let _ = a.copy_line.schedule(0, 1, false, 0);
        assert!(a.copy_line.is_pending(0));
        assert_eq!(
            feed_report(&mut a, &mut b, 0, vec![0], 0),
            0,
            "RS: the copy answers"
        );
        // RLNC in use, but the packet is not kept: still a plain copy.
        a.fec_offer = FecCodec::Rlnc;
        a.transport.set_fec_codec(FecCodec::Rlnc);
        assert_eq!(feed_report(&mut a, &mut b, 0, vec![0], 0), 0, "not kept");
        a.rlnc_tx.mark_active(0);
        let _ = a.rlnc_tx.keep(0, false, 1, &[0xA5; 1000], true, 0);
        a.transport.set_fec_codec(FecCodec::Rs);
        assert_eq!(
            feed_report(&mut a, &mut b, 0, vec![0], 0),
            0,
            "peer without RLNC"
        );
        a.transport.set_fec_codec(FecCodec::Rlnc);
        assert!(a.copy_line.is_pending(0));
        assert_eq!(
            feed_report(&mut a, &mut b, 0, vec![0], 0),
            1,
            "RLNC: answered"
        );
    }

    /// #570: a retransmission's copy is always a plain copy: it holds the
    /// NACK back even with RLNC in use.
    #[test]
    fn a_pending_retransmission_copy_holds_a_nack_back_with_rlnc() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        stock_retx(&mut a, 1, 0);
        a.fec_offer = FecCodec::Rlnc;
        a.transport.set_fec_codec(FecCodec::Rlnc);
        a.rlnc_tx.mark_active(0);
        let _ = a.rlnc_tx.keep(0, false, 1, &[0xA5; 1000], true, 0);
        let _ = a.copy_line.schedule(0, 1, true, 0);
        assert_eq!(feed_report(&mut a, &mut b, 0, vec![0], 0), 0);
    }

    /// #522: a one-symbol packet's copy waits on the copy line for
    /// `MIN_DEPTH` more packets, then goes out behind the packet that made it
    /// due, and decodes on its own at the peer.
    #[test]
    fn a_copy_goes_out_depth_packets_later_and_decodes_alone() {
        use crate::copy_line::MIN_DEPTH;
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.transport.set_fec_repair_ratio(1.0);
        let first = vec![0x11u8; 300];
        let mut out = Vec::new();
        a.on_tun_into(&first, 0, &mut out);
        assert_eq!(out.len(), 1, "the packet alone; its copy is owed");
        assert!(a.copy_line.is_pending(0));
        assert_eq!(a.next_copy_due_ms(), Some(ONE_COPY));
        let original = out.remove(0);
        for i in 1..MIN_DEPTH {
            a.on_tun_into(&[0x22u8; 300], 0, &mut out);
            assert_eq!(
                out.len(),
                usize::try_from(i).unwrap(),
                "no copy yet after {i}"
            );
        }
        a.on_tun_into(&[0x22u8; 300], 0, &mut out);
        let n = usize::try_from(MIN_DEPTH).unwrap();
        assert_eq!(out.len(), n + 1, "the first copy is due");
        let copy = out.pop().unwrap();
        assert_eq!(copy.fate, original.fate, "a copy of the first packet");
        assert_ne!(copy.bytes, original.bytes, "a repair symbol, not a resend");
        assert!(!a.copy_line.is_pending(0));
        // The packet is lost; its copy alone delivers it.
        match b.on_udp_datagram(&copy.bytes, 1) {
            Outcome::TunWrite(payload) => assert_eq!(payload, &first[..]),
            _ => panic!("the copy must decode on its own"),
        }
        assert_eq!(
            a.transport.retransmit_symbols(),
            0,
            "a copy is not a retransmission"
        );
    }

    #[test]
    fn bare_sends_keep_pending_and_framed_copy_hints() {
        let (mut a, _) = dataplane_pair(TunnelMode::L3Tun, false);
        let hint = Arc::new(AtomicU64::new(u64::MAX));
        a.share_copy_hint(Arc::clone(&hint));
        a.object_sent(0, 0, 100);
        assert_eq!(hint.load(Ordering::Relaxed), u64::MAX);

        stock_retx(&mut a, 1, 100);
        a.object_sent(0, 1, 100);
        assert_eq!(hint.swap(u64::MAX, Ordering::Relaxed), 100 + ONE_COPY);
        a.object_sent(1, 0, 101);
        assert_eq!(hint.swap(u64::MAX, Ordering::Relaxed), 100 + ONE_COPY);

        // The copy comes due on a packet that owes no copy of its own.
        a.object_sent(2, 0, 100 + ONE_COPY);
        assert_eq!(hint.swap(u64::MAX, Ordering::Relaxed), 0);
        assert!(a.copy_line.is_empty());
        assert_eq!(a.copy_out.len(), 1);
        // The manager may consume its hint before draining that frame.
        a.object_sent(3, 0, 101 + ONE_COPY);
        assert_eq!(hint.load(Ordering::Relaxed), 0);
        assert_eq!(a.copy_out.len(), 1);
    }

    /// #522: only a packet owing a copy, or of an ARQ class, is kept for
    /// resending: a Default datagram without one is not.
    #[test]
    fn only_packets_owing_copies_or_arq_are_kept() {
        let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);
        let inner = vec![0x44u8; 200];
        let mut out = Vec::new();
        a.on_tun_into(&inner, 10, &mut out);
        assert_eq!(out.len(), 1);
        assert!(
            a.retx.get(0, 10).is_none(),
            "Default, no copy owed: not kept"
        );
        a.transport.set_fec_repair_ratio(1.0);
        a.on_tun_into(&inner, 11, &mut out);
        assert!(a.retx.get(1, 11).is_some(), "a copy owed: kept to build it");
    }

    /// #522: a packet and its first copy lost, the second copy fills the gap.
    /// It is a repair, so the grace stays where it was however late it lands
    /// (on time, or past 80% of the grace and past the grace itself, as a
    /// loaded sender can make it); widened, the grace would hold back every
    /// loss report after it. The original turning up after it is a
    /// duplicate: dropped, not delivered twice, and no widening either.
    #[test]
    fn a_copy_filling_a_gap_never_widens_the_receivers_grace() {
        for delay in [0u64, 1, 4, 6] {
            let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
            a.transport.set_fec_repair_ratio(1.0);
            let mut out = Vec::new();
            for (i, tag) in [0x50u8, 0x51, 0x52].into_iter().enumerate() {
                a.on_tun_into(&[tag; 200], 100, &mut out);
                assert_eq!(out.len(), i + 1);
            }
            // Owe packet 1 two copies, as proactive protection at 4% loss or
            // a repeated retransmission does.
            a.copy_line.clear();
            a.copy_line.schedule(1, 2, false, 100);
            // Packet 1 is lost; packet 2 reveals the gap.
            for dg in [&out[0], &out[2]] {
                assert!(matches!(
                    b.on_udp_datagram(&dg.bytes, 100),
                    Outcome::TunWrite(_)
                ));
            }
            // A 62 ms path, so the grace may widen (it is capped at the
            // round trip).
            b.detector.set_round_trip(Some(62), Some(62));
            let base = b.detector.grace_ms();
            assert_eq!(base, BASE_REORDER_GRACE_MS);
            // Nothing more is sent: the copies go on time alone.
            let fate = out[1].fate;
            let mut copies = Vec::new();
            let mut at = 100;
            while copies.len() < 2 {
                at += 1;
                assert!(at < 200, "copies never released");
                a.take_copies(at, &mut copies);
            }
            assert!(copies.iter().all(|d| d.fate == fate), "copies of packet 1");
            // Copy 1 is lost too; copy 2 delivers packet 1, `delay` ms late.
            let land = at + delay;
            if land - 100 >= base {
                // Past the grace the gap is reported first.
                let _ = b.tick(land);
            }
            match b.on_udp_datagram(&copies[1].bytes, land) {
                Outcome::TunWrite(payload) => assert_eq!(payload, &[0x51u8; 200][..]),
                _ => panic!("the second copy must decode on its own"),
            }
            assert_eq!(
                b.detector.grace_ms(),
                base,
                "copy 2 at {} ms widened the grace",
                land - 100
            );
            assert!(
                matches!(b.on_udp_datagram(&out[1].bytes, land + 1), Outcome::None),
                "the late original is a duplicate"
            );
            assert_eq!(b.detector.grace_ms(), base, "the late original widened it");
        }
    }

    /// #522: an original (a source symbol) still widens the grace when it
    /// turns up late, sooner than any repair could, and a duplicate of a
    /// delivered original changes nothing, as before.
    #[test]
    fn a_late_original_still_widens_the_receivers_grace() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        let mut out = Vec::new();
        for tag in [0x70u8, 0x71, 0x72] {
            a.on_tun_into(&[tag; 200], 100, &mut out);
        }
        assert_eq!(out.len(), 3, "no copies");
        for dg in [&out[0], &out[2]] {
            assert!(matches!(
                b.on_udp_datagram(&dg.bytes, 100),
                Outcome::TunWrite(_)
            ));
        }
        b.detector.set_round_trip(Some(62), Some(62));
        let base = b.detector.grace_ms();
        // Past the grace packet 1 is reported; 1 ms later it turns up.
        let _ = b.tick(100 + base);
        assert!(matches!(
            b.on_udp_datagram(&out[1].bytes, 106),
            Outcome::TunWrite(_)
        ));
        let widened = b.detector.grace_ms();
        assert!(widened > base, "an original 6 ms late must widen the grace");
        assert!(matches!(
            b.on_udp_datagram(&out[1].bytes, 107),
            Outcome::None
        ));
        assert_eq!(b.detector.grace_ms(), widened, "a duplicate changed it");
    }

    /// #522: the receiver tells copies from originals by the symbol alone.
    #[test]
    fn copies_read_as_repair_and_originals_do_not() {
        let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.transport.set_fec_repair_ratio(1.0);
        let mut out = Vec::new();
        a.on_tun_into(&[0x60; 200], 100, &mut out);
        a.copy_line.clear();
        a.copy_line.schedule(0, 2, false, 100);
        let mut copies = Vec::new();
        a.take_copies(200, &mut copies);
        assert_eq!(copies.len(), 2);
        let symbol = |dg: &[u8]| {
            let frame = a
                .send_codec
                .deframe_borrowed(&dg[1..])
                .expect("our own frame");
            wire_glue::frame_ref_to_symbol(&frame).expect("a symbol").0
        };
        assert!(!symbol(&out[0].bytes).is_repair(), "the original");
        for c in &copies {
            assert!(symbol(&c.bytes).is_repair(), "a copy");
        }
    }

    /// #522: with nothing more to send, a copy goes once its gap has passed,
    /// through `take_copies`; a packet the buffer let go gets none.
    #[test]
    fn a_copy_goes_after_its_gap_and_needs_the_buffered_packet() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.transport.set_fec_repair_ratio(1.0);
        let inner = vec![0x33u8; 200];
        let mut out = Vec::new();
        a.on_tun_into(&inner, 100, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(a.next_copy_due_ms(), Some(100 + ONE_COPY));
        let mut copies = Vec::new();
        a.take_copies(100 + ONE_COPY - 1, &mut copies);
        assert!(copies.is_empty(), "not yet");
        a.take_copies(100 + ONE_COPY, &mut copies);
        assert_eq!(copies.len(), 1);
        assert_eq!(a.next_copy_due_ms(), None);
        match b.on_udp_datagram(&copies[0].bytes, 101) {
            Outcome::TunWrite(payload) => assert_eq!(payload, &inner[..]),
            _ => panic!("the copy must decode on its own"),
        }
        // A copy whose packet the buffer has let go (TTL) is dropped.
        a.on_tun_into(&inner, 200, &mut out);
        let mut none = Vec::new();
        a.take_copies(200 + RETX_BUFFER_TTL_MS + 1, &mut none);
        assert!(none.is_empty());
        assert!(a.copy_line.is_empty());
        // A built copy not yet taken counts as due now.
        a.on_tun_into(&inner, 300, &mut out);
        a.release_copies(300 + ONE_COPY);
        assert_eq!(a.next_copy_due_ms(), Some(0));
    }

    /// #522: the pipeline planner keeps the plaintext; a copy is sealed under
    /// the packet's own counter and step, and decodes at the peer.
    #[test]
    fn a_pipeline_copy_is_sealed_from_the_kept_plaintext() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.transport.set_fec_repair_ratio(1.0);
        let mut inner = vec![0u8; 120];
        inner[0] = 0x45;
        inner[2..4].copy_from_slice(&120u16.to_be_bytes());
        inner[9] = 17;
        let item = a.prepare_outbound_item(&inner, 0, 10).unwrap();
        assert_eq!(item.repair, 0);
        let mut copies = Vec::new();
        a.take_copies(10 + ONE_COPY, &mut copies);
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].fate, item.object_id);
        match b.on_udp_datagram(&copies[0].bytes, 11) {
            Outcome::TunWrite(payload) => assert_eq!(payload, &inner[..]),
            _ => panic!("the copy must decode on its own"),
        }
        // Resealing reproduces the packet the pool or a worker would seal.
        let (ct, class, oid) = a.sealed_for_resend(0, 10).expect("kept");
        assert_eq!(ct.len(), inner.len() + 16);
        assert_eq!((class, oid), (item.class, item.object_id));
        assert!(a.sealed_for_resend(99, 10).is_none(), "never sent");
    }

    /// #522: reports of long loss runs space copies further apart.
    #[test]
    fn loss_runs_in_reports_deepen_the_copy_line() {
        use crate::copy_line::MIN_DEPTH;
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        stock_retx(&mut a, 2_000, 0);
        assert_eq!(a.copy_line.depth(), MIN_DEPTH);
        for i in 0..100u64 {
            let run: Vec<u64> = (i * 10..i * 10 + 8).collect();
            feed_report(&mut a, &mut b, 1_999, run, 1 + i);
        }
        assert!(a.copy_line.depth() > MIN_DEPTH, "{}", a.copy_line.depth());
    }

    /// A repeated NACK is a request, not evidence of more loss.
    #[test]
    fn repeated_nack_does_not_inflate_measured_loss() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        stock_retx(&mut a, 100, 0);
        feed_report(&mut a, &mut b, 99, vec![7], 10);
        let after_first = a.bulk_repair_ratio();
        for i in 0..20u64 {
            let c = 100 + i;
            a.sent_log.insert(c, FlowClass::Bulk, 1000);
            feed_report(&mut a, &mut b, c, vec![7], 20 + i);
        }
        assert!(
            a.bulk_repair_ratio() < after_first,
            "parity must decay while nothing new is lost"
        );
    }

    /// Repair traffic is bounded by traffic sent, so a congested path is not
    /// answered with ever more load.
    #[test]
    fn retransmissions_stop_at_the_budget_and_resume_as_it_is_earned() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        let nacks = 64;
        stock_retx(&mut a, 2_000, 0);
        let mut sent = 0;
        for i in 0..20u64 {
            let missing = (i * nacks..(i + 1) * nacks).collect();
            sent += feed_report(&mut a, &mut b, 1_999, missing, 1 + i);
        }
        // Each retransmission is charged for itself and its copy; the copy
        // waits on the copy line.
        let per = RETX_COST_PER_SYMBOL * (1 + RETX_REPAIR_FIRST);
        assert_eq!(
            sent,
            usize::try_from(RETX_BUDGET_START / per).unwrap(),
            "exactly the starting budget"
        );
        assert_eq!(
            a.copy_line.len() + a.copy_out.len(),
            sent,
            "one copy per retransmission, owed or due"
        );
        assert_eq!(feed_report(&mut a, &mut b, 1_999, vec![1_990], 50), 0);

        // Five packets sent earn the two symbols of one retransmission. The
        // owed copies go out behind them, and earn nothing.
        let mut out = Vec::new();
        let mut inner = vec![0u8; 60];
        inner[0] = 0x45;
        for _ in 0..5 {
            a.on_tun_into(&inner, 60, &mut out);
        }
        assert_eq!(out.len(), 5 + sent, "five packets, then every copy due");
        assert_eq!(feed_report(&mut a, &mut b, 1_999, vec![1_990], 70), 1);
        assert_eq!(feed_report(&mut a, &mut b, 1_999, vec![1_991], 71), 0);
    }

    /// Gaps wait for a repair round trip only while one could be coming.
    #[test]
    fn reorder_hold_follows_rtt_only_while_something_is_repairable() {
        let floor = yip_transport::reorder::DEFAULT_REORDER_DEADLINE_MS;
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.refresh_reorder_hold();
        assert_eq!(a.reorder_buffer.deadline_ms(), floor);

        a.detector.on_seen(0, 0);
        a.detector.on_delivered(0);
        a.detector.on_seen(2, 0);
        a.detector.on_delivered(2);
        a.refresh_reorder_hold();
        assert_eq!(
            a.reorder_buffer.deadline_ms(),
            floor,
            "round trip not yet known"
        );

        a.rtt.on_send(1, 0);
        feed_report(&mut a, &mut b, 1, vec![], 50);
        a.refresh_reorder_hold();
        // srtt 50, var 25 -> upper 150; 50 + 2 * 150 + slack.
        assert_eq!(
            a.reorder_buffer.deadline_ms(),
            350 + REPAIR_HOLD_SLACK_MS,
            "repair plus two retries"
        );

        a.detector.on_delivered(1);
        a.refresh_reorder_hold();
        assert_eq!(a.reorder_buffer.deadline_ms(), floor, "nothing to wait for");
    }

    /// After a rekey the new epoch keeps a repair hold for the gaps the old
    /// one is still waiting on, sized by the round trip it carried over.
    #[test]
    fn adopted_epoch_holds_for_the_old_epochs_repairs() {
        let floor = yip_transport::reorder::DEFAULT_REORDER_DEADLINE_MS;
        let (mut old, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        old.rtt.on_send(1, 0);
        feed_report(&mut old, &mut b, 1, vec![], 50);
        old.detector.on_seen(0, 0);
        old.detector.on_delivered(0);
        old.detector.on_seen(2, 0);
        old.detector.on_delivered(2);

        let (mut new, _) = dataplane_pair(TunnelMode::L3Tun, false);
        new.adopt_path_state(&mut old);
        assert_eq!(
            new.reorder_buffer.deadline_ms(),
            350 + REPAIR_HOLD_SLACK_MS,
            "the old epoch still waits on counter 1"
        );
        new.set_held_for_previous(false);
        assert_eq!(
            new.reorder_buffer.deadline_ms(),
            floor,
            "nothing left to wait for"
        );

        // An old epoch with nothing outstanding leaves no hold behind.
        let (mut done, mut d) = dataplane_pair(TunnelMode::L3Tun, false);
        done.rtt.on_send(1, 0);
        feed_report(&mut done, &mut d, 1, vec![], 50);
        let (mut next, _) = dataplane_pair(TunnelMode::L3Tun, false);
        next.adopt_path_state(&mut done);
        assert_eq!(next.reorder_buffer.deadline_ms(), floor);
    }

    #[test]
    fn adopted_epoch_preserves_loss_ratio_and_feedback_interval() {
        let (mut old, _b) = dataplane_pair(TunnelMode::L3Tun, false);
        for _ in 0..10 {
            old.transport.observe_loss(FlowClass::Bulk, 0.10);
        }
        old.gap_feedback_interval_ms = 42;
        let old_ratio = old.transport.bulk_repair_ratio();
        assert!(
            old_ratio > 0.0,
            "expected non-zero bulk repair ratio after loss"
        );

        let (mut new, _) = dataplane_pair(TunnelMode::L3Tun, false);
        new.adopt_path_state(&mut old);
        assert!((new.transport.bulk_repair_ratio() - old_ratio).abs() < 1e-6);
        assert_eq!(new.gap_feedback_interval_ms, 42);
    }

    /// #560 review: with FEC off, a packet the peer reports lost is resent
    /// alone, with no repair symbol; with FEC on it carries one.
    #[test]
    fn a_resend_under_fec_off_carries_no_repair_symbol() {
        // Datagrams resent, and whether a copy is owed besides.
        let resent = |off: bool, len: u16| -> (usize, bool) {
            let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
            if off {
                a.transport.set_fec_off();
            }
            let mut p = vec![7u8; usize::from(len)];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&len.to_be_bytes());
            p[9] = 6; // TCP: Bulk, with ARQ
            let dgs = a.on_tun_packet(&p, 0).to_vec();
            // Past any copy of the packet itself.
            a.take_copies(40, &mut Vec::new());
            let c0 = split_wire_counter(data_wire_counter(&dgs[0])).0;
            let report = yip_transport::LossReport {
                delivered_count: 0,
                high_counter: c0 + 1,
                missing: vec![c0],
            };
            let sealed = b
                .session
                .seal(&ControlFrame::Feedback(report).encode())
                .unwrap();
            let mut fb = vec![PacketType::Control as u8];
            fb.extend_from_slice(&sealed.counter.to_be_bytes());
            fb.extend_from_slice(&sealed.ciphertext);
            a.retx_budget = RETX_BUDGET_MAX;
            let n = match a.on_udp_datagram(&fb, 51) {
                Outcome::Send(out) => out.len(),
                _ => 0,
            };
            assert_eq!(a.fec_adaptive_status().retransmits_tx, Some(1));
            (n, a.next_copy_due_ms().is_some())
        };
        // One symbol once sealed: on, the repair is a copy sent later.
        assert_eq!(resent(true, 1150), (1, false), "off: no copy owed");
        assert_eq!(resent(false, 1150), (1, true), "on: a copy owed");
        let ((off, _), (on, _)) = (resent(true, 1200), resent(false, 1200));
        assert!(off >= 1, "resent");
        assert_eq!(
            on,
            off + RETX_REPAIR_FIRST as usize,
            "off: the object alone"
        );
    }

    /// #560: the handshakes now apply the node's FEC setting to every new
    /// session (relayed ones had none). With the default preset that must
    /// change nothing on the wire: the same datagrams, of the same sizes,
    /// for a SYN, a full-size TCP packet and a small UDP one.
    #[test]
    fn the_default_fec_setting_changes_nothing_on_a_new_session() {
        let mut syn = vec![0u8; 40];
        syn[0] = 0x45;
        syn[2..4].copy_from_slice(&40u16.to_be_bytes());
        syn[9] = 6;
        syn[32] = 0x50;
        syn[33] = 0x02;
        let mut bulk = vec![7u8; 1200];
        bulk[0] = 0x45;
        bulk[2..4].copy_from_slice(&1200u16.to_be_bytes());
        bulk[9] = 6;
        bulk[32] = 0x50;
        bulk[33] = 0x10;
        let mut udp = vec![3u8; 200];
        udp[0] = 0x45;
        udp[2..4].copy_from_slice(&200u16.to_be_bytes());
        udp[9] = 17;
        let wire = |apply: bool| {
            let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);
            if apply {
                a.apply_fec_config(&yip_proto::control::FecConfig::default());
            }
            let sizes: Vec<Vec<usize>> = [&syn, &bulk, &udp, &bulk, &syn]
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    a.on_tun_packet(p, 10 * i as u64)
                        .iter()
                        .map(|d| d.bytes.len())
                        .collect()
                })
                .collect();
            (sizes, a.fec_adaptive_status())
        };
        assert_eq!(wire(true), wire(false));
    }

    /// An ARQ repair is cut at the symbol size the object was sent at, not the
    /// current one: the receiver already holds part of the object.
    #[test]
    fn arq_repair_after_a_symbol_size_change_still_decodes() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        let tcp = |len: u16, fill: u8| {
            let mut p = vec![fill; usize::from(len)];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&len.to_be_bytes());
            p[9] = 6; // TCP: Bulk, with ARQ
            p
        };
        a.transport.set_symbol_size(1320);
        let dgs = a.on_tun_packet(&tcp(2000, 1), 0).to_vec();
        assert!(dgs.len() >= 2, "a multi-symbol object");
        // Only the first symbol arrives, then a later packet whole.
        assert!(!delivers(&mut b, &dgs[..1], 1));
        a.transport.set_symbol_size(1120);
        let later = a.on_tun_packet(&tcp(100, 2), 1).to_vec();
        assert!(delivers(&mut b, &later, 2));
        // B asks for the object again.
        let c0 = split_wire_counter(data_wire_counter(&dgs[0])).0;
        let report = yip_transport::LossReport {
            delivered_count: 1,
            high_counter: c0 + 1,
            missing: vec![c0],
        };
        let sealed = b
            .session
            .seal(&ControlFrame::Feedback(report).encode())
            .unwrap();
        let mut fb = vec![PacketType::Control as u8];
        fb.extend_from_slice(&sealed.counter.to_be_bytes());
        fb.extend_from_slice(&sealed.ciphertext);
        a.retx_budget = RETX_BUDGET_MAX;
        let repairs: Vec<yip_io::poll::EgressDatagram> = match a.on_udp_datagram(&fb, 51) {
            Outcome::Send(out) => out.to_vec(),
            _ => Vec::new(),
        };
        assert!(!repairs.is_empty(), "A repairs the object");
        assert!(delivers(&mut b, &repairs, 52), "B decodes it");
    }

    /// PLPMTUD failing a tier at or below the symbol size starts a check of
    /// the size the data uses, with no data lost first; failing one above it
    /// (1530 on a 1500-byte link, at the default 1448) does not.
    #[test]
    fn failed_plpmtud_tier_below_the_symbol_size_starts_a_check() {
        let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.transport.set_symbol_size(1448);
        a.configured_symbol_size = 1448;
        // Only small packets sent so far: the check still covers what the
        // TUN can send, a 1400-byte packet.
        a.sent_log.insert(1, FlowClass::Ack, 60);
        a.plpmtu_tier_failed(1530);
        assert!(a.blackhole_check(10).is_none(), "1530 is above 1448");
        a.plpmtu_tier_failed(1436);
        let probes = a.blackhole_check(10).expect("check starts");
        let ControlFrame::MtuProbe {
            target_symbol_size, ..
        } = &probes[0]
        else {
            panic!("probe");
        };
        // The probe is as large as the data: a 1416-byte object.
        assert_eq!(*target_symbol_size, yip_transport::plpmtu::probe_len(1416));
    }

    /// A rekey keeps what the old epoch learned of the path MTU (#536).
    #[test]
    fn adopted_epoch_keeps_the_black_hole_fallback() {
        let (mut old, mut b) = pair_for_black_hole();
        report_large_lost(&mut old, &mut b, 64, 1416, 100);
        let _ = run_black_hole_check(&mut old, &mut b, 100, 1400, 4);
        assert_eq!(old.transport.symbol_size(), 1120);
        let (mut new, _) = dataplane_pair(TunnelMode::L3Tun, false);
        new.transport.set_symbol_size(1448);
        new.adopt_path_state(&mut old);
        assert_eq!(new.transport.symbol_size(), 1120);
        assert_eq!(new.plpmtu, old.plpmtu);
        assert_eq!(new.pmtu.tun_mtu(), 1184);
    }

    /// Widen `dp`'s loss detector grace by filling a gap 30 ms late, leaving
    /// counter 101's object outstanding.
    fn widen_grace(dp: &mut DataPlane, at_ms: u64) {
        dp.detector.on_seen(100, at_ms);
        dp.detector.on_seen(102, at_ms);
        dp.detector.on_seen(101, at_ms + 30);
    }

    /// A gap is only declared lost after the detector's grace, so a repair
    /// comes that much later: the hold covers the widened part too.
    #[test]
    fn reorder_hold_includes_the_widened_grace() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.rtt.on_send(1, 0);
        feed_report(&mut a, &mut b, 1, vec![], 50);
        widen_grace(&mut a, 100);
        let excess = a.detector.excess_grace_ms();
        assert!(excess > 0, "the detector widened");
        a.refresh_reorder_hold();
        assert_eq!(
            a.reorder_buffer.deadline_ms(),
            350 + REPAIR_HOLD_SLACK_MS + excess
        );
    }

    /// A new address is a new path: what the old one taught about reordering
    /// does not apply, and the grace stays at its base until the new round trip
    /// is measured.
    #[test]
    fn address_change_resets_the_reordering_grace() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.rtt.on_send(1, 0);
        feed_report(&mut a, &mut b, 1, vec![], 50);
        widen_grace(&mut a, 100);
        assert!(a.detector.grace_ms() > 5);
        a.set_peer_addr("203.0.113.99:51820".parse().unwrap());
        assert_eq!(a.detector.excess_grace_ms(), 0);
        widen_grace(&mut a, 200);
        assert_eq!(a.detector.excess_grace_ms(), 0, "no round trip yet");
    }

    /// A rekey keeps the path, so the new epoch keeps the grace the old one
    /// learned instead of NACKing the same reordering all over again.
    #[test]
    fn adopted_epoch_keeps_the_reordering_grace() {
        let (mut old, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        old.rtt.on_send(1, 0);
        feed_report(&mut old, &mut b, 1, vec![], 50);
        widen_grace(&mut old, 100);
        let grace = old.detector.grace_ms();
        assert!(grace > 5);
        let (mut new, _) = dataplane_pair(TunnelMode::L3Tun, false);
        new.adopt_path_state(&mut old);
        assert_eq!(new.detector.grace_ms(), grace);
        let (_, mut different) = dataplane_pair(TunnelMode::L3Tun, false);
        assert_ne!(different.peer_addr, old.peer_addr);
        different.adopt_path_state(&mut old);
        assert_eq!(different.detector.excess_grace_ms(), 0);
    }

    /// The hold is capped, and not applied at all past the longest round trip
    /// worth waiting out.
    #[test]
    fn reorder_hold_has_limits() {
        let floor = yip_transport::reorder::DEFAULT_REORDER_DEADLINE_MS;
        for (min, then, want) in [
            (MAX_REPAIR_RTT_MS, 3_000, MAX_REPAIR_HOLD_MS),
            (MAX_REPAIR_RTT_MS + 1, 3_000, floor),
        ] {
            let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
            a.rtt.on_send(1, 0);
            feed_report(&mut a, &mut b, 1, vec![], min);
            a.rtt.on_send(2, min + 1);
            feed_report(&mut a, &mut b, 2, vec![], min + 1 + then);
            assert_eq!(a.repair_hold_ms(), want, "minimum round trip {min} ms");
        }
    }

    /// More losses than one report carries go out together; more than one
    /// emission carries shortens the wait for the next.
    #[test]
    fn loss_backlog_sends_several_reports_at_once() {
        let per_emission = u64::try_from(MAX_NACK * MAX_REPORTS_PER_EMISSION).unwrap();
        for (holes, reports, interval) in [
            (1, 1, MIN_GAP_FEEDBACK_INTERVAL_MS),
            (100, 2, MIN_GAP_FEEDBACK_INTERVAL_MS),
            (
                per_emission + 1,
                MAX_REPORTS_PER_EMISSION,
                MIN_BACKLOG_FEEDBACK_INTERVAL_MS,
            ),
        ] {
            let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);
            for c in [0, holes + 1] {
                a.detector.on_seen(c, 0);
                a.detector.on_delivered(c);
            }
            assert!(a.emit_feedback_into_scratch(10));
            assert_eq!(a.tick_scratch.len(), reports, "{holes} holes");
            assert_eq!(a.gap_feedback_interval_ms, interval, "{holes} holes");
        }
    }

    /// Feedback is broadcast to every shard. One shard's counters say nothing
    /// about another's round trip or loss window.
    #[test]
    fn feedback_about_another_shards_counters_is_not_used_for_timing() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.set_shard(1, 4);
        b.set_shard(0, 4);
        a.rtt.on_send(5, 0);
        a.sent_log.insert(5, FlowClass::Bulk, 1000);

        feed_report(&mut a, &mut b, 8_002, vec![], 30);
        assert_eq!(a.rtt.srtt_ms(), None);
        assert_eq!(a.last_loss_report_high, 0);

        feed_report(&mut a, &mut b, 5, vec![], 50);
        assert_eq!(a.rtt.srtt_ms(), Some(50));
        assert_eq!(a.last_loss_report_high, 5);
    }

    fn types(sent: &[yip_io::poll::EgressDatagram]) -> Vec<u8> {
        sent.iter().map(|d| d.bytes[0]).collect()
    }

    /// Run `b`'s shard count message, if one is due, into `a`.
    fn advertise(b: &mut DataPlane, a: &mut DataPlane, now_ms: u64) -> bool {
        let sent = b.tick(now_ms).map(<[_]>::to_vec).unwrap_or_default();
        for dg in &sent {
            let _ = a.on_udp_datagram(&dg.bytes, now_ms);
        }
        a.peer_shards.is_some_and(|(_, at)| at == now_ms)
    }

    #[test]
    fn data_is_steered_only_to_a_peer_with_as_many_shards() {
        let (data, steered) = (PacketType::Data as u8, PacketType::SteeredData as u8);
        for (ours, theirs, want) in [(4, 4, steered), (4, 2, data), (2, 4, data)] {
            let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
            a.set_shard(1, ours);
            b.set_shard(0, theirs);
            assert_eq!(
                types(a.on_tun_packet(&[0; 100], 0)),
                [data],
                "not yet known"
            );
            assert!(advertise(&mut b, &mut a, 10));
            let sent = a.on_tun_packet(&[1; 100], 11).to_vec();
            assert_eq!(types(&sent), [want], "{ours} and {theirs} shards");
            assert!(matches!(
                b.on_udp_datagram(&sent[0].bytes, 12),
                Outcome::TunWrite(_)
            ));
        }
    }

    #[test]
    fn a_single_shard_neither_steers_nor_advertises() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        assert!(!advertise(&mut b, &mut a, 10_000));
        a.peer_shards = Some((1, 10_000));
        let sent = a.on_tun_packet(&[0; 100], 10_001).to_vec();
        assert_eq!(types(&sent), [PacketType::Data as u8]);
    }

    #[test]
    fn a_shard_count_is_repeated_expires_and_follows_a_rekey() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.set_shard(1, 4);
        b.set_shard(0, 4);
        assert!(advertise(&mut b, &mut a, 10));
        assert!(!b.shards_due(10 + SHARDS_INTERVAL_MS - 1));
        assert!(b.shards_due(10 + SHARDS_INTERVAL_MS));
        assert!(!a.shards_due(1_000_000), "only shard 0 tells the peer");

        let last = 10 + PEER_SHARDS_TTL_MS - 1;
        assert_eq!(a.data_type(last), PacketType::SteeredData);
        assert_eq!(a.data_type(last + 1), PacketType::Data);

        let (mut next, _) = dataplane_pair(TunnelMode::L3Tun, false);
        next.set_shard(1, 4);
        assert_eq!(next.data_type(11), PacketType::Data);
        next.inherit_peer_shards(&a);
        assert_eq!(next.data_type(11), PacketType::SteeredData);
    }

    /// Tick `from` at `now_ms` and hand what it sends to `to`, unless `lose`.
    /// Returns how many datagrams `from` sent, and how many `to` sent back.
    fn tick_to(
        from: &mut DataPlane,
        to: &mut DataPlane,
        now_ms: u64,
        lose: bool,
    ) -> (usize, usize) {
        let sent = from.tick(now_ms).map(<[_]>::to_vec).unwrap_or_default();
        let mut back = 0;
        if !lose {
            for dg in &sent {
                back += match to.on_udp_datagram(&dg.bytes, now_ms) {
                    Outcome::Send(p)
                    | Outcome::TunWriteThenSend(_, p)
                    | Outcome::TunWriteBatchThenSend(_, p) => p.len(),
                    _ => 0,
                };
            }
        }
        (sent.len(), back)
    }

    /// Make both sessions active: each sends the other a data packet.
    fn activate(a: &mut DataPlane, b: &mut DataPlane, now_ms: u64) {
        for dg in a.on_tun_packet(&[0x45u8; 60], now_ms).to_vec() {
            let _ = b.on_udp_datagram(&dg.bytes, now_ms);
        }
        for dg in b.on_tun_packet(&[0x45u8; 60], now_ms).to_vec() {
            let _ = a.on_udp_datagram(&dg.bytes, now_ms);
        }
        assert!(a.is_active(now_ms) && b.is_active(now_ms));
    }

    fn knows_and_heard(dp: &DataPlane) -> bool {
        dp.peer_ratchets() && dp.peer_acked()
    }

    /// Exchange `Capabilities` between `a` and `b`, both active.
    fn exchange_capabilities(a: &mut DataPlane, b: &mut DataPlane, from_ms: u64) {
        activate(a, b, from_ms);
        for t in [from_ms + 10, from_ms + 20, from_ms + 30, from_ms + 40] {
            tick_to(a, b, t, false);
            tick_to(b, a, t, false);
        }
    }

    /// `Capabilities` tells the peer how many shards send, which it learns.
    #[test]
    fn capabilities_tell_the_peer_how_many_shards_send() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        assert_eq!(b.peer_shard_count(), None);
        a.set_shard(0, 4);
        exchange_capabilities(&mut a, &mut b, 100_000);
        assert_eq!(b.peer_shard_count(), Some(4));
        assert_eq!(a.peer_shard_count(), Some(1));
    }

    /// A peer that sends no `Capabilities` leaves the count unknown.
    #[test]
    fn a_legacy_peer_leaves_the_shard_count_unknown() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.set_ratchet_supported(false);
        exchange_capabilities(&mut a, &mut b, 100_000);
        assert_eq!(b.peer_shard_count(), None);
    }

    /// Sized for a single-shard peer, the replay state is one small window;
    /// unknown, it keeps the 840 classes.
    #[test]
    fn sizing_the_replay_for_one_shard_shrinks_it() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        let unknown = b.replay_heap_bytes();
        b.size_replay_for_peer(None);
        assert_eq!(b.replay_heap_bytes(), unknown);
        b.size_replay_for_peer(Some(1));
        assert!(
            b.replay_heap_bytes() * 50 < unknown,
            "{}",
            b.replay_heap_bytes()
        );
        // Packets still open, once each.
        let dgs = a.on_tun_packet(&[0x45u8; 60], 1_000).to_vec();
        let delivered = dgs
            .iter()
            .filter(|dg| !matches!(b.on_udp_datagram(&dg.bytes, 1_000), Outcome::None))
            .count();
        assert!(delivered > 0, "the first delivery opens");
        let replayed = dgs
            .iter()
            .filter(|dg| !matches!(b.on_udp_datagram(&dg.bytes, 1_001), Outcome::None))
            .count();
        assert_eq!(replayed, 0, "a replayed packet was delivered");
        // The count it was sized for stands in until the peer says its own.
        assert_eq!(b.peer_shard_count(), Some(1));
    }

    /// A shard count from the peer that disagrees with the one the replay
    /// state was sized for asks for a rekey, which sizes it afresh.
    #[test]
    fn a_shard_count_that_disagrees_with_the_sizing_wants_a_rekey() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        b.size_replay_for_peer(Some(2));
        assert!(!b.replay_mismatched(), "nothing heard yet");
        exchange_capabilities(&mut a, &mut b, 100_000);
        assert_eq!(b.peer_shard_count(), Some(1));
        assert!(b.replay_mismatched());

        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        b.size_replay_for_peer(Some(1));
        exchange_capabilities(&mut a, &mut b, 100_000);
        assert!(!b.replay_mismatched(), "the count agrees");
    }

    /// Tick both every second from `from_ms` for `intervals` keepalive
    /// intervals, delivering everything.
    fn idle_along(a: &mut DataPlane, b: &mut DataPlane, from_ms: u64, intervals: u64) -> u64 {
        let mut t = from_ms;
        while t < from_ms + intervals * IDLE_KEEPALIVE_MS {
            tick_to(a, b, t, false);
            tick_to(b, a, t, false);
            t += 1_000;
        }
        t
    }

    /// While data moves, the exchange takes the first tick and the next.
    #[test]
    fn capabilities_are_exchanged_on_first_tick() {
        const T: u64 = 100_000;
        for staggered in [true, false] {
            let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
            activate(&mut a, &mut b, T);
            // No keepalive is due: this is the active path alone.
            a.last_feedback_ms = T;
            b.last_feedback_ms = T;
            if staggered {
                tick_to(&mut a, &mut b, T + 10, false);
                tick_to(&mut b, &mut a, T + 20, false);
                tick_to(&mut a, &mut b, T + 30, false);
                tick_to(&mut b, &mut a, T + 40, false);
            } else {
                let from_a = a.tick(T + 10).map(<[_]>::to_vec).unwrap_or_default();
                let from_b = b.tick(T + 10).map(<[_]>::to_vec).unwrap_or_default();
                for dg in &from_a {
                    let _ = b.on_udp_datagram(&dg.bytes, T + 15);
                }
                for dg in &from_b {
                    let _ = a.on_udp_datagram(&dg.bytes, T + 15);
                }
                tick_to(&mut a, &mut b, T + 20, false);
                tick_to(&mut b, &mut a, T + 20, false);
            }
            assert!(knows_and_heard(&a), "a, staggered: {staggered}");
            assert!(knows_and_heard(&b), "b, staggered: {staggered}");
            // Nothing more to say, however long the session idles.
            let mut t = T + 50;
            while t < T + 6 * IDLE_KEEPALIVE_MS {
                assert!(!a.capabilities_due(t) && !b.capabilities_due(t), "{t}");
                tick_to(&mut a, &mut b, t, false);
                tick_to(&mut b, &mut a, t, false);
                t += 1_000;
            }
        }
    }

    /// An idle epoch says it in place of keepalives it sends anyway.
    #[test]
    fn idle_capability_exchange_adds_no_datagrams() {
        let run = |supported: bool| {
            let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
            a.set_ratchet_supported(supported);
            b.set_ratchet_supported(supported);
            let (mut from_a, mut from_b) = (0, 0);
            let mut t = 3_000;
            assert!(!a.is_active(t) && !b.is_active(t));
            while t < 3_000 + 6 * IDLE_KEEPALIVE_MS {
                let (sent, back) = tick_to(&mut a, &mut b, t, false);
                from_a += sent;
                from_b += back;
                let (sent, back) = tick_to(&mut b, &mut a, t, false);
                from_b += sent;
                from_a += back;
                t += 1_000;
            }
            (from_a, from_b, knows_and_heard(&a) && knows_and_heard(&b))
        };
        let (a_caps, b_caps, done) = run(true);
        let (a_none, b_none, _) = run(false);
        assert!(done, "the exchange completes on keepalives alone");
        assert!(a_none > 0, "keepalives go out");
        assert_eq!((a_caps, b_caps), (a_none, b_none));
    }

    #[test]
    fn capabilities_resent_until_received() {
        const K: u64 = IDLE_KEEPALIVE_MS;
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        assert!(!a.capabilities_due(K - 1), "idle: waits for the keepalive");
        tick_to(&mut a, &mut b, K, true);
        assert!(!b.peer_ratchets());
        assert!(!a.capabilities_due(2 * K - 1));
        assert!(a.capabilities_due(2 * K));
        tick_to(&mut a, &mut b, 2 * K, false);
        assert!(b.peer_ratchets(), "the resend got through");

        // Toward a peer that never answers: the first send and three more.
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        let mut sends = 0;
        let mut t = 10;
        while t < 10 + 20 * K {
            if a.capabilities_due(t) {
                sends += 1;
            }
            tick_to(&mut a, &mut b, t, true);
            t += 1_000;
        }
        assert_eq!(sends, 4);
        assert_eq!(a.caps_sends, 4);
        assert!(!a.peer_ratchets() && !a.peer_acked());
    }

    /// b hears a, but a does not hear b: b keeps answering until a does, and
    /// never takes itself as heard before a has heard it.
    #[test]
    fn capabilities_resent_while_the_peer_has_not_learned() {
        const K: u64 = IDLE_KEEPALIVE_MS;
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        let mut t = K;
        while t < 7 * K {
            tick_to(&mut a, &mut b, t, false);
            tick_to(&mut b, &mut a, t, t < 3 * K);
            assert!(a.peer_ratchets() || !b.peer_acked(), "{t}");
            t += 1_000;
        }
        assert!(knows_and_heard(&a) && knows_and_heard(&b));
    }

    /// a's reply to b is lost, so b never hears that a has its `Capabilities`.
    /// That costs b a few resends in this epoch; the next starts over.
    #[test]
    fn a_lost_reply_costs_only_that_epoch() {
        const T: u64 = 100_000;
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        activate(&mut a, &mut b, T);
        tick_to(&mut a, &mut b, T + 10, false);
        tick_to(&mut b, &mut a, T + 20, false);
        tick_to(&mut a, &mut b, T + 30, true);
        assert!(knows_and_heard(&a));
        assert!(b.peer_ratchets() && !b.peer_acked());
        let mut t = T + 40;
        while t < T + 10 * IDLE_KEEPALIVE_MS {
            tick_to(&mut a, &mut b, t, false);
            tick_to(&mut b, &mut a, t, false);
            t += 1_000;
        }
        assert!(!b.peer_acked(), "a has nothing to answer");
        assert_eq!(b.caps_sends, 4, "b's sends in this epoch are bounded");

        let (mut a2, mut b2) = dataplane_pair(TunnelMode::L3Tun, false);
        a2.adopt_path_state(&mut a);
        b2.adopt_path_state(&mut b);
        assert!(
            !a2.peer_ratchets() && !b2.peer_ratchets(),
            "a new epoch asks again"
        );
        idle_along(&mut a2, &mut b2, t, 3);
        assert!(knows_and_heard(&a2) && knows_and_heard(&b2));
    }

    #[test]
    fn legacy_peer_sends_no_capabilities() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        b.set_ratchet_supported(false);
        let mut t = 10;
        while t < 10 + 5 * IDLE_KEEPALIVE_MS {
            assert!(!b.capabilities_due(t));
            tick_to(&mut a, &mut b, t, false);
            tick_to(&mut b, &mut a, t, false);
            t += 1_000;
        }
        assert!(!a.peer_ratchets() && !a.peer_acked());
        assert!(!b.peer_ratchets() && !b.peer_acked(), "b ignores a's");
    }

    #[test]
    fn a_new_epoch_learns_capabilities_afresh_and_only_shard_0_sends_them() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        let t = idle_along(&mut a, &mut b, 3_000, 3);
        assert!(knows_and_heard(&a) && knows_and_heard(&b));

        let (mut next, _) = dataplane_pair(TunnelMode::L3Tun, false);
        next.adopt_path_state(&mut a);
        assert!(!next.peer_ratchets() && !next.peer_acked());
        assert!(next.capabilities_due(t), "a new epoch asks again");

        let (mut shard, _) = dataplane_pair(TunnelMode::L3Tun, false);
        shard.set_shard(1, 4);
        assert!(!shard.capabilities_due(t), "only shard 0 tells the peer");
    }

    // ── clock-driven key steps ─────────────────────────────────────────────

    /// A pair past the capability exchange whose epoch began at `created`.
    fn ratcheting_pair(created: u64) -> (DataPlane, DataPlane) {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        for dp in [&mut a, &mut b] {
            dp.settle_capabilities();
            dp.set_created_ms(created);
        }
        (a, b)
    }

    fn ratchet_interval(dp: &DataPlane) -> u64 {
        crate::epoch::rekey_interval_for(RATCHET_MS, dp.conn_tag())
    }

    /// A data packet from `from` to `to`, sealed at `now_ms`.
    fn data_from(from: &mut DataPlane, now_ms: u64) -> Vec<yip_io::poll::EgressDatagram> {
        from.on_tun_packet(&[0x45u8; 60], now_ms).to_vec()
    }

    /// Whether `to` delivers an inner packet from `dgs` at `now_ms`.
    fn delivers(to: &mut DataPlane, dgs: &[yip_io::poll::EgressDatagram], now_ms: u64) -> bool {
        dgs.iter().any(|dg| {
            matches!(
                to.on_udp_datagram(&dg.bytes, now_ms),
                Outcome::TunWrite(_)
                    | Outcome::TunWriteThenSend(..)
                    | Outcome::TunWriteBatch(_)
                    | Outcome::TunWriteBatchThenSend(..)
            )
        })
    }

    /// The counter a data datagram carries on the wire.
    fn data_wire_counter(dg: &yip_io::poll::EgressDatagram) -> u64 {
        let at = yip_io::reuseport::COUNTER_OFFSET;
        u64::from_be_bytes(dg.bytes[at..at + 8].try_into().unwrap())
    }

    fn steps(dp: &DataPlane) -> [u64; 4] {
        [
            dp.session.send_step(),
            dp.session.recv_step(),
            dp.ctrl_codec.send_step(),
            dp.ctrl_codec.recv_step(),
        ]
    }

    #[test]
    fn keys_step_on_the_clock_while_idle() {
        const CREATED: u64 = 1_000;
        let (mut a, mut b) = ratcheting_pair(CREATED);
        let interval = ratchet_interval(&a);
        let early = data_from(&mut a, CREATED + 10);
        let _ = a.tick(CREATED + interval - 1);
        assert_eq!(steps(&a), [0; 4], "not before the boundary");
        assert_eq!(a.ratchet_step(CREATED + interval), 1);
        let _ = a.tick(CREATED + interval);
        let _ = b.tick(CREATED + interval);
        assert_eq!(steps(&a), [1; 4], "no packet needed");
        assert_eq!(steps(&b), [1; 4]);
        let past_grace = CREATED + interval + PHASE_GRACE_MS;
        let _ = b.tick(past_grace);
        assert!(
            !delivers(&mut b, &early, past_grace),
            "the step-0 key is gone"
        );
        let _ = a.tick(CREATED + 2 * interval);
        assert_eq!(steps(&a), [2; 4]);
    }

    #[test]
    fn packet_sealed_before_a_boundary_opens_after_it() {
        const CREATED: u64 = 1_000;
        let (mut a, mut b) = ratcheting_pair(CREATED);
        let boundary = CREATED + ratchet_interval(&a);
        let late = data_from(&mut a, boundary - 1);
        let _ = a.tick(boundary);
        let _ = b.tick(boundary);
        assert!(delivers(&mut b, &late, boundary + PHASE_GRACE_MS - 1));
        // And the stepped keys carry what follows.
        let next = data_from(&mut a, boundary + 1);
        assert_ne!(data_wire_counter(&next[0]) & yip_crypto::PHASE_BIT, 0);
        assert!(delivers(&mut b, &next, boundary + 1));
        assert!(delivers(
            &mut a,
            &data_from(&mut b, boundary + 2),
            boundary + 2
        ));
    }

    #[test]
    fn sender_ahead_by_less_than_grace_still_opens() {
        const CREATED: u64 = 100_000;
        let (mut a, mut b) = ratcheting_pair(CREATED);
        a.set_created_ms(CREATED - 5_000);
        let b_boundary = CREATED + ratchet_interval(&b);
        // a has stepped, b has not yet.
        let t = b_boundary - 2_000;
        let _ = a.tick(t);
        let _ = b.tick(t);
        assert_eq!(a.session.send_step(), 1);
        assert_eq!(b.session.recv_step(), 0);
        assert!(delivers(&mut b, &data_from(&mut a, t), t), "a's step 1");
        assert!(delivers(&mut a, &data_from(&mut b, t), t), "b's step 0");
        assert_eq!(b.session.recv_step(), 0, "the next key is not kept");
        let _ = b.tick(b_boundary);
        assert!(delivers(&mut b, &data_from(&mut a, b_boundary), b_boundary));
        assert!(delivers(&mut a, &data_from(&mut b, b_boundary), b_boundary));
    }

    #[test]
    fn no_stepping_without_peer_capability() {
        const CREATED: u64 = 1_000;
        // b never hears from a, so it never learns that a ratchets; a hears
        // b, a legacy peer that never says so.
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.set_created_ms(CREATED);
        b.set_created_ms(CREATED);
        b.set_ratchet_supported(false);
        let end = CREATED + 3 * ratchet_interval(&a) + 1;
        let mut t = CREATED;
        while t < end {
            tick_to(&mut a, &mut b, t, true);
            tick_to(&mut b, &mut a, t, false);
            t += 1_000;
        }
        for dp in [&a, &b] {
            assert_eq!(steps(dp), [0; 4]);
            assert_eq!(dp.ratchet_step(end), 0);
        }
        let sent = data_from(&mut a, end);
        assert_eq!(data_wire_counter(&sent[0]) & yip_crypto::PHASE_BIT, 0);
        assert!(delivers(&mut b, &sent, end));
    }

    #[test]
    fn data_and_control_frames_carry_the_phase_bit() {
        const CREATED: u64 = 1_000;
        let (mut a, mut b) = ratcheting_pair(CREATED);
        let t = CREATED + ratchet_interval(&a);
        let _ = a.tick(t);
        let _ = b.tick(t);
        let sent = data_from(&mut a, t);
        let wire = data_wire_counter(&sent[0]);
        let plain = wire & !yip_crypto::PHASE_BIT;
        assert_ne!(wire & yip_crypto::PHASE_BIT, 0, "data carries the phase");
        assert!(a.sent_log.get(plain).is_some(), "sent log holds it plain");
        assert!(a.sent_log.get(wire).is_none());
        assert!(delivers(&mut b, &sent, t));
        assert_eq!(b.replay_latest(), plain, "replay holds it plain");
        let report = b.detector.report(t);
        assert_eq!(report.high_counter, plain, "loss detector holds it plain");

        let feedback = b.tick(t + 50).expect("feedback").to_vec();
        assert_eq!(feedback[0].bytes[0], PacketType::Control as u8);
        let fb_wire = u64::from_be_bytes(feedback[0].bytes[1..9].try_into().unwrap());
        assert_ne!(fb_wire & yip_crypto::PHASE_BIT, 0, "control carries it");
        for dg in &feedback {
            let _ = a.on_udp_datagram(&dg.bytes, t + 50);
        }
        assert_eq!(a.rtt.srtt_ms(), Some(50), "RTT matched the plain counter");
    }

    #[test]
    fn a_repair_carries_the_phase_its_packet_was_sealed_under() {
        const CREATED: u64 = 1_000;
        let (mut a, mut b) = ratcheting_pair(CREATED);
        let boundary = CREATED + ratchet_interval(&a);
        // A bulk TCP segment: the class that is repaired.
        let mut segment = vec![0x45, 0x00, 0x04, 0x28];
        segment.extend_from_slice(&[0, 1, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        segment.extend_from_slice(&[0x04, 0xd2, 0, 80, 0, 0, 0, 1, 0, 0, 0, 0]);
        segment.extend_from_slice(&[0x50, 0x10, 0xff, 0xff, 0, 0, 0, 0]);
        segment.resize(1064, 0xA5);
        let lost = a.on_tun_packet(&segment, boundary - 100).to_vec();
        let plain = data_wire_counter(&lost[0]);
        assert_eq!(plain & yip_crypto::PHASE_BIT, 0);
        let _ = a.tick(boundary);
        let _ = b.tick(boundary);
        let repairs = report_datagrams(&mut a, &mut b, plain, vec![plain], boundary + 10);
        assert!(!repairs.is_empty(), "a repairs");
        assert_eq!(data_wire_counter(&repairs[0]), plain, "under its old phase");
        assert!(delivers(&mut b, &repairs, boundary + 10));
    }

    #[test]
    fn a_crypto_pool_seals_under_the_stepped_key() {
        const CREATED: u64 = 1_000;
        let (mut a, mut b) = ratcheting_pair(CREATED);
        a.set_crypto_workers(1);
        let boundary = CREATED + ratchet_interval(&a);
        let before = data_from(&mut a, boundary - 1);
        let _ = a.tick(boundary);
        let _ = b.tick(boundary);
        let after = data_from(&mut a, boundary + 1);
        assert_ne!(data_wire_counter(&after[0]) & yip_crypto::PHASE_BIT, 0);
        assert!(delivers(&mut b, &after, boundary + 1));
        assert!(
            delivers(&mut b, &before, boundary + 2),
            "and the one before"
        );
    }

    /// b knows that a ratchets, but a never got b's `Capabilities`. b steps at
    /// the boundary; its packet is proof enough for a.
    #[test]
    fn peer_that_missed_capabilities_learns_from_a_stepped_packet() {
        const CREATED: u64 = 1_000;
        for control in [false, true] {
            let (mut a, mut b) = ratcheting_pair(CREATED);
            a.caps = PeerCapabilities::default();
            a.set_shard(0, 2);
            let boundary = CREATED + ratchet_interval(&a);
            let _ = a.tick(boundary);
            let _ = b.tick(boundary);
            assert_eq!(a.session.send_step(), 0);
            assert_eq!(b.session.send_step(), 1);
            let t = boundary + 1;
            if control {
                let fb = report_datagrams(&mut a, &mut b, 0, vec![], t);
                assert!(fb.is_empty());
                assert_eq!(a.counters.ingress_open_errors.load(Ordering::Relaxed), 0);
            } else {
                assert!(delivers(&mut a, &data_from(&mut b, t), t), "opens");
            }
            assert!(a.peer_ratchets() && a.peer_acked(), "control: {control}");
            assert_eq!(steps(&a), [1; 4], "and steps");
            assert!(delivers(&mut b, &data_from(&mut a, t + 1), t + 1));
            // The other shards hear of it.
            // At most two: an opened control packet and the learned
            // `Capabilities`. Bounded, so a broken `take_opened_control`
            // fails the test instead of looping forever.
            let shared: Vec<_> = std::iter::from_fn(|| a.take_opened_control())
                .take(3)
                .collect();
            assert!(shared.len() <= 2, "control: {control}");
            assert!(
                shared.iter().any(|(_, p)| ControlFrame::decode(p)
                    == Some(ControlFrame::Capabilities {
                        ratchet: true,
                        seen: true,
                        shards: None,
                        codec: FecCodec::Rs,
                    })),
                "control: {control}"
            );
        }
    }

    /// Learning from a stepped packet moves the receive step: the pipeline
    /// workers' key must move with it, or every packet they get fails to
    /// open and takes the slow path until the next boundary.
    #[test]
    fn learning_from_a_stepped_packet_moves_the_workers_key_too() {
        const CREATED: u64 = 1_000;
        let (mut a, mut b) = ratcheting_pair(CREATED);
        a.caps = PeerCapabilities::default();
        let boundary = CREATED + ratchet_interval(&a);
        let _ = a.tick(boundary);
        let _ = b.tick(boundary);
        let t = boundary + 1;
        assert!(delivers(&mut a, &data_from(&mut b, t), t), "opens");
        assert_eq!(a.session.recv_step(), 1);
        let (_, cipher, phase) = a.inbound_worker_keys();
        assert!(phase, "step 1's phase");
        let mut buf = b"worker".to_vec();
        buf.resize(buf.len() + 16, 0);
        let ct_len = b.send_cipher.seal_in_place(77, &mut buf, 6).unwrap();
        assert_eq!(
            cipher.open_in_place(77, &mut buf, ct_len).ok(),
            Some(6),
            "the workers' key is step 1's"
        );
    }

    /// With one shard there is no one to tell: learning from a stepped
    /// packet queues no `Capabilities` for other shards.
    #[test]
    fn an_unsharded_peer_shares_nothing_when_it_learns_from_a_stepped_packet() {
        const CREATED: u64 = 1_000;
        let (mut a, mut b) = ratcheting_pair(CREATED);
        a.caps = PeerCapabilities::default();
        let boundary = CREATED + ratchet_interval(&a);
        let _ = a.tick(boundary);
        let _ = b.tick(boundary);
        let t = boundary + 1;
        assert!(delivers(&mut a, &data_from(&mut b, t), t), "opens");
        assert!(a.peer_ratchets());
        assert_eq!(a.take_opened_control(), None);
    }

    /// The clock step counts whole intervals, and stops at
    /// [`MAX_RATCHET_STEP`] however far the clock runs.
    #[test]
    fn clock_step_counts_intervals_up_to_the_cap() {
        const CREATED: u64 = 1_000;
        let (a, _b) = ratcheting_pair(CREATED);
        let interval = ratchet_interval(&a);
        assert_eq!(a.clock_step(CREATED + 3 * interval - 1), Some(2));
        assert_eq!(a.clock_step(CREATED + 3 * interval), Some(3));
        let far = CREATED + (MAX_RATCHET_STEP + 5) * interval;
        assert_eq!(a.clock_step(far), Some(MAX_RATCHET_STEP));
        assert_eq!(a.clock_step(u64::MAX), Some(MAX_RATCHET_STEP));
    }

    /// A packet repaired after a step goes out under the phase it was sealed
    /// with: odd steps set the phase bit, even ones do not.
    #[test]
    fn sent_wire_counter_keeps_the_phase_each_packet_was_sealed_under() {
        const CREATED: u64 = 1_000;
        let (mut a, _b) = ratcheting_pair(CREATED);
        let interval = ratchet_interval(&a);
        let last_sent = |a: &mut DataPlane, t: u64| {
            let _ = data_from(a, t);
            a.session.send_counter() - 1
        };
        for t in 1..4 {
            let _ = data_from(&mut a, CREATED + t);
        }
        let c0 = last_sent(&mut a, CREATED + 4);
        assert!(c0 > 1);
        assert_eq!(a.sent_wire_counter(c0), c0, "step 0: no phase bit");

        let _ = a.tick(CREATED + interval);
        assert_eq!(a.session.send_step(), 1);
        let c1 = last_sent(&mut a, CREATED + interval + 1);
        assert_eq!(a.sent_wire_counter(c1), c1 | yip_crypto::PHASE_BIT);
        assert_eq!(a.sent_wire_counter(c0), c0, "sealed under step 0");

        let _ = a.tick(CREATED + 2 * interval);
        assert_eq!(a.session.send_step(), 2);
        let c2 = last_sent(&mut a, CREATED + 2 * interval + 1);
        assert_eq!(a.sent_wire_counter(c2), c2, "step 2: no phase bit");
        assert_eq!(
            a.sent_wire_counter(c1),
            c1 | yip_crypto::PHASE_BIT,
            "sealed under step 1"
        );
    }

    /// Two shards sharing one replay window both open the same stepped
    /// packet before either records it: only the first delivers it.
    #[test]
    fn fallback_open_rejects_a_replay() {
        let (k_ab, k_ba) = ([0x11u8; 32], [0x22u8; 32]);
        let mut sender = yip_crypto::Session::from_raw_keys(&k_ab, &k_ba, 0, 1).unwrap();
        sender.advance_send_to(1);
        let sealed = sender.seal(b"once").unwrap();
        let (counter, phase) = split_wire_counter(sender.wire_counter(sealed.counter));
        let mut r1 = yip_crypto::Session::from_raw_keys(&k_ba, &k_ab, 0, 2).unwrap();
        let mut r2 = yip_crypto::Session::from_raw_keys(&k_ba, &k_ab, 1, 2).unwrap();
        r2.use_replay(r1.share_replay());
        let (mut out1, mut out2) = (Vec::new(), Vec::new());
        // Both pass the replay check and open before either commits.
        assert!(r1.check_replay(counter) && r2.check_replay(counter));
        assert!(open_under_step(
            &r1,
            &mut None,
            1,
            counter,
            phase,
            &sealed.ciphertext,
            &mut out1
        ));
        assert!(open_under_step(
            &r2,
            &mut None,
            1,
            counter,
            phase,
            &sealed.ciphertext,
            &mut out2
        ));
        assert!(matches!(
            commit_stepped(&mut r1, 1, counter, &mut out1),
            Opened::Stepped(1)
        ));
        assert_eq!(out1, b"once");
        assert!(matches!(
            commit_stepped(&mut r2, 1, counter, &mut out2),
            Opened::No
        ));
        assert!(out2.is_empty(), "nothing to deliver");
        // And once recorded, it is refused outright.
        let mut out3 = Vec::new();
        assert!(matches!(
            open_at_step(
                &mut r2,
                &mut None,
                1,
                counter,
                phase,
                &sealed.ciphertext,
                &mut out3
            ),
            Opened::No
        ));
    }

    /// The fallback derives a step's key once and opens later packets of
    /// that step with it; a packet of another step derives that one's.
    #[test]
    fn fallback_cipher_is_derived_once_per_step() {
        let (k_ab, k_ba) = ([0x11u8; 32], [0x22u8; 32]);
        let mut sender = yip_crypto::Session::from_raw_keys(&k_ab, &k_ba, 0, 1).unwrap();
        let receiver = yip_crypto::Session::from_raw_keys(&k_ba, &k_ab, 0, 1).unwrap();
        let mut seal_at = |step: u64| {
            sender.advance_send_to(step);
            let sealed = sender.seal(b"hi").unwrap();
            let (counter, phase) = split_wire_counter(sender.wire_counter(sealed.counter));
            (counter, phase, sealed.ciphertext)
        };
        let mut cache: FallbackCipher = None;
        let mut out = Vec::new();
        let (c, p, ct) = seal_at(1);
        assert!(open_under_step(
            &receiver, &mut cache, 1, c, p, &ct, &mut out
        ));
        assert_eq!(cache.as_ref().map(|(s, _)| *s), Some(1));
        // A session whose own keys are wrong still opens step 1: the key
        // comes from the cache, not from a new derivation.
        let stranger = yip_crypto::Session::from_raw_keys(&[9; 32], &[8; 32], 0, 1).unwrap();
        let (c, p, ct) = seal_at(1);
        assert!(open_under_step(
            &stranger, &mut cache, 1, c, p, &ct, &mut out
        ));
        assert_eq!(out, b"hi");
        // Step 2 is derived afresh, from the session.
        let (c, p, ct) = seal_at(2);
        assert!(open_under_step(
            &receiver, &mut cache, 2, c, p, &ct, &mut out
        ));
        assert_eq!(cache.as_ref().map(|(s, _)| *s), Some(2));
    }

    /// The cached fallback key goes once the receive keys step.
    #[test]
    fn fallback_cipher_is_cleared_when_the_keys_step() {
        const CREATED: u64 = 1_000;
        let (mut a, _) = ratcheting_pair(CREATED);
        a.fallback_cipher = Some((1, ChaCha20Poly1305Cipher::new([5; 32])));
        a.step_keys(CREATED + 1);
        assert!(a.fallback_cipher.is_some(), "kept while the step stays");
        a.step_keys(CREATED + ratchet_interval(&a));
        assert!(a.fallback_cipher.is_none());
    }

    /// Between key events a packet's key check does nothing; at each it
    /// acts: the step's boundary, then the end of its grace.
    #[test]
    fn step_keys_waits_for_the_next_key_event() {
        const CREATED: u64 = 1_000_000;
        let (mut a, mut b) = ratcheting_pair(CREATED);
        let b1 = CREATED + ratchet_interval(&a);
        let early = data_from(&mut b, CREATED + 1);
        let late = data_from(&mut b, CREATED + 2);
        a.step_keys(CREATED);
        assert_eq!(a.next_key_event, b1);
        a.step_keys(b1 - 1);
        assert_eq!(a.session.recv_step(), 0);
        a.step_keys(b1);
        assert_eq!(a.session.recv_step(), 1);
        assert_eq!(a.next_key_event, b1 + PHASE_GRACE_MS);
        assert!(
            delivers(&mut a, &early, b1 + PHASE_GRACE_MS - 1),
            "step 0 kept"
        );
        assert!(
            !delivers(&mut a, &late, b1 + PHASE_GRACE_MS),
            "erased at the grace's end"
        );
        assert_eq!(a.next_key_event, b1 + ratchet_interval(&a));
        // A new start time drops the deadline.
        a.set_created_ms(CREATED - ratchet_interval(&a));
        assert_eq!(a.next_key_event, 0);
        a.step_keys(b1 + PHASE_GRACE_MS);
        assert_eq!(a.session.recv_step(), 2);
    }

    /// An epoch that does not step keeps no deadline, so that learning its
    /// peer steps takes effect on the next packet.
    #[test]
    fn step_keys_keeps_no_deadline_until_the_epoch_steps() {
        const CREATED: u64 = 1_000;
        let (mut a, _) = unaware_of_the_peer(CREATED);
        let b1 = CREATED + ratchet_interval(&a);
        a.step_keys(b1 + 1);
        assert_eq!(a.next_key_event, 0);
        a.caps.ratchets = true;
        a.step_keys(b1 + 2);
        assert_eq!(a.session.recv_step(), 1);
    }

    /// A packet under a step that does not fit the clock teaches nothing.
    #[test]
    fn a_wrong_step_is_no_proof() {
        const CREATED: u64 = 1_000_000;
        let (mut a, mut b) = ratcheting_pair(CREATED);
        a.caps = PeerCapabilities::default();
        let interval = ratchet_interval(&a);
        // b is two steps on, a's clock says one, well clear of either boundary.
        b.set_created_ms(CREATED - interval);
        let t = CREATED + interval + interval / 2;
        let _ = b.tick(t);
        assert_eq!(b.session.send_step(), 2);
        assert!(!delivers(&mut a, &data_from(&mut b, t), t));
        assert!(!a.peer_ratchets());
        assert_eq!(steps(&a), [0; 4]);
    }

    /// C1 (R10 b): b is suspended for longer than the grace. Its `now_ms`
    /// stops, a's runs on; the suspend offset puts b's key steps back in
    /// line with a's, so packets keep opening both ways across boundaries.
    #[test]
    fn suspend_offset_keeps_steps_aligned() {
        const CREATED: u64 = 1_000;
        let (mut a, mut b) = ratcheting_pair(CREATED);
        let interval = ratchet_interval(&a);
        let suspended = PHASE_GRACE_MS + 20_000;
        let resume = CREATED + interval / 4;
        b.set_clock_offset(suspended);
        // From the resume on, b's clock reads `suspended` less than a's.
        let mut t = resume + suspended;
        while t < CREATED + 3 * interval {
            let tb = t - suspended;
            assert!(delivers(&mut b, &data_from(&mut a, t), tb), "a->b at {t}");
            assert!(delivers(&mut a, &data_from(&mut b, tb), t), "b->a at {t}");
            t += 5_000;
        }
        assert_eq!(a.session.send_step(), 2);
        assert_eq!(steps(&b), steps(&a));
    }

    /// The offset in force when an epoch begins is part of its clock: a
    /// suspend before it has no bearing on its steps.
    #[test]
    fn an_offset_from_before_the_epoch_moves_no_step() {
        const CREATED: u64 = 1_000;
        let (_, mut b) = ratcheting_pair(CREATED);
        let interval = ratchet_interval(&b);
        b.set_clock_offset(10 * interval);
        b.set_created_ms(CREATED);
        assert_eq!(b.ratchet_step(CREATED + interval - 1), 0);
        assert_eq!(b.ratchet_step(CREATED + interval), 1);
        b.set_clock_offset(11 * interval);
        assert_eq!(
            b.ratchet_step(CREATED + interval),
            2,
            "a later suspend counts"
        );
    }

    /// A node that does not yet know the peer steps its keys, at `created`.
    fn unaware_of_the_peer(created: u64) -> (DataPlane, DataPlane) {
        let (mut a, b) = ratcheting_pair(created);
        a.caps = PeerCapabilities::default();
        (a, b)
    }

    /// The fallback's choice of step, around a boundary, for each phase.
    #[test]
    fn fallback_step_follows_the_clock_and_the_phase() {
        const CREATED: u64 = 1_000_000;
        let (a, _) = unaware_of_the_peer(CREATED);
        let interval = ratchet_interval(&a);
        let b2 = CREATED + 2 * interval;
        // Inside a step, away from either boundary: only the clock's step.
        let mid = CREATED + interval + interval / 2;
        assert_eq!(a.fallback_step(mid, true), Some(1));
        assert_eq!(a.fallback_step(mid, false), None);
        let mid3 = mid + 2 * interval;
        assert_eq!(a.fallback_step(mid3, true), Some(3));
        assert_eq!(a.fallback_step(mid3, false), None);
        // Shortly after a boundary, the other phase is the step before.
        assert_eq!(a.fallback_step(b2 + 1_000, false), Some(2));
        assert_eq!(a.fallback_step(b2 + 1_000, true), Some(1));
        assert_eq!(a.fallback_step(b2 + PHASE_GRACE_MS - 1, true), Some(1));
        assert_eq!(a.fallback_step(b2 + PHASE_GRACE_MS, true), None);
        // Shortly before one, the step after.
        assert_eq!(a.fallback_step(b2 - PHASE_GRACE_MS, false), Some(2));
        assert_eq!(a.fallback_step(b2 - PHASE_GRACE_MS - 1, false), None);
        assert_eq!(a.fallback_step(b2 - 1, true), Some(1));
        // Never the step the session already has: step 0 is no fallback.
        let b1 = CREATED + interval;
        assert_eq!(a.fallback_step(CREATED + 1_000, false), None);
        assert_eq!(a.fallback_step(b1 + 1_000, false), None, "k-1 = 0");
        assert_eq!(a.fallback_step(CREATED, true), None);
    }

    /// No fallback once the peer is known to step its keys, nor on a node
    /// that does not step its own.
    #[test]
    fn fallback_only_while_the_capability_is_unknown() {
        const CREATED: u64 = 1_000_000;
        let (mut a, _) = unaware_of_the_peer(CREATED);
        let t = CREATED + ratchet_interval(&a) + 1_000;
        assert_eq!(a.fallback_step(t, true), Some(1));
        a.set_ratchet_supported(false);
        assert_eq!(a.fallback_step(t, true), None, "does not step");
        a.set_ratchet_supported(true);
        a.caps.ratchets = true;
        assert_eq!(a.fallback_step(t, true), None, "knows already");
        a.caps = PeerCapabilities::default();
        a.created_ms = None;
        assert_eq!(a.fallback_step(t, true), None, "not current");
    }

    /// Just past a boundary, a packet the peer sealed just before it (its
    /// clock a little behind) opens under the step before the clock's.
    #[test]
    fn fallback_opens_the_step_before_just_after_a_boundary() {
        const CREATED: u64 = 1_000_000;
        let (mut a, mut b) = unaware_of_the_peer(CREATED);
        let b2 = CREATED + 2 * ratchet_interval(&a);
        let _ = b.tick(b2 - 500);
        assert_eq!(b.session.send_step(), 1);
        let t = b2 + 1_000;
        assert!(delivers(&mut a, &data_from(&mut b, b2 - 500), t), "opens");
        assert!(a.peer_ratchets());
        assert_eq!(a.session.recv_step(), 2, "and steps by the clock");
    }

    /// After a fallback open under the step before the clock's, the rest of
    /// that step's packets open too: its key is kept as the previous one.
    #[test]
    fn fallback_to_the_step_before_keeps_that_step_open() {
        const CREATED: u64 = 1_000_000;
        let (mut a, mut b) = unaware_of_the_peer(CREATED);
        let b2 = CREATED + 2 * ratchet_interval(&a);
        let _ = b.tick(b2 - 500);
        let first = data_from(&mut b, b2 - 500);
        let second = data_from(&mut b, b2 - 400);
        let t = b2 + 1_000;
        assert!(delivers(&mut a, &first, t), "opens");
        assert_eq!(a.session.recv_step(), 2);
        assert!(delivers(&mut a, &second, t + 1), "and so does the next");
    }

    /// Just before a boundary, a packet the peer sealed just after it (its
    /// clock a little ahead) opens under the step after the clock's.
    #[test]
    fn fallback_opens_the_step_after_just_before_a_boundary() {
        const CREATED: u64 = 1_000_000;
        let (mut a, mut b) = unaware_of_the_peer(CREATED);
        let b2 = CREATED + 2 * ratchet_interval(&a);
        let _ = b.tick(b2 + 500);
        assert_eq!(b.session.send_step(), 2);
        let t = b2 - 5_000;
        assert!(delivers(&mut a, &data_from(&mut b, b2 + 500), t), "opens");
        assert!(a.peer_ratchets());
        assert_eq!(a.session.recv_step(), 1, "steps by its own clock");
    }

    /// Outside the grace on either side of a boundary, neither neighbour is
    /// tried.
    #[test]
    fn fallback_tries_no_neighbour_outside_the_grace() {
        const CREATED: u64 = 1_000_000;
        let (mut a, mut b) = unaware_of_the_peer(CREATED);
        let b2 = CREATED + 2 * ratchet_interval(&a);
        // The peer has stepped to 2; our clock is still well inside step 1.
        let _ = b.tick(b2);
        let early = b2 - PHASE_GRACE_MS - 1_000;
        assert!(!delivers(&mut a, &data_from(&mut b, b2), early));
        // The peer is still at 1; our clock is well past the boundary.
        let (mut a, mut b) = unaware_of_the_peer(CREATED);
        let b2 = CREATED + 2 * ratchet_interval(&a);
        let _ = b.tick(b2 - 1);
        let late = b2 + PHASE_GRACE_MS + 1_000;
        assert!(!delivers(&mut a, &data_from(&mut b, b2 - 1), late));
        assert!(!a.peer_ratchets());
    }

    /// The socket filter reads the counter at this offset.
    #[test]
    fn the_counter_is_readable_where_the_socket_filter_expects_it() {
        let (mut a, _) = dataplane_pair(TunnelMode::L3Tun, false);
        a.set_shard(3, 8);
        for want in [3u64, 11, 19] {
            let sent = a.on_tun_packet(&[0; 100], 0).to_vec();
            let at = yip_io::reuseport::COUNTER_OFFSET;
            let counter = sent[0].bytes[at..at + 8].try_into().unwrap();
            assert_eq!(u64::from_be_bytes(counter), want);
        }
    }

    /// #311: the stock FEC config must not pin parity on a clean link.
    #[test]
    fn default_fec_config_lets_clean_link_parity_reach_zero() {
        let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);
        let adaptive = yip_proto::control::FecConfig::default();
        a.apply_fec_config(&adaptive);
        for _ in 0..200 {
            a.transport.observe_loss(FlowClass::Bulk, 0.0);
        }
        assert_eq!(a.bulk_repair_ratio(), 0.0);

        let hostile = yip_proto::control::FecPreset::Hostile.default_config();
        a.apply_fec_config(&hostile);
        for _ in 0..200 {
            a.transport.observe_loss(FlowClass::Bulk, 0.0);
        }
        assert!((a.bulk_repair_ratio() - 0.30).abs() < 1e-6, "pinned floor");

        a.apply_fec_config(&adaptive);
        for _ in 0..200 {
            a.transport.observe_loss(FlowClass::Bulk, 0.0);
        }
        assert_eq!(a.bulk_repair_ratio(), 0.0, "floor lifted again");
    }

    // Twenty source symbols make each 5% step in the non-ARQ repair
    // ratios visible as one symbol, including the boost after a clean report.
    fn planned_repairs(a: &mut DataPlane, class: FlowClass) -> u32 {
        let len = 20 * usize::from(a.transport.symbol_size());
        a.transport.plan_encode_with_class(len, class).1
    }

    #[test]
    fn peer_report_only_primes_active_classes_but_shares_channel_loss() {
        use FlowClass::{Bulk, Default, Realtime};

        for (active, other, rt, bulk, default) in [
            (Realtime, Bulk, 11, 0.30, 6),
            (Bulk, Default, 6, 0.55, 6),
            (Default, Realtime, 6, 0.30, 11),
        ] {
            let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
            a.sent_log.insert(1, active, 1000);
            feed_report(&mut a, &mut b, 1, vec![], 10);
            assert_eq!(a.last_loss_seen_ms, None);

            // One of two packets in the previously active class is lost.
            // Only that class has a clean baseline, so its ratio rises to
            // 55%. Both the other class and the idle one see 1/10 channel
            // loss as their first sample, giving 30% without the boost.
            for c in 2..=11 {
                a.sent_log
                    .insert(c, if c <= 3 { active } else { other }, 1000);
            }
            feed_report(&mut a, &mut b, 11, vec![2], 20);
            assert_eq!(a.last_loss_seen_ms, Some(20));
            assert_eq!(planned_repairs(&mut a, Realtime), rt, "{active:?}");
            assert!((a.bulk_repair_ratio() - bulk).abs() < 1e-6, "{active:?}");
            assert_eq!(planned_repairs(&mut a, Default), default, "{active:?}");
        }
    }

    #[test]
    fn peer_report_without_sent_history_distinguishes_empty_from_missing() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        let initial = a.bulk_repair_ratio();
        feed_report(&mut a, &mut b, 1, vec![], 10);
        assert_eq!(a.bulk_repair_ratio(), initial);

        // No denominator is available. A missing counter still counts as
        // full channel loss, with no prior clean sample in any class.
        feed_report(&mut a, &mut b, 3, vec![2], 20);
        assert_eq!(planned_repairs(&mut a, FlowClass::Realtime), 10);
        assert!((a.bulk_repair_ratio() - 0.50).abs() < 1e-6);
        assert_eq!(planned_repairs(&mut a, FlowClass::Default), 10);
    }

    #[test]
    fn dataplane_windowed_loss_observation() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);

        // Initial setup: A sends 100 Bulk packets (counters 1..=100)
        for c in 1..=100 {
            a.sent_log.insert(c, FlowClass::Bulk, 1400);
        }

        // Report 1 covers counters 1..=100 with 0 missing.
        let report1 = yip_transport::LossReport {
            delivered_count: 100,
            high_counter: 100,
            missing: vec![],
        };
        let frame1 = ControlFrame::Feedback(report1);
        let sealed1 = b.session.seal(&frame1.encode()).unwrap();
        let mut dg1 = vec![PacketType::Control as u8];
        dg1.extend_from_slice(&sealed1.counter.to_be_bytes());
        dg1.extend_from_slice(&sealed1.ciphertext);

        let _ = a.on_udp_datagram(&dg1, 10);
        assert_eq!(a.last_loss_report_high, 100);

        // Initial bulk ratio was 0.05. Clean window of 100 packets:
        // ratio decays by 10% to 0.045.
        let ratio_after_clean = a.bulk_repair_ratio();
        assert!(
            (ratio_after_clean - 0.045).abs() < 1e-4,
            "clean report decays ratio: got {ratio_after_clean}"
        );

        // Window 2: A sends 10 more Bulk packets (counters 101..=110).
        for c in 101..=110 {
            a.sent_log.insert(c, FlowClass::Bulk, 1400);
        }

        // Report 2 covers counters 101..=110 with 2 missing (105, 106).
        // In this window: sent = 10, missing = 2 -> loss fraction = 2/10 = 0.20.
        // Under historical total denominator (110 packets):
        // loss fraction = 2/110 ≈ 0.018 <= (0.001 + 0.045), which would cause ratio to decay.
        // Under windowed denominator (10 packets):
        // loss fraction = 2/10 = 0.20 > (0.001 + 0.045), which causes ratio to jump to 0.25!
        let report2 = yip_transport::LossReport {
            delivered_count: 108,
            high_counter: 110,
            missing: vec![105, 106],
        };
        let frame2 = ControlFrame::Feedback(report2);
        let sealed2 = b.session.seal(&frame2.encode()).unwrap();
        let mut dg2 = vec![PacketType::Control as u8];
        dg2.extend_from_slice(&sealed2.counter.to_be_bytes());
        dg2.extend_from_slice(&sealed2.ciphertext);

        let _ = a.on_udp_datagram(&dg2, 20);
        assert_eq!(a.last_loss_report_high, 110);

        let ratio_after_loss = a.bulk_repair_ratio();
        assert!(
            (ratio_after_loss - 0.35).abs() < 1e-4,
            "windowed loss fraction 0.20 triggers severe-loss scaling with velocity boost to 0.35; got {ratio_after_loss}"
        );

        // Window 3: consecutive report with clean traffic
        for c in 111..=120 {
            a.sent_log.insert(c, FlowClass::Bulk, 1400);
        }
        let report3 = yip_transport::LossReport {
            delivered_count: 118,
            high_counter: 120,
            missing: vec![],
        };
        let frame3 = ControlFrame::Feedback(report3);
        let sealed3 = b.session.seal(&frame3.encode()).unwrap();
        let mut dg3 = vec![PacketType::Control as u8];
        dg3.extend_from_slice(&sealed3.counter.to_be_bytes());
        dg3.extend_from_slice(&sealed3.ciphertext);

        let _ = a.on_udp_datagram(&dg3, 30);
        assert_eq!(a.last_loss_report_high, 120);

        let ratio_after_clean2 = a.bulk_repair_ratio();
        assert!(
            (ratio_after_clean2 - (0.35 * 0.95)).abs() < 1e-4,
            "consecutive clean report decays bulk ratio from 0.35 down toward target; got {ratio_after_clean2}"
        );

        // Duplicate / out-of-order high_counter fallback test:
        // high_counter 115 <= last_loss_report_high (120)
        let report_ooo = yip_transport::LossReport {
            delivered_count: 118,
            high_counter: 115,
            missing: vec![],
        };
        let frame_ooo = ControlFrame::Feedback(report_ooo);
        let sealed_ooo = b.session.seal(&frame_ooo.encode()).unwrap();
        let mut dg_ooo = vec![PacketType::Control as u8];
        dg_ooo.extend_from_slice(&sealed_ooo.counter.to_be_bytes());
        dg_ooo.extend_from_slice(&sealed_ooo.ciphertext);

        let _ = a.on_udp_datagram(&dg_ooo, 40);
        assert_eq!(
            a.last_loss_report_high, 120,
            "out-of-order report must not rewind last_loss_report_high"
        );
    }

    #[test]
    fn late_spurious_nack_for_evicted_counter_safely_ignored() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);

        // A spurious / late NACK arrives for counter 99999, which was never in a's retx buffer
        // (or was evicted from retx / sender log).
        let report = yip_transport::LossReport {
            delivered_count: 50,
            high_counter: 100_000,
            missing: vec![99_999],
        };
        let frame = ControlFrame::Feedback(report);
        let sealed = b.session.seal(&frame.encode()).unwrap();
        let mut dg = vec![PacketType::Control as u8];
        dg.extend_from_slice(&sealed.counter.to_be_bytes());
        dg.extend_from_slice(&sealed.ciphertext);

        // Ingest the datagram on peer a. It must not panic, must not retransmit anything,
        // and must return Outcome::None.
        let outcome = a.on_udp_datagram(&dg, 100);
        assert!(
            matches!(outcome, Outcome::None),
            "expected Outcome::None for evicted/unknown counter NACK, got non-None outcome"
        );
        assert_eq!(
            a.arq_retx_count, 0,
            "spurious NACK for evicted counter must not increment arq_retx_count"
        );
        assert!(
            a.retx_scratch.is_empty(),
            "retx scratch buffer must remain empty"
        );
    }

    #[test]
    fn dataplane_dispatch_trait_methods() {
        use yip_io::poll::Dispatch;
        let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);

        // 1. on_tun via Dispatch trait
        let mut out = Vec::new();
        let inner = vec![0x11u8; 200];
        <DataPlane as Dispatch>::on_tun(&mut a, &inner, 100, &mut out);
        assert!(
            !out.is_empty(),
            "on_tun must produce at least one egress datagram"
        );
        assert!(!out[0].bytes.is_empty());

        // 2. tick via Dispatch trait
        out.clear();
        <DataPlane as Dispatch>::tick(&mut a, 30_000, &mut out);
        assert!(
            !out.is_empty(),
            "tick must produce keepalive egress datagram"
        );

        // 3. recycle via Dispatch trait
        <DataPlane as Dispatch>::recycle(&mut a, &mut out);
        assert!(out.is_empty(), "recycle must drain the batch");
    }

    #[test]
    fn dataplane_daita_methods() {
        let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);
        let now = std::time::Instant::now();

        // Initially None
        assert!(a.daita_engine().is_none());
        assert!(a.daita_engine_mut().is_none());

        // Set Front profile
        a.set_daita_profile(yip_obf::DaitaProfile::Front, now)
            .unwrap();
        assert!(a.daita_engine().is_some());
        assert!(a.daita_engine_mut().is_some());
        assert_eq!(
            a.daita_engine().unwrap().profile(),
            &yip_obf::DaitaProfile::Front
        );

        // Normal recv triggers actions on Front via daita_engine_mut()
        let actions = a.daita_engine_mut().unwrap().on_normal_recv(now);
        assert!(
            !actions.is_empty(),
            "Front on_normal_recv must emit actions"
        );

        // Set Off profile resets engine to None
        a.set_daita_profile(yip_obf::DaitaProfile::Off, now)
            .unwrap();
        assert!(a.daita_engine().is_none());
    }

    #[test]
    fn test_dataplane_tick_trims_oversized_drained_scratch() {
        let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);

        assert_eq!(a.tun_drained.len(), 32);
        assert_eq!(a.tick_tun_drained.len(), 32);

        // Artificially grow tun_drained and tick_tun_drained to 64 elements
        // (simulating a large reorder burst).
        while a.tun_drained.len() < 64 {
            a.tun_drained.push(vec![0u8; 1500]);
        }
        while a.tick_tun_drained.len() < 64 {
            a.tick_tun_drained.push(vec![0u8; 1500]);
        }
        assert_eq!(a.tun_drained.len(), 64);
        assert_eq!(a.tick_tun_drained.len(), 64);
        assert!(a.tun_drained.capacity() >= 64);
        assert!(a.tick_tun_drained.capacity() >= 64);

        // Expand scratch buffers beyond 65_536 + 256 bytes
        let oversized_cap = 100_000;
        a.inner_scratch.reserve(oversized_cap);
        a.control_scratch.reserve(oversized_cap);
        a.wire_payload_scratch.reserve(oversized_cap);
        a.syn_clamp_buf.reserve(oversized_cap);
        assert!(a.inner_scratch.capacity() >= oversized_cap);
        assert!(a.control_scratch.capacity() >= oversized_cap);
        assert!(a.wire_payload_scratch.capacity() >= oversized_cap);
        assert!(a.syn_clamp_buf.capacity() >= oversized_cap);

        // Trigger tick sweep
        let now_ms = 1_000;
        a.tick(now_ms);

        // Verify both are trimmed back to 32 elements and capacity is reclaimed
        assert_eq!(a.tun_drained.len(), 32);
        assert_eq!(a.tick_tun_drained.len(), 32);
        assert_eq!(a.tun_drained.capacity(), 32);
        assert_eq!(a.tick_tun_drained.capacity(), 32);

        // Verify scratch buffers are shrunk down
        let max_scratch_cap = 65_536 + 256;
        assert!(a.inner_scratch.capacity() <= max_scratch_cap);
        assert!(a.control_scratch.capacity() <= max_scratch_cap);
        assert!(a.wire_payload_scratch.capacity() <= max_scratch_cap);
        assert!(a.syn_clamp_buf.capacity() <= max_scratch_cap);
    }

    /// A full-size inner packet (a 1400-byte TUN MTU's worth) crosses from
    /// `from` to `to`.
    fn full_size_packet_crosses(from: &mut DataPlane, to: &mut DataPlane, now_ms: u64) -> bool {
        let dgs = from.on_tun_packet(&[0x45u8; 1380], now_ms).to_vec();
        delivers(to, &dgs, now_ms)
    }

    /// Both peers at yipd's configured raw-path size (`mtu + 48` for the
    /// default 1400-byte TUN MTU), full-size packets crossing both ways.
    fn pair_at_configured_symbol_size() -> (DataPlane, DataPlane) {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.transport.set_symbol_size(1448);
        b.transport.set_symbol_size(1448);
        assert!(full_size_packet_crosses(&mut a, &mut b, 10));
        assert!(full_size_packet_crosses(&mut b, &mut a, 10));
        (a, b)
    }

    /// A PLPMTUD probe for symbol size T is exactly as large on the wire as a
    /// data datagram carrying a T-byte symbol, so a probe that gets through
    /// proves full-size data will. It used to be 11 bytes smaller.
    #[test]
    fn mtu_probe_is_as_large_as_a_data_datagram_at_its_size() {
        for obf in [false, true] {
            for t in [1120u16, 1320, 1436, 1530] {
                let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, obf);
                a.transport.set_symbol_size(t);
                let data = a.on_tun_packet(&vec![0x45u8; usize::from(t) + 100], 10);
                let largest = data.iter().map(|d| d.bytes.len()).max().unwrap();
                let probe = ControlFrame::MtuProbe {
                    probe_id: 1,
                    target_symbol_size: yip_transport::plpmtu::probe_len(t),
                    padding: vec![0; yip_transport::plpmtu::probe_padding_len(t)],
                };
                // Decodable by a receiver of any version: length == the field.
                assert!(ControlFrame::decode(&probe.encode()).is_some());
                let dgs = a.emit_control(&probe, 20).unwrap();
                assert_eq!(dgs.len(), 1);
                assert_eq!(dgs[0].bytes.len(), largest, "T={t} obf={obf}");
            }
        }
    }

    /// #535: A's MTU black-hole fallback shrinks A's symbols alone. B must
    /// still decode A's full-size packets, and A must still decode B's.
    #[test]
    fn black_hole_fallback_on_one_side_keeps_both_directions_decoding() {
        let (mut a, mut b) = pair_at_configured_symbol_size();
        let _ = a.plpmtu.on_ack(1, 1320);
        let _ = a.plpmtu.on_ack(2, 1436);
        // A's black-hole check confirms a black hole for large datagrams.
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let _ = run_black_hole_check(&mut a, &mut b, 100, 1400, 4);
        assert_eq!(a.transport.symbol_size(), 1120, "A fell back to the floor");
        assert_eq!(b.transport.symbol_size(), 1448, "B did not move");

        for t in 0..20 {
            assert!(
                full_size_packet_crosses(&mut a, &mut b, 200 + t),
                "B drops A's 1120-byte symbols (packet {t})"
            );
            assert!(
                full_size_packet_crosses(&mut b, &mut a, 200 + t),
                "A drops B's 1448-byte symbols (packet {t})"
            );
        }
    }

    /// #535: a roam resets the side that relearns the endpoint to the 1120
    /// floor while its peer stays put; both directions must keep decoding.
    #[test]
    fn roam_reset_on_one_side_keeps_both_directions_decoding() {
        let (mut a, mut b) = pair_at_configured_symbol_size();
        a.set_peer_addr("203.0.113.99:51820".parse().unwrap());
        assert_eq!(a.transport.symbol_size(), 1120);
        assert_eq!(b.transport.symbol_size(), 1448);
        for t in 0..20 {
            assert!(
                full_size_packet_crosses(&mut a, &mut b, 200 + t),
                "A->B packet {t}"
            );
            assert!(
                full_size_packet_crosses(&mut b, &mut a, 200 + t),
                "B->A packet {t}"
            );
        }
    }

    /// Send `b`'s loss report naming `missing`, up to `high`, to `a` at `now_ms`.
    fn feedback_to(
        a: &mut DataPlane,
        b: &mut DataPlane,
        high: u64,
        missing: Vec<u64>,
        now_ms: u64,
    ) {
        let delivered = u32::try_from(high.saturating_sub(missing.len() as u64)).unwrap_or(0);
        let report = yip_transport::LossReport {
            delivered_count: delivered,
            high_counter: high,
            missing,
        };
        let sealed = b
            .session
            .seal(&ControlFrame::Feedback(report).encode())
            .unwrap();
        let mut dg = vec![PacketType::Control as u8];
        dg.extend_from_slice(&sealed.counter.to_be_bytes());
        dg.extend_from_slice(&sealed.ciphertext);
        let _ = a.on_udp_datagram(&dg, now_ms);
    }

    /// The peer reports `n` large packets of `len` bytes of `a`'s lost.
    fn report_large_lost(a: &mut DataPlane, b: &mut DataPlane, n: u64, len: u16, now_ms: u64) {
        let first = a.sent_log.order.back().map_or(1, |&(c, _, _)| c + 1);
        for c in first..first + n {
            a.sent_log.insert(c, FlowClass::Bulk, len);
        }
        feedback_to(a, b, first + n, (first..first + n).collect(), now_ms);
    }

    /// Run `a`'s black-hole check from `now_ms` for up to `rounds` rounds over
    /// a path that passes datagrams up to `max_len` bytes (UDP payload), or
    /// none if `max_len` is 0. Returns the time after the last round.
    fn run_black_hole_check(
        a: &mut DataPlane,
        b: &mut DataPlane,
        mut now_ms: u64,
        max_len: usize,
        rounds: usize,
    ) -> u64 {
        for _ in 0..rounds {
            let sent: Vec<Vec<u8>> = a
                .tick(now_ms)
                .map(|d| d.iter().map(|d| d.bytes.clone()).collect())
                .unwrap_or_default();
            for dg in sent.iter().filter(|dg| dg.len() <= max_len) {
                let acks: Vec<Vec<u8>> = match b.on_udp_datagram(dg, now_ms + 5) {
                    Outcome::Send(out) => out.iter().map(|d| d.bytes.clone()).collect(),
                    _ => Vec::new(),
                };
                for ack in acks {
                    let _ = a.on_udp_datagram(&ack, now_ms + 10);
                }
            }
            now_ms += BH_ROUND_MAX_MS + 1;
        }
        // Let the last round end.
        let _ = a.tick(now_ms);
        now_ms
    }

    /// The configured size, with PLPMTUD's top tiers confirmed.
    fn pair_for_black_hole() -> (DataPlane, DataPlane) {
        let (mut a, b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.transport.set_symbol_size(1448);
        let _ = a.plpmtu.on_ack(1, 1320);
        let _ = a.plpmtu.on_ack(2, 1436);
        a.pmtu.update_confirmed_symbol_size(1436);
        (a, b)
    }

    /// #536: every large datagram lost, floor-size ones delivered. The check
    /// confirms it with probes and falls back to the floor.
    #[test]
    fn black_hole_is_confirmed_by_probes_and_falls_back() {
        let (mut a, mut b) = pair_for_black_hole();
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let _ = run_black_hole_check(&mut a, &mut b, 100, 1400, 4);
        assert_eq!(a.transport.symbol_size(), 1120, "fell back to the floor");
        assert_eq!(a.plpmtu.current_symbol_size(), 1120);
        assert_eq!(a.pmtu.tun_mtu(), 1184);
        assert_eq!(a.pmtu.confirmed_symbol_size(), 1120);
        assert_eq!(a.pmtu.max_mss_for_packet(true), 1220);
        assert_eq!(
            a.counters.mtu_blackhole_fallbacks.load(Ordering::Relaxed),
            1
        );
        let note = a.take_blackhole_note().expect("note");
        // The lost probe stood for the lost data: a 1416-byte object.
        assert_eq!(
            (note.from, note.to, note.lost_len, note.passed_len),
            (1448, 1120, 1452, 1156)
        );
    }

    /// Losses that are not about size (congestion): the large probe gets
    /// through, so there is no fallback, and the next check is held off.
    #[test]
    fn large_probe_acknowledged_means_no_black_hole() {
        let (mut a, mut b) = pair_for_black_hole();
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let t = run_black_hole_check(&mut a, &mut b, 100, 1500, 2);
        assert_eq!(a.transport.symbol_size(), 1448);
        assert_eq!(
            a.counters.mtu_blackhole_fallbacks.load(Ordering::Relaxed),
            0
        );
        // More of the same right away: held off, no probes.
        report_large_lost(&mut a, &mut b, 64, 1416, t);
        assert!(a.blackhole_check(t + 1).is_none(), "held off");
        assert!(
            a.blackhole_check(t + BH_HOLDOFF_MS).is_some(),
            "checked again later"
        );
    }

    /// A path that carries nothing is down, not narrow: no fallback.
    #[test]
    fn dead_path_is_not_a_black_hole() {
        let (mut a, mut b) = pair_for_black_hole();
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let _ = run_black_hole_check(&mut a, &mut b, 100, 0, 6);
        assert_eq!(a.transport.symbol_size(), 1448);
    }

    /// A late ack of an earlier round's large probe shows the size passes.
    #[test]
    fn late_ack_of_a_large_probe_ends_the_check() {
        let (mut a, mut b) = pair_for_black_hole();
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        // Earlier tick work (capabilities) may come first.
        let probes = (0..5)
            .map(|_| {
                a.tick(100)
                    .map(|d| d.iter().map(|d| d.bytes.clone()).collect::<Vec<_>>())
            })
            .find(|out| out.as_ref().is_some_and(|out| out.len() == 2))
            .flatten()
            .expect("probe pair");
        let large = probes.iter().max_by_key(|d| d.len()).unwrap().clone();
        // Round 1 times out with only the floor probe through.
        let t = run_black_hole_check(&mut a, &mut b, 100 + BH_ROUND_MAX_MS + 1, 1400, 1);
        let ack: Vec<Vec<u8>> = match b.on_udp_datagram(&large, t) {
            Outcome::Send(out) => out.iter().map(|d| d.bytes.clone()).collect(),
            _ => Vec::new(),
        };
        assert_eq!(ack.len(), 1);
        let _ = a.on_udp_datagram(&ack[0], t);
        let _ = run_black_hole_check(&mut a, &mut b, t, 1400, 4);
        assert_eq!(a.transport.symbol_size(), 1448);
    }

    /// With 1320 confirmed and 1416-byte objects black-holed, the fallback
    /// keeps 1320 rather than dropping to the floor.
    #[test]
    fn black_hole_falls_back_to_the_confirmed_tier_below_the_lost_size() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.transport.set_symbol_size(1448);
        let _ = a.plpmtu.on_ack(1, 1320);
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let _ = run_black_hole_check(&mut a, &mut b, 100, 1400, 4);
        assert_eq!(a.transport.symbol_size(), 1320);
        assert_eq!(a.plpmtu.current_symbol_size(), 1320);
        assert_eq!(a.pmtu.confirmed_symbol_size(), 1320);
        assert_eq!(a.take_blackhole_note().map(|n| n.to), Some(1320));
    }

    /// An ack whose id was never sent (0 among them) does not pass for a late
    /// ack of a large probe; real probe ids carry the shard.
    #[test]
    fn unknown_probe_ack_does_not_end_the_check() {
        let (mut a, mut b) = pair_for_black_hole();
        a.set_shard(3, 4);
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let probes = (0..5)
            .find_map(|_| a.blackhole_check(100))
            .expect("probe pair");
        for p in &probes {
            let ControlFrame::MtuProbe { probe_id, .. } = p else {
                panic!("probe");
            };
            assert_eq!(
                probe_id & 0xFF00,
                BH_PROBE_ID_BASE | 0x0300,
                "{probe_id:#x}"
            );
        }
        let ack = ControlFrame::MtuProbeAck {
            probe_id: 0,
            accepted_symbol_size: 1416,
        };
        let sealed = b.session.seal(&ack.encode()).unwrap();
        let mut dg = vec![PacketType::Control as u8];
        dg.extend_from_slice(&sealed.counter.to_be_bytes());
        dg.extend_from_slice(&sealed.ciphertext);
        let _ = a.on_udp_datagram(&dg, 105);
        assert!(!a.bh.late_large_ack, "id 0 is no late ack");
        assert!(!a.bh.round.is_some_and(|r| r.large_acked));
    }

    /// QUIC and relay paths turn the check off: no probes, no fallback.
    #[test]
    fn disabled_black_hole_check_does_nothing() {
        let (mut a, mut b) = pair_for_black_hole();
        a.set_blackhole_check(false);
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        assert!(a.blackhole_check(101).is_none());
        let _ = run_black_hole_check(&mut a, &mut b, 100, 1400, 4);
        assert_eq!(a.transport.symbol_size(), 1448);
        a.plpmtu_tier_failed(1436);
        assert!(a.blackhole_check(10_000).is_none());
    }

    /// A check running at a rekey starts over on the new epoch, and a
    /// fallback the old epoch had not reported is reported by the new one.
    #[test]
    fn rekey_restarts_a_running_check_and_keeps_the_note() {
        let (mut old, mut b) = pair_for_black_hole();
        report_large_lost(&mut old, &mut b, 64, 1416, 100);
        assert!((0..5).find_map(|_| old.blackhole_check(100)).is_some());
        let (mut new, _) = dataplane_pair(TunnelMode::L3Tun, false);
        new.adopt_path_state(&mut old);
        assert!(old.bh.round.is_none());
        assert!(new.blackhole_check(200).is_some(), "the new epoch checks");

        let (mut old, mut b) = pair_for_black_hole();
        report_large_lost(&mut old, &mut b, 64, 1416, 100);
        let _ = run_black_hole_check(&mut old, &mut b, 100, 1400, 4);
        let (mut new, _) = dataplane_pair(TunnelMode::L3Tun, false);
        new.adopt_path_state(&mut old);
        assert_eq!(new.take_blackhole_note().map(|n| n.to), Some(1120));
    }

    fn mtu_1450(_: SocketAddr) -> std::io::Result<u32> {
        Ok(1450)
    }
    fn mtu_1500(_: SocketAddr) -> std::io::Result<u32> {
        Ok(1500)
    }
    fn mtu_1100(_: SocketAddr) -> std::io::Result<u32> {
        Ok(1100)
    }

    /// A local interface narrower than the data (a 1450-byte Docker bridge,
    /// say) cuts the symbol size at the first tick, with no probing; a
    /// 1500-byte one leaves the 1416-byte objects alone (#538).
    #[test]
    fn local_interface_mtu_cuts_the_symbol_size_at_once() {
        let (mut a, _b) = pair_at_configured_symbol_size();
        a.local_mtu_lookup = mtu_1500;
        let _ = a.tick(10);
        assert_eq!(a.transport.symbol_size(), 1448, "1416-byte objects fit");
        assert!(a.take_blackhole_note().is_none());

        let (mut a, mut b2) = pair_at_configured_symbol_size();
        a.local_mtu_lookup = mtu_1450;
        let _ = a.tick(10);
        assert_eq!(a.transport.symbol_size(), 1450 - 28 - 36);
        let note = a.take_blackhole_note().expect("note");
        assert_eq!((note.local_mtu, note.passed_len), (Some(1450), 1450));
        // The largest datagram it would have sent: a full-size packet's.
        assert!(
            note.lost_len > 1450 && note.lost_len < 1512,
            "{}",
            note.lost_len
        );
        assert_eq!(a.counters.mtu_local_fits.load(Ordering::Relaxed), 1);
        // Full-size packets still cross, now in datagrams that fit.
        let dgs = a.on_tun_packet(&[0x45u8; 1400], 20).to_vec();
        assert!(
            dgs.iter().all(|d| d.bytes.len() + 28 <= 1450),
            "fits the interface"
        );
        assert!(delivers(&mut b2, &dgs, 21));
    }

    /// Through a relay the wrap's bytes count, and the interface is the one
    /// toward the relay server.
    #[test]
    fn relay_wrap_counts_against_the_local_mtu() {
        let (mut a, mut b) = pair_at_configured_symbol_size();
        a.local_mtu_lookup = mtu_1500;
        let relay: SocketAddr = "198.51.100.9:3478".parse().unwrap();
        a.set_local_mtu_check(true, Some((relay, 33)));
        // A full-size packet (a 1416-byte object) has been sent.
        let _ = a.on_tun_packet(&[0x45u8; 1400], 5);
        let _ = a.tick(10);
        assert_eq!(a.transport.symbol_size(), 1500 - 28 - 36 - 33);
        assert_eq!(a.take_blackhole_note().map(|n| n.peer), Some(relay));
        let dgs = a.on_tun_packet(&[0x45u8; 1400], 20).to_vec();
        assert!(dgs.iter().all(|d| d.bytes.len() + 33 + 28 <= 1500));
        assert!(delivers(&mut b, &dgs, 21));
        // Off under QUIC.
        let (mut a, _b) = pair_at_configured_symbol_size();
        a.local_mtu_lookup = mtu_1100;
        a.set_local_mtu_check(false, None);
        let _ = a.tick(10);
        assert_eq!(a.transport.symbol_size(), 1448);
    }

    /// Below the PLPMTUD floor the interface still sets the size: the
    /// receiver takes any symbol size (#535).
    #[test]
    fn local_interface_below_the_floor_cuts_below_the_floor() {
        let (mut a, mut b) = pair_at_configured_symbol_size();
        a.local_mtu_lookup = mtu_1100;
        let _ = a.tick(10);
        assert_eq!(a.transport.symbol_size(), 1100 - 28 - 36);
        let dgs = a.on_tun_packet(&[0x45u8; 1400], 20).to_vec();
        assert!(dgs.iter().all(|d| d.bytes.len() + 28 <= 1100));
        assert!(delivers(&mut b, &dgs, 21));
    }

    /// A refused datagram to the peer has the interface MTU read again.
    #[test]
    fn refused_datagram_rereads_the_local_mtu() {
        let (mut a, _b) = pair_at_configured_symbol_size();
        a.local_mtu_lookup = mtu_1500;
        let _ = a.tick(10);
        assert_eq!(a.transport.symbol_size(), 1448);
        a.local_mtu_lookup = mtu_1450;
        let _ = a.tick(20);
        assert_eq!(a.transport.symbol_size(), 1448, "nothing refused yet");
        yip_io::local_mtu::note_too_big(a.peer_addr);
        let _ = a.tick(2_000);
        assert_eq!(a.transport.symbol_size(), 1386);
    }

    /// Give `a` a peer address of its own: DF-clear holds are process-wide,
    /// and a session to a held address stamps its datagrams DF-clear, so a
    /// test that holds the shared test address would change its neighbours'.
    fn own_peer_addr(a: &mut DataPlane) -> SocketAddr {
        static NEXT_PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(20_000);
        let port = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
        a.peer_addr = SocketAddr::from(([203, 0, 113, 2], port));
        a.refresh_egress_df_clear();
        a.peer_addr
    }

    /// Run `a`'s check rounds over a path that carries nothing with DF set
    /// and everything with DF clear (a hop narrower than the floor that
    /// fragments): a datagram's `df_clear` alone stands for its DF bit, as
    /// on the send paths. `a` gets an address of its own first, unless it
    /// already holds one DF-clear.
    fn run_df_clear_rounds(
        a: &mut DataPlane,
        b: &mut DataPlane,
        mut now_ms: u64,
        rounds: usize,
    ) -> u64 {
        if !a.df_clear {
            own_peer_addr(a);
        }
        for _ in 0..rounds {
            let sent: Vec<(Vec<u8>, bool)> = a
                .tick(now_ms)
                .map(|d| d.iter().map(|d| (d.bytes.clone(), d.df_clear)).collect())
                .unwrap_or_default();
            // Only what went out with DF clear.
            for (dg, _) in sent.iter().filter(|(_, df_clear)| *df_clear) {
                let acks: Vec<Vec<u8>> = match b.on_udp_datagram(dg, now_ms + 5) {
                    Outcome::Send(out) => out.iter().map(|d| d.bytes.clone()).collect(),
                    _ => Vec::new(),
                };
                for ack in acks {
                    let _ = a.on_udp_datagram(&ack, now_ms + 10);
                }
            }
            now_ms += BH_ROUND_MAX_MS + 1;
        }
        let _ = a.tick(now_ms);
        now_ms
    }

    /// An IPv4 path narrower than the floor, with no ICMP: even floor-size
    /// probes are lost with DF set. The check tries again with DF clear;
    /// they pass (fragmented), so the peer stays DF-clear at the floor.
    #[test]
    fn floor_probes_lost_with_df_set_retry_with_df_clear() {
        let (mut a, mut b) = pair_for_black_hole();
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let _ = run_df_clear_rounds(&mut a, &mut b, 100, 12);
        assert!(a.df_clear, "DF clear toward the peer");
        assert_eq!(a.transport.symbol_size(), 1120);
        let note = a.take_blackhole_note().expect("note");
        assert!(note.df_clear);
        assert_eq!(a.counters.mtu_df_clear.load(Ordering::Relaxed), 1);
        // PLPMTUD sends no probes while DF is clear.
        for t in 0..40u64 {
            if let Some(out) = a.tick(20_000 + t * 1_000) {
                assert!(out.iter().all(|d| d.bytes.len() < 1300), "no large probe");
            }
        }
        // A roam goes back to DF set, and drops the raise timer.
        assert_ne!(a.df_raise.next_ms, 0);
        a.set_peer_addr("198.51.100.20:443".parse().unwrap());
        assert!(!a.df_clear);
        assert!(!a.egress_df_clear);
        assert_eq!(a.df_raise.next_ms, 0);
        assert!(a.df_raise.probe.is_none() && !a.df_raise.in_cycle);
        assert_eq!(a.df_raise.ids, [None; DF_CLEAR_RAISE_TRIES as usize]);
    }

    /// A black hole whose floor-probe acks come late for a while (a queue
    /// the in-flight upload filled, say), then on time: datagrams over
    /// 1400 bytes are lost whatever DF says. Late acks are no sign of a hop
    /// narrower than the floor, so A never goes DF-clear; it falls back
    /// with DF set.
    #[test]
    fn late_floor_acks_are_not_a_hop_narrower_than_the_floor() {
        let (mut a, mut b) = pair_for_black_hole();
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let mut now_ms = 100;
        let mut late: Vec<Vec<u8>> = Vec::new();
        for round in 0..16 {
            let sent: Vec<Vec<u8>> = a
                .tick(now_ms)
                .map(|d| d.iter().map(|d| d.bytes.clone()).collect())
                .unwrap_or_default();
            // Last round's acks land only now, after this round went out.
            for ack in late.drain(..) {
                let _ = a.on_udp_datagram(&ack, now_ms + 1);
            }
            for dg in sent.iter().filter(|dg| dg.len() <= 1400) {
                let acks: Vec<Vec<u8>> = match b.on_udp_datagram(dg, now_ms + 5) {
                    Outcome::Send(out) => out.iter().map(|d| d.bytes.clone()).collect(),
                    _ => Vec::new(),
                };
                if round < 6 {
                    late.extend(acks);
                } else {
                    for ack in acks {
                        let _ = a.on_udp_datagram(&ack, now_ms + 10);
                    }
                }
            }
            now_ms += BH_ROUND_MAX_MS + 1;
        }
        let _ = a.tick(now_ms);
        assert!(!a.df_clear, "late acks are not a sub-floor hop");
        assert_eq!(a.counters.mtu_df_clear.load(Ordering::Relaxed), 0);
    }

    /// The same at the floor already (after a roam, say): floor-size losses
    /// on IPv4 still start the check.
    #[test]
    fn at_the_floor_large_losses_still_check_on_ipv4() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.transport.set_symbol_size(1120);
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let _ = run_df_clear_rounds(&mut a, &mut b, 100, 12);
        assert!(a.df_clear);
    }

    /// Nothing with DF clear either: the path is down, DF goes back on.
    #[test]
    fn dead_path_with_df_clear_too_goes_back_to_df_set() {
        let (mut a, mut b) = pair_for_black_hole();
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let _ = run_black_hole_check(&mut a, &mut b, 100, 0, 12);
        assert!(!a.df_clear);
        assert_eq!(a.transport.symbol_size(), 1448);
        assert!(a.take_blackhole_note().is_none());
        assert!(
            a.bh.round.is_none(),
            "one DF-clear trial, then the check ends"
        );
    }

    /// IPv6 routers never fragment: no DF-clear retry there.
    #[test]
    fn ipv6_peer_never_clears_df() {
        let (mut a, mut b) = pair_for_black_hole();
        a.set_peer_addr("[2001:db8::2]:443".parse().unwrap());
        a.transport.set_symbol_size(1448);
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        // No round sends a DF-clear probe, and the check ends.
        let mut now_ms = 100;
        for _ in 0..12 {
            if let Some(out) = a.tick(now_ms) {
                assert!(out.iter().all(|d| !d.df_clear), "no DF-clear probe");
            }
            now_ms += BH_ROUND_MAX_MS + 1;
        }
        assert!(!a.df_clear);
        assert!(a.bh.round.is_none());
        assert!(!a.bh.df_clear_trial);
    }

    /// A rekey keeps DF clear toward the same peer.
    #[test]
    fn rekey_keeps_df_clear() {
        let (mut old, mut b) = pair_for_black_hole();
        report_large_lost(&mut old, &mut b, 64, 1416, 100);
        let _ = run_df_clear_rounds(&mut old, &mut b, 100, 12);
        assert!(old.df_clear);
        let (mut new, _) = dataplane_pair(TunnelMode::L3Tun, false);
        new.peer_addr = old.peer_addr;
        new.adopt_path_state(&mut old);
        assert!(new.df_clear);
        // The hold moved: the old epoch no longer holds, but still sends
        // DF-clear while it lasts (the new one holds the peer).
        assert!(!old.df_clear);
        assert!(yip_io::local_mtu::is_df_clear(old.peer_addr));
        if let Some(out) = old.tick_feedback(100_000) {
            assert!(out.iter().all(|d| d.df_clear));
        }
        assert!(old.egress_df_clear);
        drop(new);
        assert!(!yip_io::local_mtu::is_df_clear(old.peer_addr));
    }

    /// Tick `a` from `from_ms` on until the raise timer sends a probe; what
    /// that tick sent, as (bytes, DF clear), and when.
    fn tick_until_raise_probe(a: &mut DataPlane, from_ms: u64) -> (u64, Vec<(Vec<u8>, bool)>) {
        let before = a.df_raise.probe;
        for now_ms in from_ms..from_ms + 50 {
            let out: Vec<(Vec<u8>, bool)> = a
                .tick(now_ms)
                .map(|d| d.iter().map(|d| (d.bytes.clone(), d.df_clear)).collect())
                .unwrap_or_default();
            if a.df_raise.probe.is_some() && a.df_raise.probe != before {
                return (now_ms, out);
            }
        }
        panic!("no raise probe");
    }

    /// RFC 8899's raise timer ends a DF-clear fallback once the path carries
    /// the floor with DF set again: not before it is due; a lost probe is
    /// tried again a round wait later; the acknowledged one goes back to DF
    /// set and lets PLPMTUD probe up again.
    #[test]
    fn df_clear_ends_once_the_floor_passes_with_df_set() {
        let (mut a, mut b) = pair_for_black_hole();
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let t = run_df_clear_rounds(&mut a, &mut b, 100, 12);
        assert!(a.df_clear);
        let peer = a.peer_addr;
        let due = a.df_raise.next_ms;
        assert!(due > t && due <= t + DF_CLEAR_RAISE_MS);
        // No raise probe before the first interval is up.
        assert_eq!(a.df_raise.ids, [None; DF_CLEAR_RAISE_TRIES as usize]);
        assert_eq!(a.df_raise.tries, 0);
        // Meanwhile the data goes DF-clear.
        let dgs = a.on_tun_packet(&[0x45u8; 1000], t).to_vec();
        assert!(!dgs.is_empty() && dgs.iter().all(|d| d.df_clear));
        // Not before it is due; at once when it is (the first try is lost).
        assert!(a.df_clear_raise(due - 1).is_none(), "not yet");
        assert!(a.df_clear_raise(due).is_some(), "due");
        let wait = a.bh_round_wait();
        assert!(a.df_clear_raise(due + wait - 1).is_none(), "waiting");
        // Tried again, from tick, with DF set.
        let (_, out) = tick_until_raise_probe(&mut a, due + wait);
        assert_eq!(a.df_raise.tries, 2);
        assert_eq!(out.len(), 1);
        assert!(!out[0].1, "DF set");
        assert!(out[0].0.len() > 1100, "floor-size: {}", out[0].0.len());
        // The narrow hop has gone: it is delivered and acknowledged.
        let now_ms = due + wait + 60;
        let acks: Vec<Vec<u8>> = match b.on_udp_datagram(&out[0].0, now_ms) {
            Outcome::Send(out) => out.iter().map(|d| d.bytes.clone()).collect(),
            _ => Vec::new(),
        };
        assert_eq!(acks.len(), 1);
        let backoff = a.plpmtu.probe_interval_ms();
        let _ = a.on_udp_datagram(&acks[0], now_ms + 5);
        assert!(!a.df_clear, "back to DF set");
        // PLPMTUD starts over without the fallback's backoff.
        let base = yip_transport::plpmtu::PlpmtuController::new().probe_interval_ms();
        assert!(backoff > base, "the fallback backed off");
        assert_eq!(a.plpmtu.probe_interval_ms(), base);
        assert!(!yip_io::local_mtu::is_df_clear(peer));
        assert!(a.df_raise.probe.is_none());
        assert_eq!(
            a.counters.mtu_df_clear_recoveries.load(Ordering::Relaxed),
            1
        );
        let dgs = a.on_tun_packet(&[0x45u8; 1000], now_ms + 10).to_vec();
        assert!(!dgs.is_empty() && dgs.iter().all(|d| !d.df_clear));
        // PLPMTUD probes up from the floor again, with DF set.
        assert_eq!(
            a.plpmtu.candidate_symbol_size(),
            Some(yip_transport::plpmtu::PLPMTU_LADDER[1])
        );
        let probe = (0..60u64)
            .filter_map(|i| a.tick(now_ms + 20 + i * 1_000).map(<[_]>::to_vec))
            .flatten()
            .find(|d| d.bytes.len() > 1250);
        assert!(probe.is_some_and(|d| !d.df_clear), "a larger probe, DF set");
        // No raise timer left running.
        assert!(a.df_clear_raise(now_ms + 2 * DF_CLEAR_RAISE_MS).is_none());
    }

    /// While the path is still narrower than the floor every DF-set probe
    /// is lost: after its tries DF clear stays, and the timer starts over.
    #[test]
    fn df_clear_stays_while_the_path_is_still_narrow() {
        let (mut a, mut b) = pair_for_black_hole();
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let _ = run_df_clear_rounds(&mut a, &mut b, 100, 12);
        assert!(a.df_clear);
        let mut now_ms = a.df_raise.next_ms;
        // An ack of a probe that is not a raise probe proves nothing.
        let ack = ControlFrame::MtuProbeAck {
            probe_id: 0x0042,
            accepted_symbol_size: 1416,
        };
        let sealed = b.session.seal(&ack.encode()).unwrap();
        let mut dg = vec![PacketType::Control as u8];
        dg.extend_from_slice(&sealed.counter.to_be_bytes());
        dg.extend_from_slice(&sealed.ciphertext);
        let _ = a.on_udp_datagram(&dg, now_ms - 1);
        assert!(a.df_clear, "still DF clear after another probe's ack");
        for tries in 1..=DF_CLEAR_RAISE_TRIES {
            let (sent_ms, out) = tick_until_raise_probe(&mut a, now_ms);
            assert_eq!(a.df_raise.tries, tries);
            // DF set: lost on the narrow hop (never delivered).
            assert!(out.iter().all(|(_, df_clear)| !df_clear));
            now_ms = sent_ms + a.bh_round_wait();
        }
        let last_sent = a.df_raise.probe.map(|(_, sent)| sent).unwrap();
        assert!(a.df_clear_raise(now_ms - 1).is_none());
        assert_eq!(a.df_raise.probe.map(|(_, sent)| sent), Some(last_sent));
        assert!(a.df_clear_raise(now_ms).is_none(), "no fourth try");
        assert!(a.df_clear, "still DF clear");
        assert_eq!(a.df_raise.tries, 0);
        assert!(a.df_raise.probe.is_none());
        assert_eq!(a.df_raise.next_ms, now_ms + DF_CLEAR_RAISE_MS);
        assert_eq!(
            a.counters.mtu_df_clear_recoveries.load(Ordering::Relaxed),
            0
        );
        // The data still goes DF-clear, and the next interval tries again.
        let dgs = a.on_tun_packet(&[0x45u8; 1000], now_ms + 1).to_vec();
        assert!(dgs.iter().all(|d| d.df_clear));
        assert!(a.df_clear_raise(now_ms + DF_CLEAR_RAISE_MS - 1).is_none());
        // Not with the check off (QUIC, a relay).
        a.set_blackhole_check(false);
        assert!(a.df_clear_raise(now_ms + DF_CLEAR_RAISE_MS).is_none());
        a.set_blackhole_check(true);
        let old_ids = a.df_raise.ids;
        assert!(a.df_clear_raise(now_ms + DF_CLEAR_RAISE_MS).is_some());
        // A new cycle: the last one's ids no longer count.
        let id = a.df_raise.probe.map(|(id, _)| id);
        assert_eq!(a.df_raise.ids, [id, None, None]);
        assert!(old_ids.iter().all(|old| old.is_some() && *old != id));
    }

    /// A rekey keeps the raise timer: rekeys come more often than it fires.
    /// A probe out at the rekey is sent again by the new epoch.
    #[test]
    fn rekey_keeps_the_raise_timer() {
        let (mut old, mut b) = pair_for_black_hole();
        report_large_lost(&mut old, &mut b, 64, 1416, 100);
        let _ = run_df_clear_rounds(&mut old, &mut b, 100, 12);
        let due = old.df_raise.next_ms;
        let (mut new, _) = dataplane_pair(TunnelMode::L3Tun, false);
        new.peer_addr = old.peer_addr;
        new.adopt_path_state(&mut old);
        assert_eq!(new.df_raise.next_ms, due);
        assert!(new.df_clear_raise(due - 1).is_none());
        // A probe out when the next rekey comes.
        assert!(new.df_clear_raise(due).is_some());
        let first = new.df_raise.probe.map(|(id, _)| id);
        let (mut newer, _) = dataplane_pair(TunnelMode::L3Tun, false);
        newer.peer_addr = new.peer_addr;
        newer.adopt_path_state(&mut new);
        assert!(newer.df_raise.probe.is_none());
        assert_eq!(newer.df_raise.tries, 0, "the try is not counted");
        assert!(
            newer.df_clear_raise(due + 1).is_some(),
            "sent again at once"
        );
        // The first probe's id still counts: its ack may yet come; the
        // resent one has an id of its own.
        let second = newer.df_raise.probe.map(|(id, _)| id);
        assert_ne!(first, second, "a new id");
        assert!(newer.df_raise.ids.contains(&first));
        assert!(newer.df_raise.ids.contains(&second));
        assert!(
            new.df_raise.ids.iter().all(Option::is_none),
            "moved, not copied"
        );
    }

    /// A rekey after the last try: every id slot is taken, so the resent
    /// probe's id takes the oldest one's. The probe out at the rekey still
    /// counts.
    #[test]
    fn a_rekey_after_the_last_try_keeps_the_probe_out() {
        let (mut old, mut b) = pair_for_black_hole();
        report_large_lost(&mut old, &mut b, 64, 1416, 100);
        let _ = run_df_clear_rounds(&mut old, &mut b, 100, 12);
        let mut now_ms = old.df_raise.next_ms;
        let mut sent = Vec::new();
        for _ in 0..DF_CLEAR_RAISE_TRIES {
            assert!(old.df_clear_raise(now_ms).is_some());
            sent.push(old.df_raise.probe.map(|(id, _)| id));
            now_ms += old.bh_round_wait();
        }
        assert_eq!(old.df_raise.ids.to_vec(), sent);
        let (mut new, _) = dataplane_pair(TunnelMode::L3Tun, false);
        new.peer_addr = old.peer_addr;
        new.adopt_path_state(&mut old);
        assert_eq!(new.df_raise.tries, DF_CLEAR_RAISE_TRIES - 1);
        assert!(new.df_clear_raise(now_ms).is_some(), "sent again");
        let resent = new.df_raise.probe.map(|(id, _)| id);
        assert!(!sent.contains(&resent));
        assert_eq!(new.df_raise.ids, [sent[1], sent[2], resent]);
    }

    /// Another session's hold (another shard's) flags this session's
    /// datagrams too, and its release unflags them; PLPMTUD does not probe
    /// meanwhile.
    #[test]
    fn another_sessions_hold_flags_this_sessions_datagrams() {
        let (mut a, mut b) = pair_for_black_hole();
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let _ = run_df_clear_rounds(&mut a, &mut b, 100, 12);
        assert!(a.df_clear);
        let (mut c, _) = dataplane_pair(TunnelMode::L3Tun, false);
        c.peer_addr = a.peer_addr;
        let dgs = c.on_tun_packet(&[0x45u8; 1000], 10).to_vec();
        assert!(!dgs.is_empty() && dgs.iter().all(|d| d.df_clear));
        assert!(!c.df_clear, "c holds nothing itself");
        // Pipeline mode too: the worker's item carries the flag.
        let item = c
            .prepare_outbound_item(&[0x45u8; 100], 0, 11)
            .expect("item");
        assert!(item.df_clear);
        for i in 0..30u64 {
            if let Some(out) = c.tick(20 + i * 1_000) {
                assert!(out.iter().all(|d| d.df_clear && d.bytes.len() < 1250));
            }
        }
        a.df_clear_recovered();
        let dgs = c.on_tun_packet(&[0x45u8; 1000], 40_000).to_vec();
        assert!(!dgs.is_empty() && dgs.iter().all(|d| !d.df_clear));
        let item = c
            .prepare_outbound_item(&[0x45u8; 100], 0, 40_001)
            .expect("item");
        assert!(!item.df_clear);
    }

    /// #547 with main's DF-clear hold: a copy leaves with DF as its packet
    /// would when the copy goes, not when it was owed, whether this session
    /// or another holds the peer.
    #[test]
    fn a_copy_goes_with_df_as_its_packet_would() {
        let (mut a, mut b) = pair_for_black_hole();
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let _ = run_df_clear_rounds(&mut a, &mut b, 100, 12);
        assert!(a.df_clear);
        // A retransmission at `at` + 100 owes one copy.
        let owe = |c: &mut DataPlane, d: &mut DataPlane, at: u64| {
            stock_retx(c, 1, at);
            c.rtt.on_send(1, at);
            assert_eq!(feed_report(c, d, 1, vec![0], at + 100), 1, "retransmitted");
        };
        let take = |c: &mut DataPlane, at: u64| {
            let mut out = Vec::new();
            c.take_copies(at + 100 + ONE_COPY, &mut out);
            assert_eq!(out.len(), 1, "its copy");
            out[0].df_clear
        };
        let (mut c, mut d) = dataplane_pair(TunnelMode::L3Tun, false);
        c.peer_addr = a.peer_addr;
        owe(&mut c, &mut d, 1_000);
        assert!(take(&mut c, 1_000), "held by another session");
        // Owed while held, sent after the hold ended: DF set again.
        let (mut e, mut f) = dataplane_pair(TunnelMode::L3Tun, false);
        e.peer_addr = a.peer_addr;
        owe(&mut e, &mut f, 50_000);
        a.df_clear_recovered();
        assert!(!take(&mut e, 50_000), "released before the copy went");
    }

    /// A recovery is counted when the peer leaves the held set: while
    /// another session still holds it, its datagrams stay DF-clear, and that
    /// session counts once its own timer finds the same.
    #[test]
    fn a_recovery_is_counted_once_the_peer_leaves_the_held_set() {
        let (mut a, mut b) = pair_for_black_hole();
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let _ = run_df_clear_rounds(&mut a, &mut b, 100, 12);
        let (mut c, _) = dataplane_pair(TunnelMode::L3Tun, false);
        c.peer_addr = a.peer_addr;
        c.set_df_clear(true);
        a.df_clear_recovered();
        assert!(!a.df_clear && a.egress_df_clear, "c still holds the peer");
        assert_eq!(
            a.counters.mtu_df_clear_recoveries.load(Ordering::Relaxed),
            0
        );
        c.df_clear_recovered();
        assert!(!c.egress_df_clear);
        assert_eq!(
            c.counters.mtu_df_clear_recoveries.load(Ordering::Relaxed),
            1
        );
        assert!(!a.egress_df_clear());
    }

    /// An ack of an earlier try of the cycle counts, however late: any
    /// DF-set floor probe acknowledged proves the path.
    #[test]
    fn a_late_raise_probe_ack_still_ends_df_clear() {
        let (mut a, mut b) = pair_for_black_hole();
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let _ = run_df_clear_rounds(&mut a, &mut b, 100, 12);
        assert!(a.df_clear);
        let due = a.df_raise.next_ms;
        let (sent_ms, first) = tick_until_raise_probe(&mut a, due);
        let mut now_ms = sent_ms;
        // All three tries time out; the timer starts over.
        for _ in 1..DF_CLEAR_RAISE_TRIES {
            now_ms += a.bh_round_wait();
            let (t, _) = tick_until_raise_probe(&mut a, now_ms);
            now_ms = t;
        }
        now_ms += a.bh_round_wait();
        assert!(a.df_clear_raise(now_ms).is_none());
        assert!(a.df_raise.probe.is_none() && a.df_clear);
        // Now the first try's ack arrives.
        let acks: Vec<Vec<u8>> = match b.on_udp_datagram(&first[0].0, now_ms + 1) {
            Outcome::Send(out) => out.iter().map(|d| d.bytes.clone()).collect(),
            _ => Vec::new(),
        };
        assert_eq!(acks.len(), 1);
        let _ = a.on_udp_datagram(&acks[0], now_ms + 2);
        assert!(!a.df_clear, "a late ack ends it");
        assert_eq!(
            a.counters.mtu_df_clear_recoveries.load(Ordering::Relaxed),
            1
        );
    }

    /// A round is judged once its wait is over, not before; a large probe
    /// acknowledged ends it at once.
    #[test]
    fn a_round_waits_unless_its_large_probe_is_acknowledged() {
        let (mut a, mut b) = pair_for_black_hole();
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        assert!(a.blackhole_check(100).is_some());
        let first = a.bh.round.map(|r| r.large_id);
        assert!(a.blackhole_check(101).is_none(), "waiting");
        assert!(
            a.blackhole_check(100 + BH_ROUND_MIN_MS - 1).is_none(),
            "waiting"
        );
        assert_eq!(a.bh.round.map(|r| r.large_id), first, "same round");
        let wait = a
            .rtt
            .upper_ms()
            .unwrap_or(BH_ROUND_NO_RTT_MS)
            .saturating_add(BH_ROUND_EXTRA_MS)
            .clamp(BH_ROUND_MIN_MS, BH_ROUND_MAX_MS);
        assert!(a.blackhole_check(100 + wait - 1).is_none(), "waiting");
        assert!(
            a.blackhole_check(100 + wait).is_some(),
            "judged: the next round"
        );
        let t = 100 + wait;
        if let Some(r) = a.bh.round.as_mut() {
            r.large_acked = true;
        }
        assert!(a.blackhole_check(t + 1).is_none());
        assert!(a.bh.round.is_none(), "ended");
        assert_eq!(a.bh.holdoff_until_ms, t + 1 + BH_HOLDOFF_MS);
    }

    /// The underlay tier a confirmed symbol size stands for.
    #[test]
    fn wire_mtu_tiers() {
        assert_eq!(plpmtu_wire_mtu(1530), 1500);
        assert_eq!(plpmtu_wire_mtu(1436), 1500);
        assert_eq!(plpmtu_wire_mtu(1435), 1280);
        assert_eq!(plpmtu_wire_mtu(1320), 1280);
        assert_eq!(plpmtu_wire_mtu(1319), 1184);
        assert_eq!(plpmtu_wire_mtu(1120), 1184);
    }

    /// Probe ids: 0xF000, the shard in four bits, a sequence in eight.
    #[test]
    fn black_hole_probe_ids_carry_the_shard() {
        let (mut a, _b) = pair_for_black_hole();
        a.shard = (21, 32);
        a.bh.next_id = 254;
        let ids = |p: [ControlFrame; 2]| {
            p.map(|f| match f {
                ControlFrame::MtuProbe { probe_id, .. } => probe_id,
                _ => panic!("probe"),
            })
        };
        assert_eq!(ids(a.blackhole_round(1448, 0)), [0xF5FF, 0xF500]);
        assert_eq!(ids(a.blackhole_round(1448, 0)), [0xF501, 0xF502]);
    }

    /// PLPMTUD giving up on a tier as large as the symbol size starts a
    /// check; a tier above it does not.
    #[test]
    fn failed_tier_at_the_symbol_size_starts_a_check() {
        let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.transport.set_symbol_size(1436);
        a.plpmtu_tier_failed(1437);
        assert!(a.blackhole_check(10).is_none());
        a.plpmtu_tier_failed(1436);
        assert!(a.blackhole_check(10).is_some());
    }

    /// Every check holds the next one off the same 1 s, however many found
    /// only congestion before it: a black hole starting after a run of them
    /// is checked within a second (#538).
    #[test]
    fn hold_off_stays_one_second() {
        let (mut a, _b) = pair_for_black_hole();
        let mut t = 100_000;
        for _ in 0..5 {
            a.blackhole_check_done(t);
            assert_eq!(a.bh.holdoff_until_ms, t + 1_000);
            t += 1_000;
        }
    }

    /// Suspected large losses start a check once the hold-off has run out,
    /// at that exact millisecond, not before.
    #[test]
    fn a_check_starts_when_the_hold_off_ends() {
        let (mut a, _b) = pair_for_black_hole();
        a.blackhole_check_done(100_000);
        let until = a.bh.holdoff_until_ms;
        a.bh.suspect_large = BH_SUSPECT_LARGE;
        a.bh.suspect_sym = a.transport.symbol_size();
        assert!(a.blackhole_check(until - 1).is_none(), "held off");
        assert!(a.blackhole_check(until).is_some(), "hold-off over");
    }

    /// Turning the check on again keeps a check in progress; turning it off
    /// drops it.
    #[test]
    fn set_blackhole_check_drops_a_check_only_when_turned_off() {
        let (mut a, mut b) = pair_for_black_hole();
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        assert!(a.blackhole_check(100).is_some());
        a.set_blackhole_check(true);
        assert!(a.bh.round.is_some(), "still running");
        a.set_blackhole_check(false);
        a.set_blackhole_check(true);
        assert!(a.bh.round.is_none(), "dropped");
        assert_eq!(a.bh.suspect_large, 0);
    }

    /// A PLPMTUD tier confirmed below the lost size is kept; one as large as
    /// the lost size, or the floor itself, is not.
    #[test]
    fn black_hole_fallback_keeps_a_confirmed_tier_below_the_lost_size() {
        for (confirmed, lost, to) in [(1320, 1436, 1320), (1436, 1436, 1120), (1120, 1436, 1120)] {
            let (mut a, _b) = pair_for_black_hole();
            a.plpmtu = PlpmtuController::new();
            if confirmed > 1120 {
                let _ = a.plpmtu.on_ack(1, 1320);
            }
            if confirmed > 1320 {
                let _ = a.plpmtu.on_ack(2, 1436);
            }
            assert_eq!(a.plpmtu.current_symbol_size(), confirmed);
            a.mtu_blackhole_fallback(lost, 1120);
            assert_eq!(a.transport.symbol_size(), to, "{confirmed} {lost}");
            let tun = if to == 1320 { 1212 } else { 1184 };
            assert_eq!(a.pmtu.tun_mtu(), tun, "{confirmed} {lost}");
            assert_eq!(a.pmtu.confirmed_symbol_size(), to);
            // Probing starts over from the floor unless a tier is kept.
            assert_eq!(
                a.plpmtu.current_symbol_size(),
                if to == 1320 { 1320 } else { 1120 }
            );
        }
    }

    /// At the floor already, a DF-clear fallback still sets the floor tier.
    #[test]
    fn df_clear_fallback_at_the_floor_sets_the_floor_tier() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.transport.set_symbol_size(1120);
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let _ = run_df_clear_rounds(&mut a, &mut b, 100, 12);
        assert!(a.df_clear);
        assert_eq!(a.pmtu.tun_mtu(), 1184);
        assert_eq!(a.pmtu.confirmed_symbol_size(), 1120);
    }

    /// A session held DF-clear lets go of the hold when dropped.
    #[test]
    fn dropping_a_df_clear_session_releases_the_hold() {
        let (mut a, _b) = pair_for_black_hole();
        let peer: SocketAddr = "198.51.100.77:4242".parse().unwrap();
        a.set_peer_addr(peer);
        a.set_df_clear(true);
        assert!(yip_io::local_mtu::is_df_clear(peer));
        drop(a);
        assert!(!yip_io::local_mtu::is_df_clear(peer));
    }

    /// A roam releases the old address's DF-clear hold, not the new one's:
    /// `set_peer_addr` drops the hold before it changes the address.
    #[test]
    fn a_roam_releases_the_old_addresss_df_clear_hold() {
        let (mut a, _b) = pair_for_black_hole();
        let old: SocketAddr = "198.51.100.81:4242".parse().unwrap();
        let new: SocketAddr = "198.51.100.82:4242".parse().unwrap();
        a.set_peer_addr(old);
        a.set_df_clear(true);
        assert!(yip_io::local_mtu::is_df_clear(old));
        a.set_peer_addr(new);
        assert!(!a.df_clear, "a new path starts with DF set");
        assert!(!yip_io::local_mtu::is_df_clear(old), "the old hold is gone");
        assert!(
            !yip_io::local_mtu::is_df_clear(new),
            "and none was taken for the new path"
        );
        // Held again on the new path, it is the new address that is held,
        // and dropping the session releases that one.
        a.set_df_clear(true);
        assert!(yip_io::local_mtu::is_df_clear(new));
        assert!(!yip_io::local_mtu::is_df_clear(old));
        drop(a);
        assert!(!yip_io::local_mtu::is_df_clear(new));
    }

    static MTU_READS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    fn counted_mtu_1500(_: SocketAddr) -> std::io::Result<u32> {
        MTU_READS.fetch_add(1, Ordering::Relaxed);
        Ok(1500)
    }

    /// The interface MTU is read for a new address, then only after a
    /// refusal toward the peer, once a second at most.
    #[test]
    fn local_mtu_is_read_again_only_after_a_refusal() {
        let (mut a, _b) = pair_at_configured_symbol_size();
        let peer: SocketAddr = "198.51.100.78:4242".parse().unwrap();
        a.set_peer_addr(peer);
        a.local_mtu_lookup = counted_mtu_1500;
        let reads = || MTU_READS.load(Ordering::Relaxed);
        let _ = a.tick(10);
        assert_eq!(reads(), 1, "new address");
        let _ = a.tick(5_000);
        assert_eq!(reads(), 1, "nothing refused");
        yip_io::local_mtu::note_too_big(peer);
        let _ = a.tick(5_001);
        assert_eq!(reads(), 2, "refused, a second since the last read");
        yip_io::local_mtu::note_too_big(peer);
        let _ = a.tick(5_500);
        assert_eq!(reads(), 2, "within the second");
        let _ = a.tick(6_001);
        assert_eq!(reads(), 3);
    }

    /// The shard that opens a probe acknowledges it; another shard given
    /// the same probe does not (one ack per probe, not one per shard).
    #[test]
    fn a_shared_probe_is_not_acknowledged_again() {
        let probe = ControlFrame::MtuProbe {
            probe_id: 7,
            target_symbol_size: yip_transport::plpmtu::probe_len(1320),
            padding: vec![0; yip_transport::plpmtu::probe_padding_len(1320)],
        };
        let (mut b, _a) = dataplane_pair(TunnelMode::L3Tun, false);
        assert!(matches!(
            b.on_shared_control(5, &probe.encode(), 10),
            Outcome::None
        ));
        let ack = ControlFrame::Capabilities {
            ratchet: true,
            seen: true,
            shards: None,
            codec: FecCodec::Rs,
        };
        assert!(matches!(
            b.on_shared_control(6, &ack.encode(), 11),
            Outcome::None
        ));
    }

    /// Small losses, or a symbol size already at the floor, start no check.
    #[test]
    fn black_hole_check_needs_large_losses_above_the_floor() {
        let (mut a, mut b) = pair_for_black_hole();
        report_large_lost(&mut a, &mut b, 3, 1416, 100);
        assert!(a.blackhole_check(101).is_none(), "three are not enough");
        // At the floor: only an IPv4 peer, which could be behind a hop
        // narrower than the floor, is checked further (DF clear, #538).
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.set_peer_addr("[2001:db8::2]:443".parse().unwrap());
        a.transport.set_symbol_size(1120);
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        assert!(a.blackhole_check(101).is_none(), "at the floor already");
    }

    /// The fallback also applies when PLPMTUD never confirmed a tier above
    /// the floor but the configured symbol size is above it (a path that is
    /// narrow from the start).
    #[test]
    fn black_hole_falls_back_from_the_configured_size_with_no_confirmed_tier() {
        let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        a.transport.set_symbol_size(1448);
        assert_eq!(a.plpmtu.current_symbol_size(), 1120);
        report_large_lost(&mut a, &mut b, 64, 1416, 100);
        let _ = run_black_hole_check(&mut a, &mut b, 100, 1400, 4);
        assert_eq!(a.transport.symbol_size(), 1120);
    }

    #[test]
    fn prev_send_cipher_only_kept_for_plaintext_retx_and_cleared_after_grace() {
        const CREATED: u64 = 1_000;
        let (mut a, _b) = ratcheting_pair(CREATED);
        let interval = ratchet_interval(&a);

        // Step 1 with no plaintext entries in `retx`: prev_send_cipher must stay None.
        let b1 = CREATED + interval;
        a.step_keys(b1);
        assert!(
            a.prev_send_cipher.is_none(),
            "prev_send_cipher must not be retained when retx has no plaintext entries"
        );

        // Insert a deferred-seal plaintext entry via prepare_outbound_item (large TCP -> Bulk -> arq=true).
        let mut pkt = vec![0u8; 1200];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&1200u16.to_be_bytes());
        pkt[9] = 6; // TCP
        let item = a
            .prepare_outbound_item(&pkt, 0, b1 + 10)
            .expect("prepare_outbound_item succeeds");
        assert!(a.retx.has_plaintext());
        assert_eq!(item.buf_idx, 0);

        // Step 2: prev_send_cipher is retained during PHASE_GRACE_MS.
        let b2 = CREATED + 2 * interval;
        a.step_keys(b2);
        assert!(
            a.prev_send_cipher.is_some(),
            "prev_send_cipher must be retained during grace when retx has plaintext"
        );

        // Once PHASE_GRACE_MS elapses, prev_send_cipher must be cleared for forward secrecy.
        a.step_keys(b2 + PHASE_GRACE_MS);
        assert!(
            a.prev_send_cipher.is_none(),
            "prev_send_cipher must be cleared once PHASE_GRACE_MS elapses"
        );
    }

    #[test]
    fn mixed_prepare_outbound_item_and_on_tun_into_retx_does_not_double_seal() {
        const CREATED: u64 = 1_000;
        let (mut a, mut b) = ratcheting_pair(CREATED);
        let mut pkt0 = vec![0u8; 1200];
        pkt0[0] = 0x45;
        pkt0[2..4].copy_from_slice(&1200u16.to_be_bytes());
        pkt0[9] = 6; // TCP -> Bulk (arq=true)
        let mut pkt1 = pkt0.clone();
        pkt1[100] = 0xab;

        // Counter 0: pipeline offload path stores plaintext in `retx`.
        let item0 = a
            .prepare_outbound_item(&pkt0, 0, CREATED + 1)
            .expect("prepare_outbound_item");
        let c0 = split_wire_counter(item0.wire_counter).0;
        assert!(a.retx.get_with_kind(c0, CREATED + 1).expect("c0 in retx").3);

        // Counter 1: fallback `on_tun_into` path stores ciphertext in `retx`.
        let mut out = Vec::new();
        a.on_tun_into(&pkt1, CREATED + 2, &mut out);
        assert!(!out.is_empty());
        let c1 = split_wire_counter(data_wire_counter(&out[0])).0;
        assert!(
            !a.retx.get_with_kind(c1, CREATED + 2).expect("c1 in retx").3,
            "on_tun_into entry must be tagged as ciphertext, not plaintext"
        );

        // Ask `a` to ARQ-retransmit counter 1 via a signed LossReport from `b`.
        a.retx_budget = RETX_BUDGET_MAX;
        let report = yip_transport::LossReport {
            delivered_count: 1,
            high_counter: c1 + 1,
            missing: vec![c1],
        };
        let frame = ControlFrame::Feedback(report);
        let sealed = b.session.seal(&frame.encode()).expect("seal feedback");
        let mut ctrl_dg = vec![PacketType::Control as u8];
        ctrl_dg.extend_from_slice(&sealed.counter.to_be_bytes());
        ctrl_dg.extend_from_slice(&sealed.ciphertext);
        let retx_dgs = match a.on_udp_datagram(&ctrl_dg, CREATED + 10) {
            Outcome::Send(dgs) => dgs.to_vec(),
            _ => panic!("expected ARQ Send outcome"),
        };
        assert!(!retx_dgs.is_empty(), "expected repair datagrams for c1");
        // Verify `b` can actually decrypt and deliver `pkt1` (not double-sealed).
        assert!(
            delivers(&mut b, &retx_dgs, CREATED + 20),
            "ARQ repair of on_tun_into packet must decrypt cleanly (not double-sealed)"
        );
    }

    #[test]
    fn on_preopened_single_symbol_commits_and_rejects_replay() {
        const CREATED: u64 = 1_000;
        let (_a, mut b) = ratcheting_pair(CREATED);
        let payload = [0x45u8; 64];

        // First delivery of counter 7 succeeds.
        assert!(
            !matches!(
                b.on_preopened_single_symbol(7, false, FlowClass::Default, &payload, CREATED + 1),
                Outcome::None
            ),
            "first delivery of preopened counter 7 must succeed"
        );
        // Replaying counter 7 must be rejected by the committed replay window.
        assert!(
            matches!(
                b.on_preopened_single_symbol(7, false, FlowClass::Default, &payload, CREATED + 2),
                Outcome::None
            ),
            "replayed preopened counter 7 must be rejected"
        );
    }

    #[test]
    fn step_keys_multi_step_jump_clears_prev_send_cipher() {
        const CREATED: u64 = 1_000;
        let (mut a, _b) = ratcheting_pair(CREATED);
        let interval = ratchet_interval(&a);

        // Store a plaintext Bulk packet in `retx` at step 0.
        let mut pkt = vec![0u8; 1200];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&1200u16.to_be_bytes());
        pkt[9] = 6;
        a.prepare_outbound_item(&pkt, 0, CREATED + 10)
            .expect("prepare_outbound_item");
        assert!(a.retx.has_plaintext());

        // Jump directly from step 0 to step 2 (>= 2-step jump): prev_send_cipher must be None.
        a.step_keys(CREATED + 2 * interval);
        assert!(
            a.prev_send_cipher.is_none(),
            "a >=2-step ratchet jump must clear prev_send_cipher"
        );
    }

    #[test]
    fn pipeline_outbound_single_symbol_interop_with_on_udp_datagram() {
        use crate::pipeline_work::{PipelineBatchWork, PipelineStageWork};
        use yip_io::pipeline::{Batch, Direction, StageWork};

        const CREATED: u64 = 1_000;
        let (mut a, mut b) = ratcheting_pair(CREATED);
        let payload = b"pipeline-on-to-pipeline-off-interop";

        let item = a
            .prepare_outbound_item(payload, 0, CREATED + 1)
            .expect("prepare_outbound_item");
        assert_eq!(
            item.repair, 0,
            "clean path must exercise zero-repair fast path"
        );

        let mut batch = Batch::new();
        batch.bufs[0][..payload.len()].copy_from_slice(payload);
        batch.lens[0] = payload.len();
        batch.count = 1;
        let mut work = PipelineBatchWork::new();
        work.outbound.push(item);
        batch.work_state = Some(Box::new(work));

        PipelineStageWork.process(Direction::Outbound, &mut batch);
        assert_eq!(batch.egress.len(), 1);

        // Feed the worker-emitted datagram directly into `b.on_udp_datagram`
        // (the `pipeline = off` / `FecReassembler` fallback path).
        match b.on_udp_datagram(&batch.egress[0].bytes, CREATED + 2) {
            Outcome::TunWrite(inner) => assert_eq!(inner, payload),
            Outcome::TunWriteThenSend(inner, _) => assert_eq!(inner, payload),
            _ => {
                panic!("pipeline=off receiver must decode and deliver pipeline=on fast-path frame")
            }
        }
    }

    /// #522: on a long path the first loss after a clean spell must still be
    /// repairable, so a copy is kept however long the path has been clean.
    #[test]
    fn a_long_path_keeps_retx_copies_however_clean() {
        const CREATED: u64 = 1_000;
        let (mut a, _) = ratcheting_pair(CREATED);
        let mut bulk = vec![0u8; 1200];
        bulk[0] = 0x45;
        bulk[2..4].copy_from_slice(&1200u16.to_be_bytes());
        bulk[9] = 6;
        a.rtt.on_send(5, CREATED);
        a.rtt.on_feedback(5, CREATED + 62);
        a.session.reserve_counters(1024).unwrap();
        let item = a.prepare_outbound_item(&bulk, 0, CREATED + 20_000).unwrap();
        assert_eq!(item.repair, 0);
        let c = split_wire_counter(item.wire_counter).0;
        assert!(c >= 1024);
        assert!(
            a.retx.get(c, CREATED + 20_000).is_some(),
            "62 ms path, clean for 20 s"
        );
        // No round-trip sample yet counts as a long path.
        let (mut u, _) = ratcheting_pair(CREATED);
        u.session.reserve_counters(1024).unwrap();
        let item = u.prepare_outbound_item(&bulk, 0, CREATED + 20_000).unwrap();
        assert_eq!(item.repair, 0);
        let c = split_wire_counter(item.wire_counter).0;
        assert!(c >= 1024);
        assert!(
            u.retx.get(c, CREATED + 20_000).is_some(),
            "unknown round trip"
        );
        // Just under the threshold the bypass still applies.
        let (mut s, _) = ratcheting_pair(CREATED);
        s.rtt.on_send(5, CREATED);
        s.rtt
            .on_feedback(5, CREATED + CLEAN_RETX_SKIP_MAX_RTT_MS - 1);
        s.session.reserve_counters(1024).unwrap();
        let item = s.prepare_outbound_item(&bulk, 0, CREATED + 20_000).unwrap();
        let c = split_wire_counter(item.wire_counter).0;
        assert!(
            s.retx.get(c, CREATED + 20_000).is_none(),
            "short clean path"
        );
        // At the threshold it does not.
        let (mut e, _) = ratcheting_pair(CREATED);
        e.rtt.on_send(5, CREATED);
        e.rtt.on_feedback(5, CREATED + CLEAN_RETX_SKIP_MAX_RTT_MS);
        e.session.reserve_counters(1024).unwrap();
        let item = e.prepare_outbound_item(&bulk, 0, CREATED + 20_000).unwrap();
        let c = split_wire_counter(item.wire_counter).0;
        assert!(
            e.retx.get(c, CREATED + 20_000).is_some(),
            "at the threshold"
        );
    }

    #[test]
    fn clean_link_retx_bypass_warms_up_rearms_on_loss_and_cools_down() {
        const CREATED: u64 = 1_000;
        let (mut a, mut b) = ratcheting_pair(CREATED);
        let mut bulk = vec![0u8; 1200];
        bulk[0] = 0x45;
        bulk[2..4].copy_from_slice(&1200u16.to_be_bytes());
        bulk[9] = 6; // TCP -> Bulk (arq=true)

        // A short path, so only warmup, repair and recent loss keep a copy.
        a.rtt.on_send(5, CREATED);
        a.rtt.on_feedback(5, CREATED + 1);

        // 1. Warmup (counter < 1024): buffered in retx.
        let item0 = a.prepare_outbound_item(&bulk, 0, CREATED + 1).unwrap();
        let c0 = split_wire_counter(item0.wire_counter).0;
        assert!(
            a.retx.get(c0, CREATED + 1).is_some(),
            "warmup packet must be buffered"
        );

        // 2. Past warmup (counter >= 1024) with no loss: bypassed on a clean
        // short path.
        a.session.reserve_counters(1024).unwrap();
        let item_clean = a.prepare_outbound_item(&bulk, 0, CREATED + 2).unwrap();
        let c_clean = split_wire_counter(item_clean.wire_counter).0;
        assert!(c_clean >= 1024);
        assert!(
            a.retx.get(c_clean, CREATED + 2).is_none(),
            "sustained clean link must skip retx copy past warmup"
        );

        // 3. Feedback reporting a missing packet re-arms `last_loss_seen_ms` and resumes retx buffering.
        let report = yip_transport::LossReport {
            delivered_count: 100,
            high_counter: c_clean + 1,
            missing: vec![c_clean],
        };
        let sealed = b
            .session
            .seal(&ControlFrame::Feedback(report).encode())
            .unwrap();
        let mut ctrl_dg = vec![PacketType::Control as u8];
        ctrl_dg.extend_from_slice(&sealed.counter.to_be_bytes());
        ctrl_dg.extend_from_slice(&sealed.ciphertext);
        let _ = a.on_udp_datagram(&ctrl_dg, CREATED + 100);
        assert_eq!(a.last_loss_seen_ms, Some(CREATED + 100));

        let item_loss = a.prepare_outbound_item(&bulk, 0, CREATED + 200).unwrap();
        let c_loss = split_wire_counter(item_loss.wire_counter).0;
        assert!(
            a.retx.get(c_loss, CREATED + 200).is_some(),
            "loss feedback must re-arm retx buffering"
        );

        // 4. `adopt_path_state` preserves `last_loss_seen_ms` across rekey.
        let (mut a_next, _) = ratcheting_pair(CREATED + 300);
        a_next.adopt_path_state(&mut a);
        assert_eq!(a_next.last_loss_seen_ms, Some(CREATED + 100));

        // 5. After 10 s cooldown with repair == 0, clean-link bypass resumes.
        let (mut a_cool, _) = ratcheting_pair(CREATED);
        a_cool.rtt.on_send(5, CREATED);
        a_cool.rtt.on_feedback(5, CREATED + 1);
        a_cool.last_loss_seen_ms = Some(CREATED + 100);
        a_cool.session.reserve_counters(1024).unwrap();
        let item_after = a_cool
            .prepare_outbound_item(&bulk, 0, CREATED + 10_200)
            .unwrap();
        let c_after = split_wire_counter(item_after.wire_counter).0;
        assert!(
            a_cool.retx.get(c_after, CREATED + 10_200).is_none(),
            "retx bypass must resume after 10 s clean cooldown"
        );
    }

    #[test]
    fn prepare_outbound_item_traffic_syn_bare_and_repair_retx() {
        const CREATED: u64 = 1_000;
        let (mut a, _) = ratcheting_pair(CREATED);

        // 1. Empty payload must not advance last_traffic_ms; non-empty must.
        let _ = a.prepare_outbound_item(&[], 0, CREATED + 50).unwrap();
        assert_ne!(a.last_traffic_ms, CREATED + 50);
        let mut bulk = vec![0u8; 1000];
        bulk[0] = 0x45;
        bulk[1] = 0x20; // DSCP CS1 -> FlowClass::Bulk
        bulk[2..4].copy_from_slice(&1000u16.to_be_bytes());
        bulk[9] = 6; // TCP
        let item_bulk = a.prepare_outbound_item(&bulk, 0, CREATED + 60).unwrap();
        assert_eq!(a.last_traffic_ms, CREATED + 60);
        assert_eq!(item_bulk.class, FlowClass::Bulk);
        assert_eq!(item_bulk.repair, 0);
        let c_bulk = split_wire_counter(item_bulk.wire_counter).0;
        // Bare marking: Bulk with repair == 0 is marked bare; Realtime is not.
        let sent_bare = a.sent_log.count_bare(c_bulk, c_bulk + 1);
        assert_eq!(sent_bare, 1);

        // 2. TCP SYN MSS clamping on L3 (!self.l2).
        let mut syn = vec![0u8; 44];
        syn[0] = 0x45;
        syn[2..4].copy_from_slice(&44u16.to_be_bytes());
        syn[9] = 6; // TCP
        syn[20 + 12] = 6 << 4; // data offset = 24 bytes (4B MSS option)
        syn[20 + 13] = 0x02; // SYN
        syn[20 + 20] = 2; // MSS kind
        syn[20 + 21] = 4; // MSS len
        syn[20 + 22..20 + 24].copy_from_slice(&1460u16.to_be_bytes());
        let item_syn = a.prepare_outbound_item(&syn, 0, CREATED + 70).unwrap();
        assert!(
            item_syn.clamped_syn.is_some(),
            "L3 prepare_outbound_item must clamp oversized TCP SYN MSS"
        );

        // 3. Past warmup with repair > 0 (and no recent loss) on a short path:
        // retx is still buffered and Bulk with repair > 0 is NOT marked bare.
        a.rtt.on_send(5, CREATED + 75);
        a.rtt.on_feedback(5, CREATED + 76);
        assert!(a.short_path());
        a.session.reserve_counters(1024).unwrap();
        a.transport.set_fec_repair_ratio(1.0);
        a.last_loss_seen_ms = None;
        // Two symbols: parity framed with the packet.
        let mut big = vec![0u8; 2_000];
        big[..4].copy_from_slice(&bulk[..4]);
        big[2..4].copy_from_slice(&2_000u16.to_be_bytes());
        big[9] = 6;
        let item_rep = a.prepare_outbound_item(&big, 0, CREATED + 80).unwrap();
        assert!(item_rep.repair > 0);
        let c_rep = split_wire_counter(item_rep.wire_counter).0;
        assert!(
            a.retx.get(c_rep, CREATED + 80).is_some(),
            "repair > 0 must keep retx buffered even past warmup with no last_loss_seen_ms"
        );
        let bare_rep = a.sent_log.count_bare(c_rep, c_rep + 1);
        assert_eq!(bare_rep, 0, "Bulk with repair > 0 must not be marked bare");
        assert!(!a.copy_line.is_pending(c_rep), "parity is not a copy");

        // One symbol: its copy is owed on the copy line instead (#522), and the
        // packet is buffered to build it and not counted as bare.
        let item_copy = a.prepare_outbound_item(&bulk, 0, CREATED + 81).unwrap();
        assert_eq!(item_copy.repair, 0, "the worker frames no copy");
        let c_copy = split_wire_counter(item_copy.wire_counter).0;
        assert!(a.copy_line.is_pending(c_copy));
        assert!(a.retx.get(c_copy, CREATED + 81).is_some());
        assert_eq!(a.sent_log.count_bare(c_copy, c_copy + 1), 0);
        let mut copies = Vec::new();
        a.take_copies(CREATED + 81 + ONE_COPY, &mut copies);
        assert_eq!(copies.len(), 1);
        assert_eq!(copies[0].fate, item_copy.object_id);
        assert!(!a.copy_line.is_pending(c_copy));
    }

    #[test]
    fn inbound_worker_keys_phase_and_check_replay() {
        const CREATED: u64 = 1_000;
        let (mut a, mut b) = ratcheting_pair(CREATED);
        let interval = b.ratchet_interval();

        // Phase bit tracks recv_step() & 1 == 1 across steps 0, 1, 2.
        assert!(!b.inbound_worker_keys().2, "step 0 -> phase false");
        b.step_keys(CREATED + interval + 10);
        assert!(b.inbound_worker_keys().2, "step 1 -> phase true");
        b.step_keys(CREATED + 2 * interval + 10);
        assert!(!b.inbound_worker_keys().2, "step 2 -> phase false");

        // check_replay returns true before commit and false after commit.
        assert!(a.check_replay(42));
        let _ = a.on_preopened_single_symbol(42, false, FlowClass::Default, b"hello", CREATED + 10);
        assert!(!a.check_replay(42));
    }

    #[test]
    fn on_opened_control_plaintext_arq_step_boundaries_and_channel_loss() {
        const CREATED: u64 = 1_000;
        let (mut a, _b) = ratcheting_pair(CREATED);
        a.retx_budget = RETX_BUDGET_MAX;
        let interval = a.ratchet_interval();

        // 1. Clean feedback (empty missing, 0 channel loss) must NOT set last_loss_seen_ms.
        let mut bulk = vec![0u8; 1000];
        bulk[0] = 0x45;
        bulk[1] = 0x20; // DSCP CS1 -> FlowClass::Bulk
        bulk[2..4].copy_from_slice(&1000u16.to_be_bytes());
        bulk[9] = 6;
        let first_item = a.prepare_outbound_item(&bulk, 0, CREATED + 5).unwrap();
        let c0 = split_wire_counter(first_item.wire_counter).0;
        let clean = yip_transport::LossReport {
            delivered_count: 1,
            high_counter: c0,
            missing: vec![],
        };
        let send_ctrl = |to: &mut DataPlane, report: yip_transport::LossReport, now: u64| {
            to.control_scratch = ControlFrame::Feedback(report).encode();
            matches!(to.on_opened_control(0, now), Outcome::Send(v) if !v.is_empty())
        };
        let _ = send_ctrl(&mut a, clean, CREATED + 10);
        assert_eq!(a.last_loss_seen_ms, None);

        // 2. Plaintext ARQ under current send_cipher (missing_counter >= send_step_from).
        // Use a 1-byte Bulk plaintext entry so `pt_len + 16 = 17` while `pt_len * 16 = 16 < 17`
        // (kills + -> * on line 2368).
        let c_tiny = 999u64;
        a.retx
            .put_plaintext(c_tiny, vec![0x42], FlowClass::Bulk, 1, CREATED + 45);
        let rep_tiny = yip_transport::LossReport {
            delivered_count: 10,
            high_counter: c_tiny + 1,
            missing: vec![c_tiny],
        };
        assert!(
            send_ctrl(&mut a, rep_tiny, CREATED + 46),
            "1-byte plaintext ARQ must seal with pt_len + 16"
        );

        // Exact boundary: missing_counter == send_step_from with prev_send_cipher == None
        // must STILL emit repair (kills < -> <= and < -> == on line 2316).
        let item_cur = a.prepare_outbound_item(&bulk, 0, CREATED + 50).unwrap();
        let c_cur = split_wire_counter(item_cur.wire_counter).0;
        a.send_step_from = c_cur;
        a.prev_send_cipher = None;
        let rep_cur = yip_transport::LossReport {
            delivered_count: 10,
            high_counter: c_cur + 1,
            missing: vec![c_cur],
        };
        assert!(
            send_ctrl(&mut a, rep_cur, CREATED + 60),
            "plaintext ARQ at exact send_step_from with prev_send_cipher=None must emit repair"
        );
        assert_eq!(a.last_loss_seen_ms, Some(CREATED + 60));

        // Counter < send_step_from with prev_send_cipher == None and counter >= prev_send_step_from
        // must be skipped BEFORE charging retx_budget / arq_retx_count (kills || -> && on line 2318).
        let item_pre_none = a.prepare_outbound_item(&bulk, 0, CREATED + 62).unwrap();
        let c_pre_none = split_wire_counter(item_pre_none.wire_counter).0;
        a.send_step_from = c_pre_none + 1;
        a.prev_send_step_from = 0;
        a.prev_send_cipher = None;
        let retx_count_before = a.arq_retx_count;
        let retx_budget_before = a.retx_budget;
        let rep_pre_none = yip_transport::LossReport {
            delivered_count: 10,
            high_counter: c_pre_none + 2,
            missing: vec![c_pre_none],
        };
        assert!(
            !send_ctrl(&mut a, rep_pre_none, CREATED + 65),
            "plaintext ARQ < send_step_from with prev_send_cipher=None must be skipped"
        );
        assert_eq!(
            a.arq_retx_count, retx_count_before,
            "skipped plaintext ARQ must not increment arq_retx_count"
        );
        assert_eq!(
            a.retx_budget, retx_budget_before,
            "skipped plaintext ARQ must not deduct retx_budget"
        );
        a.send_step_from = 0;

        // 3. Plaintext ARQ across one key step: prev_send_cipher covers [prev_send_step_from, send_step_from),
        // while counters < prev_send_step_from are skipped. Place packets just before each step boundary
        // so they remain well within RetxBuffer's TTL.
        let step1_ms = CREATED + interval + 10;
        let item_old = a.prepare_outbound_item(&bulk, 0, step1_ms - 50).unwrap();
        let c_old = split_wire_counter(item_old.wire_counter).0;
        // Step 1: c_old is now in prev_send_cipher range [prev_send_step_from=0, send_step_from=c_s1).
        let item_s1 = a.prepare_outbound_item(&bulk, 0, step1_ms).unwrap();
        let c_s1 = split_wire_counter(item_s1.wire_counter).0;
        assert!(c_old < a.send_step_from && c_old >= a.prev_send_step_from);
        let rep_prev = yip_transport::LossReport {
            delivered_count: 10,
            high_counter: c_s1 + 1,
            missing: vec![c_old],
        };
        assert!(
            send_ctrl(&mut a, rep_prev, step1_ms + 10),
            "plaintext ARQ within prev_send_cipher range must emit repair"
        );

        // Step 2: place a fresh packet right before step 2, then step; c_old is < prev_send_step_from
        // (skipped) while c_s1_fresh at exact prev_send_step_from boundary emits repair
        // (kills < -> <= and < -> == on line 2318).
        let step2_ms = CREATED + 2 * interval + 10;
        let item_s1_fresh = a.prepare_outbound_item(&bulk, 0, step2_ms - 50).unwrap();
        let c_s1_fresh = split_wire_counter(item_s1_fresh.wire_counter).0;
        let item_s2 = a.prepare_outbound_item(&bulk, 0, step2_ms).unwrap();
        let c_s2 = split_wire_counter(item_s2.wire_counter).0;
        assert!(c_old < a.prev_send_step_from);
        let rep_too_old = yip_transport::LossReport {
            delivered_count: 10,
            high_counter: c_s2 + 1,
            missing: vec![c_old],
        };
        assert!(
            !send_ctrl(&mut a, rep_too_old, step2_ms + 10),
            "plaintext ARQ older than prev_send_step_from must be skipped"
        );

        a.prev_send_step_from = c_s1_fresh;
        let rep_boundary = yip_transport::LossReport {
            delivered_count: 10,
            high_counter: c_s2 + 1,
            missing: vec![c_s1_fresh],
        };
        assert!(
            send_ctrl(&mut a, rep_boundary, step2_ms + 20),
            "plaintext ARQ at exact prev_send_step_from boundary must emit repair"
        );
    }

    #[test]
    fn realtime_preopened_does_not_trigger_gap_feedback() {
        const CREATED: u64 = 1_000;
        let (_a, mut b) = ratcheting_pair(CREATED);
        // Create a gap (counter 0 seen, counter 2 seen -> counter 1 missing) and advance past hold.
        let _ = b.on_preopened_single_symbol(0, false, FlowClass::Realtime, b"p0", CREATED);
        let _ = b.on_preopened_single_symbol(2, false, FlowClass::Realtime, b"p2", CREATED + 1);
        let later = CREATED + 5_000;
        assert!(b.detector.has_expired_pending(later));
        // Realtime packet must NOT trigger gap feedback (kills == -> != on FlowClass::Bulk at 1836).
        assert!(
            matches!(
                b.on_preopened_single_symbol(3, false, FlowClass::Realtime, b"p3", later),
                Outcome::TunWrite(_)
            ),
            "Realtime must not emit gap feedback"
        );
        // Bulk packet MUST trigger gap feedback.
        assert!(
            matches!(
                b.on_preopened_single_symbol(4, false, FlowClass::Bulk, b"p4", later + 100),
                Outcome::TunWriteThenSend(_, _)
            ),
            "Bulk must emit gap feedback when pending gap expired"
        );
    }

    #[test]
    fn reorder_buffer_in_order_gap_fill_and_deadline_drain_preserve_packets() {
        const CREATED: u64 = 1_000;
        let (_a, mut b) = ratcheting_pair(CREATED);
        b.reorder_passthrough = false;

        let mk_tcp = |seq: u32, fill: u8, payload_len: usize| -> Vec<u8> {
            let total = u16::try_from(40 + payload_len).unwrap();
            let mut p = vec![0x45, 0];
            p.extend_from_slice(&total.to_be_bytes());
            p.extend_from_slice(&[0, 0, 0x40, 0, 64, 6, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
            p.extend_from_slice(&12345u16.to_be_bytes());
            p.extend_from_slice(&443u16.to_be_bytes());
            p.extend_from_slice(&seq.to_be_bytes());
            p.extend_from_slice(&1u32.to_be_bytes());
            p.extend_from_slice(&[0x50, 0x18, 0xff, 0xff, 0, 0, 0, 0]);
            p.resize(usize::from(total), fill);
            p
        };

        // 1. In-order initial segment -> fast-path single_is_inner Outcome::TunWrite.
        let seg1 = mk_tcp(100, 0x11, 20);
        match b.on_preopened_single_symbol(0, false, FlowClass::Bulk, &seg1, CREATED) {
            Outcome::TunWrite(out) => {
                assert!(std::ptr::eq(out, seg1.as_slice()));
                assert_eq!(out, seg1.as_slice());
            }
            _ => panic!("expected TunWrite for seg1"),
        }

        // 2. Out-of-order segment (gap at 120..140) -> held, Outcome::None.
        let seg3 = mk_tcp(140, 0x33, 30);
        assert!(matches!(
            b.on_preopened_single_symbol(2, false, FlowClass::Bulk, &seg3, CREATED + 1),
            Outcome::None
        ));

        // 3. Gap-filling segment (different length from seg3) -> drains [seg2, seg3].
        let seg2 = mk_tcp(120, 0x22, 20);
        match b.on_preopened_single_symbol(1, false, FlowClass::Bulk, &seg2, CREATED + 2) {
            Outcome::TunWriteBatch(batch) | Outcome::TunWriteBatchThenSend(batch, _) => {
                assert_eq!(batch.len(), 2);
                assert_eq!(batch[0], seg2);
                assert_eq!(batch[1], seg3);
            }
            _ => panic!("expected TunWriteBatch for [seg2, seg3]"),
        }

        // 4. Out-of-order segment of same length as a later arrival, drained on deadline:
        //    ensures `emit(held)` does not alias `inner` when ptr != inner.
        let held = mk_tcp(190, 0x44, 20); // gap at 170..190
        assert!(matches!(
            b.on_preopened_single_symbol(4, false, FlowClass::Bulk, &held, CREATED + 10),
            Outcome::None
        ));
        let later_same_len = mk_tcp(210, 0x55, 20); // arrives past reorder hold deadline
        match b.on_preopened_single_symbol(
            5,
            false,
            FlowClass::Bulk,
            &later_same_len,
            CREATED + 5_000,
        ) {
            Outcome::TunWriteBatch(batch) | Outcome::TunWriteBatchThenSend(batch, _) => {
                assert_eq!(batch.len(), 2);
                assert_eq!(batch[0], held);
                assert_eq!(batch[1], later_same_len);
            }
            _ => panic!("expected TunWriteBatch for [held, later_same_len]"),
        }
    }

    #[test]
    fn fixed_wire_overhead_is_exactly_80b_ipv4_and_100b_ipv6() {
        use crate::tunnel::{
            DEFAULT_TUN_MTU, IPV4_WIRE_OVERHEAD, IPV6_WIRE_OVERHEAD, RAW_UDP_PAYLOAD_OVERHEAD,
        };
        use yip_io::poll::Dispatch;

        // Exact framing math:
        //   1 (PacketType) + 15 (yip-wire HEADER_LEN) + 8 (wire_counter)
        // + 4 (object_size) + 16 (AEAD tag) + 8 (yip-wire TAG_LEN) = 52 B UDP payload overhead.
        assert_eq!(RAW_UDP_PAYLOAD_OVERHEAD, 52);
        assert_eq!(
            1 + yip_wire::HEADER_LEN + 8 + 4 + 16 + yip_wire::TAG_LEN,
            RAW_UDP_PAYLOAD_OVERHEAD
        );
        assert_eq!(IPV4_WIRE_OVERHEAD, 80);
        assert_eq!(IPV6_WIRE_OVERHEAD, 100);
        assert_eq!(DEFAULT_TUN_MTU as usize + IPV6_WIRE_OVERHEAD, 1500);

        // Obfuscation replaces the 1 B PacketType with MIN_ENVELOPE (11 B): +10 B minimum.
        assert_eq!(yip_obf::MIN_ENVELOPE, 11);
        assert_eq!(IPV4_WIRE_OVERHEAD + (yip_obf::MIN_ENVELOPE - 1), 90);
        assert_eq!(IPV6_WIRE_OVERHEAD + (yip_obf::MIN_ENVELOPE - 1), 110);

        for (mtu, expected_ipv6_outer) in [(1400usize, 1500usize), (1392usize, 1492usize)] {
            let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);
            a.transport
                .set_symbol_size(u16::try_from(mtu + 48).unwrap());

            // Minimal valid IPv6 packet of exact length `mtu`.
            let mut inner = vec![0u8; mtu];
            inner[0] = 0x60; // IPv6 version 6
            let payload_len = u16::try_from(mtu - 40).unwrap();
            inner[4..6].copy_from_slice(&payload_len.to_be_bytes());
            inner[6] = 58; // ICMPv6

            let mut out = Vec::new();
            <DataPlane as Dispatch>::on_tun(&mut a, &inner, 1_000, &mut out);
            assert!(
                !out.is_empty(),
                "on_tun must emit at least the K=1 source datagram"
            );

            let udp_payload_len = out[0].bytes.len();
            assert_eq!(
                udp_payload_len,
                mtu + RAW_UDP_PAYLOAD_OVERHEAD,
                "K=1 raw UDP payload overhead must be exactly 52 B for mtu={mtu}"
            );
            assert_eq!(20 + 8 + udp_payload_len, mtu + IPV4_WIRE_OVERHEAD);
            assert_eq!(40 + 8 + udp_payload_len, expected_ipv6_outer);
        }
    }

    /// Largest egress datagram `a` emits for 40 TUN packets of `inner_len`
    /// bytes (IPv4/TCP-shaped, so they go through flow classing like real data).
    fn max_egress_for(a: &mut DataPlane, inner_len: usize) -> usize {
        use yip_io::poll::Dispatch;
        let mut max = 0;
        for n in 0..40u64 {
            let mut inner = vec![0u8; inner_len];
            inner[0] = 0x45;
            inner[2..4].copy_from_slice(&u16::try_from(inner_len).unwrap().to_be_bytes());
            inner[9] = 6;
            let mut out = Vec::new();
            <DataPlane as Dispatch>::on_tun(a, &inner, 1_000 + n, &mut out);
            for d in &out {
                max = max.max(d.bytes.len());
            }
        }
        max
    }

    /// QUIC mode sizes symbols as `max_datagram_size - QUIC_YIP_OVERHEAD`
    /// (#528); that is only safe if no egress datagram is ever larger than
    /// `symbol_size + QUIC_YIP_OVERHEAD`, whatever the inner packet size.
    #[test]
    fn egress_never_exceeds_symbol_plus_quic_yip_overhead() {
        use crate::quic::QUIC_YIP_OVERHEAD;
        for symbol in [1120u16, 1126, 1200, 1320] {
            let mut tight = false;
            for inner_len in [100usize, 1000, 1100, 1200, 1300, 1380, 1400] {
                let (mut a, _b) = dataplane_pair(TunnelMode::L3Tun, false);
                a.transport.set_symbol_size(symbol);
                let max = max_egress_for(&mut a, inner_len);
                assert!(
                    max <= usize::from(symbol) + QUIC_YIP_OVERHEAD,
                    "symbol {symbol}, inner {inner_len}: egress {max} B exceeds \
                     symbol + QUIC_YIP_OVERHEAD ({QUIC_YIP_OVERHEAD})"
                );
                tight |= max == usize::from(symbol) + QUIC_YIP_OVERHEAD;
            }
            assert!(
                tight,
                "symbol {symbol}: QUIC_YIP_OVERHEAD is larger than needed"
            );
        }
    }

    #[test]
    fn capabilities_tick_sets_seen_for_rs_offer_and_hybrid_with_shards() {
        for (offer, shards) in [(FecCodec::Rs, None), (FecCodec::Hybrid, Some(1))] {
            let (mut a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
            a.fec_offer = offer;
            a.caps.ratchets = true;
            a.caps.codec = FecCodec::Rs;
            a.caps.shards = shards;
            a.caps_reply_due = true;
            let dgs = a.tick(1_000).expect("capabilities reply emitted");
            assert!(!dgs.is_empty());
            assert!(!b.peer_acked());
            let _ = b.on_udp_datagram(&dgs[0].bytes, 1_000);
            assert!(
                b.peer_acked(),
                "offer={offer:?} shards={shards:?} must set seen=true"
            );
        }
    }

    #[test]
    fn on_rlnc_repair_fast_path_checks_rlc_reserved_byte() {
        let (_a, mut b) = dataplane_pair(TunnelMode::L3Tun, false);
        b.fec_offer = FecCodec::Rlnc;
        b.caps.codec = FecCodec::Rlnc;
        let now_ms = 5_000;
        // Populate all members of the RLC repair window in `rlnc_rx` so
        // `on_rlnc_repair` takes the fast path (all source symbols already delivered).
        b.rlnc_rx.keep(0, false, 0, &[0xaa; 16], true, 0);
        b.rlnc_rx.keep(1, false, 0, &[0xbb; 16], true, 0);
        b.rx_newest = 1;
        assert!(!b.rlnc_rx.is_active(now_ms));

        let header = yip_transport::rlnc_window::RepairHeader::new(1, 0b1, 1, 7)
            .unwrap()
            .prefer_rlc();
        assert!(header.is_rlc());
        let (object_id, payload_id) = header.to_wire();
        let wire_counter = rlnc_glue::with_phase(1, false);

        // Non-zero reserved high byte in `object_size` must NOT mark `rlnc_rx` active.
        let bad = yip_transport::Symbol {
            object_id,
            object_size: 1u32 << 24,
            payload_id,
            data: vec![0x11; 16],
        };
        let _ = b.on_rlnc_repair(&bad, wire_counter, now_ms);
        assert!(
            !b.rlnc_rx.is_active(now_ms),
            "RLC repair with non-zero reserved object_size byte must not mark rlnc_rx active"
        );

        // Zero reserved high byte must mark `rlnc_rx` active.
        let good = yip_transport::Symbol {
            object_id,
            object_size: 16,
            payload_id,
            data: vec![0x11; 16],
        };
        let _ = b.on_rlnc_repair(&good, wire_counter, now_ms);
        assert!(
            b.rlnc_rx.is_active(now_ms),
            "valid RLC repair on fast path must mark rlnc_rx active"
        );
    }

    #[test]
    fn shared_feedback_for_other_shard_does_not_poison_idle_shard_loss() {
        let (mut shard0, _b0) = dataplane_pair(TunnelMode::L3Tun, false);
        let (mut shard1, _b1) = dataplane_pair(TunnelMode::L3Tun, false);
        shard0.set_shard(0, 4);
        shard1.set_shard(1, 4);

        let before = shard1.transport.bulk_repair_ratio();
        let report = yip_transport::LossReport {
            delivered_count: 100,
            high_counter: 400, // belongs to shard 0 (400 % 4 == 0)
            missing: vec![392, 396],
        };
        let payload = ControlFrame::Feedback(report).encode();
        let _ = shard1.on_shared_control(1, &payload, 500);

        assert_eq!(
            shard1.transport.bulk_repair_ratio(),
            before,
            "another shard's missing counters must not poison idle shard loss"
        );
        assert_eq!(shard1.last_loss_seen_ms, None);
        assert_eq!(shard1.take_path_hint(), None);
    }

    #[test]
    fn path_hint_warms_idle_shard_rtt_proactive_and_loss() {
        let (mut shard0, _b0) = dataplane_pair(TunnelMode::L3Tun, false);
        let (mut shard1, _b1) = dataplane_pair(TunnelMode::L3Tun, false);
        shard0.set_shard(0, 4);
        shard1.set_shard(1, 4);

        // Shard 0 sends bulk packets on a 55 ms path (counters 0, 4, 8, ...).
        let mut pkt = vec![0u8; 1200];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&1200u16.to_be_bytes());
        pkt[9] = 6; // TCP -> Bulk
        let mut high = 0u64;
        for _ in 0..20 {
            let item = shard0.prepare_outbound_item(&pkt, 0, 1_000).unwrap();
            high = item.wire_counter;
        }
        // Peer reports 55 ms RTT with one missing counter from shard 0's stride.
        let missing_c = high.saturating_sub(4);
        let report = yip_transport::LossReport {
            delivered_count: 19,
            high_counter: high,
            missing: vec![missing_c],
        };
        let payload = ControlFrame::Feedback(report).encode();
        let _ = shard0.on_shared_control(1, &payload, 1_055);

        let hint = shard0
            .take_path_hint()
            .expect("active shard emits PathHint on RTT/loss feedback");
        assert_eq!(hint.rtt_sample_ms, Some(55));
        assert!(hint.saw_loss);
        assert!(hint.loss_ppm.is_some_and(|p| p > 0));

        // Before receiving the hint, idle shard 1 knows neither RTT nor loss.
        assert_eq!(shard1.rtt.min_ms(), None);
        let before_ratio = shard1.transport.bulk_repair_ratio();

        // After applying the shared PathHint, shard 1 has RTT, proactive mode,
        // and non-zero loss awareness ready for its first flow.
        shard1.on_shared_path_hint(&hint, 1_056);
        assert_eq!(shard1.rtt.min_ms(), Some(55));
        assert!(shard1.rtt.has_headroom());
        assert!(
            shard1.transport.bulk_repair_ratio() > before_ratio,
            "idle shard should adopt path loss estimate before sending"
        );
        assert_eq!(shard1.last_loss_seen_ms, Some(1_056));

        // Once shard 1 has its own fresh feedback, a peer shard's PathHint still
        // updates RTT but does not double-count into shard 1's active loss window.
        shard1.last_own_feedback_ms = Some(1_050);
        let ratio_before_fresh = shard1.transport.bulk_repair_ratio();
        let heavy_hint = PathHint {
            peer_addr: shard1.peer_addr,
            rtt_sample_ms: Some(50),
            loss_ppm: Some(500_000),
            bare_lost: 5,
            bare_sent: 10,
            saw_loss: false,
        };
        shard1.on_shared_path_hint(&heavy_hint, 1_050 + OWN_FEEDBACK_FRESH_MS - 1);
        assert_eq!(shard1.rtt.min_ms(), Some(50));
        assert_eq!(
            shard1.transport.bulk_repair_ratio(),
            ratio_before_fresh,
            "active shard with fresh own feedback must not double-count sibling loss"
        );
        // After OWN_FEEDBACK_FRESH_MS elapses, sibling loss is accepted again.
        shard1.on_shared_path_hint(&heavy_hint, 1_050 + OWN_FEEDBACK_FRESH_MS);
        assert!(shard1.transport.bulk_repair_ratio() > ratio_before_fresh);

        // A pre-roam PathHint for a different peer_addr is ignored.
        let stale_addr_hint = PathHint {
            peer_addr: "198.51.100.99:9999".parse().unwrap(),
            rtt_sample_ms: Some(5),
            loss_ppm: Some(0),
            bare_lost: 0,
            bare_sent: 0,
            saw_loss: false,
        };
        shard1.on_shared_path_hint(&stale_addr_hint, 1_300);
        assert_eq!(shard1.rtt.min_ms(), Some(50));
    }

    #[test]
    fn single_shard_emits_no_path_hint_and_stale_high_counter_is_ignored() {
        let (mut single, _b) = dataplane_pair(TunnelMode::L3Tun, false);
        let mut pkt = vec![0u8; 1200];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&1200u16.to_be_bytes());
        pkt[9] = 6;
        let _ = single.prepare_outbound_item(&pkt, 0, 1_000).unwrap();
        let item = single.prepare_outbound_item(&pkt, 0, 1_000).unwrap();
        assert!(item.wire_counter > 0);
        let report = yip_transport::LossReport {
            delivered_count: 2,
            high_counter: item.wire_counter,
            missing: vec![],
        };
        let _ = single.on_shared_control(1, &ControlFrame::Feedback(report).encode(), 1_055);
        assert_eq!(single.take_path_hint(), None);

        // Multi-shard idle shard receiving a repeated/stale high_counter must
        // not refresh last_own_feedback_ms or emit a bogus 0% loss PathHint.
        let (mut shard0, _b0) = dataplane_pair(TunnelMode::L3Tun, false);
        shard0.set_shard(0, 4);
        let mut high = 0u64;
        for _ in 0..4 {
            high = shard0
                .prepare_outbound_item(&pkt, 0, 1_000)
                .unwrap()
                .wire_counter;
        }
        let first_report = yip_transport::LossReport {
            delivered_count: 4,
            high_counter: high,
            missing: vec![],
        };
        let _ = shard0.on_shared_control(
            1,
            &ControlFrame::Feedback(first_report.clone()).encode(),
            1_055,
        );
        let hint = shard0
            .take_path_hint()
            .expect("clean delivery on active shard emits PathHint");
        assert!(!hint.saw_loss);
        assert_eq!(hint.loss_ppm, Some(0));
        assert_eq!(shard0.last_own_feedback_ms, Some(1_055));

        // Repeated report with same high_counter at t=1500: ignored cleanly.
        let _ = shard0.on_shared_control(2, &ControlFrame::Feedback(first_report).encode(), 1_500);
        assert_eq!(shard0.last_own_feedback_ms, Some(1_055));
        assert_eq!(shard0.take_path_hint(), None);

        // Clean feedback arriving before PATH_HINT_MIN_INTERVAL_MS is throttled;
        // once the interval elapses, a new PathHint is emitted.
        let high2 = shard0
            .prepare_outbound_item(&pkt, 0, 1_060)
            .unwrap()
            .wire_counter;
        let report_early = yip_transport::LossReport {
            delivered_count: 1,
            high_counter: high2,
            missing: vec![],
        };
        let _ = shard0.on_shared_control(
            3,
            &ControlFrame::Feedback(report_early).encode(),
            1_055 + PATH_HINT_MIN_INTERVAL_MS - 1,
        );
        assert_eq!(
            shard0.take_path_hint(),
            None,
            "clean PathHint must be throttled before PATH_HINT_MIN_INTERVAL_MS"
        );

        let high3 = shard0
            .prepare_outbound_item(&pkt, 0, 1_100)
            .unwrap()
            .wire_counter;
        let report_due = yip_transport::LossReport {
            delivered_count: 1,
            high_counter: high3,
            missing: vec![],
        };
        let _ = shard0.on_shared_control(
            4,
            &ControlFrame::Feedback(report_due).encode(),
            1_055 + PATH_HINT_MIN_INTERVAL_MS,
        );
        assert!(
            shard0.take_path_hint().is_some(),
            "clean PathHint must be emitted once PATH_HINT_MIN_INTERVAL_MS elapses"
        );

        // Loss-only feedback (high_counter == 0 -> no RTT sample, only own
        // missing counter -> loss_ppm is Some) still emits a PathHint immediately.
        let report_loss_only = yip_transport::LossReport {
            delivered_count: 0,
            high_counter: 0,
            missing: vec![high3],
        };
        let _ = shard0.on_shared_control(
            5,
            &ControlFrame::Feedback(report_loss_only).encode(),
            1_055 + PATH_HINT_MIN_INTERVAL_MS + 1,
        );
        let loss_only_hint = shard0
            .take_path_hint()
            .expect("loss-only feedback without RTT sample still emits PathHint");
        assert_eq!(loss_only_hint.rtt_sample_ms, None);
        assert!(loss_only_hint.saw_loss);
        assert!(loss_only_hint.loss_ppm.is_some());

        // A repeated NACK for the same already-reported counter without
        // advancing high_counter must not broadcast a bogus 0% loss PathHint.
        let report_repeat_nack = yip_transport::LossReport {
            delivered_count: 0,
            high_counter: 0,
            missing: vec![high3],
        };
        let _ = shard0.on_shared_control(
            6,
            &ControlFrame::Feedback(report_repeat_nack).encode(),
            1_055 + 3 * PATH_HINT_MIN_INTERVAL_MS,
        );
        assert_eq!(
            shard0.take_path_hint(),
            None,
            "repeated NACK with no new delivery or new loss must not emit a 0% loss hint"
        );

        // Advancing high_counter past last_acked_counter when sent_log has no
        // packets in that range (total_sent == 0, saw_new_loss == false) must
        // not emit a bogus 0% loss PathHint.
        let report_empty_window = yip_transport::LossReport {
            delivered_count: 0,
            high_counter: high3 + 4,
            missing: vec![],
        };
        let _ = shard0.on_shared_control(
            7,
            &ControlFrame::Feedback(report_empty_window).encode(),
            1_055 + 4 * PATH_HINT_MIN_INTERVAL_MS,
        );
        let empty_window_hint = shard0
            .take_path_hint()
            .expect("RTT sample still emits PathHint");
        assert_eq!(
            empty_window_hint.loss_ppm, None,
            "advancing high_counter with total_sent == 0 and no new loss must leave loss_ppm None"
        );

        // Changing peer_addr on roam clears pending hint and feedback/hint timestamps.
        shard0.pending_path_hint = Some(loss_only_hint);
        shard0.set_peer_addr("198.51.100.77:51820".parse().unwrap());
        assert_eq!(shard0.take_path_hint(), None);
        assert_eq!(shard0.last_path_hint_ms, None);
        assert_eq!(shard0.last_own_feedback_ms, None);
    }
}
