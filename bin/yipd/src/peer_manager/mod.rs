//! `PeerManager`: multi-peer routing/demux + in-loop lazy handshake.
//!
//! This is the integration crux of milestone 2a. It owns one `DataPlane`
//! per established remote peer, drives the [`HandshakeState`] step-functions
//! to bring a peer up from a cold start (no pre-loop blocking handshake, no
//! `sock.connect`), and implements [`Dispatch`] so [`yip_io::poll::run_poll`]
//! / `yip_io::uring::run_uring` can drive it directly.
//!
//! # Lazy handshake
//!
//! A peer starts in `PeerSessionState::Idle`: nothing has been sent to it yet.
//! The first TUN packet routed to that peer (see "TUN routing" below)
//! buffers the packet in `pending_tun`, starts a [`HandshakeState`] initiator,
//! and emits `[HandshakeInit]`. The peer stays `Handshaking` until either:
//! - a `[HandshakeResp]` arrives from that peer's endpoint (→ `Established`,
//!   buffered `pending_tun` is drained through the new `DataPlane`), or
//! - `tick` decides a retry/timeout has elapsed (resend, or give up and
//!   revert to `Idle`, dropping anything buffered).
//!
//! Symmetrically, an incoming `[HandshakeInit]` is answered (admission
//! permitting) by `start_responder`, which *also* transitions that peer to
//! `Established` and drains its own `pending_tun` — covering the (rare, but
//! possible) race where both sides try to talk before either handshake
//! completes.
//!
//! # TUN routing
//!
//! In `L3Tun` mode, the inner packet's IPv6 destination is looked up in
//! `by_addr` (each configured peer's self-certifying `node_addr`). When
//! there is exactly one configured peer and the lookup misses — e.g. the
//! packet isn't IPv6 at all, or doesn't carry the mesh address, as is true
//! of today's single-peer netns tests, which assign plain IPv4 addresses to
//! the TUN device — the packet still routes to that one peer: with a single
//! peer there is no routing ambiguity to resolve, and requiring "real" mesh
//! addressing here would regress the existing single-peer tunnel tests.
//! With more than one configured peer, an unmatched destination is genuinely
//! ambiguous and the packet is dropped.
//!
//! In `L2Tap` mode there is no IPv6 destination to key off (frames are
//! Ethernet); 2a scope is a single TAP peer, so every frame forwards to the
//! sole configured peer regardless of its inner L2 destination. Multi-peer
//! L2 bridging/flooding across more than one TAP peer is out of scope for
//! 2a and left to a future milestone.
//!
//! # UDP demux: why routing is by source address, not raw `conn_tag` bytes
//!
//! Each peer's `DataPlane` frames `Data` packets through `yip_wire::Codec`,
//! which XORs the entire logical header — including the 8 `conn_tag` bytes
//! at `dg[1..9]` — under a keystream seeded by that frame's own auth tag
//! (see `yip-wire`'s `Codec::frame`). That mask is a function of the whole
//! frame's contents, so it is different on *every* datagram, even between
//! two datagrams of the same connection. The raw bytes at `dg[1..9]` are
//! therefore not recoverable as a stable `conn_tag` without first picking
//! the right peer's codec (`hp_key`) to unmask them — which is exactly the
//! question being asked. `Control` packets are worse: `dg[1..9]` there is
//! the *AEAD counter* (see `DataPlane::on_udp_datagram`'s `Control` arm),
//! not a conn_tag at all, sent unmasked.
//!
//! `PeerManager::route_data` therefore demuxes primarily by matching the
//! datagram's source address against each peer's learned/configured
//! `endpoint` — correct uniformly for `Data` and `Control` frames, and
//! exactly the mechanism the addendum itself specifies for routing
//! `[HandshakeResp]`. `by_tag` is still populated and consulted first as a
//! best-effort fast-path hint (it *will* hit for hand-built test datagrams
//! that place the raw tag directly, and costs nothing when it misses on
//! real, masked traffic). If neither the tag hint nor the address match
//! finds a peer (e.g. a NAT rebind changed the peer's source port), a
//! bounded fallback tries every `Established` peer's codec in turn — safe
//! because `DataPlane::on_udp_datagram` authenticates (AEAD / SipHash MAC)
//! before any side effect, so trying the wrong peer just yields
//! `Outcome::None`, never corrupted state.

use rustc_hash::FxHashMap;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use yip_io::poll::{Dispatch, DispatchOut, EgressDatagram};
use yip_membership::{
    fallback_device_name, sanitize_label, validate_label, validate_own_label, Cert, GossipMsg,
    NameClaim, NameSource, NameTable,
};
use yip_rendezvous::{node_id, NodeId};

use crate::addr::node_addr;
use crate::config::{PeerConfig, TrafficDefenseConfig};
use crate::dataplane::{conn_tag_from_keys, DataPlane};
use crate::handshake::{Established, HandshakeState, PacketType};
use crate::membership::Membership;
use crate::mode::TunnelMode;
use crate::path::{PathAction, PathKind, PathStage, PathState};
use crate::relay_set::RelaySet;
use crate::rendezvous::{RdvEvent, Rendezvous};

/// Outcome of single-pass sharded UDP ingress ([`PeerManager::on_udp_for_shard`], #481).
pub enum ShardUdpOutcome<'a> {
    /// Datagram belongs to shard 0 (handshake, control, gossip, or rendezvous).
    ForwardToShard0,
    /// Datagram was handled locally on this shard.
    Local(DispatchOut<'a>),
}

pub const MAX_JITTER_QUEUE: usize = 1024;

#[derive(Debug, Clone)]
pub struct ScheduledDatagram {
    pub deliver_after_ms: u64,
    pub datagram: EgressDatagram,
}

mod bert;
mod cert_renewal;
mod cookie_limit;
pub(crate) use cert_renewal::{save_cert, write_private_atomic};
mod gossip;
mod handshake;
mod nat;
mod obf;
pub(crate) mod ping;
mod rekey;
mod relay;
mod reload;
mod roam;
mod routing;
mod transport;
pub(crate) use transport::no_carriers;
mod trial;

pub use cert_renewal::RENEWAL_TIMEOUT;
pub use reload::{install_sighup, SIGHUP};

/// How long an in-flight initiator handshake waits before resending
/// `[HandshakeInit]`.
const HANDSHAKE_RETRY_MS: u64 = 1_000;

/// How far before its own start a node takes Init timestamps (the boot
/// floor, #34): Inits made up to this long before it started pass.
const BOOT_FLOOR_MARGIN_MS: u64 = 5_000;

/// The age at which an unanswered Init is first rebuilt with a new
/// timestamp (#568), then doubling: rebuilt at 4, 12, 28 and 60 s. A
/// responder that started more than `BOOT_FLOOR_MARGIN_MS` after an Init
/// was made refuses it; at this age the Init is still within the margin of
/// a responder that started one retransmit ago, so its next one passes.
const INIT_REFRESH_FIRST_GAP_MS: u64 = BOOT_FLOOR_MARGIN_MS - HANDSHAKE_RETRY_MS;
/// An established peer with no data, rekey or previous epoch in flight is
/// ticked at most this often, instead of on every event-loop pass. Its timers
/// (keepalive, rekey schedule, MTU probes) run on second-scale deadlines.
const IDLE_PEER_TICK_MS: u64 = 1_000;
/// How often the relay peer pass ([`PeerManager::relay_carrying_mask`] and
/// [`PeerManager::announce_relay_vias`]) walks every peer (#455). `tick`
/// runs every 10-50 ms; the pass needs far less: found bits live for
/// `REG_TTL_MS` (60 s), carrying probes are 4-5 s apart and self-lookup
/// timeouts at least 1.5 s, so a mask up to 250 ms old changes no probe
/// meaningfully, and a worker shard learns a changed relay within 250 ms
/// (the dead relay it replaces was already 4.5-11 s in going down). At
/// 5,000 peers this is 4 walks a second instead of up to 100.
pub(crate) const RELAY_PEER_PASS_MS: u64 = 250;
/// After a session is established or dropped, the cached peer stats are
/// rebuilt at most this soon (building them visits every peer).
const PEER_STATS_DIRTY_MS: u64 = 100;
/// Total time an initiator keeps retransmitting *the same* `[HandshakeInit]`
/// (holding one Noise ephemeral) before giving up and reverting to `Idle`.
///
/// This is deliberately a long window (WireGuard's `REKEY_ATTEMPT_TIME`), not
/// a small retry count. A responder that admits our `Init` caches its
/// `[HandshakeResp]` keyed to *this* ephemeral and replays that cached reply
/// on every retransmit (see `handle_handshake_init`). If we instead gave up
/// early and later re-initiated with a *fresh* ephemeral, the responder —
/// which has no idle-timeout and never rebuilds a live session (there is no
/// anti-replay in the handshake yet, so it cannot safely tell a genuine
/// re-initiation from a replayed old `Init` — see issue: handshake
/// anti-replay) — would keep replaying its stale reply forever and we could
/// never complete. Retransmitting the *same* `Init` keeps our ephemeral
/// matching the responder's cached session, so ordinary handshake-packet loss
/// is overcome by retransmission rather than wedging the peer permanently.
pub(crate) const HANDSHAKE_TOTAL_MS: u64 = 90_000;

/// How often (ms) we re-emit `register(local_node_id)` to the rendezvous
/// server so it keeps our reflexive UDP binding fresh (only when a rendezvous
/// server is configured).
pub(crate) const REG_REFRESH_MS: u64 = 20_000;

/// Minimum spacing (ms) between successive `lookup` datagrams for the same
/// peer while it is still searching for a candidate — debounces the
/// `NeedLookup` action so `tick`/`on_tun` do not spam the server every call.
const LOOKUP_INTERVAL_MS: u64 = 1_000;
/// Discretionary messages to the rendezvous server per second, across all
/// peers: lookups and the start or retry of a relayed handshake. The relay
/// drops a source past 64 messages per second (`MAX_MSGS_PER_WINDOW`), and
/// registrations and relayed data share what is left. A node with thousands
/// of unreached peers otherwise sent one lookup per peer per second, then one
/// relayed Init per peer per second once their punch windows expired.
const SERVER_SEND_BUDGET_PER_SEC: u32 = 40;
/// Of that, at most this many per second may be relayed-handshake retries,
/// so retries of pending handshakes never starve lookups and new starts.
const SERVER_RETRY_BUDGET_PER_SEC: u32 = 20;

/// Cap on TUN packets buffered per peer while its handshake is in flight.
/// Bounds memory when a peer streams into an unestablished (or unreachable)
/// peer during the `HANDSHAKE_TOTAL_MS` window; the oldest are dropped, like
/// a small tail queue (WireGuard stages a single packet).
const MAX_PENDING_TUN: usize = 16;

/// Cap on the number of gossip partners a single `tick` fans a digest out to
/// (bounded chattiness / anti-DoS): a small sample of Established peers plus
/// the roots. `Membership::tick_digest` already debounces the digest itself.
const MAX_GOSSIP_TARGETS: usize = 4;

/// Cap on the number of `GossipMsg` replies emitted for one inbound gossip
/// datagram. `Membership::on_gossip` bounds the size of each, so this bounds
/// what one request can cost (at most 64 KB). Records left out are asked for
/// again after the next digest.
const MAX_GOSSIP_REPLIES: usize = crate::membership::MAX_GOSSIP_REPLIES;

/// Minimum interval (ms) between accepted fresh rekey Inits from an already
/// `Established` peer. Scaled down proportionally in tests that override
/// `rekey_interval_ms`.
const MIN_PEER_REKEY_INTERVAL_MS: u64 = 5_000;

/// Per-peer token bucket for inbound gossip messages (burst 40, refill 8/sec).
/// The burst holds a whole answer of [`MAX_GOSSIP_REPLIES`] messages.
const GOSSIP_PEER_BURST: u32 = 40;
const GOSSIP_PEER_REFILL_PER_SEC: u64 = 8;

/// Cap on the bounded inbound `CTRL_SUBTAG_MDNS` queue held on `PeerManager`
/// between `on_udp` ingress and the Task 3 mDNS reflector drain.
const MAX_MDNS_INBOX: usize = 512;

/// Cap on buffered evicted peer IDs awaiting reflector `TTL = 0` goodbye drain.
const MAX_MDNS_EVICTED_PEERS: usize = 512;

/// A peer's path as `routes`, `topology` and `trace` report it (#558).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerPath {
    /// A session over the peer's own endpoint.
    Direct,
    /// A session through a relay.
    Relayed,
    /// No session, so no path to show.
    NoPath,
}

/// An initiator handshake in flight, awaiting `[HandshakeResp]`. Boxed by
/// [`PeerSessionState::Handshaking`] so that variant stays pointer-sized like
/// `Established(Box<DataPlane>)` — `HandshakeState`/`init_pkt` are much
/// larger than the other `PeerSessionState` variants (clippy `large_enum_variant`).
struct HandshakingState {
    hs: HandshakeState,
    /// When this handshake attempt first started. The attempt is abandoned
    /// once `now - started_ms >= HANDSHAKE_TOTAL_MS`; until then `init_pkt`
    /// is retransmitted every `HANDSHAKE_RETRY_MS` (rebuilt with a new
    /// timestamp at growing ages, #568, always with the same ephemeral).
    started_ms: u64,
    /// When `[HandshakeInit]` was last (re)sent.
    last_sent_ms: u64,
    /// When the Init first went out on the microsecond ping clock
    /// ([`PeerManager::ping_clock`]): the handshake's round trip, if the
    /// Init is never resent, is timed from it (#558).
    sent_us: u64,
    /// When the current `init_pkt` was built (start, cookie rebuild or
    /// refresh): its age decides the next refresh (#568). `started_ms`
    /// keeps the attempt's start.
    version_ms: u64,
    /// The retransmit spacing to apply the NEXT time `last_sent_ms` is
    /// checked against `now_ms` (see the retransmit arm in `tick_dispatch`).
    /// Set to `HANDSHAKE_RETRY_MS` exactly when obfuscation is off (obf-off
    /// timing is byte-identical); re-rolled via `jitter_ms(HANDSHAKE_RETRY_MS)`
    /// at creation and after every retransmit when `obf_key.is_some()` (3a) —
    /// stored and compared, never re-derived per-tick (see `jitter_ms`'s doc).
    retry_ms: u64,
    /// How many times `[HandshakeInit]` has been resent (for logging/metrics).
    retries: u32,
    /// The framed `[HandshakeInit]` datagram, resent on retry. Noise's
    /// ephemeral key is drawn once, in `start_initiator`, and every version
    /// of this Init carries it: a cookie rebuild (#566) or a timed refresh
    /// (#568) replaces this datagram with one of the same ephemeral and a
    /// new timestamp; between those it is resent byte for byte.
    init_pkt: Vec<u8>,
    /// The address this `Init` is being probed toward (the path SM's chosen
    /// candidate: the configured endpoint for a Direct probe, a reflexive
    /// candidate for a Punch probe, or the rendezvous server for a Relay
    /// probe). Retransmits target this address (or are relay-wrapped when the
    /// peer is `relay`).
    target: SocketAddr,
    /// Whether this in-flight `Init` was drawn for the RELAY path (`begin_handshake`'s
    /// `via_relay`). This records the fact directly rather than inferring it from
    /// `target`/`server_addr()` (which can drift). The punch->relay escalation arm
    /// in `tick_dispatch` only fires for a *direct/punch* in-flight Init
    /// (`!via_relay`), so a Punch attempt whose `relay` flag was set externally
    /// (an inbound relayed packet, `on_relayed`) still redraws a FRESH ephemeral
    /// on escalation instead of preserving the punch one (issue #116). A Relay
    /// Init (`via_relay`) is left to the retransmit arm — never re-escalated into
    /// an ephemeral-churn loop.
    via_relay: bool,
}

pub use yip_proto::peer::{PeerState, PeerStats};

/// One remote peer's handshake/session state.
enum PeerSessionState {
    /// No handshake has been attempted yet.
    Idle,
    /// An initiator handshake is in flight, awaiting `[HandshakeResp]`.
    Handshaking(Box<HandshakingState>),
    /// A completed session; all data-plane traffic routes here.
    Established(Box<crate::epoch::EpochSet>),
}

impl PeerSessionState {
    pub(crate) fn as_established_mut(&mut self) -> Option<&mut crate::epoch::EpochSet> {
        match self {
            PeerSessionState::Established(epochs) => Some(epochs),
            _ => None,
        }
    }

    /// Whether datagrams to this peer go with DF clear, as its current
    /// epoch's own do (#538). Padding and cover traffic must match the data:
    /// a DF bit that differs gives them away, and a narrow hop drops them.
    pub(crate) fn egress_df_clear(&mut self) -> bool {
        self.as_established_mut()
            .is_some_and(|epochs| epochs.current_mut().egress_df_clear())
    }
}

/// In-session control channel accessor for sealing encrypted control frames.
pub(crate) trait ControlSession {
    fn ctrl_codec(&self) -> &crate::control_codec::ControlCodec;
    fn ctrl_send_nonce(&self) -> u64;
    fn set_ctrl_send_nonce(&mut self, nonce: u64);
    fn trigger_rekey(&mut self);
}

impl ControlSession for crate::handshake::Established {
    fn ctrl_codec(&self) -> &crate::control_codec::ControlCodec {
        &self.ctrl_codec
    }
    fn ctrl_send_nonce(&self) -> u64 {
        self.ctrl_send_nonce
    }
    fn set_ctrl_send_nonce(&mut self, nonce: u64) {
        self.ctrl_send_nonce = nonce;
    }
    fn trigger_rekey(&mut self) {}
}

impl ControlSession for crate::dataplane::DataPlane {
    fn ctrl_codec(&self) -> &crate::control_codec::ControlCodec {
        &self.ctrl_codec
    }
    fn ctrl_send_nonce(&self) -> u64 {
        self.ctrl_send_nonce
    }
    fn set_ctrl_send_nonce(&mut self, nonce: u64) {
        self.ctrl_send_nonce = nonce;
    }
    fn trigger_rekey(&mut self) {}
}

impl ControlSession for crate::epoch::EpochSet {
    fn ctrl_codec(&self) -> &crate::control_codec::ControlCodec {
        &self.current.ctrl_codec
    }
    fn ctrl_send_nonce(&self) -> u64 {
        self.current.ctrl_send_nonce
    }
    fn set_ctrl_send_nonce(&mut self, nonce: u64) {
        self.current.ctrl_send_nonce = nonce;
    }
    fn trigger_rekey(&mut self) {
        self.trigger_rekey();
    }
}

/// Sessions sharing one address that are tried without a budget: peers that
/// roamed behind one NAT can share an `endpoint`.
const MAX_PEERS_TRIED_AT_ADDR: usize = 8;

/// One configured remote peer plus its live handshake/session state.
struct Peer {
    pubkey: [u8; 32],
    /// The operator's name for the peer (`[peer] alias=`, `yipctl
    /// add-peer --alias`); never the controller's.
    alias: Option<String>,
    /// The controller's name for the peer ([`clean_ctrl_name`]), while the
    /// controller holds it.
    ctrl_name: Option<String>,
    /// This peer's self-certifying inner IPv6 address (`node_addr(pubkey)`).
    /// Routing itself goes through `by_addr` (kept alongside for tests and
    /// future logging/debugging use).
    addr: Ipv6Addr,

    /// Post-quantum KEM algorithm for handshakes with this peer.
    kem: yip_crypto::PqKemAlgorithm,
    /// Whether `kem` was explicitly configured for this peer (vs inherited from default).
    explicit_kem: bool,
    /// Optional post-quantum encapsulation public key for this peer (GHSA-cw9q-4c58-hv9p).
    pq_public_key: Option<Vec<u8>>,

    /// This peer's UDP endpoint: the configured value until a `HandshakeInit`
    /// admission *learns* the actual observed source address (see
    /// `PeerManager::handle_handshake_init`). `None` until a direct candidate
    /// is known — a peer configured with no `endpoint` is reachable only via
    /// rendezvous/relay, which Task 6 wires into this path; such a peer
    /// cannot yet be routed to directly (see `on_tun`'s `Idle` branch).
    endpoint: Option<SocketAddr>,
    state: PeerSessionState,
    /// TUN packets buffered while no `Established` session exists yet.
    pending_tun: Vec<Vec<u8>>,
    /// The `[HandshakeResp]` bytes that established the *current* session,
    /// cached when this peer was admitted as responder. A repeated
    /// `HandshakeInit` (a duplicate, or a retransmit after our reply was
    /// lost) is answered by re-sending these exact bytes rather than running
    /// the responder step again — see `handle_handshake_init`. `None` when we
    /// have no session, or hold one we built as the initiator.
    cached_resp: Option<Vec<u8>>,
    /// The initiator Noise ephemeral (`handshake::init_ephemeral`) of the
    /// `[HandshakeInit]` that produced `cached_resp`, i.e. the ORIGINAL
    /// cold-start (or relayed) `Init` that established the *current*
    /// session. Set alongside `cached_resp`, `None` under the same
    /// conditions.
    ///
    /// `HANDSHAKE_TOTAL_MS` (90s) is bigger than `REKEY_INTERVAL_MS`/2
    /// (60s), so a very-late retransmit of this ORIGINAL Init can carry the
    /// SAME `ts` as when it was first accepted — not strictly newer than
    /// `last_accepted_init_ts`, so `PeerManager::accept_fresh_init` (#34)
    /// alone would reject it as stale. `handle_rekey_init` checks this field
    /// FIRST (milestone 9a final review, Important-2) so that case still
    /// resends `cached_resp` — the cold-start dedup path — rather than being
    /// misclassified as a rekey round or dropped as a replay.
    cached_resp_init_eph: Option<[u8; 32]>,
    /// When `cached_resp` was recorded; expired after `HANDSHAKE_TOTAL_MS`.
    cached_resp_at_ms: Option<u64>,
    /// Source address of the direct Init that produced `cached_resp` (`None`
    /// for relayed Inits). Direct repeats are only answered to this address.
    cached_resp_src: Option<SocketAddr>,
    /// #34 anti-replay: the greatest TAI64N label (`handshake::parse_init_payload`'s
    /// `ts`) accepted in a session-building Init from this peer — i.e. one
    /// that either admitted a cold-start (`Idle`/`Handshaking` → `Established`)
    /// or installed a mid-session rekey `next` epoch. In-memory only (not
    /// persisted across process restart); gates both session rebuild/rekey
    /// (`PeerManager::accept_fresh_init`) and endpoint learning. `None` until
    /// the first such Init is accepted, and — deliberately — NEVER reset by
    /// `drop_session`: a peer that is dropped and later re-establishes must
    /// still reject a replay of an Init from before the drop.
    last_accepted_init_ts: Option<[u8; 12]>,
    /// The Init timestamp of the last Init that moved our punch to its
    /// source (#568): a later retarget needs a newer one.
    last_retarget_ts: Option<[u8; 12]>,
    /// Where such an Init moved our punch, and when our handshake there
    /// started: while that handshake is in flight, the relay's candidates
    /// for this peer do not move it back.
    retarget_to: Option<(SocketAddr, u64)>,
    /// #566: cookies issued (our monotonic ms) up to this time are spent for
    /// this peer. Every accepted Init from it, fresh or let in by cookie,
    /// moves this to at least the time it was accepted and the issue time
    /// of any cookie it carried (`record_accepted_init`). A cookie-bearing
    /// Init skips the timestamp gate only with a cookie issued after this,
    /// so a replay of an accepted Init gains nothing from its cookie. Never
    /// reset, like `last_accepted_init_ts`.
    last_cookie_issued_ms: Option<u64>,
    /// The newest timestamp among this peer's Inits that lost the tie to our
    /// own attempt: moves into `last_accepted_init_ts` when ours completes,
    /// and counts for nothing before.
    glare_init_ts: Option<[u8; 12]>,
    /// The greatest label of any Init this peer sent that reached us, accepted
    /// or not. Only an Init newer than all of them may end a session over its
    /// certificate ([`PeerManager::judge_init`]); it admits nothing and
    /// refuses nothing. Kept across `drop_session` like the label above.
    last_seen_init_ts: Option<[u8; 12]>,
    /// The `not_after` expiration timestamp (wall-clock seconds) of the CA-signed
    /// certificate presented by the peer when it was admitted during handshake.
    /// Used by the periodic cert-liveness sweep as a fallback while gossip
    /// discovery is in flight, so a freshly-admitted peer is not prematurely
    /// dropped before its directory record arrives.
    admitted_cert_not_after: Option<u64>,
    /// Whether this peer is statically configured in `peers_cfg` (config file),
    /// or was dynamically admitted via discovery/membership.
    is_static: bool,
    /// Whether this peer's endpoint was given by configuration (the config
    /// file, `yipctl add-peer`, the controller), not taken from the mesh
    /// directory: the directory never moves it (#527).
    configured_endpoint: bool,
    /// This peer's self-certifying rendezvous node id (`node_id(pubkey)`),
    /// used to `lookup`/`relay` for it and to demux `RdvEvent`s back to it.
    node: NodeId,
    /// Per-peer connection path state machine (Direct → Punch → Relay). Only
    /// consulted when a rendezvous server is configured; with no rendezvous a
    /// peer's direct endpoint is probed exactly as in 2a and this SM is never
    /// advanced.
    path: PathState,
    /// The committed path kind, set once a handshake completes. `None` until
    /// the session is established. Drives relay egress re-wrap for `Relayed`.
    path_kind: Option<PathKind>,
    /// Whether this peer is currently reached via the relay (server) rather
    /// than directly: every egress datagram for it (handshake and data plane)
    /// is wrapped through `rendezvous.relay`. Set on a Relay-stage probe or on
    /// admitting a relayed handshake. Mutated while the peer is
    /// non-`Established` (anti-hijack), with ONE deliberate exception: the #36
    /// responder-side adoption in `relayed_handshake_init` flips it to `true`
    /// for an Established peer that receives a relayed cold-start RETRANSMIT of
    /// the Init that built our session (`cached_resp_init_eph` match) — the
    /// initiator has moved to relay-only, so we adopt the relay for our egress
    /// too. That path can never redirect egress to an attacker (`relay_wrap`
    /// addresses the peer's fixed registered node), only downgrade the path.
    relay: bool,
    /// The `endpoint` last set by a handshake, the directory, the
    /// configuration or an answered challenge ([`roam`]). `None` once another
    /// peer answered from `endpoint`, which this one has then left
    /// ([`has_roamed`](Self::has_roamed)).
    confirmed_endpoint: Option<SocketAddr>,
    /// New addresses this peer was heard from and is being asked about.
    roam: roam::RoamState,
    /// When we last emitted a `lookup` for this peer (debounces `NeedLookup`);
    /// `None` until the first lookup is sent.
    last_lookup_ms: Option<u64>,
    /// When we last emitted a proactive handshake in response to `RdvEvent::PunchTo`.
    last_punch_to_ms: Option<u64>,
    /// When we last accepted a fresh rekey Init from this peer while `Established`.
    last_rekey_init_ms: Option<u64>,
    /// Per-peer gossip rate-limiter token bucket.
    gossip_tokens: u32,
    gossip_refill_ms: u64,
    /// Which relays hold this peer and which one its relayed egress uses
    /// (#386); see [`relay::RelayTrack`].
    relay_track: relay::RelayTrack,
    /// #568: the path of the `next` epoch, when it differs from the peer's
    /// (a peer on the relay that built it over the direct path). The peer
    /// stays on its path until it sends on that epoch over the new one.
    next_path: Option<NextPath>,
    /// Per-peer session obfuscation key = `yip_obf::derive_key(&hp_key)`, set
    /// when the peer reaches `Established` *and* obfuscation is enabled
    /// (`PeerManager::obf_key.is_some()`); `None` otherwise. Used to wrap/unwrap
    /// this peer's Data/Control/Gossip datagrams (3a). Independent of the
    /// network-wide `obf_psk` key, which wraps handshakes (pre-session).
    session_obf_key: Option<[u8; 16]>,
    /// Monotonic `now_ms` timestamp of the last REAL Data datagram sent to or
    /// received from this peer (3b Task 4). Updated at the on_tun →
    /// `DataPlane` data-egress site and the `Data`-ptype arm of the ingress
    /// dispatch — never by control/gossip/junk. Defaults to `0`, so a
    /// freshly-`Established` peer that has carried no real traffic yet reads
    /// as idle immediately (cover starts right away, matching "the flow
    /// never goes tellingly silent"). Drives the idle gate in `tick_dispatch`'s
    /// cover-traffic emission; irrelevant when `cover_traffic_ms` is unset.
    last_activity_ms: u64,
    /// Earliest `now_ms` at which an idle established peer is ticked again
    /// (see [`IDLE_PEER_TICK_MS`]). Busy peers ignore it.
    next_idle_tick_ms: u64,
    /// Monotonic `now_ms` timestamp of the last cover (junk) datagram emitted
    /// to this peer (3b Task 4). Defaults to `0`. Bounds cover emission to at
    /// most one datagram per peer per `cover_traffic_ms` interval.
    last_cover_ms: u64,
    /// Stochastic cover traffic interval (jittered ms) to apply the next time
    /// cover traffic is checked for this peer (DAITA).
    next_cover_interval_ms: Option<u64>,
    tx_bytes: u64,
    rx_bytes: u64,
    tx_packets: u64,
    rx_packets: u64,
    /// This peer's own transport (#565), if it has one; else the node's.
    transport: Option<crate::config::TransportMode>,
    /// The transport the current session's inner handshake completed on: the
    /// one status shows, taken from the path rather than a label.
    path_transport: Option<crate::config::TransportMode>,
    /// The last round trip measured to the peer, in microseconds (#558):
    /// its handshake, when the Init was never resent, or a `yipctl ping`
    /// probe. It holds only on the path it was measured on: see
    /// [`PeerManager::measured_rtt_us`].
    rtt_us: Option<u64>,
    /// The path `rtt_us` was measured on: (relayed, endpoint).
    rtt_path: (bool, Option<SocketAddr>),
    /// Whether we already logged once that this peer's ML-KEM public key is
    /// unknown (#608), so repeated ticks do not flood stderr.
    missing_pq_key_logged: bool,
    /// Earliest `now_ms` at which `begin_handshake` may be retried after a
    /// start failure (#608). `None` when no start failure is active.
    handshake_fail_backoff_until_ms: Option<u64>,
    /// Consecutive `begin_handshake` start failures (drives exponential
    /// backoff in #608; cleared on a successful start).
    handshake_fail_streak: u32,
    daita_engine: Option<yip_obf::DaitaEngine>,
}

/// The alias the config gives `peer`, if any.
fn configured_alias(peer: &PeerConfig) -> Option<&str> {
    peer.alias
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// The DNS label an alias or a controller's name for a peer gives, if any.
fn label_of(name: &str) -> Option<String> {
    validate_label(name).ok().or_else(|| sanitize_label(name))
}

impl Peer {
    /// The reply is not needed again. The Init it answered is remembered: a
    /// repeat of it is dropped in silence, not taken for a stale one.
    pub(super) fn clear_cached_resp(&mut self) {
        self.cached_resp = None;
        self.cached_resp_at_ms = None;
        self.cached_resp_src = None;
    }

    pub(super) fn allow_gossip(&mut self, now_ms: u64) -> bool {
        let elapsed_ms = now_ms.saturating_sub(self.gossip_refill_ms);
        let added = u32::try_from(elapsed_ms.saturating_mul(GOSSIP_PEER_REFILL_PER_SEC) / 1_000)
            .unwrap_or(u32::MAX);
        if added > 0 {
            self.gossip_tokens = self
                .gossip_tokens
                .saturating_add(added)
                .min(GOSSIP_PEER_BURST);
            self.gossip_refill_ms = now_ms;
        }
        if self.gossip_tokens == 0 {
            return false;
        }
        self.gossip_tokens -= 1;
        true
    }
}

/// Multi-peer router/demuxer + lazy in-loop handshake driver.
///
/// Implements [`Dispatch`] so it can be driven directly by
/// [`yip_io::poll::run_poll`] / `yip_io::uring::run_uring`. See the module
/// doc for the routing/demux design.
pub struct PeerManager {
    local_priv: [u8; 32],
    local_pub: [u8; 32],
    /// Optional independent 64-byte ML-KEM static seed (`local_pq_seed=`).
    /// When `None`, falls back to legacy `derive_pq_keypair(&local_priv, kem)`.
    local_pq_seed: Option<zeroize::Zeroizing<[u8; 64]>>,
    mode: TunnelMode,
    /// Small N (2a scope): linear scan for state transitions is fine.
    peers: Vec<Peer>,
    /// `conn_tag -> peers index`, populated whenever a peer reaches
    /// `Established`. Consulted as a fast-path hint by `route_data` (see the
    /// module doc for why it is not the primary demux mechanism) — a miss or
    /// a stale entry always falls back to source-address matching, which is
    /// authoritative, so this map never needs to be perfectly up to date for
    /// correctness. Pre-9a a peer established exactly once (duplicate/
    /// retransmitted inits re-send the cached reply rather than rebuilding —
    /// see `handle_handshake_init`), so each peer contributed one entry that
    /// never went stale.
    ///
    /// 9a rekey rotates `conn_tag` per epoch. The initiator's explicit
    /// promotion (`PeerManager::handle_rekey_resp`) evicts the superseded
    /// tag and inserts the new one, since it has direct access to this map.
    /// The responder's confirmed-switch promotion, however, happens
    /// automatically inside `EpochSet::inbound_open` (Task 1), which is
    /// pure/I-O-free and has no access to `PeerManager` fields — so on that
    /// side the old tag is simply left behind as a harmless dead entry (it
    /// can never match a live datagram's `conn_tag` bytes again) rather than
    /// actively evicted. New datagrams under the responder's promoted epoch
    /// still route correctly via the source-address fallback in
    /// `route_data` until (if ever) a later inbound datagram happens to
    /// warm this map's `insert` path for the peer again.
    by_tag: yip_transport::counter_map::CounterMap<usize>,
    /// `node_addr -> peers index`, populated at construction (addresses are
    /// derived from each peer's configured public key and never change).
    by_addr: FxHashMap<Ipv6Addr, usize>,
    /// Optional local mesh IPv4 address/prefix (`[node] ipv4` or cert `TAG_NODE_IPV4`).
    local_ipv4: Option<(Ipv4Addr, u8)>,
    /// IPv4 L3 routing table (static `[[peer]] allowed_ips` + verified cert
    /// `node_ipv4`/`advertised_routes_v4` with deterministic conflict resolution).
    route_table_v4: routing::RouteTableV4,
    /// IPv6 L3 routing table (static `[[peer]] allowed_ips` / `allowed_ips_v6`
    /// prefixes routed behind a peer in addition to its cryptographic `/128`).
    route_table_v6: routing::RouteTableV6,
    /// `node_id -> peers index`, populated at construction. Used to demux
    /// `RdvEvent`s (which are keyed by rendezvous node id) back to a peer.
    by_node: FxHashMap<NodeId, usize>,
    /// Endpoint → indices of the peers whose `endpoint` it is (relay peers
    /// share the rendezvous server's address). Kept current by
    /// [`set_endpoint`](Self::set_endpoint) and rebuilt when indices shift;
    /// lookups re-validate, so a stale entry can only miss.
    endpoint_index: FxHashMap<SocketAddr, Vec<usize>>,
    /// Parallel to `peers`: `now_ms` before which an idle established peer
    /// needs no tick (0 = tick on every pass). Kept in its own small array so
    /// a pass skips idle peers without touching their `Peer` (see
    /// `peer_tick_due`); cleared wherever a peer sees traffic, starts a
    /// handshake or loses its session.
    idle_until_ms: Vec<u64>,
    /// Set once any peer has been given a DAITA engine; until then the DAITA
    /// timer pass in `tick_dispatch` (which visits every peer) is skipped.
    daita_ever: bool,
    /// A session was established or dropped since the cached peer stats
    /// were built; `tick_dispatch` refreshes them within
    /// `PEER_STATS_DIRTY_MS` instead of every event rebuilding all of them.
    peer_stats_dirty: bool,
    /// Lookup budget window (see `LOOKUP_BUDGET_PER_SEC`).
    lookup_window_start_ms: u64,
    lookups_in_window: u32,
    server_retries_in_window: u32,
    /// Where the next pass over unconnected peers starts: the first peer the
    /// budget turned away, so every peer gets its turn.
    lookup_cursor: usize,
    lookup_refused_at: Option<usize>,
    /// Test-only switch to disable the synthetic PQ key fallback in
    /// `begin_handshake_inner` so unit tests can exercise missing-key paths (#608).
    #[cfg(test)]
    disable_test_pq_fallback: bool,
    /// Test-only counters for #608 assertions.
    #[cfg(test)]
    missing_pq_key_log_count: usize,
    #[cfg(test)]
    handshake_start_fail_log_count: usize,
    #[cfg(test)]
    handshake_start_attempts: usize,
    /// The configured rendezvous+relay clients (one or two, #386), each with
    /// its own registration timer and liveness; empty for a pure-2a
    /// (direct-only) deployment and on worker shards. When empty,
    /// `on_udp`/`on_tun`/`tick` never consult the path SM and behave
    /// byte-identically to 2a.
    pub(super) relays: RelaySet,
    /// The relay server addresses (also kept on worker shards, which hold no
    /// relay clients, so they forward relay replies to shard 0 and wrap
    /// relayed egress).
    rdv_server_addrs: Vec<SocketAddr>,
    /// NAT classification against the primary relay, and port prediction
    /// toward peers behind symmetric NATs (#568).
    nat: nat::NatState,
    /// The relay slot delivering the `Relayed` datagram being handled; the
    /// relayed handlers credit it (`note_relayed_ok`) once the payload opens.
    relay_rx_pending: Option<usize>,
    /// The relays carrying relayed traffic for us (bit `i` = slot `i`), as
    /// of the last relay peer pass.
    pub(super) relay_carrying: u8,
    /// When the relay peer pass last ran; `None` = due at once.
    relay_pass_ms: Option<u64>,
    /// When a relayed delivery last forced the pass (`note_relayed_ok`);
    /// relay switches force at most one per [`RELAY_PEER_PASS_MS`].
    relay_forced_ms: Option<u64>,
    /// The last controller relay list refused (#386), so each bad list is
    /// warned about once.
    pub(super) relay_list_refused: Option<Vec<yip_proto::ctrl::RelayEndpoint>>,
    /// A relay-only node logged that it ignores controller relay lists.
    pub(super) relay_list_relay_only_logged: bool,
    /// A node without CA keys logged that it ignores controller relay lists.
    pub(super) relay_list_no_ca_logged: bool,
    /// The config pins CA keys (`ca_public`): a CA mesh, the only kind a
    /// controller assigns relays to (#386). Set on every shard; unlike
    /// `has_membership` it needs no roots, which a `--control` node lacks.
    ca_keys_configured: bool,
    /// `now_ms` of the latest tick: the clock relay status ages are read on.
    last_tick_ms: u64,
    /// Global token bucket for `RdvEvent::PunchTo` unsolicited punch probes.
    punch_to_tokens: u32,
    punch_to_refill_ms: u64,
    /// The mesh membership directory (2c), or `None` for a pure-2a/2b
    /// deployment. When `None`, every membership branch is skipped and the
    /// manager behaves byte-identically to 2a/2b: no cert is presented or
    /// verified in the handshake, `on_tun` never resolves an unknown address,
    /// and no gossip is emitted or ingested. A separate field from `peers`, so
    /// a membership borrow can be split from a `peers` mutation.
    membership: Option<Membership>,
    /// This node's own rendezvous node id (`node_id(local_pub)`), the `src`
    /// for `register`/`relay`.
    local_node_id: NodeId,
    /// Default post-quantum KEM algorithm for handshakes.
    default_kem: yip_crypto::PqKemAlgorithm,
    /// Handshake fragment reassembler for incoming fragmented flights.
    handshake_reassembler: yip_wire::fragment::HandshakeReassembler,
    /// Monotonic freshness counter for signed registrations (#37 Task 5):
    /// bumped every time `tick_dispatch` emits a registration, and passed to
    /// `Membership::sign_registration` when membership is configured. Never
    /// reset for the process's lifetime, so a captured `RegisterSigned` can
    /// never be replayed to look fresher than a subsequent one.
    reg_seq: u64,
    /// Reused scratch for `on_udp`/`on_tun` return values.
    egress: Vec<EgressDatagram>,
    /// Reused scratch for `tick`'s return value.
    tick_egress: Vec<EgressDatagram>,
    /// The peer each datagram in `tick_egress` is for, where one is known
    /// ([`claim_tick_egress`](Self::claim_tick_egress)).
    tick_owners: Vec<Option<usize>>,
    /// The peer that what one `on_udp` or `on_tun` call sends is for, set
    /// where it is produced. Its keys wrap it: several peers can share an
    /// address, so the address does not tell whose keys to use.
    egress_peer: Option<usize>,
    /// Whether the last datagram given to one peer's session authenticated
    /// there, whatever came of it: a symbol may complete no packet yet.
    opened: bool,
    /// Control-triggered datagrams (e.g. rename gossip broadcasts) held across
    /// `tick_egress.clear()` until drained by `tick_dispatch`, each with the
    /// peer it is for: by node, as a removal before then shifts the indices.
    pending_control_egress: Vec<(NodeId, EgressDatagram)>,
    obf_scratch: Vec<u8>,
    /// Reused scratch for a `Tun`/`Both` outcome reached via the
    /// address-unmatched fallback in `handle_data_or_control`. That path
    /// must materialize owned data (see its doc comment) rather than return
    /// a slice borrowed straight from a `DataPlane`, to sidestep a
    /// borrow-checker limitation around retrying a `&mut self`-returning
    /// call across loop iterations.
    tun_scratch: Vec<u8>,
    tun_batch_scratch: Vec<Vec<u8>>,
    /// The network-wide anti-DPI obfuscation key = `yip_obf::derive_key(&obf_psk)`,
    /// or `None` when obfuscation is disabled. When `None`, the `Dispatch`
    /// methods take the exact 2a/2b/2c plaintext path (byte-identical — no
    /// wrap/unwrap ever runs). When `Some`, every outgoing peer datagram is
    /// wrapped via `yip-obf` (masked type + padding) and ingress is demuxed by
    /// source + trial-unmask. This is the *pre-session* key: it wraps
    /// handshakes; established peers use their per-session `session_obf_key`
    /// for Data/Control/Gossip. Set once, before the event loop starts (see
    /// [`PeerManager::set_obf_psk`]).
    obf_key: Option<[u8; 16]>,
    /// What carries the tunnel when it is not raw UDP: "QUIC" or "TLS",
    /// set by that event loop (`set_carrier`).
    carrier: Option<&'static str>,
    /// Whether mesh membership/discovery is configured (true on all shards when
    /// enabled, even though `membership` itself only lives on shard 0).
    has_membership: bool,
    /// Every endpoint a discovered member advertised, in dial order (#515).
    /// A handshake that gets no reply moves to the next one on each retry.
    dial_candidates: HashMap<[u8; 32], Vec<SocketAddr>>,
    /// Our own public address as authenticated peers report it in their
    /// handshake responses (#527); shard 0 publishes what they agree on.
    reflexive: crate::reflexive::ReflexiveTracker,
    /// When `tick_gossip` last swept `reflexive` for expired reports.
    reflexive_swept_ms: u64,
    /// When `tick_gossip` last dialled a root to learn our address.
    learn_dial_ms: Option<u64>,
    /// Whether to learn our public address from peers' reports
    /// (`learn_address=`, #527).
    learn_address: bool,
    /// Whether the once-only notice that an obfuscated handshake response
    /// went without its address report was logged.
    obf_report_dropped_logged: bool,
    /// Each discovered member's endpoints as last taken from its directory
    /// record, in dial order: `refresh_member_endpoints` re-dials only when
    /// the record changes.
    dir_endpoints: HashMap<[u8; 32], Vec<SocketAddr>>,
    /// Roaming-trial budget window for obfuscated ingress from unknown
    /// sources (see `obf::ROAM_TRIAL_KEYS_PER_SEC`).
    roam_window_start_ms: u64,
    roam_keys_tried: u32,
    /// The same without obfuscation.
    trials: trial::Trials,
    /// Fast userspace PRNG for junk-datagram sizing/content (3b) — see
    /// [`PeerManager::build_junk`]. Seeded once from the OS RNG; never used
    /// for any security decision (junk bytes are keystream-masked by
    /// `yip_obf::obfuscate`, so their content is irrelevant).
    pub(super) junk_rng: yip_obf::XorShift64,
    /// Traffic defense configuration (DAITA packet length quantization and cover bursts).
    pub traffic_defense: TrafficDefenseConfig,
    /// Bounded queue for micro-jitter delayed egress datagrams (traffic defense).
    pub scheduled_egress: VecDeque<ScheduledDatagram>,
    /// Reused scratch for the egress of one TUN packet before it joins the batch.
    tun_egress_scratch: Vec<EgressDatagram>,
    /// Earliest time any peer's copy may fall due (#522), a lower bound its
    /// data planes lower; see `DataPlane::share_copy_hint`.
    copy_hint: std::sync::Arc<std::sync::atomic::AtomicU64>,
    /// RaptorQ symbol size passed to `DataPlane::new` at every establish site
    /// (3c.1 Task 2). Defaults to `1200` — the pre-3c.1 hardcode, byte-identical
    /// for raw/obf mode. QUIC mode (3c.1 Tasks 4/5) overrides it via
    /// [`PeerManager::set_data_symbol_size`], set once before the event loop
    /// starts, like `obf_key`/`cover_traffic_ms`.
    data_symbol_size: u16,
    /// Whether sessions run the MTU black-hole check (#536): the raw UDP
    /// transport. QUIC turns it off ([`PeerManager::set_blackhole_check`]);
    /// relay-reached peers never run it.
    blackhole_check: bool,
    /// Every new `DataPlane` keeps `data_symbol_size` for life
    /// ([`DataPlane::pin_symbol_size`]): QUIC mode, where the outer QUIC MTU
    /// is fixed and sized for it (#533). Set by
    /// [`PeerManager::pin_data_symbol_size`].
    data_symbol_pinned: bool,
    /// The largest datagram the transport carries, when it is smaller than
    /// what raw UDP takes (QUIC's DATAGRAM budget, #533). It caps handshake
    /// fragments ([`handshake_frag_len_for`]), the padding of
    /// encrypted control frames ([`PeerManager::control_bucket`]) and gossip
    /// `Records` batches. `None` (raw UDP): fragments of 1400 bytes, control
    /// frames padded to `OBF_MTU_BUDGET`, as before.
    max_egress_len: Option<usize>,
    /// Per-peer QUIC/TLS carriers (#565), on the single-shard poll driver
    /// only ([`PeerManager::enable_carriers`]).
    carriers: Option<Box<crate::carrier::Carriers>>,
    /// Why a node without carriers can't switch a peer's transport.
    carriers_refusal: &'static str,
    /// The transport the datagram being handled arrived on, recorded on a
    /// session when its handshake completes.
    ingress_carrier: crate::config::TransportMode,
    /// Inner packets the carriers decoded outside `on_udp`, for `drain_tun`.
    carrier_tun: Vec<Vec<u8>>,
    /// The batch a carried `on_udp` returns.
    carried_tun: Vec<Vec<u8>>,
    /// Egress a transport switch produced, sent on the next tick.
    carrier_pending: Vec<EgressDatagram>,
    /// When the carriers next need a poll, in ms (QUIC timers).
    carrier_timeout_hint_ms: Option<u64>,
    /// Scratch for carrier output (QUIC packets) held back until the yip
    /// egress beside it is on its carriers.
    carrier_wire: Vec<EgressDatagram>,
    /// Raw datagrams that came from a QUIC/TLS peer's endpoint (it has not
    /// switched yet, or something leaked).
    pub(crate) raw_from_costume: u64,
    /// When `true`, every `PathState` (initial peers at construction, and
    /// members admitted later via `admit_member`) is created via
    /// `PathState::relay_only` instead of `PathState::new` — the
    /// `rendezvous=tls://` client (3c.4), where UDP (hence Direct and
    /// hole-punch) is blocked. Set once at construction from the
    /// `PeerManager::new` parameter of the same name; `false` reproduces the
    /// UDP-path Direct→Punch→Relay escalation byte-identically.
    relay_only: bool,
    /// Mid-session rekey cadence (9a Task 3): an `Established` peer's
    /// `current` epoch is rekeyed once it is this old (glare-winner side) or
    /// `2×` this old (loser-fallback side — see `EpochSet::needs_rekey`).
    /// Defaults to [`crate::epoch::REKEY_INTERVAL_MS`]; overridden via
    /// `YIP_REKEY_INTERVAL_MS` at construction so netns/unit tests can drive
    /// the schedule without a multi-minute real-time wait.
    rekey_interval_ms: u64,
    /// MONOTONIC milliseconds at which `tick_dispatch` last ran the #41 cert-
    /// liveness sweep (see there). `0` until the first sweep; throttles the
    /// sweep to at most once per `rekey_interval_ms`, since each swept peer
    /// costs an Ed25519 `verify_cert` and `tick` can run far more often than
    /// that on the busy-poll path.
    last_cert_sweep_ms: u64,
    /// Boot-time anti-replay floor timestamp (#104). Any cold-start Init older
    /// than this floor is rejected immediately as a replay across daemon restarts.
    pub(crate) boot_floor_ts: [u8; crate::handshake::TAI64N_LEN],
    /// #566: the rotating secrets stateless handshake cookies are MACed with.
    cookie_jar: yip_crypto::cookie::CookieJar,
    /// #566: Inits seen per second, which says when to answer with cookies.
    handshake_load: HandshakeLoad,
    /// #566: Inits per second above which every Init without a valid cookie
    /// is answered with one instead of a handshake. `0`: always.
    cookie_threshold: u32,
    /// #566: the key of our own `mac1`, which every Init to us must end in
    /// before we answer it in any way.
    mac1_key: yip_crypto::cookie::Mac1Key,
    /// #566: whether an authenticated Init that misses the timestamp window
    /// is answered with a cookie (`None`: yes unless `obf_psk` is set; see
    /// [`PeerManager::cookie_on_stale`]).
    cookie_on_stale: Option<bool>,
    /// #566: per-source budget of Inits that echo a valid cookie.
    cookie_sources: cookie_limit::CookieSourceLimit,
    /// #566: how often each Init ephemeral has been seen (Inits without a
    /// cookie valid for their source); past a few, an Init is not counted
    /// toward the load threshold (see `cookie_limit`).
    init_repeats: cookie_limit::InitRepeatLimit,
    /// #566: what an Init over its ephemeral's budget may still get.
    over_budget: cookie_limit::OverBudgetLimit,
    /// #566: the wire length of the Init the cookie reply now in `egress`
    /// answers. The reply's padding never takes it past this.
    cookie_reply_cap: usize,
    /// #566: Inits with a valid `mac1` but shorter than a whole Flight 1
    /// of our KEM, dropped since the last log line, and when that was.
    short_inits: (u64, Option<u64>),
    /// #566: Inits dropped for a missing or wrong `mac1` since the last log
    /// line, and when that line was written.
    bad_mac1_inits: (u64, Option<u64>),
    /// Worker shard index for multi-core scaling.
    shard_id: usize,
    /// Number of worker shards for multi-core scaling.
    num_shards: usize,
    /// The wire transport this daemon was started with (#559).
    transport_mode: crate::config::TransportMode,
    /// See [`PeerManager::take_proven_sender`].
    proven_sender: Option<[u8; 32]>,
    /// Number of dedicated parallel crypto worker threads.
    pub crypto_workers: usize,
    /// Newly established session epochs queued for cross-shard broadcast:
    /// see [`Self::share_epoch`].
    #[expect(
        clippy::vec_box,
        reason = "a boxed message leaves no copy behind when the queue moves it"
    )]
    new_epochs: Vec<Box<crate::sharding::SessionEpochMsg>>,
    /// Messages for every other shard.
    shard_msgs: Vec<crate::sharding::ShardMsg>,
    /// Time the system has spent suspended, as every epoch's key steps count
    /// it (see [`DataPlane::set_clock_offset`]); refreshed each tick from
    /// `suspend_clock`.
    clock_offset_ms: u64,
    /// Reads how long the system has spent suspended: [`yip_io::clock::suspended_ms`],
    /// or a stand-in in tests.
    pub(crate) suspend_clock: fn() -> u64,
    /// Pings in progress (`yipctl ping`, #558), answered from `tick`.
    pings: Vec<ping::PingRun>,
    /// Echo requests answered per peer in the current second: when the
    /// second started (`now_ms`) and how many.
    echo_budget: HashMap<[u8; 32], (u64, u32)>,
    /// Monotonic microseconds pings are timed with: [`ping::mono_us`], or a
    /// stand-in in tests.
    pub(crate) ping_clock: fn() -> u64,
    /// The host's interface addresses, read for each controller relay list
    /// when the listen address is a wildcard (#467); a seam for tests.
    pub(crate) local_ips: fn() -> Vec<std::net::IpAddr>,
    /// Peers whose controller-listed PQ key was ignored (their certificate
    /// carries none), each logged once.
    ctrl_pq_ignored: HashSet<[u8; 32]>,
    /// A controller peer's IPv4 routes after the directory's ownership
    /// check: on shard 0, what the workers were last given; on a worker,
    /// shard 0's set (with each forwarded delta, or `ShardMsg::CtrlRoutesV4`
    /// when owners change), the only one it uses.
    ctrl_v4_checked: HashMap<[u8; 32], Vec<(Ipv4Addr, u8)>>,
    /// How often the static route table was rebuilt
    /// ([`Self::refresh_allowed_ips`]); read by tests.
    pub(crate) route_rebuilds: u64,
    /// Shard 0, during one reload: peers the config took from the
    /// controller, told to the workers once the reload is queued.
    reload_taken_from_ctrl: Vec<[u8; 32]>,
    /// Shard 0: per worker (indexed like its send queues), the peer-table
    /// messages that worker's full queue refused, and everything queued for
    /// it since, in order ([`crate::sharding::share_with_shards`]).
    pub(crate) worker_backlog: Vec<std::collections::VecDeque<crate::sharding::ShardMsg>>,
    /// Shard 0: per worker (indexed like its send queues), the flag that
    /// stops it passing traffic while it is too far behind
    /// ([`crate::sharding::share_with_shards`]).
    pub(crate) worker_holds: Vec<Option<crate::sharding::TrafficHold>>,
    /// Worker shard: set by shard 0 while this shard is so far behind on
    /// peer-table messages that what it holds can no longer be trusted;
    /// it then passes no traffic until it has caught up.
    traffic_hold: Option<crate::sharding::TrafficHold>,
    /// Background UNIX domain control socket handle, if configured.
    control: Option<crate::control::ControlHandle>,
    /// Bit error rate tests, sent and received (#557; shard 0).
    bert: crate::bert::Bert,
    /// Device name for control socket reporting.
    device_name: String,
    /// Loop start time for uptime reporting.
    start_time: std::time::Instant,
    /// The port the data-plane socket is bound to (#467: after the
    /// `listen_port_auto` 8443 fallback or for port 0, not the configured
    /// one); status and the own-address check use it.
    listen_port: u16,
    /// The `listen=` port from the config, which `reload` may not change.
    configured_listen_port: u16,
    /// The IP the data-plane socket listens on (unspecified: every
    /// address, or not yet known); with `listen_port`, the address
    /// controller relay lists may not name (#455).
    listen_ip: std::net::IpAddr,
    /// Optional online Threshold CA coordinator address for automated 70% TTL certificate rotation.
    pub threshold_ca_server: Option<SocketAddr>,
    /// Monotonic timestamp in milliseconds of the last certificate renewal check.
    last_cert_check_ms: u64,
    /// Online certificate renewal, run off this thread (#422).
    cert_renewal: cert_renewal::CertRenewal,
    /// The `cert=` file a renewed certificate is saved to; `None` when the
    /// certificate was given inline.
    cert_path: Option<std::path::PathBuf>,
    /// The config this node runs, which a reload compares against to
    /// report what it cannot apply (#567); `None` until set at start.
    running_config: Option<Box<crate::config::Config>>,
    /// The `SIGHUP` flag this manager reloads on (shard 0 only, #567).
    reload_signal: Option<&'static std::sync::atomic::AtomicBool>,
    /// The command line's `--cert`, which `reload` applies again to the
    /// config it re-reads; `None` without the flag.
    cert_override: Option<std::path::PathBuf>,
    /// Dynamic Reed-Solomon FEC runtime configuration (#181).
    pub fec_config: crate::control::FecConfig,
    /// Live DAITA traffic defense counters and telemetry (#182).
    pub daita_stats: DaitaStats,
    /// Split-tunnel CIDR rules and their counters (#184); blocked traffic is dropped.
    pub split_tunnel: crate::control::SplitTunnelState,
    /// eBPF XDP hardware offload and zero-copy packet telemetry state (#186).
    pub xdp_state: crate::control::XdpState,
    /// Where `yipctl xdp set` goes when the shards' thread can change the
    /// XDP mode at runtime (#564; shard 0 with `driver=xdp` only).
    xdp_switch: Option<std::sync::mpsc::Sender<crate::xdp_switch::SwitchRequest>>,
    /// How many `yipctl xdp set` are with the switch now
    /// ([`crate::xdp_switch::forward`]).
    xdp_switch_queued: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    /// Shared lock-free metrics registry for daemon and telemetry reporting.
    metrics: std::sync::Arc<crate::metrics::MetricsRegistry>,
    /// Monotonic timestamp in milliseconds of the last cached metrics peer stats update.
    last_metrics_update_ms: u64,
    /// Path to the configuration file on disk from which the daemon was loaded.
    config_path: Option<std::path::PathBuf>,
    /// Configured TUN device MTU.
    mtu: u32,
    /// Whether unencrypted plaintext gossip is permitted (#207).
    pub allow_plaintext_gossip: bool,
    /// Background `yip-ctrl` resumable netmap sync client (#370).
    ctrl_sync: Option<crate::ctrl_client::CtrlSyncClient>,
    /// Cumulative IPv4 routes owned by `yip-ctrl` peers.
    ctrl_routes_v4: HashMap<[u8; 32], Vec<(Ipv4Addr, u8)>>,
    /// Cumulative IPv6 routes owned by `yip-ctrl` peers.
    ctrl_routes_v6: HashMap<[u8; 32], Vec<(Ipv6Addr, u8)>>,
    /// Peers the controller added; only these does it update or remove.
    ctrl_peers: HashSet<[u8; 32]>,
    /// The part of `ctrl_peers` the controller took over from mesh
    /// discovery (not added by it): when the controller drops one, only its
    /// controller state goes, and the peer and its session stay, with the
    /// PQ key it had before.
    ctrl_adopted: HashMap<[u8; 32], CtrlAdoption>,
    /// Peers the operator added through the control socket (`yipctl
    /// add-peer`): configured locally even without an endpoint, so the
    /// controller never takes them over.
    operator_peers: HashSet<[u8; 32]>,
    /// Static per-peer allowed IPs from config, kept apart from the controller's.
    static_allowed_v4: HashMap<[u8; 32], Vec<(Ipv4Addr, u8)>>,
    static_allowed_v6: HashMap<[u8; 32], Vec<(Ipv6Addr, u8)>>,
    /// Accept default routes from the controller (`control_allow_exit`).
    ctrl_allow_exit: bool,
    /// Background kernel-route thread (shard 0 only). `None` keeps every
    /// route out of the kernel.
    ctrl_route_sync: Option<crate::ctrl_routes::RouteSync>,
    /// Controller peers whose full tunnel vetting cut: the pieces that are
    /// left, and what was dropped. Half a full tunnel is of no use to anyone.
    ctrl_cut: HashMap<[u8; 32], Cut>,
    /// `exit_local=` and `require_exit=`.
    exit_local: Vec<crate::ctrl_routes::Route>,
    require_exit: bool,
    /// Relays whose address was handed to [`crate::known::confirm`].
    confirmed_relays: Vec<SocketAddr>,
    /// Route the whole mesh prefix, `fd00::/8`, into the tunnel.
    mesh_prefix_route: bool,
    ctrl_accept_v4: Vec<(Ipv4Addr, u8)>,
    ctrl_accept_v6: Vec<(Ipv6Addr, u8)>,
    /// What is wanted of the kernel. `ctrl_route_sync` has it once it runs:
    /// it starts with the full set.
    wanted_routes: crate::ctrl_routes::plan::Wanted,
    /// Names from verified controller-supplied peer certs.
    ctrl_cert_names: HashMap<[u8; 32], CtrlCertName>,
    /// Immutable snapshot of resolved mesh device names, swapped on mutations (#383).
    /// Zero shared locks with `dataplane.rs` / `sharding.rs`.
    name_table: std::sync::Arc<NameTable>,
    /// The [`Self::names_generation`] `name_table` was built from.
    names_seen: NamesGeneration,
    /// `last_tick_ms` when `name_table` was built.
    names_built_ms: u64,
    /// Names changed and `name_table` was not rebuilt yet.
    names_dirty: bool,
    /// Changes are coming in bulk: `rebuild_name_table` only marks
    /// `names_dirty` until the last one is in.
    names_hold: bool,
    /// `name_table` was rebuilt since [`Self::new_aliases_without_name`]
    /// last looked at the aliases.
    aliases_unchecked: bool,
    /// Peers whose alias gives no DNS name, with the alias, as last logged.
    aliases_without_name: HashMap<[u8; 32], String>,
    /// Local device name (CA-pinned cert name, configured `device_name`, or renamed value).
    local_device_name: Option<String>,
    /// Explicit local `network_name` override from config (takes precedence over controller `mesh_name`).
    local_network_name: Option<String>,
    /// Vetted controller-supplied `mesh_name` from `NetmapDelta.dns` (#375).
    ctrl_mesh_name: Option<String>,
    /// Vetted controller-supplied split-DNS rules from `NetmapDelta.dns` (#375).
    ctrl_split_dns: Vec<yip_dns::split::SplitDnsRule>,
    /// Domains whose nameservers the controller may choose
    /// (`control_accept_split_dns=`).
    ctrl_accept_split_dns: Vec<String>,
    /// The controller's domains last logged as refused.
    refused_split_dns: Vec<String>,
    /// `--accept-dns`, which a reload applies again.
    accept_dns: bool,
    /// In tests: stop on this instead of on a signal.
    #[cfg(test)]
    stop_flag: Option<&'static std::sync::atomic::AtomicBool>,
    /// Configured DNS suffix (default `"internal"`).
    dns_suffix: String,
    /// Optional unified DNS stub server handle (shard 0 / single-shard only).
    /// Swapped off the hot path; never touched by dataplane/sharding locks.
    dns_handle: Option<std::sync::Arc<crate::dns::DnsHandle>>,
    /// Locally configured split-DNS rules (merged with `ctrl_split_dns`).
    local_split_dns: Vec<yip_dns::split::SplitDnsRule>,
    /// Configured host OS DNS mode (`dns_mode=`).
    dns_mode: crate::config::DnsMode,
    /// Configured `dns_allow_cidrs=` for the DNS stub server.
    dns_allow_cidrs: Vec<crate::config::IpCidr>,
    /// Startup `dns_listen=` setting for `reload_config` restart-required checks.
    configured_dns_listen: Option<SocketAddr>,
    /// Startup `effective_dns_enabled()` for `reload_config` restart-required checks.
    configured_dns_enabled: bool,
    /// Whether we already emitted the exit-node + `dns_mode=none` warning.
    exit_dns_warned: bool,
    /// Count of successful local renames performed on this manager.
    rename_count: u64,
    /// Monotonic timestamp of the last static-mode (`membership.is_none()`) rename.
    last_static_rename_ms: Option<u64>,
    /// Background opt-in mDNS / DNS-SD reflector handle (single-shard or shard 0).
    mdns_handle: Option<std::sync::Arc<crate::mdns::MdnsHandle>>,
    /// Whether opt-in mDNS / DNS-SD mesh reflection (`mdns = on`) is enabled.
    mdns_enabled: bool,
    /// Per-peer token-bucket rate limiter for inbound `CTRL_SUBTAG_MDNS` frames.
    mdns_rate_limiter: crate::mdns::MdnsPeerRateLimiter,
    /// Bounded inbox of authenticated `(peer_node_id, kind, dns_wire)` frames
    /// queued for the mDNS reflector worker (zero shared datapath locks).
    mdns_inbox: VecDeque<(NodeId, crate::mdns::MdnsCtrlKind, Vec<u8>)>,
    /// Peers whose session was dropped, expired, or revoked since the last
    /// [`PeerManager::take_mdns_evicted_peers`] drain, so the reflector can
    /// immediately emit RFC 6762 `TTL = 0` goodbyes.
    mdns_evicted_peers: Vec<NodeId>,
}

/// What a controller-supplied certificate says about a peer's name.
#[derive(Debug, Clone)]
struct CtrlCertName {
    name: String,
    /// `Cert::name_seniority`.
    seniority: u64,
    ipv4: Option<Ipv4Addr>,
    not_before: u64,
    not_after: u64,
}

/// Tables larger than this are rebuilt at most once per
/// [`NAME_REBUILD_MIN_MS`]: a joining node takes in the whole directory a
/// few records at a time.
const NAME_REBUILD_INLINE_MAX: usize = 256;
const NAME_REBUILD_MIN_MS: u64 = 1_000;

/// What the name table was built from: the directory's names and mesh IPv4
/// owners (`Membership::name_generation`), and the IPv4 routes.
type NamesGeneration = (Option<(u64, u64)>, u64);

/// Longest controller-supplied peer name kept, in characters.
const MAX_CTRL_NAME_CHARS: usize = 64;

/// A controller's name for a peer, fit to print: without control characters
/// and the Unicode ones that reorder or hide text, trimmed, and at most
/// [`MAX_CTRL_NAME_CHARS`] long. `None` if nothing is left.
fn clean_ctrl_name(raw: &str) -> Option<String> {
    let kept: String = raw
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{ad}'
                        | '\u{61c}'
                        | '\u{180e}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}'
                        | '\u{feff}'
                        | '\u{fff9}'..='\u{fffb}'
                        | '\u{e0000}'..='\u{e007f}'
                )
        })
        .take(MAX_CTRL_NAME_CHARS)
        .collect();
    let kept = kept.trim();
    (!kept.is_empty()).then(|| kept.to_owned())
}

/// What a peer the controller took over had before, and what the
/// controller has set since: handing it back restores the former where the
/// latter is still in place.
#[derive(Debug, Clone, Default)]
struct CtrlAdoption {
    pq_public_key: Option<Vec<u8>>,
    /// `Some` once the controller set the PQ key (to `None`: cleared, as a
    /// certificate without one says).
    ctrl_pq_public_key: Option<Option<Vec<u8>>>,
}

/// Summary report returned after a dynamic configuration reload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadReport {
    pub path: std::path::PathBuf,
    pub added_peers: usize,
    pub removed_peers: usize,
    pub updated_peers: usize,
    pub preserved_peers: usize,
    /// Config keys whose change this reload left alone: they take effect
    /// only after a restart.
    pub restart_required: Vec<&'static str>,
    /// Peers and aliases in the file that could not be applied, with why.
    pub skipped: Vec<String>,
    /// What the new config asks for and does not get.
    pub warning: Option<String>,
}

/// See `PeerManager::ctrl_cut`.
type Cut = (
    std::collections::BTreeSet<crate::ctrl_routes::Route>,
    String,
);

impl ReloadReport {
    /// One line for the log and the control reply. It says "partly
    /// reloaded" when anything in the file was not applied, and names it.
    pub fn summary(&self) -> String {
        let complete =
            self.restart_required.is_empty() && self.skipped.is_empty() && self.warning.is_none();
        let mut summary = format!(
            "configuration {} from {}: {} peers added, {} peers removed, {} peers updated, {} sessions preserved",
            if complete { "reloaded" } else { "partly reloaded" },
            self.path.display(),
            self.added_peers,
            self.removed_peers,
            self.updated_peers,
            self.preserved_peers,
        );
        if !self.restart_required.is_empty() {
            summary.push_str(&format!(
                "; NOT applied (restart required): {}",
                self.restart_required.join(", ")
            ));
        }
        if !self.skipped.is_empty() {
            summary.push_str(&format!("; NOT applied: {}", self.skipped.join("; ")));
        }
        if let Some(w) = &self.warning {
            summary += &format!("\nwarning: {w}");
        }
        summary
    }

    /// The line a worker shard logs after following shard 0's reload.
    /// Shard 0 reports the keys a restart needs; a worker does not claim
    /// the reload was complete, and names only what it could not apply
    /// itself.
    pub fn follower_summary(&self) -> String {
        let mut summary = format!(
            "followed the reload from {} (shard 0 reports what needs a restart): {} peers added, {} peers removed, {} peers updated, {} sessions preserved",
            self.path.display(),
            self.added_peers,
            self.removed_peers,
            self.updated_peers,
            self.preserved_peers,
        );
        if !self.skipped.is_empty() {
            summary.push_str(&format!("; NOT applied: {}", self.skipped.join("; ")));
        }
        summary
    }
}

/// Dynamic DAITA traffic analysis defense runtime metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct DaitaStats {
    pub authentic_bytes_tx: u64,
    pub padding_bytes_tx: u64,
    pub decoy_packets_tx: u64,
    pub decoy_bytes_tx: u64,
}

/// #566: Inits per second a responder handles before it asks for cookies.
/// One Init costs two X25519 operations and an ML-KEM decapsulation (well
/// under a millisecond), so this caps that work at a small share of a core.
/// Overridden by `YIP_HANDSHAKE_COOKIE_THRESHOLD`.
pub(crate) const DEFAULT_COOKIE_THRESHOLD: u32 = 128;

/// #566: the most an obfuscated cookie reply is padded to on the wire,
/// unless a traffic-defense bucket that is still no larger than the Init
/// needs more. Below the smallest Init a responder answers (an ML-KEM-512
/// Flight 1 is 865 bytes before its payload and `mac1`), so a cookie never
/// amplifies.
pub(crate) const COOKIE_REPLY_MAX_WIRE: usize = 512;

/// #566: Inits counted in the current and the previous 1 s window. Fixed
/// size: it is the only thing an Init under load changes.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct HandshakeLoad {
    window: u64,
    current: u32,
    previous: u32,
}

impl HandshakeLoad {
    /// Count one Init at `now_ms`, then say whether either window is over
    /// `threshold` (`0`: always).
    pub(super) fn note(&mut self, now_ms: u64, threshold: u32) -> bool {
        self.roll(now_ms);
        self.current = self.current.saturating_add(1);
        self.over(threshold)
    }

    /// Whether either window is over `threshold` at `now_ms`, without
    /// counting anything.
    pub(super) fn loaded(&mut self, now_ms: u64, threshold: u32) -> bool {
        self.roll(now_ms);
        self.over(threshold)
    }

    fn over(&self, threshold: u32) -> bool {
        threshold == 0 || self.current > threshold || self.previous > threshold
    }

    fn roll(&mut self, now_ms: u64) {
        let w = now_ms / 1_000;
        if w != self.window {
            self.previous = if w == self.window + 1 {
                self.current
            } else {
                0
            };
            self.current = 0;
            self.window = w;
        }
    }
}

/// The line logged when the controller's split-DNS rules for the domains
/// `refused` are ignored; none when it is told about no domain.
fn refused_split_dns_notice(refused: &[String]) -> Option<String> {
    if refused.is_empty() {
        return None;
    }
    Some(format!(
        "yipd: ignoring the controller's split-DNS rules for {}: list the domains in \
         control_accept_split_dns to let it choose their nameservers",
        refused.join(", ")
    ))
}

/// MTU budget (bytes) used to size obfuscation padding: handshakes are padded
/// generously up to this ceiling (their true size is small and highly
/// distinctive otherwise); data/control/gossip get modest padding, room
/// permitting under this ceiling, since their bodies are already near the path
/// MTU. Only consulted on the obfuscation-enabled path.
const OBF_MTU_BUDGET: usize = 1420;

/// Size above which a handshake flight is split into `HandshakeFrag` packets,
/// and the most each of those may be: 1400 on raw UDP (`max_egress_len` is
/// `None`), the transport's limit when it set one
/// ([`PeerManager::set_max_egress_len`]). A free function of the field, so call
/// sites holding a mutable borrow of another field can use it.
pub(super) fn handshake_frag_len_for(max_egress_len: Option<usize>) -> usize {
    max_egress_len.map_or(1400, |len| len.min(1400))
}

/// The packets that carry handshake datagram `pkt` under the
/// [`handshake_frag_len_for`] limit `frag_len`: `pkt` whole if it fits,
/// else `HandshakeFrag` packets under a message id drawn from `rng`, which
/// is drawn from only then.
pub(super) fn handshake_packets(
    pkt: &[u8],
    frag_len: usize,
    rng: &mut yip_obf::XorShift64,
) -> Vec<Vec<u8>> {
    if pkt.len() > frag_len {
        yip_wire::fragment::chunk_handshake_datagram(pkt, frag_len, rng.next_u64() as u32)
    } else {
        vec![pkt.to_vec()]
    }
}
/// Maximum modest padding (bytes) added to a data/control/gossip envelope.
const OBF_DATA_PAD_MAX: usize = 64;
/// Minimum/maximum length (bytes) of a junk datagram's throwaway body, drawn
/// uniformly by [`PeerManager::build_junk`]. Content is irrelevant (masked by
/// `obfuscate`); the range just varies the on-wire size like real traffic.
const JUNK_MIN_LEN: usize = 64;
const JUNK_MAX_LEN: usize = 1024;
/// Minimum/maximum number of junk datagrams in a single decoy burst, drawn by
/// `begin_handshake` when obfuscation is on and the handshake is direct (not
/// relayed) (Task 3).
const JUNK_BURST_MIN: u64 = 3;
const JUNK_BURST_MAX: u64 = 12;
/// Default RaptorQ symbol size passed to every `DataPlane` (3c.1 Task 2) —
/// the pre-3c.1 hardcode, byte-identical for raw/obf mode. QUIC mode (3c.1
/// Tasks 4/5) overrides it via [`PeerManager::set_data_symbol_size`].
const DEFAULT_DATA_SYMBOL_SIZE: u16 = 1200;

impl Peer {
    /// Whether the peer has left `endpoint` for an address we do not know
    /// (see `confirmed_endpoint`).
    fn has_roamed(&self) -> bool {
        self.endpoint != self.confirmed_endpoint
    }
}

/// One peer's routes of both families.
type Cidrs<'a> = (&'a [(Ipv4Addr, u8)], &'a [(Ipv6Addr, u8)]);

impl PeerManager {
    /// Build a `PeerManager` from the local keypair and the configured peer
    /// list. Every peer starts `Idle`; no handshake is attempted until the
    /// first TUN packet (or an incoming `HandshakeInit`) needs it.
    pub fn new(
        local_priv: [u8; 32],
        local_pub: [u8; 32],
        peers_cfg: &[PeerConfig],
        mode: TunnelMode,
        rendezvous: Option<Box<dyn Rendezvous>>,
        membership: Option<Membership>,
        relay_only: bool,
    ) -> Self {
        let has_rendezvous = rendezvous.is_some();
        let mut peers = Vec::with_capacity(peers_cfg.len());
        let mut by_addr = FxHashMap::with_capacity_and_hasher(peers_cfg.len(), Default::default());
        let mut by_node = FxHashMap::with_capacity_and_hasher(peers_cfg.len(), Default::default());
        let mut endpoint_index: FxHashMap<SocketAddr, Vec<usize>> = FxHashMap::default();
        for (i, p) in peers_cfg.iter().enumerate() {
            let addr = node_addr(&p.public_key);
            by_addr.insert(addr, i);
            if let Some(ep) = p.endpoint {
                endpoint_index.entry(ep).or_default().push(i);
            }
            let node = node_id(&p.public_key);
            by_node.insert(node, i);
            // A peer with a configured endpoint starts in the Direct stage with
            // that endpoint seeded; a rendezvous-only peer starts in Punching
            // (if a server is configured) or Failed. See `PathState::new`.
            // `relay_only` (rendezvous=tls://, 3c.4) instead starts every peer
            // straight in Relaying — UDP is blocked there, so Direct/Punch would
            // just waste ~8 s failing.
            let mut path = if relay_only {
                PathState::relay_only(0)
            } else {
                PathState::new(p.endpoint.is_some(), has_rendezvous, 0)
            };
            if let Some(ep) = p.endpoint {
                path.on_direct_addr(ep);
            }
            let (peer_kem, explicit_kem) = match p.kem {
                Some(k) => (k, true),
                None => (yip_crypto::PqKemAlgorithm::MlKem768, false),
            };
            peers.push(Peer {
                pubkey: p.public_key,
                alias: p.alias.clone(),
                ctrl_name: None,
                addr,
                kem: peer_kem,
                explicit_kem,
                pq_public_key: p.pq_public_key.clone(),
                endpoint: p.endpoint,
                state: PeerSessionState::Idle,
                pending_tun: Vec::new(),
                cached_resp: None,
                cached_resp_init_eph: None,
                cached_resp_at_ms: None,
                cached_resp_src: None,
                last_accepted_init_ts: None,
                last_retarget_ts: None,
                retarget_to: None,
                last_cookie_issued_ms: None,
                glare_init_ts: None,
                last_seen_init_ts: None,
                admitted_cert_not_after: None,
                is_static: true,
                configured_endpoint: p.endpoint.is_some(),
                node,
                path,
                path_kind: None,
                relay: false,
                confirmed_endpoint: p.endpoint,
                roam: roam::RoamState::default(),
                last_lookup_ms: None,
                last_punch_to_ms: None,
                last_rekey_init_ms: None,
                gossip_tokens: GOSSIP_PEER_BURST,
                gossip_refill_ms: 0,
                relay_track: relay::RelayTrack::default(),
                next_path: None,
                session_obf_key: None,
                last_activity_ms: 0,
                next_idle_tick_ms: 0,
                last_cover_ms: 0,
                next_cover_interval_ms: None,
                tx_bytes: 0,
                rx_bytes: 0,
                tx_packets: 0,
                rx_packets: 0,
                transport: None,
                path_transport: None,
                rtt_us: None,
                rtt_path: (false, None),
                missing_pq_key_logged: false,
                handshake_fail_backoff_until_ms: None,
                handshake_fail_streak: 0,
                daita_engine: None,
            });
        }
        let initial_local_device_name = membership
            .as_ref()
            .and_then(|m| m.own_device_name().map(str::to_owned));
        let mut mgr = Self {
            local_priv,
            local_pub,
            local_pq_seed: None,
            mode,
            peers,
            by_tag: yip_transport::counter_map::CounterMap::default(),
            by_addr,
            local_ipv4: None,
            route_table_v4: routing::RouteTableV4::default(),
            route_table_v6: routing::RouteTableV6::default(),
            by_node,
            endpoint_index,
            idle_until_ms: vec![0; peers_cfg.len()],
            daita_ever: false,
            peer_stats_dirty: false,
            lookup_window_start_ms: 0,
            lookups_in_window: 0,
            server_retries_in_window: 0,
            lookup_cursor: 0,
            lookup_refused_at: None,
            #[cfg(test)]
            disable_test_pq_fallback: false,
            #[cfg(test)]
            missing_pq_key_log_count: 0,
            #[cfg(test)]
            handshake_start_fail_log_count: 0,
            #[cfg(test)]
            handshake_start_attempts: 0,
            rdv_server_addrs: rendezvous.iter().map(|r| r.server_addr()).collect(),
            nat: nat::NatState::default(),
            relay_rx_pending: None,
            relay_carrying: 0,
            relay_pass_ms: None,
            relay_forced_ms: None,
            relay_list_refused: None,
            relay_list_relay_only_logged: false,
            relay_list_no_ca_logged: false,
            ca_keys_configured: false,
            last_tick_ms: 0,
            punch_to_tokens: 16,
            punch_to_refill_ms: 0,
            has_membership: membership.is_some(),
            dial_candidates: HashMap::new(),
            reflexive: crate::reflexive::ReflexiveTracker::new(),
            reflexive_swept_ms: 0,
            learn_dial_ms: None,
            learn_address: true,
            obf_report_dropped_logged: false,
            dir_endpoints: HashMap::new(),
            relays: RelaySet::new(
                rendezvous
                    .map(|r| vec![(r.server_addr().to_string(), r)])
                    .unwrap_or_default(),
            ),
            membership,
            local_node_id: node_id(&local_pub),
            default_kem: yip_crypto::PqKemAlgorithm::MlKem768,
            handshake_reassembler: yip_wire::fragment::HandshakeReassembler::new(),
            reg_seq: now_wall_clock_ms(),
            egress: Vec::new(),
            tick_egress: Vec::new(),
            tick_owners: Vec::new(),
            egress_peer: None,
            opened: false,
            pending_control_egress: Vec::new(),
            obf_scratch: Vec::new(),
            tun_scratch: Vec::new(),
            tun_batch_scratch: Vec::new(),
            obf_key: None,
            carrier: None,
            roam_window_start_ms: 0,
            roam_keys_tried: 0,
            trials: trial::Trials::default(),
            junk_rng: yip_obf::XorShift64::from_getrandom(),
            traffic_defense: TrafficDefenseConfig::default(),
            scheduled_egress: VecDeque::new(),
            tun_egress_scratch: Vec::new(),
            copy_hint: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(u64::MAX)),
            data_symbol_size: DEFAULT_DATA_SYMBOL_SIZE,
            blackhole_check: true,
            data_symbol_pinned: false,
            max_egress_len: None,
            carriers: None,
            carriers_refusal: no_carriers::DEFAULT,
            ingress_carrier: crate::config::TransportMode::RawUdp,
            carrier_tun: Vec::new(),
            carried_tun: Vec::new(),
            carrier_pending: Vec::new(),
            carrier_timeout_hint_ms: None,
            carrier_wire: Vec::new(),
            raw_from_costume: 0,
            relay_only,
            rekey_interval_ms: std::env::var("YIP_REKEY_INTERVAL_MS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(crate::epoch::REKEY_INTERVAL_MS),
            last_cert_sweep_ms: 0,
            boot_floor_ts: crate::handshake::tai64n_sub_duration(
                crate::handshake::now_tai64n(),
                std::time::Duration::from_millis(BOOT_FLOOR_MARGIN_MS),
            ),
            cookie_jar: yip_crypto::cookie::CookieJar::new(),
            handshake_load: HandshakeLoad::default(),
            cookie_threshold: std::env::var("YIP_HANDSHAKE_COOKIE_THRESHOLD")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(DEFAULT_COOKIE_THRESHOLD),
            mac1_key: yip_crypto::cookie::Mac1Key::new(&local_pub),
            cookie_on_stale: match std::env::var("YIP_HANDSHAKE_COOKIE_ON_STALE").as_deref() {
                Ok("1" | "on" | "true") => Some(true),
                Ok("0" | "off" | "false") => Some(false),
                _ => None,
            },
            cookie_sources: cookie_limit::CookieSourceLimit::new(),
            init_repeats: cookie_limit::InitRepeatLimit::new(),
            over_budget: cookie_limit::OverBudgetLimit::new(),
            cookie_reply_cap: 0,
            short_inits: (0, None),
            bad_mac1_inits: (0, None),
            shard_id: 0,
            num_shards: 1,
            transport_mode: crate::config::TransportMode::RawUdp,
            proven_sender: None,
            crypto_workers: 0,
            new_epochs: Vec::new(),
            shard_msgs: Vec::new(),
            clock_offset_ms: 0,
            suspend_clock: yip_io::clock::suspended_ms,
            pings: Vec::new(),
            echo_budget: HashMap::new(),
            ping_clock: ping::mono_us,
            local_ips: crate::relay_set::interface_ips,
            ctrl_pq_ignored: HashSet::new(),
            reload_taken_from_ctrl: Vec::new(),
            ctrl_v4_checked: HashMap::new(),
            route_rebuilds: 0,
            worker_backlog: Vec::new(),
            worker_holds: Vec::new(),
            traffic_hold: None,
            control: None,
            device_name: "yip0".into(),
            start_time: std::time::Instant::now(),
            listen_port: 443,
            configured_listen_port: 443,
            listen_ip: std::net::Ipv4Addr::UNSPECIFIED.into(),
            threshold_ca_server: None,
            last_cert_check_ms: 0,
            cert_renewal: cert_renewal::CertRenewal::default(),
            cert_path: None,
            running_config: None,
            reload_signal: None,
            cert_override: None,
            fec_config: crate::control::FecConfig::default(),
            daita_stats: DaitaStats::default(),
            split_tunnel: crate::control::SplitTunnelState::default(),
            xdp_state: crate::control::XdpState::default(),
            xdp_switch: None,
            xdp_switch_queued: std::sync::Arc::default(),
            metrics: std::sync::Arc::new(crate::metrics::MetricsRegistry::new()),
            last_metrics_update_ms: 0,
            config_path: None,
            mtu: 1420,
            allow_plaintext_gossip: true,
            bert: crate::bert::Bert::default(),
            ctrl_sync: None,
            ctrl_routes_v4: HashMap::new(),
            ctrl_routes_v6: HashMap::new(),
            ctrl_peers: HashSet::new(),
            ctrl_adopted: HashMap::new(),
            operator_peers: HashSet::new(),
            static_allowed_v4: HashMap::new(),
            static_allowed_v6: HashMap::new(),
            ctrl_allow_exit: false,
            ctrl_route_sync: None,
            ctrl_cut: HashMap::new(),
            exit_local: Vec::new(),
            require_exit: false,
            confirmed_relays: Vec::new(),
            mesh_prefix_route: false,
            ctrl_accept_v4: Vec::new(),
            ctrl_accept_v6: Vec::new(),
            wanted_routes: Default::default(),
            ctrl_cert_names: HashMap::new(),
            names_seen: NamesGeneration::default(),
            names_built_ms: 0,
            names_dirty: false,
            names_hold: false,
            aliases_unchecked: false,
            aliases_without_name: HashMap::new(),
            name_table: std::sync::Arc::new(NameTable::default()),
            local_device_name: initial_local_device_name,
            local_network_name: None,
            ctrl_mesh_name: None,
            ctrl_split_dns: Vec::new(),
            ctrl_accept_split_dns: Vec::new(),
            refused_split_dns: Vec::new(),
            accept_dns: false,
            #[cfg(test)]
            stop_flag: None,
            dns_suffix: crate::config::DEFAULT_DNS_SUFFIX.to_string(),
            dns_handle: None,
            local_split_dns: Vec::new(),
            dns_mode: crate::config::DnsMode::None,
            dns_allow_cidrs: Vec::new(),
            configured_dns_listen: None,
            configured_dns_enabled: false,
            exit_dns_warned: false,
            rename_count: 0,
            last_static_rename_ms: None,
            mdns_handle: None,
            mdns_enabled: false,
            mdns_rate_limiter: crate::mdns::MdnsPeerRateLimiter::new(
                crate::config::DEFAULT_MDNS_RATE_LIMIT,
            ),
            mdns_inbox: VecDeque::new(),
            mdns_evicted_peers: Vec::new(),
        };

        // Roots are pre-vetted (CA-signed root set) and therefore always-admit,
        // exactly like configured peers: seed them into the peer table so an
        // incoming handshake from a root is admitted and `tick` can bootstrap
        // gossip against one. `admit_member` is idempotent (a root that is also
        // a configured peer, or our own key, is a no-op).
        let roots: Vec<([u8; 32], SocketAddr)> = mgr
            .membership
            .as_ref()
            .map(|m| m.roots().to_vec())
            .unwrap_or_default();
        for (pubkey, addr) in roots {
            mgr.admit_member(pubkey, vec![addr], 0);
        }
        mgr.reconcile_v4_owners();
        mgr.rebuild_name_table();
        mgr
    }

    /// Replace the static per-peer IPv4 `allowed_ips` table (from `Config::peer_allowed_ips`).
    pub fn set_peer_allowed_ips(&mut self, map: HashMap<[u8; 32], Vec<(Ipv4Addr, u8)>>) {
        self.static_allowed_v4 = map;
        self.refresh_allowed_ips();
    }

    /// Replace the static per-peer IPv6 `allowed_ips` table (from `Config::peer_allowed_ips_v6`).
    pub fn set_peer_allowed_ips_v6(&mut self, map: HashMap<[u8; 32], Vec<(Ipv6Addr, u8)>>) {
        self.static_allowed_v6 = map;
        self.refresh_allowed_ips();
    }

    /// Rebuilds the route tables' explicit entries: static config first, then
    /// the controller's routes for its own peers.
    fn refresh_allowed_ips(&mut self) {
        self.route_rebuilds += 1;
        let mut v4 = self.static_allowed_v4.clone();
        let mut withheld = HashSet::new();
        for pk in self.ctrl_routes_v4.keys() {
            if self.static_allowed_v4.contains_key(pk) {
                continue;
            }
            let usable = self.ctrl_v4_usable(pk);
            // Listed routes are never empty: none left means some were
            // withheld (a check that leaves some leaves routing in use).
            if usable.is_empty() {
                withheld.insert(*pk);
            }
            v4.insert(*pk, usable);
        }
        self.route_table_v4.set_ctrl_withheld(withheld);
        self.route_table_v4.set_ctrl_static(
            self.ctrl_routes_v4
                .keys()
                .filter(|pk| !self.static_allowed_v4.contains_key(*pk))
                .copied()
                .collect(),
        );
        let mut v6 = self.static_allowed_v6.clone();
        for (pk, routes) in &self.ctrl_routes_v6 {
            v6.entry(*pk).or_insert_with(|| routes.clone());
        }
        self.route_table_v4.set_static_routes(v4);
        self.route_table_v6.set_static_routes(v6);
        self.refresh_ctrl_yield();
    }

    /// Set the local mesh IPv4 address/prefix for `yipctl status` reporting.
    pub fn set_local_ipv4(&mut self, addr: Option<(Ipv4Addr, u8)>) {
        self.local_ipv4 = addr;
        self.rebuild_name_table();
    }

    /// Return the configured local mesh IPv4 address/prefix, if any.
    pub fn local_ipv4(&self) -> Option<(Ipv4Addr, u8)> {
        self.local_ipv4
    }

    /// Active IPv4 CIDRs currently routed to `pubkey` (static `allowed_ips` if set,
    /// otherwise cert-advertised `node_ipv4` / `advertised_routes_v4`).
    pub fn peer_routes_v4(&self, pubkey: &[u8; 32]) -> Vec<(Ipv4Addr, u8)> {
        self.route_table_v4.routes_for(pubkey)
    }

    /// Active static IPv6 CIDRs currently routed to `pubkey`.
    pub fn peer_routes_v6(&self, pubkey: &[u8; 32]) -> Vec<(Ipv6Addr, u8)> {
        self.route_table_v6.routes_for(pubkey)
    }

    /// All active winning IPv4 routes `(addr, prefix, pubkey, is_static)`.
    pub fn all_routes_v4(&self) -> Vec<(Ipv4Addr, u8, [u8; 32], bool)> {
        self.route_table_v4.all_routes()
    }

    /// Runtime admission of a discovered member: push a fresh `Idle` [`Peer`]
    /// (endpoint = first of `endpoints`; a `PathState` seeded from every
    /// endpoint) and register it in `by_addr`/`by_node`. Idempotent — a no-op
    /// if `pubkey` is already a peer (or is our own key). This is the peer-table
    /// mutation the 2a/2b `PeerManager` lacked; the just-admitted peer is now
    /// routable, so the existing lazy-handshake / path-escalation path brings it
    /// up. Membership only ever supplies a *candidate*: the Noise handshake
    /// still gates the session (anti-hijack).
    fn admit_member(&mut self, pubkey: [u8; 32], mut endpoints: Vec<SocketAddr>, now_ms: u64) {
        if pubkey == self.local_pub || self.index_of_pubkey(&pubkey).is_some() {
            return;
        }
        endpoints.retain(|ep| {
            !ep.ip().is_unspecified() && ep.port() != 0 && self.raw_endpoint_available(*ep)
        });
        crate::membership::dial_order(&mut endpoints);
        if endpoints.len() > 1 {
            self.dial_candidates.insert(pubkey, endpoints.clone());
        }
        if !endpoints.is_empty() {
            self.dir_endpoints.insert(pubkey, endpoints.clone());
        }
        let idx = self.peers.len();
        let addr = node_addr(&pubkey);
        let node = node_id(&pubkey);
        let mut path = if self.relay_only {
            PathState::relay_only(now_ms)
        } else {
            PathState::new(!endpoints.is_empty(), !self.relays.is_empty(), now_ms)
        };
        for ep in &endpoints {
            path.on_direct_addr(*ep);
        }
        self.by_addr.insert(addr, idx);
        self.by_node.insert(node, idx);
        self.peers.push(Peer {
            pubkey,
            alias: None,
            ctrl_name: None,
            addr,
            kem: self.default_kem,
            explicit_kem: false,
            pq_public_key: None,
            endpoint: None,
            state: PeerSessionState::Idle,
            pending_tun: Vec::new(),
            cached_resp: None,
            cached_resp_init_eph: None,
            cached_resp_at_ms: None,
            cached_resp_src: None,
            last_accepted_init_ts: None,
            last_retarget_ts: None,
            retarget_to: None,
            last_cookie_issued_ms: None,
            glare_init_ts: None,
            last_seen_init_ts: None,
            admitted_cert_not_after: None,
            is_static: false,
            configured_endpoint: false,
            node,
            path,
            path_kind: None,
            relay: false,
            confirmed_endpoint: None,
            roam: roam::RoamState::default(),
            last_lookup_ms: None,
            last_punch_to_ms: None,
            last_rekey_init_ms: None,
            gossip_tokens: GOSSIP_PEER_BURST,
            gossip_refill_ms: 0,
            relay_track: relay::RelayTrack::default(),
            next_path: None,
            session_obf_key: None,
            last_activity_ms: 0,
            next_idle_tick_ms: 0,
            last_cover_ms: 0,
            next_cover_interval_ms: None,
            tx_bytes: 0,
            rx_bytes: 0,
            tx_packets: 0,
            rx_packets: 0,
            transport: None,
            path_transport: None,
            rtt_us: None,
            rtt_path: (false, None),
            missing_pq_key_logged: false,
            handshake_fail_backoff_until_ms: None,
            handshake_fail_streak: 0,
            daita_engine: None,
        });
        self.idle_until_ms.push(0);
        self.set_endpoint(idx, endpoints.first().copied());
        self.names_changed();
    }

    /// Enable (or disable) anti-DPI obfuscation for this manager from the
    /// network-wide `obf_psk`. Called once by `tunnel.rs` right after
    /// construction, before the event loop begins, so every subsequently
    /// established peer derives its `session_obf_key` and every datagram is
    /// wrapped/unwrapped. `None` leaves obfuscation disabled — the `Dispatch`
    /// methods then run the 2a/2b/2c plaintext path byte-identically.
    ///
    /// This is a post-construction setter rather than a `new` parameter
    /// deliberately: it keeps the ~25 existing multi-arg `PeerManager::new`
    /// call sites (and their behaviour) untouched, minimizing regression
    /// surface for the obf-off gate. Functionally equivalent to a constructor
    /// argument since no handshake can complete before the loop starts.
    pub fn set_obf_psk(&mut self, obf_psk: Option<[u8; 32]>) {
        self.obf_key = obf_psk.map(|p| yip_obf::derive_key(&p));
    }

    /// Record the relay server addresses (used on worker shards, which hold
    /// no relay clients). An empty or unchanged list leaves them as they are.
    pub fn set_rdv_server_addrs(&mut self, addrs: Vec<SocketAddr>) {
        // Shard 0 re-sends its list every registration refresh: an unchanged
        // one changes nothing.
        if !addrs.is_empty() && addrs != self.rdv_server_addrs {
            self.rdv_server_addrs = addrs;
            self.rdv_server_addrs.truncate(crate::relay_set::MAX_RELAYS);
        }
    }

    /// Name the primary relay by its config value (as the secondary is
    /// named), instead of the address [`PeerManager::new`] names it by.
    pub fn set_primary_relay_id(&mut self, id: String) {
        self.relays.set_id(0, id);
    }

    /// Add a relay (the `rendezvous_secondary`, #386) after the one passed to
    /// [`PeerManager::new`]. Called before the event loop starts.
    pub fn add_relay(&mut self, id: String, rdv: Box<dyn Rendezvous>) {
        self.relays.push(id, rdv);
        self.rdv_server_addrs = self.relays.addrs();
    }

    /// Swap in a new relay list (#386, for the controller's lists). Relays
    /// whose address is unchanged keep their timers and liveness
    /// ([`RelaySet::replace`]), under their new ids; a slot index can shift,
    /// so each peer's per-slot relay state (found bits, their ages, the
    /// relay it was last heard through) is remapped by relay address, and
    /// state for a relay that left (or moved) is dropped. The carrying mask is not
    /// remapped: the relay peer pass recomputes it on the next tick, and
    /// shard 0 announces any changed relay pick to worker shards then.
    pub fn replace_relays(&mut self, next: Vec<(String, Box<dyn Rendezvous>)>) {
        let old = self.relays.addrs();
        let new_keys: Vec<SocketAddr> = next
            .iter()
            .take(crate::relay_set::MAX_RELAYS)
            .map(|(_, r)| r.server_addr())
            .collect();
        let moved: Vec<Option<usize>> = old
            .iter()
            .map(|k| new_keys.iter().position(|n| n == k))
            .collect();
        self.relays.replace(next);
        self.rdv_server_addrs = self.relays.addrs();
        // Slot indices may have shifted: rerun the relay peer pass at once.
        self.relay_pass_ms = None;
        let announce = self.num_shards > 1 && self.shard_id == 0;
        if announce {
            // Worker shards learn the new addresses (so a new relay's
            // datagrams still reach shard 0 and relayed egress may go to it)
            // before any `RelayVia` naming one: same channel, in order.
            self.shard_msgs.push(crate::sharding::ShardMsg::RelayAddrs(
                self.rdv_server_addrs.clone(),
            ));
        }
        for p in &mut self.peers {
            p.relay_track.remap(&moved);
            if announce {
                // Re-announce every relayed peer's relay on the next tick.
                p.relay_track.via = None;
            }
        }
    }

    /// Take the controller's relay list (#386). The list must pass
    /// [`crate::relay_set::check_relay_list`] (one or two distinct unicast
    /// UDP `ip:port` entries; the sync thread has resolved any `host:port`
    /// and already dropped lists that fail it); otherwise the current relays
    /// stay and the list is warned about once. A relay-only node
    /// (`rendezvous=tls://` or `reality://`) and a node without CA keys
    /// (controllers assign relays only in CA meshes) ignore controller lists,
    /// logged once. Relays are named by the controller's relay ids (#455);
    /// an entry at the address of a current relay keeps that relay's state.
    /// When the node had no relay, peers not yet
    /// connecting (idle, or with a failed path search) start over, so they
    /// punch and relay instead of staying failed.
    pub fn set_relay_list(&mut self, list: &[yip_proto::ctrl::RelayEndpoint], now_ms: u64) {
        if self.shard_id != 0 {
            return;
        }
        if self.relay_only {
            if !self.relay_list_relay_only_logged {
                self.relay_list_relay_only_logged = true;
                eprintln!(
                    "yipd: this node relays over TLS/REALITY; ignoring the controller's relay list"
                );
            }
            return;
        }
        if !self.ca_keys_configured {
            if !self.relay_list_no_ca_logged {
                self.relay_list_no_ca_logged = true;
                eprintln!("yipd: this node has no CA keys (ca_public); ignoring the controller's relay list");
            }
            return;
        }
        let own = SocketAddr::new(self.listen_ip, self.listen_port);
        // Read now, not cached: addresses come and go (DHCP, roaming). This
        // runs getifaddrs on the event loop, but only once per relay list
        // (seldom), and only on a wildcard bind (#467).
        let local_ips = crate::relay_set::own_ips(Some(own), self.local_ips);
        let next = match crate::relay_set::check_relay_list(list, Some(own), &local_ips) {
            Ok(next) => next,
            Err(why) => {
                if self.relay_list_refused.as_deref() != Some(list) {
                    eprintln!("yipd: refusing the controller's relay list: {why}; keeping the current relays");
                    self.relay_list_refused = Some(list.to_vec());
                }
                return;
            }
        };
        if let Some((_, addr)) = next
            .iter()
            .find(|(_, addr)| !self.raw_endpoint_available(*addr))
        {
            if self.relay_list_refused.as_deref() != Some(list) {
                eprintln!("yipd: controller relay {addr} conflicts with a carrier endpoint, keeping the current relays");
                self.relay_list_refused = Some(list.to_vec());
            }
            return;
        }
        self.relay_list_refused = None;
        let current: Vec<(String, SocketAddr)> = self
            .relays
            .status(now_ms)
            .into_iter()
            .map(|s| (s.id, s.addr))
            .collect();
        if current == next {
            return;
        }
        let had_relays = !self.relays.is_empty();
        self.replace_relays(
            next.into_iter()
                .map(|(id, addr)| {
                    let rdv: Box<dyn Rendezvous> =
                        Box::new(crate::rendezvous::ConfiguredServerRendezvous::new(addr));
                    (id, rdv)
                })
                .collect(),
        );
        if !had_relays {
            for p in &mut self.peers {
                let restart = match p.state {
                    PeerSessionState::Idle => true,
                    PeerSessionState::Established(_) => false,
                    _ => p.path.stage() == crate::path::PathStage::Failed,
                };
                if !restart {
                    continue;
                }
                let direct_only = p.path.is_direct_only();
                p.path = PathState::new(p.endpoint.is_some(), true, now_ms);
                p.path.set_direct_only(direct_only, now_ms);
                if let Some(ep) = p.endpoint {
                    p.path.on_direct_addr(ep);
                }
            }
        }
    }

    /// Each relay's state for the control socket's status, as of the latest
    /// tick.
    pub fn relay_status(&self) -> Vec<crate::relay_set::RelayStatus> {
        self.relays.status(self.last_tick_ms)
    }

    /// Worker shards: relayed egress for the peer `peer_pk` goes to the relay
    /// at `addr` (shard 0's `ShardMsg::RelayVia`).
    pub fn set_relay_via(&mut self, peer_pk: [u8; 32], addr: SocketAddr) {
        if let Some(idx) = self.index_of_pubkey(&peer_pk) {
            self.peers[idx].relay_track.via = Some(addr);
        }
    }

    /// Shard 0: a worker queue dropped the `ShardMsg::RelayVia` for
    /// `peer_pk`, so forget the announcement and rerun the relay peer pass
    /// on the next tick, which makes it again.
    pub fn relay_via_lost(&mut self, peer_pk: &[u8; 32]) {
        if let Some(idx) = self.index_of_pubkey(peer_pk) {
            self.peers[idx].relay_track.via = None;
            self.rerun_relay_pass();
        }
    }

    /// Run the relay peer pass on the next tick rather than up to
    /// [`RELAY_PEER_PASS_MS`] later: a peer's relay, or whether it has a
    /// session to announce, changed, and worker shards should hear at once.
    pub(super) fn rerun_relay_pass(&mut self) {
        self.relay_pass_ms = None;
    }

    /// Record whether the config pins CA keys (`ca_public`), on every shard:
    /// only then are controller relay lists taken (#386).
    pub fn set_ca_keys_configured(&mut self, configured: bool) {
        self.ca_keys_configured = configured;
    }

    /// Whether the config pins CA keys (see [`Self::set_ca_keys_configured`]).
    pub fn ca_keys_configured(&self) -> bool {
        self.ca_keys_configured
    }

    /// Record whether mesh membership/discovery is enabled (even on worker shards
    /// where `membership` itself is `None`).
    pub fn set_has_membership(&mut self, has: bool) {
        self.has_membership = has;
    }

    /// Whether an inbound UDP datagram received on a worker shard (`shard_id != 0`)
    /// must be forwarded to shard 0 (handshakes, gossip, encrypted control,
    /// or rendezvous server traffic — including when `obf_psk` is active).
    pub fn is_shard0_control_datagram(&self, src: SocketAddr, dg: &[u8]) -> bool {
        // Bound the roaming header-peek scan so unauthenticated UDP floods on
        // large multi-peer meshes cannot trigger unbounded O(N_peers) work.
        const MAX_ROAM_PEEK_KEYS: u32 = 64;

        if self.rdv_server_addrs.contains(&src) || self.is_nat_probe_answer(src, dg) {
            return true;
        }
        if self.obf_key.is_none() {
            return crate::sharding::is_peer_control(dg);
        }
        // The receive path's own reading, so a worker never keeps a datagram
        // it would then unmask to a handshake (#472).
        match self.read_envelope(src, dg, &mut { MAX_ROAM_PEEK_KEYS }) {
            obf::Reading::Session { ptype, .. } | obf::Reading::Network { ptype, .. } => {
                crate::sharding::is_peer_control(&[ptype])
            }
            obf::Reading::NoMatch | obf::Reading::OverBudget => false,
        }
    }

    /// Single-pass sharded UDP ingress (#481): on worker shards (`shard_id != 0`),
    /// reads an obfuscated envelope **once** and either signals forwarding to
    /// shard 0 (control/handshake/rendezvous) or passes the same `Reading`
    /// directly into the local receive path so forwarding and receiving can
    /// never disagree and never run `read_envelope` twice.
    pub fn on_udp_for_shard(
        &mut self,
        shard_id: usize,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
    ) -> ShardUdpOutcome<'_> {
        if shard_id == 0 {
            return ShardUdpOutcome::Local(self.on_udp(src, dg, now_ms));
        }
        if self.rdv_server_addrs.contains(&src) || self.is_nat_probe_answer(src, dg) {
            return ShardUdpOutcome::ForwardToShard0;
        }
        if self.traffic_held() {
            self.metrics.record_drop(1);
            return ShardUdpOutcome::Local(DispatchOut::None);
        }
        if self.obf_key.is_none() {
            if crate::sharding::is_peer_control(dg) {
                return ShardUdpOutcome::ForwardToShard0;
            }
            return ShardUdpOutcome::Local(self.on_udp(src, dg, now_ms));
        }
        let reading = self.read_envelope_budgeted(src, dg, now_ms);
        if matches!(
            reading,
            obf::Reading::Session { ptype, .. } | obf::Reading::Network { ptype, .. }
                if crate::sharding::is_peer_control(&[ptype])
        ) {
            return ShardUdpOutcome::ForwardToShard0;
        }
        let Some(plain) = self.finish_deobf_reading(reading, dg) else {
            self.metrics.record_drop(1);
            return ShardUdpOutcome::Local(DispatchOut::None);
        };
        let (tun, tun_batch, udp) = own_dispatch(self.on_udp_dispatch(src, &plain, now_ms));
        ShardUdpOutcome::Local(self.finish_wrapped(tun, tun_batch, udp, now_ms))
    }

    /// Set the idle cover-traffic interval (3b Task 4), `None` for none:
    /// the traffic defence's `cover_interval_ms`, which the config's legacy
    /// `cover_traffic_ms` sets too. Only takes effect when obfuscation is
    /// also enabled (`obf_key.is_some()`) — see `tick_dispatch`.
    pub fn set_cover_traffic_ms(&mut self, cover_traffic_ms: Option<u64>) {
        // One cover setting, so a later `daita set` can turn it off (#559).
        self.traffic_defense.cover_interval_ms = cover_traffic_ms;
    }

    /// Whether to learn this node's public address from what its peers
    /// report in their handshake responses (`learn_address=`, #527; on by
    /// default). Off: reports are not counted and no root is dialled to
    /// collect one. Peers still receive our reports of their address.
    /// Turned off (a reload), the reports held are dropped and a learned
    /// address already published is withdrawn: the record is re-signed
    /// without it.
    pub fn set_learn_address(&mut self, learn: bool) {
        self.learn_address = learn;
        if learn {
            return;
        }
        self.reflexive = crate::reflexive::ReflexiveTracker::new();
        if let Some(m) = self.membership.as_mut() {
            if m.set_learned_endpoints(&[]).is_some() {
                eprintln!("yipd: learn_address=false: unpublished the learned public address");
            }
        }
    }

    /// Set the independent 64-byte ML-KEM static seed (`local_pq_seed=`).
    pub fn set_local_pq_seed(&mut self, seed: Option<&[u8; 64]>) {
        self.local_pq_seed = seed.map(|s| zeroize::Zeroizing::new(*s));
    }

    /// The post-quantum KEM used for peers without their own `kem`.
    pub fn default_kem(&self) -> yip_crypto::PqKemAlgorithm {
        self.default_kem
    }

    /// Set default post-quantum KEM algorithm for this manager and update any non-overridden peers.
    pub fn set_kem(&mut self, kem: yip_crypto::PqKemAlgorithm) {
        self.default_kem = kem;
        for p in &mut self.peers {
            if !p.explicit_kem {
                p.kem = kem;
            }
        }
    }

    /// Store traffic defense (DAITA packet length quantization and decoy
    /// bursts) configuration, and hand it to the other shards (#559).
    pub fn set_traffic_defense(&mut self, cfg: TrafficDefenseConfig) {
        self.apply_traffic_defense(cfg.clone());
        self.queue_shard_config(crate::sharding::ShardMsg::TrafficDefense(Box::new(cfg)));
    }

    /// [`Self::set_traffic_defense`] on this shard only: what a worker does
    /// with shard 0's [`crate::sharding::ShardMsg::TrafficDefense`].
    pub(crate) fn apply_traffic_defense(&mut self, cfg: TrafficDefenseConfig) {
        let profile = cfg.daita_profile.clone();
        self.daita_ever |= profile != yip_obf::DaitaProfile::Off;
        self.traffic_defense = cfg;
        let now = std::time::Instant::now();
        let run_engines = self.runs_daita_engines();
        for peer in &mut self.peers {
            if matches!(peer.state, PeerSessionState::Established(_)) {
                if profile == yip_obf::DaitaProfile::Off || !run_engines {
                    peer.daita_engine = None;
                } else {
                    peer.daita_engine = yip_obf::DaitaEngine::new(profile.clone(), now).ok();
                }
            }
        }
    }

    /// Whether this shard runs per-peer DAITA engines: only with `obf_psk`,
    /// since without it their padding would leave unobfuscated, a plain
    /// `JUNK_TYPE` byte and random bytes on the wire (#559); and only on
    /// shard 0, which installs sessions with one (worker shards never did).
    fn runs_daita_engines(&self) -> bool {
        self.obf_key.is_some() && self.shard_id == 0
    }

    /// Whether `cfg` may run on this daemon, by the checks a config file
    /// gets (#559): an enabled defence needs `obf_psk` and the raw-UDP
    /// transport this daemon was started with.
    pub fn check_traffic_defense(&self, cfg: &TrafficDefenseConfig) -> Result<(), String> {
        crate::config::validate_traffic_defense(
            cfg,
            cfg.is_enabled(),
            self.transport_mode,
            self.obf_key.is_some(),
        )
    }

    /// `base` with `over` applied, by the config file's rule
    /// ([`crate::config::resolve_traffic_defense`]), against this daemon's
    /// `obf_psk` and transport (`yipctl daita set`, #559).
    pub fn resolve_traffic_defense(
        &self,
        base: TrafficDefenseConfig,
        asked: bool,
        over: crate::config::DefenseOverrides,
    ) -> Result<TrafficDefenseConfig, String> {
        crate::config::resolve_traffic_defense(
            base,
            asked,
            over,
            self.transport_mode,
            self.obf_key.is_some(),
        )
    }

    /// On a sharded node with a DAITA defence on, what does not run on
    /// every shard (#559): per-peer DAITA engines and cover traffic run on
    /// shard 0 only, which carries about one in `shards` of each peer's
    /// packets. Size-bucket padding and jitter apply on every shard.
    pub fn daita_shard_note(&self) -> Option<String> {
        let td = &self.traffic_defense;
        let partial =
            td.daita_profile != yip_obf::DaitaProfile::Off || td.cover_interval_ms.is_some();
        (self.num_shards > 1 && self.obf_key.is_some() && partial).then(|| {
            format!(
                "partly active on this {}-shard node: DAITA engines and cover traffic run on \
                 shard 0 only, about 1 in {} of each peer's packets; size buckets and jitter \
                 apply on every shard",
                self.num_shards, self.num_shards
            )
        })
    }

    /// The wire transport this daemon was started with (`transport=`).
    pub fn set_transport_mode(&mut self, mode: crate::config::TransportMode) {
        self.transport_mode = mode;
        if self.carriers.is_none() {
            self.ingress_carrier = mode;
        }
    }

    /// Queue `msg`, a setting shard 0 changed, for every worker shard
    /// (#559). Only shard 0 of a sharded node broadcasts: workers apply it
    /// without queueing it again.
    fn queue_shard_config(&mut self, msg: crate::sharding::ShardMsg) {
        if self.num_shards > 1 && self.shard_id == 0 {
            self.shard_msgs.push(msg);
        }
    }

    /// This shard's FEC, DAITA and split-tunnel counters, for the status
    /// commands to merge across shards (#559).
    pub(crate) fn status_counters(&self) -> crate::metrics::ShardStatus {
        let mut st = crate::metrics::ShardStatus {
            fec_adaptive: self.local_fec_adaptive_status(),
            daita: self.daita_stats,
            split: self.split_tunnel.telemetry,
            ..Default::default()
        };
        for peer in &self.peers {
            if let PeerSessionState::Established(ref epochs) = peer.state {
                st.fec_symbols_tx += epochs.total_symbols_tx();
                st.fec_recovered += epochs.fec_recovered_count();
                st.fec_lost += epochs.fec_unrecoverable_count();
            }
        }
        st
    }

    /// [`Self::status_counters`] merged with every other shard's latest.
    fn merged_status_counters(&self) -> crate::metrics::ShardStatus {
        self.metrics
            .merged_shard_status(self.shard_id, self.status_counters())
    }

    /// Configure the DAITA profile for a specific peer.
    pub fn set_peer_daita_profile(&mut self, peer_idx: usize, profile: yip_obf::DaitaProfile) {
        self.daita_ever |= profile != yip_obf::DaitaProfile::Off;
        if let Some(peer) = self.peers.get_mut(peer_idx) {
            if profile == yip_obf::DaitaProfile::Off {
                peer.daita_engine = None;
            } else {
                peer.daita_engine =
                    yip_obf::DaitaEngine::new(profile, std::time::Instant::now()).ok();
            }
        }
    }

    /// Access a peer's DAITA engine, if present.
    pub fn peer_daita_engine(&self, peer_idx: usize) -> Option<&yip_obf::DaitaEngine> {
        self.peers
            .get(peer_idx)
            .and_then(|p| p.daita_engine.as_ref())
    }

    /// Access a peer's DAITA engine mutably, if present.
    pub fn peer_daita_engine_mut(&mut self, peer_idx: usize) -> Option<&mut yip_obf::DaitaEngine> {
        self.peers
            .get_mut(peer_idx)
            .and_then(|p| p.daita_engine.as_mut())
    }

    /// Return the active traffic defense configuration, telemetry counters
    /// (summed over shards, #559), and padding overhead ratio.
    pub fn daita_status(&self) -> (TrafficDefenseConfig, DaitaStats, f32) {
        let stats = self.merged_status_counters().daita;
        let total = stats.authentic_bytes_tx + stats.padding_bytes_tx;
        let ratio = if total > 0 {
            (stats.padding_bytes_tx as f32 / total as f32) * 100.0
        } else {
            0.0
        };
        (self.traffic_defense.clone(), stats, ratio)
    }

    /// The path `p` is on, as `routes`, `topology` and `trace` show it:
    /// only an established session has one (#558).
    fn path_of(p: &Peer) -> PeerPath {
        if !matches!(p.state, PeerSessionState::Established(_)) {
            PeerPath::NoPath
        } else if p.relay {
            PeerPath::Relayed
        } else if p.endpoint.is_some() {
            PeerPath::Direct
        } else {
            PeerPath::NoPath
        }
    }

    /// The path peer `idx` is on now, as a round trip is keyed by: relayed
    /// and through which relay, or direct to which endpoint. See
    /// [`Self::measured_rtt_us`].
    pub(super) fn rtt_path_key(&self, idx: usize) -> (bool, Option<SocketAddr>) {
        let p = &self.peers[idx];
        if p.relay {
            (true, self.relay_addr(idx))
        } else {
            (false, p.endpoint)
        }
    }

    /// Record (or, with `None`, forget) the round trip to peer `idx`, as
    /// measured on its current path.
    pub(super) fn record_rtt(&mut self, idx: usize, rtt_us: Option<u64>) {
        let key = self.rtt_path_key(idx);
        let p = &mut self.peers[idx];
        p.rtt_us = rtt_us;
        p.rtt_path = key;
        self.peer_stats_dirty = true;
    }

    /// The last round trip measured to peer `idx`, in microseconds, if it
    /// still holds: the session that measured it is up and the peer is on
    /// the same path as then (the same relay, or the same endpoint). A
    /// drop, a switch between direct and relayed, a relay failover or a
    /// roam voids it (#558).
    fn measured_rtt_us(&self, idx: usize) -> Option<u64> {
        let p = &self.peers[idx];
        if !matches!(p.state, PeerSessionState::Established(_))
            || p.rtt_path != self.rtt_path_key(idx)
        {
            return None;
        }
        p.rtt_us
    }

    /// Forget each RTT that no longer holds (see [`Self::measured_rtt_us`]),
    /// so a peer that moves away from a path and back does not show the
    /// old figure again.
    fn forget_stale_rtts(&mut self) {
        for idx in 0..self.peers.len() {
            if self.peers[idx].rtt_us.is_some() && self.measured_rtt_us(idx).is_none() {
                self.peers[idx].rtt_us = None;
            }
        }
    }

    /// [`Self::measured_rtt_us`] in milliseconds.
    fn measured_rtt_ms(&self, idx: usize) -> Option<f64> {
        self.measured_rtt_us(idx).map(|us| us as f64 / 1000.0)
    }

    /// The relay peer `idx`'s traffic goes through, if known.
    pub(super) fn relay_addr(&self, idx: usize) -> Option<SocketAddr> {
        if !self.relays.is_empty() {
            let slot = self.relay_slot(idx).unwrap_or(0);
            return self.relays.addrs().get(slot).copied();
        }
        self.peers[idx]
            .relay_track
            .via
            .filter(|a| self.rdv_server_addrs.contains(a))
            .or_else(|| self.rdv_server_addrs.first().copied())
    }

    /// The carrier that delivered the handshake on a direct path.
    fn direct_carrier(&self, p: &Peer) -> Option<&'static str> {
        match p.path_transport {
            Some(crate::config::TransportMode::Quic) => Some("QUIC"),
            Some(crate::config::TransportMode::Tls) => Some("TLS"),
            _ => self.carrier,
        }
    }

    /// What carries traffic to `p` on its current path: "relay", the
    /// carrier (QUIC, TLS) when the node runs one, or raw UDP.
    fn transport_of(&self, p: &Peer) -> String {
        if p.relay {
            "relay".to_string()
        } else if let Some(c) = self.direct_carrier(p) {
            c.to_string()
        } else {
            "udp".to_string()
        }
    }

    /// Bytes the tunnel adds to a packet sent to `p`, when that is fixed:
    /// a direct raw-UDP path without obfuscation, by the endpoint's address
    /// family. `None` otherwise (no path, relay, obfuscation, QUIC or TLS).
    fn wire_margin(&self, p: &Peer) -> Option<u16> {
        if Self::path_of(p) != PeerPath::Direct
            || self.obf_key.is_some()
            || self.max_egress_len.is_some()
            || self.direct_carrier(p).is_some()
        {
            return None;
        }
        let overhead = if p.endpoint?.ip().to_canonical().is_ipv4() {
            crate::tunnel::IPV4_WIRE_OVERHEAD
        } else {
            crate::tunnel::IPV6_WIRE_OVERHEAD
        };
        u16::try_from(overhead).ok()
    }

    /// Route metric from a measured RTT (ms): direct paths before relayed ones.
    fn rtt_metric(direct: bool, rtt_ms: f64) -> u32 {
        let rtt = rtt_ms.round().clamp(0.0, 500.0) as u32;
        if direct {
            10 + rtt
        } else {
            100 + rtt * 2
        }
    }

    /// Return the active overlay routing table entries (#183). A peer has a
    /// path only with a session; the metric is `None` until its RTT has
    /// been measured on that path (#558).
    pub fn routes(&self) -> Vec<crate::control::RouteEntry> {
        self.peers
            .iter()
            .enumerate()
            .map(|(idx, p)| {
                let path = Self::path_of(p);
                let next_hop = match path {
                    PeerPath::Direct => p
                        .endpoint
                        .map_or_else(|| "--".to_string(), |e| e.to_string()),
                    PeerPath::Relayed => self
                        .relay_addr(idx)
                        .map_or_else(|| "relay".to_string(), |a| format!("relay {a}")),
                    PeerPath::NoPath => "--".to_string(),
                };
                let peer_name: String = p.pubkey[..8].iter().map(|b| format!("{b:02x}")).collect();
                let direct = path == PeerPath::Direct;
                crate::control::RouteEntry {
                    prefix: format!("{}/128", p.addr),
                    next_hop,
                    peer_name,
                    direct,
                    relayed: path == PeerPath::Relayed,
                    mtu: self.mtu as u16,
                    margin: self.wire_margin(p),
                    metric: self
                        .measured_rtt_ms(idx)
                        .map(|rtt| Self::rtt_metric(direct, rtt)),
                }
            })
            .collect()
    }

    /// Project the mesh peer connections into an interactive topology graph
    /// (#183). RTTs, metrics and latency categories are `None` for a peer
    /// not measured on its current path, and a peer without a session
    /// counts as neither direct nor relayed (#558).
    pub fn topology(&self, device_name: &str) -> crate::control::MeshTopologyGraph {
        let self_node = crate::control::TopologyNode {
            id: "node-self".to_string(),
            label: if device_name.is_empty() {
                "Local Node".to_string()
            } else {
                format!("{device_name} (Self)")
            },
            ip: self.local_addr().to_string(),
            is_self: true,
            is_relay: false,
            rtt_ms: None,
            kem_algo: kem_label(self.default_kem).to_string(),
            rx_bytes: 0,
            tx_bytes: 0,
        };

        let mut nodes = vec![self_node];
        let mut links = Vec::new();
        let mut direct_peers = 0;
        let mut relay_peers = 0;
        let mut measured: Vec<f64> = Vec::new();
        let total_peers = self.peers.len();

        for (idx, p) in self.peers.iter().enumerate() {
            let path = Self::path_of(p);
            match path {
                PeerPath::Direct => direct_peers += 1,
                PeerPath::Relayed => relay_peers += 1,
                PeerPath::NoPath => {}
            }
            let direct = path == PeerPath::Direct;
            let rtt = self.measured_rtt_ms(idx);
            measured.extend(rtt);

            let hex_id: String = p.pubkey[..8].iter().map(|b| format!("{b:02x}")).collect();
            let peer_id = format!("node-{hex_id}");
            let label = hex_id;

            nodes.push(crate::control::TopologyNode {
                id: peer_id.clone(),
                label,
                ip: p.addr.to_string(),
                is_self: false,
                is_relay: path == PeerPath::Relayed,
                rtt_ms: rtt,
                kem_algo: kem_label(p.kem).to_string(),
                rx_bytes: p.rx_bytes,
                tx_bytes: p.tx_bytes,
            });

            let latency_category = rtt.map(|rtt| {
                if rtt <= 20.0 {
                    crate::control::LatencyCategory::Optimal
                } else if rtt <= 60.0 {
                    crate::control::LatencyCategory::Normal
                } else {
                    crate::control::LatencyCategory::Elevated
                }
            });

            links.push(crate::control::TopologyLink {
                source: "node-self".to_string(),
                target: peer_id,
                direct,
                relayed: path == PeerPath::Relayed,
                rtt_ms: rtt,
                metric: rtt.map(|rtt| Self::rtt_metric(direct, rtt)),
                latency_category,
            });
        }

        let avg_rtt_ms = if measured.is_empty() {
            None
        } else {
            Some(measured.iter().sum::<f64>() / measured.len() as f64)
        };

        crate::control::MeshTopologyGraph {
            nodes,
            links,
            total_peers,
            direct_peers,
            relay_peers,
            avg_rtt_ms,
        }
    }

    /// Return active split-tunnel configuration and telemetry statistics (#184).
    pub fn split_tunnel_status(
        &self,
    ) -> (
        crate::control::SplitTunnelConfig,
        crate::control::SplitTunnelTelemetry,
    ) {
        (
            self.split_tunnel.config(),
            self.merged_status_counters().split,
        )
    }

    /// [`Self::set_split_tunnel_config`]'s already checked rules, on this
    /// shard only (a worker's [`crate::sharding::ShardMsg::SplitTunnel`]).
    /// The counters are kept.
    pub(crate) fn apply_split_tunnel(&mut self, cfg: crate::control::SplitTunnelConfig) {
        let telemetry = self.split_tunnel.telemetry;
        self.split_tunnel = crate::control::SplitTunnelState {
            enabled: cfg.enabled,
            mode: cfg.mode,
            parsed_cidrs: cfg
                .cidrs
                .iter()
                .filter_map(|c| crate::control::parse_cidr(c).ok())
                .collect(),
            cidrs: cfg.cidrs,
            domains: cfg.domains,
            apps: cfg.apps,
            telemetry,
        };
    }

    /// Dynamically update the split-tunnel rules (#184), all or nothing
    /// (see [`crate::control::SplitTunnelState::with_changes`]), and hand
    /// them to the other shards (#559).
    pub fn set_split_tunnel_config(
        &mut self,
        enabled: Option<bool>,
        mode: Option<crate::control::SplitMode>,
        cidrs: Option<Vec<String>>,
        domains: Option<Vec<String>>,
        apps: Option<Vec<String>>,
    ) -> Result<crate::control::SplitTunnelConfig, String> {
        // #559: the rules read an IP header, which a TAP frame does not
        // start with.
        if self.mode == TunnelMode::L2Tap {
            return Err(
                "split-tunnel rules match IP packets: this node runs in L2 (TAP) mode, \
                 where they would read Ethernet frames"
                    .into(),
            );
        }
        let next = self
            .split_tunnel
            .with_changes(enabled, mode, cidrs, domains, apps)?;
        // Excluding a mesh address would drop the node's own peer traffic
        // (the same rule and wording as #562's route-based split).
        if next.mode == crate::control::SplitMode::Exclude {
            let mesh = mesh_ranges(self.local_ipv4);
            for &n in &next.parsed_cidrs {
                if let Some(&(ma, mp)) = mesh.iter().find(|&&m| prefixes_overlap(m, n)) {
                    return Err(format!(
                        "split tunnel {}/{} overlaps the mesh's own range {ma}/{mp}: mesh \
                         traffic always goes through the tunnel",
                        n.0, n.1
                    ));
                }
            }
        }
        self.apply_split_tunnel(next.config());
        self.queue_shard_config(crate::sharding::ShardMsg::SplitTunnel(next.config()));
        Ok(self.split_tunnel.config())
    }

    /// Whether a packet for `dst` is one the split rules keep out of the
    /// tunnel (dropped, counted as blocked). In include mode a peer's own
    /// mesh address never is, listed or not: include mode used to cut the
    /// node off from its peers (#559). Exclude mode cannot name one
    /// ([`Self::set_split_tunnel_config`] refuses it).
    fn split_blocks(&self, dst: IpAddr) -> bool {
        self.split_tunnel.should_block(dst)
            && !(self.split_tunnel.mode == crate::control::SplitMode::Include
                && self.is_peer_mesh_addr(dst))
    }

    /// Whether `dst` is a known peer's mesh address: a peer's derived IPv6
    /// address, or its IPv4 address in this node's mesh subnet, configured
    /// or found in the membership directory.
    fn is_peer_mesh_addr(&self, dst: IpAddr) -> bool {
        match dst.to_canonical() {
            IpAddr::V6(a) => {
                self.by_addr.contains_key(&a)
                    || self
                        .membership
                        .as_ref()
                        .is_some_and(|m| m.resolve(&a).is_some())
            }
            IpAddr::V4(a) => {
                let in_subnet = mesh_ranges(self.local_ipv4)
                    .get(1)
                    .is_some_and(|&net| prefixes_overlap(net, (IpAddr::V4(a), 32)));
                in_subnet
                    && (self.route_table_v4.lookup(a).is_some()
                        || self
                            .membership
                            .as_ref()
                            .is_some_and(|m| m.resolve_v4(&a).is_some()))
            }
        }
    }

    /// Lookup a peer index by full hex public key, operator's alias, short hex
    /// prefix, IPv6 address, endpoint, index (#187, #185), or the controller's
    /// name ([`Self::find_peer_by_ctrl_name`]), in that order.
    pub fn find_peer_index_by_id(&self, target: &str) -> Option<usize> {
        let cleaned = target.trim().to_ascii_lowercase();
        if cleaned.is_empty() {
            return if self.peers.is_empty() { None } else { Some(0) };
        }

        // A full key is that peer or none, whatever anything is called.
        if let Ok(pk) = crate::config::hex_to_32(&cleaned) {
            return self.index_of_pubkey(&pk);
        }

        // 0. Match human-readable alias (case-insensitive)
        for (i, p) in self.peers.iter().enumerate() {
            if let Some(alias) = &p.alias {
                if alias.eq_ignore_ascii_case(&cleaned) {
                    return Some(i);
                }
            }
        }

        // 1. Match prefix hex
        for (i, p) in self.peers.iter().enumerate() {
            let full_hex: String = p.pubkey.iter().map(|b| format!("{b:02x}")).collect();
            if cleaned.len() >= 4 && full_hex.starts_with(&cleaned) {
                return Some(i);
            }
        }

        // 2. Match node address IPv6
        if let Ok(ip) = cleaned.parse::<std::net::Ipv6Addr>() {
            for (i, p) in self.peers.iter().enumerate() {
                if p.addr == ip {
                    return Some(i);
                }
            }
        }
        for (i, p) in self.peers.iter().enumerate() {
            if p.addr.to_string().to_ascii_lowercase() == cleaned {
                return Some(i);
            }
        }

        // 3. Match socket endpoint
        if let Ok(sa) = cleaned.parse::<std::net::SocketAddr>() {
            for (i, p) in self.peers.iter().enumerate() {
                if p.endpoint == Some(sa) {
                    return Some(i);
                }
            }
        }
        for (i, p) in self.peers.iter().enumerate() {
            if let Some(ep) = p.endpoint {
                if ep.ip().to_string() == cleaned || ep.to_string().to_ascii_lowercase() == cleaned
                {
                    return Some(i);
                }
            }
        }

        // 4. Match 1-based index
        if let Ok(idx) = cleaned.parse::<usize>() {
            if idx >= 1 && idx <= self.peers.len() {
                return Some(idx - 1);
            }
        }

        // 5. The controller's name, last: it must not stand in for another
        // peer's key or address.
        self.find_peer_by_ctrl_name(&cleaned)
    }

    /// Lookup a peer by full hex public key, short hex prefix, IPv6 address, endpoint, or index (#187).
    fn find_peer_by_id(&self, target: &str) -> Result<Option<&Peer>, String> {
        Ok(self.peer_index_for_command(target)?.map(|i| &self.peers[i]))
    }

    /// [`Self::find_peer_index_by_id`] for a command. Fails if `target` is
    /// a key prefix, address, endpoint or number of one peer and the name
    /// the name table lists another node under: neither is what the
    /// operator surely meant. The operator's own alias decides, and a full
    /// key is too long to be a name.
    fn peer_index_for_command(&self, target: &str) -> Result<Option<usize>, String> {
        let Some(idx) = self.find_peer_index_by_id(target) else {
            return Ok(None);
        };
        if self.find_peer_by_operator_alias(target) == Some(idx) {
            return Ok(Some(idx));
        }
        let peer = &self.peers[idx];
        match self.name_table.by_name(target.trim()) {
            Some(listed) if listed.node_id != peer.node => {
                let name = self
                    .name_table
                    .by_node(&peer.node)
                    .map_or("unnamed", |e| e.name.as_str());
                Err(format!(
                    "'{}' is ambiguous: it matches peer {name} ({}) and is the name of {}; \
                     use a full public key",
                    target.trim(),
                    peer.addr,
                    listed.ipv6
                ))
            }
            _ => Ok(Some(idx)),
        }
    }

    fn peer_crypto_status(&self, p: &Peer, now_ms: u64) -> crate::control::PeerCryptoStatus {
        let peer_hex: String = p.pubkey.iter().map(|b| format!("{b:02x}")).collect();
        let (
            session_state,
            current_epoch,
            current_epoch_age_secs,
            next_epoch,
            previous_epoch,
            rekey_in_flight,
            send_counter,
            replay_floor,
            replay_latest,
        ) = match &p.state {
            PeerSessionState::Established(epochs) => {
                let age_ms = now_ms.saturating_sub(epochs.current_created_ms());
                (
                    "Established".to_string(),
                    Some(epochs.epoch()),
                    Some(age_ms / 1000),
                    epochs.next_epoch(),
                    epochs.previous_epoch(),
                    epochs.rekey_in_flight(),
                    Some(epochs.current_send_counter()),
                    Some(epochs.current_replay_floor()),
                    Some(epochs.current_replay_latest()),
                )
            }
            PeerSessionState::Handshaking(_) => (
                "Handshaking".to_string(),
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                None,
            ),
            PeerSessionState::Idle => (
                "Idle".to_string(),
                None,
                None,
                None,
                None,
                false,
                None,
                None,
                None,
            ),
        };

        crate::control::PeerCryptoStatus {
            peer: peer_hex,
            node_addr: p.addr.to_string(),
            endpoint: p.endpoint.map(|ep| ep.to_string()),
            session_state,
            cipher_suite: String::from_utf8_lossy(p.kem.protocol_name()).to_string(),
            current_epoch,
            current_epoch_age_secs,
            next_epoch,
            previous_epoch,
            rekey_in_flight,
            send_counter,
            replay_floor,
            replay_latest,
            last_accepted_init_tai64n: p
                .last_accepted_init_ts
                .as_ref()
                .map(|ts| ts.iter().map(|b| format!("{b:02x}")).collect()),
        }
    }

    /// Query active cryptographic session status for one or all peers (#185).
    pub fn crypto_status(
        &self,
        target: Option<&str>,
        now_ms: u64,
    ) -> Result<Vec<crate::control::PeerCryptoStatus>, String> {
        if let Some(t) = target {
            let p = self
                .find_peer_by_id(t)?
                .ok_or_else(|| format!("peer '{t}' not found in mesh routing table"))?;
            Ok(vec![self.peer_crypto_status(p, now_ms)])
        } else {
            Ok(self
                .peers
                .iter()
                .map(|p| self.peer_crypto_status(p, now_ms))
                .collect())
        }
    }

    /// Returns live eBPF XDP hardware offload and zero-copy packet telemetry (#186).
    pub fn xdp_status(&self) -> crate::control::ControlResponse {
        self.xdp_state.status()
    }

    /// `yipctl xdp set` without a runtime switch (#564): refused, see
    /// [`crate::control::XdpState::set_mode`].
    pub fn set_xdp_mode(&mut self, mode_str: &str) -> Result<String, String> {
        self.xdp_state.set_mode(mode_str)
    }

    /// Send `yipctl xdp set` to `tx`, the thread that reattaches the XDP
    /// program (#564), instead of refusing it.
    pub fn set_xdp_switch(
        &mut self,
        tx: Option<std::sync::mpsc::Sender<crate::xdp_switch::SwitchRequest>>,
    ) {
        self.xdp_switch = tx;
    }

    /// Hand a `yipctl xdp set <mode>` to the XDP switch, which answers on
    /// `reply` once the program is reattached (or the change failed). Gives
    /// `reply` back when there is no switch, for the ordinary dispatch.
    fn forward_xdp_set(
        &self,
        mode: &str,
        reply: std::sync::mpsc::Sender<crate::control::ControlResponse>,
    ) -> Option<std::sync::mpsc::Sender<crate::control::ControlResponse>> {
        let Some(tx) = self.xdp_switch.as_ref() else {
            return Some(reply);
        };
        match mode.parse::<crate::control::XdpMode>() {
            Ok(mode) => crate::xdp_switch::forward(tx, &self.xdp_switch_queued, mode, reply),
            Err(e) => {
                let _ = reply.send(crate::control::ControlResponse::err(e));
            }
        }
        None
    }

    /// Query the milliseconds remaining until the earliest scheduled micro-jitter datagram is due.
    /// Returns `Some(0)` if a datagram is already due, `Some(delay_ms)` if scheduled in the future,
    /// or `None` if the queue is empty.
    pub fn next_scheduled_egress_delay_ms(&self, now_ms: u64) -> Option<u64> {
        let earliest = self
            .scheduled_egress
            .iter()
            .map(|s| s.deliver_after_ms)
            .min()?;
        Some(earliest.saturating_sub(now_ms))
    }

    /// Drain all scheduled datagrams whose scheduled delivery timestamp `deliver_after_ms <= now_ms`.
    pub fn drain_scheduled_egress(&mut self, now_ms: u64, out: &mut Vec<EgressDatagram>) {
        while let Some(front) = self.scheduled_egress.front() {
            if front.deliver_after_ms <= now_ms {
                if let Some(item) = self.scheduled_egress.pop_front() {
                    out.push(item.datagram);
                }
            } else {
                break;
            }
        }
        if self
            .scheduled_egress
            .iter()
            .any(|s| s.deliver_after_ms <= now_ms)
        {
            let mut i = 0;
            while i < self.scheduled_egress.len() {
                if self.scheduled_egress[i].deliver_after_ms <= now_ms {
                    if let Some(item) = self.scheduled_egress.remove(i) {
                        out.push(item.datagram);
                    }
                } else {
                    i += 1;
                }
            }
        }
    }

    /// Insert a micro-jitter delayed datagram in sorted `deliver_after_ms` order,
    /// popping and immediately dispatching the oldest item on overrun (`len >= MAX_JITTER_QUEUE`).
    pub(super) fn queue_scheduled(
        scheduled_egress: &mut VecDeque<ScheduledDatagram>,
        dg: EgressDatagram,
        deliver_after_ms: u64,
        out: &mut Vec<EgressDatagram>,
    ) {
        if scheduled_egress.len() >= MAX_JITTER_QUEUE {
            if let Some(oldest) = scheduled_egress.pop_front() {
                out.push(oldest.datagram);
            }
        }
        let idx = match scheduled_egress
            .iter()
            .rposition(|s| s.deliver_after_ms <= deliver_after_ms)
        {
            Some(pos) => pos + 1,
            None => 0,
        };
        scheduled_egress.insert(
            idx,
            ScheduledDatagram {
                deliver_after_ms,
                datagram: dg,
            },
        );
    }

    pub(super) fn queue_scheduled_egress(
        &mut self,
        dg: EgressDatagram,
        deliver_after_ms: u64,
        out: &mut Vec<EgressDatagram>,
    ) {
        Self::queue_scheduled(&mut self.scheduled_egress, dg, deliver_after_ms, out);
    }

    /// Attach a UNIX domain control socket handle and device metadata.
    pub fn set_control(
        &mut self,
        control: Option<crate::control::ControlHandle>,
        device_name: String,
        start_time: std::time::Instant,
    ) {
        self.control = control;
        self.device_name = device_name;
        self.start_time = start_time;
    }

    /// Return the active UDP listen port.
    pub fn listen_port(&self) -> u16 {
        self.listen_port
    }

    /// Set the UDP listen port, as configured and as bound.
    pub fn set_listen_port(&mut self, port: u16) {
        self.listen_port = port;
        self.configured_listen_port = port;
    }

    /// The configured data-plane listen address (`listen=`), taken as the
    /// bound one too until [`Self::set_bound_listen_addr`]: its port
    /// ([`Self::set_listen_port`]) and its IP, which controller relay lists
    /// may not name.
    pub fn set_listen_addr(&mut self, addr: SocketAddr) {
        self.set_listen_port(addr.port());
        self.listen_ip = addr.ip();
    }

    /// The address the data-plane socket is bound to (#467), which can
    /// differ from the configured one in its port (the 8443 fallback, or
    /// port 0). Status and the own-address check use it; `reload` still
    /// compares against the configured port.
    pub fn set_bound_listen_addr(&mut self, addr: SocketAddr) {
        self.listen_port = addr.port();
        self.listen_ip = addr.ip();
    }

    /// Set the path to the daemon configuration file.
    pub fn set_config_path(&mut self, path: Option<std::path::PathBuf>) {
        self.config_path = path;
    }

    /// Return the path to the daemon configuration file, if set.
    pub fn config_path(&self) -> Option<&std::path::Path> {
        self.config_path.as_deref()
    }

    /// Set the device MTU.
    pub fn set_mtu(&mut self, mtu: u32) {
        self.mtu = mtu;
    }

    /// Return the device MTU.
    pub fn mtu(&self) -> u32 {
        self.mtu
    }

    /// Return the local public key as a 64-character lowercase hex string.
    pub fn local_pub_hex(&self) -> String {
        self.local_pub.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Return the mesh network ID as a 32-character lowercase hex string, or empty if standalone.
    pub fn network_id_hex(&self) -> String {
        if let Some(ref m) = self.membership {
            m.network_id().iter().map(|b| format!("{b:02x}")).collect()
        } else {
            String::new()
        }
    }

    /// Access the shared lock-free telemetry metrics registry.
    pub fn metrics(&self) -> std::sync::Arc<crate::metrics::MetricsRegistry> {
        std::sync::Arc::clone(&self.metrics)
    }

    /// Use `metrics` as this manager's registry; shards share one (#514).
    pub fn set_metrics(&mut self, metrics: std::sync::Arc<crate::metrics::MetricsRegistry>) {
        if self.shard_id == 0 {
            metrics.set_naming_collisions(self.name_table.collision_count() as u64);
        }
        self.metrics = metrics;
    }

    /// Builder method to inject a metrics registry.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "metrics registry builder helper")
    )]
    pub fn with_metrics(
        mut self,
        metrics: std::sync::Arc<crate::metrics::MetricsRegistry>,
    ) -> Self {
        if self.shard_id == 0 {
            metrics.set_naming_collisions(self.name_table.collision_count() as u64);
        }
        self.metrics = metrics;
        self
    }

    /// Record test packet transmission for data-plane telemetry testing.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "test-only packet instrumentation helper")
    )]
    pub fn record_test_tx_packet(&self, bytes: u64) {
        self.metrics.record_tx(bytes, 1);
    }

    /// The data plane's clock as of the latest tick: milliseconds since the
    /// event loop started, the clock epochs and rekey rounds are stamped
    /// with. Control commands run inside a tick, so this is current to them.
    pub fn clock_ms(&self) -> u64 {
        self.last_tick_ms
    }

    /// Answer a control request: a ping or trace later, from `tick` (its
    /// probes must not block the event loop); anything else now.
    pub fn handle_control_request(&mut self, req: crate::control::ControlRequest) {
        match req.cmd {
            crate::control::ControlCmd::PingPeer {
                peer_node_id,
                count,
                timeout_ms,
            } => {
                self.start_ping(&peer_node_id, count, timeout_ms, req.responder);
                self.watch_client(req.client);
            }
            crate::control::ControlCmd::TracePath { peer_node_id } => {
                self.start_trace(&peer_node_id, req.responder);
                self.watch_client(req.client);
            }
            // Answered by the XDP switch once it is done (#564).
            crate::control::ControlCmd::SetXdpMode { mode } => {
                if let Some(responder) = self.forward_xdp_set(&mode, req.responder) {
                    let resp =
                        self.handle_control_cmd(crate::control::ControlCmd::SetXdpMode { mode });
                    let _ = responder.send(resp);
                }
            }
            cmd => {
                let resp = self.handle_control_cmd(cmd);
                let _ = req.responder.send(resp);
            }
        }
    }

    /// Handle an inbound control command directly on PeerManager.
    pub fn handle_control_cmd(
        &mut self,
        cmd: crate::control::ControlCmd,
    ) -> crate::control::ControlResponse {
        let device_name = self.device_name.clone();
        let start_time = self.start_time;
        crate::control::dispatch_cmd(self, cmd, &device_name, start_time)
    }

    /// Configure online Threshold CA coordinator address for automated 70% TTL certificate rotation.
    pub fn set_threshold_ca_server(&mut self, addr: Option<SocketAddr>) {
        self.threshold_ca_server = addr;
    }

    /// Count a rekey in the shared metrics. Every shard promotes the epoch
    /// when traffic under it reaches that shard, so only shard 0's count is
    /// kept; the shared counter would otherwise grow up to once per shard.
    fn note_rekey(&self) {
        if self.shard_id == 0 {
            self.metrics.record_rekey();
        }
    }

    /// Returns a reference to the membership directory, if configured.
    pub fn membership(&self) -> Option<&Membership> {
        self.membership.as_ref()
    }

    /// Configure local naming metadata (`device_name`, `network_name`, `dns_suffix`)
    /// and rebuild the immutable `NameTable` snapshot (#383).
    pub fn set_naming_config(
        &mut self,
        device_name: Option<String>,
        network_name: Option<String>,
        dns_suffix: String,
    ) {
        self.local_network_name = network_name;
        self.dns_suffix = dns_suffix;
        let pinned = self
            .membership
            .as_ref()
            .and_then(|m| m.own_cert().device_name().map(str::to_owned));
        self.local_device_name = pinned.or(device_name);
        self.rebuild_name_table();
    }

    /// Cheap `Arc::clone` of the current immutable `NameTable` snapshot (zero datapath contention).
    pub fn name_table(&self) -> std::sync::Arc<NameTable> {
        std::sync::Arc::clone(&self.name_table)
    }

    /// Current resolved local device name from `NameTable` (or configured fallback).
    pub fn resolved_local_device_name(&self) -> Option<String> {
        self.name_table
            .by_node(&self.local_node_id)
            .map(|entry| entry.name.clone())
            .or_else(|| self.local_device_name.clone())
    }

    /// Effective mesh network name: local `network_name` override > controller `mesh_name` > `"yip"`.
    pub fn network_name(&self) -> &str {
        self.local_network_name
            .as_deref()
            .or(self.ctrl_mesh_name.as_deref())
            .unwrap_or(crate::config::DEFAULT_NETWORK_NAME)
    }

    /// Vetted controller-supplied split-DNS rules (#375).
    pub fn ctrl_split_dns(&self) -> &[yip_dns::split::SplitDnsRule] {
        &self.ctrl_split_dns
    }

    /// Vetted controller-supplied mesh network name, if any (#375).
    pub fn ctrl_mesh_name(&self) -> Option<&str> {
        self.ctrl_mesh_name.as_deref()
    }

    /// Configured mesh DNS suffix (default `"internal"`).
    pub fn dns_suffix(&self) -> &str {
        &self.dns_suffix
    }

    /// Attach the running unified DNS stub server handle (single-shard or shard 0).
    pub fn set_dns(
        &mut self,
        handle: std::sync::Arc<crate::dns::DnsHandle>,
        local_split_dns: Vec<yip_dns::split::SplitDnsRule>,
        dns_mode: crate::config::DnsMode,
        allow_cidrs: Vec<crate::config::IpCidr>,
        configured_dns_listen: Option<SocketAddr>,
    ) {
        self.dns_handle = Some(handle);
        self.local_split_dns = local_split_dns;
        self.dns_mode = dns_mode;
        self.dns_allow_cidrs = allow_cidrs;
        self.configured_dns_listen = configured_dns_listen;
        self.configured_dns_enabled = true;
        self.sync_dns_snapshot();
    }

    /// Whether the event loop should return.
    pub fn should_stop(&self) -> bool {
        #[cfg(test)]
        if let Some(flag) = self.stop_flag {
            return flag.load(std::sync::atomic::Ordering::Relaxed);
        }
        yip_io::signal::stop_requested()
    }

    #[cfg(test)]
    pub(crate) fn set_stop_flag(&mut self, flag: &'static std::sync::atomic::AtomicBool) {
        self.stop_flag = Some(flag);
    }

    /// Return the attached DNS stub server handle, if active.
    pub fn dns_handle(&self) -> Option<std::sync::Arc<crate::dns::DnsHandle>> {
        self.dns_handle.as_ref().map(std::sync::Arc::clone)
    }

    /// Whether the peers' routes make an exit, however they are written.
    /// Workers have none (shard 0 does).
    fn has_active_exit_route(&self) -> bool {
        crate::ctrl_routes::is_exit(&self.wanted_routes)
    }

    /// Push a fresh immutable `DnsSnapshot` to the background DNS stub server
    /// whenever `NameTable`, split-DNS rules, or naming config change.
    fn sync_dns_snapshot(&mut self) {
        if self.dns_mode == crate::config::DnsMode::None
            && !self.exit_dns_warned
            && self.has_active_exit_route()
        {
            crate::dns::warn_exit_node_without_os_dns(true, self.dns_mode);
            self.exit_dns_warned = true;
        }
        if self.dns_handle.is_none() {
            return;
        }
        let accepted = self.accepted_ctrl_split_dns();
        let Some(ref handle) = self.dns_handle else {
            return;
        };
        let mesh_domain = format!("{}.{}", self.network_name(), self.dns_suffix());
        let split = yip_dns::split::SplitDnsTable::build(&self.local_split_dns, &accepted);
        handle.update_peer_state(
            std::sync::Arc::clone(&self.name_table),
            mesh_domain,
            self.local_ipv4,
            split,
            self.dns_allow_cidrs.clone(),
        );
    }

    /// Number of successful local renames performed on this manager.
    pub fn rename_count(&self) -> u64 {
        self.rename_count
    }

    /// Latest monotonic tick clock observed by `tick_dispatch`.
    pub(crate) fn last_tick_ms(&self) -> u64 {
        self.last_tick_ms
    }

    /// Queue datagrams (e.g. gossip broadcasts produced by a control command) so they
    /// survive `tick_egress.clear()` and are emitted on the next (or current) `tick_dispatch`.
    /// Each comes with the peer it is for, whose keys wrap it.
    pub(crate) fn enqueue_tick_egress(&mut self, dgs: Vec<(NodeId, EgressDatagram)>) {
        self.pending_control_egress.extend(dgs);
    }

    /// Move what [`enqueue_tick_egress`](Self::enqueue_tick_egress) and the
    /// mDNS reflector queued into `tick_egress`.
    fn drain_pending_control_egress(&mut self) {
        for (node, d) in std::mem::take(&mut self.pending_control_egress) {
            let start = self.tick_egress.len();
            self.tick_egress.push(d);
            if let Some(&i) = self.by_node.get(&node) {
                self.claim_tick_egress(start, i);
            }
        }
    }

    /// Configure opt-in mDNS / DNS-SD mesh reflection on this `PeerManager`.
    pub fn set_mdns_config(&mut self, enabled: bool, rate_limit: u32) {
        self.mdns_enabled = enabled;
        self.mdns_rate_limiter = crate::mdns::MdnsPeerRateLimiter::new(rate_limit);
        if !enabled {
            self.mdns_inbox.clear();
            self.mdns_evicted_peers.clear();
        }
    }

    /// Attach the running mDNS / DNS-SD reflector handle (single-shard or shard 0).
    pub fn set_mdns_handle(&mut self, handle: std::sync::Arc<crate::mdns::MdnsHandle>) {
        self.mdns_handle = Some(handle);
        self.sync_mdns_identity();
    }

    /// Return the attached mDNS / DNS-SD reflector handle, if active.
    pub fn mdns_handle(&self) -> Option<std::sync::Arc<crate::mdns::MdnsHandle>> {
        self.mdns_handle.as_ref().map(std::sync::Arc::clone)
    }

    /// Record an evicted peer for mDNS `TTL = 0` goodbye emission, bounded by
    /// [`MAX_MDNS_EVICTED_PEERS`].
    pub(crate) fn record_mdns_evicted_peer(&mut self, peer: NodeId) {
        if self.mdns_enabled
            && self.mdns_evicted_peers.len() < MAX_MDNS_EVICTED_PEERS
            && !self.mdns_evicted_peers.contains(&peer)
        {
            self.mdns_evicted_peers.push(peer);
        }
    }

    /// Push the latest `Arc<NameTable>` and collision-resolved local node name
    /// to the background mDNS reflector thread (non-blocking).
    fn sync_mdns_identity(&self) {
        let Some(ref handle) = self.mdns_handle else {
            return;
        };
        let resolved_name = self
            .name_table
            .by_node(&self.local_node_id)
            .map(|r| r.name.clone())
            .unwrap_or_else(|| fallback_device_name(&self.local_node_id));
        let own_v4 = self.local_ipv4.map(|(ip, _)| ip);
        handle.update_local_identity(
            std::sync::Arc::clone(&self.name_table),
            resolved_name,
            own_v4,
        );
    }

    /// Non-blocking pump between `PeerManager` and the dedicated `"yipd-mdns"`
    /// reflector thread. Never blocks the dataplane.
    fn pump_mdns(&mut self) {
        let Some(handle) = self.mdns_handle.as_ref().map(std::sync::Arc::clone) else {
            return;
        };

        // 1. Forward authenticated inbound `CTRL_SUBTAG_MDNS` frames to reflector.
        for (peer, kind, wire) in self.take_mdns_inbox() {
            handle.enqueue_mesh_inbound(peer, kind, wire);
        }

        // 2. Forward evicted peers so reflector emits immediate `TTL = 0` goodbyes.
        for peer in self.take_mdns_evicted_peers() {
            handle.notify_peer_evicted(peer);
        }

        // 3. Drain outbound mesh queries/responses produced by the reflector.
        while let Some(out) = handle.try_recv_mesh_outbound() {
            match out {
                crate::mdns::MdnsMeshOutbound::BroadcastQuery(wire) => {
                    let _ = self.broadcast_mdns_query(&wire);
                }
                crate::mdns::MdnsMeshOutbound::SendToPeer { peer, kind, wire } => {
                    let _ = self.queue_mdns_frame(peer, kind, &wire);
                }
            }
        }
    }

    /// Whether opt-in mDNS / DNS-SD mesh reflection is enabled on this manager.
    #[must_use]
    pub fn mdns_enabled(&self) -> bool {
        self.mdns_enabled
    }

    /// Drain authenticated inbound `(peer_node_id, kind, dns_wire)` frames
    /// queued from `CTRL_SUBTAG_MDNS` over established Noise sessions.
    pub fn take_mdns_inbox(&mut self) -> Vec<(NodeId, crate::mdns::MdnsCtrlKind, Vec<u8>)> {
        self.mdns_inbox.drain(..).collect()
    }

    /// Drain peers whose session was dropped, expired, or revoked so the mDNS
    /// reflector can immediately emit RFC 6762 `TTL = 0` goodbyes.
    pub fn take_mdns_evicted_peers(&mut self) -> Vec<NodeId> {
        std::mem::take(&mut self.mdns_evicted_peers)
    }

    /// Queue an authenticated `CTRL_SUBTAG_MDNS` frame to a specific established peer.
    ///
    /// Returns `true` if sealed and queued onto `pending_control_egress`, or `false`
    /// if mDNS is disabled, the payload is invalid/oversized, or the peer is not
    /// currently `Established`.
    pub fn queue_mdns_frame(
        &mut self,
        peer_node_id: NodeId,
        kind: crate::mdns::MdnsCtrlKind,
        dns_wire: &[u8],
    ) -> bool {
        if !self.mdns_enabled {
            return false;
        }
        let Some(encoded) = crate::mdns::encode_mdns_ctrl(kind, dns_wire) else {
            return false;
        };
        let Some(&peer_idx) = self.by_node.get(&peer_node_id) else {
            return false;
        };
        self.queue_mdns_encoded_to_peer(peer_idx, &encoded)
    }

    /// Broadcast an authenticated `CTRL_SUBTAG_MDNS(Query)` frame to every
    /// currently `Established` peer.
    ///
    /// Returns the number of peers queued.
    pub fn broadcast_mdns_query(&mut self, dns_wire: &[u8]) -> usize {
        if !self.mdns_enabled {
            return 0;
        }
        let Some(encoded) =
            crate::mdns::encode_mdns_ctrl(crate::mdns::MdnsCtrlKind::Query, dns_wire)
        else {
            return 0;
        };
        let mut sent = 0usize;
        for peer_idx in 0..self.peers.len() {
            if matches!(self.peers[peer_idx].state, PeerSessionState::Established(_))
                && self.queue_mdns_encoded_to_peer(peer_idx, &encoded)
            {
                sent += 1;
            }
        }
        sent
    }

    fn queue_mdns_encoded_to_peer(&mut self, peer_idx: usize, encoded: &[u8]) -> bool {
        let target_bucket = self.control_bucket();
        let relay = self.peers[peer_idx].relay;
        let peer_ep = self.peers[peer_idx].endpoint;
        let node = self.peers[peer_idx].node;
        let bytes = {
            let Some(est) = self.peers[peer_idx].state.as_established_mut() else {
                return false;
            };
            match gossip::seal_mdns_frame(est, encoded, target_bucket) {
                Some(b) => b,
                None => return false,
            }
        };
        if relay {
            if let Some(mut d) = self.relay_wrap(peer_idx, bytes) {
                d.df_clear = true;
                self.pending_control_egress.push((node, d));
                return true;
            }
            false
        } else if let Some(dst) = peer_ep {
            self.pending_control_egress.push((
                node,
                EgressDatagram {
                    fate: 0,
                    dst,
                    bytes,
                    df_clear: true,
                },
            ));
            true
        } else {
            false
        }
    }

    /// Rebuild and atomically swap the immutable `Arc<NameTable>` snapshot from:
    /// 1. Local node identity + `local_device_name` / `own_cert`,
    /// 2. `self.membership` (`Membership::name_claims()`),
    /// 3. Active `self.peers` (static `[peer] alias` -> `LocalAlias`, controller cert/name -> `ControllerCert`/`ControllerName`, plus `Fallback`).
    ///
    /// Only marks the table stale while `names_hold` is set.
    pub fn rebuild_name_table(&mut self) {
        if self.names_hold {
            self.names_dirty = true;
            return;
        }
        self.names_dirty = false;
        self.names_built_ms = self.last_tick_ms;
        self.names_seen = self.names_generation();
        let mut claims: Vec<NameClaim> = Vec::new();
        let own_v6 = node_addr(&self.local_pub);
        // Our own address too only while the directory gives it to nobody
        // else.
        let own_v4 = self
            .local_ipv4
            .map(|(ip, _)| ip)
            .into_iter()
            .chain(
                self.membership
                    .as_ref()
                    .and_then(|m| m.own_cert().node_ipv4())
                    .map(|(ip, _)| ip),
            )
            .find(|ip| {
                self.membership
                    .as_ref()
                    .is_none_or(|m| m.may_route_v4(ip, &self.local_pub))
            });

        // The mesh IPv4 the directory gives each member.
        let mut dir_v4: HashMap<NodeId, Ipv4Addr> = HashMap::new();
        if let Some(m) = self.membership.as_ref() {
            for mut claim in m.name_claims() {
                if let Some(ip) = claim.ipv4 {
                    dir_v4.insert(claim.node_id, ip);
                }
                if claim.node_id == self.local_node_id && claim.ipv4.is_none() {
                    claim.ipv4 = own_v4;
                }
                claims.push(claim);
            }
            if m.own_device_name().is_none() {
                if let Some(ref name) = self.local_device_name {
                    if let Ok(valid) = validate_own_label(name, &self.local_node_id) {
                        claims.push(NameClaim {
                            node_id: self.local_node_id,
                            base_name: valid,
                            is_ca_pinned: false,
                            first_issued_at: m.own_cert().name_seniority(),
                            source: NameSource::GossipHint,
                            ipv6: own_v6,
                            ipv4: own_v4,
                        });
                    }
                }
            }
        } else {
            let (base_name, source) = match self
                .local_device_name
                .as_deref()
                .and_then(|n| validate_own_label(n, &self.local_node_id).ok())
            {
                Some(valid) => (valid, NameSource::GossipHint),
                None => (
                    fallback_device_name(&self.local_node_id),
                    NameSource::Fallback,
                ),
            };
            claims.push(NameClaim {
                node_id: self.local_node_id,
                base_name,
                is_ca_pinned: false,
                first_issued_at: 0,
                source,
                ipv6: own_v6,
                ipv4: own_v4,
            });
        }

        let routes_v4 = self.route_table_v4.index();
        let v4_goes_to = |ip: &Ipv4Addr| routes_v4.lookup(*ip);
        for p in &self.peers {
            let nid = p.node;
            let ipv6 = p.addr;
            // Only addresses that route to this peer, or, before the
            // handshake installs its routes, the one the directory gives
            // it if that routes to nobody else.
            let routed = |ip: &Ipv4Addr| v4_goes_to(ip) == Some(p.pubkey);
            let peer_v4 = self
                .peer_routes_v4(&p.pubkey)
                .into_iter()
                .find(|(ip, prefix)| *prefix == 32 && routed(ip))
                .map(|(ip, _)| ip)
                .or_else(|| {
                    dir_v4
                        .get(&nid)
                        .copied()
                        .filter(|ip| v4_goes_to(ip).is_none_or(|pk| pk == p.pubkey))
                });

            // A name from a certificate the member has since replaced no
            // longer counts: the directory has the newer one.
            let replaced = |cert: &CtrlCertName| {
                self.membership
                    .as_ref()
                    .and_then(|m| m.record_for(&p.pubkey))
                    .is_some_and(|rec| rec.cert.not_before > cert.not_before)
            };
            if let Some(cert) = self
                .ctrl_cert_names
                .get(&p.pubkey)
                .filter(|cert| self.ctrl_peers.contains(&p.pubkey) && !replaced(cert))
            {
                claims.push(NameClaim {
                    node_id: nid,
                    base_name: cert.name.clone(),
                    is_ca_pinned: true,
                    first_issued_at: cert.seniority,
                    source: NameSource::ControllerCert,
                    ipv6,
                    ipv4: cert.ipv4.filter(routed).or(peer_v4),
                });
            }
            // The operator's name and the controller's, each as what it is:
            // the first outranks every other source, the second none but
            // the fallback.
            for (name, source) in [
                (&p.alias, NameSource::LocalAlias),
                (&p.ctrl_name, NameSource::ControllerName),
            ] {
                let Some(name) = name else { continue };
                if let Some(label) = label_of(name) {
                    claims.push(NameClaim {
                        node_id: nid,
                        base_name: label,
                        is_ca_pinned: false,
                        first_issued_at: u64::MAX,
                        source,
                        ipv6,
                        ipv4: peer_v4,
                    });
                }
            }

            claims.push(NameClaim {
                node_id: nid,
                base_name: fallback_device_name(&nid),
                is_ca_pinned: false,
                first_issued_at: u64::MAX,
                source: NameSource::Fallback,
                ipv6,
                ipv4: peer_v4,
            });
        }

        let table = std::sync::Arc::new(NameTable::build(claims));
        // The shards share one registry; only shard 0 knows every name.
        if self.shard_id == 0 {
            self.metrics
                .set_naming_collisions(table.collision_count() as u64);
        }
        self.name_table = table;
        self.aliases_unchecked = true;
        self.sync_dns_snapshot();
        self.sync_mdns_identity();
    }

    /// The operator's aliases that give no DNS name (a reserved word, or
    /// nothing a DNS label can hold), each once until it changes.
    pub(super) fn new_aliases_without_name(&mut self) -> Vec<([u8; 32], String)> {
        if !std::mem::take(&mut self.aliases_unchecked) {
            return Vec::new();
        }
        let now: HashMap<[u8; 32], String> = self
            .peers
            .iter()
            .filter_map(|p| Some((p.pubkey, p.alias.clone()?)))
            .filter(|(_, alias)| label_of(alias).is_none())
            .collect();
        let new = now
            .iter()
            .filter(|(pk, alias)| self.aliases_without_name.get(*pk) != Some(*alias))
            .map(|(pk, alias)| (*pk, alias.clone()))
            .collect();
        self.aliases_without_name = now;
        new
    }

    fn names_generation(&self) -> NamesGeneration {
        (
            self.membership.as_ref().map(Membership::name_generation),
            self.route_table_v4.generation(),
        )
    }

    /// A peer was added: [`Self::refresh_names`], whatever the generations
    /// say. Members arrive as fast as others make them.
    fn names_changed(&mut self) {
        self.names_dirty = true;
        self.refresh_names();
    }

    /// Rebuild the name table if a name, the owner of a mesh IPv4 or an
    /// IPv4 route changed: at once while the table is small, else at most
    /// every [`NAME_REBUILD_MIN_MS`], the rest left to the next tick. Most
    /// gossip (digests, pulls, records already held) changes nothing, and
    /// any member can send it.
    pub(super) fn refresh_names(&mut self) {
        if self.names_generation() != self.names_seen {
            self.names_dirty = true;
        }
        if self.names_dirty
            && (self.name_table.len() <= NAME_REBUILD_INLINE_MAX
                || self.last_tick_ms.saturating_sub(self.names_built_ms) >= NAME_REBUILD_MIN_MS)
        {
            self.rebuild_name_table();
        }
    }

    /// Rename this node's local device name, updating `NameTable`, metrics, and
    /// returning sealed gossip broadcast datagrams for all `Established` peers (#383),
    /// each with the peer it is for.
    pub fn rename_local(
        &mut self,
        new_name: &str,
        now_ms: u64,
    ) -> Result<(String, Vec<(NodeId, EgressDatagram)>), String> {
        if let Some(m) = self.membership.as_mut() {
            let (validated, gossip_msg) = m.rename(new_name, now_ms).map_err(|e| e.to_string())?;
            self.local_device_name = Some(validated.clone());
            self.rename_count = self.rename_count.saturating_add(1);
            // Every shard applies a reload; the shared counter counts it once.
            if self.shard_id == 0 {
                self.metrics.record_name_rename();
            }
            self.rebuild_name_table();

            let mut out = Vec::new();
            // As other gossip: a larger frame would not fit a QUIC datagram.
            let target_bucket = self.control_bucket();
            for peer_idx in 0..self.peers.len() {
                let relay = self.peers[peer_idx].relay;
                let peer_ep = self.peers[peer_idx].endpoint;
                let node = self.peers[peer_idx].node;
                let bytes = {
                    let Some(est) = self.peers[peer_idx].state.as_established_mut() else {
                        continue;
                    };
                    match gossip::seal_gossip_reply(est, &gossip_msg, target_bucket) {
                        Some(b) => b,
                        None => continue,
                    }
                };
                if relay {
                    if let Some(mut d) = self.relay_wrap(peer_idx, bytes) {
                        d.df_clear = true;
                        out.push((node, d));
                    }
                } else if let Some(dst) = peer_ep {
                    out.push((
                        node,
                        EgressDatagram {
                            fate: 0,
                            dst,
                            bytes,
                            df_clear: true,
                        },
                    ));
                }
            }
            self.metrics
                .update_shard_peer_stats(self.shard_id, self.list_peers());
            Ok((validated, out))
        } else {
            let validated = validate_own_label(new_name, &self.local_node_id)
                .map_err(|e| format!("invalid device name: {e}"))?;
            if let Some(last) = self.last_static_rename_ms {
                let elapsed = now_ms.saturating_sub(last);
                if elapsed < crate::membership::RENAME_COOLDOWN_MS {
                    return Err(crate::membership::RenameError::RateLimited {
                        retry_after_ms: crate::membership::RENAME_COOLDOWN_MS - elapsed,
                    }
                    .to_string());
                }
            }
            self.local_device_name = Some(validated.clone());
            self.last_static_rename_ms = Some(now_ms);
            self.rename_count = self.rename_count.saturating_add(1);
            // Every shard applies a reload; the shared counter counts it once.
            if self.shard_id == 0 {
                self.metrics.record_name_rename();
            }
            self.rebuild_name_table();
            self.metrics
                .update_shard_peer_stats(self.shard_id, self.list_peers());
            Ok((validated, Vec::new()))
        }
    }

    /// Evaluates if the current membership certificate is due for renewal (>= 70% of TTL elapsed).
    pub fn check_cert_rotation(&self, now_secs: u64) -> Option<bool> {
        let _server = self.threshold_ca_server?;
        let m = self.membership.as_ref()?;
        let cert = m.own_cert();
        let total_ttl = cert.not_after.saturating_sub(cert.not_before);
        if total_ttl == 0 {
            return Some(false);
        }
        let elapsed = now_secs.saturating_sub(cert.not_before);
        Some(elapsed.saturating_mul(10) >= total_ttl.saturating_mul(7))
    }

    /// Sets the `--cert` file that overrides the config's `cert=` on reload.
    pub fn set_cert_override(&mut self, path: Option<std::path::PathBuf>) {
        self.cert_override = path;
    }

    /// Sets the `cert=` file a renewed certificate is saved to.
    pub fn set_cert_path(&mut self, path: Option<std::path::PathBuf>) {
        self.cert_path = path;
    }

    /// Starts renewing this node's certificate with the online threshold CA,
    /// on a thread of its own: the data plane keeps running while the CA
    /// answers. [`poll_cert_renewal`](Self::poll_cert_renewal) installs the
    /// result.
    pub fn start_cert_renewal(&mut self) -> Result<(), String> {
        let ca_server = self
            .threshold_ca_server
            .ok_or_else(|| "no threshold CA server configured".to_string())?;
        let membership = self
            .membership
            .as_ref()
            .ok_or_else(|| "membership directory is not enabled".to_string())?;
        let own_cert = membership.own_cert().clone();
        let signing_key = ed25519_dalek::SigningKey::from_bytes(membership.own_sign_priv());
        let ca_pubkeys = membership.ca_pubkeys().to_vec();
        self.cert_renewal
            .start(ca_server, signing_key, own_cert, ca_pubkeys)
    }

    /// Whether a renewed certificate is still being saved to `cert=`;
    /// `poll_cert_renewal` collects the result.
    pub fn cert_save_in_progress(&self) -> bool {
        self.cert_renewal.save_in_progress()
    }

    /// Installs a finished renewal, if one has finished; returns whether one
    /// had. Never blocks. A failure schedules a retry after a jittered
    /// back-off (5 s doubling to 5 min) and is logged once per distinct error.
    /// Also collects a finished save of an earlier renewal.
    pub fn poll_cert_renewal(&mut self, now_ms: u64) -> bool {
        self.cert_renewal.poll_save();
        let Some(result) = self.cert_renewal.poll() else {
            return false;
        };
        match result.and_then(|cert| self.install_renewed_cert(cert)) {
            Ok(not_after) => {
                let after_failures = self.cert_renewal.last_error.is_some();
                self.cert_renewal.succeeded();
                self.metrics.record_cert_renewal(not_after);
                eprintln!(
                    "yipd: certificate renewed, valid until {not_after} (unix){}",
                    if after_failures {
                        ", after earlier failures"
                    } else {
                        ""
                    }
                );
            }
            Err(e) => self.note_cert_renewal_failure(now_ms, e),
        }
        true
    }

    fn note_cert_renewal_failure(&mut self, now_ms: u64, error: String) {
        let jitter = self.junk_rng.gen_range(0, 200);
        self.metrics.record_cert_renewal_failure();
        if self.cert_renewal.failed(now_ms, error.clone(), jitter) {
            eprintln!(
                "yipd: certificate renewal failed (retrying in {} s): {error}",
                self.cert_renewal.retry_in_ms(now_ms).div_ceil(1000)
            );
        }
    }

    /// Checks a certificate the CA returned, makes it this node's (a new
    /// signed record, which gossip and rendezvous carry from here on) and
    /// saves it to the `cert=` file. Returns its expiry.
    fn install_renewed_cert(&mut self, cert: yip_membership::Cert) -> Result<u64, String> {
        let membership = self
            .membership
            .as_mut()
            .ok_or_else(|| "membership directory is not enabled".to_string())?;
        let own = membership.own_cert();
        // The connection to the CA is not authenticated: trust only what
        // this node's CA keys sign, for this node, with the key its
        // records are signed with.
        let member = own.member_pubkey;
        if cert.member_pubkey != member || cert.member_sign_pubkey != own.member_sign_pubkey {
            return Err("the CA returned a certificate for other keys".into());
        }
        let now = now_secs();
        if !membership.verify_cert(&cert, &member, now) {
            return Err("the CA returned a certificate that does not verify".into());
        }
        // A renewal is newly issued for what the current cert holds. Without
        // this, anyone on the path could answer with the cert the node just
        // sent, or an older one of its own, and it would count as renewed
        // while the real one ran out.
        if cert.not_before <= own.not_before {
            return Err("the CA returned a certificate no newer than the current one".into());
        }
        if cert.tags != own.tags {
            return Err("the CA returned a certificate with other tags".into());
        }
        // verify_cert allows clock skew; a renewal already expired here is
        // of no use, and would be saved over a working one.
        if cert.not_after <= now {
            return Err("the CA returned a certificate that has already expired".into());
        }
        // Never overwrite a longer-lived working certificate with one that
        // expires sooner (or at the same time), preventing an on-path attacker
        // from forcing premature expiration and renewal lockout (#433).
        if cert.not_after <= own.not_after {
            return Err("the CA returned a certificate that does not extend validity".into());
        }
        if let Some(warning) = cert_renewal::shortened_warning(
            cert.not_after.saturating_sub(cert.not_before),
            self.cert_renewal.lifetime_secs,
        ) {
            eprintln!("yipd: {warning}");
        }
        let not_after = cert.not_after;
        let _record = membership.update_own_cert(cert.clone());
        if let Some(pinned) = cert.device_name() {
            self.local_device_name = Some(pinned.to_owned());
        }
        if let Some(path) = &self.cert_path {
            self.cert_renewal.queue_save(path.clone(), cert);
        }
        self.rebuild_name_table();
        Ok(not_after)
    }

    /// Attach the background `yip-ctrl` resumable netmap sync client (#370).
    pub fn set_ctrl_sync(&mut self, client: Option<crate::ctrl_client::CtrlSyncClient>) {
        self.ctrl_sync = client;
    }

    /// Install this node's routes on `device` and keep them there: static
    /// `allowed_ips`, configured peers, and the controller's. Nothing else in
    /// yipd puts a route in the kernel. Call it once the device is up and has
    /// its addresses; a manager built in a test never touches the host's
    /// routes. Does nothing on a worker shard. `listen` is where peers send
    /// to; `mesh_prefix` also routes `fd00::/8`.
    pub fn start_route_sync(
        &mut self,
        device: &str,
        listen: crate::ctrl_routes::exit::Listen,
        mesh_prefix: bool,
    ) {
        let ip = Box::new(crate::ctrl_routes::IpCommand::default());
        self.start_route_sync_on(ip, device, listen, mesh_prefix);
    }

    pub(crate) fn start_route_sync_on(
        &mut self,
        ip: Box<dyn crate::ctrl_routes::Ip>,
        device: &str,
        listen: crate::ctrl_routes::exit::Listen,
        mesh_prefix: bool,
    ) {
        if self.shard_id != 0 || device.is_empty() || self.ctrl_route_sync.is_some() {
            return;
        }
        if self.require_exit {
            eprintln!("yipd: {}", crate::ctrl_routes::REQUIRE_EXIT_LIMIT);
        }
        self.mesh_prefix_route = mesh_prefix;
        self.sync_kernel_routes();
        let wanted = self.wanted_routes.clone();
        let metrics = std::sync::Arc::clone(&self.metrics);
        match crate::ctrl_routes::RouteSync::start(ip, device.into(), listen, wanted, metrics) {
            Ok(rs) => self.ctrl_route_sync = Some(rs),
            Err(e) => eprintln!("yipd: {e}; no routes will reach the kernel"),
        }
    }

    /// What the operator should know about routes that are in, for `yipctl
    /// status`.
    pub fn route_warnings(&self) -> Vec<String> {
        let Some(sync) = &self.ctrl_route_sync else {
            return Vec::new();
        };
        let left = sync.leftover();
        let left = (!left.is_empty())
            .then(|| crate::ctrl_routes::leftover_warning(&left, &self.device_name));
        left.into_iter().chain(sync.notes()).collect()
    }

    /// Each family's exit, for `yipctl status`. Empty if there is none and
    /// none is wanted.
    pub fn exits(&self) -> Vec<yip_proto::control::ExitStatus> {
        let sync = self.ctrl_route_sync.as_ref();
        sync.map(|rs| rs.exits()).unwrap_or_default()
    }

    /// `exit_local=` and `require_exit=`, at start and at a reload.
    pub fn set_exit_options(&mut self, local: Vec<crate::ctrl_routes::Route>, require: bool) {
        self.exit_local = local;
        self.require_exit = require;
    }

    /// Wanted routes that are not in the kernel, and why, for `yipctl
    /// status`.
    pub fn routes_not_installed(&self) -> Vec<crate::control::RouteNotInstalled> {
        let sync = self.ctrl_route_sync.iter();
        sync.flat_map(|rs| rs.refused())
            .map(|(route, reason)| crate::control::RouteNotInstalled { route, reason })
            .collect()
    }

    /// For `status` (#464): with a controller, the key its map is verified
    /// against (hex); with no key, `unverified`, or `refused` under
    /// `control_require_signed_map`; `None` without a controller.
    pub fn netmap_key_status(&self) -> Option<String> {
        let client = self.ctrl_sync.as_ref()?;
        Some(match client.netmap_key() {
            Some(k) => crate::config::hex_encode(&k),
            None if client.requires_signed_map() => "refused".into(),
            None => "unverified".into(),
        })
    }

    /// Accept default routes (`0.0.0.0/0`, `::/0`) from the controller.
    pub fn set_ctrl_allow_exit(&mut self, allow: bool) {
        self.ctrl_allow_exit = allow;
    }

    /// Prefixes outside the mesh pool accepted from the controller
    /// (`control_accept_routes=`).
    pub fn set_ctrl_accept_routes(&mut self, v4: Vec<(Ipv4Addr, u8)>, v6: Vec<(Ipv6Addr, u8)>) {
        self.ctrl_accept_v4 = v4;
        self.ctrl_accept_v6 = v6;
    }

    /// Domains whose nameservers the controller may choose
    /// (`control_accept_split_dns=`).
    pub fn set_ctrl_accept_split_dns(&mut self, domains: Vec<String>) {
        self.ctrl_accept_split_dns = domains;
    }

    /// Whether `--accept-dns` was given.
    pub fn set_accept_dns(&mut self, accept: bool) {
        self.accept_dns = accept;
    }

    /// The controller's split-DNS rules that this node accepts. Logs the
    /// domains of the others when they change.
    pub(crate) fn accepted_ctrl_split_dns(&mut self) -> Vec<yip_dns::split::SplitDnsRule> {
        let (accepted, refused): (Vec<_>, Vec<_>) =
            self.ctrl_split_dns.iter().cloned().partition(|rule| {
                self.ctrl_accept_split_dns
                    .iter()
                    .any(|d| yip_dns::split::is_subdomain_or_equal(&rule.domain, d))
            });
        let refused: Vec<String> = refused.into_iter().map(|r| r.domain).collect();
        if refused != self.refused_split_dns {
            if let Some(line) = refused_split_dns_notice(&refused) {
                eprintln!("{line}");
            }
            self.refused_split_dns = refused;
        }
        accepted
    }

    /// The kernel routes this node wants.
    pub fn ctrl_desired_routes(&self) -> &std::collections::BTreeSet<crate::ctrl_routes::Route> {
        &self.wanted_routes.tunnel
    }

    /// Whether `pk` is a peer the controller manages.
    pub fn is_ctrl_peer(&self, pk: &[u8; 32]) -> bool {
        self.ctrl_peers.contains(pk)
    }

    /// Drains any pending [`yip_proto::ctrl::NetmapDelta`] updates from `yip-ctrl`
    /// and applies them live without restarting the tunnel. Never blocks.
    pub fn poll_ctrl_sync(&mut self) -> usize {
        let deltas = match self.ctrl_sync.as_mut() {
            Some(c) => c.poll_deltas(),
            None => return 0,
        };
        let count = deltas.len();
        for delta in deltas {
            if delta.keepalive {
                continue;
            }
            let _ = self.apply_netmap_delta(&delta);
        }
        count
    }

    /// Vets one `yip-ctrl` [`yip_proto::ctrl::NetmapDelta`] and applies it
    /// live: adds, updates and removes controller peers, refreshes the route
    /// tables, and hands kernel routes to the background route thread,
    /// without touching established sessions of unchanged peers. Returns the
    /// vetted delta; on shard 0 its upserts are queued for the workers.
    pub fn apply_netmap_delta(
        &mut self,
        delta: &yip_proto::ctrl::NetmapDelta,
    ) -> yip_proto::ctrl::NetmapDelta {
        self.release_ctrl_roots();
        let mut cut = HashMap::new();
        let vetted = self.vet(delta, &mut cut);
        self.log_ignored_ctrl_pq_keys(delta, &vetted);
        if !delta.keepalive {
            for p in &vetted.upsert_peers {
                if let Ok(pk) = crate::config::hex_to_32(&p.public_key) {
                    self.ctrl_cut.remove(&pk);
                }
            }
            self.ctrl_cut.extend(cut);
        }
        self.apply_vetted_netmap_delta(&vetted);
        if let Some(list) = &vetted.relays {
            self.set_relay_list(list, self.last_tick_ms);
        }
        if self.num_shards > 1 && self.shard_id == 0 {
            // Worker shards hold no CA keys: they get the vetted delta. Who
            // the controller drops, and whether each is released or
            // removed, shard 0 decided: `CtrlPeerReleased` and `PeerRemoval`
            // are queued ahead of this, so the workers get only the
            // upserts.
            // Only peers shard 0 holds as the controller's after applying
            // it: one its own `add_peer` refused (a duplicate alias, say) is
            // not the workers' to keep.
            let mut fwd = vetted.clone();
            fwd.remove_peers.clear();
            fwd.full_snapshot = false;
            fwd.upsert_peers.retain(|p| {
                crate::config::hex_to_32(&p.public_key)
                    .is_ok_and(|pk| self.ctrl_peers.contains(&pk))
            });
            // With the IPv4 routes each may use (a mesh IPv4's `/32` only
            // for its owner; workers hold no directory), so a worker
            // applies the delta and its checks as one.
            let mut checked_v4 = Vec::new();
            for p in &fwd.upsert_peers {
                if let Ok(pk) = crate::config::hex_to_32(&p.public_key) {
                    let routes = self.ctrl_v4_usable(&pk);
                    self.ctrl_v4_checked.insert(pk, routes.clone());
                    checked_v4.push((pk, routes));
                }
            }
            self.shard_msgs
                .push(crate::sharding::ShardMsg::NetmapDelta(Box::new(
                    crate::sharding::ShardDelta {
                        delta: fwd,
                        checked_v4,
                    },
                )));
        }
        vetted
    }

    /// Log, once per peer, a PQ key the controller listed that vetting
    /// dropped because the peer's certificate carries none: our dial to it
    /// then fails with only a generic handshake error.
    fn log_ignored_ctrl_pq_keys(
        &mut self,
        delta: &yip_proto::ctrl::NetmapDelta,
        vetted: &yip_proto::ctrl::NetmapDelta,
    ) {
        if self.membership.is_none() {
            return;
        }
        for v in &vetted.upsert_peers {
            if v.pq_public_key.is_some() {
                continue;
            }
            let listed = delta
                .upsert_peers
                .iter()
                .any(|p| p.public_key == v.public_key && p.pq_public_key.is_some());
            let Ok(pk) = crate::config::hex_to_32(&v.public_key) else {
                continue;
            };
            if listed && self.ctrl_pq_ignored.insert(pk) {
                eprintln!(
                    "yipd: ctrl: ignoring the PQ key the controller lists for {}: its \
                     certificate carries none; reissue its certificate with --pq-key",
                    &v.public_key[..8]
                );
            }
        }
    }

    /// Drops everything the controller may not decide (see [`crate::ctrl_policy`]):
    /// static peers, peers without a valid CA certificate in a CA-backed mesh,
    /// and routes outside what the policy allows. Each kept peer's routes end
    /// up in `routes_v4` / `routes_v6`, already checked.
    pub fn vet_netmap_delta(
        &self,
        delta: &yip_proto::ctrl::NetmapDelta,
    ) -> yip_proto::ctrl::NetmapDelta {
        self.vet(delta, &mut HashMap::new())
    }

    /// [`Self::vet_netmap_delta`], and the full tunnels it cut.
    fn vet(
        &self,
        delta: &yip_proto::ctrl::NetmapDelta,
        cut: &mut HashMap<[u8; 32], Cut>,
    ) -> yip_proto::ctrl::NetmapDelta {
        use crate::ctrl_policy::{cert_grants_v4, filter_v4, filter_v6, RouteLimits};
        let mut out = yip_proto::ctrl::NetmapDelta {
            rev: delta.rev,
            full_snapshot: delta.full_snapshot,
            self_ipv4: delta.self_ipv4.clone(),
            self_ipv6: delta.self_ipv6.clone(),
            upsert_peers: Vec::new(),
            remove_peers: Vec::new(),
            keepalive: delta.keepalive,
            // Checked where it is used (`set_relay_list`); workers ignore it.
            relays: delta.relays.clone(),
            dns: None,
        };
        if delta.keepalive {
            return out;
        }
        let limits = RouteLimits {
            allow_exit: self.ctrl_allow_exit,
            own_v4: self.local_ipv4.map(|(ip, _)| ip),
            own_v6: vec![node_addr(&self.local_pub)],
            pool_v4: self.local_ipv4.map(|(ip, p)| (ip, p.min(32))),
            accept_v4: self.ctrl_accept_v4.clone(),
            accept_v6: self.ctrl_accept_v6.clone(),
        };
        let removed: HashSet<[u8; 32]> = delta
            .remove_peers
            .iter()
            .filter_map(|h| crate::config::hex_to_32(h).ok())
            .collect();
        // Prefixes held by others: static config always; the controller's own
        // only when this delta builds on them (not a full snapshot).
        let mut held_v4: Vec<(Ipv4Addr, u8)> =
            self.static_allowed_v4.values().flatten().copied().collect();
        let mut held_v6: Vec<(Ipv6Addr, u8)> =
            self.static_allowed_v6.values().flatten().copied().collect();
        let upserted: HashSet<[u8; 32]> = delta
            .upsert_peers
            .iter()
            .filter_map(|p| crate::config::hex_to_32(&p.public_key).ok())
            .collect();
        if !delta.full_snapshot {
            for (pk, r) in &self.ctrl_routes_v4 {
                if !removed.contains(pk) && !upserted.contains(pk) {
                    held_v4.extend(r.iter().copied());
                }
            }
            for (pk, r) in &self.ctrl_routes_v6 {
                if !removed.contains(pk) && !upserted.contains(pk) {
                    held_v6.extend(r.iter().copied());
                }
            }
        }

        let ca_mesh = self.membership.is_some();
        let now = now_secs();
        let mut seen: HashSet<[u8; 32]> = HashSet::new();
        for peer in &delta.upsert_peers {
            let Ok(pk) = crate::config::hex_to_32(&peer.public_key) else {
                continue;
            };
            if pk == self.local_pub || !seen.insert(pk) {
                continue;
            }
            if self.configured_locally(&pk) {
                eprintln!(
                    "yipd: ctrl: ignoring {} (configured locally)",
                    &peer.public_key[..8]
                );
                continue;
            }
            let mut granted = None;
            let mut pq_from_cert = None;
            if ca_mesh {
                let cert = peer
                    .cert_hex
                    .as_deref()
                    .and_then(|h| crate::ctrl_client::decode_hex(h).ok())
                    .and_then(|b| yip_membership::Cert::decode(&b));
                let valid = cert.filter(|c| {
                    self.membership
                        .as_ref()
                        .is_some_and(|m| m.verify_cert(c, &pk, now))
                });
                let Some(cert) = valid else {
                    eprintln!(
                        "yipd: ctrl: dropping {}: no CA certificate that verifies",
                        &peer.public_key[..8]
                    );
                    if self.ctrl_peers.contains(&pk) {
                        out.remove_peers.push(peer.public_key.clone());
                    }
                    continue;
                };
                granted = Some(cert_grants_v4(&cert));
                pq_from_cert = cert.pq_encaps_key().map(crate::config::hex_encode);
            }

            let mut claimed_v4 = Vec::new();
            if let Some(ref ip4) = peer.ipv4 {
                if let Ok(c) = crate::config::parse_ipv4_cidr(ip4) {
                    // The pool lease is a host address, whatever prefix it carries.
                    claimed_v4.push((c.0, 32));
                }
            }
            claimed_v4.extend(
                peer.routes_v4
                    .iter()
                    .filter_map(|r| crate::config::parse_ipv4_cidr(r).ok()),
            );
            let crypto_v6 = node_addr(&pk);
            let mut claimed_v6 = Vec::new();
            if let Ok((ip6, p6)) = crate::config::parse_ipv6_cidr(&peer.ipv6) {
                if ip6 != crypto_v6 || p6 != 128 {
                    claimed_v6.push((ip6, p6));
                }
            }
            claimed_v6.extend(
                peer.routes_v6
                    .iter()
                    .filter_map(|r| crate::config::parse_ipv6_cidr(r).ok()),
            );
            let (kept_v4, mut dropped) =
                filter_v4(&claimed_v4, granted.as_deref(), &held_v4, &limits);
            let (kept_v6, dropped_v6) = filter_v6(&claimed_v6, ca_mesh, &held_v6, &limits);
            dropped.extend(dropped_v6);
            for d in &dropped {
                eprintln!("yipd: ctrl: not routing {d} to {}", &peer.public_key[..8]);
            }
            if let Some(c) = self.cut_exit(
                (&claimed_v4, &claimed_v6),
                (&kept_v4, &kept_v6),
                dropped.first(),
            ) {
                cut.insert(pk, c);
            }
            held_v4.extend(kept_v4.iter().copied());
            held_v6.extend(kept_v6.iter().copied());

            let mut v = peer.clone();
            v.ipv4 = None;
            v.ipv6 = format!("{crypto_v6}/128");
            v.routes_v4 = kept_v4.iter().map(|(ip, p)| format!("{ip}/{p}")).collect();
            v.routes_v6 = kept_v6.iter().map(|(ip, p)| format!("{ip}/{p}")).collect();
            if ca_mesh {
                // Only the verified certificate vouches for a PQ key: one
                // the controller sends that the certificate does not carry
                // is ignored.
                v.pq_public_key = pq_from_cert;
            }
            out.upsert_peers.push(v);
        }
        for h in &delta.remove_peers {
            if let Ok(pk) = crate::config::hex_to_32(h) {
                if self.ctrl_peers.contains(&pk)
                    && !self.configured_locally(&pk)
                    && !out.remove_peers.contains(h)
                {
                    out.remove_peers.push(h.clone());
                }
            }
        }
        if let Some(ref dns_cfg) = delta.dns {
            let mut self_ips = vec![
                std::net::IpAddr::V6(node_addr(&self.local_pub)),
                std::net::IpAddr::V4(Ipv4Addr::LOCALHOST),
                std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)),
                std::net::IpAddr::V4(Ipv4Addr::new(127, 0, 0, 54)),
            ];
            if let Some((ip4, _)) = self.local_ipv4 {
                self_ips.push(std::net::IpAddr::V4(ip4));
            }
            if let Some(listen) = self.configured_dns_listen {
                self_ips.push(listen.ip());
            }
            if let Some(listen) = self
                .dns_handle
                .as_ref()
                .and_then(|h| h.actual_listen_addr())
            {
                self_ips.push(listen.ip());
            }
            let mesh_name = dns_cfg
                .mesh_name
                .as_deref()
                .and_then(|n| yip_membership::names::validate_label(n).ok());
            let mut seen_domains = HashSet::new();
            let mut vetted_rules = Vec::with_capacity(
                dns_cfg
                    .split_dns
                    .len()
                    .min(yip_dns::split::MAX_SPLIT_DNS_RULES),
            );
            for rule in &dns_cfg.split_dns {
                if vetted_rules.len() >= yip_dns::split::MAX_SPLIT_DNS_RULES {
                    break;
                }
                let Ok(domain) = yip_dns::split::validate_domain(&rule.domain) else {
                    continue;
                };
                if !seen_domains.insert(domain.clone()) {
                    continue;
                }
                let mut seen_ups = HashSet::new();
                let mut upstreams = Vec::with_capacity(
                    rule.upstreams
                        .len()
                        .min(yip_dns::split::MAX_SPLIT_DNS_UPSTREAMS),
                );
                for raw in &rule.upstreams {
                    if upstreams.len() >= yip_dns::split::MAX_SPLIT_DNS_UPSTREAMS {
                        break;
                    }
                    let Ok(addr) = yip_dns::split::parse_and_validate_upstream(raw, &self_ips)
                    else {
                        continue;
                    };
                    if seen_ups.insert(addr) {
                        upstreams.push(addr.to_string());
                    }
                }
                if upstreams.is_empty() {
                    continue;
                }
                vetted_rules.push(yip_proto::ctrl::CtrlSplitDnsRule { domain, upstreams });
            }
            out.dns = Some(yip_proto::ctrl::CtrlDnsConfig {
                mesh_name,
                split_dns: vetted_rules,
            });
        }
        out
    }

    /// If vetting took a piece out of a full tunnel: the pieces it left. They
    /// stay out too, or half the internet would go into the tunnel and half
    /// would not.
    fn cut_exit(&self, claimed: Cidrs<'_>, kept: Cidrs<'_>, why: Option<&String>) -> Option<Cut> {
        use crate::ctrl_routes::{withhold, Route};
        let set = |(v4, v6): Cidrs<'_>| {
            let v4 = v4.iter().map(|&(ip, p)| Route::v4(ip, p));
            v4.chain(v6.iter().map(|&(ip, p)| Route::v6(ip, p)))
                .collect::<std::collections::BTreeSet<Route>>()
        };
        let mesh = self.local_ipv4.map(|(ip, p)| Route::v4(ip, p));
        let wide = withhold(&Default::default(), &set(claimed), mesh);
        let (left, gone): (std::collections::BTreeSet<Route>, Vec<Route>) = {
            let kept = set(kept);
            let left = wide.intersection(&kept).copied().collect();
            (left, wide.difference(&kept).copied().collect())
        };
        let gone = gone.first()?;
        // One family's hole is not the other's.
        let left: std::collections::BTreeSet<Route> = left
            .into_iter()
            .filter(|r| r.is_v4() == gone.is_v4())
            .collect();
        let why = why.map_or("refused", String::as_str);
        (!left.is_empty()).then(|| {
            let why = format!("part of a full tunnel that cannot be complete ({why})");
            (left, why)
        })
    }

    /// Applies a delta [`Self::vet_netmap_delta`] already vetted. Worker shards
    /// call this with what shard 0 forwards.
    pub fn apply_vetted_netmap_delta(&mut self, delta: &yip_proto::ctrl::NetmapDelta) {
        self.apply_vetted_netmap_delta_checked(delta, &[]);
    }

    /// Worker shard: apply the delta shard 0 forwarded, with the IPv4
    /// routes shard 0 checked for each peer in it, and rebuild the route
    /// table once.
    pub fn apply_shard_delta(&mut self, d: &crate::sharding::ShardDelta) {
        self.apply_vetted_netmap_delta_checked(&d.delta, &d.checked_v4);
    }

    fn apply_vetted_netmap_delta_checked(
        &mut self,
        delta: &yip_proto::ctrl::NetmapDelta,
        checked_v4: &[crate::sharding::CheckedV4],
    ) {
        if delta.keepalive {
            return;
        }
        // One name table for the whole delta, not one per peer.
        self.names_hold = true;
        if delta.full_snapshot {
            let keep: HashSet<[u8; 32]> = delta
                .upsert_peers
                .iter()
                .filter_map(|p| crate::config::hex_to_32(&p.public_key).ok())
                .collect();
            let gone: Vec<[u8; 32]> = self
                .ctrl_peers
                .iter()
                .filter(|pk| !keep.contains(*pk))
                .copied()
                .collect();
            for pk in gone {
                self.forget_ctrl_peer(&pk);
            }
        }
        for pk_hex in &delta.remove_peers {
            if let Ok(pk) = crate::config::hex_to_32(pk_hex) {
                if self.ctrl_peers.contains(&pk) {
                    self.forget_ctrl_peer(&pk);
                }
            }
        }

        for peer in &delta.upsert_peers {
            let Ok(pk) = crate::config::hex_to_32(&peer.public_key) else {
                continue;
            };
            if pk == self.local_pub {
                continue;
            }
            let endpoint = peer
                .endpoint
                .as_deref()
                .and_then(|s| s.parse::<SocketAddr>().ok());
            if endpoint.is_some_and(|ep| !self.raw_endpoint_available(ep)) {
                continue;
            }
            let pq_public_key = peer
                .pq_public_key
                .as_deref()
                .and_then(|h| crate::ctrl_client::decode_hex(h).ok());

            match self.index_of_pubkey(&pk) {
                // Configured locally (by the operator, the config file or
                // the root set): the controller does not touch it, even if
                // it listed it before.
                Some(_) if self.configured_locally(&pk) => continue,
                Some(idx) if self.ctrl_peers.contains(&pk) => {
                    if let Some(ep) = endpoint {
                        if self.peers[idx].endpoint != Some(ep) {
                            self.point_at_configured_endpoint(idx, ep);
                        }
                    }
                    self.set_ctrl_name_pq(idx, peer.name.as_ref(), pq_public_key);
                }
                // Discovered through the mesh: the controller's entry takes
                // it over.
                Some(idx) => {
                    self.ctrl_peers.insert(pk);
                    self.ctrl_adopted.insert(
                        pk,
                        CtrlAdoption {
                            pq_public_key: self.peers[idx].pq_public_key.clone(),
                            ..CtrlAdoption::default()
                        },
                    );
                    if let Some(ep) = endpoint {
                        self.peers[idx].configured_endpoint = true;
                        self.dial_candidates.remove(&pk);
                        self.dir_endpoints.remove(&pk);
                        if self.peers[idx].endpoint != Some(ep) {
                            self.point_at_configured_endpoint(idx, ep);
                        }
                    }
                    self.set_ctrl_name_pq(idx, peer.name.as_ref(), pq_public_key);
                }
                None => {
                    if self
                        .add_peer(PeerConfig {
                            public_key: pk,
                            endpoint,
                            alias: None,
                            kem: None,
                            pq_public_key,
                        })
                        .is_err()
                    {
                        continue;
                    }
                    self.ctrl_peers.insert(pk);
                    if let Some(p) = self.peers.last_mut() {
                        p.ctrl_name = peer.name.as_deref().and_then(clean_ctrl_name);
                    }
                }
            }

            let v4: Vec<(Ipv4Addr, u8)> = peer
                .routes_v4
                .iter()
                .filter_map(|r| crate::config::parse_ipv4_cidr(r).ok())
                .collect();
            if v4.is_empty() {
                self.ctrl_routes_v4.remove(&pk);
            } else {
                self.ctrl_routes_v4.insert(pk, v4);
            }
            // Until the check that comes with it (a worker), or is sent.
            self.ctrl_v4_checked.remove(&pk);
            let v6: Vec<(Ipv6Addr, u8)> = peer
                .routes_v6
                .iter()
                .filter_map(|r| crate::config::parse_ipv6_cidr(r).ok())
                .collect();
            if v6.is_empty() {
                self.ctrl_routes_v6.remove(&pk);
            } else {
                self.ctrl_routes_v6.insert(pk, v6);
            }
            if let Some(m) = self.membership.as_ref() {
                if let Some(cert) = peer
                    .cert_hex
                    .as_deref()
                    .and_then(|h| crate::ctrl_client::decode_hex(h).ok())
                    .and_then(|b| Cert::decode(&b))
                    .filter(|c| m.verify_cert(c, &pk, now_secs()))
                {
                    if let Some(cert_name) = cert.device_name() {
                        let entry = CtrlCertName {
                            name: cert_name.to_owned(),
                            seniority: cert.name_seniority(),
                            ipv4: cert.node_ipv4().map(|(ip, _)| ip),
                            not_before: cert.not_before,
                            not_after: cert.not_after,
                        };
                        self.ctrl_cert_names.insert(pk, entry);
                    } else {
                        self.ctrl_cert_names.remove(&pk);
                    }
                } else {
                    self.ctrl_cert_names.remove(&pk);
                }
            } else {
                self.ctrl_cert_names.remove(&pk);
            }
        }
        for (pk, routes) in checked_v4 {
            if self.ctrl_peers.contains(pk) {
                self.ctrl_v4_checked.insert(*pk, routes.clone());
            }
        }

        if let Some(ref dns_cfg) = delta.dns {
            self.ctrl_mesh_name = dns_cfg
                .mesh_name
                .as_deref()
                .and_then(|n| yip_membership::names::validate_label(n).ok());
            let mut rules = Vec::with_capacity(
                dns_cfg
                    .split_dns
                    .len()
                    .min(yip_dns::split::MAX_SPLIT_DNS_RULES),
            );
            for rule in &dns_cfg.split_dns {
                if rules.len() >= yip_dns::split::MAX_SPLIT_DNS_RULES {
                    break;
                }
                let Ok(domain) = yip_dns::split::validate_domain(&rule.domain) else {
                    continue;
                };
                let mut upstreams = Vec::with_capacity(
                    rule.upstreams
                        .len()
                        .min(yip_dns::split::MAX_SPLIT_DNS_UPSTREAMS),
                );
                for raw in &rule.upstreams {
                    if upstreams.len() >= yip_dns::split::MAX_SPLIT_DNS_UPSTREAMS {
                        break;
                    }
                    if let Ok(addr) = yip_dns::split::parse_and_validate_upstream(raw, &[]) {
                        if !upstreams.contains(&addr) {
                            upstreams.push(addr);
                        }
                    }
                }
                if upstreams.is_empty() {
                    continue;
                }
                rules.push(yip_dns::split::SplitDnsRule {
                    domain,
                    upstreams,
                    origin: yip_dns::split::RuleOrigin::Controller,
                });
            }
            self.ctrl_split_dns = rules;
        }

        self.refresh_allowed_ips();
        self.sync_kernel_routes();
        self.names_hold = false;
        self.rebuild_name_table();
        self.metrics
            .update_shard_peer_stats(self.shard_id, self.list_peers());
    }

    /// The controller dropped `pk`. A peer it added goes; one it took over
    /// from mesh discovery stays, with its session, and only loses what the
    /// controller gave it (routes, a pinned endpoint): discovery moves it
    /// again.
    fn forget_ctrl_peer(&mut self, pk: &[u8; 32]) {
        if self.ctrl_adopted.contains_key(pk) {
            let _ = self.release_ctrl_peer(pk, None);
            return;
        }
        self.ctrl_routes_v4.remove(pk);
        self.ctrl_routes_v6.remove(pk);
        self.ctrl_cut.remove(pk);
        self.ctrl_cert_names.remove(pk);
        self.ctrl_peers.remove(pk);
        let _ = self.remove_peer(pk);
    }

    /// Hand `pk` back from the controller: its controller routes and pinned
    /// endpoint go, the peer and its session stay. A peer it took over gets
    /// back the PQ key it had, unless something else has changed it since
    /// (its alias was never the controller's); `endpoint` (a root's, from the signed root set) replaces
    /// the controller's. Does nothing for a peer the controller does not
    /// hold, so a late `ShardMsg::CtrlPeerReleased` cannot touch a peer
    /// removed and added again since.
    ///
    /// The controller's name for it goes too; the caller rebuilds the name
    /// table.
    fn release_ctrl_peer(&mut self, pk: &[u8; 32], endpoint: Option<SocketAddr>) -> bool {
        if !self.ctrl_peers.remove(pk) {
            return false;
        }
        self.ctrl_routes_v4.remove(pk);
        self.ctrl_routes_v6.remove(pk);
        self.drop_ctrl_names(pk);
        let adoption = self.ctrl_adopted.remove(pk);
        let Some(idx) = self.index_of_pubkey(pk) else {
            self.tell_workers_released(pk, endpoint);
            return true;
        };
        self.peers[idx].configured_endpoint = false;
        if let Some(a) = adoption {
            if a.ctrl_pq_public_key.as_ref() == Some(&self.peers[idx].pq_public_key) {
                self.peers[idx].pq_public_key = a.pq_public_key;
            }
        }
        if let Some(ep) = endpoint {
            if self.peers[idx].endpoint != Some(ep) {
                self.point_at_configured_endpoint(idx, ep);
            }
        }
        self.tell_workers_released(pk, endpoint);
        true
    }

    /// Shard 0 decides what the controller owns; workers follow: tell them
    /// `pk` is no longer the controller's, with the alias and PQ key it has
    /// here now, final for the change that released it (a release, the
    /// operator's `add-peer`, a reload that lists it).
    fn tell_workers_released(&mut self, pk: &[u8; 32], endpoint: Option<SocketAddr>) {
        if self.num_shards > 1 && self.shard_id == 0 {
            let (alias, pq_public_key) = self
                .index_of_pubkey(pk)
                .map(|i| {
                    (
                        self.peers[i].alias.clone(),
                        self.peers[i].pq_public_key.clone(),
                    )
                })
                .unwrap_or_default();
            self.shard_msgs
                .push(crate::sharding::ShardMsg::CtrlPeerReleased {
                    peer_pk: *pk,
                    endpoint,
                    alias,
                    pq_public_key,
                });
        }
    }

    /// The IPv4 routes controller peer `pk` may use: its listed ones less
    /// any mesh IPv4 the directory gives to another member
    /// ([`Self::owned_v4_routes`]). A worker, which holds no directory,
    /// uses shard 0's result and nothing until it has one.
    fn ctrl_v4_usable(&self, pk: &[u8; 32]) -> Vec<(Ipv4Addr, u8)> {
        if self.shard_id != 0 {
            return self.ctrl_v4_checked.get(pk).cloned().unwrap_or_default();
        }
        self.ctrl_routes_v4
            .get(pk)
            .map(|r| self.owned_v4_routes(pk, r.clone()))
            .unwrap_or_default()
    }

    /// Shard 0: give the workers `pk`'s usable controller IPv4 routes.
    fn send_ctrl_v4(&mut self, pk: [u8; 32]) {
        let routes = self.ctrl_v4_usable(&pk);
        self.shard_msgs
            .push(crate::sharding::ShardMsg::CtrlRoutesV4 {
                peer_pk: pk,
                routes: routes.clone(),
            });
        self.ctrl_v4_checked.insert(pk, routes);
    }

    /// After the directory moved a mesh IPv4's owner: a controller listing
    /// does not override it. The route table is rebuilt with each
    /// controller peer's routes checked again, and the workers get a
    /// peer's set where it changed.
    pub(super) fn recheck_ctrl_v4_owners(&mut self) {
        if self.ctrl_routes_v4.is_empty() {
            return;
        }
        self.refresh_allowed_ips();
        if self.num_shards < 2 {
            return;
        }
        let mut pks: Vec<[u8; 32]> = self.ctrl_routes_v4.keys().copied().collect();
        pks.sort_unstable();
        for pk in pks {
            if self.ctrl_v4_checked.get(&pk) != Some(&self.ctrl_v4_usable(&pk)) {
                self.send_ctrl_v4(pk);
            }
        }
    }

    /// Worker shard: shard 0's checked IPv4 routes for controller peer `pk`
    /// (`ShardMsg::CtrlRoutesV4`).
    pub fn set_shard_ctrl_routes_v4(&mut self, pk: [u8; 32], routes: Vec<(Ipv4Addr, u8)>) {
        if !self.ctrl_peers.contains(&pk) {
            return;
        }
        self.ctrl_v4_checked.insert(pk, routes);
        self.refresh_allowed_ips();
    }

    /// `pk` became the operator's or the config file's: drop the
    /// controller's hold on it (routes, membership of `ctrl_peers`) and keep
    /// what the operator or config sets. Returns whether it held it.
    fn disown_ctrl_peer(&mut self, pk: &[u8; 32]) -> bool {
        self.drop_ctrl_names(pk);
        self.ctrl_v4_checked.remove(pk);
        // Controller routes exist only for peers in `ctrl_peers`.
        self.ctrl_routes_v4.remove(pk);
        self.ctrl_routes_v6.remove(pk);
        self.ctrl_adopted.remove(pk);
        self.ctrl_peers.remove(pk)
    }

    /// Forget the names the controller gave `pk`, its own and its
    /// certificate's. The operator's alias stays.
    fn drop_ctrl_names(&mut self, pk: &[u8; 32]) {
        self.ctrl_cert_names.remove(pk);
        if let Some(idx) = self.index_of_pubkey(pk) {
            self.peers[idx].ctrl_name = None;
        }
    }

    /// The controller sets its name for controller peer `idx`, and its PQ
    /// key; a peer it took over remembers the key, so handing it back can
    /// tell whether it is still the controller's.
    fn set_ctrl_name_pq(&mut self, idx: usize, name: Option<&String>, pq: Option<Vec<u8>>) {
        let pk = self.peers[idx].pubkey;
        if let Some(name) = name {
            self.peers[idx].ctrl_name = clean_ctrl_name(name);
        }
        // In a CA mesh the vetted listing carries the certificate's key, so
        // none means the certificate has none (a renewal may drop it): the
        // old key goes. Elsewhere none means the controller sent none.
        let ca_mesh = self.membership.is_some() || self.ca_keys_configured;
        if pq.is_some() || ca_mesh {
            if let Some(a) = self.ctrl_adopted.get_mut(&pk) {
                a.ctrl_pq_public_key = Some(pq.clone());
            }
            self.peers[idx].pq_public_key = pq;
        }
    }

    /// Worker shard: shard 0 released controller peer `pk`
    /// (`ShardMsg::CtrlPeerReleased`), pointing it at `endpoint` if given,
    /// and left it with `alias` and `pq_public_key`, which this shard takes
    /// as they are (it may have added the peer where shard 0 took it over).
    pub fn apply_ctrl_peer_released(
        &mut self,
        pk: &[u8; 32],
        endpoint: Option<SocketAddr>,
        alias: &Option<String>,
        pq_public_key: &Option<Vec<u8>>,
    ) {
        // Whether or not this shard still held it (a reload it applied
        // already released it here), the values are shard 0's, final.
        let _ = self.release_ctrl_peer(pk, endpoint);
        if let Some(i) = self.index_of_pubkey(pk) {
            self.peers[i].alias = alias.clone();
            self.peers[i].pq_public_key = pq_public_key.clone();
        }
        self.refresh_allowed_ips();
        self.sync_kernel_routes();
        self.rebuild_name_table();
    }

    /// Shard 0, before each controller delta: a controller peer that has
    /// since become a root of the signed root set is released (roots are
    /// never the controller's), on every shard. Workers hold no root set,
    /// so shard 0 tells them, ahead of the delta it forwards.
    fn release_ctrl_roots(&mut self) {
        let roots: Vec<([u8; 32], SocketAddr)> = self
            .membership
            .as_ref()
            .map(|m| {
                m.roots()
                    .iter()
                    .filter(|(pk, _)| self.ctrl_peers.contains(pk))
                    .copied()
                    .collect()
            })
            .unwrap_or_default();
        if roots.is_empty() {
            return;
        }
        for (pk, addr) in roots {
            eprintln!(
                "yipd: ctrl: {} is a root now; the controller no longer manages it",
                &crate::config::hex_encode(&pk)[..8]
            );
            let _ = self.release_ctrl_peer(&pk, Some(addr));
        }
        self.refresh_allowed_ips();
        self.sync_kernel_routes();
        self.rebuild_name_table();
    }

    /// Point peer `idx` at `ep`, a new configured address: its path and, if
    /// it has a session, the session's send address follow (a peer without
    /// one starts probing it afresh).
    fn point_at_configured_endpoint(&mut self, idx: usize, ep: SocketAddr) {
        self.set_endpoint(idx, Some(ep));
        self.peers[idx].path.on_direct_addr(ep);
        if let PeerSessionState::Established(ref mut epochs) = self.peers[idx].state {
            epochs.set_peer_addr(ep);
        } else {
            self.peers[idx].path.reset(0);
        }
    }

    /// Mark `pk` as added by the operator through the control socket
    /// (`yipctl add-peer`): the controller never takes it over.
    pub fn mark_operator_peer(&mut self, pk: [u8; 32]) {
        self.operator_peers.insert(pk);
        // `remove_peer` dropped any controller state already (an add only
        // succeeds for a peer not here); this keeps it so either way.
        let _ = self.disown_ctrl_peer(&pk);
        self.refresh_allowed_ips();
        // Its /128 is wanted now as the operator's.
        self.sync_kernel_routes();
        // A worker may still hold it as the controller's: it is the
        // operator's there too.
        self.tell_workers_released(&pk, None);
        self.rebuild_name_table();
    }

    /// The mesh itself: the peers' own addresses, `fd00::/8` when it is
    /// routed, and peers' routes inside this node's IPv4 mesh prefix. In the
    /// tunnel whatever an exit or a split rule says.
    pub(crate) fn overlay_routes(&self) -> std::collections::BTreeSet<crate::ctrl_routes::Route> {
        use crate::ctrl_routes::Route;
        let mut out = std::collections::BTreeSet::new();
        if self.mesh_prefix_route {
            out.insert(Route::v6(
                Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0),
                crate::addr::MESH_PREFIX_LEN,
            ));
        }
        for p in &self.peers {
            // Without the prefix route every peer needs its own, one added by
            // `yipctl add-peer` too.
            if p.is_static
                || self.ctrl_peers.contains(&p.pubkey)
                || self.operator_peers.contains(&p.pubkey)
                || !self.mesh_prefix_route
            {
                out.insert(Route::v6(p.addr, 128));
            }
        }
        // A wider one is no mesh prefix but most of the internet.
        if let Some((ip, p)) = self.local_ipv4.filter(|(_, p)| *p >= 8) {
            let mesh = Route::v4(ip, p);
            let routes = self.static_allowed_v4.values();
            let routes = routes.chain(self.ctrl_routes_v4.values()).flatten();
            let routes = routes.map(|&(ip, p)| Route::v4(ip, p));
            out.extend(routes.filter(|r| mesh.contains(r)));
        }
        out
    }

    /// Everything this node wants of the kernel's routing, from its config,
    /// the controller and a reload alike.
    fn work_out_routes(&self) -> crate::ctrl_routes::plan::Wanted {
        use crate::ctrl_routes::{plan, Route};
        use std::collections::BTreeSet;
        let overlay = self.overlay_routes();
        let routes = |v4: &HashMap<_, Vec<(Ipv4Addr, u8)>>,
                      v6: &HashMap<_, Vec<(Ipv6Addr, u8)>>| {
            let v4 = v4.values().flatten().map(|&(ip, p)| Route::v4(ip, p));
            let v6 = v6.values().flatten().map(|&(ip, p)| Route::v6(ip, p));
            v4.chain(v6).collect::<BTreeSet<Route>>()
        };
        let mut tunnel = routes(&self.static_allowed_v4, &self.static_allowed_v6);
        tunnel.extend(&overlay);
        let mut offered = routes(&self.ctrl_routes_v4, &self.ctrl_routes_v6);
        offered.retain(|r| !tunnel.contains(r));
        let mut left_out: Vec<(Route, String)> = Vec::new();
        for (routes, why) in self.ctrl_cut.values() {
            for r in routes.iter().filter(|r| offered.remove(r)) {
                left_out.push((*r, why.clone()));
            }
        }
        // The map has no order; a change of it is no change.
        left_out.sort();
        tunnel.extend(&offered);
        let own_v6 = (IpAddr::V6(node_addr(&self.local_pub)), 128);
        let own_v4 = self
            .local_ipv4
            .map(|(ip, p)| (IpAddr::V4(ip), crate::tunnel::mesh_v4_prefix(p)));
        plan::Wanted {
            tunnel,
            offered,
            overlay,
            mesh: self
                .local_ipv4
                .iter()
                .map(|&(ip, p)| Route::v4(ip, p))
                .collect(),
            left_out,
            split: plan::Split::Off,
            exit_local: self.exit_local.clone(),
            require_exit: self.require_exit,
            own: own_v4.into_iter().chain([own_v6]).collect(),
        }
    }

    /// Hands what is wanted to the route thread, if anything changed.
    pub(crate) fn sync_kernel_routes(&mut self) {
        if self.shard_id != 0 {
            return;
        }
        let wanted = self.work_out_routes();
        if wanted == self.wanted_routes {
            return;
        }
        // Not recorded as wanted if the thread did not get it: tried again at
        // the next change.
        let sync = self.ctrl_route_sync.as_ref();
        if sync.is_none_or(|rs| rs.set(wanted.clone()).is_some()) {
            self.wanted_routes = wanted;
        }
    }

    /// The renewal state for `yipd cert status`: whether one is running
    /// (including saving the renewed certificate to disk), how many were
    /// installed, the last error and the last save error.
    pub fn cert_renewal_status(&self) -> (bool, u64, Option<String>, Option<String>) {
        (
            self.cert_renewal.in_progress() || self.cert_renewal.save_in_progress(),
            self.cert_renewal.renewals,
            self.cert_renewal.last_error.clone(),
            self.cert_renewal.last_save_error.clone(),
        )
    }

    /// Set the RaptorQ symbol size passed to `DataPlane::new` at every
    /// establish site (3c.1 Task 2). Defaults to `1200`; QUIC mode (3c.1 Task 4)
    /// calls this with the QUIC-safe symbol size (see `quic::run_quic`) before
    /// the event loop begins, like `set_obf_psk`/`set_cover_traffic_ms`.
    pub fn set_data_symbol_size(&mut self, s: u16) {
        self.data_symbol_size = s;
    }

    /// Turn the MTU black-hole check off for every session: QUIC mode, where
    /// quinn sizes datagrams and the check's raw-UDP size model is wrong.
    pub fn set_blackhole_check(&mut self, on: bool) {
        self.blackhole_check = on;
    }

    #[cfg(test)]
    pub(crate) fn blackhole_check_enabled(&self) -> bool {
        self.blackhole_check
    }

    /// Like [`PeerManager::set_data_symbol_size`], and every `DataPlane`
    /// created from now on keeps `s` for life ([`DataPlane::pin_symbol_size`]).
    /// QUIC mode (#533): its outer MTU is fixed and always carries a datagram
    /// of this symbol size, so PLPMTUD has nothing to find, and a one-sided
    /// drop to the 1120 floor would only make the sides' sizes differ.
    pub fn pin_data_symbol_size(&mut self, s: u16) {
        self.data_symbol_size = s;
        self.data_symbol_pinned = true;
    }

    /// The symbol size new `DataPlane`s get, and whether they keep it.
    #[cfg(test)]
    pub(crate) fn data_symbol(&self) -> (u16, bool) {
        (self.data_symbol_size, self.data_symbol_pinned)
    }

    /// Whether `src` is one of the rendezvous/relay servers configured now.
    pub fn is_rendezvous_src(&self, src: SocketAddr) -> bool {
        self.rdv_server_addrs.contains(&src)
    }

    /// Name what carries the tunnel when it is not raw UDP ("QUIC",
    /// "TLS"): `peers`, `routes` and `trace` show it as the transport, and
    /// no fixed wire margin is reported (#558).
    pub fn set_carrier(&mut self, carrier: Option<&'static str>) {
        self.carrier = carrier;
    }

    /// What [`Self::set_carrier`] set: `None` for raw UDP.
    pub fn carrier(&self) -> Option<&'static str> {
        self.carrier
    }

    /// Tell the manager the transport carries no datagram over `len` bytes
    /// (QUIC: the DATAGRAM budget, #533). From then on handshake flights are
    /// split into fragments of at most `len` bytes, encrypted control frames
    /// are padded to at most `len`, and gossip `Records` batches are sized to
    /// fit one. Raw UDP never calls this.
    pub fn set_max_egress_len(&mut self, len: usize) {
        self.max_egress_len = Some(len);
        if let Some(m) = self.membership.as_mut() {
            m.set_max_records_len(len.saturating_sub(crate::control_codec::SEAL_OVERHEAD));
        }
    }

    /// Size encrypted control (gossip) frames are padded to:
    /// `OBF_MTU_BUDGET`, or less if the transport carries less.
    pub(super) fn control_bucket(&self) -> usize {
        self.max_egress_len
            .map_or(OBF_MTU_BUDGET, |len| len.min(OBF_MTU_BUDGET))
    }

    /// This node's own self-certifying mesh address, for assigning the
    /// local TUN/TAP device's address.
    pub fn local_addr(&self) -> Ipv6Addr {
        node_addr(&self.local_pub)
    }

    /// Set total worker shards count for multi-queue worker scaling.
    pub fn set_num_shards(&mut self, num_shards: usize) {
        self.num_shards = num_shards.max(1);
        if self.num_shards > 1 && self.shard_id == 0 && !self.route_table_v4.ctrl_yield().is_empty()
        {
            self.shard_msgs.push(crate::sharding::ShardMsg::CtrlYieldV4(
                std::sync::Arc::clone(self.route_table_v4.ctrl_yield()),
            ));
        }
    }

    /// Set current worker shard id for multi-queue worker scaling.
    pub fn set_shard_id(&mut self, shard_id: usize) {
        self.shard_id = shard_id;
    }

    /// This manager's shard (0: the one that reads the config).
    pub fn shard_id(&self) -> usize {
        self.shard_id
    }

    /// Configure dedicated parallel worker pool threads for AEAD cryptographic operations.
    pub fn set_crypto_workers(&mut self, workers: usize) {
        self.crypto_workers = workers;
        for peer in &mut self.peers {
            if let PeerSessionState::Established(ref mut epochs) = peer.state {
                epochs.current_mut().set_crypto_workers(workers);
                if let Some(prev) = epochs.previous_mut() {
                    prev.set_crypto_workers(workers);
                }
            }
        }
    }

    /// Get total worker shards count.
    #[expect(dead_code, reason = "helper for inspecting configured shard count")]
    pub fn num_shards(&self) -> usize {
        self.num_shards
    }

    /// Drain newly established session epochs for cross-shard broadcast.
    #[expect(clippy::vec_box, reason = "see `new_epochs`")]
    pub fn drain_new_epochs(&mut self) -> Vec<Box<crate::sharding::SessionEpochMsg>> {
        std::mem::take(&mut self.new_epochs)
    }

    /// Whether `pk` is a peer configured on this node (the config file,
    /// `yipctl add-peer`, with or without an endpoint) or a root of the
    /// signed root set, not by the controller nor only discovered through
    /// the mesh: the controller's network map leaves it alone.
    /// A controller peer has a configured endpoint too, so only that test
    /// leaves controller peers out.
    fn configured_locally(&self, pk: &[u8; 32]) -> bool {
        self.operator_peers.contains(pk)
            || self.is_root(*pk)
            || self.index_of_pubkey(pk).is_some_and(|i| {
                self.peers[i].is_static
                    || (self.peers[i].configured_endpoint && !self.ctrl_peers.contains(pk))
            })
    }

    /// Drain messages for every other shard.
    pub fn drain_shard_msgs(&mut self) -> std::vec::Drain<'_, crate::sharding::ShardMsg> {
        self.shard_msgs.drain(..)
    }

    /// Queue a dynamic config reload for cross-shard broadcast.
    pub fn queue_config_reload(&mut self, reload: std::sync::Arc<crate::sharding::ShardReload>) {
        self.shard_msgs
            .push(crate::sharding::ShardMsg::ConfigReload(reload));
    }

    /// Queue a session epoch for the other shards, in place of any older one
    /// for the same peer at the same stage: however late the queue is drained,
    /// it holds at most one confirmed and one unconfirmed epoch per peer. On a
    /// sharded shard 0 it joins the ordered peer-table stream (`shard_msgs`),
    /// behind any removal or reload queued before it; it goes out at the next
    /// send, which follows each handshake at once. Only called when there are
    /// other shards, since nothing else drains it.
    fn share_epoch(&mut self, msg: Box<crate::sharding::SessionEpochMsg>) {
        if self.shard_id == 0 && self.num_shards > 1 {
            self.shard_msgs.retain(|m| {
                !matches!(
                    m,
                    crate::sharding::ShardMsg::SessionEpoch(old)
                        if old.peer_pk == msg.peer_pk && old.confirmed == msg.confirmed
                )
            });
            self.shard_msgs
                .push(crate::sharding::ShardMsg::SessionEpoch(msg));
        } else {
            self.new_epochs
                .retain(|m| m.peer_pk != msg.peer_pk || m.confirmed != msg.confirmed);
            self.new_epochs.push(msg);
        }
    }

    /// Give the other shards a rekey's new epoch to receive under, before the
    /// peer is known to have switched to it.
    pub(crate) fn record_next_epoch(&mut self, idx: usize) {
        if self.num_shards <= 1 {
            return;
        }
        let peer_pk = self.peers[idx].pubkey;
        let cert_routes_v4 = self.route_table_v4.cert_routes_for(&peer_pk);
        let withheld = self.route_table_v4.cert_withheld(&peer_pk);
        let peer = &mut self.peers[idx];
        let next_path = peer.next_path;
        if let PeerSessionState::Established(ref mut epochs) = peer.state {
            if let Some(next) = epochs.next_mut() {
                // A `next` on a path of its own takes it to the workers too.
                let (relay, endpoint, confirmed_endpoint) = match next_path {
                    Some(np) if np.conn_tag == next.conn_tag() && !np.relay => {
                        (false, Some(np.addr), Some(np.addr))
                    }
                    Some(np) if np.conn_tag == next.conn_tag() => {
                        (true, peer.endpoint, peer.confirmed_endpoint)
                    }
                    _ => (peer.relay, peer.endpoint, peer.confirmed_endpoint),
                };
                let mut msg = epoch_msg(
                    peer_pk,
                    next,
                    endpoint,
                    false,
                    relay,
                    (cert_routes_v4, withheld),
                );
                msg.confirmed_endpoint = confirmed_endpoint;
                self.share_epoch(msg);
            }
        }
    }

    /// Install an epoch that shard 0 negotiated.
    pub fn install_shard_epoch(&mut self, msg: &crate::sharding::SessionEpochMsg, now_ms: u64) {
        let Ok(mut session) = yip_crypto::Session::from_raw_keys(
            &msg.send_key,
            &msg.recv_key,
            self.shard_id as u64,
            self.num_shards as u64,
        ) else {
            return;
        };
        session.use_replay(msg.replay.clone());
        let (init_ctrl, resp_ctrl) = crate::control_codec::derive_control_keys(&msg.auth_key);
        let established = Established {
            session,
            auth_key: msg.auth_key,
            hp_key: msg.hp_key,
            raw_send_key: msg.send_key,
            raw_recv_key: msg.recv_key,
            ctrl_codec: crate::control_codec::ControlCodec::new(init_ctrl, resp_ctrl),
            ctrl_send_nonce: 0,
            ctrl_replay: yip_crypto::ReplayWindow::new(),
        };
        self.install_owned_v4_routes(msg.peer_pk, msg.cert_routes_v4.clone());
        if msg.cert_routes_v4_withheld {
            self.route_table_v4.set_cert_withheld(msg.peer_pk, true);
        }
        self.install_epoch(
            &msg.peer_pk,
            established,
            msg.endpoint,
            now_ms,
            msg.confirmed,
            msg.relay,
        );
        // `install_epoch` took the endpoint as confirmed; it may be a roamed
        // one. An epoch with a path of its own has not moved the peer yet.
        if let (Some(ep), Some(idx)) = (msg.endpoint, self.index_of_pubkey(&msg.peer_pk)) {
            if self.peers[idx].endpoint == Some(ep) {
                self.peers[idx].confirmed_endpoint = msg.confirmed_endpoint;
            }
        }
    }

    /// Switch peer `peer_pk` to its unconfirmed epoch `conn_tag`, which the
    /// peer used directly (`direct`) or over the relay.
    pub fn confirm_shard_epoch(
        &mut self,
        peer_pk: &[u8; 32],
        conn_tag: u64,
        direct: bool,
        now_ms: u64,
    ) {
        let Some(idx) = self.index_of_pubkey(peer_pk) else {
            return;
        };
        let peer = &mut self.peers[idx];
        let promoted = match peer.state {
            PeerSessionState::Established(ref mut epochs) => {
                let promoted = epochs.confirm_next(conn_tag, now_ms);
                if promoted {
                    peer.session_obf_key = epochs.current_obf_key();
                }
                promoted
            }
            _ => false,
        };
        if promoted {
            self.peers[idx].clear_cached_resp();
            self.follow_next_path(idx, direct, now_ms);
        }
    }

    /// A session's data plane as every establish site builds it: on this
    /// node's clock, symbol size and pin, shard and crypto workers, and with
    /// its replay window sized for `peer_shards` when the peer said.
    fn new_dataplane(
        &mut self,
        idx: usize,
        established: Established,
        conn_tag: u64,
        peer_addr: SocketAddr,
        peer_shards: Option<u8>,
    ) -> Box<DataPlane> {
        let (symbol_size, pinned) = self.dp_symbol(idx);
        // The carrier knows the actual outer endpoint. Future inner data
        // and timers must continue to use the peer's configured route.
        let peer_addr = if self.carriers.is_some() && self.peer_transport_at(idx).is_costume() {
            self.peers[idx].endpoint.unwrap_or(peer_addr)
        } else {
            peer_addr
        };
        let mut dp = Box::new(DataPlane::new(
            established,
            conn_tag,
            self.mode,
            peer_addr,
            self.obf_key.is_some(),
            symbol_size,
        ));
        dp.set_clock_offset(self.fresh_clock_offset());
        if pinned {
            dp.pin_symbol_size();
        }
        // Both are no-ops at their defaults (one shard, no crypto workers).
        dp.set_shard(self.shard_id, self.num_shards);
        dp.size_replay_for_peer(peer_shards);
        dp.set_crypto_workers(self.crypto_workers);
        dp.share_copy_hint(self.copy_hint.clone());
        // The node's FEC setting (#560) before anything is sent: `off` covers
        // queued packets and relayed sessions too, and a rekeyed epoch takes
        // the old one's controllers only once promoted.
        dp.apply_fec_config(&self.fec_config);
        dp
    }

    /// Peer `idx`'s `next` epoch became current here, on a packet that came
    /// directly (`direct`) or over the relay: the other shards follow.
    pub(super) fn share_epoch_confirmed(&mut self, idx: usize, direct: bool) {
        if self.num_shards <= 1 {
            return;
        }
        let peer_pk = self.peers[idx].pubkey;
        if let PeerSessionState::Established(epochs) = &self.peers[idx].state {
            let conn_tag = epochs.conn_tag();
            self.shard_msgs
                .push(crate::sharding::ShardMsg::EpochConfirmed {
                    peer_pk,
                    conn_tag,
                    direct,
                });
        }
    }

    /// #568: peer `idx`'s `next` epoch became current, on a packet that came
    /// directly (`direct`) or over the relay. A peer on the relay whose new
    /// epoch was built over the direct path moves to it only when that
    /// packet came directly; otherwise it stays on the relay, and the
    /// epoch sends there too.
    pub(super) fn follow_next_path(&mut self, idx: usize, direct: bool, now_ms: u64) {
        let Some(np) = self.peers[idx].next_path.take() else {
            return;
        };
        let on_relay = self.peers[idx].relay;
        let pk = self.peers[idx].pubkey;
        let server = self.server_addr();
        let PeerSessionState::Established(epochs) = &mut self.peers[idx].state else {
            return;
        };
        if epochs.conn_tag() != np.conn_tag || np.relay || !on_relay {
            return;
        }
        if !direct {
            let saved_direct_target = epochs
                .rekey
                .as_ref()
                .filter(|rk| !rk.via_relay)
                .map(|rk| rk.target);
            epochs.set_peer_addr(server);
            if let (Some(rk), Some(t)) = (epochs.rekey.as_mut(), saved_direct_target) {
                rk.target = t;
            }
            return;
        }
        epochs.set_peer_addr(np.addr);
        if epochs.rekey.as_ref().is_some_and(|rk| rk.via_relay) {
            epochs.rekey = None;
        }
        self.peers[idx].relay = false;
        self.set_endpoint(idx, Some(np.addr));
        self.peers[idx].path.reset(now_ms);
        self.peers[idx].path.committed(PathKind::Direct);
        self.peers[idx].path_kind = Some(PathKind::Direct);
        self.peers[idx].relay_track.via = None;
        self.nat_clear_direct_upgrade_pending(&pk);
        self.rerun_relay_pass();
        self.peer_stats_dirty = true;
        eprintln!("yipd: a peer on the relay answered on the direct path: moved to it");
    }

    /// Read how long the system has spent suspended, hand it to every epoch,
    /// and return it for a new one. A new epoch takes it fresh, not as of the
    /// last tick: after a long sleep, the peer's rekey Init may arrive before
    /// that tick, and an epoch begun on the old value would take the whole
    /// sleep for steps at the next one.
    pub(crate) fn fresh_clock_offset(&mut self) -> u64 {
        let ms = (self.suspend_clock)();
        self.set_clock_offset(ms);
        ms
    }

    /// The system has now spent `ms` suspended: every epoch's key steps
    /// count it, so they stay in line with the peer's, whose clock ran on.
    pub fn set_clock_offset(&mut self, ms: u64) {
        if ms == self.clock_offset_ms {
            return;
        }
        self.clock_offset_ms = ms;
        for peer in &mut self.peers {
            if let PeerSessionState::Established(epochs) = &mut peer.state {
                epochs.set_clock_offset(ms);
            }
        }
    }

    /// Rekey peer `peer_pk` at the next tick, if its current epoch is still
    /// `conn_tag`: another shard found that epoch's step clock out of line
    /// with the peer's, or its data unanswered. Only shard 0 rekeys, and no sooner than
    /// [`crate::epoch::DESYNC_REKEY_GAP_MS`] after the last such rekey.
    pub fn force_shard_rekey(&mut self, peer_pk: &[u8; 32], conn_tag: u64, now_ms: u64) {
        if self.shard_id != 0 {
            return;
        }
        let Some(idx) = self.index_of_pubkey(peer_pk) else {
            return;
        };
        if let PeerSessionState::Established(ref mut epochs) = self.peers[idx].state {
            if epochs.conn_tag() == conn_tag && epochs.request_desync_rekey(now_ms) {
                self.wake_peer(idx);
            }
        }
    }

    /// Record a newly established epoch and configure stride on Shard 0.
    pub(crate) fn record_new_epoch(&mut self, idx: usize) {
        let peer_pk = self.peers[idx].pubkey;
        let endpoint = self.peers[idx].endpoint;
        let relay = self.peers[idx].relay;
        if let PeerSessionState::Established(ref mut epochs) = self.peers[idx].state {
            if self.num_shards > 1 {
                let _ = epochs
                    .current_mut()
                    .session_mut()
                    .set_stride(self.shard_id as u64, self.num_shards as u64);
                epochs
                    .current_mut()
                    .set_shard(self.shard_id, self.num_shards);
                let cert_routes_v4 = self.route_table_v4.cert_routes_for(&peer_pk);
                let withheld = self.route_table_v4.cert_withheld(&peer_pk);
                let mut msg = epoch_msg(
                    peer_pk,
                    epochs.current_mut(),
                    endpoint,
                    true,
                    relay,
                    (cert_routes_v4, withheld),
                );
                msg.confirmed_endpoint = self.peers[idx].confirmed_endpoint;
                self.share_epoch(msg);
            }
            // A fresh epoch supersedes any pending teardown for the old session.
            self.shard_msgs.retain(
                |m| !matches!(m, crate::sharding::ShardMsg::SessionDropped(pk) if *pk == peer_pk),
            );
        }
        if self.traffic_defense.daita_profile != yip_obf::DaitaProfile::Off
            && self.runs_daita_engines()
        {
            self.daita_ever = true;
            let engine = yip_obf::DaitaEngine::new(
                self.traffic_defense.daita_profile.clone(),
                std::time::Instant::now(),
            )
            .ok();
            self.peers[idx].daita_engine = engine;
        }
    }

    /// The peer that the last datagram given to [`PeerManager::on_udp`]
    /// proved to come from, if it did: it opened under a session's
    /// keys and was not a repeat, or it was a handshake accepted as new. For
    /// the transports whose connections do not say who the peer is.
    pub fn take_proven_sender(&mut self) -> Option<[u8; 32]> {
        self.proven_sender.take()
    }

    /// Reach the peer `pubkey` at `addr` from now on: the TLS transport,
    /// where an address only names a peer's stream.
    pub(crate) fn bind_peer_endpoint(&mut self, pubkey: &[u8; 32], addr: SocketAddr) {
        let Some(idx) = self.index_of_pubkey(pubkey) else {
            return;
        };
        self.set_endpoint(idx, Some(addr));
        if self.peers[idx].endpoint != Some(addr) {
            return;
        }
        if let PeerSessionState::Established(epochs) = &mut self.peers[idx].state {
            epochs.set_peer_addr(addr);
        }
    }

    /// A stream to the peer `pubkey` just came up in place of one that broke.
    /// The other end sends nothing on it until it has heard from us there, so
    /// say something now, not at the next keepalive.
    pub(crate) fn stream_up(&mut self, pubkey: &[u8; 32]) {
        let Some(idx) = self.index_of_pubkey(pubkey) else {
            return;
        };
        if let PeerSessionState::Established(epochs) = &mut self.peers[idx].state {
            epochs.current_mut().keepalive_now();
            self.wake_peer(idx);
        }
    }

    /// Returns true if the peer with public key `pubkey` has an Established session.
    pub fn is_peer_established(&self, pubkey: &[u8; 32]) -> bool {
        self.peers
            .iter()
            .any(|p| p.pubkey == *pubkey && matches!(p.state, PeerSessionState::Established(_)))
    }

    /// Check whether the target peer for this inner packet is already established locally.
    pub fn is_tun_target_established(&self, inner: &[u8]) -> bool {
        if let Some(idx) = self.route_tun_index(inner) {
            matches!(self.peers[idx].state, PeerSessionState::Established(_))
        } else {
            false
        }
    }

    /// Directly install an established session epoch into this peer manager.
    ///
    /// Used by multi-core worker sharding to replicate established session epochs
    /// from Shard 0 to worker shards $1..N$ with per-shard stride nonces.
    pub fn install_established_session(
        &mut self,
        peer_pk: &[u8; 32],
        established: Established,
        endpoint: Option<SocketAddr>,
    ) {
        self.install_established_session_at(peer_pk, established, endpoint, 0);
    }

    /// Directly install or rotate an established session epoch at `now_ms`.
    pub fn install_established_session_at(
        &mut self,
        peer_pk: &[u8; 32],
        established: Established,
        endpoint: Option<SocketAddr>,
        now_ms: u64,
    ) {
        self.install_epoch(peer_pk, established, endpoint, now_ms, true, false);
    }

    fn install_epoch(
        &mut self,
        peer_pk: &[u8; 32],
        established: Established,
        endpoint: Option<SocketAddr>,
        now_ms: u64,
        confirmed: bool,
        relay: bool,
    ) {
        let idx = match self.index_of_pubkey(peer_pk) {
            Some(i) => i,
            None => {
                let eps = endpoint.into_iter().collect();
                self.admit_member(*peer_pk, eps, 0);
                match self.index_of_pubkey(peer_pk) {
                    Some(i) => i,
                    None => return,
                }
            }
        };

        let conn_tag = conn_tag_from_keys(&established.auth_key, &established.hp_key);
        let sess_obf = self.session_obf_key_for(&established.hp_key);
        let peer_ep = endpoint
            .or(self.peers[idx].endpoint)
            .unwrap_or_else(|| SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)));
        // #568: a direct `next` for a peer on the relay: the peer stays on
        // the relay until it uses that epoch directly.
        let defer = !confirmed
            && !relay
            && self.peers[idx].relay
            && matches!(self.peers[idx].state, PeerSessionState::Established(_));
        if defer {
            self.peers[idx].next_path = Some(NextPath {
                conn_tag,
                relay,
                addr: peer_ep,
            });
        } else if let Some(ep) = endpoint {
            self.set_endpoint(idx, Some(ep));
            self.peers[idx].path.on_direct_addr(ep);
        }

        let dp = self.new_dataplane(idx, established, conn_tag, peer_ep, None);

        self.by_tag.insert(conn_tag, idx);
        let addr = node_addr(peer_pk);
        self.by_addr.insert(addr, idx);
        if !defer {
            self.peers[idx].session_obf_key = sess_obf;
            self.peers[idx].relay = relay;
            let path_kind = if relay {
                PathKind::Relayed
            } else {
                PathKind::Direct
            };
            self.peers[idx].path.committed(path_kind);
            self.peers[idx].path_kind = Some(path_kind);
            self.peers[idx].path_transport = Some(self.ingress_carrier);
        }
        // `new_dataplane` applied the FEC setting; a promoted epoch then takes
        // over the controllers, and the loss they measured, of the old one.
        if let PeerSessionState::Established(ref mut epochs) = self.peers[idx].state {
            if confirmed {
                epochs.promote_from_rekey(dp, now_ms);
            } else {
                // Shards other than 0 never answer an Init, so there is no
                // handshake to match or resend.
                epochs.install_next(dp, [0; 32], Vec::new(), None, now_ms);
            }
        } else {
            let epoch_set = Box::new(crate::epoch::EpochSet::new(dp, now_ms));
            self.peers[idx].state = PeerSessionState::Established(epoch_set);
        }
    }

    /// Returns the active FEC runtime configuration.
    pub fn fec_config(&self) -> crate::control::FecConfig {
        self.fec_config
    }

    #[cfg(test)]
    pub(crate) fn drain_tick_egress(&mut self) -> Vec<EgressDatagram> {
        let mut out = std::mem::take(&mut self.tick_egress);
        out.extend(self.pending_control_egress.drain(..).map(|(_, d)| d));
        out
    }

    /// Dynamically update the FEC configuration across all established
    /// sessions, on every shard (#559).
    pub fn set_fec_config(&mut self, config: crate::control::FecConfig) {
        self.apply_fec_config(config);
        self.queue_shard_config(crate::sharding::ShardMsg::FecConfig(config));
    }

    /// [`Self::set_fec_config`] on this shard only (a worker's
    /// [`crate::sharding::ShardMsg::FecConfig`]).
    pub(crate) fn apply_fec_config(&mut self, config: crate::control::FecConfig) {
        self.fec_config = config;
        for peer in &mut self.peers {
            if let PeerSessionState::Established(ref mut epochs) = peer.state {
                epochs.apply_fec_config(&config);
            }
        }
    }

    /// The adaptive FEC controllers' state, summed over established peers
    /// (#522) and over shards (#559).
    pub fn fec_adaptive_status(&self) -> yip_proto::control::FecAdaptiveStatus {
        self.merged_status_counters().fec_adaptive
    }

    /// [`Self::fec_adaptive_status`] for this shard's sessions only.
    fn local_fec_adaptive_status(&self) -> yip_proto::control::FecAdaptiveStatus {
        let mut out = yip_proto::control::FecAdaptiveStatus {
            retransmits_tx: Some(0),
            retransmit_symbols_tx: Some(0),
            ..Default::default()
        };
        for peer in &self.peers {
            if let PeerSessionState::Established(ref epochs) = peer.state {
                let s = epochs.fec_adaptive_status();
                out.source_symbols_tx = out.source_symbols_tx.saturating_add(s.source_symbols_tx);
                out.repair_symbols_tx = out.repair_symbols_tx.saturating_add(s.repair_symbols_tx);
                out.retransmits_tx = Some(
                    out.retransmits_tx
                        .unwrap_or(0)
                        .saturating_add(s.retransmits_tx.unwrap_or(0)),
                );
                out.bulk_raw_loss_pct = out.bulk_raw_loss_pct.max(s.bulk_raw_loss_pct);
                out.bulk_proactive |= s.bulk_proactive;
                out.retransmit_symbols_tx = Some(
                    out.retransmit_symbols_tx
                        .unwrap_or(0)
                        .saturating_add(s.retransmit_symbols_tx.unwrap_or(0)),
                );
            }
        }
        out
    }

    /// Aggregate FEC telemetry statistics across all established sessions
    /// and every shard (#559). The recovery rate is `None` until there has
    /// been a loss (#560).
    pub fn fec_status(&self) -> (u64, u64, u64, Option<f32>) {
        let st = self.merged_status_counters();
        (
            st.fec_symbols_tx,
            st.fec_recovered,
            st.fec_lost,
            recovery_rate_pct(st.fec_recovered, st.fec_lost),
        )
    }

    /// Dynamically add a new remote peer.
    pub fn add_peer(&mut self, cfg: PeerConfig) -> Result<(), &'static str> {
        let alias = self.check_peer_add(&cfg)?;
        self.check_endpoint_change(&cfg.public_key, cfg.endpoint, self.transport_mode)
            .map_err(|_| "peer endpoint already assigned to a carrier")?;
        self.insert_peer(cfg, alias, None);
        Ok(())
    }

    /// Dynamically add a new remote peer that rides `transport` (#565), or
    /// the node's when `None`. A transport this node can't run for it is
    /// refused, and the peer is not added.
    pub fn add_peer_with_transport(
        &mut self,
        cfg: PeerConfig,
        transport: Option<crate::config::TransportMode>,
    ) -> Result<(), String> {
        self.check_endpoint_change(
            &cfg.public_key,
            cfg.endpoint,
            transport.unwrap_or(self.transport_mode),
        )?;
        self.install_peer_with_transport(cfg, transport)
    }

    /// A reload validates the final endpoint set before changing any
    /// peers. Its intermediate endpoint index still contains old addresses.
    fn install_peer_with_transport(
        &mut self,
        cfg: PeerConfig,
        transport: Option<crate::config::TransportMode>,
    ) -> Result<(), String> {
        if let Some(t) = transport.filter(|&t| t != self.transport_mode) {
            if self.carriers.is_none() {
                return Err(self.carriers_refusal.to_owned());
            }
            if let Some(why) = crate::config::peer_transport_refusal(
                t,
                self.obf_key.is_some(),
                self.traffic_defense.cover_interval_ms.is_some(),
                self.traffic_defense.is_enabled(),
                cfg.endpoint.is_some(),
            ) {
                return Err(why);
            }
        }
        // Complete all fallible work before publishing the peer. Removing
        // a partially added peer would signal an eviction to mDNS.
        let alias = self.check_peer_add(&cfg)?;
        let transport = transport.filter(|&t| t != self.transport_mode);
        if let Some(t) = transport {
            let Some(carriers) = self.carriers.as_mut() else {
                return Err(self.carriers_refusal.to_owned());
            };
            if t == crate::config::TransportMode::Tls {
                carriers.prepare_tls(&cfg.public_key)?;
            }
            carriers.set_route(cfg.public_key, cfg.endpoint, t, std::time::Instant::now())?;
        }
        self.insert_peer(cfg, alias, transport);
        Ok(())
    }

    fn check_peer_add(&self, cfg: &PeerConfig) -> Result<Option<String>, &'static str> {
        let node = node_id(&cfg.public_key);
        if self.by_node.contains_key(&node) {
            return Err("peer already exists");
        }
        let normalized_alias = match cfg.alias.as_deref().map(str::trim) {
            Some(clean) if !clean.is_empty() => {
                if self.find_peer_by_operator_alias(clean).is_some() {
                    return Err("duplicate peer alias");
                }
                Some(clean.to_string())
            }
            _ => None,
        };
        Ok(normalized_alias)
    }

    fn insert_peer(
        &mut self,
        cfg: PeerConfig,
        normalized_alias: Option<String>,
        transport: Option<crate::config::TransportMode>,
    ) {
        let node = node_id(&cfg.public_key);
        let idx = self.peers.len();
        let addr = node_addr(&cfg.public_key);
        let mut path = if self.relay_only {
            PathState::relay_only(self.last_tick_ms)
        } else {
            PathState::new(
                cfg.endpoint.is_some(),
                !self.relays.is_empty(),
                self.last_tick_ms,
            )
        };
        if let Some(ep) = cfg.endpoint {
            path.on_direct_addr(ep);
        }
        if let Some(t) = transport {
            path.set_direct_only(t.is_costume(), self.last_tick_ms);
        }
        self.by_node.insert(node, idx);
        self.by_addr.insert(addr, idx);
        let (peer_kem, explicit_kem) = match cfg.kem {
            Some(k) => (k, true),
            None => (self.default_kem, false),
        };
        self.peers.push(Peer {
            pubkey: cfg.public_key,
            alias: normalized_alias,
            ctrl_name: None,
            addr,
            kem: peer_kem,
            explicit_kem,
            pq_public_key: cfg.pq_public_key,
            endpoint: None,
            state: PeerSessionState::Idle,
            pending_tun: Vec::new(),
            cached_resp: None,
            cached_resp_init_eph: None,
            cached_resp_at_ms: None,
            cached_resp_src: None,
            last_accepted_init_ts: None,
            last_retarget_ts: None,
            retarget_to: None,
            last_cookie_issued_ms: None,
            glare_init_ts: None,
            last_seen_init_ts: None,
            admitted_cert_not_after: None,
            is_static: false,
            configured_endpoint: cfg.endpoint.is_some(),
            node,
            path,
            path_kind: None,
            relay: false,
            confirmed_endpoint: None,
            roam: roam::RoamState::default(),
            last_lookup_ms: None,
            last_punch_to_ms: None,
            last_rekey_init_ms: None,
            gossip_tokens: GOSSIP_PEER_BURST,
            gossip_refill_ms: 0,
            relay_track: relay::RelayTrack::default(),
            next_path: None,
            session_obf_key: None,
            last_activity_ms: 0,
            next_idle_tick_ms: 0,
            last_cover_ms: 0,
            next_cover_interval_ms: None,
            tx_bytes: 0,
            rx_bytes: 0,
            tx_packets: 0,
            rx_packets: 0,
            transport,
            path_transport: None,
            rtt_us: None,
            rtt_path: (false, None),
            missing_pq_key_logged: false,
            handshake_fail_backoff_until_ms: None,
            handshake_fail_streak: 0,
            daita_engine: None,
        });
        self.idle_until_ms.push(0);
        self.set_endpoint_unpinned(idx, cfg.endpoint);
        self.names_changed();
        self.metrics
            .update_shard_peer_stats(self.shard_id, self.list_peers());
    }

    /// Dynamically remove an existing peer by public key, tearing down any session
    /// and cleaning up internal index mappings without invalidating remaining peer indices.
    pub fn remove_peer(&mut self, pubkey: &[u8; 32]) -> Result<(), &'static str> {
        self.nat_forget_reopen_glare(pubkey);
        self.dial_candidates.remove(pubkey);
        self.dir_endpoints.remove(pubkey);
        let was_operator = self.operator_peers.remove(pubkey);
        // Whoever removes it, the controller's hold on it goes too: a peer
        // added again later starts out nobody's.
        let held_by_ctrl = self.disown_ctrl_peer(pubkey);
        // Its static allowed_ips go with it: a later rebuild of the table
        // must not bring them back (a reload that lists it again restores
        // them).
        self.static_allowed_v4.remove(pubkey);
        self.static_allowed_v6.remove(pubkey);
        let node = node_id(pubkey);
        let Some(&idx) = self.by_node.get(&node) else {
            if held_by_ctrl {
                self.refresh_allowed_ips();
                self.sync_kernel_routes();
            }
            return Err("peer not found");
        };

        let was_static = self.peers[idx].is_static;
        if held_by_ctrl {
            // Rebuilt without its controller routes before step 2 drops
            // the rest of its routes. Other peers need no rebuild here: the
            // owners a controller route yields to do not depend on static
            // routes.
            self.refresh_allowed_ips();
        }

        // 1. Tear down live session if established (removes conn_tags from by_tag).
        // The peer is removed below, so its path state's clock is moot.
        self.revoke_session(idx, 0);
        // A switch may have queued an Init since the last poll. Never let
        // it leave raw after its route disappears.
        self.discard_pending_handshake(idx);
        // Its QUIC connection or TLS stream goes with it (#565).
        if let Some(c) = self.carriers.as_mut() {
            if let Err(e) = c.set_route(
                *pubkey,
                None,
                crate::config::TransportMode::RawUdp,
                std::time::Instant::now(),
            ) {
                eprintln!("yipd: dropping a peer's carrier route failed: {e}");
            }
        }
        self.mdns_rate_limiter.remove_peer(&node);
        self.record_mdns_evicted_peer(node);

        // 2. Remove mappings for the target peer.
        let addr = node_addr(pubkey);
        self.by_node.remove(&node);
        self.by_addr.remove(&addr);
        self.route_table_v4.remove_peer(pubkey);
        self.route_table_v6.remove_peer(pubkey);

        // 3. Remove peer from peers vector.
        self.peers.remove(idx);
        self.idle_until_ms.remove(idx);
        self.reindex_endpoints();

        // What this tick already holds for the peers after it is still theirs
        // (a control command removes peers in the middle of a tick).
        for owner in &mut self.tick_owners {
            *owner = match *owner {
                Some(i) if i == idx => None,
                Some(i) if i > idx => Some(i - 1),
                other => other,
            };
        }

        // 4. Shift down indices greater than idx in by_node, by_addr, and by_tag.
        for v in self.by_node.values_mut() {
            if *v > idx {
                *v -= 1;
            }
        }
        for v in self.by_addr.values_mut() {
            if *v > idx {
                *v -= 1;
            }
        }
        for v in self.by_tag.values_mut() {
            if *v > idx {
                *v -= 1;
            }
        }

        self.rebuild_name_table();
        if held_by_ctrl || was_operator || was_static {
            // Its /128 is no longer wanted.
            self.sync_kernel_routes();
        }
        self.metrics
            .update_shard_peer_stats(self.shard_id, self.list_peers());
        if self.shard_id == 0 && self.num_shards > 1 {
            // In order with the controller deltas and releases, and sent
            // again if a full worker queue refuses it.
            self.shard_msgs
                .push(crate::sharding::ShardMsg::PeerRemoval(*pubkey));
        }
        Ok(())
    }

    /// Dynamically reload daemon configuration from disk, updating dynamic parameters
    /// (peers, endpoints, aliases, FEC, DAITA) and preserving established sessions.
    /// What it does not apply, the MTU among it, the report names as restart required.
    pub fn reload_config(&mut self, custom_path: Option<&str>) -> Result<ReloadReport, String> {
        let path = match custom_path {
            Some(p) => std::path::PathBuf::from(p),
            None => match &self.config_path {
                Some(p) => p.clone(),
                None => return Err("no config file specified or previously loaded".into()),
            },
        };

        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("failed to read config file {}: {e}", path.display()))?;
        let mut new_config = crate::config::Config::parse_with_cert(
            &text,
            self.cert_override.as_deref(),
            &mut |_| {},
        )
        .map_err(|e| format!("failed to parse config file: {e}"))?;
        // The command line overrides the file at start, and again here.
        if let Some(running) = &self.running_config {
            running.cli_overrides.clone().apply_to(&mut new_config);
        }
        if self.accept_dns {
            new_config
                .set_accept_dns()
                .map_err(|e| format!("invalid config file: {e}"))?;
        }
        // Startup points the certificate at the controller state's `.cert`;
        // the same here, or a node with no `cert=` is refused. The state is
        // found from the path the node started with, as at startup.
        new_config.config_path = self.config_path.clone();
        crate::ctrl_state::reapply(&mut new_config)
            .map_err(|e| format!("failed to read the controller enrolment: {e}"))?;

        if new_config.local_public != self.local_pub {
            return Err(
                "cannot change local_public identity via dynamic reload (restart required)".into(),
            );
        }
        if self
            .control
            .as_ref()
            .is_some_and(|c| c.changes_roles(&new_config.control_roles))
        {
            return Err(
                "cannot change control_read, control_operate or control_admin via dynamic reload (restart required)"
                    .into(),
            );
        }
        if new_config.local_private != self.local_priv {
            return Err(
                "cannot change local_private key via dynamic reload (restart required)".into(),
            );
        }
        if new_config.local_pq_seed.as_ref() != self.local_pq_seed.as_deref() {
            return Err("cannot change local_pq_seed via dynamic reload (restart required)".into());
        }
        if !self.device_name.is_empty() && new_config.device != self.device_name {
            return Err(
                "cannot change device interface via dynamic reload (restart required)".into(),
            );
        }
        if self.configured_listen_port != 0
            && new_config.listen.port() != self.configured_listen_port
        {
            return Err("cannot change listen port via dynamic reload (restart required)".into());
        }
        // Only the manager holding the membership (shard 0) renews.
        if self.membership.is_some()
            && (new_config.cert_path != self.cert_path
                || new_config.threshold_ca_server != self.threshold_ca_server)
        {
            return Err(
                "cannot change cert or threshold_ca_server via dynamic reload (restart required)"
                    .into(),
            );
        }

        // The parser checked the file. Also account for live peers
        // outside it, excluding static peers the reload will remove.
        if self.carriers.is_some() {
            let configured: HashSet<_> = new_config.peers.iter().map(|p| p.public_key).collect();
            let retained = self.peers.iter().enumerate().filter_map(|(i, p)| {
                if p.is_static || configured.contains(&p.pubkey) {
                    return None;
                }
                Some((p.endpoint?, self.peer_transport_at(i)))
            });
            let requested = new_config.peers.iter().filter_map(|p| {
                let t = new_config
                    .peer_transport
                    .get(&p.public_key)
                    .copied()
                    .unwrap_or_default();
                Some((p.endpoint?, t))
            });
            crate::config::check_carrier_endpoints(
                retained.chain(requested),
                self.rdv_server_addrs.iter().copied(),
            )?;
        }

        // What the file changes that a running node cannot apply is
        // reported, not taken in silence (#567). Shard 0 reports; the other
        // shards follow its reload.
        // The certificate the node runs with is the membership's, which a
        // renewal replaces; compare against that, not the one it started on.
        if let (Some(running), Some(membership)) = (&mut self.running_config, &self.membership) {
            running.cert = Some(membership.own_cert().clone());
        }
        let mut restart_required = match &self.running_config {
            Some(running) if self.shard_id == 0 => reload::not_applied(running, &new_config),
            _ => Vec::new(),
        };
        for key in &restart_required {
            eprintln!("reload_config: {key} changed; the running value is kept (restart required)");
        }
        let mut skipped: Vec<String> = Vec::new();
        if self.shard_id == 0
            && self
                .running_config
                .as_ref()
                .is_some_and(|running| reload::holds_an_older_cert(running, &new_config))
        {
            let note = "cert: the renewed certificate is not saved (the file holds an older one, \
                        which a restart would load)";
            eprintln!("reload_config: {note}");
            skipped.push(note.to_owned());
        }
        if self.shard_id == 0 && new_config.effective_dns_enabled() != self.configured_dns_enabled {
            eprintln!(
                "reload_config: dns enabled state changed; keeping current DNS server state (restart required)"
            );
            restart_required.push("dns");
        }
        // Only a running stub has a bind address to keep.
        if self.shard_id == 0
            && self.configured_dns_enabled
            && new_config.effective_dns_enabled()
            && new_config.dns_listen != self.configured_dns_listen
        {
            eprintln!(
                "reload_config: dns_listen changed; keeping current DNS bind address (restart required)"
            );
            restart_required.push("dns_listen");
        }

        if self.shard_id == 0
            && self
                .control
                .as_ref()
                .is_some_and(|c| c.resolves_differently(&new_config.control_roles))
        {
            eprintln!(
                "reload_config: a user or group in control_read, control_operate or control_admin, \
                 or a default group (the control group, yip-operators), changed since the \
                 start; the socket keeps the start's (restart required)"
            );
            restart_required.push("control_roles");
        }

        let reload = std::sync::Arc::new(crate::sharding::ShardReload {
            path: path.clone(),
            config: new_config,
        });
        let sharded = self.shard_id == 0 && self.num_shards > 1;
        if sharded {
            // In order with removals and epochs (a worker must not apply an
            // older removal after the reload that adds the peer back), and
            // as parsed here: workers never read the file themselves. Ahead
            // of the FEC, DAITA and split settings this reload queues
            // (#559), so the workers end on shard 0's values, including a
            // traffic defence the running daemon refused.
            self.queue_config_reload(std::sync::Arc::clone(&reload));
        }
        let report = self.apply_reload(path, &reload.config, restart_required, skipped);
        if sharded {
            // Peers the config took from the controller, with the alias and
            // PQ key the reload left them with (a worker that added one
            // where shard 0 took it over has no older ones to go back to).
            for pk in std::mem::take(&mut self.reload_taken_from_ctrl) {
                self.tell_workers_released(&pk, None);
            }
        }
        Ok(report)
    }

    /// Worker shard: apply the config shard 0 reloaded
    /// (`ShardMsg::ConfigReload`), already read and checked there.
    pub fn apply_shard_reload(&mut self, r: &crate::sharding::ShardReload) -> ReloadReport {
        self.apply_reload(r.path.clone(), &r.config, Vec::new(), Vec::new())
    }

    /// The part of a reload that changes state, from a parsed and checked
    /// config.
    fn apply_reload(
        &mut self,
        path: std::path::PathBuf,
        new_config: &crate::config::Config,
        restart_required: Vec<&'static str>,
        mut skipped: Vec<String>,
    ) -> ReloadReport {
        // Keep the node's own config path when another file was named: the
        // controller state is found from it.
        if self.config_path.is_none() {
            self.config_path = Some(path.clone());
        }
        self.default_kem = new_config.kem;
        // A test already running keeps the limits it was accepted under.
        self.set_bert_policy(new_config.bert);

        let mut preserved_peers = 0;
        let mut updated_peers = 0;
        let mut removed_peers = 0;
        let mut added_peers = 0;
        let mut disowned = false;
        let mut taken_from_ctrl = Vec::new();

        // Route swaps may temporarily remove the last accepting TLS peer.
        if let Some(c) = self.carriers.as_mut() {
            c.defer_tls_cleanup(true);
        }

        // 1. Remove static peers that are in self.peers but missing from new_config.peers.
        // Dynamic mesh peers (admitted via membership gossip or CA roots with is_static: false) are preserved.
        let to_remove: Vec<[u8; 32]> = self
            .peers
            .iter()
            .filter(|p| p.is_static && !new_config.peers.iter().any(|np| np.public_key == p.pubkey))
            .map(|p| p.pubkey)
            .collect();

        for pk in to_remove {
            if self.remove_peer(&pk).is_ok() {
                removed_peers += 1;
            }
        }

        // 2. Update existing peers and add new peers
        // Free all changing aliases and carrier routes first. During
        // an endpoint swap, removing B's old route after installing A
        // there would remove A's new route and its pending Init too.
        let mut old_aliases: HashMap<[u8; 32], String> = HashMap::new();
        for new_peer in &new_config.peers {
            if let Some(idx) = self.index_of_pubkey(&new_peer.public_key) {
                if self.peers[idx].endpoint != new_peer.endpoint {
                    self.discard_pending_handshake(idx);
                    if let Some(c) = self.carriers.as_mut() {
                        c.detach_route(new_peer.public_key, std::time::Instant::now());
                    }
                }
                let p = &mut self.peers[idx];
                if p.alias.as_deref() != configured_alias(new_peer) {
                    if let Some(old) = p.alias.take() {
                        old_aliases.insert(new_peer.public_key, old);
                    }
                }
            }
        }
        let mut refused_aliases = Vec::new();
        for new_peer in &new_config.peers {
            if let Some(idx) = self
                .peers
                .iter()
                .position(|p| p.pubkey == new_peer.public_key)
            {
                preserved_peers += 1;
                // Now in the config file: a static peer (a later reload
                // without it removes it), and its endpoint, if any, is
                // configured: the directory's candidates for a peer that
                // was discovered before no longer move it.
                self.peers[idx].is_static = true;
                // The config file's now, not the controller's (every shard
                // reloads, so each drops its own controller state). A PQ key
                // the controller set gives way to the config's, or to the
                // one the peer had before the controller took it over.
                if let Some(a) = self.ctrl_adopted.get(&new_peer.public_key) {
                    if a.ctrl_pq_public_key.as_ref() == Some(&self.peers[idx].pq_public_key) {
                        self.peers[idx].pq_public_key = a.pq_public_key.clone();
                    }
                }
                if self.disown_ctrl_peer(&new_peer.public_key) {
                    disowned = true;
                    taken_from_ctrl.push(new_peer.public_key);
                    if new_peer.pq_public_key.is_some() {
                        self.peers[idx].pq_public_key = new_peer.pq_public_key.clone();
                    }
                }
                self.peers[idx].configured_endpoint = new_peer.endpoint.is_some();
                if new_peer.endpoint.is_some() {
                    self.dial_candidates.remove(&new_peer.public_key);
                    self.dir_endpoints.remove(&new_peer.public_key);
                }
                let endpoint_changed = self.peers[idx].endpoint != new_peer.endpoint;
                let mut changed = endpoint_changed;
                if endpoint_changed {
                    self.set_endpoint_unpinned(idx, new_peer.endpoint);
                    if let Some(ep) = new_peer.endpoint {
                        self.point_at_configured_endpoint(idx, ep);
                    } else {
                        self.set_endpoint(idx, None);
                        self.peers[idx].path.clear_direct();
                        if !matches!(self.peers[idx].state, PeerSessionState::Established(_)) {
                            self.peers[idx].path.reset(0);
                        }
                    }
                }
                let alias = configured_alias(new_peer);
                if self.peers[idx].alias.as_deref() == alias {
                    // Unchanged, or taken away above.
                    changed |= old_aliases.contains_key(&new_peer.public_key);
                } else if let Some(clean) = alias {
                    match self.find_peer_by_operator_alias(clean) {
                        Some(other) if other != idx => {
                            eprintln!(
                                "reload_config: peer alias collision '{}' for peer {}, ignoring alias update",
                                clean,
                                crate::config::hex_encode(&new_peer.public_key)
                            );
                            refused_aliases.push(new_peer.public_key);
                            skipped.push(format!("alias {clean} (already another peer's)"));
                        }
                        _ => {
                            self.peers[idx].alias = Some(clean.to_string());
                            changed = true;
                        }
                    }
                }
                if let Some(k) = new_peer.kem {
                    if self.peers[idx].kem != k {
                        self.peers[idx].kem = k;
                        self.peers[idx].explicit_kem = true;
                        changed = true;
                    }
                } else if !self.peers[idx].explicit_kem && self.peers[idx].kem != new_config.kem {
                    self.peers[idx].kem = new_config.kem;
                    changed = true;
                }
                // #565: the peer's `transport=`, through the same checks as
                // `yipctl peer set-transport`.
                let want = new_config
                    .peer_transport
                    .get(&new_peer.public_key)
                    .copied()
                    .unwrap_or(self.transport_mode);
                // A successful transport switch installs its own route
                // and starts a handshake with the updated settings.
                let mut refresh_route = endpoint_changed;
                if want != self.peer_transport_at(idx) {
                    let now_ms = self.last_tick_ms;
                    match self.apply_peer_transport(idx, want, now_ms) {
                        Ok(()) => {
                            changed = true;
                            refresh_route = false;
                        }
                        Err(e) => {
                            let pk = crate::config::hex_encode(&new_peer.public_key);
                            let note = format!("peer {pk} transport not changed: {e}");
                            eprintln!("reload_config: {note}");
                            skipped.push(note);
                        }
                    }
                }
                if refresh_route {
                    self.refresh_peer_route(idx);
                }
                if changed {
                    updated_peers += 1;
                }
            } else {
                let transport = new_config.peer_transport.get(&new_peer.public_key).copied();
                match self.install_peer_with_transport(new_peer.clone(), transport) {
                    Ok(()) => {
                        if let Some(peer) = self.peers.last_mut() {
                            peer.is_static = true;
                        }
                        added_peers += 1;
                    }
                    Err(e) => {
                        eprintln!(
                            "reload_config: failed to add peer {}: {}",
                            crate::config::hex_encode(&new_peer.public_key),
                            e
                        );
                        skipped.push(format!(
                            "peer {}: {e}",
                            crate::config::hex_encode(&new_peer.public_key)
                        ));
                    }
                }
            }
        }
        // A peer outside the config holds the new alias: the old one stays,
        // unless this reload gave it to another peer.
        for pk in refused_aliases {
            if let (Some(old), Some(idx)) = (old_aliases.remove(&pk), self.index_of_pubkey(&pk)) {
                if self.find_peer_by_operator_alias(&old).is_none() {
                    self.peers[idx].alias = Some(old);
                }
            }
        }
        if let Some(c) = self.carriers.as_mut() {
            c.defer_tls_cleanup(false);
        }
        if disowned {
            self.refresh_allowed_ips();
            self.sync_kernel_routes();
        }
        self.reload_taken_from_ctrl = taken_from_ctrl;

        // 3. Update dynamic parameters: FEC
        if let Some(fec) = new_config.fec {
            self.set_fec_config(fec);
        }

        // 4. Update dynamic parameters: DAITA. The file was checked against
        // its own obf_psk and transport, which a reload does not apply:
        // check it against the running ones (#559).
        if let Err(e) = self.check_traffic_defense(&new_config.traffic_defense) {
            let note =
                format!("traffic_defense not changed: {e} (obf_psk and transport take a restart)");
            eprintln!("reload_config: {note}");
            skipped.push(note);
            // What the workers keep, whatever their own reload made of it.
            self.queue_shard_config(crate::sharding::ShardMsg::TrafficDefense(Box::new(
                self.traffic_defense.clone(),
            )));
        } else {
            self.set_traffic_defense(new_config.traffic_defense.clone());
        }
        self.set_learn_address(new_config.learn_address);
        self.set_nat_port_prediction(new_config.nat_port_prediction);

        // 5. Update the static allowed_ips tables. `mtu` is not applied
        // here: the interface keeps its MTU, so `reload_config` reports it.
        self.set_peer_allowed_ips(new_config.peer_allowed_ips.clone());
        self.set_peer_allowed_ips_v6(new_config.peer_allowed_ips_v6.clone());
        let (now, before) = (new_config.require_exit, self.require_exit);
        if let Some(news) = crate::ctrl_routes::require_exit_news(now, before, self.shard_id) {
            eprintln!("yipd: {news}");
        }
        self.set_exit_options(new_config.exit_local.clone(), new_config.require_exit);
        let sync = self.ctrl_route_sync.as_ref();
        let wanted = self.work_out_routes();
        let route_warning = sync.and_then(|rs| rs.foresee(&wanted));
        self.sync_kernel_routes();

        // 6. Update naming & DNS metadata (`network_name`, `dns_suffix`, `device_name`, `split_dns`, `dns_allow_cidrs`, `dns_mode`).
        if self.local_network_name != new_config.network_name {
            self.local_network_name = new_config.network_name.clone();
        }
        self.dns_suffix = new_config.dns_suffix.clone();
        self.local_split_dns = new_config.split_dns.clone();
        self.ctrl_accept_split_dns = new_config.control_accept_split_dns.clone();
        self.dns_allow_cidrs = new_config.dns_allow_cidrs.clone();
        let dns_mode_changed = self.dns_mode != new_config.dns_mode;
        if dns_mode_changed {
            self.dns_mode = new_config.dns_mode;
            if self.dns_mode != crate::config::DnsMode::None {
                self.exit_dns_warned = false;
            }
        }
        // Without either key a name set by `yipctl rename` stays.
        let mut name_applied = new_config.device_name.is_some() || !new_config.publish_hostname;
        let new_name = if name_applied {
            match new_config.resolve_local_device_name(
                // The cert in use: an enrolled one is not in the config.
                self.membership
                    .as_ref()
                    .map(Membership::own_cert)
                    .or(new_config.cert.as_ref()),
                &self.local_node_id,
            ) {
                Ok(name) => Some(name),
                Err(e) => {
                    eprintln!("reload_config: {e}");
                    skipped.push(format!("device_name: {e}"));
                    name_applied = false;
                    None
                }
            }
        } else {
            None
        };
        if let Some(ref new_name) = new_name {
            if self.local_device_name.as_deref() != Some(new_name.as_str()) {
                let now_ms = self
                    .last_tick_ms
                    .max(self.start_time.elapsed().as_millis() as u64);
                match self.rename_local(new_name, now_ms) {
                    Ok((_, dgs)) => self.enqueue_tick_egress(dgs),
                    Err(e) => {
                        eprintln!("reload_config: failed to apply device_name '{new_name}': {e}");
                        skipped.push(format!("device_name {new_name}: {e}"));
                        name_applied = false;
                    }
                }
            }
        }

        self.rebuild_name_table();
        // Also with an unchanged mode: whoever reloads may have repaired what
        // was in the way. Does nothing if the settings are applied.
        if let Some(ref handle) = self.dns_handle {
            handle.reconcile_os_dns(self.dns_mode);
        }
        self.metrics
            .update_shard_peer_stats(self.shard_id, self.list_peers());

        if let Some(running) = self.running_config.as_mut() {
            reload::carry_applied(running, new_config);
            if name_applied {
                reload::carry_name(running, new_config);
            }
        }

        ReloadReport {
            path,
            added_peers,
            removed_peers,
            updated_peers,
            preserved_peers,
            restart_required,
            skipped,
            warning: route_warning,
        }
    }

    /// Worker shard: the flag shard 0 sets while this shard is too far
    /// behind to pass traffic.
    pub fn set_traffic_hold(&mut self, hold: crate::sharding::TrafficHold) {
        self.traffic_hold = Some(hold);
    }

    /// Whether shard 0 has stopped this worker passing traffic.
    fn traffic_held(&self) -> bool {
        self.traffic_hold
            .as_ref()
            .is_some_and(|h| h.load(std::sync::atomic::Ordering::Acquire))
    }

    /// Returns the active running daemon configuration.
    pub fn get_active_config(&self) -> yip_proto::control::DaemonConfig {
        let peers = self
            .peers
            .iter()
            .map(|p| yip_proto::control::PeerConfigEntry {
                public_key: crate::config::hex_encode(&p.pubkey),
                endpoint: p.endpoint.map(|e| e.to_string()),
                alias: p.alias.clone(),
                transport: p.transport.map(|t| t.as_str().to_string()),
                kem: Some(p.kem.as_str().to_string()),
                pq_public_key: p.pq_public_key.as_deref().map(crate::config::hex_encode),
            })
            .collect();

        let daita_preset = match self.traffic_defense.preset {
            yip_obf::TrafficDefensePreset::Off => yip_proto::control::DaitaPreset::Off,
            yip_obf::TrafficDefensePreset::Balanced => yip_proto::control::DaitaPreset::Balanced,
            yip_obf::TrafficDefensePreset::Paranoid => yip_proto::control::DaitaPreset::Paranoid,
        };

        let daita = Some(yip_proto::control::DaitaConfig {
            preset: daita_preset,
            buckets: self.traffic_defense.buckets.clone(),
            cover_interval_ms: self.traffic_defense.cover_interval_ms,
            cover_burst_max: self.traffic_defense.cover_burst_max,
            jitter_max_ms: self.traffic_defense.jitter_max_ms,
        });

        let rendezvous = self.rdv_server_addrs.first().map(ToString::to_string);

        let net_id = self.network_id_hex();
        let network_id = if net_id.is_empty() {
            None
        } else {
            Some(net_id)
        };

        // The address the data-plane socket is bound to (#560), not a
        // wildcard guessed from the port.
        let listen = (self.listen_port > 0)
            .then(|| SocketAddr::new(self.listen_ip, self.listen_port).to_string());

        yip_proto::control::DaemonConfig {
            device: self.device_name.clone(),
            listen,
            public_key: Some(self.local_pub_hex()),
            rendezvous,
            network_id,
            peers,
            fec: Some(self.fec_config),
            daita,
            split_tunnel: Some(self.split_tunnel.config()),
            kem: Some(self.default_kem.as_str().to_string()),
        }
    }

    /// Count all known peers without collecting their telemetry for a status request.
    #[must_use]
    pub(crate) fn peer_count(&self) -> usize {
        self.peers.len()
    }

    /// Retrieve summary status telemetry for all known peers.
    pub fn peer_stats(&self) -> Vec<PeerStats> {
        let now_s = now_secs();
        self.peers
            .iter()
            .enumerate()
            .map(|(idx, p)| {
                let state_str = match &p.state {
                    PeerSessionState::Idle => PeerState::Idle.as_str(),
                    PeerSessionState::Handshaking(_) => PeerState::Handshaking.as_str(),
                    PeerSessionState::Established(_) => PeerState::Established.as_str(),
                };
                // The real path, as `routes` shows it (#558).
                let transport = match Self::path_of(p) {
                    PeerPath::NoPath => "None".to_string(),
                    PeerPath::Relayed => "Relay".to_string(),
                    // `path_kind` cannot tell a punched path from a
                    // peer that dialled in (`Punched` also stands for
                    // the Relaying and Failed stages), so it is not shown.
                    PeerPath::Direct => self.direct_carrier(p).unwrap_or("Direct UDP").to_string(),
                };

                let (fec_ratio_pct, fec_recovered) = match &p.state {
                    PeerSessionState::Established(epochs) => {
                        let ratio = (epochs.bulk_repair_ratio() * 100.0).round() as u8;
                        let rec = epochs.fec_recovered_count();
                        (ratio, rec)
                    }
                    _ => (0, 0),
                };

                let cert_status = match &self.membership {
                    None => "static key",
                    Some(m)
                        if m.member_or_admitted_cert_valid(
                            &p.pubkey,
                            p.admitted_cert_not_after,
                            now_s,
                        ) =>
                    {
                        "CA valid"
                    }
                    Some(_) => "CA invalid",
                }
                .to_string();
                let mut allowed_ips: Vec<String> = self
                    .peer_routes_v4(&p.pubkey)
                    .into_iter()
                    .map(|(a, prefix)| format!("{a}/{prefix}"))
                    .collect();
                allowed_ips.extend(
                    self.peer_routes_v6(&p.pubkey)
                        .into_iter()
                        .map(|(a, prefix)| format!("{a}/{prefix}")),
                );

                let resolved_name = self.name_table.by_node(&p.node);
                PeerStats {
                    public_key: p.pubkey,
                    alias: p.alias.clone(),
                    controller_name: p.ctrl_name.clone(),
                    endpoint: p.endpoint,
                    node_addr: p.addr,
                    state: state_str.to_string(),
                    last_activity_ms: p.last_activity_ms,
                    tx_bytes: p.tx_bytes,
                    rx_bytes: p.rx_bytes,
                    tx_packets: p.tx_packets,
                    rx_packets: p.rx_packets,
                    fec_recovered,
                    transport,
                    rtt_ms: self.measured_rtt_ms(idx),
                    fec_ratio_pct,
                    cert_status,
                    allowed_ips,
                    path: Some(Self::path_label(p).to_string()),
                    name: resolved_name.map(|r| r.name.clone()),
                    name_source: resolved_name.map(|r| r.source.as_str().to_string()),
                    name_collision: resolved_name.is_some_and(|r| r.name_collision),
                }
            })
            .collect()
    }

    /// Retrieve summary status telemetry for all known peers (alias for peer_stats).
    pub fn list_peers(&self) -> Vec<PeerStats> {
        self.peer_stats()
    }

    /// Lookup peer index by human-readable alias (case-insensitive): the
    /// operator's, else the controller's name
    /// ([`Self::find_peer_by_ctrl_name`]).
    pub fn find_peer_by_alias(&self, alias: &str) -> Option<usize> {
        self.find_peer_by_operator_alias(alias)
            .or_else(|| self.find_peer_by_ctrl_name(alias))
    }

    fn find_peer_by_operator_alias(&self, alias: &str) -> Option<usize> {
        let clean = alias.trim();
        if clean.is_empty() {
            return None;
        }
        self.peers.iter().position(|p| {
            p.alias
                .as_deref()
                .is_some_and(|a| a.trim().eq_ignore_ascii_case(clean))
        })
    }

    /// The peer the controller calls `name`, if no other peer has that name
    /// from it and the name table, which `yipctl peers` shows, gives this
    /// peer exactly that name: a command must not reach another peer than
    /// the one listed under it.
    fn find_peer_by_ctrl_name(&self, name: &str) -> Option<usize> {
        let clean = name.trim();
        let mut found = self.peers.iter().enumerate().filter(|(_, p)| {
            p.ctrl_name
                .as_deref()
                .is_some_and(|n| n.eq_ignore_ascii_case(clean))
        });
        let (Some((idx, peer)), None) = (found.next(), found.next()) else {
            return None;
        };
        let listed = self.name_table.by_name(clean)?;
        (listed.node_id == peer.node).then_some(idx)
    }

    /// Retrieve public key for peer at index.
    pub fn peer_pubkey(&self, idx: usize) -> Option<[u8; 32]> {
        self.peers.get(idx).map(|p| p.pubkey)
    }

    // ── rendezvous / path helpers ─────────────────────────────────────────

    /// The primary relay's address: the nominal target and `peer_addr` of a
    /// relayed peer (only meaningful when a relay is configured; falls back to
    /// the unspecified address). Where relayed egress really goes is
    /// `relay_wrap`'s choice.
    fn server_addr(&self) -> SocketAddr {
        self.rdv_server_addrs
            .first()
            .copied()
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)))
    }

    /// Append a TUN packet to a peer's pending buffer, dropping the oldest if
    /// the buffer is at [`MAX_PENDING_TUN`] so a peer streaming into an
    /// unestablished/unreachable peer cannot grow memory without bound.
    fn push_pending(pending: &mut Vec<Vec<u8>>, inner: &[u8]) {
        if pending.len() >= MAX_PENDING_TUN {
            pending.remove(0);
        }
        pending.push(inner.to_vec());
    }

    // ── handshake admission ───────────────────────────────────────────────

    /// Whether `pk` is an always-admit root (in the signed root set). Roots are
    /// exempt from cert-based revocation — they are trusted via the root set, not
    /// a member cert (revoke a root by removing it from the root set). `false`
    /// when membership is disabled.
    fn is_root(&self, pk: [u8; 32]) -> bool {
        self.membership
            .as_ref()
            .is_some_and(|m| m.roots().iter().any(|(rpk, _)| *rpk == pk))
    }

    /// Wrap `udp` egress and re-materialize a `DispatchOut` from the owned
    /// `(tun, udp)` parts produced by [`own_dispatch`]. Used by the
    /// obfuscation-enabled `on_udp` path.
    fn finish_wrapped(
        &mut self,
        tun: Option<Vec<u8>>,
        tun_batch: Option<Vec<Vec<u8>>>,
        mut udp: Vec<EgressDatagram>,
        now_ms: u64,
    ) -> DispatchOut<'_> {
        self.obf_egress(&mut udp);
        if !self.scheduled_egress.is_empty() {
            self.drain_scheduled_egress(now_ms, &mut udp);
        }
        self.egress = udp;
        match (tun, tun_batch, self.egress.is_empty()) {
            (Some(t), _, true) => {
                self.tun_scratch = t;
                DispatchOut::Tun(&self.tun_scratch)
            }
            (Some(t), _, false) => {
                self.tun_scratch = t;
                DispatchOut::Both(&self.tun_scratch, &self.egress)
            }
            (_, Some(b), true) => {
                self.tun_batch_scratch = b;
                DispatchOut::TunBatch(&self.tun_batch_scratch)
            }
            (_, Some(b), false) => {
                self.tun_batch_scratch = b;
                DispatchOut::TunBatchThenUdp(&self.tun_batch_scratch, &self.egress)
            }
            (None, None, false) => DispatchOut::Udp(&self.egress),
            (None, None, true) => DispatchOut::None,
        }
    }

    /// Drain any pending decoded packets across all peers' active epochs into
    /// `out`, with the same checks as a packet delivered on arrival.
    pub fn drain_tun(&mut self, out: &mut Vec<Vec<u8>>) {
        for idx in 0..self.peers.len() {
            let mut held = Vec::new();
            if let PeerSessionState::Established(epochs) = &mut self.peers[idx].state {
                epochs.drain_tun(&mut held);
            }
            if !held.is_empty() {
                out.extend(self.filter_ingress_batch(idx, held));
            }
        }
    }
}

impl Drop for PeerManager {
    /// The host's DNS goes back before anything else is torn down.
    fn drop(&mut self) {
        if let Some(dns) = &self.dns_handle {
            dns.shutdown();
        }
        // Says goodbye on the LAN for the services it announced there.
        if let Some(mdns) = &self.mdns_handle {
            mdns.shutdown();
        }
    }
}

impl Dispatch for PeerManager {
    fn on_udp(
        &mut self,
        src: SocketAddr,
        dg: &[u8],
        now_ms: u64,
        out: &mut Vec<EgressDatagram>,
    ) -> DispatchOut<'_> {
        // Per-peer QUIC/TLS (#565): only while a costume peer or connection
        // exists; otherwise the raw path below, unchanged.
        if self.carriers_engaged() {
            return self.carried_on_udp(src, dg, now_ms, out);
        }
        let disp = self.on_udp(src, dg, now_ms);
        match disp {
            DispatchOut::None => DispatchOut::None,
            DispatchOut::Tun(inner) => DispatchOut::Tun(inner),
            DispatchOut::Udp(pkts) => {
                out.extend(pkts.iter().cloned());
                DispatchOut::Udp(&[])
            }
            DispatchOut::Both(inner, pkts) => {
                out.extend(pkts.iter().cloned());
                DispatchOut::Both(inner, &[])
            }
            DispatchOut::TunBatch(batch) => DispatchOut::TunBatch(batch),
            DispatchOut::TunBatchThenUdp(batch, pkts) => {
                out.extend(pkts.iter().cloned());
                DispatchOut::TunBatchThenUdp(batch, &[])
            }
        }
    }

    fn on_tun(&mut self, inner: &[u8], now_ms: u64, out: &mut Vec<EgressDatagram>) {
        let start = out.len();
        self.on_tun_into(inner, now_ms, out);
        if self.carriers_engaged() {
            self.carrier_egress(std::time::Instant::now(), out, start);
        }
    }

    fn finish_tun(&mut self, now_ms: u64, out: &mut Vec<EgressDatagram>) {
        let start = out.len();
        self.finish_tun(now_ms, out);
        if self.carriers_engaged() {
            self.carrier_egress(std::time::Instant::now(), out, start);
        }
    }

    fn tick(&mut self, now_ms: u64, out: &mut Vec<EgressDatagram>) {
        let start = out.len();
        if let Some(pkts) = self.tick(now_ms) {
            out.extend(pkts.iter().cloned());
        }
        if self.carriers.is_some() {
            // This tick's egress onto its carriers, then the switch's
            // handshake (`carrier_pending`) and the carriers' timers.
            self.carrier_egress(std::time::Instant::now(), out, start);
            self.carrier_poll(now_ms, out);
        }
    }

    fn should_stop(&self) -> bool {
        self.should_stop()
    }

    fn drain_tun(&mut self, out: &mut Vec<Vec<u8>>) {
        self.drain_tun(out);
        out.append(&mut self.carrier_tun);
    }

    fn aux_fd(&self) -> Option<std::os::fd::RawFd> {
        self.carriers.as_ref().map(|c| c.aux_fd())
    }

    fn on_aux(&mut self, now_ms: u64, out: &mut Vec<EgressDatagram>) {
        self.carrier_poll(now_ms, out);
    }

    fn recycle(&mut self, batch: &mut Vec<EgressDatagram>) {
        self.recycle(batch);
    }

    fn flush_due(&mut self, now_ms: u64, out: &mut Vec<EgressDatagram>) {
        let start = out.len();
        self.tick_copies(now_ms, out);
        if self.carriers_engaged() {
            self.carrier_egress(std::time::Instant::now(), out, start);
        }
    }

    fn next_flush_ms(&self, now_ms: u64) -> Option<u64> {
        self.next_copy_delay_ms(now_ms)
    }

    fn next_tick_ms(&self, now_ms: u64) -> Option<u64> {
        let egress = self.next_scheduled_egress_delay_ms(now_ms);
        match (egress, self.carrier_timeout_hint_ms) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn next_timeout_ms(&self, now_ms: u64) -> Option<u64> {
        match (self.next_tick_ms(now_ms), self.next_copy_delay_ms(now_ms)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    fn prepare_inbound_batch(&mut self, batch: &mut yip_io::pipeline::Batch) {
        use crate::pipeline_work::{InboundResult, InboundWorkItem, PipelineBatchWork};

        let state = batch
            .work_state
            .get_or_insert_with(|| Box::new(PipelineBatchWork::new()));
        let Some(work) = state.downcast_mut::<PipelineBatchWork>() else {
            return;
        };
        work.inbound.clear();
        work.inbound_by_slot.fill(u8::MAX);
        work.outbound.clear();

        if self.obf_key.is_some() {
            return;
        }

        for i in 0..batch.count {
            let dg = &batch.bufs[i][..batch.lens[i]];
            if dg.is_empty()
                || (dg[0] != PacketType::Data as u8 && dg[0] != PacketType::SteeredData as u8)
            {
                continue;
            }
            let Some(peer_idx) = self.route_data(batch.srcs[i], dg) else {
                continue;
            };
            let peer_pk = self.peers[peer_idx].pubkey;
            let PeerSessionState::Established(epochs) = &self.peers[peer_idx].state else {
                continue;
            };
            let epoch = epochs.epoch();
            let (codec, recv_cipher, recv_phase) = epochs.current().inbound_worker_keys();
            let item_idx = u8::try_from(work.inbound.len()).unwrap_or(u8::MAX);
            work.inbound_by_slot[i] = item_idx;
            work.inbound.push(InboundWorkItem {
                buf_idx: i,
                peer_idx,
                peer_pk,
                epoch,
                codec,
                recv_cipher,
                recv_phase,
                result: InboundResult::Fallback,
            });
        }
    }

    fn on_udp_batch_item(
        &mut self,
        src: SocketAddr,
        batch: &mut yip_io::pipeline::Batch,
        index: usize,
        now_ms: u64,
        out: &mut Vec<EgressDatagram>,
    ) -> DispatchOut<'_> {
        use crate::pipeline_work::{InboundResult, PipelineBatchWork};

        let preopened = batch
            .work_state
            .as_ref()
            .and_then(|s| s.downcast_ref::<PipelineBatchWork>())
            .and_then(|work| {
                let slot = *work.inbound_by_slot.get(index)?;
                let item = work.inbound.get(usize::from(slot))?;
                match item.result {
                    InboundResult::Opened {
                        peer_idx,
                        peer_pk,
                        epoch,
                        counter,
                        phase,
                        class,
                        pt_len,
                    } => Some((peer_idx, peer_pk, epoch, counter, phase, class, pt_len)),
                    InboundResult::Fallback => None,
                }
            });

        if let Some((peer_idx, peer_pk, epoch, counter, phase, class, pt_len)) = preopened {
            // Re-validate peer identity in case `reload_config`/`remove_peer`
            // mutated `self.peers` while this batch was in flight. Never fall
            // back to `Dispatch::on_udp` here because `batch.bufs[index]` now
            // holds plaintext rather than the original wire datagram.
            let resolved_idx = match self.peers.get(peer_idx) {
                Some(p) if p.pubkey == peer_pk => peer_idx,
                _ => match self.index_of_pubkey(&peer_pk) {
                    Some(i) => i,
                    None => return DispatchOut::None,
                },
            };
            if !matches!(
                &self.peers[resolved_idx].state,
                PeerSessionState::Established(e)
                    if e.epoch() == epoch && e.current().check_replay(counter)
            ) {
                return DispatchOut::None;
            }
            self.peers[resolved_idx].last_activity_ms = now_ms;
            self.wake_peer(resolved_idx);
            let disp = self.dispatch_preopened(
                resolved_idx,
                src,
                epoch,
                counter,
                phase,
                class,
                &batch.bufs[index][..pt_len],
                now_ms,
            );
            return match disp {
                DispatchOut::None => DispatchOut::None,
                DispatchOut::Tun(inner) => DispatchOut::Tun(inner),
                DispatchOut::Udp(pkts) => {
                    out.extend(pkts.iter().cloned());
                    DispatchOut::Udp(&[])
                }
                DispatchOut::Both(inner, pkts) => {
                    out.extend(pkts.iter().cloned());
                    DispatchOut::Both(inner, &[])
                }
                DispatchOut::TunBatch(b) => DispatchOut::TunBatch(b),
                DispatchOut::TunBatchThenUdp(b, pkts) => {
                    out.extend(pkts.iter().cloned());
                    DispatchOut::TunBatchThenUdp(b, &[])
                }
            };
        }

        Dispatch::on_udp(self, src, batch.packet(index), now_ms, out)
    }

    fn prepare_outbound_batch(&mut self, batch: &mut yip_io::pipeline::Batch, now_ms: u64) {
        use crate::pipeline_work::PipelineBatchWork;

        let mut state = batch
            .work_state
            .take()
            .unwrap_or_else(|| Box::new(PipelineBatchWork::new()));
        let count = batch.count;
        if let Some(work) = state.downcast_mut::<PipelineBatchWork>() {
            work.inbound.clear();
            work.outbound.clear();
            work.copies.clear();
            for i in 0..count {
                let inner = &batch.bufs[i][..batch.lens[i]];
                if self.mode == TunnelMode::L3Tun
                    && crate::control::extract_ip_dst(inner).is_some_and(is_link_scoped_dst)
                {
                    self.metrics.record_link_scoped_drop();
                    continue;
                }
                if let Some(dst) = crate::control::extract_ip_dst(inner) {
                    if self.split_blocks(dst) {
                        // Dropped: nothing routes it outside the tunnel (#559).
                        self.split_tunnel.record_blocked(inner.len() as u64);
                        self.metrics
                            .record_split_tunnel_block(inner.len() as u64, 1);
                        self.metrics.record_drop(1);
                        continue;
                    }
                }
                if let Some(idx) = self.route_tun_index(inner) {
                    let can_offload =
                        matches!(self.peers[idx].state, PeerSessionState::Established(_))
                            && !self.peers[idx].relay
                            && self.peers[idx].daita_engine.is_none()
                            && self.obf_key.is_none()
                            && self.crypto_workers == 0
                            && self.traffic_defense.jitter_max_ms == 0
                            && self.scheduled_egress.is_empty();
                    if can_offload {
                        self.split_tunnel.record_routed(inner.len() as u64);
                        self.metrics
                            .record_split_tunnel_overlay(inner.len() as u64, 1);
                        self.peers[idx].last_activity_ms = now_ms;
                        self.wake_peer(idx);
                        self.peers[idx].tx_bytes += inner.len() as u64;
                        self.peers[idx].tx_packets += 1;
                        self.metrics.record_tx(inner.len() as u64, 1);
                        let PeerSessionState::Established(epochs) = &mut self.peers[idx].state
                        else {
                            unreachable!("matched Established");
                        };
                        if let Some(item) =
                            epochs.current_mut().prepare_outbound_item(inner, i, now_ms)
                        {
                            let ct_len = item.pt_len.saturating_add(16);
                            let sym_count = ct_len
                                .div_ceil(usize::from(item.params.symbol_size))
                                .max(1)
                                .saturating_add(item.repair as usize);
                            self.metrics.record_fec_tx(sym_count as u64);
                            work.outbound.push(item);
                        }
                        continue;
                    }
                }
                self.on_tun_into(inner, now_ms, &mut batch.egress);
            }
        } else {
            for i in 0..count {
                self.on_tun_into(&batch.bufs[i][..batch.lens[i]], now_ms, &mut batch.egress);
            }
        }
        // Copies due now go behind this batch's packets, which the worker
        // frames after this returns; with no packets planned, they go now.
        match state.downcast_mut::<PipelineBatchWork>() {
            Some(work) if !work.outbound.is_empty() => self.finish_tun(now_ms, &mut work.copies),
            _ => self.finish_tun(now_ms, &mut batch.egress),
        }
        batch.work_state = Some(state);
    }
}

impl PeerManager {
    /// UDP ingress. Obfuscation off ⇒ the plaintext 2a/2b/2c demux, verbatim.
    /// Obfuscation on ⇒ recover the real datagram — rendezvous-server
    /// datagrams via the network `obf_key` + `RDV_TYPE`, everything else by
    /// source + trial-unmask — run the SAME demux on it, then wrap the
    /// egress it produces.
    pub fn on_udp(&mut self, src: SocketAddr, dg: &[u8], now_ms: u64) -> DispatchOut<'_> {
        // Not every transport asks after each datagram, and what an earlier
        // one proved says nothing about this one.
        self.proven_sender = None;
        if self.traffic_held() {
            self.metrics.record_drop(1);
            return DispatchOut::None;
        }
        if self.obf_key.is_none() {
            if self.scheduled_egress.is_empty() {
                return self.on_udp_dispatch(src, dg, now_ms);
            }
            let (tun, tun_batch, mut udp) = own_dispatch(self.on_udp_dispatch(src, dg, now_ms));
            self.drain_scheduled_egress(now_ms, &mut udp);
            self.egress = udp;
            return match (tun, tun_batch, self.egress.is_empty()) {
                (Some(t), _, true) => {
                    self.tun_scratch = t;
                    DispatchOut::Tun(&self.tun_scratch)
                }
                (Some(t), _, false) => {
                    self.tun_scratch = t;
                    DispatchOut::Both(&self.tun_scratch, &self.egress)
                }
                (_, Some(b), true) => {
                    self.tun_batch_scratch = b;
                    DispatchOut::TunBatch(&self.tun_batch_scratch)
                }
                (_, Some(b), false) => {
                    self.tun_batch_scratch = b;
                    DispatchOut::TunBatchThenUdp(&self.tun_batch_scratch, &self.egress)
                }
                (None, None, false) => DispatchOut::Udp(&self.egress),
                (None, None, true) => DispatchOut::None,
            };
        }
        if dg.is_empty() {
            self.metrics.record_drop(1);
            return DispatchOut::None;
        }
        // A datagram from the configured rendezvous server is an obfuscated
        // control/relay message under the network `obf_key` and `RDV_TYPE`;
        // unwrap it before handing the plaintext `yip_rendezvous::Message`
        // bytes to `on_rdv`, then wrap only the peer-directed egress it
        // yields. Wrong key / wrong ptype ⇒ drop (fail-closed), never a panic.
        // One of the relay's other addresses (#568): only the answer to one
        // of our probes is taken here. Anything else from it, or what does
        // not unwrap as a relay message, takes the normal path (a peer may
        // share the address).
        if self.is_nat_probe_src(src) && !self.rdv_server_addrs.contains(&src) {
            if let Some(key) = self.obf_key {
                if let Some((yip_obf::RDV_TYPE, body)) = yip_obf::deobfuscate(&key, dg) {
                    if self.on_nat_datagram(src, &body) {
                        return DispatchOut::None;
                    }
                }
            }
        } else if self.rdv_server_addrs.contains(&src) {
            let Some(key) = self.obf_key else {
                return DispatchOut::None;
            };
            let Some((ptype, body)) = yip_obf::deobfuscate(&key, dg) else {
                return DispatchOut::None;
            };
            if ptype != yip_obf::RDV_TYPE {
                return DispatchOut::None;
            }
            let (tun, tun_batch, udp) = own_dispatch(self.on_rdv(src, &body, now_ms));
            return self.finish_wrapped(tun, tun_batch, udp, now_ms);
        }
        let Some(plain) = self.deobf_ingress_at(src, dg, now_ms) else {
            self.metrics.record_drop(1);
            return DispatchOut::None;
        };
        let (tun, tun_batch, udp) = own_dispatch(self.on_udp_dispatch(src, &plain, now_ms));
        self.finish_wrapped(tun, tun_batch, udp, now_ms)
    }

    /// Seal `inner`, FEC-encode, and write framed datagrams directly into `out`.
    /// Zero-copy ownership transfer avoids cloning and intermediate buffers.
    /// Append the egress for one TUN packet to `out`, which may already hold a
    /// burst's earlier packets. Those are finished: obfuscating or jittering them
    /// again would make them undecodable.
    pub fn on_tun_into(&mut self, inner: &[u8], now_ms: u64, out: &mut Vec<EgressDatagram>) {
        if self.traffic_held() {
            self.metrics.record_drop(1);
            return;
        }
        let jitter = self.traffic_defense.jitter_max_ms != 0 || !self.scheduled_egress.is_empty();
        if !jitter && self.obf_key.is_none() {
            self.on_tun_dispatch_into(inner, now_ms, out);
            return;
        }

        let mut fresh = std::mem::take(&mut self.tun_egress_scratch);
        fresh.clear();
        self.on_tun_dispatch_into(inner, now_ms, &mut fresh);
        self.wrap_tun_egress(&mut fresh, now_ms);
        out.append(&mut fresh);
        self.tun_egress_scratch = fresh;
    }

    /// End of a TUN burst: append packets still in the crypto pools, and the
    /// copies now due (#522), to `out`.
    pub fn finish_tun(&mut self, now_ms: u64, out: &mut Vec<EgressDatagram>) {
        if self.crypto_workers == 0 && !self.copies_owed() {
            return;
        }
        self.flush_owed(now_ms, out, true);
    }

    /// Copies due on time alone (#522), for the tick, `flush_due` and the
    /// sharded loop: a copy owed to the last packet of a flight, or to a
    /// retransmission, has no later packet to go out behind.
    pub(crate) fn tick_copies(&mut self, now_ms: u64, out: &mut Vec<EgressDatagram>) {
        if self.copies_owed() {
            self.flush_owed(now_ms, out, false);
        }
    }

    /// Append every established peer's due copies, and with `pools` what its
    /// crypto pool still holds, relay-wrapped and obfuscated, to `out`.
    fn flush_owed(&mut self, now_ms: u64, out: &mut Vec<EgressDatagram>, pools: bool) {
        let mut fresh = std::mem::take(&mut self.tun_egress_scratch);
        fresh.clear();
        // Every peer is visited anyway: leave the hint exact, so
        // `copies_owed` stops answering yes once the last copy has gone.
        let mut next_due: Option<u64> = None;
        for idx in 0..self.peers.len() {
            if let PeerSessionState::Established(epochs) = &mut self.peers[idx].state {
                let dp = epochs.current_mut();
                if pools {
                    dp.finish_tun(now_ms, &mut fresh);
                }
                dp.take_copies(now_ms, &mut fresh);
                // The old epoch, in its grace, owes the copies of the
                // retransmissions its NACKs asked for.
                if let Some(prev) = epochs.previous_mut() {
                    prev.take_copies(now_ms, &mut fresh);
                }
                if let Some(due) = epochs.next_copy_due_ms() {
                    next_due = Some(next_due.map_or(due, |d| d.min(due)));
                }
            }
            if fresh.is_empty() {
                continue;
            }
            self.metrics.record_fec_tx(fresh.len() as u64);
            if self.peers[idx].relay {
                for dg in std::mem::take(&mut fresh) {
                    fresh.extend(self.relay_wrap(idx, dg.bytes));
                }
            }
            self.egress_peer = Some(idx);
            self.wrap_tun_egress(&mut fresh, now_ms);
            out.append(&mut fresh);
        }
        self.copy_hint.store(
            next_due.unwrap_or(u64::MAX),
            std::sync::atomic::Ordering::Relaxed,
        );
        // Jittered packets that are due go out even with nothing new.
        self.wrap_tun_egress(&mut fresh, now_ms);
        out.append(&mut fresh);
        self.tun_egress_scratch = fresh;
    }

    /// Whether any established peer may owe copies: the shared hint, which
    /// every path that owes one lowers (a TUN packet, a retransmission, a
    /// flush at a handshake, relay switch or rekey) and every flush and scan
    /// sets exact again.
    pub(crate) fn copies_owed(&self) -> bool {
        // The hint is a lower bound of every owed copy's deadline, set
        // whenever one is owed: `u64::MAX` means none, at no scan.
        self.copy_hint.load(std::sync::atomic::Ordering::Relaxed) != u64::MAX
    }

    /// Milliseconds until the earliest copy owed falls due on time alone:
    /// loops with their own timers (`run_quic`, `run_tls`) wait no longer.
    pub(crate) fn next_copy_delay_ms(&self, now_ms: u64) -> Option<u64> {
        use std::sync::atomic::Ordering;
        let hint = self.copy_hint.load(Ordering::Relaxed);
        if hint == u64::MAX {
            return None;
        }
        if hint > now_ms {
            // Nothing can be due before the hint; at worst it wakes a loop
            // early, and the scan then puts it right.
            return Some(hint - now_ms);
        }
        self.next_copy_due_ms()
            .map(|due| due.saturating_sub(now_ms))
    }

    /// The earliest copy due over every peer, scanned, and stored back as
    /// the hint (`u64::MAX` when none is owed).
    fn next_copy_due_ms(&self) -> Option<u64> {
        use std::sync::atomic::Ordering;
        let hint = self.copy_hint.load(Ordering::Relaxed);
        if hint == u64::MAX {
            return None;
        }
        let due = self
            .peers
            .iter()
            .filter_map(|p| match &p.state {
                PeerSessionState::Established(epochs) => epochs.next_copy_due_ms(),
                _ => None,
            })
            .min();
        self.copy_hint
            .store(due.unwrap_or(u64::MAX), Ordering::Relaxed);
        due
    }

    /// Obfuscate and jitter datagrams that have not been through either.
    fn wrap_tun_egress(&mut self, fresh: &mut Vec<EgressDatagram>, now_ms: u64) {
        let jitter = self.traffic_defense.jitter_max_ms != 0 || !self.scheduled_egress.is_empty();
        match (jitter, self.obf_key.is_some()) {
            (false, false) => {}
            (false, true) => self.obf_egress(fresh),
            (true, true) => self.obf_egress_with_jitter(fresh, now_ms),
            (true, false) => self.jitter_unobfuscated_egress(fresh, now_ms),
        }
    }

    pub fn on_tun(&mut self, inner: &[u8], now_ms: u64) -> &[EgressDatagram] {
        let mut out = std::mem::take(&mut self.egress);
        out.clear();
        self.on_tun_into(inner, now_ms, &mut out);
        self.finish_tun(now_ms, &mut out);
        self.egress = out;
        &self.egress
    }

    /// #566: Inits per second above which every Init without a valid cookie
    /// is answered with a cookie instead of a handshake (`0`: always).
    pub fn set_handshake_cookie_threshold(&mut self, per_sec: u32) {
        self.cookie_threshold = per_sec;
    }

    /// #566: whether an authenticated Init outside the timestamp window is
    /// answered with a cookie (`Some`), or the default (`None`): yes without
    /// `obf_psk`, no with it, where a cookie for a replayed captured Init
    /// would tell an active prober this is a yip node.
    pub fn set_handshake_cookie_on_stale(&mut self, on: Option<bool>) {
        self.cookie_on_stale = on;
    }

    /// #566: see [`Self::set_handshake_cookie_on_stale`].
    pub(super) fn cookie_on_stale(&self) -> bool {
        self.cookie_on_stale.unwrap_or(self.obf_key.is_none())
    }

    pub fn tick(&mut self, now_ms: u64) -> Option<&[EgressDatagram]> {
        let _ = self.fresh_clock_offset();
        let _ = self.tick_dispatch(now_ms);
        if self.obf_key.is_some() {
            let mut tick_egress = std::mem::take(&mut self.tick_egress);
            let owners = std::mem::take(&mut self.tick_owners);
            self.obf_egress_by(&mut tick_egress, |n| owners.get(n).copied().flatten());
            self.tick_owners = owners;
            if !self.scheduled_egress.is_empty() {
                self.drain_scheduled_egress(now_ms, &mut tick_egress);
            }
            self.tick_egress = tick_egress;
        } else if !self.scheduled_egress.is_empty() {
            let mut tick_egress = std::mem::take(&mut self.tick_egress);
            self.drain_scheduled_egress(now_ms, &mut tick_egress);
            self.tick_egress = tick_egress;
        }
        // After the obfuscation above: `tick_copies` wraps its own.
        let mut tick_egress = std::mem::take(&mut self.tick_egress);
        self.tick_copies(now_ms, &mut tick_egress);
        self.tick_egress = tick_egress;
        if self.tick_egress.is_empty() {
            None
        } else {
            Some(&self.tick_egress)
        }
    }

    pub fn recycle(&mut self, batch: &mut Vec<EgressDatagram>) {
        for p in &mut self.peers {
            if let PeerSessionState::Established(epochs) = &mut p.state {
                epochs.current_mut().recycle(batch);
                if batch.is_empty() {
                    return;
                }
            }
        }
        batch.clear();
    }
    fn on_udp_dispatch(&mut self, src: SocketAddr, dg: &[u8], now_ms: u64) -> DispatchOut<'_> {
        self.egress_peer = None;
        if dg.is_empty() {
            self.metrics.record_drop(1);
            return DispatchOut::None;
        }
        // Rendezvous-server demux: a datagram from the configured server is a
        // control/relay message, not peer traffic. Skipped entirely when no
        // rendezvous is configured (pure-2a: no server-addr check at all).
        if self.relays.slot_of(src).is_some() {
            return self.on_rdv(src, dg, now_ms);
        }
        // The answer to one of our NAT probes, from one of the relay's
        // other addresses (#568). Anything else from there is handled as
        // from anyone: a peer may share the address.
        if self.is_nat_probe_src(src) && self.on_nat_datagram(src, dg) {
            return DispatchOut::None;
        }
        if self.worker_refuses_handshake(dg[0]) {
            return DispatchOut::None;
        }
        if dg[0] == PacketType::HandshakeInit as u8 {
            self.handle_handshake_init(src, dg, now_ms)
        } else if dg[0] == PacketType::HandshakeResp as u8 {
            self.handle_handshake_resp(src, dg, now_ms)
        } else if dg[0] == PacketType::HandshakeInitCookie as u8 {
            self.handle_handshake_init_cookie(src, dg, now_ms)
        } else if dg[0] == PacketType::HandshakeCookie as u8 {
            self.handle_handshake_cookie(src, dg, now_ms)
        } else if dg[0] == PacketType::HandshakeFrag as u8 {
            match self
                .handshake_reassembler
                .process_datagram_from(Some(src), dg)
            {
                Ok(Some(assembled)) => {
                    if assembled.is_empty() {
                        DispatchOut::None
                    } else if assembled[0] == PacketType::HandshakeInit as u8 {
                        self.handle_handshake_init(src, &assembled, now_ms)
                    } else if assembled[0] == PacketType::HandshakeResp as u8 {
                        self.handle_handshake_resp(src, &assembled, now_ms)
                    } else if assembled[0] == PacketType::HandshakeInitCookie as u8 {
                        self.handle_handshake_init_cookie(src, &assembled, now_ms)
                    } else if assembled[0] == PacketType::EncryptedControl as u8 {
                        // A control frame larger than the transport carries
                        // (a gossip record with a post-quantum cert over QUIC,
                        // #533), split by the sender. It is authenticated
                        // like any other once whole.
                        self.on_encrypted_control(src, &assembled, now_ms)
                    } else {
                        DispatchOut::None
                    }
                }
                _ => DispatchOut::None,
            }
        } else if dg[0] == PacketType::EncryptedControl as u8 {
            self.on_encrypted_control(src, dg, now_ms)
        } else if self.membership.is_some() && dg[0] == PacketType::Gossip as u8 {
            // Membership anti-entropy: a self-verifying gossip datagram. Only
            // reached with membership configured — a pure-2a/2b deployment never
            // sees `Gossip` traffic, so this branch is byte-identical there.
            if self.allow_plaintext_gossip {
                self.on_gossip(src, dg, now_ms)
            } else {
                DispatchOut::None
            }
        } else {
            self.handle_data_or_control(src, dg, now_ms)
        }
    }

    fn handle_daita_egress_actions(
        &mut self,
        idx: usize,
        start_len: usize,
        now_ms: u64,
        out: &mut Vec<EgressDatagram>,
    ) {
        let Some(mut engine) = self.peers[idx].daita_engine.take() else {
            return;
        };
        let now = std::time::Instant::now();
        let _ = engine.on_normal_sent(now);
        let actions = engine.on_tunnel_sent(now);
        let peer_ep = self.peers[idx].endpoint;
        let pads = actions
            .iter()
            .any(|a| matches!(a, yip_obf::DaitaAction::SendPadding { .. }));
        let df_clear = pads && self.peers[idx].state.egress_df_clear();

        for act in actions {
            match act {
                yip_obf::DaitaAction::SendPadding { timeout } => {
                    if let Some(dst) = peer_ep {
                        let junk = self.build_junk();
                        if timeout.is_zero() {
                            out.push(EgressDatagram {
                                dst,
                                bytes: junk,
                                fate: yip_io::poll::PADDING_FATE,
                                df_clear,
                            });
                        } else {
                            let key = self.obf_key_for_egress(Some(idx), dst, yip_obf::JUNK_TYPE);
                            if let Some(k) = key {
                                if let Some(masked) =
                                    yip_obf::obfuscate(&k, yip_obf::JUNK_TYPE, &junk[1..], 0)
                                {
                                    let deliver_after_ms =
                                        now_ms.saturating_add(timeout.as_millis().max(1) as u64);
                                    let dg = EgressDatagram {
                                        dst,
                                        bytes: masked,
                                        fate: yip_io::poll::PADDING_FATE,
                                        df_clear,
                                    };
                                    self.queue_scheduled_egress(dg, deliver_after_ms, out);
                                }
                            }
                        }
                        let _ = engine.on_padding_sent(now);
                        let _ = engine.on_tunnel_sent(now);
                    }
                }
                yip_obf::DaitaAction::BlockOutgoing {
                    timeout: _,
                    duration,
                } => {
                    if duration > std::time::Duration::ZERO {
                        let delay_ms = duration.as_millis().max(1) as u64;
                        let deliver_after_ms = now_ms.saturating_add(delay_ms);
                        let mut delayed = Vec::new();
                        for dg in out.drain(start_len..) {
                            delayed.push(dg);
                        }
                        if self.obf_key.is_some() {
                            self.obf_egress_by(&mut delayed, |_| Some(idx));
                        }
                        for dg in delayed {
                            self.queue_scheduled_egress(dg, deliver_after_ms, out);
                        }
                    }
                }
            }
        }
        self.peers[idx].daita_engine = Some(engine);
    }

    fn on_tun_dispatch_into(&mut self, inner: &[u8], now_ms: u64, out: &mut Vec<EgressDatagram>) {
        self.egress_peer = None;
        // #392: the host's link-scoped traffic (router solicitations, MLD,
        // mDNS, link-local unicast) is for this link only. Tunneling it would
        // keep every session active and leak host names to peers. L2 mode
        // carries the whole link, so it is left alone there.
        if self.mode == TunnelMode::L3Tun
            && crate::control::extract_ip_dst(inner).is_some_and(is_link_scoped_dst)
        {
            self.metrics.record_link_scoped_drop();
            return;
        }
        if let Some(dst) = crate::control::extract_ip_dst(inner) {
            if self.split_blocks(dst) {
                // Dropped: nothing routes it outside the tunnel (#559).
                self.split_tunnel.record_blocked(inner.len() as u64);
                self.metrics
                    .record_split_tunnel_block(inner.len() as u64, 1);
                self.metrics.record_drop(1);
                return;
            }
        }
        self.split_tunnel.record_routed(inner.len() as u64);
        self.metrics
            .record_split_tunnel_overlay(inner.len() as u64, 1);

        let idx = match self.route_tun_index(inner) {
            Some(i) => i,
            None => {
                // No configured peer owns this inner dst. With membership
                // enabled, try the gossip directory: an unknown mesh address may
                // resolve to a member we can admit at runtime and then bring up
                // via the normal lazy handshake. Without membership (or if the
                // dst isn't a mesh address, or isn't in the directory), fall
                // back to 2a/2b's drop — byte-identical.
                // #515: a member's mesh IPv4 resolves too, and its cert's
                // IPv4 routes are installed now rather than after the
                // handshake, so the packet below routes to it.
                let mut v4_cert = None;
                let resolved = match self.membership.as_ref() {
                    Some(m) => match ipv6_dst(inner) {
                        Some(dst) => m.resolve(&dst),
                        None => ipv4_dst(inner).and_then(|dst| {
                            m.resolve_v4(&dst).map(|(info, cert)| {
                                v4_cert = Some(cert.clone());
                                info
                            })
                        }),
                    },
                    None => None,
                };
                match resolved {
                    Some(info) => {
                        // Only the member's own address until the handshake
                        // verifies it: its advertised subnets wait for that,
                        // so a member that never answers captures nothing
                        // else.
                        if let Some((ip4, _)) = v4_cert.and_then(|c| c.node_ipv4()) {
                            self.install_owned_v4_routes(info.pubkey, vec![(ip4, 32)]);
                        }
                        self.admit_member(info.pubkey, info.endpoints, now_ms);
                        // The just-admitted peer registered `by_addr`, so this
                        // now resolves to it; re-drive the normal path below.
                        match self.route_tun_index(inner) {
                            Some(i) => i,
                            None => {
                                self.metrics.record_drop(1);
                                return;
                            }
                        }
                    }
                    None => {
                        self.metrics.record_drop(1);
                        return;
                    }
                }
            }
        };

        self.egress_peer = Some(idx);

        // Each branch below is a syntactically separate `match`/`if`, rather
        // than one `match` with arms that need different sibling `Peer`
        // fields (`pending_tun`, `pubkey`) alongside the state borrow: NLL
        // unifies a single match expression's borrow across all arms to the
        // arm that returns borrowed data, which then conflicts with any
        // other arm that also touches `self.peers[idx]`. Splitting into
        // independent statements gives each one its own borrow region.
        if matches!(self.peers[idx].state, PeerSessionState::Established(_)) {
            // Real Data egress for this peer (3b Task 4): mark it active so
            // the idle-cover-traffic gate in `tick_dispatch` does not fire
            // while real traffic is flowing.
            self.peers[idx].last_activity_ms = now_ms;
            self.wake_peer(idx);
            self.peers[idx].tx_bytes += inner.len() as u64;
            self.peers[idx].tx_packets += 1;
            self.metrics.record_tx(inner.len() as u64, 1);
            // A relay-reached peer's data-plane egress must be re-wrapped
            // through the server (dst = server); copy the bytes out first (the
            // DataPlane borrows `self.peers[idx]`) then wrap. A direct/punched
            // peer's datagrams already carry the correct `dst` — return them
            // borrowed, byte-identical to 2a.
            if !self.peers[idx].relay {
                let PeerSessionState::Established(epochs) = &mut self.peers[idx].state else {
                    unreachable!("just matched Established above");
                };
                let start_len = out.len();
                epochs.current_mut().on_tun_into(inner, now_ms, out);
                let added = out.len() - start_len;
                self.metrics.record_fec_tx(added as u64);
                self.handle_daita_egress_actions(idx, start_len, now_ms, out);
                return;
            }
            let start_len = out.len();
            let owned: Vec<Vec<u8>> = {
                let PeerSessionState::Established(epochs) = &mut self.peers[idx].state else {
                    unreachable!("just matched Established above");
                };
                let mut tmp = Vec::new();
                epochs.current_mut().on_tun_into(inner, now_ms, &mut tmp);
                self.metrics.record_fec_tx(tmp.len() as u64);
                tmp.into_iter().map(|d| d.bytes).collect()
            };
            for b in owned {
                if let Some(d) = self.relay_wrap(idx, b) {
                    out.push(d);
                }
            }
            self.handle_daita_egress_actions(idx, start_len, now_ms, out);
            return;
        }

        if matches!(self.peers[idx].state, PeerSessionState::Handshaking(_)) {
            Self::push_pending(&mut self.peers[idx].pending_tun, inner);
            return;
        }

        // Idle: buffer this packet and decide how to bring the peer up.
        Self::push_pending(&mut self.peers[idx].pending_tun, inner);
        if self.num_shards > 1 && self.shard_id != 0 {
            // Non-zero worker shards in multi-core sharding do not initiate handshakes;
            // Shard 0 owns all control plane negotiations.
            return;
        }
        self.refresh_member_endpoints(idx);
        // With no rendezvous configured, behave exactly as 2a: probe the
        // configured endpoint if there is one (else the peer is unreachable and
        // the packet stays buffered). With a rendezvous configured, ask the
        // path SM which candidate/action to take.
        let action = if !self.relays.is_empty() {
            self.peers[idx].path.advance(now_ms)
        } else {
            match self.peers[idx].endpoint {
                Some(ep) => PathAction::Probe(ep),
                None => PathAction::Idle,
            }
        };
        let dgs = match action {
            // The peer just looked us up: its Init is on the way and the
            // packet waits for that session (#568).
            PathAction::Probe(_) if self.nat_answer_wait(idx, now_ms) => None,
            PathAction::Probe(addr) => {
                let dgs = self.begin_handshake(idx, addr, false, now_ms);
                if dgs.is_some() {
                    self.nat_note_own_start(idx);
                }
                dgs
            }
            PathAction::Relay => {
                let server = self.server_addr();
                self.begin_handshake(idx, server, true, now_ms)
            }
            PathAction::NeedLookup => self.maybe_lookup(idx, now_ms),
            PathAction::Idle | PathAction::Failed => None,
        };
        if let Some(dgs) = dgs {
            out.extend(dgs);
        }
    }

    /// Check whether one unit of the per-second server send budget is
    /// available for peer `idx` without charging it yet (#608). Refreshes the
    /// 1-second window when due and records `lookup_refused_at` on refusal.
    pub(super) fn has_server_budget(&mut self, idx: usize, now_ms: u64, retry: bool) -> bool {
        if now_ms.saturating_sub(self.lookup_window_start_ms) >= 1_000 {
            self.lookup_window_start_ms = now_ms;
            self.lookups_in_window = 0;
            self.server_retries_in_window = 0;
        }
        let over = self.lookups_in_window >= SERVER_SEND_BUDGET_PER_SEC
            || (retry && self.server_retries_in_window >= SERVER_RETRY_BUDGET_PER_SEC);
        if over {
            if !retry {
                self.lookup_refused_at.get_or_insert(idx);
            }
            return false;
        }
        true
    }

    /// Charge one unit of the per-second server send budget after checking
    /// [`Self::has_server_budget`] and confirming there is a datagram to send.
    pub(super) fn charge_server_budget(&mut self, retry: bool) {
        self.lookups_in_window += 1;
        if retry {
            self.server_retries_in_window += 1;
        }
    }

    /// Take one unit of the per-second server send budget for peer `idx`
    /// (`retry`: a relayed-handshake retry, capped separately). On refusal
    /// the peer is remembered so the next pass starts with it.
    pub(super) fn take_server_budget(&mut self, idx: usize, now_ms: u64, retry: bool) -> bool {
        if !self.has_server_budget(idx, now_ms, retry) {
            return false;
        }
        self.charge_server_budget(retry);
        true
    }

    /// Index of the peer with static key `pk`, via `by_node` (O(1)) rather
    /// than a scan of `peers`; the key is re-checked, so a stale entry misses.
    pub(crate) fn index_of_pubkey(&self, pk: &[u8; 32]) -> Option<usize> {
        self.by_node
            .get(&node_id(pk))
            .copied()
            .filter(|&i| self.peers.get(i).is_some_and(|p| p.pubkey == *pk))
    }

    /// The `Established` peer whose endpoint is `src`, from `endpoint_index`
    /// (O(1), re-validated) instead of a scan of every peer. With several
    /// matches, one that a handshake put there wins over one that roamed
    /// there, then the lowest index.
    pub(super) fn established_at(&self, src: SocketAddr) -> Option<usize> {
        self.endpoint_index
            .get(&src)?
            .iter()
            .copied()
            .filter(|&i| self.is_established_at(i, src))
            .min_by_key(|&i| (self.peers[i].has_roamed(), i))
    }

    /// The `Established` peers whose endpoint is `src`, those a handshake put
    /// there first, at most [`MAX_PEERS_TRIED_AT_ADDR`]: for a datagram whose
    /// sender only its keys tell.
    pub(super) fn all_established_at(&self, src: SocketAddr) -> impl Iterator<Item = usize> + '_ {
        let at = self
            .endpoint_index
            .get(&src)
            .map(Vec::as_slice)
            .unwrap_or_default();
        let found = move |roamed: bool| {
            at.iter().copied().filter(move |&i| {
                self.is_established_at(i, src) && self.peers[i].has_roamed() == roamed
            })
        };
        found(false)
            .chain(found(true))
            .take(MAX_PEERS_TRIED_AT_ADDR)
    }

    /// Record that what `tick_egress` holds from `start` on is for peer `i`.
    fn claim_tick_egress(&mut self, start: usize, i: usize) {
        self.tick_owners.resize(start, None);
        self.tick_owners.resize(self.tick_egress.len(), Some(i));
    }

    fn is_established_at(&self, i: usize, src: SocketAddr) -> bool {
        self.peers.get(i).is_some_and(|p| {
            p.endpoint == Some(src) && matches!(p.state, PeerSessionState::Established(_))
        })
    }

    /// Set peer `i`'s endpoint, keeping `endpoint_index` current. Every
    /// production write of `Peer::endpoint` after construction goes through
    /// here, or through `move_endpoint` for a roam.
    pub(super) fn set_endpoint(&mut self, i: usize, endpoint: Option<SocketAddr>) {
        // A QUIC/TLS peer is reached only at its configured endpoint (#565):
        // roaming, candidates and relay escalation never move it, so its
        // traffic never leaves its carrier for raw UDP.
        if self.peers[i].endpoint != endpoint
            && self.peers[i]
                .transport
                .unwrap_or(self.transport_mode)
                .is_costume()
            && self.carriers.is_some()
        {
            return;
        }
        self.set_endpoint_unpinned(i, endpoint);
    }

    /// [`PeerManager::set_endpoint`] without the costume pin: a reload that
    /// changes the configured endpoint itself.
    pub(super) fn set_endpoint_unpinned(&mut self, i: usize, endpoint: Option<SocketAddr>) {
        self.write_endpoint(i, endpoint);
        self.peers[i].confirmed_endpoint = endpoint;
    }

    /// Write `Peer::endpoint` and move its `endpoint_index` entry.
    pub(super) fn write_endpoint(&mut self, i: usize, endpoint: Option<SocketAddr>) {
        if let Some(old) = self.peers[i].endpoint {
            if let Some(v) = self.endpoint_index.get_mut(&old) {
                v.retain(|&j| j != i);
                if v.is_empty() {
                    self.endpoint_index.remove(&old);
                }
            }
        }
        self.peers[i].endpoint = endpoint;
        if let Some(ep) = endpoint {
            let v = self.endpoint_index.entry(ep).or_default();
            if !v.contains(&i) {
                v.push(i);
            }
        }
    }

    /// Rebuild `endpoint_index` after peer indices shift.
    fn reindex_endpoints(&mut self) {
        self.endpoint_index.clear();
        for (i, p) in self.peers.iter().enumerate() {
            if let Some(ep) = p.endpoint {
                self.endpoint_index.entry(ep).or_default().push(i);
            }
        }
    }

    /// Registration refresh and liveness for every relay (#386): register
    /// with each relay whose jittered (16–24 s) timer is due, then send the
    /// self-lookups [`RelaySet::due_self_lookups`] names. The bounds there
    /// (down within 30 s idle, 11 s carrying) assume this runs at least every
    /// ~500 ms; `tick` runs every 10–50 ms. The relay peer pass over every
    /// peer runs only every [`RELAY_PEER_PASS_MS`]; the self-lookups in
    /// between use the carrying mask it last computed.
    fn tick_relays(&mut self, now_ms: u64) {
        let node = self.local_node_id;
        let due = self.relays.due_registrations(now_ms);
        if !due.is_empty() && self.num_shards > 1 && self.shard_id == 0 {
            // Re-send the relay addresses with every registration refresh.
            // A full queue no longer loses them (they are owed in order),
            // so this only repeats the current list.
            self.shard_msgs.push(crate::sharding::ShardMsg::RelayAddrs(
                self.rdv_server_addrs.clone(),
            ));
        }
        for i in due {
            // Mesh mode (membership configured): request a stateless v0.3.0
            // registration challenge (`RegChallengeReq`), and answer the
            // resulting `RegChallenge` with `RegisterSignedV2` + `NatObs` in
            // `on_rdv`. Non-mesh keeps the legacy unsigned `Register`.
            self.register_with(i, now_ms);
        }
        // TLS/REALITY relay-dial nodes send no `Lookup` (the relay only
        // relays), so they have no liveness signal: their one relay stays up.
        if self.relay_only {
            return;
        }
        if self
            .relay_pass_ms
            .is_none_or(|t| now_ms >= t.saturating_add(RELAY_PEER_PASS_MS))
        {
            self.relay_pass_ms = Some(now_ms);
            self.relay_carrying = self.relay_carrying_mask(now_ms);
            self.announce_relay_vias();
        }
        for i in self.relays.due_self_lookups(now_ms, self.relay_carrying) {
            if let Some(r) = self.relays.get(i) {
                self.tick_egress.push(r.lookup(node));
            }
        }
    }

    /// Ages out every peer's relay found bits and returns the relays that
    /// carry relayed traffic for us (bit `i` = slot `i`: those `relay_wrap`
    /// uses for a relay-reached peer). Announces nothing
    /// ([`PeerManager::announce_relay_vias`] does).
    pub(super) fn relay_carrying_mask(&mut self, now_ms: u64) -> u8 {
        let mut carrying = 0u8;
        for i in 0..self.peers.len() {
            self.peers[i].relay_track.age(now_ms);
            if !self.peers[i].relay {
                continue;
            }
            // `relay_slot` names a slot of the set: below `MAX_RELAYS` (2).
            carrying |= 1u8 << self.relay_slot(i).unwrap_or(0);
        }
        carrying
    }

    /// Whether [`Self::announce_relay_vias`] announces peer `idx`'s relay:
    /// it is on the relay path and has a session.
    pub(super) fn relay_via_announced_for(&self, idx: usize) -> bool {
        self.peers[idx].relay && matches!(self.peers[idx].state, PeerSessionState::Established(_))
    }

    /// Shard 0 of a sharded node: tell the worker shards, which send most
    /// of a peer's data, each established relayed peer's relay when it
    /// changed since the last announcement (`ShardMsg::RelayVia`). Does
    /// nothing elsewhere.
    pub(super) fn announce_relay_vias(&mut self) {
        if self.num_shards <= 1 || self.shard_id != 0 {
            return;
        }
        let addrs = self.relays.addrs();
        for i in 0..self.peers.len() {
            if !self.relay_via_announced_for(i) {
                continue;
            }
            let Some(addr) = addrs.get(self.relay_slot(i).unwrap_or(0)).copied() else {
                continue;
            };
            let p = &mut self.peers[i];
            if p.relay_track.via != Some(addr) {
                p.relay_track.via = Some(addr);
                self.shard_msgs.push(crate::sharding::ShardMsg::RelayVia {
                    peer_pk: p.pubkey,
                    addr,
                });
            }
        }
    }

    /// Whether peer `i` must be ticked on this pass. Everything but an idle
    /// established peer is ticked every pass; an idle established peer (no
    /// data within the feedback linger, no rekey, no previous epoch, no cover
    /// traffic) only every [`IDLE_PEER_TICK_MS`]. The first check reads only
    /// `idle_until_ms`, so skipping an idle peer does not touch its `Peer`.
    fn peer_tick_due(&mut self, i: usize, now_ms: u64) -> bool {
        if self.idle_until_ms.get(i).is_some_and(|&t| now_ms < t) {
            return false;
        }
        let cover = self.traffic_defense.cover_interval_ms.is_some()
            || self.peers[i].daita_engine.is_some();
        let idle = match &self.peers[i].state {
            PeerSessionState::Established(epochs) => {
                !(cover
                    || epochs.rekey.is_some()
                    || epochs.force_rekey
                    || epochs.previous.is_some()
                    || self.peers[i].roam.pending()
                    || epochs.current().is_active(now_ms))
            }
            _ => false,
        };
        // Not later than the next keepalive: visits a second apart would undo
        // its random timing. One due now goes out in this visit.
        let keepalive_at = match &self.peers[i].state {
            PeerSessionState::Established(epochs) => epochs.current().keepalive_at(),
            _ => u64::MAX,
        };
        if let Some(t) = self.idle_until_ms.get_mut(i) {
            *t = if idle {
                let next = now_ms.saturating_add(IDLE_PEER_TICK_MS);
                match keepalive_at > now_ms {
                    true => next.min(keepalive_at),
                    false => next,
                }
            } else {
                0
            };
        }
        true
    }

    /// Peer `i` saw traffic or changed session state: tick it on every pass
    /// again until it is found idle.
    pub(super) fn wake_peer(&mut self, i: usize) {
        if let Some(t) = self.idle_until_ms.get_mut(i) {
            *t = 0;
        }
    }

    /// Publishes this shard's per-peer statistics every 500 ms, or 1 ms per
    /// peer for big meshes: building every peer's stats is the costliest
    /// thing a tick does at 5,000 peers. Every shard publishes (#514): the
    /// data plane of any shard carries part of a peer's traffic.
    fn publish_peer_stats_if_due(&mut self, now_ms: u64) {
        let metrics_iv = 500u64.max(u64::try_from(self.peers.len()).unwrap_or(u64::MAX));
        let since_metrics = now_ms.saturating_sub(self.last_metrics_update_ms);
        if since_metrics >= metrics_iv
            || self.last_metrics_update_ms == 0
            || (self.peer_stats_dirty && since_metrics >= PEER_STATS_DIRTY_MS)
        {
            self.peer_stats_dirty = false;
            self.last_metrics_update_ms = now_ms.max(1);
            self.metrics
                .update_shard_peer_stats(self.shard_id, self.list_peers());
            if self.num_shards > 1 {
                self.metrics
                    .update_shard_status(self.shard_id, self.status_counters());
            }
        }
    }

    fn tick_dispatch(&mut self, now_ms: u64) -> Option<&[EgressDatagram]> {
        self.tick_egress.clear();
        self.tick_owners.clear();
        self.last_tick_ms = now_ms;

        // In multi-core sharded mode, non-zero worker shards ONLY drive DataPlane
        // session ticks (ARQ feedback / cover) for established sessions. Handshake initiation,
        // path state machine escalation, rekey scheduling, and registration refresh are
        // strictly owned by Shard 0 to prevent multi-shard handshake glare and epoch collisions.
        if self.num_shards > 1 && self.shard_id != 0 {
            self.publish_peer_stats_if_due(now_ms);
            for i in 0..self.peers.len() {
                if !self.peer_tick_due(i, now_ms) {
                    continue;
                }
                let relay = self.peers[i].relay;
                let start = self.tick_egress.len();
                let old_state = std::mem::replace(&mut self.peers[i].state, PeerSessionState::Idle);
                let new_state = match old_state {
                    PeerSessionState::Established(mut epochs) => {
                        epochs.retire_previous_if_due(now_ms);
                        log_blackhole_fallback(epochs.current_mut());
                        self.set_path_mtu_checks(i, relay, epochs.current_mut());
                        // Shard 0 does not see what goes unanswered here (#618).
                        if epochs.current().unanswered(now_ms) {
                            epochs.current_mut().unanswered_told();
                            self.shard_msgs.push(crate::sharding::ShardMsg::ForceRekey {
                                peer_pk: self.peers[i].pubkey,
                                conn_tag: epochs.conn_tag(),
                            });
                        }
                        if let Some(pkts) = epochs.current_mut().tick(now_ms) {
                            if relay {
                                let owned: Vec<Vec<u8>> =
                                    pkts.iter().map(|d| d.bytes.clone()).collect();
                                for b in owned {
                                    if let Some(d) = self.relay_wrap(i, b) {
                                        self.tick_egress.push(d);
                                    }
                                }
                            } else {
                                for d in pkts {
                                    self.tick_egress.push(EgressDatagram {
                                        fate: d.fate,
                                        dst: d.dst,
                                        bytes: d.bytes.clone(),
                                        df_clear: d.df_clear,
                                    });
                                }
                            }
                        }
                        for d in epochs.tick_previous(now_ms) {
                            if relay {
                                if let Some(w) = self.relay_wrap(i, d.bytes) {
                                    self.tick_egress.push(w);
                                }
                            } else {
                                self.tick_egress.push(d);
                            }
                        }
                        PeerSessionState::Established(epochs)
                    }
                    other => other,
                };
                self.peers[i].state = new_state;
                self.claim_tick_egress(start, i);
            }
            // Shard 0 moves this shard's IPv4 routes by message.
            self.refresh_names();
            self.drain_pending_control_egress();
            return if self.tick_egress.is_empty() {
                None
            } else {
                Some(&self.tick_egress)
            };
        }

        self.publish_peer_stats_if_due(now_ms);

        // ── bit error rate tests (#557): their control messages ───────────────
        self.tick_bert(now_ms);

        // ── yip-ctrl live netmap delta sync (#370), off-thread ────────────────
        // Before the relays' turn: the controller's relay list (on a restart,
        // the cached one) replaces `rendezvous=` before its first
        // registration (#386).
        self.poll_ctrl_sync();

        // ── registration refresh and relay liveness (#386) ────────────────
        // Keep our reflexive binding fresh on every relay so peers can find
        // us, and look ourselves up there to learn whether each relay is up.
        if !self.relays.is_empty() {
            self.tick_relays(now_ms);
        }
        // ── NAT classification and port prediction (#568) ─────────────────
        self.tick_nat(now_ms);

        for i in 0..self.peers.len() {
            // ── proactive escalation of an in-flight direct/punch handshake ──
            // With a rendezvous configured, keep driving the path SM while a
            // *direct/punch* handshake is in flight (pure-2a peers set no
            // rendezvous and never enter this block, so they cannot regress).
            // The probed candidate's window may have elapsed; escalate NOW
            // rather than retransmitting a doomed Init for the full
            // HANDSHAKE_TOTAL_MS. Escalation supersedes the 2a retransmit arm
            // below — we `continue`, so a peer is never both retransmitted (old
            // target) AND escalated in the same tick.
            //
            // #116: gated on `!via_relay` (is this in-flight Init a direct/punch
            // one?), NOT on `!peers[i].relay`. The `relay` flag can be set by an
            // inbound relayed packet (`on_relayed`) BEFORE our own punch->relay
            // escalation timer fires; the old `!relay` guard then skipped this
            // arm and the retransmit arm re-wrapped the SAME punch ephemeral over
            // the relay — preserving it (the pre-#36-inversion behavior the #34
            // freshness gate closes). Keying on the in-flight Init's own
            // `via_relay` instead makes the escalation redraw a FRESH ephemeral
            // regardless of when `relay` flipped, while a Relay Init (via_relay)
            // is still left to the retransmit arm (no ephemeral-churn loop).
            if !self.relays.is_empty()
                && matches!(self.peers[i].state, PeerSessionState::Handshaking(ref h) if !h.via_relay)
            {
                let target = match &self.peers[i].state {
                    PeerSessionState::Handshaking(h) => h.target,
                    _ => unreachable!("matched Handshaking above"),
                };
                match self.peers[i].path.advance(now_ms) {
                    PathAction::Relay => {
                        // #34: escalate the in-flight direct/punch attempt to the relay by
                        // sending a FRESH Init (new ephemeral + fresh ts) instead of
                        // preserving the old one (#36, inverted). The responder now
                        // REBUILDS on a fresh new-ephemeral relayed Init — freshness-gated
                        // in `relayed_handshake_init` — so preserving the ephemeral to hit a
                        // stale `cached_resp` is no longer necessary, and a captured replay
                        // of an old Init can no longer force a relay downgrade (the closed
                        // #36 tradeoff). `endpoint` is cleared (anti-mismatch, Fix-pass-2,
                        // as the removed `retarget_handshake` did): a late direct
                        // `[HandshakeResp]` for the abandoned punch candidate must not match
                        // this now-relay-flagged peer.
                        let server = self.server_addr();
                        self.peers[i].state = PeerSessionState::Idle;
                        self.set_endpoint(i, None);
                        // Paced: if the server budget is spent, the peer stays
                        // Idle in the Relaying stage and `drive_path_idle`
                        // starts the relayed handshake when its turn comes.
                        if self.has_server_budget(i, now_ms, false) {
                            if let Some(dgs) = self.begin_handshake(i, server, true, now_ms) {
                                self.charge_server_budget(false);
                                self.tick_egress.extend(dgs);
                            }
                        }
                        continue;
                    }
                    PathAction::Probe(addr) if addr != target => {
                        // #34: the SM chose a *different* candidate — re-target with a
                        // FRESH Init (new ephemeral + fresh ts), same inversion as the
                        // `Relay` arm above. `begin_handshake`'s direct branch re-stamps
                        // `endpoint` to `addr` itself.
                        //
                        // #116: this arm can now run with `relay == true` (the guard
                        // above keys on `!via_relay`, not `!relay`). We are re-targeting
                        // to a *direct* candidate, so clear `relay` — otherwise the bare
                        // direct Init we send here would be inconsistent with a set
                        // `relay` flag (the egress-wrap mismatch flagged near the Idle
                        // branch). The SM re-escalates to the relay after the punch
                        // window if the direct candidate also fails, redrawing again.
                        self.peers[i].state = PeerSessionState::Idle;
                        self.peers[i].relay = false;
                        if let Some(dgs) = self.begin_handshake(i, addr, false, now_ms) {
                            self.tick_egress.extend(dgs);
                        }
                        continue;
                    }
                    PathAction::NeedLookup => {
                        // The path SM escalated into (or is still in) the punch
                        // stage but has no reflexive candidate yet — e.g. a peer
                        // configured with BOTH a direct endpoint and a
                        // rendezvous: it starts `Handshaking` on the direct
                        // endpoint (via `on_tun`'s Idle branch, which never
                        // touches the path SM again once `Handshaking`), so
                        // without this arm the escalation-only `advance` call
                        // above would see `Direct -> Punching` and return
                        // `NeedLookup` here forever, and this match's old
                        // catch-all treated that as "do nothing" — no `Lookup`
                        // is ever sent, no reflexive candidate is learned, and
                        // the peer can never punch (it just rides out
                        // `HANDSHAKE_TOTAL_MS` on the doomed direct `Init` and
                        // eventually gives up). Emit the debounced lookup, same
                        // as `drive_path_idle` does for an `Idle` peer.
                        //
                        // This does NOT abandon the in-flight direct `Init` —
                        // no state mutation happens here, so the retransmit arm
                        // below still fires this tick if due, keeping the
                        // direct attempt alive alongside the new lookup. Once a
                        // candidate arrives (`on_rdv` -> `on_peer_candidate`), a
                        // later tick's `advance` returns `Probe(candidate)`,
                        // which the `addr != target` arm above re-targets to.
                        if let Some(dgs) = self.maybe_lookup(i, now_ms) {
                            self.tick_egress.extend(dgs);
                        }
                    }
                    // Same target / Idle / Failed: leave the in-flight
                    // handshake alone; the retransmit arm below handles it (do
                    // not double-send).
                    _ => {}
                }
            }

            if !self.peer_tick_due(i, now_ms) {
                continue;
            }
            let start = self.tick_egress.len();
            self.tick_roam(i, now_ms);
            let relay = self.peers[i].relay;
            let old_state = std::mem::replace(&mut self.peers[i].state, PeerSessionState::Idle);
            let new_state = match old_state {
                PeerSessionState::Established(mut epochs) => {
                    epochs.retire_previous_if_due(now_ms);
                    log_blackhole_fallback(epochs.current_mut());
                    self.set_path_mtu_checks(i, relay, epochs.current_mut());
                    self.drive_rekey_schedule(i, relay, &mut epochs, now_ms);
                    if let Some(pkts) = epochs.current_mut().tick(now_ms) {
                        if relay {
                            // Relay-reached peer: re-wrap each datagram through
                            // the server. Copy bytes out (borrow ends) then wrap.
                            let owned: Vec<Vec<u8>> =
                                pkts.iter().map(|d| d.bytes.clone()).collect();
                            for b in owned {
                                if let Some(d) = self.relay_wrap(i, b) {
                                    self.tick_egress.push(d);
                                }
                            }
                        } else {
                            self.tick_egress.extend(pkts.iter().cloned());
                        }
                    }
                    for d in epochs.tick_previous(now_ms) {
                        if relay {
                            if let Some(w) = self.relay_wrap(i, d.bytes) {
                                self.tick_egress.push(w);
                            }
                        } else {
                            self.tick_egress.push(d);
                        }
                    }
                    PeerSessionState::Established(epochs)
                }
                PeerSessionState::Handshaking(mut handshaking)
                    if now_ms.saturating_sub(handshaking.last_sent_ms) >= handshaking.retry_ms =>
                {
                    // A handshake goes the way it started (#568): `relay`
                    // can be set by a relayed packet while a direct one is
                    // in flight, and must not move its retries.
                    let relay = handshaking.via_relay;
                    if now_ms.saturating_sub(handshaking.started_ms) >= HANDSHAKE_TOTAL_MS {
                        // Whole attempt window elapsed without completing: the
                        // peer is unreachable. Give up and free the ephemeral;
                        // the next TUN packet starts a fresh attempt.
                        self.peers[i].pending_tun.clear();
                        if relay {
                            self.retry_direct_after_relay(i, now_ms);
                        }
                        PeerSessionState::Idle
                    } else if relay && !self.take_server_budget(i, now_ms, true) {
                        // Relayed retry deferred by the server budget; due
                        // again on the next pass.
                        PeerSessionState::Handshaking(handshaking)
                    } else {
                        // Retransmit the current Init (always the same
                        // ephemeral, refreshed below at growing ages) so the
                        // responder's cached reply stays valid — see
                        // HANDSHAKE_TOTAL_MS. Relay-reached peers re-wrap the
                        // retransmit through the server; direct/punched peers
                        // target the probed `target` address.
                        handshaking.retries = handshaking.retries.saturating_add(1);
                        handshaking.last_sent_ms = now_ms;
                        // A configured endpoint is dialled as given: the
                        // directory's candidates never replace it (#527).
                        if !relay && !self.peers[i].configured_endpoint {
                            let pubkey = self.peers[i].pubkey;
                            if let Some(next) = self.dial_candidates.get(&pubkey).and_then(|c| {
                                let start =
                                    usize::try_from(handshaking.retries).unwrap_or(0) % c.len();
                                c[start..]
                                    .iter()
                                    .chain(&c[..start])
                                    .copied()
                                    .find(|ep| self.raw_endpoint_available(*ep))
                            }) {
                                handshaking.target = next;
                                self.set_endpoint(i, Some(next));
                            }
                        }
                        handshaking.retry_ms = if self.obf_key.is_some() {
                            jitter_ms(HANDSHAKE_RETRY_MS)
                        } else {
                            HANDSHAKE_RETRY_MS
                        };
                        // #568: an Init unanswered for long enough gets a
                        // new timestamp (a responder that started after it
                        // was made refuses the old one). Only here, on the
                        // retransmit timer: nothing received triggers it.
                        let n = handshaking.hs.init_refreshes();
                        if n < crate::handshake::MAX_INIT_REFRESHES
                            && now_ms.saturating_sub(handshaking.version_ms)
                                >= INIT_REFRESH_FIRST_GAP_MS << n
                        {
                            let cert = self
                                .membership
                                .as_ref()
                                .map(Membership::own_cert_bytes)
                                .unwrap_or_default();
                            match handshaking.hs.refresh_init(&cert) {
                                Ok(pkt) => {
                                    handshaking.init_pkt = pkt;
                                    handshaking.version_ms = now_ms;
                                }
                                Err(e) => {
                                    eprintln!("peer_manager: Init not refreshed: {e}");
                                }
                            }
                        }
                        let frag_len = self.peer_handshake_limit(i);
                        let pkts =
                            handshake_packets(&handshaking.init_pkt, frag_len, &mut self.junk_rng);
                        for pkt in pkts {
                            if relay {
                                if let Some(d) = self.relay_wrap(i, pkt) {
                                    self.tick_egress.push(d);
                                }
                            } else {
                                self.tick_egress.push(EgressDatagram {
                                    fate: 0,
                                    dst: handshaking.target,
                                    bytes: pkt,
                                    df_clear: true,
                                });
                            }
                        }
                        PeerSessionState::Handshaking(handshaking)
                    }
                }
                other => other,
            };
            self.peers[i].state = new_state;
            self.claim_tick_egress(start, i);
        }

        // ── proactive path advancement ────────────────────────────────────
        // Only with a rendezvous configured (pure-2a `tick` is byte-identical
        // to before this block). For each Idle peer, drive the path SM: probe a
        // learned candidate, request a lookup, or escalate to relay — this is
        // what brings up a rendezvous-only (endpoint:None) peer, and keeps
        // hole-punching proactive rather than waiting on TUN traffic.
        if !self.relays.is_empty() {
            let n = self.peers.len();
            self.lookup_refused_at = None;
            for k in 0..n {
                let i = (self.lookup_cursor + k) % n;
                if matches!(self.peers[i].state, PeerSessionState::Idle) {
                    self.drive_path_idle(i, now_ms);
                }
            }
            if let Some(i) = self.lookup_refused_at {
                self.lookup_cursor = i;
            }
            // With two relays, established relayed peers are looked up again
            // once per refresh so their found sets stay current (#386) —
            // after the pass above, so unreached peers' first lookups get
            // the server budget first. One relay has no failover to feed.
            if self.relays.len() > 1 && !self.relay_only {
                for i in 0..n {
                    if self.peers[i].relay
                        && matches!(self.peers[i].state, PeerSessionState::Established(_))
                    {
                        self.maybe_relookup(i, now_ms);
                    }
                }
            }
        }

        // ── membership gossip ─────────────────────────────────────────────
        // Skipped entirely without membership (pure-2a/2b `tick` is unchanged).
        if self.membership.is_some() {
            self.tick_gossip(now_ms);
        }
        self.refresh_names();
        // Here and not in the rebuild: worker shards return above, so a
        // sharded node logs it once.
        for (pk, alias) in self.new_aliases_without_name() {
            eprintln!(
                "yipd: the alias {alias:?} of peer {} gives no DNS name (a reserved word, or no \
                 usable letters or digits); yipctl still accepts it",
                &crate::config::hex_encode(&pk)[..8]
            );
        }

        // ── idle cover traffic (3b Task 4 / DAITA) ──────────────────────────
        // Opt-in decoy traffic: only when obfuscation is on AND either
        // `traffic_defense.cover_interval_ms` or `cover_traffic_ms` is configured.
        // The legacy `cover_traffic_ms` is folded in at configuration, so
        // `daita set -p off` or `--cover-interval 0` stops it too (#559).
        let base_iv_opt = self.traffic_defense.cover_interval_ms;
        if let (true, Some(base_iv)) = (self.obf_key.is_some(), base_iv_opt) {
            let max_budget = 1420.max(OBF_MTU_BUDGET);
            let mut valid_buckets = [0usize; 8];
            let mut valid_count = 0usize;
            for &b in &self.traffic_defense.buckets {
                if b <= max_budget && valid_count < valid_buckets.len() {
                    valid_buckets[valid_count] = b;
                    valid_count += 1;
                }
            }

            for i in 0..self.peers.len() {
                if !matches!(self.peers[i].state, PeerSessionState::Established(_))
                    || self.peers[i].relay
                {
                    continue;
                }
                let Some(endpoint) = self.peers[i].endpoint else {
                    continue;
                };
                let current_iv = self.peers[i].next_cover_interval_ms.unwrap_or(base_iv);
                if now_ms.saturating_sub(self.peers[i].last_activity_ms) < current_iv
                    || now_ms.saturating_sub(self.peers[i].last_cover_ms) < current_iv
                {
                    continue;
                }
                let df_clear = self.peers[i].state.egress_df_clear();
                let burst_count = if self.traffic_defense.cover_burst_max <= 1 {
                    1
                } else {
                    usize::try_from(
                        self.junk_rng
                            .gen_range(1, self.traffic_defense.cover_burst_max),
                    )
                    .unwrap_or(1)
                };

                let start = self.tick_egress.len();
                for _ in 0..burst_count {
                    if valid_count == 0 {
                        let bytes = self.build_junk();
                        self.tick_egress.push(EgressDatagram {
                            fate: yip_io::poll::PADDING_FATE,
                            dst: endpoint,
                            bytes,
                            df_clear,
                        });
                    } else {
                        let b_idx =
                            usize::try_from(self.junk_rng.gen_range(0, (valid_count - 1) as u64))
                                .unwrap_or(0);
                        let b = valid_buckets[b_idx];
                        let fate = u16::try_from(b).unwrap_or(0);
                        self.tick_egress.push(EgressDatagram {
                            fate,
                            dst: endpoint,
                            bytes: vec![yip_obf::JUNK_TYPE],
                            df_clear,
                        });
                    }
                }
                self.claim_tick_egress(start, i);
                self.peers[i].last_cover_ms = now_ms;
                self.peers[i].next_cover_interval_ms = Some(jitter_ms(base_iv));
            }
        }

        // ── DAITA state machine timers ───────────────────────────────────────
        let now_instant = std::time::Instant::now();
        let daita_peers = if self.daita_ever { self.peers.len() } else { 0 };
        for i in 0..daita_peers {
            if !matches!(self.peers[i].state, PeerSessionState::Established(_)) {
                continue;
            }
            let Some(endpoint) = self.peers[i].endpoint else {
                continue;
            };
            let Some(mut engine) = self.peers[i].daita_engine.take() else {
                continue;
            };
            let start = self.tick_egress.len();
            let actions = engine.on_timer(now_instant);
            let pads = actions
                .iter()
                .any(|a| matches!(a, yip_obf::DaitaAction::SendPadding { .. }));
            let df_clear = pads && self.peers[i].state.egress_df_clear();
            for act in actions {
                match act {
                    yip_obf::DaitaAction::SendPadding { timeout } => {
                        let junk = self.build_junk();
                        if timeout.is_zero() {
                            self.tick_egress.push(EgressDatagram {
                                fate: yip_io::poll::PADDING_FATE,
                                dst: endpoint,
                                bytes: junk,
                                df_clear,
                            });
                        } else {
                            let key =
                                self.obf_key_for_egress(Some(i), endpoint, yip_obf::JUNK_TYPE);
                            if let Some(k) = key {
                                if let Some(masked) =
                                    yip_obf::obfuscate(&k, yip_obf::JUNK_TYPE, &junk[1..], 0)
                                {
                                    let deliver_after_ms =
                                        now_ms.saturating_add(timeout.as_millis().max(1) as u64);
                                    let dg = EgressDatagram {
                                        dst: endpoint,
                                        bytes: masked,
                                        fate: yip_io::poll::PADDING_FATE,
                                        df_clear,
                                    };
                                    Self::queue_scheduled(
                                        &mut self.scheduled_egress,
                                        dg,
                                        deliver_after_ms,
                                        &mut self.tick_egress,
                                    );
                                }
                            }
                        }
                        let _ = engine.on_padding_sent(now_instant);
                        let _ = engine.on_tunnel_sent(now_instant);
                    }
                    yip_obf::DaitaAction::BlockOutgoing { .. } => {}
                }
            }
            self.peers[i].daita_engine = Some(engine);
            self.claim_tick_egress(start, i);
        }

        // ── #41 cert-liveness sweep: drop any Established mesh peer whose cert has
        // expired / been revoked (roots exempt), so a revoked member loses its
        // session within a rekey interval rather than at process restart. Throttled
        // to once per rekey interval (verify_cert is not free). No-op when membership
        // is disabled (pure 2a/2b).
        if now_ms.saturating_sub(self.last_cert_sweep_ms) >= self.rekey_interval_ms {
            if let Some(m) = self.membership.as_ref() {
                self.last_cert_sweep_ms = now_ms;
                let now_s = now_secs();
                let stale: Vec<usize> = self
                    .peers
                    .iter()
                    .enumerate()
                    .filter(|(_, p)| {
                        matches!(p.state, PeerSessionState::Established(_))
                            && !m.member_or_admitted_cert_valid(
                                &p.pubkey,
                                p.admitted_cert_not_after,
                                now_s,
                            )
                    })
                    .map(|(i, _)| i)
                    .collect();
                for i in stale {
                    self.revoke_session(i, now_ms);
                }
                if let Some(m) = self.membership.as_mut() {
                    let _ = m.sweep_expired(now_s);
                }
                // A controller-supplied cert names its peer only while valid.
                let known = self.ctrl_cert_names.len();
                self.ctrl_cert_names.retain(|_, c| {
                    now_s
                        <= c.not_after
                            .saturating_add(crate::membership::clock_skew_secs())
                });
                self.names_dirty |= self.ctrl_cert_names.len() != known;
                self.refresh_names();
            }
        }

        // ── threshold CA certificate auto-renewal (70% TTL), off-thread ───────
        self.poll_cert_renewal(now_ms);
        if self.membership.is_some() && now_ms.saturating_sub(self.last_cert_check_ms) >= 5000 {
            self.last_cert_check_ms = now_ms;
            if let Some(m) = &self.membership {
                self.metrics.set_cert_not_after(m.own_cert().not_after);
            }
            if self.cert_renewal.due(now_ms) && self.check_cert_rotation(now_secs()) == Some(true) {
                if let Err(e) = self.start_cert_renewal() {
                    self.note_cert_renewal_failure(now_ms, e);
                }
            }
        }

        // ── SIGHUP: reload the config file (#567) ─────────────────────────────
        self.reload_if_signalled();

        // ── control socket dispatch ───────────────────────────────────────────
        if let Some(ctrl) = self.control.as_ref() {
            ctrl.publish_metrics(self);
            let mut reqs = Vec::new();
            while let Ok(req) = ctrl.try_recv() {
                reqs.push(req);
            }
            for req in reqs {
                self.handle_control_request(req);
            }
        }
        // Pings started above send their first probe in this tick.
        self.tick_pings();
        self.forget_stale_rtts();

        self.pump_mdns();

        self.drain_pending_control_egress();

        if self.tick_egress.is_empty() {
            None
        } else {
            Some(&self.tick_egress)
        }
    }
}

/// Parse an inner packet's IPv6 destination address (bytes 24..40 of a
/// standard fixed IPv6 header), or `None` if `inner` is too short or its
/// first nibble isn't `6` (IPv4, ARP, or a bare Ethernet frame in L2 mode
/// all fail this check, which is intentional — see `route_tun_index`).
/// Wall-clock UNIX seconds, for cert-validity checks (`not_before`/
/// `not_after`, widened by the membership clock-skew tolerance). This is a
/// **distinct** clock from the monotonic `now_ms` the event loop threads
/// through `on_udp`/`on_tun`/`tick`: `now_ms` drives handshake/path timers and
/// gossip debounce and must never be compared against a cert's validity
/// window. A pre-1970 clock (impossible in practice) degrades to `0`, which
/// simply fails every not-yet-valid cert closed — never panics.
fn now_secs() -> u64 {
    #[cfg(test)]
    if let Some(secs) = testutil::TEST_WALL_SECS.with(std::cell::Cell::get) {
        return secs;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn ipv6_src(inner: &[u8]) -> Option<Ipv6Addr> {
    if inner.len() < 40 || inner[0] >> 4 != 6 {
        return None;
    }
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&inner[8..24]);
    Some(Ipv6Addr::from(octets))
}

fn ipv6_dst(inner: &[u8]) -> Option<Ipv6Addr> {
    if inner.len() < 40 || inner[0] >> 4 != 6 {
        return None;
    }
    let mut octets = [0u8; 16];
    octets.copy_from_slice(&inner[24..40]);
    Some(Ipv6Addr::from(octets))
}

pub(super) fn ipv4_src(inner: &[u8]) -> Option<Ipv4Addr> {
    if inner.len() < 20 || inner[0] >> 4 != 4 {
        return None;
    }
    Some(Ipv4Addr::new(inner[12], inner[13], inner[14], inner[15]))
}

pub(super) fn ipv4_dst(inner: &[u8]) -> Option<Ipv4Addr> {
    if inner.len() < 20 || inner[0] >> 4 != 4 {
        return None;
    }
    Some(Ipv4Addr::new(inner[16], inner[17], inner[18], inner[19]))
}

// ── obfuscation free helpers (3a) ───────────────────────────────────────────

/// Rebuild the plaintext datagram `[ptype] ‖ body` that the pre-obfuscation
/// demux expects, from a deobfuscated `(ptype, body)` pair.
fn reassemble(ptype: u8, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(1 + body.len());
    v.push(ptype);
    v.extend_from_slice(body);
    v
}

#[cfg(test)]
pub(super) fn copy_into_reusable_egress(target: &mut Vec<EgressDatagram>, src: &[EgressDatagram]) {
    target.truncate(src.len());
    for (i, s) in src.iter().enumerate() {
        if i < target.len() {
            target[i].fate = s.fate;
            target[i].dst = s.dst;
            target[i].df_clear = s.df_clear;
            target[i].bytes.clear();
            target[i].bytes.extend_from_slice(&s.bytes);
        } else {
            target.push(EgressDatagram {
                fate: s.fate,
                dst: s.dst,
                bytes: s.bytes.clone(),
                df_clear: s.df_clear,
            });
        }
    }
}

type OwnedDispatchParts = (Option<Vec<u8>>, Option<Vec<Vec<u8>>>, Vec<EgressDatagram>);

/// Decompose a borrowed [`DispatchOut`] into owned `(tun, udp)` parts so the
/// `self` borrow it holds can end before the egress is wrapped and re-returned.
/// Mirrors the clone-to-owned pattern already used by `relayed_data` /
/// `handle_data_or_control` where borrows would otherwise fight.
fn own_dispatch(out: DispatchOut<'_>) -> OwnedDispatchParts {
    match out {
        DispatchOut::None => (None, None, Vec::new()),
        DispatchOut::Tun(b) => (Some(b.to_vec()), None, Vec::new()),
        DispatchOut::Udp(e) => (None, None, e.to_vec()),
        DispatchOut::Both(b, e) => (Some(b.to_vec()), None, e.to_vec()),
        DispatchOut::TunBatch(b) => (None, Some(b.to_vec()), Vec::new()),
        DispatchOut::TunBatchThenUdp(b, e) => (None, Some(b.to_vec()), e.to_vec()),
    }
}

/// Whether `ptype` is a handshake datagram, whole or fragmented. These are sent
/// before a session key exists (or to replace one), so under obfuscation they
/// use the network key.
fn is_handshake_type(ptype: u8) -> bool {
    ptype == PacketType::HandshakeInit as u8
        || ptype == PacketType::HandshakeResp as u8
        || ptype == PacketType::HandshakeFrag as u8
        || ptype == PacketType::HandshakeCookie as u8
        || ptype == PacketType::HandshakeInitCookie as u8
}

/// The maximum obfuscation padding (bytes) for an envelope leading with
/// `ptype`, whose current plaintext datagram (type byte + body) is `dg_len`
/// bytes: generous for handshakes (they are small and otherwise highly
/// fingerprintable), modest for data/control/gossip (already near the path
/// MTU), always bounded so the wrapped datagram stays within [`OBF_MTU_BUDGET`].
fn obf_pad_max(ptype: u8, dg_len: usize) -> usize {
    // `dg_len` counts the leading type byte too; the envelope re-adds its own
    // header (nonce+type+len), so budget against the body length.
    let body_len = dg_len.saturating_sub(1);
    let room = OBF_MTU_BUDGET.saturating_sub(body_len + yip_obf::MIN_ENVELOPE);
    if is_handshake_type(ptype) {
        room
    } else {
        room.min(OBF_DATA_PAD_MAX)
    }
}

/// #568: where the `next` epoch `conn_tag` of a peer sends: over the relay
/// or directly to `addr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct NextPath {
    pub(super) conn_tag: u64,
    pub(super) relay: bool,
    pub(super) addr: SocketAddr,
}

/// The message that gives the other shards the epoch `dp`.
fn epoch_msg(
    peer_pk: [u8; 32],
    dp: &mut DataPlane,
    endpoint: Option<SocketAddr>,
    confirmed: bool,
    relay: bool,
    (cert_routes_v4, cert_routes_v4_withheld): (Vec<(Ipv4Addr, u8)>, bool),
) -> Box<crate::sharding::SessionEpochMsg> {
    // The raw keys are the epoch's first; they are erased at its first step.
    debug_assert!(
        dp.session().send_step() == 0 && dp.session().recv_step() == 0,
        "an epoch is given to the other shards before it steps"
    );
    Box::new(crate::sharding::SessionEpochMsg {
        peer_pk,
        send_key: *dp.raw_send_key(),
        recv_key: *dp.raw_recv_key(),
        auth_key: *dp.auth_key(),
        hp_key: *dp.hp_key(),
        endpoint,
        confirmed_endpoint: endpoint,
        confirmed,
        relay,
        replay: dp.session_mut().share_replay(),
        cert_routes_v4,
        cert_routes_v4_withheld,
    })
}

/// A uniformly-random padding length in `0..=max`, drawn from the OS RNG.
/// `max == 0` ⇒ `0` (no `getrandom` call). No numeric `as` casts.
#[expect(clippy::expect_used, reason = "OS RNG failure is unrecoverable")]
fn random_pad(max: usize) -> usize {
    if max == 0 {
        return 0;
    }
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("OS RNG");
    let v = u64::from_le_bytes(b);
    let span = u64::try_from(max).unwrap_or(u64::MAX).saturating_add(1);
    usize::try_from(v % span).unwrap_or(0)
}

/// Draw a value uniformly in `[base - base/4, base + base/4]` (±25%) via the
/// OS RNG — used to jitter a control-plane timing cadence under `obf_psk` so
/// repeated fires (handshake retry, registration refresh, gossip digest)
/// don't emit a clean lockstep inter-arrival signature to a traffic-analysis
/// observer. Mirrors `random_pad`'s `getrandom` usage.
///
/// Callers MUST re-roll and STORE the result after each fire, then compare
/// the next fire against the stored value — never re-derive/re-roll the
/// comparison threshold on every tick. A per-tick re-roll would resample the
/// remaining-time comparison on every poll before it is due, which biases
/// and compresses the effective interval instead of jittering it.
///
/// `base < 4` ⇒ `base` exactly (no `getrandom` call) since `base / 4 == 0`
/// leaves nothing to jitter; not reached by any of the three cadences this
/// is applied to (1_000 / 20_000 / 5_000 ms). No numeric `as` casts.
#[expect(clippy::expect_used, reason = "OS RNG failure is unrecoverable")]
pub(crate) fn jitter_ms(base: u64) -> u64 {
    let spread = base / 4;
    if spread == 0 {
        return base;
    }
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("OS RNG");
    let v = u64::from_le_bytes(b);
    let span = spread.saturating_mul(2).saturating_add(1);
    (base - spread) + (v % span)
}

fn now_wall_clock_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

// ── tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
pub(crate) mod testutil;

/// Whether `dst` is scoped to the local link and must not cross the tunnel:
/// IPv6 link-local unicast (`fe80::/10`), interface- or link-scoped multicast
/// (`ff01::/16`, `ff02::/16`, and the reserved scope 0), IPv4 link-local
/// (`169.254.0.0/16`), local-network multicast (`224.0.0.0/24`) and the
/// limited broadcast address.
pub(crate) fn is_link_scoped_dst(dst: std::net::IpAddr) -> bool {
    match dst {
        std::net::IpAddr::V6(a) => {
            let s0 = a.segments()[0];
            s0 & 0xffc0 == 0xfe80 || (a.is_multicast() && s0 & 0x000f <= 2)
        }
        std::net::IpAddr::V4(a) => {
            let o = a.octets();
            a.is_link_local() || (o[0] == 224 && o[1] == 0 && o[2] == 0) || a.is_broadcast()
        }
    }
}

impl PeerManager {
    /// Tell a session which MTU checks apply to its path (#536, #538): the
    /// black-hole check on the raw path only; the local interface MTU on
    /// raw and relay paths, through a relay counting the `RelaySend` header
    /// against the interface toward the relay server.
    fn set_path_mtu_checks(&mut self, i: usize, relay: bool, dp: &mut crate::dataplane::DataPlane) {
        let checks = self.mtu_checks_for(i);
        dp.set_blackhole_check(checks && !relay);
        let via = if relay {
            self.relay_wrap(i, Vec::new())
                .map(|d| (d.dst, relay::RELAY_SEND_OVERHEAD))
        } else {
            None
        };
        dp.set_local_mtu_check(checks, via);
    }
}

/// Log the session's MTU black-hole fallback, if one happened since the last
/// tick (#536).
fn log_blackhole_fallback(dp: &mut crate::dataplane::DataPlane) {
    let Some(f) = dp.take_blackhole_note() else {
        return;
    };
    if f.df_clear {
        eprintln!(
            "yipd: path toward {} has a hop narrower than the floor: {}-byte probes \
             pass only with DF clear; sending to it with DF clear (routers fragment), \
             symbol size {} -> {}",
            f.peer, f.passed_len, f.from, f.to
        );
    } else if let Some(mtu) = f.local_mtu {
        eprintln!(
            "yipd: local interface MTU {mtu} toward {}: {}-byte datagrams cannot leave; \
             symbol size {} -> {}",
            f.peer, f.lost_len, f.from, f.to
        );
    } else {
        eprintln!(
            "yipd: MTU black hole toward {}: {}-byte probes lost, {}-byte probes through; \
             symbol size {} -> {}",
            f.peer, f.lost_len, f.passed_len, f.from, f.to
        );
    }
}

/// Recovered over recovered plus lost, in percent; `None` with neither,
/// rather than a 100% nothing was measured for (#560).
pub(crate) fn recovery_rate_pct(recovered: u64, lost: u64) -> Option<f32> {
    let total = recovered.saturating_add(lost);
    (total > 0).then(|| recovered as f32 / total as f32 * 100.0)
}

/// The mesh's own ranges: the self-certifying `fd00::/8`, and this node's
/// mesh IPv4 subnet if it has one (masked to its prefix).
fn mesh_ranges(local_v4: Option<(Ipv4Addr, u8)>) -> Vec<(IpAddr, u8)> {
    let mut v = vec![(IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0)), 8)];
    if let Some((a, p)) = local_v4 {
        let p = p.min(32);
        let mask = u32::MAX.checked_shl(32 - u32::from(p)).unwrap_or(0);
        v.push((IpAddr::V4(Ipv4Addr::from(u32::from(a) & mask)), p));
    }
    v
}

/// Whether two prefixes share an address: one contains the other.
fn prefixes_overlap((a, pa): (IpAddr, u8), (b, pb): (IpAddr, u8)) -> bool {
    let bits = |ip: IpAddr| match ip.to_canonical() {
        IpAddr::V4(v) => (u128::from(u32::from(v)) << 96, true),
        IpAddr::V6(v) => (u128::from(v), false),
    };
    let ((x, x4), (y, y4)) = (bits(a), bits(b));
    if x4 != y4 {
        return false;
    }
    let len = |p: u8| {
        if x4 {
            u32::from(p.min(32))
        } else {
            u32::from(p.min(128))
        }
    };
    let p = len(pa).min(len(pb));
    let mask = u128::MAX.checked_shl(128 - p).unwrap_or(0);
    x & mask == y & mask
}

/// The FIPS 203 name of `kem`, as `yipctl topology` shows it (#559).
pub(crate) fn kem_label(kem: yip_crypto::PqKemAlgorithm) -> &'static str {
    match kem {
        yip_crypto::PqKemAlgorithm::MlKem512 => "ML-KEM-512",
        yip_crypto::PqKemAlgorithm::MlKem768 => "ML-KEM-768",
        yip_crypto::PqKemAlgorithm::MlKem1024 => "ML-KEM-1024",
    }
}

#[cfg(test)]
mod cookie_tests;
#[cfg(test)]
mod tests;

#[cfg(test)]
mod ctrl_tests;
#[cfg(test)]
mod transport_tests;

#[cfg(test)]
mod relay_move_tests;

#[cfg(test)]
mod reflexive_tests;

#[cfg(test)]
mod init_order_tests;

#[cfg(test)]
mod relay_flag_tests;

#[cfg(test)]
mod reply_tests;

#[cfg(test)]
mod cached_resp_tests;

#[cfg(test)]
mod crossing_init_tests;

#[cfg(test)]
mod relay_candidate_tests;

#[cfg(test)]
mod rate_limit_tests;

#[cfg(test)]
mod v4_owner_tests;
