//! The mesh membership directory: gossiped, CA-verified `Record`s for every
//! known member, plus the anti-entropy protocol that converges directories
//! across nodes. This is the KNOWLEDGE layer (all members we've heard about
//! via gossip) — separate from `PeerManager`'s peer table (active sessions).
//! Not yet wired into `PeerManager`/`tunnel.rs`; Task 6 drives `on_gossip`/
//! `tick_digest` over real Noise sessions and calls `resolve`/`verify_cert`/
//! `own_cert_bytes` from the handshake path.
//!
//! ## Clocks (do not conflate these)
//! - **Cert validity** (`verify_cert`, `ingest_record`, the expiry sweep) is
//!   WALL-CLOCK seconds (`SystemTime::now().duration_since(UNIX_EPOCH)`).
//! - **Gossip debounce** (`tick_digest`) is MONOTONIC milliseconds (e.g. from
//!   `Instant`). It has nothing to do with cert validity and must never be
//!   compared against `not_before`/`not_after`.
#![allow(
    dead_code,
    reason = "directory/gossip logic not wired into PeerManager until Task 6"
)]

use std::collections::HashMap;
use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use yip_membership::names::{
    fallback_device_name, validate_own_label, NameClaim, NameError, NameSource,
};
use yip_membership::record;
use yip_membership::{node_addr, node_id, Cert, GossipMsg, NodeId, Record, RootSet};

/// Cert validity is widened by this many WALL-CLOCK seconds on both ends to
/// tolerate clock skew between nodes (matches the `yip-ca`/`yip-membership`
/// convention of an explicit, small, documented skew rather than an
/// unbounded one). Production default; see [`clock_skew_secs`] for the
/// test-only env override.
const CLOCK_SKEW_SECS: u64 = 300;

/// The cert-validity clock-skew widening (seconds), read once from
/// `YIP_CERT_SKEW_SECS` (default [`CLOCK_SKEW_SECS`] = 300). Overridable only
/// so netns tests can make a cert expire in seconds instead of waiting out the
/// 5-minute production grace; production leaves the var unset. Cached, so the
/// value is stable for the process's lifetime (a mid-run change cannot shrink
/// an already-honored validity window).
pub(crate) fn clock_skew_secs() -> u64 {
    static SKEW: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SKEW.get_or_init(|| {
        std::env::var("YIP_CERT_SKEW_SECS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(CLOCK_SKEW_SECS)
    })
}

/// Minimum spacing, in MONOTONIC milliseconds, between digests emitted by
/// `tick_digest` — pure gossip-chattiness control, unrelated to cert clocks.
const GOSSIP_INTERVAL_MS: u64 = 5_000;
mod revocations;
mod revocations_journal;

/// Max encoded size of a `GossipMsg::Records` reply holding more than one
/// record, so that its control frame fits the path MTU
/// (`peer_manager::OBF_MTU_BUDGET`, less the frame's 28 bytes). A count would
/// not bound it: a record is about 250 bytes, or 1.5 KB when its cert carries a
/// post-quantum key. A larger record goes out alone. This also keeps a
/// `PullRequest` naming everything we hold from producing one huge datagram.
const MAX_GOSSIP_RECORDS_LEN: usize = 1_392;

/// Max `(node_id, seq)` entries carried in a single `GossipMsg::Digest`
/// emitted by `tick_digest` (#44). Each entry encodes as `NodeId(16) +
/// seq(8) = 24` bytes. A directory larger than this cap is split across
/// multiple `Digest` messages (mirrors `MAX_GOSSIP_RECORDS_LEN` for
/// `Records`), instead of one unboundedly large digest — which, at ≥~2731
/// entries, would encode past 65535 bytes and make `yip_obf::obfuscate`'s
/// `u16` body-length cast fail (fail-soft as of #44, but still unshippable),
/// and which in any case cannot converge once it exceeds the network MTU.
///
/// Sized so one whole obfuscated digest datagram stays comfortably under
/// `peer_manager::OBF_MTU_BUDGET` (1200 bytes):
///   `PacketType`(1) + `Digest` tag(1) + count(2) + 40 entries × 24
///     + obf envelope (nonce 8 + type 1 + body_len 2 = 11) + IP/UDP (~28)
///   = 1 + 1 + 2 + 960 + 11 + 28 = 1003, well under 1200.
const MAX_GOSSIP_DIGEST_ENTRIES: usize = 40;

/// The lowest `seq` our own record may be signed at now: wall-clock Unix
/// milliseconds. A node that restarts starts above every record it signed
/// in an earlier run (unless the clock went back, or it re-signed more than
/// once a millisecond), so peers holding the old record pull the new one;
/// a seq counted from zero could reach the old run's value again with
/// different content, and digests (which compare only seqs) would never
/// move it. A received record for our own `node_id` with a higher seq is
/// still an earlier run's: `insert_if_newer` re-signs ours above it.
fn own_seq_floor() -> u64 {
    #[cfg(test)]
    if let Some(ms) = TEST_SEQ_FLOOR.with(std::cell::Cell::get) {
        return ms;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
thread_local! {
    /// Replaces the wall clock in [`own_seq_floor`] on this test thread.
    pub(crate) static TEST_SEQ_FLOOR: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

/// Minimum monotonic interval (ms) between local [`Membership::rename`] calls.
pub const RENAME_COOLDOWN_MS: u64 = 10_000;

/// Burst capacity of the per-peer `seq`-bump token bucket so legitimate initial
/// sync and endpoint updates never stall while continuous rename spam is dropped.
const PEER_SEQ_BURST: u32 = 3;

/// Token refill period (monotonic ms) for the per-peer `seq`-bump token bucket
/// (1 token every 2 seconds).
const PEER_SEQ_REFILL_MS: u64 = 2_000;

/// Errors returned by [`Membership::rename`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenameError {
    /// This node's certificate has a CA-pinned `TAG_DEVICE_NAME` that cannot be
    /// overridden locally.
    CaPinned(String),
    /// The requested device name failed DNS label validation.
    InvalidName(NameError),
    /// A rename was attempted before [`RENAME_COOLDOWN_MS`] elapsed since the
    /// previous rename.
    RateLimited { retry_after_ms: u64 },
}

impl fmt::Display for RenameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RenameError::CaPinned(pinned) => {
                write!(
                    f,
                    "device name is CA-pinned to {pinned:?} and cannot be renamed locally"
                )
            }
            RenameError::InvalidName(err) => write!(f, "invalid device name: {err}"),
            RenameError::RateLimited { retry_after_ms } => {
                write!(f, "rename rate-limited; retry after {retry_after_ms} ms")
            }
        }
    }
}

impl std::error::Error for RenameError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            RenameError::InvalidName(err) => Some(err),
            RenameError::CaPinned(_) | RenameError::RateLimited { .. } => None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct PeerSeqBucket {
    tokens: u32,
    last_refill_ms: u64,
}

/// A resolved member: its data-plane public key and last-known reachable
/// endpoints (from the directory, i.e. gossip — not necessarily live).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberInfo {
    pub pubkey: [u8; 32],
    pub endpoints: Vec<SocketAddr>,
}

/// Most endpoints a node advertises for itself when it listens on a wildcard.
pub const MAX_OWN_ENDPOINTS: usize = 8;

/// The endpoints this node advertises in its gossip record (#515).
///
/// A concrete `listen` address is advertised as is. A wildcard (`0.0.0.0` or
/// `[::]`) is not dialable, so it is replaced by the host's interface
/// addresses at the listen port, minus the ones a peer cannot or should not
/// dial: loopback, link-local, multicast, private ones (RFC 1918, 100.64/10,
/// IPv6 unique-local: a LAN's, a container bridge's or another VPN's layout is
/// not published to every member; `advertise=` lists them when wanted), and
/// this node's own mesh addresses
/// (`own_v6`, `own_v4`), which live on the tunnel device, and any address
/// inside a subnet this node routes into the mesh (`own_routes_v4`): a peer
/// routing that subnet through its tunnel would send the outer packets into
/// the tunnel. An IPv4 wildcard socket gets IPv4 addresses only. At most
/// [`MAX_OWN_ENDPOINTS`]. A host with no public interface address (behind
/// NAT, most cloud VMs) publishes nothing and is reached through the
/// rendezvous server or by dialling out.
pub fn own_endpoints_from(
    listen: SocketAddr,
    host_addrs: &[std::net::IpAddr],
    own_v6: Ipv6Addr,
    own_v4: Option<std::net::Ipv4Addr>,
    own_routes_v4: &[(std::net::Ipv4Addr, u8)],
) -> Vec<SocketAddr> {
    let port = listen.port();
    if port == 0 {
        return Vec::new();
    }
    if !listen.ip().is_unspecified() {
        return vec![listen];
    }
    let v4_only = listen.is_ipv4();
    let mut out: Vec<SocketAddr> = Vec::new();
    for ip in host_addrs {
        let usable = (ip.is_ipv4() || !v4_only)
            && not_own(*ip, own_v6, own_v4, own_routes_v4)
            && publishable_ip(*ip);
        let ep = SocketAddr::new(*ip, port);
        if usable && !out.contains(&ep) {
            out.push(ep);
        }
    }
    dial_order(&mut out);
    out.truncate(MAX_OWN_ENDPOINTS);
    out
}

/// An address a member may be told to dial: not loopback, link-local,
/// multicast, unspecified, broadcast or private ([`is_local`]). An
/// IPv4-mapped IPv6 address is judged as the IPv4 address it carries.
pub fn publishable_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    match ip.to_canonical() {
        IpAddr::V4(a) => {
            !a.is_loopback()
                && !a.is_link_local()
                && !a.is_multicast()
                && !a.is_unspecified()
                && !a.is_broadcast()
                && !is_local(IpAddr::V4(a))
        }
        IpAddr::V6(a) => {
            !a.is_loopback()
                && !a.is_unicast_link_local()
                && !a.is_multicast()
                && !a.is_unspecified()
                && !is_local(IpAddr::V6(a))
        }
    }
}

/// Whether `ip` is none of this node's own mesh addresses (`own_v6`,
/// `own_v4`, which live on the tunnel device) and lies in no subnet it routes
/// into the mesh (`own_routes_v4`): a peer routing that subnet through its
/// tunnel would send the outer packets into the tunnel.
fn not_own(
    ip: std::net::IpAddr,
    own_v6: Ipv6Addr,
    own_v4: Option<std::net::Ipv4Addr>,
    own_routes_v4: &[(std::net::Ipv4Addr, u8)],
) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(a) => {
            Some(a) != own_v4 && !own_routes_v4.iter().any(|&(net, len)| v4_in(a, net, len))
        }
        std::net::IpAddr::V6(a) => a != own_v6,
    }
}

fn v4_in(a: std::net::Ipv4Addr, net: std::net::Ipv4Addr, len: u8) -> bool {
    let mask = u32::MAX
        .checked_shl(32 - u32::from(len.min(32)))
        .unwrap_or(0);
    u32::from(a) & mask == u32::from(net) & mask
}

/// Sort `eps` so a peer tries public addresses before private ones (RFC 1918,
/// shared 100.64/10, IPv6 unique-local), keeping the order within each group.
/// An address another member can reach from anywhere is the likelier one; a
/// private one works only on a shared LAN.
pub fn dial_order(eps: &mut [SocketAddr]) {
    eps.sort_by_key(|ep| is_local(ep.ip()));
}

/// A private address (RFC 1918, shared 100.64/10, IPv6 unique-local): one that
/// works only inside a LAN, a container bridge or another VPN. A wildcard
/// listener never publishes these to the mesh; `advertise=` can.
fn is_local(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(a) => {
            a.is_private() || (a.octets()[0] == 100 && a.octets()[1] & 0xc0 == 64)
        }
        std::net::IpAddr::V6(a) => a.segments()[0] & 0xfe00 == 0xfc00,
    }
}

/// The endpoints this node publishes: `advertise` when configured (the
/// operator's choice, for a node behind NAT or one that should not publish
/// its interface addresses), otherwise [`own_endpoints_from`] with this host's
/// interface addresses and the mesh addresses and routes in `cert`.
pub fn own_endpoints(listen: SocketAddr, cert: &Cert, advertise: &[SocketAddr]) -> Vec<SocketAddr> {
    let eps = own_endpoints_inner(listen, cert, advertise);
    // Once per process: every shard builds its own membership.
    static NOTE: std::sync::Once = std::sync::Once::new();
    NOTE.call_once(|| {
        if let Some(note) = endpoints_note(eps.len(), listen.port()) {
            eprintln!("{note}");
        }
    });
    eps
}

/// The one-line startup note about what this node publishes: `None` for a
/// node with no listen port (nothing to publish, nothing to say).
fn endpoints_note(published: usize, listen_port: u16) -> Option<String> {
    if published != 0 {
        Some(format!(
            "yipd: publishing {published} endpoint(s) to the mesh"
        ))
    } else if listen_port != 0 {
        Some(
            "yipd: note: no public address to publish to the mesh; members reach this node \
             through the rendezvous server or when it dials them (set advertise= to publish one)"
                .to_string(),
        )
    } else {
        None
    }
}

fn own_endpoints_inner(
    listen: SocketAddr,
    cert: &Cert,
    advertise: &[SocketAddr],
) -> Vec<SocketAddr> {
    if !advertise.is_empty() {
        return advertise.iter().copied().take(MAX_OWN_ENDPOINTS).collect();
    }
    let host = if listen.ip().is_unspecified() {
        yip_io::local_interface_addrs().unwrap_or_default()
    } else {
        Vec::new()
    };
    own_endpoints_from(
        listen,
        &host,
        node_addr(&cert.member_pubkey),
        cert.node_ipv4().map(|(a, _)| a),
        &cert.advertised_routes_v4(),
    )
}

/// The gossiped member directory + anti-entropy state for one node.
///
/// Two indices are kept over the same `Record`s: `directory` (keyed by
/// `node_id`, the authoritative store) and `by_addr` (keyed by the derived
/// `node_addr`, purely a `resolve()` accelerator) — both are derived from
/// each record's `cert.member_pubkey` and kept in sync on every insert/evict.
#[derive(Debug)]
pub struct Membership {
    revocations: revocations::PeerRevocations,
    directory: HashMap<NodeId, Record>,
    by_addr: HashMap<Ipv6Addr, NodeId>,
    /// `cert.node_ipv4 -> node_id`, for members addressed by mesh IPv4
    /// (#515). One owner per address, recomputed from every record that
    /// claims it on each insert/evict ([`Self::recompute_v4`]): the cert
    /// issued last (`not_before`) owns it, whatever the gossip order or
    /// `seq`, and an exact tie leaves it with no owner.
    by_v4: HashMap<std::net::Ipv4Addr, NodeId>,
    /// Addresses claimed by two certs issued at the same second: no owner,
    /// warned about once until resolved.
    v4_contested: std::collections::HashSet<std::net::Ipv4Addr>,
    /// Bumped whenever `by_v4` or `v4_contested` changes, so the peer
    /// manager re-checks the routes it installed for mesh IPv4s.
    v4_generation: u64,
    /// The wall clock (Unix seconds) at the last [`Membership::sweep`]: a
    /// cert past `not_after` (and the skew) by then owns no mesh IPv4. The
    /// latest reading, not the largest: after a clock step forward is
    /// corrected, certs it made look expired own their addresses again.
    clock_secs: u64,
    ca_pubkeys: Vec<[u8; 32]>,
    network_id: [u8; 16],
    roots: RootSet,
    own_node_id: NodeId,
    /// This node's own cert, kept independent of `directory` so
    /// `own_cert_bytes` never depends on the own record surviving
    /// `sweep_expired` (or any other directory churn). It may become
    /// expired over wall-clock time; that's the operator's renewal
    /// concern, not a reason to panic — an expired own cert is still
    /// returned as-is and left for the peer to reject.
    own_cert: Cert,
    /// This node's own currently-known reachable endpoints, kept
    /// independent of `directory`/`own_record` for the same reason as
    /// `own_cert` — `sign_registration` (#37 Task 4) mints fresh
    /// registration `Record`s from this without depending on directory
    /// churn.
    own_endpoints: Vec<SocketAddr>,
    /// `own_cert` and `own_endpoints` as the [`RegistrationSigner`]s handed
    /// out see them: updated whenever the own record is re-signed, so a
    /// relay registration carries a renewed cert and a learned address too
    /// (#527).
    signer: Arc<Mutex<SignerView>>,
    /// The endpoints this node was started with (`own_endpoints` at
    /// construction): `advertise=`, or the listen/interface addresses.
    base_endpoints: Vec<SocketAddr>,
    /// `advertise=` is set: publish `base_endpoints` only, never a learned
    /// address (#527).
    endpoints_fixed: bool,
    /// This node's record-signing private key, kept so `sign_registration`
    /// (#37 Task 4) can mint fresh, freshly-`seq`'d registration `Record`s
    /// on demand without re-deriving/re-plumbing the key from the caller.
    sign_priv: [u8; 32],
    /// Each member's last signed device-name hint. Kept apart from the
    /// records: a relay registration is a validly signed record too, newer
    /// than the gossiped one and without a name, and any member can fetch it
    /// from the rendezvous server and gossip it. That must not take the
    /// member's name away (and free it for somebody else). To withdraw its
    /// name a member signs its `node-<hex>` one instead.
    name_hints: HashMap<NodeId, String>,
    /// Bumped whenever [`Self::name_claims`] may have changed other than by
    /// `v4_generation`.
    names_generation: u64,
    /// Local device name: CA-pinned name from `own_cert` when present, or the
    /// self-asserted gossip hint embedded in `REC_TAG_DEVICE_NAME` when unpinned.
    own_device_name: Option<String>,
    /// Monotonic millisecond timestamp of the last successful `rename()`.
    last_rename_ms: Option<u64>,
    /// Per-peer token buckets throttling remote `seq` bumps.
    peer_seq_buckets: HashMap<NodeId, PeerSeqBucket>,
    /// Monotonic clock anchor used by `on_gossip` when no explicit `now_ms` is passed.
    created_at: Instant,
    /// WALL-CLOCK-seconds timestamp is not stored here; only the MONOTONIC
    /// millisecond mark of the last digest we emitted, for `tick_digest`'s
    /// debounce.
    last_digest_ms: Option<u64>,
    /// The digest spacing to apply the NEXT time `last_digest_ms` is checked
    /// against `now_ms`. `GOSSIP_INTERVAL_MS` exactly when obfuscation is off
    /// (byte-identical timing); re-rolled via
    /// `crate::peer_manager::jitter_ms(GOSSIP_INTERVAL_MS)` after every digest
    /// fire when `tick_digest`'s `obf_on` is true (3a) — stored and compared,
    /// never re-derived per-tick.
    digest_ms: u64,
    /// Max encoded size of a multi-record `Records` message:
    /// [`MAX_GOSSIP_RECORDS_LEN`], or less when the transport carries smaller
    /// datagrams ([`Membership::set_max_records_len`], QUIC, #533).
    max_records_len: usize,
}

/// The largest record a node registers. A node reads datagrams of up to
/// [`yip_io::MAX_WIRE_DATAGRAM`] bytes, and a registration adds up to 127 to
/// its record (a relay's answer to a lookup adds less).
const MAX_REGISTRATION: usize = yip_io::MAX_WIRE_DATAGRAM - 128;

/// A record for the relays: [`build_signed_record`], without the last of the
/// `endpoints` where the certificate leaves too little room for all of them.
fn build_registration(
    cert: Cert,
    mut endpoints: Vec<SocketAddr>,
    seq: u64,
    sign_priv: &[u8; 32],
) -> Record {
    loop {
        let rec = build_signed_record(cert.clone(), endpoints.clone(), seq, sign_priv);
        let mut bytes = Vec::new();
        rec.encode(&mut bytes);
        if bytes.len() <= MAX_REGISTRATION {
            return rec;
        }
        if endpoints.pop().is_none() {
            static SAID: std::sync::Once = std::sync::Once::new();
            SAID.call_once(|| {
                eprintln!(
                    "yipd: warning: this node's certificate may be too large to register at a relay: \
                     the record has {} bytes without any endpoint, and {MAX_REGISTRATION} always fit. \
                     Fewer routes or tags in it, or a smaller ML-KEM key, make it smaller",
                    bytes.len()
                );
            });
            return rec;
        }
    }
}

/// Build and sign a `Record` for `cert`/`endpoints`/`seq` with the member's
/// record-signing private key. Shared by `Membership::new` (the node's own
/// record) and (via `super::*`) the test module, which uses it to mint
/// other members' records.
fn build_signed_record(
    cert: Cert,
    endpoints: Vec<SocketAddr>,
    seq: u64,
    sign_priv: &[u8; 32],
) -> Record {
    build_signed_record_with_name(cert, endpoints, seq, None, sign_priv)
}

/// Build and sign a `Record`, embedding `REC_TAG_DEVICE_NAME` (v2) only when
/// `cert.device_name()` is `None` and `device_name` is `Some`. When the cert
/// carries a CA-pinned name, `REC_TAG_DEVICE_NAME` is omitted so the record
/// remains compact v1.
fn build_signed_record_with_name(
    cert: Cert,
    endpoints: Vec<SocketAddr>,
    seq: u64,
    device_name: Option<&str>,
    sign_priv: &[u8; 32],
) -> Record {
    let nid = node_id(&cert.member_pubkey);
    let mut r = Record {
        node_id: nid,
        cert,
        endpoints,
        seq,
        tags: Vec::new(),
        sig: [0u8; 64],
    };
    if r.cert.device_name().is_none() {
        if let Some(name) = device_name {
            let _ = r.set_device_name(name);
        }
    }
    let body = record::record_signing_body(&r);
    r.sig = record::sign(&body, sign_priv);
    r
}

/// Maximum number of `Records` reply batches emitted for a single `PullRequest`.
pub(crate) const MAX_GOSSIP_REPLIES: usize = 32;

/// Group `recs`, in order, into at most `max_batches` `Records` messages of
/// at most `max_len` encoded bytes each, at least one record each.
fn split_records(
    recs: impl Iterator<Item = Record>,
    max_len: usize,
    max_batches: usize,
) -> Vec<GossipMsg> {
    if max_batches == 0 {
        return Vec::new();
    }
    // Message tag and count.
    const HEADER: usize = 1 + 2;
    let mut out = Vec::new();
    let mut batch = Vec::new();
    let mut len = HEADER;
    let mut encoded = Vec::new();
    for rec in recs {
        encoded.clear();
        rec.encode(&mut encoded);
        // Each record is length-prefixed.
        let rec_len = 2 + encoded.len();
        if !batch.is_empty() && len + rec_len > max_len {
            out.push(GossipMsg::Records(std::mem::take(&mut batch)));
            if out.len() >= max_batches {
                return out;
            }
            len = HEADER;
        }
        len += rec_len;
        batch.push(rec);
    }
    if !batch.is_empty() {
        out.push(GossipMsg::Records(batch));
    }
    out
}

impl Membership {
    /// Construct a fresh directory containing only this node's own record
    /// (built from `own_cert`/`own_endpoints`, signed with `own_sign_priv`,
    /// at [`own_seq_floor`]).
    pub fn new(
        ca_pubkeys: Vec<[u8; 32]>,
        network_id: [u8; 16],
        own_cert: Cert,
        own_sign_priv: [u8; 32],
        roots: RootSet,
        own_endpoints: Vec<SocketAddr>,
    ) -> Self {
        let initial_name = own_cert.device_name().map(str::to_owned);
        Self::with_device_name(
            ca_pubkeys,
            network_id,
            own_cert,
            own_sign_priv,
            roots,
            own_endpoints,
            initial_name,
        )
    }

    /// Construct a fresh directory with an optional initial local device name.
    ///
    /// If `own_cert.device_name()` is `Some`, the CA-pinned name is used and
    /// `REC_TAG_DEVICE_NAME` is omitted from the own `Record` (compact v1).
    /// Otherwise, if `own_device_name` is `Some` and validates as a DNS label,
    /// it is embedded as `REC_TAG_DEVICE_NAME` (v2).
    pub fn with_device_name(
        ca_pubkeys: Vec<[u8; 32]>,
        network_id: [u8; 16],
        own_cert: Cert,
        own_sign_priv: [u8; 32],
        roots: RootSet,
        own_endpoints: Vec<SocketAddr>,
        own_device_name: Option<String>,
    ) -> Self {
        let own_node_id = node_id(&own_cert.member_pubkey);
        let own_cert_stored = own_cert.clone();
        let own_endpoints_stored = own_endpoints.clone();
        let resolved_name = if let Some(pinned) = own_cert.device_name() {
            Some(pinned.to_owned())
        } else {
            own_device_name
                .as_deref()
                .and_then(|n| validate_own_label(n, &own_node_id).ok())
        };
        let own_record = build_signed_record_with_name(
            own_cert,
            own_endpoints,
            own_seq_floor(),
            resolved_name.as_deref(),
            &own_sign_priv,
        );
        let signer = Arc::new(Mutex::new(SignerView {
            cert: own_cert_stored.clone(),
            endpoints: own_endpoints_stored.clone(),
        }));

        let mut m = Membership {
            revocations: Default::default(),
            directory: HashMap::new(),
            by_addr: HashMap::new(),
            by_v4: HashMap::new(),
            v4_contested: std::collections::HashSet::new(),
            v4_generation: 0,
            clock_secs: 0,
            ca_pubkeys,
            network_id,
            roots,
            own_node_id,
            own_cert: own_cert_stored,
            base_endpoints: own_endpoints_stored.clone(),
            signer,
            own_endpoints: own_endpoints_stored,
            endpoints_fixed: false,
            sign_priv: own_sign_priv,
            name_hints: HashMap::new(),
            names_generation: 0,
            own_device_name: resolved_name,
            last_rename_ms: None,
            peer_seq_buckets: HashMap::new(),
            created_at: Instant::now(),
            last_digest_ms: None,
            digest_ms: GOSSIP_INTERVAL_MS,
            max_records_len: MAX_GOSSIP_RECORDS_LEN,
        };
        m.insert_record(own_record);
        m
    }

    /// This node's own `node_id` (derived from its member pubkey).
    pub fn own_node_id(&self) -> NodeId {
        self.own_node_id
    }

    /// The CA public keys this node trusts for certificate and policy verification.
    pub fn ca_pubkeys(&self) -> &[[u8; 32]] {
        &self.ca_pubkeys
    }

    /// Returns a reference to this node's own membership certificate.
    pub fn own_cert(&self) -> &Cert {
        &self.own_cert
    }

    /// Return the registered membership record for a member's public key, if known.
    pub fn record_for(&self, pubkey: &[u8; 32]) -> Option<&Record> {
        let nid = node_id(pubkey);
        self.directory.get(&nid)
    }

    /// The ML-KEM encapsulation key to handshake with `pubkey`: from its
    /// directory record's certificate, else from the CA-signed root set
    /// (#513). A member's first handshake is to a root it has no record of
    /// yet, so without the root set's key it could not start one.
    pub fn pq_key_for(&self, pubkey: &[u8; 32]) -> Option<&[u8]> {
        self.record_for(pubkey)
            .and_then(|rec| rec.cert.pq_encaps_key())
            .or_else(|| self.roots.pq_key(pubkey))
    }

    /// Returns this node's record-signing private key.
    pub fn own_sign_priv(&self) -> &[u8; 32] {
        &self.sign_priv
    }

    /// Returns the mesh network ID.
    pub fn network_id(&self) -> [u8; 16] {
        self.network_id
    }

    /// Updates this node's own certificate, generates a new signed `Record` with incremented `seq`,
    /// and inserts it into the local directory.
    pub fn update_own_cert(&mut self, new_cert: Cert) -> Record {
        if let Some(pinned) = new_cert.device_name() {
            self.own_device_name = Some(pinned.to_owned());
        }
        self.own_cert = new_cert;
        self.resign_own()
    }

    /// Re-sign our own record from `own_cert`, `own_endpoints`, and
    /// `own_device_name` under the next `seq`, insert it, and hand them to
    /// the registration signers.
    fn resign_own(&mut self) -> Record {
        let seq = self.directory.get(&self.own_node_id).map(|r| r.seq);
        self.resign_own_after(seq)
    }

    /// Like [`resign_own`](Self::resign_own), above `seq` and at least at
    /// [`own_seq_floor`].
    fn resign_own_after(&mut self, seq: Option<u64>) -> Record {
        let next_seq = seq.map_or(0, |s| s.saturating_add(1)).max(own_seq_floor());
        let rec = build_signed_record_with_name(
            self.own_cert.clone(),
            self.own_endpoints.clone(),
            next_seq,
            self.own_device_name.as_deref(),
            &self.sign_priv,
        );
        self.insert_record(rec.clone());
        *self.signer.lock().unwrap_or_else(PoisonError::into_inner) = SignerView {
            cert: self.own_cert.clone(),
            endpoints: self.own_endpoints.clone(),
        };
        rec
    }

    /// The endpoints come from `advertise=`: learned addresses are never
    /// published (#527).
    pub fn set_endpoints_fixed(&mut self, fixed: bool) {
        self.endpoints_fixed = fixed;
    }

    /// Whether this node publishes an endpoint another member can dial from
    /// anywhere: one set by `advertise=`, or a public one. A node without one
    /// is worth learning its address for (#527).
    pub fn publishes_endpoints(&self) -> bool {
        self.endpoints_fixed
            || self
                .own_endpoints
                .iter()
                .any(|ep| ep.port() != 0 && publishable_ip(ep.ip()))
    }

    /// Publish `learned`, this node's public addresses as its peers agree on
    /// them ([`crate::reflexive`]), next to the endpoints it started with
    /// (#527). A learned address is dropped unless it is publishable
    /// ([`publishable_ip`]), and it is never one of this node's own mesh
    /// addresses or inside a subnet it routes into the mesh. Nothing changes
    /// with `advertise=` set ([`set_endpoints_fixed`](Self::set_endpoints_fixed)).
    ///
    /// When the published list changes, the own record is re-signed under
    /// the next `seq` and returned; the next gossip digest carries it to the
    /// other members. `None` when nothing changed.
    pub fn set_learned_endpoints(&mut self, learned: &[SocketAddr]) -> Option<Record> {
        if self.endpoints_fixed {
            return None;
        }
        let own_v6 = node_addr(&self.own_cert.member_pubkey);
        let own_v4 = self.own_cert.node_ipv4().map(|(a, _)| a);
        let routes = self.own_cert.advertised_routes_v4();
        let mut learned: Vec<SocketAddr> = learned
            .iter()
            .map(|ep| SocketAddr::new(ep.ip().to_canonical(), ep.port()))
            .filter(|ep| {
                ep.port() != 0
                    && publishable_ip(ep.ip())
                    && not_own(ep.ip(), own_v6, own_v4, &routes)
                    && !self.base_endpoints.contains(ep)
            })
            .collect();
        learned.dedup();
        learned.truncate(MAX_OWN_ENDPOINTS);
        let room = MAX_OWN_ENDPOINTS - learned.len();
        let mut eps: Vec<SocketAddr> = self.base_endpoints.iter().copied().take(room).collect();
        eps.extend(learned);
        dial_order(&mut eps);
        if eps == self.own_endpoints {
            return None;
        }
        self.own_endpoints = eps;
        Some(self.resign_own())
    }

    /// Return this node's effective device name (CA-pinned cert name if present,
    /// otherwise the self-asserted gossip name).
    pub fn own_device_name(&self) -> Option<&str> {
        self.own_cert
            .device_name()
            .or(self.own_device_name.as_deref())
    }

    /// Rename this node's self-asserted gossip device name, subject to CA-pin
    /// enforcement, DNS label validation, and [`RENAME_COOLDOWN_MS`].
    ///
    /// On success, increments this node's `seq`, re-signs its v2 `Record` with
    /// `REC_TAG_DEVICE_NAME`, updates the local directory, and returns the
    /// normalized name along with a `GossipMsg::Records` ready to broadcast.
    pub fn rename(
        &mut self,
        new_name: &str,
        now_ms: u64,
    ) -> Result<(String, GossipMsg), RenameError> {
        if let Some(pinned) = self.own_cert.device_name() {
            return Err(RenameError::CaPinned(pinned.to_owned()));
        }
        let validated =
            validate_own_label(new_name, &self.own_node_id).map_err(RenameError::InvalidName)?;
        if let Some(last) = self.last_rename_ms {
            let elapsed = now_ms.saturating_sub(last);
            if elapsed < RENAME_COOLDOWN_MS {
                return Err(RenameError::RateLimited {
                    retry_after_ms: RENAME_COOLDOWN_MS - elapsed,
                });
            }
        }
        self.own_device_name = Some(validated.clone());
        self.last_rename_ms = Some(now_ms);
        let own_record = self.resign_own();
        Ok((validated, GossipMsg::Records(vec![own_record])))
    }

    /// Convert all verified records currently in the directory into
    /// [`NameClaim`]s for deterministic [`yip_membership::NameTable`] resolution.
    pub fn name_claims(&self) -> Vec<NameClaim> {
        self.directory
            .values()
            .map(|rec| {
                let (base_name, is_ca_pinned, source) = match rec.effective_device_name() {
                    Some((name, true)) => (name.to_owned(), true, NameSource::CaPinned),
                    Some((name, false)) => (name.to_owned(), false, NameSource::GossipHint),
                    None => match self.name_hints.get(&rec.node_id) {
                        Some(hint) => (hint.clone(), false, NameSource::GossipHint),
                        None => (
                            fallback_device_name(&rec.node_id),
                            false,
                            NameSource::Fallback,
                        ),
                    },
                };
                NameClaim {
                    node_id: rec.node_id,
                    base_name,
                    is_ca_pinned,
                    first_issued_at: rec.cert.name_seniority(),
                    source,
                    ipv6: node_addr(&rec.cert.member_pubkey),
                    // Only an address this member owns now: a lease lost
                    // to a newer cert, or contested, names nobody.
                    ipv4: rec
                        .cert
                        .node_ipv4()
                        .map(|(ip, _)| ip)
                        .filter(|ip| self.v4_claim(ip) == V4Claim::Owner(rec.cert.member_pubkey)),
                }
            })
            .collect()
    }

    /// Changes whenever [`Self::name_claims`] may have.
    pub fn name_generation(&self) -> (u64, u64) {
        (self.names_generation, self.v4_generation)
    }

    /// Mint a fresh, self-signed registration `Record` at `seq` (the
    /// rendezvous freshness counter), with the gossip record's cert and
    /// endpoints (#37) but without the device name: the relay operator, and
    /// anyone who asks the server for this node id, can read it, and the
    /// name defaults to the machine's hostname. A name the CA put into the
    /// cert is still there.
    pub fn sign_registration(&self, seq: u64) -> Record {
        build_registration(
            self.own_cert.clone(),
            self.own_endpoints.clone(),
            seq,
            &self.sign_priv,
        )
    }

    /// This node's NAT observations (#568), signed at `seq`: a separate
    /// signed object, never part of a record (see
    /// [`yip_rendezvous::NatObservations`]).
    pub fn sign_nat_obs(&self, seq: u64, addrs: &[SocketAddr]) -> yip_rendezvous::NatObservations {
        yip_rendezvous::NatObservations::sign(self.own_cert.clone(), seq, addrs, &self.sign_priv)
    }

    /// Mint a fresh signed registration `Record` and its v0.3.0 relay- and
    /// transport-bound Ed25519 proof (`RegisterSignedV2`).
    pub fn sign_registration_v2(
        &self,
        seq: u64,
        relay_id: &[u8; 32],
        transport: u8,
        nonce: &[u8; 16],
    ) -> (Record, [u8; 64]) {
        let record = self.sign_registration(seq);
        let reg_sig = yip_rendezvous::sign_reg_v2(
            &self.sign_priv,
            relay_id,
            transport,
            nonce,
            &record.node_id,
            record.seq,
        );
        (record, reg_sig)
    }

    /// Return a lightweight, thread-safe handle for signing registration records
    /// (used by the TLS relay client thread without borrowing Membership).
    pub fn registration_signer(&self) -> RegistrationSigner {
        RegistrationSigner {
            view: Arc::clone(&self.signer),
            sign_priv: self.sign_priv,
        }
    }
}

/// Who owns a mesh IPv4 in the directory ([`Membership::v4_claim`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V4Claim {
    /// No record claims it.
    Unclaimed,
    /// The member (by pubkey) whose cert was issued last.
    Owner([u8; 32]),
    /// Two certs issued at the same second claim it: no owner.
    Contested,
}

/// Standalone registration signer that can be moved across threads.
#[derive(Clone, Debug)]
pub struct RegistrationSigner {
    /// Shared with the [`Membership`] that made it, which updates it when
    /// it re-signs its own record.
    view: Arc<Mutex<SignerView>>,
    sign_priv: [u8; 32],
}

/// The cert and endpoints a [`RegistrationSigner`] signs (never the device
/// name, see [`Membership::sign_registration`]).
#[derive(Clone, Debug)]
struct SignerView {
    cert: Cert,
    endpoints: Vec<SocketAddr>,
}

impl RegistrationSigner {
    pub fn sign(&self, seq: u64) -> Record {
        let view = self
            .view
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        build_registration(view.cert, view.endpoints, seq, &self.sign_priv)
    }

    pub fn sign_v2(
        &self,
        seq: u64,
        relay_id: &[u8; 32],
        transport: u8,
        nonce: &[u8; 16],
    ) -> (Record, [u8; 64]) {
        let record = self.sign(seq);
        let reg_sig = yip_rendezvous::sign_reg_v2(
            &self.sign_priv,
            relay_id,
            transport,
            nonce,
            &record.node_id,
            record.seq,
        );
        (record, reg_sig)
    }
}

impl Membership {
    /// Verify a registration/directory `Record` against our configured CA
    /// trust anchors (`self.ca_pubkeys` and any CA keys in `self.roots`) +
    /// network, at wall-clock `now_secs`. True iff the cert chains to a
    /// trusted CA, the record signature is valid, and the `node_id` binds the
    /// cert (squatting closed).
    pub fn verify_record(&self, r: &Record, now_secs: u64) -> bool {
        if self.revocations.denies(&r.cert) {
            return false;
        }
        let mut ca_pubkeys = self.ca_pubkeys.clone();
        for (pk, _) in &self.roots.roots {
            if !ca_pubkeys.contains(pk) {
                ca_pubkeys.push(*pk);
            }
        }
        r.verify(&ca_pubkeys, &self.network_id, now_secs, clock_skew_secs())
            .is_ok()
    }

    /// Directory lookup by mesh address, via the `node_addr -> node_id`
    /// secondary index. No clock involved.
    pub fn resolve(&self, addr: &Ipv6Addr) -> Option<MemberInfo> {
        let nid = self.by_addr.get(addr)?;
        let rec = self.directory.get(nid)?;
        Some(MemberInfo {
            pubkey: rec.cert.member_pubkey,
            endpoints: rec.endpoints.clone(),
        })
    }

    /// Directory lookup by a member's mesh IPv4 (its cert's `node_ipv4`),
    /// returning the member and its cert (for the IPv4 routes it grants).
    pub fn resolve_v4(&self, addr: &std::net::Ipv4Addr) -> Option<(MemberInfo, &Cert)> {
        let nid = self.by_v4.get(addr)?;
        let rec = self.directory.get(nid)?;
        Some((
            MemberInfo {
                pubkey: rec.cert.member_pubkey,
                endpoints: rec.endpoints.clone(),
            },
            &rec.cert,
        ))
    }

    /// Who owns mesh IPv4 `addr` in the directory (see `by_v4`). A cert
    /// expired at the last [`sweep`](Self::sweep) owns nothing: the sweep
    /// recomputes the address of every cert that expired since the one
    /// before, our own (never evicted) included.
    pub fn v4_claim(&self, addr: &std::net::Ipv4Addr) -> V4Claim {
        if self.v4_contested.contains(addr) {
            return V4Claim::Contested;
        }
        match self.by_v4.get(addr).and_then(|nid| self.directory.get(nid)) {
            Some(rec) => V4Claim::Owner(rec.cert.member_pubkey),
            None => V4Claim::Unclaimed,
        }
    }

    /// Every mesh IPv4 in the directory, with the member it belongs to
    /// (`None`: contested, two certificates tie and nobody owns it).
    pub fn v4_owners(&self) -> Vec<(std::net::Ipv4Addr, Option<[u8; 32]>)> {
        let mut out: Vec<(std::net::Ipv4Addr, Option<[u8; 32]>)> = self
            .by_v4
            .iter()
            .filter(|(addr, _)| !self.v4_contested.contains(*addr))
            .filter_map(|(addr, nid)| {
                self.directory
                    .get(nid)
                    .map(|rec| (*addr, Some(rec.cert.member_pubkey)))
            })
            .collect();
        out.extend(self.v4_contested.iter().map(|addr| (*addr, None)));
        out
    }

    /// Whether `cert` is past its `not_after` (and the clock skew) at the
    /// latest wall clock this directory was given.
    fn expired(&self, cert: &Cert) -> bool {
        cert.not_after.saturating_add(clock_skew_secs()) < self.clock_secs
    }

    /// Evict every record whose cert has expired at `now` (WALL-CLOCK
    /// seconds), and recompute the mesh IPv4s they held. Runs on every
    /// ingested record and periodically from the gossip tick: in a
    /// converged mesh no records arrive, only digests, so an expired
    /// owner would otherwise keep its address. Our own record is never
    /// evicted, so the address of any cert that expires (or, the clock
    /// stepped back, stops being expired) between the last sweep and `now`
    /// is recomputed too. Returns whether anything was evicted.
    pub fn sweep(&mut self, now: u64) -> bool {
        let skew = clock_skew_secs();
        let (was, is) = (self.clock_secs, now);
        let flipped: Vec<std::net::Ipv4Addr> = self
            .directory
            .values()
            .filter(|rec| {
                let end = rec.cert.not_after.saturating_add(skew);
                (end < was) != (end < is)
            })
            .filter_map(|rec| rec.cert.node_ipv4().map(|(a, _)| a))
            .collect();
        self.clock_secs = now;
        let evicted = self.sweep_expired(now);
        for v4 in flipped {
            self.recompute_v4(v4);
        }
        evicted
    }

    /// Whether a route to `addr` may point at `pubkey`: it owns the address,
    /// or no record in the directory claims it.
    pub fn may_route_v4(&self, addr: &std::net::Ipv4Addr, pubkey: &[u8; 32]) -> bool {
        match self.v4_claim(addr) {
            V4Claim::Unclaimed => true,
            V4Claim::Owner(owner) => owner == *pubkey,
            V4Claim::Contested => false,
        }
    }

    /// Changes whenever any mesh IPv4's owner changes.
    pub fn v4_generation(&self) -> u64 {
        self.v4_generation
    }

    /// Wraps `yip_membership::verify_cert` with this node's configured
    /// `ca_pubkeys`/`network_id`/`CLOCK_SKEW_SECS`. `now` is WALL-CLOCK
    /// seconds.
    pub fn verify_cert(&self, cert: &Cert, static_key: &[u8; 32], now: u64) -> bool {
        if self.revocations.denies(cert) {
            return false;
        }
        yip_membership::verify_cert(
            cert,
            &self.ca_pubkeys,
            &self.network_id,
            static_key,
            now,
            clock_skew_secs(),
        )
        .is_ok()
    }

    /// This node's own cert, encoded — for the handshake payload (Task 6).
    ///
    /// Reads from the dedicated `own_cert` field, never from `directory` —
    /// the own record can (deliberately) still be evicted-and-reinserted or
    /// otherwise churned in the directory without this ever panicking. If
    /// the own cert has itself expired (wall-clock), this still returns its
    /// encoded bytes as-is: presenting an expired cert is the operator's
    /// renewal problem and is correctly rejected by peers, not a reason for
    /// the daemon to crash.
    pub fn own_cert_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.own_cert.encode(&mut out);
        out
    }

    /// Verify `rec` (CA→cert→record-sig chain, `now` = WALL-CLOCK seconds)
    /// and, iff valid, insert it when its `node_id` is unknown or its `seq`
    /// strictly supersedes what we hold. An invalid record is dropped
    /// without being inserted (no directory poisoning). Every call also
    /// sweeps any *existing* directory entry whose cert has since expired
    /// at `now`, independent of whether `rec` itself verifies — this is how
    /// expired records get evicted over time.
    ///
    /// Returns whether the directory changed (insert or eviction).
    pub fn ingest_record(&mut self, rec: Record, now: u64) -> bool {
        let mut changed = self.sweep(now);

        if self.verify_record(&rec, now) {
            changed |= self.insert_if_newer(rec);
        }

        changed
    }

    /// Cap multi-record `Records` messages at `len` encoded bytes, never above
    /// [`MAX_GOSSIP_RECORDS_LEN`]: for a transport that carries smaller
    /// datagrams (QUIC, #533). A single record larger than `len` still goes
    /// out alone; the transport splits that frame.
    pub fn set_max_records_len(&mut self, len: usize) {
        self.max_records_len = len.min(MAX_GOSSIP_RECORDS_LEN);
    }

    /// Like [`ingest_record`](Self::ingest_record), but applies a per-peer
    /// token bucket (burst 3, refill 1 per 2s monotonic `now_ms`) to `seq`
    /// bumps on already-known remote peers so rapid rename-spam loops are
    /// dropped while initial discovery and short bursts succeed.
    pub fn ingest_record_rate_limited(&mut self, rec: Record, now: u64, now_ms: u64) -> bool {
        let mut changed = self.sweep(now);
        changed |= self.ingest_record_rate_limited_no_sweep(rec, now, now_ms);
        changed
    }

    fn ingest_record_rate_limited_no_sweep(&mut self, rec: Record, now: u64, now_ms: u64) -> bool {
        let is_remote_bump = if let Some(existing) = self.directory.get(&rec.node_id) {
            if rec.seq <= existing.seq {
                return false;
            }
            rec.node_id != self.own_node_id
        } else {
            false
        };
        if is_remote_bump && !self.has_peer_seq_bump_token(rec.node_id, now_ms) {
            return false;
        }
        if !self.verify_record(&rec, now) {
            return false;
        }
        if is_remote_bump && !self.allow_peer_seq_bump(rec.node_id, now_ms) {
            return false;
        }
        self.insert_if_newer(rec)
    }

    /// Anti-entropy step. `now` is WALL-CLOCK seconds (forwarded to
    /// `ingest_record_rate_limited` when processing `Records`; unused otherwise).
    ///
    /// - `Digest`: reply with a `PullRequest` for every `node_id` we lack or
    ///   hold at a lower-or-equal `seq` than advertised.
    /// - `PullRequest`: reply with the `Records` we actually hold for the
    ///   requested ids (silently skipping ones we don't have), split across
    ///   messages of at most `MAX_GOSSIP_RECORDS_LEN` bytes so each fits a
    ///   datagram.
    /// - `Records`: `ingest_record_rate_limited` each (invalid or spam-throttled
    ///   ones are dropped, not poisoned); no reply.
    pub fn on_gossip(&mut self, msg: GossipMsg, now: u64) -> Vec<GossipMsg> {
        let now_ms = self.monotonic_ms();
        self.on_gossip_at(msg, now, now_ms).0
    }

    /// Deterministic-clock variant of [`on_gossip`](Self::on_gossip) taking an
    /// explicit monotonic `now_ms` for the per-peer `seq`-bump rate limiter.
    /// Returns `(replies, changed)` where `changed` indicates whether the
    /// directory was modified.
    pub fn on_gossip_at(
        &mut self,
        msg: GossipMsg,
        now: u64,
        now_ms: u64,
    ) -> (Vec<GossipMsg>, bool) {
        match msg {
            GossipMsg::RevocationDigest {
                member,
                signing,
                cutoff,
                valid_until,
            } => {
                let record = self.revocations.set.get(member, signing);
                let missing =
                    record.is_none_or(|r| (r.cutoff, r.grant.valid_until) < (cutoff, valid_until));
                // Match the exclusive end of Delegation::valid_at on a pull.
                if missing
                    && now.saturating_sub(yip_membership::revocation::CLOCK_SKEW_SECS) < valid_until
                {
                    return (vec![GossipMsg::RevocationPull { member, signing }], false);
                }
                (Vec::new(), false)
            }
            GossipMsg::RevocationPull { member, signing } => {
                let notice = self
                    .revocations
                    .set
                    .get(member, signing)
                    .filter(|r| r.grant.valid_at(now));
                (
                    notice
                        .into_iter()
                        .map(|r| GossipMsg::Revocation(Box::new(r.clone())))
                        .collect(),
                    false,
                )
            }
            GossipMsg::Revocation(notice) => (Vec::new(), self.accept_revocations([*notice], now)),
            GossipMsg::Digest(entries) => {
                let want: Vec<NodeId> = entries
                    .into_iter()
                    .filter_map(|(nid, seq)| {
                        let have_enough = self
                            .directory
                            .get(&nid)
                            .is_some_and(|existing| existing.seq >= seq);
                        (!have_enough).then_some(nid)
                    })
                    .collect();
                let replies = if want.is_empty() {
                    Vec::new()
                } else {
                    vec![GossipMsg::PullRequest(want)]
                };
                (replies, false)
            }
            GossipMsg::PullRequest(ids) => {
                let mut seen = std::collections::HashSet::with_capacity(ids.len());
                let recs = ids
                    .iter()
                    .filter(|nid| seen.insert(**nid))
                    .filter_map(|nid| self.directory.get(nid));
                (
                    split_records(recs.cloned(), self.max_records_len, MAX_GOSSIP_REPLIES),
                    false,
                )
            }
            GossipMsg::Records(recs) => {
                let mut changed = self.sweep(now);
                for r in recs {
                    changed |= self.ingest_record_rate_limited_no_sweep(r, now, now_ms);
                }
                (Vec::new(), changed)
            }
        }
    }

    /// A debounced `Digest` of the whole local directory, to send to gossip
    /// partners — split into one or more `GossipMsg::Digest` messages of at
    /// most `MAX_GOSSIP_DIGEST_ENTRIES` entries each (#44), so a large
    /// directory neither exceeds the MTU nor risks the obf envelope's `u16`
    /// body-length cap. `now_ms` is MONOTONIC milliseconds — used purely to
    /// space digests at least `GOSSIP_INTERVAL_MS` (jittered ±25% per fire
    /// when `obf_on`, see `digest_ms`) apart; it is never compared against a
    /// cert's validity window. `obf_on` is the caller's
    /// `PeerManager::obf_key.is_some()`; when false `digest_ms` stays exactly
    /// `GOSSIP_INTERVAL_MS` forever (byte-identical obf-off timing).
    ///
    /// Returns an empty `Vec` both when debounced (too soon since the last
    /// fire) and when the directory is empty — never a `Vec` containing an
    /// empty `Digest`.
    pub fn tick_digest(&mut self, now_ms: u64, obf_on: bool) -> Vec<GossipMsg> {
        if let Some(last) = self.last_digest_ms {
            if now_ms.saturating_sub(last) < self.digest_ms {
                return Vec::new();
            }
        }
        self.last_digest_ms = Some(now_ms);
        self.digest_ms = if obf_on {
            crate::peer_manager::jitter_ms(GOSSIP_INTERVAL_MS)
        } else {
            GOSSIP_INTERVAL_MS
        };
        let entries: Vec<(NodeId, u64)> = self
            .directory
            .iter()
            .map(|(nid, r)| (*nid, r.seq))
            .collect();
        entries
            .chunks(MAX_GOSSIP_DIGEST_ENTRIES)
            .map(|chunk| GossipMsg::Digest(chunk.to_vec()))
            .collect()
    }

    /// The signed bootstrap root set (pubkey + reachable address), for
    /// bootstrap + always-admit.
    pub fn roots(&self) -> &[([u8; 32], SocketAddr)] {
        &self.roots.roots
    }

    /// Whether `pubkey` is still an admissible member at wall-clock `now`:
    /// `true` if it is an always-admit root, OR the directory holds a valid
    /// (unexpired, verifying) cert for it. If not in directory yet (e.g. gossip
    /// still in flight right after initial admission), falls back to checking
    /// `admitted_not_after` against wall clock plus clock-skew grace.
    pub fn member_or_admitted_cert_valid(
        &self,
        pubkey: &[u8; 32],
        admitted_not_after: Option<u64>,
        now: u64,
    ) -> bool {
        if self.roots.roots.iter().any(|(pk, _)| pk == pubkey) {
            return true;
        }
        if self.admission_revoked(pubkey) {
            return false;
        }
        if let Some(rec) = self.directory.get(&node_id(pubkey)) {
            return self.verify_cert(&rec.cert, pubkey, now);
        }
        if let Some(not_after) = admitted_not_after {
            return now <= not_after.saturating_add(clock_skew_secs());
        }
        false
    }

    /// Whether `pubkey` is still an admissible member at wall-clock `now`:
    /// `true` if it is an always-admit root, OR the directory holds a valid
    /// (unexpired, verifying) cert for it. `false` only when a non-root member's
    /// record was evicted (expired) or its cert no longer verifies — i.e.
    /// revoked-by-non-renewal. Folding the root check in here keeps roots exempt
    /// from the #41 liveness sweep (they have no directory-cert dependency).
    pub fn member_cert_valid(&self, pubkey: &[u8; 32], now: u64) -> bool {
        self.member_or_admitted_cert_valid(pubkey, None, now)
    }

    /// Whether the local directory holds a currently valid (unexpired,
    /// verifying) record for `node` at wall-clock `now`.
    pub fn has_verified_node(&self, node: &NodeId, now: u64) -> bool {
        self.directory.get(node).is_some_and(|rec| {
            rec.node_id == *node && self.verify_cert(&rec.cert, &rec.cert.member_pubkey, now)
        })
    }

    // ── internal helpers ───────────────────────────────────────────────

    fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.created_at.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn has_peer_seq_bump_token(&self, nid: NodeId, now_ms: u64) -> bool {
        let Some(bucket) = self.peer_seq_buckets.get(&nid) else {
            return true;
        };
        let elapsed = now_ms.saturating_sub(bucket.last_refill_ms);
        let refill = u32::try_from(elapsed / PEER_SEQ_REFILL_MS).unwrap_or(u32::MAX);
        bucket.tokens.saturating_add(refill) > 0
    }

    /// Check and consume one token from the per-peer `seq`-bump bucket.
    /// Allows a burst of [`PEER_SEQ_BURST`] updates, refilling 1 token every
    /// [`PEER_SEQ_REFILL_MS`] monotonic milliseconds.
    fn allow_peer_seq_bump(&mut self, nid: NodeId, now_ms: u64) -> bool {
        let bucket = self.peer_seq_buckets.entry(nid).or_insert(PeerSeqBucket {
            tokens: PEER_SEQ_BURST,
            last_refill_ms: now_ms,
        });
        let elapsed = now_ms.saturating_sub(bucket.last_refill_ms);
        let refill = u32::try_from(elapsed / PEER_SEQ_REFILL_MS).unwrap_or(u32::MAX);
        bucket.tokens = bucket.tokens.saturating_add(refill).min(PEER_SEQ_BURST);
        if bucket.tokens == PEER_SEQ_BURST {
            bucket.last_refill_ms = now_ms;
        } else {
            bucket.last_refill_ms = bucket
                .last_refill_ms
                .saturating_add(u64::from(refill) * PEER_SEQ_REFILL_MS);
        }
        if bucket.tokens == 0 {
            return false;
        }
        bucket.tokens -= 1;
        true
    }

    /// Unconditionally (re-)insert `rec` into both indices.
    fn insert_record(&mut self, rec: Record) {
        let addr = node_addr(&rec.cert.member_pubkey);
        self.by_addr.insert(addr, rec.node_id);
        // A renewed cert can move the member's IPv4: the old address is
        // recomputed without it.
        let old_v4 = self
            .directory
            .get(&rec.node_id)
            .and_then(|old| old.cert.node_ipv4())
            .map(|(a, _)| a);
        let new_v4 = rec.cert.node_ipv4().map(|(a, _)| a);
        let same_cert = self
            .directory
            .get(&rec.node_id)
            .is_some_and(|old| old.cert == rec.cert);
        let new_hint = rec
            .device_name()
            .filter(|n| self.name_hints.get(&rec.node_id).map(String::as_str) != Some(*n))
            .map(str::to_owned);
        if !same_cert || new_hint.is_some() {
            self.names_generation = self.names_generation.wrapping_add(1);
        }
        if let Some(hint) = new_hint {
            self.name_hints.insert(rec.node_id, hint);
        }
        self.directory.insert(rec.node_id, rec);
        if let Some(v4) = old_v4 {
            self.recompute_v4(v4);
        }
        if let Some(v4) = new_v4.filter(|v4| Some(*v4) != old_v4) {
            self.recompute_v4(v4);
        }
    }

    /// Recompute who owns mesh IPv4 `v4` from every record that claims it:
    /// the cert leased the address last ([`Cert::v4_claim_rank`]: its
    /// CA-signed lease time, which a renewal carries over unchanged, so an
    /// old holder renewing does not take a reassigned address back; a cert
    /// with no lease time ranks below one with, and by `not_before` among
    /// its kind). Two certs of equal rank leave it with no owner rather
    /// than picking one. Depends only on the certs, so neither gossip
    /// order nor a `seq` bump can move it.
    fn recompute_v4(&mut self, v4: std::net::Ipv4Addr) {
        let mut best: Option<((bool, u64), NodeId)> = None;
        let mut tied = false;
        for (nid, rec) in &self.directory {
            if rec.cert.node_ipv4().map(|(a, _)| a) != Some(v4) || self.expired(&rec.cert) {
                continue;
            }
            let nb = rec.cert.v4_claim_rank();
            match best {
                Some((b, _)) if nb < b => {}
                Some((b, _)) if nb == b => tied = true,
                _ => {
                    best = Some((nb, *nid));
                    tied = false;
                }
            }
        }
        let owner = if tied { None } else { best.map(|(_, nid)| nid) };
        let before = (
            self.by_v4.get(&v4).copied(),
            self.v4_contested.contains(&v4),
        );
        match owner {
            Some(nid) => {
                self.by_v4.insert(v4, nid);
            }
            None => {
                self.by_v4.remove(&v4);
            }
        }
        if tied {
            if self.v4_contested.insert(v4) {
                eprintln!(
                    "yipd: warning: two member certs issued at the same time both claim mesh \
                     address {v4}; it has no owner until one of them expires or is replaced"
                );
            }
        } else {
            self.v4_contested.remove(&v4);
        }
        if before != (owner, tied) {
            self.v4_generation = self.v4_generation.wrapping_add(1);
        }
    }

    /// Insert `rec` iff its `node_id` is new or its `seq` strictly exceeds
    /// the one we hold. Returns whether the directory changed.
    fn insert_if_newer(&mut self, rec: Record) -> bool {
        if let Some(existing) = self.directory.get(&rec.node_id) {
            if rec.seq <= existing.seq {
                return false;
            }
        }
        if rec.node_id == self.own_node_id {
            // A record of ours we did not sign this run: an earlier run's,
            // signed before a restart reset our `seq`. It holds stale
            // endpoints (an old learned address), so do not adopt it:
            // outrank it with what we publish now, and gossip carries that.
            self.resign_own_after(Some(rec.seq));
            return true;
        }
        self.insert_record(rec);
        true
    }

    /// Remove the directory entry for `nid` (both indices), if present.
    fn evict(&mut self, nid: &NodeId) -> bool {
        if let Some(rec) = self.directory.remove(nid) {
            let addr = node_addr(&rec.cert.member_pubkey);
            self.by_addr.remove(&addr);
            if let Some((v4, _)) = rec.cert.node_ipv4() {
                self.recompute_v4(v4);
            }
            self.peer_seq_buckets.remove(nid);
            self.name_hints.remove(nid);
            self.names_generation = self.names_generation.wrapping_add(1);
            true
        } else {
            false
        }
    }

    /// Remove every directory entry whose cert is no longer valid at `now`
    /// (WALL-CLOCK seconds, widened by `CLOCK_SKEW_SECS`), EXCEPT this
    /// node's own record (`own_node_id`), which is never evicted here: our
    /// own cert expiring over wall-clock time is inevitable and must not
    /// churn our own directory entry (`own_cert_bytes` is independent of
    /// this anyway, but keeping the own record present is the consistent
    /// behavior for gossip). Returns whether anything was evicted.
    pub fn sweep_expired(&mut self, now: u64) -> bool {
        let expired: Vec<NodeId> = self
            .directory
            .iter()
            .filter(|(nid, _)| **nid != self.own_node_id)
            .filter(|(_, rec)| {
                yip_membership::verify_cert(
                    &rec.cert,
                    &self.ca_pubkeys,
                    &self.network_id,
                    &rec.cert.member_pubkey,
                    now,
                    clock_skew_secs(),
                )
                .is_err()
            })
            .map(|(nid, _)| *nid)
            .collect();

        let mut changed = false;
        for nid in expired {
            changed |= self.evict(&nid);
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_startup_note_says_what_is_published() {
        assert_eq!(
            endpoints_note(2, 51820).as_deref(),
            Some("yipd: publishing 2 endpoint(s) to the mesh")
        );
        assert_eq!(
            endpoints_note(1, 0).as_deref(),
            Some("yipd: publishing 1 endpoint(s) to the mesh")
        );
        assert!(endpoints_note(0, 51820)
            .expect("a listening node with nothing to publish says so")
            .contains("no public address"));
        assert_eq!(endpoints_note(0, 0), None);
    }

    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use yip_membership::cert::cert_signing_body;

    fn ca_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn make_cert(
        ca: &SigningKey,
        member_pubkey: [u8; 32],
        member_sign_pub: [u8; 32],
        net: [u8; 16],
        nb: u64,
        na: u64,
    ) -> Cert {
        let mut c = Cert {
            version: 1,
            member_pubkey,
            member_sign_pubkey: member_sign_pub,
            network_id: net,
            not_before: nb,
            not_after: na,
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        c.ca_sig = ca.sign(&cert_signing_body(&c)).to_bytes();
        c
    }

    fn empty_roots() -> RootSet {
        RootSet {
            pq_keys: Default::default(),
            roots: vec![],
            version: 0,
            ca_sig: [0u8; 64],
        }
    }

    /// Build a fresh `Membership` whose own member key is `own_seed`,
    /// trusting `ca`, for `net`. Returns the membership plus the CA
    /// (so the test can mint other members' certs) and own node_id.
    fn fresh_membership(ca: &SigningKey, net: [u8; 16], own_seed: u8) -> (Membership, NodeId) {
        let ca_pub = ca.verifying_key().to_bytes();
        let own_member_pk = [own_seed; 32];
        let own_sign_key = SigningKey::from_bytes(&[own_seed.wrapping_add(1); 32]);
        let own_sign_pub = own_sign_key.verifying_key().to_bytes();
        let own_cert = make_cert(ca, own_member_pk, own_sign_pub, net, 0, 1_000_000);
        let own_ep = vec!["10.0.0.1:51820".parse().unwrap()];
        let own_nid = node_id(&own_member_pk);
        let m = Membership::new(
            vec![ca_pub],
            net,
            own_cert,
            own_sign_key.to_bytes(),
            empty_roots(),
            own_ep,
        );
        (m, own_nid)
    }

    /// A member behind NAT: wildcard listen, nothing of its own to publish.
    fn natted_membership(ca: &SigningKey, net: [u8; 16], routes: &[(Ipv4Addr4, u8)]) -> Membership {
        let sk = SigningKey::from_bytes(&[41u8; 32]);
        let mut cert = make_cert(
            ca,
            [40u8; 32],
            sk.verifying_key().to_bytes(),
            net,
            0,
            1_000_000,
        );
        cert.set_node_ipv4(Ipv4Addr4::new(10, 99, 0, 40), 24);
        cert.set_advertised_routes_v4(routes);
        cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();
        Membership::new(
            vec![ca.verifying_key().to_bytes()],
            net,
            cert,
            sk.to_bytes(),
            empty_roots(),
            Vec::new(),
        )
    }

    type Ipv4Addr4 = std::net::Ipv4Addr;

    fn own_record(m: &Membership) -> Record {
        m.record_for(&m.own_cert().member_pubkey).unwrap().clone()
    }

    #[test]
    fn a_learned_address_is_published_in_a_re_signed_record() {
        // A frozen clock: each re-sign is exactly one seq up.
        TEST_SEQ_FLOOR.with(|c| c.set(Some(0)));
        // #527: the agreed NAT address joins the signed record, under a
        // higher seq so the digest carries it to every member.
        let ca = ca_key(1);
        let net = [7u8; 16];
        let mut m = natted_membership(&ca, net, &[]);
        assert!(own_record(&m).endpoints.is_empty());
        assert!(!m.publishes_endpoints());
        let seq0 = own_record(&m).seq;
        let nat: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let rec = m.set_learned_endpoints(&[nat]).expect("changed: re-signed");
        assert_eq!(rec.endpoints, vec![nat]);
        assert_eq!(rec.seq, seq0 + 1);
        assert_eq!(own_record(&m), rec, "the directory holds the new record");
        assert!(m.verify_record(&rec, 500), "validly signed");
        assert!(m.publishes_endpoints());
        assert_eq!(m.sign_registration(9).endpoints, vec![nat]);
        // Unchanged: no re-sign.
        assert!(m.set_learned_endpoints(&[nat]).is_none());
        assert_eq!(own_record(&m).seq, seq0 + 1);
        // The NAT rebinds: re-signed again with the new address only.
        let moved: SocketAddr = "198.51.100.10:2000".parse().unwrap();
        let rec = m.set_learned_endpoints(&[moved]).unwrap();
        assert_eq!((rec.endpoints, rec.seq), (vec![moved], seq0 + 2));
        // Agreement lost: unpublished.
        let rec = m.set_learned_endpoints(&[]).unwrap();
        assert!(rec.endpoints.is_empty());
        assert_eq!(rec.seq, seq0 + 3);
        assert!(!m.publishes_endpoints());
    }

    #[test]
    fn advertise_overrides_learned_addresses() {
        let ca = ca_key(1);
        let (mut m, _) = fresh_membership(&ca, [7u8; 16], 10);
        m.set_endpoints_fixed(true);
        let before = own_record(&m);
        let nat: SocketAddr = "198.51.100.10:443".parse().unwrap();
        assert!(m.set_learned_endpoints(&[nat]).is_none());
        assert_eq!(own_record(&m), before);
        assert!(m.publishes_endpoints());
    }

    /// Peers hold an earlier run's record of ours at a higher `seq` than
    /// we start at now (our clock went back across the restart), with its
    /// old learned address. That record must not come back as ours: we
    /// re-sign what we publish now above it, and gossip carries that
    /// instead.
    #[test]
    fn an_earlier_runs_own_record_is_outranked_not_adopted() {
        TEST_SEQ_FLOOR.with(|c| c.set(Some(0)));
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, own_nid) = fresh_membership(&ca, net, 10);
        let now_eps = own_record(&m).endpoints;
        let old_nat: SocketAddr = "198.51.100.99:443".parse().unwrap();
        let sign = SigningKey::from_bytes(&[11u8; 32]);
        let stale = build_signed_record(m.own_cert().clone(), vec![old_nat], 7, &sign.to_bytes());
        // A digest advertising the old run's seq makes us pull it...
        let pull = m.on_gossip(GossipMsg::Digest(vec![(own_nid, 7)]), 500);
        assert!(matches!(&pull[..], [GossipMsg::PullRequest(ids)] if ids.contains(&own_nid)));
        // ...and on arrival ours outranks it.
        assert!(m.ingest_record(stale.clone(), 500));
        let rec = own_record(&m);
        assert_eq!(rec.seq, 8);
        assert_eq!(
            rec.endpoints, now_eps,
            "what we publish now, not the old address"
        );
        assert!(m.verify_record(&rec, 500));
        // The same stale record again changes nothing.
        assert!(!m.ingest_record(stale, 500));
        assert_eq!(own_record(&m).seq, 8);
    }

    /// A NATed node re-signs once (a learned address) and restarts; soon
    /// after it learns a new address and re-signs once again. Counted from
    /// zero both runs reach seq 1, and a peer holding the old run's seq 1
    /// would never pull the new one. Seeded from the clock, the new run's
    /// record is above every old one, and the peer's digest exchange pulls
    /// it.
    #[test]
    fn a_restarted_nodes_new_record_replaces_the_old_run_at_its_peers() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut peer, _) = fresh_membership(&ca, net, 20);
        let old_nat: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let new_nat: SocketAddr = "198.51.100.77:443".parse().unwrap();
        let deliver = |from: &mut Membership, to: &mut Membership, t: u64| {
            // `from` digests, `to` pulls, `from` answers, `to` ingests.
            for d in from.tick_digest(t, false) {
                for pull in to.on_gossip(d, 500) {
                    for recs in from.on_gossip(pull, 500) {
                        assert!(to.on_gossip(recs, 500).is_empty());
                    }
                }
            }
        };
        let ep = |m: &Membership, pk: &[u8; 32]| m.record_for(pk).unwrap().endpoints.clone();

        TEST_SEQ_FLOOR.with(|c| c.set(Some(1_000)));
        let (mut run1, _) = fresh_membership(&ca, net, 10);
        TEST_SEQ_FLOOR.with(|c| c.set(Some(1_005)));
        assert!(run1.set_learned_endpoints(&[old_nat]).is_some());
        deliver(&mut run1, &mut peer, 0);
        let me = run1.own_cert().member_pubkey;
        assert!(ep(&peer, &me).contains(&old_nat));

        // Restart, a few seconds later: a new run, a new address.
        TEST_SEQ_FLOOR.with(|c| c.set(Some(4_000)));
        let (mut run2, _) = fresh_membership(&ca, net, 10);
        assert!(run2.set_learned_endpoints(&[new_nat]).is_some());
        assert!(own_record(&run2).seq > own_record(&run1).seq);
        deliver(&mut run2, &mut peer, 0);
        assert!(ep(&peer, &me).contains(&new_nat));
        assert!(!ep(&peer, &me).contains(&old_nat));

        // A re-sign within the same millisecond still moves seq up.
        let seq = own_record(&run2).seq;
        assert!(run2.set_learned_endpoints(&[]).is_some());
        assert_eq!(own_record(&run2).seq, seq + 1);
    }

    /// A renewed cert reaches the registration signers handed out before.
    #[test]
    fn a_registration_signer_follows_a_renewed_cert() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, _) = fresh_membership(&ca, net, 10);
        let signer = m.registration_signer();
        let sign = SigningKey::from_bytes(&[11u8; 32]);
        let renewed = make_cert(
            &ca,
            [10u8; 32],
            sign.verifying_key().to_bytes(),
            net,
            0,
            2_000_000,
        );
        assert_ne!(signer.sign(1).cert, renewed);
        let before = own_record(&m).seq;
        let rec = m.update_own_cert(renewed.clone());
        assert!(rec.seq > before);
        assert_eq!(signer.sign(2).cert, renewed);
    }

    /// A relay registration carries the learned address too: the signer
    /// handed to the relay client before it was learned sees it (#527).
    #[test]
    fn a_registration_signer_follows_the_learned_address() {
        let ca = ca_key(1);
        let (mut m, _) = fresh_membership(&ca, [7u8; 16], 10);
        let signer = m.registration_signer();
        let own: SocketAddr = "10.0.0.1:51820".parse().unwrap();
        assert_eq!(signer.sign(1).endpoints, vec![own]);
        let nat: SocketAddr = "198.51.100.10:443".parse().unwrap();
        m.set_learned_endpoints(&[nat]).unwrap();
        assert_eq!(signer.sign(2).endpoints, vec![nat, own]);
        assert_eq!(m.sign_registration(3).endpoints, vec![nat, own]);
    }

    #[test]
    fn learned_addresses_follow_the_interface_ones() {
        let ca = ca_key(1);
        let (mut m, _) = fresh_membership(&ca, [7u8; 16], 10);
        let nat: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let own: SocketAddr = "10.0.0.1:51820".parse().unwrap();
        // A private listen address is dialled after the public one.
        assert_eq!(
            m.set_learned_endpoints(&[nat]).unwrap().endpoints,
            vec![nat, own]
        );
        // A learned address equal to the private listen address is refused.
        let (mut m, _) = fresh_membership(&ca, [7u8; 16], 10);
        assert!(
            m.set_learned_endpoints(&[own]).is_none(),
            "private, refused"
        );
    }

    #[test]
    fn a_learned_address_that_is_private_or_our_own_is_never_published() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let mut m = natted_membership(&ca, net, &[(Ipv4Addr4::new(203, 0, 113, 0), 24)]);
        for bad in [
            "10.0.0.5:443",
            "192.168.0.1:443",
            "100.64.1.1:443",
            "[fd00::1]:443",
            "127.0.0.1:443",
            "[fe80::1]:443",
            "0.0.0.0:443",
            "198.51.100.10:0",
            "10.99.0.40:443",
            "203.0.113.9:443",
        ] {
            let ep: SocketAddr = bad.parse().unwrap();
            assert!(m.set_learned_endpoints(&[ep]).is_none(), "{bad}");
        }
        let own_v6 = SocketAddr::new(node_addr(&[40u8; 32]).into(), 443);
        assert!(m.set_learned_endpoints(&[own_v6]).is_none(), "own mesh v6");
        assert!(own_record(&m).endpoints.is_empty());
    }

    #[test]
    fn learned_addresses_are_capped() {
        let ca = ca_key(1);
        let mut m = natted_membership(&ca, [7u8; 16], &[]);
        let many: Vec<SocketAddr> = (1..=20u8)
            .map(|i| SocketAddr::from(([198, 51, 100, i], 443)))
            .collect();
        let rec = m.set_learned_endpoints(&many).unwrap();
        assert_eq!(rec.endpoints, many[..MAX_OWN_ENDPOINTS]);
    }

    /// A learned address makes room for itself: with a full list of
    /// interface endpoints, the last one gives way so the record still
    /// holds at most `MAX_OWN_ENDPOINTS` and the learned address is in it.
    #[test]
    fn a_learned_address_displaces_the_last_interface_endpoint_when_full() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let sk = SigningKey::from_bytes(&[41u8; 32]);
        let cert = make_cert(
            &ca,
            [40u8; 32],
            sk.verifying_key().to_bytes(),
            net,
            0,
            1_000_000,
        );
        let base: Vec<SocketAddr> = (1..=MAX_OWN_ENDPOINTS as u8)
            .map(|i| SocketAddr::from(([203, 0, 113, i], 51820)))
            .collect();
        let mut m = Membership::new(
            vec![ca.verifying_key().to_bytes()],
            net,
            cert,
            sk.to_bytes(),
            empty_roots(),
            base.clone(),
        );
        assert_eq!(own_record(&m).endpoints.len(), MAX_OWN_ENDPOINTS);
        let nat: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let rec = m.set_learned_endpoints(&[nat]).expect("changed: re-signed");
        assert_eq!(rec.endpoints.len(), MAX_OWN_ENDPOINTS);
        assert!(rec.endpoints.contains(&nat));
        for ep in &base[..MAX_OWN_ENDPOINTS - 1] {
            assert!(rec.endpoints.contains(ep), "{ep} kept");
        }
        assert!(
            !rec.endpoints.contains(&base[MAX_OWN_ENDPOINTS - 1]),
            "the last interface endpoint gives way"
        );
    }

    #[test]
    fn a_wildcard_listen_advertises_the_hosts_usable_addresses() {
        // #515: a node listening on 0.0.0.0/:: gossiped only that address,
        // which peers drop as undialable, so no member could reach another.
        let own_v6: Ipv6Addr = "fd12:3456::1".parse().unwrap();
        let own_v4: std::net::Ipv4Addr = "10.99.0.2".parse().unwrap();
        let host: Vec<std::net::IpAddr> = [
            "127.0.0.1",
            "10.70.0.2",
            "198.51.100.9",
            "169.254.1.1",
            "10.99.0.2",
            "::1",
            "fe80::1",
            "fd12:3456::1",
            "2001:db8::7",
            "224.0.0.1",
        ]
        .iter()
        .map(|a| a.parse().unwrap())
        .collect();
        // Dual-stack wildcard: both families.
        let got = own_endpoints_from(
            "[::]:4433".parse().unwrap(),
            &host,
            own_v6,
            Some(own_v4),
            &[],
        );
        let want: Vec<SocketAddr> = vec![
            "198.51.100.9:4433".parse().unwrap(),
            "[2001:db8::7]:4433".parse().unwrap(),
        ];
        assert_eq!(got, want);
        // An IPv4 wildcard socket cannot receive IPv6: IPv4 only.
        let got = own_endpoints_from(
            "0.0.0.0:4433".parse().unwrap(),
            &host,
            own_v6,
            Some(own_v4),
            &[],
        );
        assert_eq!(
            got,
            vec!["198.51.100.9:4433".parse::<SocketAddr>().unwrap()]
        );
        // A concrete listen address is advertised as is.
        let got = own_endpoints_from(
            "198.51.100.4:4433".parse().unwrap(),
            &host,
            own_v6,
            Some(own_v4),
            &[],
        );
        assert_eq!(
            got,
            vec!["198.51.100.4:4433".parse::<SocketAddr>().unwrap()]
        );
        // No port, nothing to dial.
        assert!(
            own_endpoints_from("0.0.0.0:0".parse().unwrap(), &host, own_v6, None, &[]).is_empty()
        );
    }

    #[test]
    fn a_concrete_listen_address_is_advertised_as_is() {
        let ca = ca_key(1);
        let cert = make_cert(&ca, [3u8; 32], [4u8; 32], [7u8; 16], 0, 1_000_000);
        let listen: SocketAddr = "198.51.100.4:4433".parse().unwrap();
        assert_eq!(own_endpoints(listen, &cert, &[]), vec![listen]);
        let public: SocketAddr = "203.0.113.9:443".parse().unwrap();
        assert_eq!(
            own_endpoints(listen, &cert, &[public]),
            vec![public],
            "advertise wins"
        );
    }

    #[test]
    fn a_renewed_cert_moves_the_members_ipv4() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, _) = fresh_membership(&ca, net, 10);
        let sk = SigningKey::from_bytes(&[21u8; 32]);
        let rec = |v4: std::net::Ipv4Addr, seq: u64| {
            let mut c = make_cert(
                &ca,
                [20u8; 32],
                sk.verifying_key().to_bytes(),
                net,
                0,
                1_000_000,
            );
            c.set_node_ipv4(v4, 24);
            c.ca_sig = ca.sign(&cert_signing_body(&c)).to_bytes();
            build_signed_record(
                c,
                vec!["192.0.2.5:443".parse().unwrap()],
                seq,
                &sk.to_bytes(),
            )
        };
        let (old, new) = (
            std::net::Ipv4Addr::new(10, 99, 0, 3),
            std::net::Ipv4Addr::new(10, 99, 0, 4),
        );
        assert!(m.ingest_record(rec(old, 1), 500));
        assert!(m.resolve_v4(&old).is_some());
        assert!(m.ingest_record(rec(new, 2), 500));
        assert!(
            m.resolve_v4(&old).is_none(),
            "the old IPv4 no longer resolves"
        );
        assert!(m.resolve_v4(&new).is_some());
    }

    /// An IPv4 handed from one member to another stays with the new holder
    /// when the old one is evicted.
    #[test]
    fn evicting_a_former_holder_keeps_the_ipv4_with_the_new_one() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, _) = fresh_membership(&ca, net, 10);
        let v4 = std::net::Ipv4Addr::new(10, 99, 0, 7);
        let rec = |member: u8, seq: u64| {
            let sk = SigningKey::from_bytes(&[member.wrapping_add(1); 32]);
            let mut c = make_cert(
                &ca,
                [member; 32],
                sk.verifying_key().to_bytes(),
                net,
                0,
                1_000_000,
            );
            c.set_node_ipv4(v4, 24);
            c.ca_sig = ca.sign(&cert_signing_body(&c)).to_bytes();
            build_signed_record(
                c,
                vec!["192.0.2.5:443".parse().unwrap()],
                seq,
                &sk.to_bytes(),
            )
        };
        assert!(m.ingest_record(rec(30, 1), 500));
        assert!(m.ingest_record(rec(31, 1), 500));
        assert!(m.evict(&node_id(&[30u8; 32])));
        let (info, _) = m.resolve_v4(&v4).expect("still resolves");
        assert_eq!(info.pubkey, [31u8; 32]);
    }

    /// A record for member `[member; 32]` whose cert, issued at
    /// `not_before`, claims mesh IPv4 `v4`.
    fn v4_record(
        ca: &SigningKey,
        net: [u8; 16],
        v4: std::net::Ipv4Addr,
        member: u8,
        not_before: u64,
        seq: u64,
    ) -> Record {
        let sk = SigningKey::from_bytes(&[member.wrapping_add(1); 32]);
        let mut c = make_cert(
            ca,
            [member; 32],
            sk.verifying_key().to_bytes(),
            net,
            not_before,
            1_000_000,
        );
        c.set_node_ipv4(v4, 24);
        c.ca_sig = ca.sign(&cert_signing_body(&c)).to_bytes();
        build_signed_record(
            c,
            vec!["192.0.2.5:443".parse().unwrap()],
            seq,
            &sk.to_bytes(),
        )
    }

    /// Like [`v4_record`], the cert issued at `not_before` and carrying
    /// the lease time `leased_at` (`None`: a cert from before lease times).
    fn leased_v4_record(
        ca: &SigningKey,
        net: [u8; 16],
        v4: std::net::Ipv4Addr,
        member: u8,
        not_before: u64,
        leased_at: Option<u64>,
        seq: u64,
    ) -> Record {
        let sk = SigningKey::from_bytes(&[member.wrapping_add(1); 32]);
        let mut c = make_cert(
            ca,
            [member; 32],
            sk.verifying_key().to_bytes(),
            net,
            not_before,
            1_000_000,
        );
        c.set_node_ipv4(v4, 24);
        if let Some(at) = leased_at {
            c.set_v4_leased_at(at);
        }
        c.ca_sig = ca.sign(&cert_signing_body(&c)).to_bytes();
        build_signed_record(
            c,
            vec!["192.0.2.5:443".parse().unwrap()],
            seq,
            &sk.to_bytes(),
        )
    }

    /// A name carries a mesh IPv4 only while its member owns it: once a
    /// newer lease takes the address, the old holder's name has none and
    /// the new holder's name has it.
    #[test]
    fn a_name_claim_carries_only_an_owned_ipv4() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let v4 = std::net::Ipv4Addr::new(10, 99, 0, 7);
        let (mut m, _) = fresh_membership(&ca, net, 10);
        let claim_v4 = |m: &Membership, member: u8| {
            m.name_claims()
                .into_iter()
                .find(|c| c.node_id == node_id(&[member; 32]))
                .expect("claim")
                .ipv4
        };
        assert!(m.ingest_record(leased_v4_record(&ca, net, v4, 30, 100, Some(100), 1), 500));
        assert_eq!(claim_v4(&m, 30), Some(v4), "sole holder");
        assert!(m.ingest_record(leased_v4_record(&ca, net, v4, 31, 200, Some(200), 1), 500));
        assert_eq!(claim_v4(&m, 30), None, "lease taken by a newer cert");
        assert_eq!(claim_v4(&m, 31), Some(v4));
    }

    /// The address moved from O (leased at 100) to N (leased at 200). O
    /// renews: the CA re-issues its cert with a later `not_before` and the
    /// same tags, lease time included. Gossiped, the renewal does not take
    /// the address back, in either order; nor does a renewal of a cert from
    /// before lease times, which cannot gain one.
    #[test]
    fn a_renewal_does_not_take_back_a_reassigned_ipv4() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let v4 = std::net::Ipv4Addr::new(10, 99, 0, 7);
        let o = |nb, seq| leased_v4_record(&ca, net, v4, 30, nb, Some(100), seq);
        let n = leased_v4_record(&ca, net, v4, 31, 200, Some(200), 1);
        let gossip = |m: &mut Membership, r: Record| {
            assert!(m.on_gossip(GossipMsg::Records(vec![r]), 500).is_empty());
        };
        for o_first in [true, false] {
            let (mut m, _) = fresh_membership(&ca, net, 10);
            if o_first {
                gossip(&mut m, o(100, 1));
                gossip(&mut m, n.clone());
            } else {
                gossip(&mut m, n.clone());
                gossip(&mut m, o(100, 1));
            }
            assert_eq!(v4_owner(&m, &v4), Some([31u8; 32]));
            gossip(&mut m, o(300, 2));
            assert_eq!(m.record_for(&[30u8; 32]).unwrap().cert.not_before, 300);
            assert_eq!(v4_owner(&m, &v4), Some([31u8; 32]), "the renewal");
            assert!(!m.may_route_v4(&v4, &[30u8; 32]));
        }
        // O's cert predates lease times: renewing it gives a later
        // `not_before` but no lease, and N's leased cert still wins.
        let (mut m, _) = fresh_membership(&ca, net, 10);
        gossip(&mut m, n);
        gossip(&mut m, leased_v4_record(&ca, net, v4, 30, 400, None, 1));
        assert_eq!(v4_owner(&m, &v4), Some([31u8; 32]));
        // A later lease (the address re-leased to O) does move it.
        gossip(
            &mut m,
            leased_v4_record(&ca, net, v4, 30, 450, Some(450), 2),
        );
        assert_eq!(v4_owner(&m, &v4), Some([30u8; 32]));
    }

    fn v4_owner(m: &Membership, v4: &std::net::Ipv4Addr) -> Option<[u8; 32]> {
        m.resolve_v4(v4).map(|(info, _)| info.pubkey)
    }

    /// Two live certs for one mesh IPv4 (reassigned before the old cert
    /// expired): the one issued last owns it, whichever arrives last and
    /// whatever its seq. Before, the last record ingested took it.
    #[test]
    fn the_newer_cert_owns_a_contested_ipv4_whatever_the_gossip_order() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let v4 = std::net::Ipv4Addr::new(10, 99, 0, 7);
        let old = |seq| v4_record(&ca, net, v4, 30, 100, seq);
        let new = |seq| v4_record(&ca, net, v4, 31, 200, seq);

        let (mut m, _) = fresh_membership(&ca, net, 10);
        assert!(m.ingest_record(old(1), 500));
        assert_eq!(v4_owner(&m, &v4), Some([30u8; 32]), "sole claimant");
        assert!(m.ingest_record(new(1), 500));
        assert_eq!(v4_owner(&m, &v4), Some([31u8; 32]));
        assert_eq!(m.v4_claim(&v4), V4Claim::Owner([31u8; 32]));

        let (mut m, _) = fresh_membership(&ca, net, 10);
        assert!(m.ingest_record(new(1), 500));
        assert!(
            m.ingest_record(old(50), 500),
            "the old holder gossips last, at a higher seq"
        );
        assert_eq!(v4_owner(&m, &v4), Some([31u8; 32]));
        assert!(m.may_route_v4(&v4, &[31u8; 32]));
        assert!(!m.may_route_v4(&v4, &[30u8; 32]));
    }

    /// A seq bump with the same cert (a re-signed record) moves nothing.
    #[test]
    fn a_seq_bump_with_the_same_cert_keeps_the_ipv4_owner() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let v4 = std::net::Ipv4Addr::new(10, 99, 0, 7);
        let (mut m, _) = fresh_membership(&ca, net, 10);
        assert!(m.ingest_record(v4_record(&ca, net, v4, 31, 200, 1), 500));
        assert!(m.ingest_record(v4_record(&ca, net, v4, 30, 100, 1), 500));
        let generation = m.v4_generation();
        for seq in 2..5 {
            assert!(m.ingest_record(v4_record(&ca, net, v4, 30, 100, seq), 500));
            assert_eq!(v4_owner(&m, &v4), Some([31u8; 32]));
        }
        assert!(m.ingest_record(v4_record(&ca, net, v4, 31, 200, 2), 500));
        assert_eq!(v4_owner(&m, &v4), Some([31u8; 32]));
        assert_eq!(m.v4_generation(), generation, "no ownership change seen");
    }

    /// Two certs issued at the same second: no owner rather than an
    /// arbitrary one, until one of them leaves.
    #[test]
    fn an_issue_time_tie_leaves_the_ipv4_with_no_owner() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let v4 = std::net::Ipv4Addr::new(10, 99, 0, 7);
        let (mut m, _) = fresh_membership(&ca, net, 10);
        assert!(m.ingest_record(v4_record(&ca, net, v4, 30, 100, 1), 500));
        let generation = m.v4_generation();
        assert!(m.ingest_record(v4_record(&ca, net, v4, 31, 100, 1), 500));
        assert_eq!(m.v4_claim(&v4), V4Claim::Contested);
        assert!(m.resolve_v4(&v4).is_none());
        assert!(!m.may_route_v4(&v4, &[30u8; 32]));
        assert!(!m.may_route_v4(&v4, &[31u8; 32]));
        assert_ne!(m.v4_generation(), generation);
        // A newer cert for a third member settles it.
        assert!(m.ingest_record(v4_record(&ca, net, v4, 32, 300, 1), 500));
        assert_eq!(m.v4_claim(&v4), V4Claim::Owner([32u8; 32]));
        // It leaves: contested again, not handed to either tied cert.
        assert!(m.evict(&node_id(&[32u8; 32])));
        assert_eq!(m.v4_claim(&v4), V4Claim::Contested);
        // One of the tied certs leaves: the other owns it.
        assert!(m.evict(&node_id(&[30u8; 32])));
        assert_eq!(m.v4_claim(&v4), V4Claim::Owner([31u8; 32]));
    }

    /// The owner leaves (evicted, or its cert expires): the address goes
    /// to the next-newest claimant, not left pointing at nobody.
    /// Our own record is never evicted, but once our cert has expired (past
    /// `not_after` and the skew) it owns no mesh IPv4 in our directory, and
    /// a valid claimant arriving later owns it instead.
    #[test]
    fn an_expired_own_cert_owns_no_ipv4() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let v4 = std::net::Ipv4Addr::new(10, 99, 0, 9);
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let mut own = make_cert(
            &ca,
            [10u8; 32],
            sk.verifying_key().to_bytes(),
            net,
            0,
            1_000,
        );
        own.set_node_ipv4(v4, 24);
        own.set_v4_leased_at(0);
        own.ca_sig = ca.sign(&cert_signing_body(&own)).to_bytes();
        let mut m = Membership::new(
            vec![ca.verifying_key().to_bytes()],
            net,
            own,
            sk.to_bytes(),
            empty_roots(),
            vec![],
        );
        let edge = 1_000 + clock_skew_secs();
        m.sweep(edge);
        assert_eq!(
            m.v4_claim(&v4),
            V4Claim::Owner([10u8; 32]),
            "valid to the second"
        );
        m.sweep(edge + 1);
        assert!(m.record_for(&[10u8; 32]).is_some(), "ours is kept");
        assert_eq!(m.v4_claim(&v4), V4Claim::Unclaimed, "but owns nothing");
        // The clock steps back to the last valid second: ours again.
        m.sweep(edge);
        assert_eq!(m.v4_claim(&v4), V4Claim::Owner([10u8; 32]));
        m.sweep(edge + 1);
        assert_eq!(m.v4_claim(&v4), V4Claim::Unclaimed);
        // An older lease, still valid, now wins over the expired newer one.
        let other = leased_v4_record(&ca, net, v4, 30, 100, None, 1);
        assert!(m.ingest_record(other, edge + 1));
        assert_eq!(m.v4_claim(&v4), V4Claim::Owner([30u8; 32]));
    }

    /// Our own cert expires while a valid peer, with an older lease, also
    /// claims our address: the sweep that crosses the expiry hands it to the
    /// peer, though no record arrives and ours is not evicted.
    #[test]
    fn our_own_expiry_hands_our_ipv4_to_a_valid_claimant() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let v4 = std::net::Ipv4Addr::new(10, 99, 0, 9);
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let mut own = make_cert(
            &ca,
            [10u8; 32],
            sk.verifying_key().to_bytes(),
            net,
            200,
            1_000,
        );
        own.set_node_ipv4(v4, 24);
        own.set_v4_leased_at(200);
        own.ca_sig = ca.sign(&cert_signing_body(&own)).to_bytes();
        let mut m = Membership::new(
            vec![ca.verifying_key().to_bytes()],
            net,
            own,
            sk.to_bytes(),
            empty_roots(),
            vec![],
        );
        assert!(m.ingest_record(leased_v4_record(&ca, net, v4, 30, 100, Some(100), 1), 500));
        assert_eq!(
            m.v4_claim(&v4),
            V4Claim::Owner([10u8; 32]),
            "the newer lease"
        );
        let generation = m.v4_generation();
        m.sweep(1_000 + clock_skew_secs() + 1);
        assert!(m.record_for(&[10u8; 32]).is_some(), "ours is kept");
        assert_eq!(m.v4_claim(&v4), V4Claim::Owner([30u8; 32]));
        assert_ne!(m.v4_generation(), generation, "routes are re-checked");
    }

    /// The clock jumps far ahead, then is corrected. The bogus time evicted
    /// a peer's record and made ours look expired; once corrected, ours owns
    /// its address again and the peer's record, gossiped back, owns its own.
    #[test]
    fn a_clock_step_forward_then_back_leaves_no_cert_expired() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let ours = std::net::Ipv4Addr::new(10, 99, 0, 9);
        let theirs = std::net::Ipv4Addr::new(10, 99, 0, 10);
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let mut own = make_cert(
            &ca,
            [10u8; 32],
            sk.verifying_key().to_bytes(),
            net,
            0,
            1_000_000,
        );
        own.set_node_ipv4(ours, 24);
        own.ca_sig = ca.sign(&cert_signing_body(&own)).to_bytes();
        let mut m = Membership::new(
            vec![ca.verifying_key().to_bytes()],
            net,
            own,
            sk.to_bytes(),
            empty_roots(),
            vec![],
        );
        let peer = v4_record(&ca, net, theirs, 30, 100, 1);
        assert!(m.ingest_record(peer.clone(), 500));
        assert_eq!(m.v4_claim(&ours), V4Claim::Owner([10u8; 32]));
        assert_eq!(m.v4_claim(&theirs), V4Claim::Owner([30u8; 32]));

        m.sweep(5_000_000);
        assert_eq!(m.v4_claim(&ours), V4Claim::Unclaimed, "looks expired");
        assert_eq!(m.v4_claim(&theirs), V4Claim::Unclaimed, "evicted");

        m.sweep(600);
        assert_eq!(m.v4_claim(&ours), V4Claim::Owner([10u8; 32]));
        let _ = m.on_gossip(GossipMsg::Records(vec![peer]), 600);
        assert_eq!(m.v4_claim(&theirs), V4Claim::Owner([30u8; 32]));
    }

    #[test]
    fn the_ipv4_owner_is_recomputed_when_the_winner_leaves() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let v4 = std::net::Ipv4Addr::new(10, 99, 0, 7);
        let (mut m, _) = fresh_membership(&ca, net, 10);
        assert!(m.ingest_record(v4_record(&ca, net, v4, 30, 100, 1), 500));
        assert!(m.ingest_record(v4_record(&ca, net, v4, 31, 200, 1), 500));
        assert!(m.ingest_record(v4_record(&ca, net, v4, 32, 150, 1), 500));
        assert_eq!(v4_owner(&m, &v4), Some([31u8; 32]));
        assert!(m.evict(&node_id(&[31u8; 32])));
        assert_eq!(v4_owner(&m, &v4), Some([32u8; 32]));
        assert!(m.evict(&node_id(&[32u8; 32])));
        assert_eq!(v4_owner(&m, &v4), Some([30u8; 32]));
        assert!(m.evict(&node_id(&[30u8; 32])));
        assert_eq!(m.v4_claim(&v4), V4Claim::Unclaimed);
        assert!(m.may_route_v4(&v4, &[99u8; 32]), "unclaimed: no objection");

        // Expiry: the newer cert lapses first and the older one takes over.
        let (mut m, _) = fresh_membership(&ca, net, 10);
        let sk = SigningKey::from_bytes(&[32u8; 32]);
        let mut short = make_cert(
            &ca,
            [31u8; 32],
            sk.verifying_key().to_bytes(),
            net,
            200,
            600,
        );
        short.set_node_ipv4(v4, 24);
        short.ca_sig = ca.sign(&cert_signing_body(&short)).to_bytes();
        let short = build_signed_record(short, vec![], 1, &sk.to_bytes());
        assert!(m.ingest_record(v4_record(&ca, net, v4, 30, 100, 1), 500));
        assert!(m.ingest_record(short, 500));
        assert_eq!(v4_owner(&m, &v4), Some([31u8; 32]));
        let far = 600 + clock_skew_secs() + 1;
        let elsewhere = std::net::Ipv4Addr::new(10, 99, 0, 8);
        let _ = m.ingest_record(v4_record(&ca, net, elsewhere, 33, 0, 1), far);
        assert_eq!(v4_owner(&m, &v4), Some([30u8; 32]));
    }

    #[test]
    fn a_wildcard_listen_advertises_at_most_eight_addresses() {
        let host: Vec<std::net::IpAddr> = (1..=20u8)
            .map(|i| std::net::IpAddr::from([192, 0, 2, i]))
            .collect();
        let got = own_endpoints_from(
            "[::]:4433".parse().unwrap(),
            &host,
            Ipv6Addr::LOCALHOST,
            None,
            &[],
        );
        assert_eq!(got.len(), 8);
    }

    #[test]
    fn only_public_unrouted_addresses_are_published() {
        let host: Vec<std::net::IpAddr> = [
            "172.17.0.1",
            "192.168.1.5",
            "100.64.0.9",
            "203.0.113.7",
            "10.1.2.3",
        ]
        .iter()
        .map(|a| a.parse().unwrap())
        .collect();
        let got = own_endpoints_from(
            "0.0.0.0:443".parse().unwrap(),
            &host,
            Ipv6Addr::LOCALHOST,
            None,
            &[(std::net::Ipv4Addr::new(10, 1, 0, 0), 16)],
        );
        let ips: Vec<String> = got.iter().map(|e| e.ip().to_string()).collect();
        assert_eq!(
            ips,
            ["203.0.113.7"],
            "private and routed addresses stay unpublished"
        );
        let host: Vec<std::net::IpAddr> = ["198.18.0.1", "203.0.113.8"]
            .iter()
            .map(|a| a.parse().unwrap())
            .collect();
        let got = own_endpoints_from(
            "0.0.0.0:443".parse().unwrap(),
            &host,
            Ipv6Addr::LOCALHOST,
            None,
            &[(std::net::Ipv4Addr::new(203, 0, 113, 0), 24)],
        );
        assert_eq!(
            got,
            vec!["198.18.0.1:443".parse::<SocketAddr>().unwrap()],
            "a routed public subnet is left out"
        );
        assert!(is_local("fd00::1".parse().unwrap()));
        assert!(is_local("100.127.0.1".parse().unwrap()));
        assert!(!is_local("100.128.0.1".parse().unwrap()));
        let mut v6: Vec<SocketAddr> = vec![
            "[fd00::1]:1".parse().unwrap(),
            "[2001:db8::1]:1".parse().unwrap(),
        ];
        dial_order(&mut v6);
        assert_eq!(v6[0].ip().to_string(), "2001:db8::1");
        assert!(v4_in(
            std::net::Ipv4Addr::new(9, 9, 9, 9),
            std::net::Ipv4Addr::UNSPECIFIED,
            0
        ));
        assert!(!v4_in(
            std::net::Ipv4Addr::new(10, 2, 0, 1),
            std::net::Ipv4Addr::new(10, 1, 0, 0),
            16
        ));
    }

    #[test]
    fn a_roots_pq_key_comes_from_the_signed_root_set() {
        // #513: before any gossip, the only source of a root's ML-KEM key is
        // the root set; without it the bootstrap handshake cannot start.
        let ca = ca_key(1);
        let net = [7u8; 16];
        let ca_pub = ca.verifying_key().to_bytes();
        let own_sign_key = SigningKey::from_bytes(&[3u8; 32]);
        let own_cert = make_cert(
            &ca,
            [2u8; 32],
            own_sign_key.verifying_key().to_bytes(),
            net,
            0,
            1_000_000,
        );
        let mut pq = std::collections::BTreeMap::new();
        pq.insert([9u8; 32], vec![5u8; 1184]);
        let mut roots = RootSet {
            roots: vec![([9u8; 32], "10.0.0.9:4433".parse().unwrap())],
            version: 1,
            ca_sig: [0u8; 64],
            pq_keys: pq,
        };
        roots.ca_sig = ca
            .sign(&yip_membership::cert::rootset_signing_body(&roots))
            .to_bytes();
        let m = Membership::new(
            vec![ca_pub],
            net,
            own_cert,
            own_sign_key.to_bytes(),
            roots,
            vec![],
        );
        assert_eq!(m.pq_key_for(&[9u8; 32]), Some(&[5u8; 1184][..]));
        assert_eq!(m.pq_key_for(&[8u8; 32]), None, "not a root, no record");
    }

    // (a) ingest a valid record → resolve(node_addr(pubkey)) returns its endpoints.
    #[test]
    fn ingest_valid_record_then_resolve() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, _own_nid) = fresh_membership(&ca, net, 10);

        let member_pk = [20u8; 32];
        let member_sign_key = SigningKey::from_bytes(&[21u8; 32]);
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();
        let cert = make_cert(&ca, member_pk, member_sign_pub, net, 0, 1_000_000);
        let endpoints = vec!["192.0.2.5:9999".parse().unwrap()];
        let rec = build_signed_record(cert, endpoints.clone(), 1, &member_sign_key.to_bytes());

        assert!(m.ingest_record(rec, 500));
        let info = m.resolve(&node_addr(&member_pk)).expect("present");
        assert_eq!(info.pubkey, member_pk);
        assert_eq!(info.endpoints, endpoints);
    }

    // (b) a higher-seq record supersedes a lower one; a lower-seq is ignored.
    #[test]
    fn higher_seq_supersedes_lower_ignored() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, _own_nid) = fresh_membership(&ca, net, 10);

        let member_pk = [30u8; 32];
        let member_sign_key = SigningKey::from_bytes(&[31u8; 32]);
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();
        let cert = make_cert(&ca, member_pk, member_sign_pub, net, 0, 1_000_000);
        let addr = node_addr(&member_pk);

        let ep1 = vec!["192.0.2.1:1111".parse().unwrap()];
        let rec1 = build_signed_record(cert.clone(), ep1.clone(), 5, &member_sign_key.to_bytes());
        assert!(m.ingest_record(rec1, 500));
        assert_eq!(m.resolve(&addr).unwrap().endpoints, ep1);

        // lower seq is ignored
        let ep_lower = vec!["192.0.2.2:2222".parse().unwrap()];
        let rec_lower = build_signed_record(cert.clone(), ep_lower, 3, &member_sign_key.to_bytes());
        assert!(!m.ingest_record(rec_lower, 500));
        assert_eq!(m.resolve(&addr).unwrap().endpoints, ep1);

        // higher seq supersedes
        let ep_higher = vec!["192.0.2.3:3333".parse().unwrap()];
        let rec_higher =
            build_signed_record(cert, ep_higher.clone(), 10, &member_sign_key.to_bytes());
        assert!(m.ingest_record(rec_higher, 500));
        assert_eq!(m.resolve(&addr).unwrap().endpoints, ep_higher);
    }

    // (c) an expired-cert record is rejected/evicted.
    #[test]
    fn expired_cert_record_is_rejected_and_evicted() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, _own_nid) = fresh_membership(&ca, net, 10);

        let member_pk = [40u8; 32];
        let member_sign_key = SigningKey::from_bytes(&[41u8; 32]);
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();
        // Narrow validity window: [100, 200).
        let cert = make_cert(&ca, member_pk, member_sign_pub, net, 100, 200);
        let addr = node_addr(&member_pk);
        let endpoints = vec!["192.0.2.9:4444".parse().unwrap()];
        let rec = build_signed_record(cert, endpoints, 1, &member_sign_key.to_bytes());

        // Valid at now=150 (within window).
        assert!(m.ingest_record(rec.clone(), 150));
        assert!(m.resolve(&addr).is_some());

        // Well past not_after(200) + CLOCK_SKEW_SECS(300) = 500: expired,
        // both rejected on re-ingest and swept from the directory.
        assert!(m.ingest_record(rec, 900));
        assert!(m.resolve(&addr).is_none());
    }

    // (d) a record with a bad member-sig or wrong CA is rejected.
    #[test]
    fn bad_member_sig_and_wrong_ca_are_rejected() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, _own_nid) = fresh_membership(&ca, net, 10);

        // Wrong CA: cert signed by a CA we don't trust.
        let other_ca = ca_key(99);
        let member_pk = [50u8; 32];
        let member_sign_key = SigningKey::from_bytes(&[51u8; 32]);
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();
        let bad_ca_cert = make_cert(&other_ca, member_pk, member_sign_pub, net, 0, 1_000_000);
        let endpoints = vec!["192.0.2.10:5555".parse().unwrap()];
        let rec_wrong_ca = build_signed_record(
            bad_ca_cert,
            endpoints.clone(),
            1,
            &member_sign_key.to_bytes(),
        );
        assert!(!m.ingest_record(rec_wrong_ca, 500));
        assert!(m.resolve(&node_addr(&member_pk)).is_none());

        // Bad member-sig: cert is legitimately CA-signed, but the record is
        // signed with a key other than `cert.member_sign_pubkey`.
        let member_pk2 = [60u8; 32];
        let member_sign_key2 = SigningKey::from_bytes(&[61u8; 32]);
        let member_sign_pub2 = member_sign_key2.verifying_key().to_bytes();
        let cert2 = make_cert(&ca, member_pk2, member_sign_pub2, net, 0, 1_000_000);
        let wrong_key = SigningKey::from_bytes(&[77u8; 32]);
        let rec_bad_sig = build_signed_record(cert2, endpoints, 1, &wrong_key.to_bytes());
        assert!(!m.ingest_record(rec_bad_sig, 500));
        assert!(m.resolve(&node_addr(&member_pk2)).is_none());
    }

    // (e) on_gossip(Digest) returns a PullRequest for a node_id we lack or
    // have a lower seq for.
    #[test]
    fn digest_requests_missing_and_stale_nodes() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, own_nid) = fresh_membership(&ca, net, 10);

        let member_pk = [70u8; 32];
        let member_sign_key = SigningKey::from_bytes(&[71u8; 32]);
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();
        let cert = make_cert(&ca, member_pk, member_sign_pub, net, 0, 1_000_000);
        let known_nid = node_id(&member_pk);
        let endpoints = vec!["192.0.2.20:6666".parse().unwrap()];
        let rec = build_signed_record(cert, endpoints, 5, &member_sign_key.to_bytes());
        assert!(m.ingest_record(rec, 500));

        let unknown_nid = [0xabu8; 16];
        let digest = GossipMsg::Digest(vec![
            (unknown_nid, 1),              // we lack this entirely
            (known_nid, 9),                // we only have seq 5, digest claims 9 (stale)
            (own_nid, own_record(&m).seq), // we're already at least this fresh
        ]);
        let resp = m.on_gossip(digest, 500);
        assert_eq!(resp.len(), 1);
        match &resp[0] {
            GossipMsg::PullRequest(ids) => {
                assert!(ids.contains(&unknown_nid));
                assert!(ids.contains(&known_nid));
                assert!(!ids.contains(&own_nid));
            }
            other => panic!("expected PullRequest, got {other:?}"),
        }
    }

    #[test]
    fn a_stalled_journal_does_not_delay_eviction_and_shutdown_saves_the_latest_notices() {
        use std::sync::mpsc;
        use std::time::Duration;
        use yip_membership::revocation::{Delegation, Revocation, Revocations};
        let ca = ca_key(1);
        let net = [7; 16];
        let (mut m, _) = fresh_membership(&ca, net, 10);
        let key = ca_key(2);
        let mut grant = Delegation {
            network: net,
            delegate: key.verifying_key().to_bytes(),
            valid_from: 490,
            valid_until: 600,
            signature: [0; 64],
        };
        grant.signature = ca.sign(&grant.signing_bytes()).to_bytes();

        let timeout = Duration::from_secs(10);
        let (attempt, attempts) = mpsc::channel();
        let (release, stalled) = mpsc::channel();
        let mut first = true;
        m.revocations.writer = Some(
            revocations_journal::JournalWriter::spawn(Duration::from_secs(60), move |bytes| {
                attempt.send(bytes.to_vec()).unwrap();
                if std::mem::take(&mut first) {
                    stalled.recv_timeout(timeout).unwrap();
                    return Err(std::io::Error::other("stalled write"));
                }
                Ok(())
            })
            .unwrap(),
        );

        for id in [20, 30, 40] {
            let (peer, _) = fresh_membership(&ca, net, id);
            let record = own_record(&peer);
            let member = record.cert.member_pubkey;
            let signer = record.cert.member_sign_pubkey;
            assert!(m.ingest_record(record.clone(), 500));
            m.remember_admission(&record.cert);
            let notice = Revocation::issue(grant.clone(), &key, member, signer, 500, 500).unwrap();
            assert!(m.accept_revocations([notice], 500));
            if id == 20 {
                let started = attempts.recv_timeout(timeout).unwrap();
                assert_eq!(started, m.revocations.set.journal());
            }
            // PeerManager can tear down the session while the first save
            // is still blocked. A later notice must never block on its lock.
            assert_eq!(m.take_revoked_peers(), [member].into_iter().collect());
            m.forget_admission(&member);
            assert!(!m.verify_cert(&record.cert, &member, 500));
        }
        assert!(attempts.try_recv().is_err());
        release.send(()).unwrap();
        drop(m);
        let saved = attempts.recv_timeout(timeout).unwrap();
        assert!(attempts.try_recv().is_err());
        let journal =
            Revocations::restore(&saved, &[ca.verifying_key().to_bytes()], &net, 700).unwrap();
        for id in [20, 30, 40] {
            assert!(journal.denies(&[id; 32], &[0; 32], 500));
        }
    }

    #[test]
    fn delegated_revocations_reach_gossip_peers_and_survive_restart() {
        use yip_membership::revocation::{Delegation, Revocation};
        let ca = ca_key(1);
        let net = [7; 16];
        let (mut connected, _) = fresh_membership(&ca, net, 10);
        let (mut offline, _) = fresh_membership(&ca, net, 20);
        let (victim, _) = fresh_membership(&ca, net, 30);
        let (unrelated, _) = fresh_membership(&ca, net, 40);
        let retained = own_record(&unrelated);
        let record = own_record(&victim);
        let member = record.cert.member_pubkey;
        let signer = record.cert.member_sign_pubkey;
        let dir = std::env::temp_dir().join(format!("yipd-revoked-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cert");
        offline.load_revocations(&path).unwrap();
        for m in [&mut connected, &mut offline] {
            assert!(m.ingest_record(record.clone(), 500));
            assert!(m.ingest_record(retained.clone(), 500));
            assert!(m.verify_cert(&record.cert, &member, 500));
        }
        let alias = make_cert(&ca, [31; 32], signer, net, 0, 1000);
        connected.remember_admission(&alias);
        assert!(connected.member_or_admitted_cert_valid(&[31; 32], Some(1000), 499));
        let key = SigningKey::from_bytes(&[42; 32]);
        let mut grant = Delegation {
            network: net,
            delegate: key.verifying_key().to_bytes(),
            valid_from: 490,
            valid_until: 600,
            signature: [0; 64],
        };
        grant.signature = ca.sign(&grant.signing_bytes()).to_bytes();
        let notice = Revocation::issue(grant.clone(), &key, member, signer, 500, 500).unwrap();
        assert!(connected.accept_revocations([notice.clone()], 500));
        assert!(!connected.accept_revocations([notice], 501));
        assert!(!connected.member_or_admitted_cert_valid(&[31; 32], Some(1000), 501));
        assert_eq!(
            connected.take_revoked_peers(),
            [member, [31; 32]].into_iter().collect()
        );
        connected.forget_admission(&[31; 32]);
        assert!(!connected.admission_revoked(&[31; 32]));
        for ms in [0, 249, 250, 499, 500, 750] {
            let mut out = Vec::new();
            connected.push_revocations(ms, &mut out);
            if matches!(ms, 0 | 250 | 500) {
                assert_eq!(out.len(), 1);
                let mut bytes = vec![];
                out[0].encode(&mut bytes);
                assert!(GossipMsg::decode(&bytes[..bytes.len() - 1]).is_none());
                let decoded = GossipMsg::decode(&bytes).unwrap();
                assert_eq!(offline.on_gossip_at(decoded, 501, ms).1, ms == 0);
            } else {
                assert!(out.is_empty());
            }
        }
        assert_eq!(offline.take_revoked_peers(), [member].into_iter().collect());
        for m in [&mut connected, &mut offline] {
            assert!(m.record_for(&member).is_none());
            assert_eq!(m.record_for(&retained.cert.member_pubkey), Some(&retained));
            assert!(!m.ingest_record(record.clone(), 501));
            assert!(!m.verify_cert(&record.cert, &member, 501));
            let later = make_cert(&ca, member, signer, net, 501, 1000);
            assert!(m.verify_cert(&later, &member, 502));
        }
        // A peer isolated for all three pushes can fetch the missing entry.
        let (mut late, _) = fresh_membership(&ca, net, 50);
        let mut messages = vec![GossipMsg::Digest(Vec::new())];
        connected.push_revocations(5000, &mut messages);
        let round_trip = |msg: GossipMsg| {
            let mut bytes = Vec::new();
            msg.encode(&mut bytes);
            assert!(GossipMsg::decode(&bytes[..bytes.len() - 1]).is_none());
            let result = GossipMsg::decode(&bytes).unwrap();
            assert_eq!(result, msg);
            result
        };
        assert_eq!(messages.len(), 2);
        let digest = round_trip(messages.pop().unwrap());
        // A skewed peer can still fetch and accept the notice up to the
        // same exclusive deadline used by delegation verification.
        let expiry = 600 + yip_membership::revocation::CLOCK_SKEW_SECS;
        assert!(late.on_gossip(digest.clone(), expiry).is_empty());
        let pull = round_trip(late.on_gossip(digest.clone(), expiry - 1).remove(0));
        assert!(connected.on_gossip(pull.clone(), expiry).is_empty());
        let notice = connected.on_gossip(pull, expiry - 1).remove(0);
        assert!(late.on_gossip_at(notice, expiry - 1, 5000).1);
        assert!(!late.verify_cert(&record.cert, &member, expiry - 1));
        assert!(late.on_gossip(digest, expiry - 1).is_empty());
        let newer = GossipMsg::RevocationDigest {
            member,
            signing: signer,
            cutoff: 501,
            valid_until: 600,
        };
        assert_eq!(
            late.on_gossip(newer, expiry - 1),
            vec![GossipMsg::RevocationPull {
                member,
                signing: signer
            }]
        );
        // Shutdown flushes the latest accepted snapshot before a restart.
        drop(offline);
        let (mut restarted, _) = fresh_membership(&ca, net, 20);
        restarted.load_revocations(&path).unwrap();
        assert!(!restarted.verify_cert(&record.cert, &member, 700));
        let invalid = dir.join("invalid");
        std::fs::write(&invalid, []).unwrap();
        assert!(restarted.load_revocations(&invalid.join("cert")).is_err());
        std::fs::remove_dir_all(dir).unwrap();

        // More than one digest page. Clear the initial pushes, then
        // check that the last entry gets advertised before wrapping.
        let extra = (70..78).map(|id| {
            Revocation::issue(grant.clone(), &key, [id; 32], [id; 32], 500, 500).unwrap()
        });
        assert!(connected.accept_revocations(extra, 510));
        for ms in [6000, 6250, 6500] {
            let mut pushes = Vec::new();
            connected.push_revocations(ms, &mut pushes);
            assert_eq!(pushes.len(), 8);
        }
        for (ms, expected) in [(7000, 8), (8000, 1), (9000, 8)] {
            let mut page = vec![GossipMsg::Digest(Vec::new())];
            connected.push_revocations(ms, &mut page);
            assert_eq!(page.len(), 1 + expected);
        }
    }

    // (f) verify_cert accepts own cert, rejects wrong-CA.
    #[test]
    fn verify_cert_accepts_own_rejects_wrong_ca() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let own_member_pk = [10u8; 32];
        let own_sign_key = SigningKey::from_bytes(&[11u8; 32]);
        let own_sign_pub = own_sign_key.verifying_key().to_bytes();
        let own_cert = make_cert(&ca, own_member_pk, own_sign_pub, net, 0, 1_000_000);

        let (m, _own_nid) = {
            let ca_pub = ca.verifying_key().to_bytes();
            let m = Membership::new(
                vec![ca_pub],
                net,
                own_cert.clone(),
                own_sign_key.to_bytes(),
                empty_roots(),
                vec!["10.0.0.1:51820".parse().unwrap()],
            );
            (m, ())
        };

        assert!(m.verify_cert(&own_cert, &own_member_pk, 500));

        let other_ca = ca_key(88);
        let other_cert = make_cert(&other_ca, own_member_pk, own_sign_pub, net, 0, 1_000_000);
        assert!(!m.verify_cert(&other_cert, &own_member_pk, 500));
    }

    // (g) anti-entropy convergence: two Memberships exchanging
    // tick_digest -> on_gossip rounds converge to the same directory.
    #[test]
    fn anti_entropy_converges() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut a, a_nid) = fresh_membership(&ca, net, 100);
        let (mut b, b_nid) = fresh_membership(&ca, net, 110);
        assert_ne!(a_nid, b_nid);

        let mut now_ms = 1_000u64;
        let secs = 500u64;

        // Round 1: both emit a digest of what they know (just themselves).
        // Each directory holds only its own record (well under
        // MAX_GOSSIP_DIGEST_ENTRIES), so `tick_digest` fires exactly one
        // `Digest`.
        let da = {
            let mut da = a.tick_digest(now_ms, false);
            assert_eq!(da.len(), 1, "first digest always fires, as one chunk");
            da.remove(0)
        };
        now_ms += GOSSIP_INTERVAL_MS;
        let db = {
            let mut db = b.tick_digest(now_ms, false);
            assert_eq!(db.len(), 1, "first digest always fires, as one chunk");
            db.remove(0)
        };

        // Each peer reacts to the other's digest with a PullRequest for
        // what it's missing.
        let pull_from_b_to_a = b.on_gossip(da, secs);
        let pull_from_a_to_b = a.on_gossip(db, secs);
        assert_eq!(pull_from_b_to_a.len(), 1);
        assert_eq!(pull_from_a_to_b.len(), 1);

        // Each peer answers the other's PullRequest with Records.
        let records_from_a = a.on_gossip(pull_from_b_to_a[0].clone(), secs);
        let records_from_b = b.on_gossip(pull_from_a_to_b[0].clone(), secs);
        assert_eq!(records_from_a.len(), 1);
        assert_eq!(records_from_b.len(), 1);

        // Each peer ingests the other's Records.
        let empty_1 = b.on_gossip(records_from_a[0].clone(), secs);
        let empty_2 = a.on_gossip(records_from_b[0].clone(), secs);
        assert!(empty_1.is_empty());
        assert!(empty_2.is_empty());

        // Converged: both directories now hold exactly {a_nid, b_nid} with
        // identical records.
        assert_eq!(a.directory.len(), 2);
        assert_eq!(b.directory.len(), 2);
        assert_eq!(a.directory, b.directory);
        assert!(a.directory.contains_key(&a_nid));
        assert!(a.directory.contains_key(&b_nid));
    }

    // (h) regression: once wall-clock time passes the OWN cert's
    // `not_after + CLOCK_SKEW_SECS`, `own_cert_bytes()` must still return
    // the (expired) own cert rather than panicking, and the own record
    // must survive `sweep_expired` (driven here via `ingest_record`)
    // rather than being evicted like any other expired record.
    //
    // Pre-fix, `own_cert_bytes` read from `directory.get(&own_node_id)`
    // with `.expect("own record is always present...")`, and
    // `sweep_expired` evicted ANY expired entry with no own-record
    // special-case — so this test panics on the pre-fix code and passes
    // after the fix.
    #[test]
    fn own_cert_bytes_survives_own_cert_expiry() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let own_member_pk = [90u8; 32];
        let own_sign_key = SigningKey::from_bytes(&[91u8; 32]);
        let own_sign_pub = own_sign_key.verifying_key().to_bytes();
        // Narrow validity window: own cert expires (wall-clock) at 200.
        let own_cert = make_cert(&ca, own_member_pk, own_sign_pub, net, 0, 200);
        let own_nid = node_id(&own_member_pk);
        let ca_pub = ca.verifying_key().to_bytes();
        let mut m = Membership::new(
            vec![ca_pub],
            net,
            own_cert.clone(),
            own_sign_key.to_bytes(),
            empty_roots(),
            vec!["10.0.0.2:51820".parse().unwrap()],
        );

        // Sanity: own record present right after construction.
        assert!(m.directory.contains_key(&own_nid));
        assert!(m.resolve(&node_addr(&own_member_pk)).is_some());

        // Drive an ingest_record call (as `on_gossip`/the handshake path
        // would) with `now` well past not_after(200) + CLOCK_SKEW_SECS(300)
        // = 500 — this is exactly the condition that trips `sweep_expired`.
        let other_member_pk = [95u8; 32];
        let other_sign_key = SigningKey::from_bytes(&[96u8; 32]);
        let other_sign_pub = other_sign_key.verifying_key().to_bytes();
        let other_cert = make_cert(&ca, other_member_pk, other_sign_pub, net, 0, 1_000_000);
        let other_rec = build_signed_record(
            other_cert,
            vec!["192.0.2.50:7777".parse().unwrap()],
            1,
            &other_sign_key.to_bytes(),
        );
        let now_past_own_expiry = 900u64;
        let _ = m.ingest_record(other_rec, now_past_own_expiry);

        // Own record must survive the sweep (not evicted like an ordinary
        // expired entry would be).
        assert!(
            m.directory.contains_key(&own_nid),
            "own record must survive sweep_expired even after its own cert expires"
        );
        assert!(m.resolve(&node_addr(&own_member_pk)).is_some());

        // own_cert_bytes() must not panic and must still return the
        // correct (now-expired) own cert, unconditionally of directory
        // state.
        let mut expected = Vec::new();
        own_cert.encode(&mut expected);
        assert_eq!(m.own_cert_bytes(), expected);
    }

    // ── #41(b): `member_cert_valid` ─────────────────────────────────────────

    /// Build a `Membership` with: a live directory record (`live_pubkey`), a
    /// root (`root_pubkey`, in the `RootSet`, no directory dependency), and
    /// an expired-cert member (`expired_pubkey`) — inserted while its cert
    /// was still valid (window `[100, 200)`, at `ingest` time `now=150`) so
    /// `ingest_record` accepts it, but never re-swept, so it is still present
    /// in the directory (holding its now-expired cert) at the returned `now`.
    /// Returns `(membership, live_pubkey, root_pubkey, expired_pubkey, now)`.
    fn membership_with_live_root_and_expired() -> (Membership, [u8; 32], [u8; 32], [u8; 32], u64) {
        let ca = ca_key(1);
        let net = [7u8; 16];

        let root_pubkey = [200u8; 32];
        let roots = RootSet {
            pq_keys: Default::default(),
            roots: vec![(root_pubkey, "10.0.0.99:51820".parse().unwrap())],
            version: 0,
            ca_sig: [0u8; 64],
        };

        let own_member_pk = [10u8; 32];
        let own_sign_key = SigningKey::from_bytes(&[11u8; 32]);
        let own_sign_pub = own_sign_key.verifying_key().to_bytes();
        let own_cert = make_cert(&ca, own_member_pk, own_sign_pub, net, 0, 1_000_000);
        let ca_pub = ca.verifying_key().to_bytes();
        let mut m = Membership::new(
            vec![ca_pub],
            net,
            own_cert,
            own_sign_key.to_bytes(),
            roots,
            vec!["10.0.0.1:51820".parse().unwrap()],
        );

        // A live member: valid essentially forever.
        let live_pubkey = [20u8; 32];
        let live_sign_key = SigningKey::from_bytes(&[21u8; 32]);
        let live_sign_pub = live_sign_key.verifying_key().to_bytes();
        let live_cert = make_cert(&ca, live_pubkey, live_sign_pub, net, 0, 1_000_000);
        let live_rec = build_signed_record(
            live_cert,
            vec!["192.0.2.1:1111".parse().unwrap()],
            1,
            &live_sign_key.to_bytes(),
        );
        assert!(m.ingest_record(live_rec, 500));

        // An expired member: window [100, 200) — insert while valid (now=150).
        let expired_pubkey = [30u8; 32];
        let expired_sign_key = SigningKey::from_bytes(&[31u8; 32]);
        let expired_sign_pub = expired_sign_key.verifying_key().to_bytes();
        let expired_cert = make_cert(&ca, expired_pubkey, expired_sign_pub, net, 100, 200);
        let expired_rec = build_signed_record(
            expired_cert,
            vec!["192.0.2.2:2222".parse().unwrap()],
            1,
            &expired_sign_key.to_bytes(),
        );
        assert!(m.ingest_record(expired_rec, 150));

        // now: well past expired_cert's not_after(200) + CLOCK_SKEW_SECS(300)
        // = 500, but well within live_cert's window (not_after 1_000_000).
        let now = 900u64;
        (m, live_pubkey, root_pubkey, expired_pubkey, now)
    }

    #[test]
    fn member_cert_valid_tracks_directory_and_roots() {
        let (m, live_pubkey, root_pubkey, expired_pubkey, now) =
            membership_with_live_root_and_expired();
        assert!(
            m.member_cert_valid(&live_pubkey, now),
            "a live directory record is valid"
        );
        assert!(
            m.member_cert_valid(&root_pubkey, now),
            "a root is always admissible (exempt)"
        );
        assert!(
            !m.member_cert_valid(&expired_pubkey, now),
            "an expired/absent member is invalid"
        );
        let never_seen = [0xAAu8; 32];
        assert!(
            !m.member_cert_valid(&never_seen, now),
            "an unknown non-root member is invalid"
        );
    }

    #[test]
    fn member_or_admitted_cert_valid_fallback_while_gossip_in_flight() {
        let (m, _live_pubkey, root_pubkey, _expired_pubkey, now) =
            membership_with_live_root_and_expired();
        let fresh_peer = [0x55u8; 32];
        // Absent from directory and roots, but has valid admitted_not_after (e.g. 1000 > now 900)
        assert!(m.member_or_admitted_cert_valid(&fresh_peer, Some(1000), now));
        // Absent from directory, and admitted_not_after expired (e.g. 500 + 300 < now 900)
        assert!(!m.member_or_admitted_cert_valid(&fresh_peer, Some(500), now));
        // Absent from directory, and no admitted_not_after
        assert!(!m.member_or_admitted_cert_valid(&fresh_peer, None, now));
        // Root is always valid regardless of admitted_not_after
        assert!(m.member_or_admitted_cert_valid(&root_pubkey, None, now));
        assert!(m.member_or_admitted_cert_valid(&root_pubkey, Some(1), now));
    }

    // (i) Fix-pass (Task 6): a `PullRequest` naming more `node_id`s than fit
    // in one `MAX_GOSSIP_RECORDS_LEN` message must not produce one
    // unboundedly large `Records` reply — an amplification/CPU concern even
    // once the caller (`PeerManager::on_gossip`) restricts *who* may ask.
    // `on_gossip` must instead split the reply across multiple `Records`
    // messages, each respecting the cap, while still eventually delivering
    // every record the requester lacked.
    /// A `Records` batch fills to exactly `max_len` encoded bytes; one byte
    /// less and the second record starts a new batch (#533: the QUIC budget
    /// is filled, not undershot).
    #[test]
    fn split_records_fills_a_batch_to_exactly_max_len() {
        let ca = ca_key(1);
        let sign = SigningKey::from_bytes(&[199u8; 32]);
        let recs: Vec<Record> = (0..3u8)
            .map(|i| {
                let cert = make_cert(
                    &ca,
                    [100 + i; 32],
                    sign.verifying_key().to_bytes(),
                    [7u8; 16],
                    0,
                    1_000_000,
                );
                let ep = format!("192.0.2.1:{}", 10_000 + u16::from(i));
                build_signed_record(cert, vec![ep.parse().unwrap()], 1, &sign.to_bytes())
            })
            .collect();
        let encoded_len = |msg: &GossipMsg| {
            let mut b = Vec::new();
            msg.encode(&mut b);
            b.len()
        };
        let two = encoded_len(&GossipMsg::Records(recs[..2].to_vec()));
        let batches = |max_len| -> Vec<usize> {
            split_records(recs.iter().cloned(), max_len, MAX_GOSSIP_REPLIES)
                .iter()
                .map(|msg| {
                    assert!(encoded_len(msg) <= max_len);
                    match msg {
                        GossipMsg::Records(r) => r.len(),
                        other => panic!("expected Records, got {other:?}"),
                    }
                })
                .collect()
        };
        assert_eq!(batches(two), vec![2, 1]);
        assert_eq!(batches(two + 1), vec![2, 1]);
        assert_eq!(batches(two - 1), vec![1, 1, 1]);
    }

    #[test]
    fn pull_request_reply_is_capped_and_split() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, _own_nid) = fresh_membership(&ca, net, 10);

        let member_sign_key = SigningKey::from_bytes(&[199u8; 32]);
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();

        let total = 69;
        let mut ids = Vec::with_capacity(total);
        for i in 0..total {
            let mut member_pk = [0u8; 32];
            member_pk[0..2].copy_from_slice(&(100 + i as u16).to_be_bytes());
            let cert = make_cert(&ca, member_pk, member_sign_pub, net, 0, 1_000_000);
            let endpoints = vec![format!("192.0.2.1:{}", 10_000 + i).parse().unwrap()];
            let rec = build_signed_record(cert, endpoints, 1, &member_sign_key.to_bytes());
            ids.push(rec.node_id);
            assert!(m.ingest_record(rec, 500));
        }

        let resp = m.on_gossip(GossipMsg::PullRequest(ids.clone()), 500);
        assert!(
            resp.len() > 1,
            "a request larger than one batch must split across multiple Records messages"
        );

        let mut got_ids = std::collections::HashSet::new();
        for msg in &resp {
            let mut encoded = Vec::new();
            msg.encode(&mut encoded);
            assert!(
                encoded.len() <= MAX_GOSSIP_RECORDS_LEN,
                "each Records message must respect the size cap"
            );
            match msg {
                GossipMsg::Records(recs) => {
                    assert!(recs.len() > 1, "small records share a message");
                    for r in recs {
                        got_ids.insert(r.node_id);
                    }
                }
                other => panic!("expected Records, got {other:?}"),
            }
        }
        assert_eq!(
            got_ids.len(),
            total,
            "every requested record must still be delivered, just split across replies"
        );
        for nid in &ids {
            assert!(got_ids.contains(nid), "missing requested record {nid:?}");
        }
    }

    /// #327: a record whose cert carries a post-quantum key is about 1.5 KB.
    /// Several in one reply would exceed the largest datagram a driver carries,
    /// so the reply would be lost on every retry.
    #[test]
    fn pull_request_reply_with_post_quantum_certs_fits_a_datagram() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, _) = fresh_membership(&ca, net, 10);
        let sign_key = SigningKey::from_bytes(&[199u8; 32]);
        let sign_pub = sign_key.verifying_key().to_bytes();

        let mut ids = Vec::new();
        for i in 0..4u8 {
            let mut cert = make_cert(&ca, [100 + i; 32], sign_pub, net, 0, 1_000_000);
            cert.tags
                .push((yip_membership::TAG_PQ_ENCAPS_KEY, vec![i; 1_184]));
            cert.ca_sig = ca.sign(&cert_signing_body(&cert)).to_bytes();
            let endpoints = vec!["192.0.2.1:10000".parse().unwrap()];
            let rec = build_signed_record(cert, endpoints, 1, &sign_key.to_bytes());
            ids.push(rec.node_id);
            assert!(m.ingest_record(rec, 500));
        }

        let mut got = Vec::new();
        for msg in m.on_gossip(GossipMsg::PullRequest(ids.clone()), 500) {
            let mut encoded = Vec::new();
            msg.encode(&mut encoded);
            // Room for the control frame, obfuscation envelope and padding.
            assert!(
                encoded.len() + 128 <= yip_io::MAX_WIRE_DATAGRAM,
                "reply of {} bytes cannot be sent",
                encoded.len()
            );
            let GossipMsg::Records(recs) = msg else {
                panic!("expected Records, got {msg:?}");
            };
            got.extend(recs.into_iter().map(|r| r.node_id));
        }
        assert_eq!(got, ids, "every record is delivered once, in order");
    }

    // ── #37 Task 4: `sign_registration` / `verify_record` ───────────────

    /// Build a fresh `Membership` whose `roots` (the `RootSet` consulted by
    /// `verify_record`, mirroring `bin/yip-rendezvous`'s own
    /// `roots.roots.iter().map(|(pk, _)| *pk)` convention) contains the
    /// trusted CA's own pubkey as a root entry — so a record minted under
    /// that CA verifies against `m.verify_record`.
    fn test_membership() -> Membership {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let ca_pub = ca.verifying_key().to_bytes();
        let roots = RootSet {
            pq_keys: Default::default(),
            roots: vec![(ca_pub, "10.0.0.99:51820".parse().unwrap())],
            version: 0,
            ca_sig: [0u8; 64],
        };

        let own_member_pk = [10u8; 32];
        let own_sign_key = SigningKey::from_bytes(&[11u8; 32]);
        let own_sign_pub = own_sign_key.verifying_key().to_bytes();
        let own_cert = make_cert(&ca, own_member_pk, own_sign_pub, net, 0, 1_000_000);
        Membership::new(
            vec![ca_pub],
            net,
            own_cert,
            own_sign_key.to_bytes(),
            roots,
            vec!["10.0.0.1:51820".parse().unwrap()],
        )
    }

    fn now_secs() -> u64 {
        500
    }

    /// Build a `Record` signed under a CA UNRELATED to `test_membership`'s
    /// trusted root — must be rejected by `verify_record`.
    fn record_signed_by_unrelated_ca() -> Record {
        let unrelated_ca = ca_key(200);
        let net = [7u8; 16];
        let member_pk = [123u8; 32];
        let member_sign_key = SigningKey::from_bytes(&[124u8; 32]);
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();
        let cert = make_cert(&unrelated_ca, member_pk, member_sign_pub, net, 0, 1_000_000);
        let endpoints = vec!["192.0.2.77:7777".parse().unwrap()];
        build_signed_record(cert, endpoints, 1, &member_sign_key.to_bytes())
    }

    #[test]
    fn sign_registration_is_verifiable_against_own_roots() {
        let m = test_membership();
        let rec = m.sign_registration(5);
        assert_eq!(rec.node_id, m.own_node_id());
        assert!(m.verify_record(&rec, now_secs()));
    }

    #[test]
    fn verify_record_rejects_foreign_ca() {
        let m = test_membership();
        let foreign = record_signed_by_unrelated_ca();
        assert!(!m.verify_record(&foreign, now_secs()));
    }

    #[test]
    fn verify_record_uses_ca_pubkeys_anchor() {
        let ca = ca_key(1);
        let ca_pub = ca.verifying_key().to_bytes();
        let other_root = [99u8; 32];
        let roots = RootSet {
            pq_keys: Default::default(),
            roots: vec![(other_root, "198.51.100.1:9000".parse().unwrap())],
            version: 0,
            ca_sig: [0u8; 64],
        };
        let net = [7u8; 16];
        let own_member_pk = [10u8; 32];
        let own_sign_key = SigningKey::from_bytes(&[11u8; 32]);
        let own_sign_pub = own_sign_key.verifying_key().to_bytes();
        let own_cert = make_cert(&ca, own_member_pk, own_sign_pub, net, 0, 1_000_000);
        let m = Membership::new(
            vec![ca_pub],
            net,
            own_cert,
            own_sign_key.to_bytes(),
            roots,
            vec!["10.0.0.1:51820".parse().unwrap()],
        );
        let rec = m.sign_registration(1);
        assert!(m.verify_record(&rec, now_secs()));
    }

    // (j) #44 fix: a directory holding more than `MAX_GOSSIP_DIGEST_ENTRIES`
    // records must not produce one unboundedly large `Digest` (which, once
    // obfuscated, panics `yip_obf::obfuscate`'s `u16` length cast, and which
    // in any case can't converge because it exceeds the MTU). `tick_digest`
    // must instead split into multiple capped `Digest` messages whose union
    // still covers every directory node_id exactly once.
    #[test]
    fn tick_digest_chunks_large_directory() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, own_nid) = fresh_membership(&ca, net, 10);

        let member_sign_key = SigningKey::from_bytes(&[201u8; 32]);
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();

        // Own record is already in the directory; mint enough additional
        // records to push the total strictly past the per-chunk cap.
        let extra = MAX_GOSSIP_DIGEST_ENTRIES * 2 + 5;
        let mut expected_ids = std::collections::HashSet::new();
        expected_ids.insert(own_nid);
        for i in 0..extra {
            let mut member_pk = [0u8; 32];
            let idx = u16::try_from(i).expect("test count fits u16");
            member_pk[0..2].copy_from_slice(&(100 + idx).to_be_bytes());
            let cert = make_cert(&ca, member_pk, member_sign_pub, net, 0, 1_000_000);
            let endpoints = vec![format!("192.0.2.1:{}", 10_000 + i).parse().unwrap()];
            let rec = build_signed_record(cert, endpoints, 1, &member_sign_key.to_bytes());
            expected_ids.insert(rec.node_id);
            assert!(m.ingest_record(rec, 500));
        }

        // Past the debounce, so the digest fires.
        let digests = m.tick_digest(1_000, false);
        assert!(
            digests.len() > 1,
            "a directory larger than one chunk must split across multiple Digest messages"
        );

        let mut got_ids = std::collections::HashSet::new();
        for msg in &digests {
            match msg {
                GossipMsg::Digest(entries) => {
                    assert!(
                        entries.len() <= MAX_GOSSIP_DIGEST_ENTRIES,
                        "each Digest message must respect the per-chunk cap"
                    );
                    for (nid, _seq) in entries {
                        got_ids.insert(*nid);
                    }
                }
                other => panic!("expected Digest, got {other:?}"),
            }
        }
        assert_eq!(
            got_ids, expected_ids,
            "the union of all Digest chunks must cover every directory node_id exactly once"
        );
    }

    // (k) a directory under the cap still yields exactly ONE digest, and an
    // empty/too-soon debounce yields an empty Vec (not a lone empty Digest).
    #[test]
    fn tick_digest_single_chunk_under_cap_and_debounced_empty() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, _own_nid) = fresh_membership(&ca, net, 10);

        // Own record only: well under the cap.
        let digests = m.tick_digest(1_000, false);
        assert_eq!(
            digests.len(),
            1,
            "a directory under the cap yields exactly one Digest"
        );
        match &digests[0] {
            GossipMsg::Digest(entries) => assert_eq!(entries.len(), 1),
            other => panic!("expected Digest, got {other:?}"),
        }

        // Immediately again (before GOSSIP_INTERVAL_MS elapses): debounced,
        // so no digest at all (empty Vec, not a Vec containing an empty
        // Digest).
        let debounced = m.tick_digest(1_001, false);
        assert!(
            debounced.is_empty(),
            "a too-soon re-tick must yield an empty Vec"
        );
    }

    // ── Device naming & rate-limited rename (#383) ────────────────────────

    fn make_cert_with_tags(
        ca: &SigningKey,
        member_pubkey: [u8; 32],
        member_sign_pub: [u8; 32],
        net: [u8; 16],
        nb: u64,
        na: u64,
        configure: impl FnOnce(&mut Cert),
    ) -> Cert {
        let mut c = Cert {
            version: 1,
            member_pubkey,
            member_sign_pubkey: member_sign_pub,
            network_id: net,
            not_before: nb,
            not_after: na,
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        configure(&mut c);
        c.ca_sig = ca.sign(&cert_signing_body(&c)).to_bytes();
        c
    }

    #[test]
    fn rename_bumps_seq_resigns_v2_and_enforces_cooldown() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, own_nid) = fresh_membership(&ca, net, 10);
        assert_eq!(m.own_device_name(), None);

        // Invalid and reserved names are rejected without consuming cooldown.
        assert_eq!(
            m.rename("bad_name", 1_000),
            Err(RenameError::InvalidName(NameError::InvalidChar))
        );
        assert_eq!(
            m.rename("wpad", 1_000),
            Err(RenameError::InvalidName(NameError::ReservedLabel))
        );

        // First rename succeeds: bumps seq, v2 record with REC_TAG_DEVICE_NAME.
        let initial_seq = m.directory.get(&own_nid).unwrap().seq;
        let (name, msg) = m.rename("Laptop", 1_000).expect("first rename succeeds");
        assert_eq!(name, "laptop");
        assert_eq!(m.own_device_name(), Some("laptop"));

        let GossipMsg::Records(recs) = msg else {
            panic!("expected GossipMsg::Records");
        };
        assert_eq!(recs.len(), 1);
        let rec = &recs[0];
        assert!(rec.seq > initial_seq);
        assert_eq!(rec.device_name(), Some("laptop"));
        assert!(!rec.tags.is_empty(), "unpinned renamed record must be v2");
        assert!(m.verify_record(rec, 500));

        // name_claims() reflects the updated GossipHint.
        let claims = m.name_claims();
        let own_claim = claims.iter().find(|c| c.node_id == own_nid).unwrap();
        assert_eq!(own_claim.base_name, "laptop");
        assert_eq!(own_claim.source, NameSource::GossipHint);
        assert!(!own_claim.is_ca_pinned);

        // Second rename within 10s is rate-limited.
        assert_eq!(
            m.rename("desktop", 5_000),
            Err(RenameError::RateLimited {
                retry_after_ms: 6_000
            })
        );
        assert_eq!(m.own_device_name(), Some("laptop"));

        // After 10s cooldown, rename succeeds and bumps seq again.
        let (name2, msg2) = m
            .rename("desktop", 1_000 + RENAME_COOLDOWN_MS)
            .expect("rename after cooldown succeeds");
        assert_eq!(name2, "desktop");
        assert_eq!(m.own_device_name(), Some("desktop"));
        let GossipMsg::Records(recs2) = msg2 else {
            panic!("expected GossipMsg::Records");
        };
        assert!(recs2[0].seq > rec.seq);
        assert_eq!(recs2[0].device_name(), Some("desktop"));
        assert!(m.verify_record(&recs2[0], 500));
    }

    #[test]
    fn ca_pinned_own_record_stays_v1_and_refuses_rename() {
        let ca = ca_key(1);
        let ca_pub = ca.verifying_key().to_bytes();
        let net = [7u8; 16];
        let own_pk = [10u8; 32];
        let own_sign_key = SigningKey::from_bytes(&[11u8; 32]);
        let own_sign_pub = own_sign_key.verifying_key().to_bytes();

        let pinned_cert =
            make_cert_with_tags(&ca, own_pk, own_sign_pub, net, 100, 1_000_000, |c| {
                c.set_device_name("gateway").unwrap();
            });

        let mut m = Membership::with_device_name(
            vec![ca_pub],
            net,
            pinned_cert,
            own_sign_key.to_bytes(),
            empty_roots(),
            vec!["10.0.0.1:51820".parse().unwrap()],
            Some("gateway".to_owned()),
        );

        assert_eq!(m.own_device_name(), Some("gateway"));
        let own_rec = m.record_for(&own_pk).expect("own record present");
        assert!(
            own_rec.tags.is_empty(),
            "CA-pinned own record must omit REC_TAG_DEVICE_NAME and stay compact v1"
        );
        assert_eq!(own_rec.effective_device_name(), Some(("gateway", true)));

        // Registration record also stays compact v1.
        let reg = m.sign_registration(1);
        assert!(reg.tags.is_empty());

        // Local rename is refused.
        assert_eq!(
            m.rename("other", 100_000),
            Err(RenameError::CaPinned("gateway".to_owned()))
        );
    }

    /// What goes to a rendezvous server never names the device, from either
    /// signer, before or after a rename; the gossiped record does.
    #[test]
    fn no_registration_carries_the_device_name() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let pk = [10u8; 32];
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let cert = make_cert(&ca, pk, sk.verifying_key().to_bytes(), net, 100, 1_000_000);
        let mut m = Membership::with_device_name(
            vec![ca.verifying_key().to_bytes()],
            net,
            cert,
            sk.to_bytes(),
            empty_roots(),
            vec!["10.0.0.1:51820".parse().unwrap()],
            Some("alices-laptop".to_owned()),
        );
        let signer = m.registration_signer();
        let holds = |rec: &Record, name: &str| {
            let mut bytes = Vec::new();
            rec.encode(&mut bytes);
            bytes.windows(name.len()).any(|w| w == name.as_bytes())
        };
        for name in ["alices-laptop", "bobs-desktop"] {
            if m.own_device_name() != Some(name) {
                m.rename(name, 1_000).unwrap();
            }
            assert!(holds(m.record_for(&pk).unwrap(), name), "gossiped");
            for rec in [m.sign_registration(9), signer.sign(9)] {
                assert!(rec.tags.is_empty());
                assert!(!holds(&rec, name), "{name} sent to the server");
                assert!(m.verify_record(&rec, 500));
            }
        }
    }

    /// What a node registers, and what a relay answers a lookup of it with,
    /// fit in the datagrams nodes read. Too many endpoints go, the last first.
    #[test]
    fn a_registration_fits_in_a_datagram() {
        use yip_rendezvous::{encode, Message, REG_TRANSPORT_UDP};
        let ca = ca_key(1);
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let eps: Vec<SocketAddr> = (1..=8)
            .map(|i| format!("[2001:db8::{i}]:51820").parse().unwrap())
            .collect();
        // ML-KEM-512, -768 and -1024.
        for (key, kept) in [(800, 8..=8), (1184, 8..=8), (1568, 1..=7)] {
            let mut cert = make_cert(
                &ca,
                [10u8; 32],
                sk.verifying_key().to_bytes(),
                [7u8; 16],
                100,
                1_000_000,
            );
            cert.tags = vec![(yip_membership::cert::TAG_PQ_ENCAPS_KEY, vec![7; key])];
            cert.ca_sig = ca
                .sign(&yip_membership::cert::cert_signing_body(&cert))
                .to_bytes();
            let m = Membership::new(
                vec![ca.verifying_key().to_bytes()],
                [7u8; 16],
                cert,
                sk.to_bytes(),
                empty_roots(),
                eps.clone(),
            );
            let nonce = [3u8; 16];
            let by_node = m.sign_registration_v2(9, &[1; 32], REG_TRANSPORT_UDP, &nonce);
            let by_thread = m
                .registration_signer()
                .sign_v2(9, &[1; 32], REG_TRANSPORT_UDP, &nonce);
            for (record, reg_sig) in [by_node, by_thread] {
                let n = record.endpoints.len();
                assert!(kept.contains(&n), "{key}: {n}");
                assert_eq!(record.endpoints, eps[..n], "the first ones");
                assert!(m.verify_record(&record, 500));
                let answer = Message::PeerInfo {
                    node: record.node_id,
                    reflexive: eps[0],
                    record: Some(record.clone()),
                };
                let register = Message::RegisterSignedV2 {
                    record: Box::new(record),
                    relay_id: [1; 32],
                    transport: REG_TRANSPORT_UDP,
                    nonce,
                    reg_sig,
                };
                // A relay pads its answers by up to 64 bytes; a node does not
                // pad a registration this long.
                for (msg, pad) in [(answer, 64), (register, 0)] {
                    let mut plain = Vec::new();
                    encode(&msg, &mut plain);
                    let sent =
                        yip_obf::obfuscate(&[1; 16], yip_obf::RDV_TYPE, &plain, pad).unwrap();
                    assert!(sent.len() <= yip_io::MAX_WIRE_DATAGRAM, "{}", sent.len());
                }
            }
        }
    }

    /// A member's registration is a validly signed record, newer than its
    /// gossiped one, that anyone can fetch from the server: gossiped by
    /// somebody else, it does not take the member's name away.
    #[test]
    fn a_replayed_registration_does_not_take_the_name_away() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, _) = fresh_membership(&ca, net, 10);
        let pk = [30u8; 32];
        let sk = SigningKey::from_bytes(&[31u8; 32]);
        let cert = make_cert(&ca, pk, sk.verifying_key().to_bytes(), net, 450, 1_000_000);
        let rec = |seq, name| {
            build_signed_record_with_name(cert.clone(), vec![], seq, name, &sk.to_bytes())
        };
        let name = |m: &Membership| {
            let claims = m.name_claims();
            let c = claims.iter().find(|c| c.node_id == node_id(&pk)).unwrap();
            (c.base_name.clone(), c.source)
        };
        assert!(m.ingest_record(rec(1, Some("db")), 600));
        assert_eq!(name(&m), ("db".to_owned(), NameSource::GossipHint));

        let before = m.name_generation();
        assert!(m.ingest_record(rec(1_000, None), 600), "taken as newer");
        assert_eq!(name(&m), ("db".to_owned(), NameSource::GossipHint));
        assert_eq!(m.name_generation(), before, "no name changed");
        // An older named record does not come back either.
        let _ = m.ingest_record(rec(5, Some("old")), 600);
        assert_eq!(name(&m).0, "db");

        // The member itself renames, or withdraws the name.
        assert!(m.ingest_record(rec(1_001, Some("db-new")), 600));
        assert_eq!(name(&m).0, "db-new");
        assert_ne!(m.name_generation(), before);
        let fallback = fallback_device_name(&node_id(&pk));
        assert!(m.ingest_record(rec(1_002, Some(&fallback)), 600));
        assert_eq!(name(&m).0, fallback);

        // An evicted member's name goes with it.
        let before = m.name_generation();
        assert!(m.sweep(2_000_000));
        assert!(m.name_hints.is_empty());
        assert_ne!(m.name_generation(), before);
    }

    #[test]
    fn another_nodes_fallback_name_is_not_ours_to_take() {
        let (mut m, own_nid) = fresh_membership(&ca_key(1), [7u8; 16], 10);
        assert_eq!(
            m.rename("node-00000000", 1_000),
            Err(RenameError::InvalidName(NameError::ForeignNodeName))
        );
        let own = fallback_device_name(&own_nid);
        assert_eq!(m.rename(&own, 1_000).unwrap().0, own);
    }

    #[test]
    fn name_claims_covers_ca_pinned_gossip_hint_and_fallback_with_first_issued() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        // Own node: unnamed -> Fallback.
        let (mut m, own_nid) = fresh_membership(&ca, net, 10);

        // Peer A: CA-pinned with TAG_FIRST_ISSUED and TAG_NODE_IPV4.
        let pk_a = [20u8; 32];
        let sk_a = SigningKey::from_bytes(&[21u8; 32]);
        let cert_a = make_cert_with_tags(
            &ca,
            pk_a,
            sk_a.verifying_key().to_bytes(),
            net,
            500,
            1_000_000,
            |c| {
                c.set_device_name("pinned-a").unwrap();
                c.set_first_issued(123);
                c.set_node_ipv4(std::net::Ipv4Addr::new(10, 99, 0, 2), 24);
            },
        );
        let rec_a = build_signed_record(cert_a, vec![], 1, &sk_a.to_bytes());
        assert!(m.ingest_record(rec_a, 600));

        // Peer B: unpinned, self-asserted GossipHint, no TAG_FIRST_ISSUED (ranks last).
        let pk_b = [30u8; 32];
        let sk_b = SigningKey::from_bytes(&[31u8; 32]);
        let cert_b = make_cert(
            &ca,
            pk_b,
            sk_b.verifying_key().to_bytes(),
            net,
            450,
            1_000_000,
        );
        let rec_b =
            build_signed_record_with_name(cert_b, vec![], 1, Some("hint-b"), &sk_b.to_bytes());
        assert!(m.ingest_record(rec_b, 600));

        let claims = m.name_claims();
        assert_eq!(claims.len(), 3);

        let own_claim = claims.iter().find(|c| c.node_id == own_nid).unwrap();
        assert_eq!(own_claim.base_name, fallback_device_name(&own_nid));
        assert_eq!(own_claim.source, NameSource::Fallback);
        assert!(!own_claim.is_ca_pinned);
        assert_eq!(own_claim.first_issued_at, u64::MAX);

        let claim_a = claims.iter().find(|c| c.node_id == node_id(&pk_a)).unwrap();
        assert_eq!(claim_a.base_name, "pinned-a");
        assert_eq!(claim_a.source, NameSource::CaPinned);
        assert!(claim_a.is_ca_pinned);
        assert_eq!(claim_a.first_issued_at, 123);
        assert_eq!(claim_a.ipv6, node_addr(&pk_a));
        assert_eq!(claim_a.ipv4, Some(std::net::Ipv4Addr::new(10, 99, 0, 2)));

        let claim_b = claims.iter().find(|c| c.node_id == node_id(&pk_b)).unwrap();
        assert_eq!(claim_b.base_name, "hint-b");
        assert_eq!(claim_b.source, NameSource::GossipHint);
        assert!(!claim_b.is_ca_pinned);
        assert_eq!(claim_b.first_issued_at, u64::MAX);
        assert_eq!(claim_b.ipv6, node_addr(&pk_b));
        assert_eq!(claim_b.ipv4, None);
    }

    #[test]
    fn peer_seq_rate_limiter_allows_burst_drops_spam_and_refills() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, _own_nid) = fresh_membership(&ca, net, 10);

        let pk = [40u8; 32];
        let sk = SigningKey::from_bytes(&[41u8; 32]);
        let cert = make_cert(&ca, pk, sk.verifying_key().to_bytes(), net, 0, 1_000_000);

        // Initial discovery (unknown peer) is accepted without consuming burst tokens.
        let r0 = build_signed_record_with_name(cert.clone(), vec![], 1, Some("n0"), &sk.to_bytes());
        assert!(m.ingest_record_rate_limited(r0.clone(), 500, 1_000));

        // Duplicate same-seq records must NOT consume burst tokens (kills > -> >= mutant).
        for _ in 0..4 {
            assert!(!m.ingest_record_rate_limited(r0.clone(), 500, 1_000));
        }

        // RenameError::source exposes inner NameError, and monotonic_ms advances past 1ms.
        assert!(std::error::Error::source(&RenameError::InvalidName(
            yip_membership::NameError::Empty
        ))
        .is_some());
        std::thread::sleep(std::time::Duration::from_millis(5));
        assert!(m.monotonic_ms() >= 2, "monotonic_ms did not advance");

        // Burst of 3 immediate seq bumps succeeds.
        for seq in 2..=4 {
            let name = format!("n{seq}");
            let r = build_signed_record_with_name(
                cert.clone(),
                vec![],
                seq,
                Some(&name),
                &sk.to_bytes(),
            );
            assert!(
                m.ingest_record_rate_limited(r, 500, 1_000),
                "burst bump seq={seq} should be accepted"
            );
        }
        assert_eq!(m.record_for(&pk).unwrap().seq, 4);

        // 4th immediate bump is throttled (dropped).
        let r5 = build_signed_record_with_name(cert.clone(), vec![], 5, Some("n5"), &sk.to_bytes());
        assert!(!m.ingest_record_rate_limited(r5.clone(), 500, 1_500));
        assert_eq!(m.record_for(&pk).unwrap().seq, 4);

        // After 2_000 ms, 1 token refills and seq=5 is accepted via on_gossip_at.
        let _ = m.on_gossip_at(GossipMsg::Records(vec![r5]), 500, 3_000);
        assert_eq!(m.record_for(&pk).unwrap().seq, 5);
        assert_eq!(m.record_for(&pk).unwrap().device_name(), Some("n5"));

        // Immediate next bump is throttled again.
        let r6 = build_signed_record_with_name(cert.clone(), vec![], 6, Some("n6"), &sk.to_bytes());
        assert!(!m.ingest_record_rate_limited(r6, 500, 3_500));
        assert_eq!(m.record_for(&pk).unwrap().seq, 5);
    }

    #[test]
    fn peer_seq_bucket_preserves_partial_refill_remainder_and_resets_at_full() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, _) = fresh_membership(&ca, net, 10);

        let pk = [21u8; 32];
        let sk = SigningKey::from_bytes(&[22u8; 32]);
        let cert = make_cert(&ca, pk, sk.verifying_key().to_bytes(), net, 0, 10_000);

        // Initial discovery at seq=1 does not consume bucket tokens.
        let r1 = build_signed_record_with_name(cert.clone(), vec![], 1, Some("n1"), &sk.to_bytes());
        assert!(m.ingest_record_rate_limited(r1, 500, 1_000));

        // Drain full burst (3 tokens) at t=1_000 -> tokens=0, last_refill_ms=1_000.
        for seq in 2..=4 {
            let name = format!("n{seq}");
            let r = build_signed_record_with_name(
                cert.clone(),
                vec![],
                seq,
                Some(&name),
                &sk.to_bytes(),
            );
            assert!(m.ingest_record_rate_limited(r, 500, 1_000));
        }

        // At t=3_500 (elapsed=2_500ms -> refill=1, remainder=500ms):
        // tokens refills 0 -> 1 (< PEER_SEQ_BURST), so last_refill_ms advances by
        // 1 * 2_000 = 3_000 (preserving the 500ms remainder toward the next refill).
        let r5 = build_signed_record_with_name(cert.clone(), vec![], 5, Some("n5"), &sk.to_bytes());
        assert!(m.ingest_record_rate_limited(r5, 500, 3_500));

        // At t=5_000 (exactly 2_000ms after last_refill_ms=3_000): 1 token must refill.
        // Fails if `== PEER_SEQ_BURST` is mutated to `!=` (which sets last_refill_ms=3_500)
        // or if `refill * PEER_SEQ_REFILL_MS` is mutated to `+` (which sets last_refill_ms=3_001).
        let r6 = build_signed_record_with_name(cert.clone(), vec![], 6, Some("n6"), &sk.to_bytes());
        assert!(m.ingest_record_rate_limited(r6, 500, 5_000));

        // After a long idle gap (t=100_000), bucket refills back to full PEER_SEQ_BURST
        // and resets last_refill_ms=100_000 (not 5_000 + 47*2_000 = 99_000).
        for seq in 7..=9 {
            let name = format!("n{seq}");
            let r = build_signed_record_with_name(
                cert.clone(),
                vec![],
                seq,
                Some(&name),
                &sk.to_bytes(),
            );
            assert!(m.ingest_record_rate_limited(r, 500, 100_000));
        }

        // At t=101_000 (only 1_000ms since full-bucket reset at 100_000), no refill yet.
        let r10 = build_signed_record_with_name(cert, vec![], 10, Some("n10"), &sk.to_bytes());
        assert!(!m.ingest_record_rate_limited(r10, 500, 101_000));
    }

    /// A member whose certificate has run out is not a verified one.
    #[test]
    fn a_node_is_verified_only_while_its_cert_is_valid() {
        let ca = ca_key(1);
        let net = [7u8; 16];
        let (mut m, _) = fresh_membership(&ca, net, 10);
        let sk = SigningKey::from_bytes(&[22u8; 32]);
        let cert = make_cert(&ca, [21; 32], sk.verifying_key().to_bytes(), net, 0, 10_000);
        let rec = build_signed_record_with_name(cert, vec![], 1, None, &sk.to_bytes());
        let node = rec.node_id;
        assert!(!m.has_verified_node(&node, 500));
        assert!(m.ingest_record(rec, 500));
        assert!(m.has_verified_node(&node, 500));
        assert!(!m.has_verified_node(&node, 20_000));
    }

    /// An empty bucket says so until a whole token is back, before the
    /// record's signature is checked.
    #[test]
    fn an_empty_seq_bucket_has_no_token_until_one_is_back() {
        let (mut m, _) = fresh_membership(&ca_key(1), [7; 16], 10);
        let node = [9; 16];
        assert!(m.has_peer_seq_bump_token(node, 1_000));
        for _ in 0..PEER_SEQ_BURST {
            assert!(m.allow_peer_seq_bump(node, 1_000));
        }
        assert!(!m.has_peer_seq_bump_token(node, 1_000 + PEER_SEQ_REFILL_MS - 1));
        assert!(m.has_peer_seq_bump_token(node, 1_000 + PEER_SEQ_REFILL_MS));
    }
}
