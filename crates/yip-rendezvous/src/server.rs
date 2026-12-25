//! Pure rendezvous/relay server state machine: soft-state registration with
//! TTL, per-source rate limiting, and blind relay forwarding. No I/O — the
//! `bin/yip-rendezvous` loop owns the socket and the clock.
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use yip_membership::Record;

use crate::proto::{Message, NatObservations, NodeId};

/// Clock-skew grace applied when verifying a `RegisterSigned` record's
/// embedded cert/signature window. Mirrors `bin/yipd/src/membership.rs`'s
/// `CLOCK_SKEW_SECS` production default (300s / `YIP_CERT_SKEW_SECS`
/// override) — this crate has no access to that binary-local constant, so
/// the value is duplicated here rather than reused; keep the two in sync by
/// hand if the #41 default ever changes.
pub const REGISTRATION_SKEW_SECS: u64 = 300;

/// Registration lifetime; clients refresh well within this.
pub const REG_TTL_MS: u64 = 60_000;
/// Default cap on concurrent registrations (memory bound); see [`Limits`].
pub const MAX_REGISTRATIONS: usize = 65_536;
/// Default cap on live registrations in one network; see [`Limits`].
pub const MAX_PER_NETWORK: usize = 8_192;
/// Default cap on networks a multi-network relay serves; see [`Limits`].
pub const MAX_NETWORKS: usize = 100_000;

/// Capacity limits. Every limit refuses something NEW (a node id, a network);
/// none ever evicts a live registration, and refreshes of existing
/// registrations always pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// All live registrations together.
    pub max_registrations: usize,
    /// Live registrations within one network, so a network's CA holder
    /// cannot fill the relay and lock every other network out.
    pub max_per_network: usize,
    /// Live unsigned registrations together (they share one scope).
    pub max_unsigned: usize,
    /// Networks with roots configured.
    pub max_networks: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_registrations: MAX_REGISTRATIONS,
            max_per_network: MAX_PER_NETWORK,
            max_unsigned: MAX_REGISTRATIONS,
            max_networks: MAX_NETWORKS,
        }
    }
}
/// Hard cap on distinct source addresses tracked for rate limiting (memory
/// bound). Set to 2x `MAX_REGISTRATIONS` as generous headroom for legitimate
/// distinct sources (registered peers plus in-flight lookups/relays from
/// addresses that never register) while still bounding memory against a
/// flood of packets from many distinct (or spoofed) source addresses.
pub const MAX_RATE_ENTRIES: usize = 131_072;
/// Rate-limit window and per-source message cap within it.
pub const RATE_WINDOW_MS: u64 = 1_000;
pub const MAX_MSGS_PER_WINDOW: usize = 64;

struct Reg {
    addr: SocketAddr,
    expiry_ms: u64,
    last_counter: u64,
    /// The signed directory record backing this registration, when it
    /// arrived via `RegisterSigned` and verified. `None` for a legacy
    /// unsigned `Register` (rootless servers only) — `Lookup` then serves
    /// `record: None` in `PeerInfo`, same as before this task. Boxed so an
    /// unsigned registration does not carry a record-sized hole.
    record: Option<Box<Record>>,
    /// The roots generation `record.cert` was CA-verified under (0 for
    /// none). A refresh carrying the identical cert under the same
    /// generation skips the CA signature check (see `verify_registration`).
    roots_gen: u64,
    /// Which of this server's addresses the registration arrived on, so
    /// datagrams for this client leave from the address its NAT expects
    /// (#394). Set only by an accepted registration, never by other
    /// datagrams, so a spoofed source cannot redirect it.
    local: Option<IpAddr>,
}

/// Registrations are keyed by the network a verified `RegisterSigned` proved
/// membership of (`None` for an unsigned `Register`) AND the node id. A node
/// id is derived from a public key, so a CA of another network could certify
/// the same id: keying by network keeps that from displacing the real member
/// in its own network.
type RegKey = (Option<[u8; 16]>, NodeId);

/// Tables at or below this capacity are never shrunk.
const SHRINK_MIN_CAPACITY: usize = 1024;

/// The capacity to shrink a table to, if `len` uses under a quarter of a
/// non-trivial `capacity`: twice `len`, but at least half the minimum.
fn sparse_shrink_target(len: usize, capacity: usize) -> Option<usize> {
    if capacity > SHRINK_MIN_CAPACITY && len.saturating_mul(4) < capacity {
        Some(len.saturating_mul(2).max(SHRINK_MIN_CAPACITY / 2))
    } else {
        None
    }
}

/// Shrink `map` when it is using under a quarter of a non-trivial capacity.
fn shrink_if_sparse<K: std::hash::Hash + Eq, V>(map: &mut HashMap<K, V>) {
    if let Some(target) = sparse_shrink_target(map.len(), map.capacity()) {
        map.shrink_to(target);
    }
}

/// Who is asking, as far as the server can tell from the source address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scope {
    /// No live registration from this source address.
    Unregistered,
    /// A live unsigned `Register` from this address.
    Unsigned,
    /// A live verified `RegisterSigned` for this network from this address.
    Signed([u8; 16]),
}

struct Rate {
    window_start_ms: u64,
    count: usize,
}

/// Freshness record for the TLS-front discriminator (`register_if_fresh_tls`),
/// kept separate from `Reg` — a TLS peer has no meaningful `SocketAddr` (the
/// caller synthesizes `0.0.0.0:0`) and must never be servable via the
/// UDP-facing `regs` map.
struct TlsSeen {
    last_counter: u64,
    expiry_ms: u64,
}

/// Soft-state rendezvous + blind relay. Keyed by `NodeId`.
pub struct RendezvousServer {
    regs: HashMap<RegKey, Reg>,
    rates: HashMap<SocketAddr, Rate>,
    tls_seen: HashMap<NodeId, TlsSeen>,
    /// Blind-relay forward count. An `Arc<AtomicU64>` (not a bare `u64`) so a
    /// front that lives OUTSIDE this mutex-guarded struct — the TLS tunnel in
    /// `bin/yip-rendezvous/src/conn_tunnel.rs` — can bump the SAME counter via
    /// a cloned handle ([`forwarded_handle`](Self::forwarded_handle)) without
    /// acquiring the global `server` mutex per relayed frame (#68).
    forwarded: Arc<AtomicU64>,
    /// Trusted CA public keys per network ID. A `RegisterSigned` is verified
    /// against the entry for its own CA-signed `cert.network_id`; a record
    /// for a network with no entry is dropped.
    roots: HashMap<[u8; 16], Vec<[u8; 32]>>,
    /// Per network, a generation that changes whenever its CA keys change,
    /// so certs verified under old keys are re-verified.
    roots_gen: HashMap<[u8; 16], u64>,
    next_roots_gen: u64,
    /// Mesh mode, fixed at construction: the TLS front then requires signed
    /// registrations. Deliberately NOT derived from `roots` being non-empty,
    /// so a relay never changes mode as networks are added or removed.
    rooted: bool,
    /// The `(ca_pubkeys, network_id)` a single-network server was built
    /// with, kept only for the deprecated [`roots_cfg`](Self::roots_cfg).
    legacy_single: Option<(Vec<[u8; 32]>, [u8; 16])>,
    /// Source address -> the registration made from it, to scope lookups and
    /// relays by the requester's own registration.
    addr_index: HashMap<SocketAddr, RegKey>,
    /// Whether `Register`, which nothing proves came from the node it names,
    /// is accepted. Independent of `rooted`: a multi-network relay can accept
    /// signed registrations for its networks and unsigned ones for others
    /// during a migration. Unsigned and signed registrations never see each
    /// other.
    allow_unsigned: bool,
    limits: Limits,
    /// Live registrations per scope (`None` = unsigned), for the quotas.
    counts: HashMap<Option<[u8; 16]>, usize>,
    /// The other port and IP address `Reflect` may be answered from (#568).
    nat_caps: NatCaps,
    /// Latest signed NAT observations per live registration (#568), stored
    /// out-of-line so registrations without NAT observations pay zero bytes.
    nat_obs: HashMap<RegKey, Box<NatObservations>>,
}

/// The addresses besides its main one that a server answers NAT
/// classification probes ([`Message::Reflect`]) from (#568).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NatCaps {
    /// A second UDP port on the main address (`--nat-alt-port`).
    pub alt_port: Option<u16>,
    /// A second local IP address (`--nat-alt-ip`).
    pub alt_ip: Option<IpAddr>,
}

impl RendezvousServer {
    /// A rootless server that accepts no UDP registrations: anyone could claim
    /// any node in an unsigned one. Clients of the TLS front authenticate there.
    pub fn new(_now_ms: u64) -> Self {
        Self {
            regs: HashMap::new(),
            rates: HashMap::new(),
            tls_seen: HashMap::new(),
            forwarded: Arc::new(AtomicU64::new(0)),
            roots: HashMap::new(),
            roots_gen: HashMap::new(),
            next_roots_gen: 1,
            rooted: false,
            legacy_single: None,
            addr_index: HashMap::new(),
            allow_unsigned: false,
            limits: Limits::default(),
            counts: HashMap::new(),
            nat_caps: NatCaps::default(),
            nat_obs: HashMap::new(),
        }
    }

    /// Replace the capacity limits (see [`Limits`]). Takes effect for new
    /// registrations and networks; nothing already live is evicted.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// Live registrations in `network_id` (`None`: unsigned), counting any
    /// that expired since the last [`sweep`](Self::sweep).
    pub fn registrations_in(&self, network_id: Option<[u8; 16]>) -> usize {
        self.counts.get(&network_id).copied().unwrap_or(0)
    }

    /// A rootless server that accepts unsigned registrations. Whoever registers a
    /// node first, or after its registration expired, receives its lookups.
    pub fn new_unsigned(now_ms: u64) -> Self {
        Self {
            allow_unsigned: true,
            ..Self::new(now_ms)
        }
    }

    /// A rooted (mesh-mode) server: `RegisterSigned` records are verified
    /// against `ca_pubkeys`/`network_id`, and legacy unsigned `Register` is
    /// dropped (see [`roots_cfg`](Self::roots_cfg)).
    pub fn new_with_roots(now_ms: u64, ca_pubkeys: Vec<[u8; 32]>, network_id: [u8; 16]) -> Self {
        let mut s = Self {
            rooted: true,
            legacy_single: Some((ca_pubkeys.clone(), network_id)),
            ..Self::new(now_ms)
        };
        s.insert_roots(network_id, ca_pubkeys);
        s
    }

    /// A rooted server for many networks at once (one shared relay). Each
    /// `RegisterSigned` is verified against the roots for its own
    /// `cert.network_id`, and lookups/relays never cross networks. A source
    /// must hold a live registration to reach any signed registration.
    /// `allow_unsigned` additionally accepts unsigned `Register`s, which only
    /// ever see each other.
    pub fn new_multi_network(
        now_ms: u64,
        roots: HashMap<[u8; 16], Vec<[u8; 32]>>,
        allow_unsigned: bool,
    ) -> Self {
        let mut s = Self {
            rooted: true,
            allow_unsigned,
            ..Self::new(now_ms)
        };
        for (network_id, ca_pubkeys) in roots {
            s.insert_roots(network_id, ca_pubkeys);
        }
        s
    }

    /// Store `network_id`'s keys, starting a new generation if they changed.
    fn insert_roots(&mut self, network_id: [u8; 16], ca_pubkeys: Vec<[u8; 32]>) {
        if self.roots.get(&network_id) != Some(&ca_pubkeys) {
            self.roots_gen.insert(network_id, self.next_roots_gen);
            self.next_roots_gen += 1;
            self.roots.insert(network_id, ca_pubkeys);
        }
    }

    /// True for a server built with roots (single- or multi-network), even
    /// if every network has since been removed.
    pub fn is_rooted(&self) -> bool {
        self.rooted
    }

    /// The networks this server currently verifies registrations for.
    pub fn network_ids(&self) -> Vec<[u8; 16]> {
        let mut ids: Vec<[u8; 16]> = self.roots.keys().copied().collect();
        ids.sort_unstable();
        ids
    }

    /// The CA public keys trusted for `network_id`, if it is configured.
    pub fn network_roots(&self, network_id: &[u8; 16]) -> Option<&[[u8; 32]]> {
        self.roots.get(network_id).map(Vec::as_slice)
    }

    /// Add a network, or replace its trusted CA keys. Registrations already
    /// accepted stay until they expire or re-register; the new keys apply
    /// to every `RegisterSigned` from now on.
    /// Returns false, changing nothing, when adding a NEW network would exceed
    /// [`Limits::max_networks`]; replacing an existing network always works.
    pub fn set_network_roots(&mut self, network_id: [u8; 16], ca_pubkeys: Vec<[u8; 32]>) -> bool {
        if !self.roots.contains_key(&network_id) && self.roots.len() >= self.limits.max_networks {
            return false;
        }
        self.insert_roots(network_id, ca_pubkeys);
        true
    }

    /// Stop serving `network_id`: forget its roots and evict every
    /// registration in it. Returns how many registrations were evicted.
    pub fn remove_network(&mut self, network_id: &[u8; 16]) -> usize {
        self.roots.remove(network_id);
        self.roots_gen.remove(network_id);
        self.counts.remove(&Some(*network_id));
        let before = self.regs.len();
        self.regs.retain(|key, _| key.0 != Some(*network_id));
        self.nat_obs.retain(|key, _| key.0 != Some(*network_id));
        let regs = &self.regs;
        self.addr_index
            .retain(|addr, key| regs.get(key).is_some_and(|r| r.addr == *addr));
        before - self.regs.len()
    }

    pub fn forwarded_count(&self) -> u64 {
        self.forwarded.load(Ordering::Relaxed)
    }

    /// A cheap clone of the shared forward-count handle, so a front that does
    /// not hold this struct behind the `server` mutex — the TLS tunnel
    /// (`bin/yip-rendezvous/src/conn_tunnel.rs`) — can bump the SAME counter
    /// lock-free (#68). The returned handle and this server's `forwarded` are
    /// one allocation; a `fetch_add` through either is visible via
    /// [`forwarded_count`](Self::forwarded_count).
    pub fn forwarded_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.forwarded)
    }

    /// Record one relayed hop that happened OUTSIDE `handle`'s own
    /// `RelaySend` match arm — specifically, the TLS-tunnel relay path
    /// (`bin/yip-rendezvous/src/conn_tunnel.rs`'s `route`), which forwards
    /// `RelaySend`->`RelayDeliver` directly over its own per-connection
    /// `mpsc` channels and never calls `handle` at all. Without this, the
    /// TLS-relay path would be invisible to `forwarded_count` even while
    /// genuinely carrying traffic, since `forwarded` would only ever reflect
    /// the UDP-facing relay half. Same best-effort semantics as the UDP
    /// path's own increment: counted when a live destination route was
    /// found and delivery was attempted, not gated on confirmed receipt.
    pub fn record_relay_forward(&self) {
        self.forwarded.fetch_add(1, Ordering::Relaxed);
    }

    /// True iff `node` has a live (unexpired) registration. Used by the TLS
    /// front to distinguish an upgraded tunnel client from a decoy request.
    pub fn is_registered(&self, node: &NodeId, now_ms: u64) -> bool {
        let live = |key: &RegKey| self.regs.get(key).is_some_and(|r| r.expiry_ms > now_ms);
        live(&(None, *node)) || self.roots.keys().any(|net| live(&(Some(*net), *node)))
    }

    /// Returns `Some((ca_pubkeys, network_id))` for a server built with
    /// [`new_with_roots`](Self::new_with_roots), `None` otherwise (including
    /// multi-network servers).
    #[deprecated(
        since = "0.2.2",
        note = "use is_rooted(), network_ids() and network_roots(); a relay can serve many networks"
    )]
    pub fn roots_cfg(&self) -> Option<&(Vec<[u8; 32]>, [u8; 16])> {
        self.legacy_single.as_ref()
    }

    /// Verifies a `RegisterSigned` record's cert, signature, network ID, and
    /// sequence freshness window against this server's `roots_cfg`.
    pub fn verify_signed_record(&self, record: &Record, now_secs: u64) -> bool {
        self.verify_registration(record, now_secs, false)
    }

    /// `verify_signed_record`, optionally trusting the cert's CA signature
    /// (`known_cert`): only when the caller found this exact cert, CA
    /// signature included, already accepted under the network's current
    /// roots generation. The record signature (which itself covers the
    /// whole cert), validity window, network and node-id binding are always
    /// checked. Halves the signature checks for steady-state refreshes.
    fn verify_registration(&self, record: &Record, now_secs: u64, known_cert: bool) -> bool {
        // Pick the roots by the network the CA signed into the cert: a record
        // for network A can only verify under A's CA keys, and `verify` checks
        // `cert.network_id` against this same id.
        let network_id = record.cert.network_id;
        let Some(ca_pubkeys) = self.roots.get(&network_id) else {
            return false;
        };
        let verified = if known_cert {
            record.verify_with_known_cert(&network_id, now_secs, REGISTRATION_SKEW_SECS)
        } else {
            record.verify(ca_pubkeys, &network_id, now_secs, REGISTRATION_SKEW_SECS)
        };
        if verified.is_err() {
            return false;
        }
        let now_wall_ms = now_secs.saturating_mul(1000);
        let skew_ms = REGISTRATION_SKEW_SECS.saturating_mul(1000);
        let min_seq = now_wall_ms.saturating_sub(REG_TTL_MS.saturating_add(skew_ms));
        let max_seq = now_wall_ms.saturating_add(skew_ms);

        record.seq >= min_seq && record.seq <= max_seq
    }

    /// True iff `src` is within its per-window budget (and records the hit).
    fn rate_ok(&mut self, src: SocketAddr, now_ms: u64) -> bool {
        // At capacity, refuse to start tracking a brand-new source rather than
        // growing the map unbounded (e.g. a flood of packets from many
        // distinct/spoofed addresses): treat it as over-limit and drop it.
        // Actively-tracked sources are never evicted mid-window by this
        // guard, and `sweep` continuously frees entries whose window has
        // aged out, so capacity is self-healing under normal load.
        let max_rates = self.limits.max_registrations.saturating_mul(2);
        if self.rates.len() >= max_rates && !self.rates.contains_key(&src) {
            return false;
        }
        let r = self.rates.entry(src).or_insert(Rate {
            window_start_ms: now_ms,
            count: 0,
        });
        if now_ms.saturating_sub(r.window_start_ms) >= RATE_WINDOW_MS {
            r.window_start_ms = now_ms;
            r.count = 0;
        }
        if r.count >= MAX_MSGS_PER_WINDOW {
            return false;
        }
        r.count += 1;
        true
    }

    /// The local address the live registration at `addr` arrived on, if one
    /// is known: the source to send to `addr` from.
    pub fn local_addr_for(&self, addr: SocketAddr, now_ms: u64) -> Option<IpAddr> {
        let reg = self.regs.get(self.addr_index.get(&addr)?)?;
        (reg.addr == addr && reg.expiry_ms > now_ms)
            .then_some(reg.local)
            .flatten()
    }

    /// Evict expired registrations. Call on a timer from the socket loop.
    pub fn sweep(&mut self, now_ms: u64) {
        let counts = &mut self.counts;
        self.regs.retain(|key, reg| {
            let keep = reg.expiry_ms > now_ms;
            if !keep {
                if let Some(n) = counts.get_mut(&key.0) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        counts.remove(&key.0);
                    }
                }
            }
            keep
        });
        let regs = &self.regs;
        self.nat_obs.retain(|key, _| regs.contains_key(key));
        self.addr_index
            .retain(|addr, key| regs.get(key).is_some_and(|r| r.addr == *addr));
        // Rate windows are cheap; drop stale ones opportunistically.
        self.rates
            .retain(|_, r| now_ms.saturating_sub(r.window_start_ms) < RATE_WINDOW_MS);
        // Same 60 s horizon as `regs`, so `tls_seen` is equally bounded.
        self.tls_seen.retain(|_, s| s.expiry_ms > now_ms);
        // Give memory back after a burst (e.g. every node re-registering
        // after a restart): a table at under a quarter of its capacity is
        // shrunk to twice its size. Small tables are left alone.
        shrink_if_sparse(&mut self.regs);
        shrink_if_sparse(&mut self.nat_obs);
        shrink_if_sparse(&mut self.addr_index);
        shrink_if_sparse(&mut self.rates);
        shrink_if_sparse(&mut self.tls_seen);
    }

    /// Register `node` iff the message is fresh: a first-seen/expired node, or a
    /// counter strictly greater than the last accepted for a currently-live
    /// registration. Returns true iff THIS call accepted it (fresh insert or a
    /// counter-advancing refresh); false if rejected as stale/replayed or refused
    /// at capacity. This is the discriminator's source of truth — no inference
    /// from expiry timestamps.
    pub fn register_if_fresh(
        &mut self,
        node: NodeId,
        counter: u64,
        src: SocketAddr,
        now_ms: u64,
    ) -> bool {
        self.register_if_fresh_inner((None, node), counter, src, now_ms, false)
    }

    /// Freshness gate for signed registrations. A verified cryptographic signature
    /// permits legitimate roaming across source addresses. Registers outside
    /// any network scope; `handle` files a verified `RegisterSigned` under
    /// its certificate's network instead.
    pub fn register_if_fresh_signed(
        &mut self,
        node: NodeId,
        counter: u64,
        src: SocketAddr,
        now_ms: u64,
    ) -> bool {
        self.register_if_fresh_inner((None, node), counter, src, now_ms, true)
    }

    fn register_if_fresh_inner(
        &mut self,
        key: RegKey,
        counter: u64,
        src: SocketAddr,
        now_ms: u64,
        is_signed: bool,
    ) -> bool {
        if let Some(existing) = self.regs.get(&key) {
            if existing.expiry_ms > now_ms {
                if counter <= existing.last_counter {
                    return false; // stale / replay
                }
                // GHSA-6h6h-828v-rr2w: For unauthenticated registrations,
                // prevent remote endpoint hijacking by requiring that counter-advancing updates
                // come from the currently bound source address unless authenticated by a signed record.
                if !is_signed && existing.addr != src {
                    return false; // unauthenticated endpoint takeover rejected
                }
            }
        }
        let is_new = !self.regs.contains_key(&key);
        if is_new {
            // At capacity: refuse a brand-new id, never evict a live one.
            let quota = if key.0.is_some() {
                self.limits.max_per_network
            } else {
                self.limits.max_unsigned
            };
            if self.regs.len() >= self.limits.max_registrations
                || self.registrations_in(key.0) >= quota
            {
                return false;
            }
            *self.counts.entry(key.0).or_insert(0) += 1;
        }
        // Roaming: drop the index entry for the address this registration
        // is leaving, so `addr_index` stays bounded by `regs`.
        let left_addr = self.regs.get(&key).map(|r| r.addr).filter(|a| *a != src);
        if let Some(old_addr) = left_addr {
            if self.addr_index.get(&old_addr) == Some(&key) {
                self.addr_index.remove(&old_addr);
            }
        }
        // NAT observations hold for the address they were made from only.
        if !self
            .regs
            .get(&key)
            .is_some_and(|r| r.addr == src && r.expiry_ms > now_ms)
        {
            self.nat_obs.remove(&key);
        }
        self.addr_index.insert(src, key);
        self.regs.insert(
            key,
            Reg {
                addr: src,
                expiry_ms: now_ms.saturating_add(REG_TTL_MS),
                last_counter: counter,
                // Every insert (fresh or counter-advancing refresh) starts
                // with no record here; the `RegisterSigned` arm in `handle`
                // sets it via `get_mut` immediately after this call
                // succeeds, so the record always tracks the latest
                // verified registration rather than lingering from a
                // previous one.
                record: None,
                roots_gen: 0,
                local: None,
            },
        );
        true
    }

    /// The requester's scope, from the live registration at `src`.
    fn scope_of(&self, src: SocketAddr, now_ms: u64) -> Scope {
        let Some(key) = self.addr_index.get(&src) else {
            return Scope::Unregistered;
        };
        match self.regs.get(key) {
            Some(reg) if reg.addr == src && reg.expiry_ms > now_ms => match key.0 {
                Some(net) => Scope::Signed(net),
                None => Scope::Unsigned,
            },
            _ => Scope::Unregistered,
        }
    }

    /// The live registration of `node` that a requester in `scope` may learn
    /// about or relay to. A signed requester only resolves within its own
    /// network, so neither an unsigned `Register` nor another network's
    /// member claiming the same node id can capture its lookups. Unsigned and
    /// unregistered requesters resolve unsigned registrations; on a
    /// single-network server an unregistered requester also resolves that
    /// network's members, as before #382.
    fn resolve(&self, scope: Scope, node: NodeId, now_ms: u64) -> Option<&Reg> {
        let live = |key: RegKey| self.regs.get(&key).filter(|r| r.expiry_ms > now_ms);
        match scope {
            Scope::Signed(net) => live((Some(net), node)),
            Scope::Unsigned => live((None, node)),
            // Only a single-network server has a network to fall back to; a
            // multi-network one never serves members to unregistered sources.
            Scope::Unregistered => self
                .legacy_single
                .as_ref()
                .and_then(|(_, net)| live((Some(*net), node)))
                .or_else(|| live((None, node))),
        }
    }

    /// Freshness gate for the TLS-front discriminator, kept SEPARATE from the
    /// UDP-servable `regs` map (a TLS peer is not UDP-reachable and must not
    /// appear in `Lookup`/`RelaySend` results with a bogus addr). Returns true
    /// iff `counter` is fresh (first-seen/expired, or strictly greater than the
    /// last accepted) for this node on the TLS path.
    pub fn register_if_fresh_tls(&mut self, node: NodeId, counter: u64, now_ms: u64) -> bool {
        if let Some(seen) = self.tls_seen.get(&node) {
            if seen.expiry_ms > now_ms && counter <= seen.last_counter {
                return false;
            }
        }
        self.tls_seen.insert(
            node,
            TlsSeen {
                last_counter: counter,
                expiry_ms: now_ms.saturating_add(REG_TTL_MS),
            },
        );
        true
    }

    /// Set the other port and IP address [`reflect`](Self::reflect) may
    /// answer from.
    pub fn set_nat_caps(&mut self, caps: NatCaps) {
        self.nat_caps = caps;
    }

    /// The other port and IP address this server answers `Reflect` from.
    pub fn nat_caps(&self) -> NatCaps {
        self.nat_caps
    }

    /// Answer a [`Message::Reflect`] from `src` (#568): the address it came
    /// from, and which of the asked-for changes the reply is sent with. The
    /// reply goes to `src` only and is shorter than the request; a source
    /// over its rate limit gets nothing. `local` is the address the request
    /// arrived at and `on_alt_port` whether it came in on the other port: a
    /// change is applied only toward the other address, so a reply never
    /// claims to come from where the request went. Stateless otherwise: it
    /// neither registers nor touches a registration.
    pub fn reflect(
        &mut self,
        src: SocketAddr,
        local: Option<IpAddr>,
        on_alt_port: bool,
        txid: [u8; 8],
        change: u8,
        now_ms: u64,
    ) -> Option<Message> {
        if !self.rate_ok(src, now_ms) {
            return None;
        }
        let caps = self.nat_caps;
        let mut applied = 0;
        if change & crate::proto::CHANGE_PORT != 0 && caps.alt_port.is_some() && !on_alt_port {
            applied |= crate::proto::CHANGE_PORT;
        }
        // Compared canonical: on a dual-stack `[::]` listener an IPv4
        // request arrives at the IPv4-mapped form of the address.
        let local = local.map(|l| l.to_canonical());
        if change & crate::proto::CHANGE_IP != 0
            && caps
                .alt_ip
                .is_some_and(|ip| local != Some(ip.to_canonical()))
            && local.is_some()
        {
            applied |= crate::proto::CHANGE_IP;
        }
        Some(Message::Reflected {
            txid,
            applied,
            observed: src,
            other_port: caps.alt_port,
            other_ip: caps.alt_ip,
        })
    }

    /// Process one received message; return datagrams to send as `(dst, msg)`.
    /// `now_ms` is the monotonic clock used for TTL/rate-limit bookkeeping
    /// (unchanged from before this task); `now_secs` is WALL-CLOCK seconds,
    /// used to validate a `RegisterSigned` record's embedded cert
    /// window and sequence freshness window — the two are intentionally distinct
    /// clocks and must not be conflated (a monotonic clock has no relation to
    /// wall-clock UNIX timestamps).
    pub fn handle(
        &mut self,
        src: SocketAddr,
        msg: Message,
        now_ms: u64,
        now_secs: u64,
    ) -> Vec<(SocketAddr, Message)> {
        self.handle_on(src, None, msg, now_ms, now_secs)
    }

    /// Keep `obs` for the registration `src` holds (#568): a live signed
    /// registration at exactly that address, the same cert, a newer `seq`, a
    /// valid signature and at most [`crate::MAX_NAT_OBS`] addresses.
    /// Anything else is dropped without an answer.
    fn store_nat_obs(&mut self, src: SocketAddr, obs: NatObservations, now_ms: u64) {
        let Some(key) = self.addr_index.get(&src).copied() else {
            return;
        };
        let Some(reg) = self.regs.get(&key) else {
            return;
        };
        let ok = key.0.is_some()
            && reg.addr == src
            && reg.expiry_ms > now_ms
            && key.1 == obs.node()
            && reg.record.as_deref().is_some_and(|r| r.cert == obs.cert)
            && self.nat_obs.get(&key).is_none_or(|old| obs.seq > old.seq)
            && obs.sig_ok();
        if ok {
            self.nat_obs.insert(key, Box::new(obs));
        }
    }

    /// The NAT observations a `Lookup` from `src` of the member at
    /// `target_addr` sends (#568), only between members of one network
    /// registered with signed records: the target's (if it has any) to
    /// `src`, and `src`'s (an empty list included: it names the looker,
    /// which a `PunchHint` does not) to the target, each with the address
    /// this server sees the other at.
    fn nat_obs_for_lookup(
        &self,
        src: SocketAddr,
        target_addr: SocketAddr,
        target_obs: Option<Box<NatObservations>>,
        now_ms: u64,
    ) -> Vec<(SocketAddr, Message)> {
        let Scope::Signed(_) = self.scope_of(src, now_ms) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(obs) = target_obs.filter(|o| !o.addrs.is_empty()) {
            out.push((
                src,
                Message::NatObs {
                    seen: Some(target_addr),
                    obs,
                },
            ));
        }
        if target_addr != src {
            let looker_obs = self
                .addr_index
                .get(&src)
                .and_then(|k| self.nat_obs.get(k))
                .cloned();
            if let Some(obs) = looker_obs {
                out.push((
                    target_addr,
                    Message::NatObs {
                        seen: Some(src),
                        obs,
                    },
                ));
            }
        }
        out
    }

    /// [`handle`](Self::handle) for a datagram that arrived on the local
    /// address `local`: an accepted registration remembers it, for
    /// [`local_addr_for`](Self::local_addr_for).
    pub fn handle_on(
        &mut self,
        src: SocketAddr,
        local: Option<IpAddr>,
        msg: Message,
        now_ms: u64,
        now_secs: u64,
    ) -> Vec<(SocketAddr, Message)> {
        if !self.rate_ok(src, now_ms) {
            return Vec::new();
        }
        match msg {
            Message::Register { node, counter } => {
                // A rooted (mesh) server requires every registration to be
                // signed and verified against its roots, and a rootless one
                // only trusts an unsigned `Register` if told to.
                if !self.allow_unsigned {
                    return Vec::new();
                }
                // An unsigned refresh proves nothing beyond the source
                // address, which can be forged: it keeps the local address
                // of the live registration it refreshes. Only a new (or
                // lapsed) registration takes the one it arrived on.
                let kept = self
                    .regs
                    .get(&(None, node))
                    .filter(|r| r.expiry_ms > now_ms)
                    .and_then(|r| r.local);
                if self.register_if_fresh(node, counter, src, now_ms) {
                    if let Some(reg) = self.regs.get_mut(&(None, node)) {
                        reg.local = kept.or(local);
                    }
                }
                Vec::new()
            }
            Message::RegisterSigned { record } => {
                let network_id = record.cert.network_id;
                let key = (Some(network_id), record.node_id);
                let roots_gen = self.roots_gen.get(&network_id).copied().unwrap_or(0);
                // A network without roots has generation 0, which no stored
                // registration carries, and fails verification anyway.
                let known_cert = self.regs.get(&key).is_some_and(|r| {
                    r.roots_gen == roots_gen
                        && r.record
                            .as_deref()
                            .is_some_and(|old| old.cert == record.cert)
                });
                if !self.verify_registration(&record, now_secs, known_cert) {
                    return Vec::new();
                }
                if self.register_if_fresh_inner(key, record.seq, src, now_ms, true) {
                    if self
                        .nat_obs
                        .get(&key)
                        .is_some_and(|o| o.cert != record.cert)
                    {
                        self.nat_obs.remove(&key);
                    }
                    if let Some(reg) = self.regs.get_mut(&key) {
                        reg.record = Some(Box::new(record));
                        reg.roots_gen = roots_gen;
                        reg.local = local;
                    }
                }
                Vec::new()
            }
            // `RegisterAuth` is TLS-Trojan-front only and verified by `conn.rs` using
            // `obf_key`. Arriving over UDP, it must be silently dropped.
            Message::RegisterAuth { .. } => Vec::new(),
            Message::Lookup { node } => {
                let scope = self.scope_of(src, now_ms);
                match self.resolve(scope, node, now_ms) {
                    Some(reg) => {
                        let peer_addr = reg.addr;
                        let mut out = vec![(
                            src,
                            Message::PeerInfo {
                                node,
                                reflexive: peer_addr,
                                record: reg.record.as_deref().cloned(),
                            },
                        )];
                        // A `PunchHint` to the looked-up peer, unless the
                        // requester is that peer (a node checking its own
                        // registration). It names the looked-up node itself,
                        // not the requester, so clients cannot match it to a
                        // peer and it does nothing; it stays for the wire
                        // format older clients expect. Since #568 the
                        // requester's `NatObs` (below) names it, with its
                        // certificate and where this server sees it.
                        let target_obs = match scope {
                            Scope::Signed(net) => self.nat_obs.get(&(Some(net), node)).cloned(),
                            _ => None,
                        };
                        if peer_addr != src {
                            out.push((
                                peer_addr,
                                Message::PunchHint {
                                    node,
                                    reflexive: src,
                                },
                            ));
                        }
                        out.extend(self.nat_obs_for_lookup(src, peer_addr, target_obs, now_ms));
                        out
                    }
                    _ => vec![(src, Message::NotFound { node })],
                }
            }
            Message::RelaySend {
                src: sender,
                dst,
                payload,
            } => {
                let scope = self.scope_of(src, now_ms);
                // GHSA-6h6h-828v-rr2w: Validate RelaySend's claimed source node against sender's registered endpoint.
                if let Some(sender_reg) = self.resolve(scope, sender, now_ms) {
                    if sender_reg.addr != src {
                        return Vec::new();
                    }
                }
                match self.resolve(scope, dst, now_ms) {
                    Some(reg) => {
                        self.record_relay_forward();
                        vec![(
                            reg.addr,
                            Message::RelayDeliver {
                                src: sender,
                                payload,
                            },
                        )]
                    }
                    _ => Vec::new(), // dst unknown: drop
                }
            }
            Message::NatObs { seen: None, obs } => {
                self.store_nat_obs(src, *obs, now_ms);
                Vec::new()
            }
            // Server -> client only.
            Message::NatObs { seen: Some(_), .. } => Vec::new(),
            // Answered by `reflect`, which needs to know the socket the
            // datagram arrived on.
            Message::Reflect { .. } => Vec::new(),
            // Server never receives these (they are server->client); ignore.
            Message::Reflected { .. }
            | Message::PeerInfo { .. }
            | Message::NotFound { .. }
            | Message::PunchHint { .. }
            | Message::RelayDeliver { .. } => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    mod reflect {
        use super::super::*;
        use crate::proto::{CHANGE_IP, CHANGE_PORT};

        fn caps() -> NatCaps {
            NatCaps {
                alt_port: Some(3479),
                alt_ip: Some("198.51.100.2".parse().unwrap()),
            }
        }

        fn answer(s: &mut RendezvousServer, local: &str, alt: bool, change: u8) -> Message {
            s.reflect(
                "203.0.113.7:40000".parse().unwrap(),
                Some(local.parse().unwrap()),
                alt,
                [5u8; 8],
                change,
                0,
            )
            .expect("answered")
        }

        fn applied(m: &Message) -> u8 {
            match m {
                Message::Reflected { applied, .. } => *applied,
                other => panic!("not a Reflected: {other:?}"),
            }
        }

        #[test]
        fn reflect_reports_the_source_and_the_servers_other_addresses() {
            let mut s = RendezvousServer::new_unsigned(0);
            s.set_nat_caps(caps());
            let m = answer(&mut s, "198.51.100.1", false, 0);
            assert_eq!(
                m,
                Message::Reflected {
                    txid: [5u8; 8],
                    applied: 0,
                    observed: "203.0.113.7:40000".parse().unwrap(),
                    other_port: Some(3479),
                    other_ip: Some("198.51.100.2".parse().unwrap()),
                }
            );
            assert_eq!(s.registrations_in(None), 0, "a probe never registers");
        }

        #[test]
        fn changes_are_applied_only_toward_an_address_the_server_has() {
            let mut s = RendezvousServer::new_unsigned(0);
            assert_eq!(
                applied(&answer(
                    &mut s,
                    "198.51.100.1",
                    false,
                    CHANGE_IP | CHANGE_PORT
                )),
                0
            );
            s.set_nat_caps(caps());
            let both = CHANGE_IP | CHANGE_PORT;
            assert_eq!(applied(&answer(&mut s, "198.51.100.1", false, both)), both);
            // Arrived on the other port / at the other IP: that change has
            // nowhere else to go.
            assert_eq!(
                applied(&answer(&mut s, "198.51.100.1", true, both)),
                CHANGE_IP
            );
            assert_eq!(
                applied(&answer(&mut s, "198.51.100.2", false, both)),
                CHANGE_PORT
            );
            s.set_nat_caps(NatCaps {
                alt_port: Some(3479),
                alt_ip: None,
            });
            assert_eq!(
                applied(&answer(&mut s, "198.51.100.1", false, both)),
                CHANGE_PORT
            );
        }

        /// On a dual-stack `[::]` listener an IPv4 request arrives at the
        /// IPv4-mapped form of the address it went to: at the other IP that
        /// is still the other IP, so no IP change is claimed.
        #[test]
        fn an_ipv4_request_on_a_dual_stack_listener_is_matched_to_its_address() {
            let mut s = RendezvousServer::new_unsigned(0);
            s.set_nat_caps(caps());
            let both = CHANGE_IP | CHANGE_PORT;
            assert_eq!(
                applied(&answer(&mut s, "::ffff:198.51.100.2", false, both)),
                CHANGE_PORT
            );
            assert_eq!(
                applied(&answer(&mut s, "::ffff:198.51.100.1", false, both)),
                both
            );
        }

        #[test]
        fn reflect_is_rate_limited_per_source() {
            let mut s = RendezvousServer::new_unsigned(0);
            let src: SocketAddr = "203.0.113.7:40000".parse().unwrap();
            for _ in 0..MAX_MSGS_PER_WINDOW {
                assert!(s.reflect(src, None, false, [0; 8], 0, 0).is_some());
            }
            assert!(s.reflect(src, None, false, [0; 8], 0, 0).is_none());
            assert!(s
                .reflect(src, None, false, [0; 8], 0, RATE_WINDOW_MS)
                .is_some());
        }

        /// Through `handle`, a Reflect gets no answer: only the UDP front,
        /// which knows the socket, answers it.
        #[test]
        fn handle_does_not_answer_reflect() {
            let mut s = RendezvousServer::new_unsigned(0);
            s.set_nat_caps(caps());
            let src: SocketAddr = "203.0.113.7:40000".parse().unwrap();
            let msg = Message::Reflect {
                txid: [1; 8],
                change: 0,
            };
            assert!(s.handle(src, msg, 0, 0).is_empty());
        }
    }
    use crate::proto::{node_id, Message};
    use ed25519_dalek::{Signer, SigningKey};
    use getrandom::SysRng;
    use rand_core::UnwrapErr;
    use std::net::SocketAddr;
    use yip_membership::Cert;

    fn addr(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    /// Wall-clock seconds for `handle`'s `now_secs` param. The pre-#37 tests
    /// below never touch cert/record validity, so any monotone value works;
    /// reusing the test's `now_ms` value keeps each call site simple.
    fn now_secs(t: u64) -> u64 {
        t
    }

    /// Synthesize a distinct `SocketAddr` from an index, without relying on
    /// string formatting (kept fast for large-`i` loops) or `as` casts.
    fn synth_addr(i: u32) -> SocketAddr {
        let a = u8::try_from((i >> 24) & 0xff).expect("byte in range");
        let b = u8::try_from((i >> 16) & 0xff).expect("byte in range");
        let c = u8::try_from((i >> 8) & 0xff).expect("byte in range");
        let d = u8::try_from(i & 0xff).expect("byte in range");
        SocketAddr::from((std::net::Ipv4Addr::new(a, b, c, d), 40_000))
    }

    #[test]
    fn register_then_lookup_returns_observed_reflexive() {
        let mut s = RendezvousServer::new_unsigned(0);
        let a = node_id(&[1u8; 32]);
        let _b = node_id(&[2u8; 32]); // documents which peer looks A up; id itself unused
                                      // A registers from its observed reflexive addr.
        let out = s.handle(
            addr("198.51.100.7:41000"),
            Message::Register {
                node: a,
                counter: 1,
            },
            0,
            now_secs(0),
        );
        assert!(out.is_empty(), "register produces no reply");
        // B looks up A: gets A's reflexive via PeerInfo, and A gets a PunchHint
        // carrying B's reflexive.
        let out = s.handle(
            addr("203.0.113.9:52000"),
            Message::Lookup { node: a },
            10,
            now_secs(10),
        );
        // one reply to B (PeerInfo), one to A (PunchHint)
        assert!(out.iter().any(|(d, m)| *d == addr("203.0.113.9:52000")
            && matches!(m, Message::PeerInfo { node, reflexive, .. } if *node == a && *reflexive == addr("198.51.100.7:41000"))));
        assert!(out.iter().any(|(d, m)| *d == addr("198.51.100.7:41000")
            && matches!(m, Message::PunchHint { reflexive, .. } if *reflexive == addr("203.0.113.9:52000"))));
    }

    #[test]
    fn self_lookup_gets_peer_info_and_no_punch_hint() {
        // A node probing its own registration (#386 self-lookup) must not
        // be told to punch toward itself.
        let mut s = RendezvousServer::new_unsigned(0);
        let a = node_id(&[1u8; 32]);
        let src = addr("198.51.100.7:41000");
        s.handle(
            src,
            Message::Register {
                node: a,
                counter: 1,
            },
            0,
            now_secs(0),
        );
        let out = s.handle(src, Message::Lookup { node: a }, 10, now_secs(10));
        assert_eq!(out.len(), 1, "only PeerInfo: {out:?}");
        assert!(matches!(&out[0], (d, Message::PeerInfo { node, .. }) if *d == src && *node == a));
    }

    #[test]
    fn lookup_unregistered_returns_notfound() {
        let mut s = RendezvousServer::new_unsigned(0);
        let a = node_id(&[1u8; 32]);
        let out = s.handle(
            addr("203.0.113.9:52000"),
            Message::Lookup { node: a },
            0,
            now_secs(0),
        );
        assert_eq!(
            out,
            vec![(addr("203.0.113.9:52000"), Message::NotFound { node: a })]
        );
    }

    #[test]
    fn ttl_expiry_evicts_registration() {
        let mut s = RendezvousServer::new_unsigned(0);
        let a = node_id(&[1u8; 32]);
        s.handle(
            addr("198.51.100.7:41000"),
            Message::Register {
                node: a,
                counter: 1,
            },
            0,
            now_secs(0),
        );
        s.sweep(REG_TTL_MS + 1);
        let out = s.handle(
            addr("203.0.113.9:52000"),
            Message::Lookup { node: a },
            REG_TTL_MS + 2,
            now_secs(REG_TTL_MS + 2),
        );
        assert!(matches!(out.as_slice(), [(_, Message::NotFound { .. })]));
    }

    #[test]
    fn relay_forwards_to_registered_dst_and_counts() {
        let mut s = RendezvousServer::new_unsigned(0);
        let a = node_id(&[1u8; 32]);
        let b = node_id(&[2u8; 32]);
        s.handle(
            addr("198.51.100.7:41000"),
            Message::Register {
                node: a,
                counter: 1,
            },
            0,
            now_secs(0),
        ); // A registered
           // B relays a payload to A -> A gets RelayDeliver{src=B, payload}.
        let out = s.handle(
            addr("203.0.113.9:52000"),
            Message::RelaySend {
                src: b,
                dst: a,
                payload: vec![9, 9],
            },
            5,
            now_secs(5),
        );
        assert_eq!(
            out,
            vec![(
                addr("198.51.100.7:41000"),
                Message::RelayDeliver {
                    src: b,
                    payload: vec![9, 9]
                }
            )]
        );
        assert_eq!(s.forwarded_count(), 1);
    }

    #[test]
    fn relay_to_unregistered_dst_drops_no_forward() {
        let mut s = RendezvousServer::new_unsigned(0);
        let a = node_id(&[1u8; 32]);
        let b = node_id(&[2u8; 32]);
        let out = s.handle(
            addr("203.0.113.9:52000"),
            Message::RelaySend {
                src: b,
                dst: a,
                payload: vec![1],
            },
            0,
            now_secs(0),
        );
        assert!(out.is_empty());
        assert_eq!(s.forwarded_count(), 0);
    }

    #[test]
    fn rate_limit_caps_messages_per_source_window() {
        let mut s = RendezvousServer::new_unsigned(0);
        let a = node_id(&[1u8; 32]);
        let src = addr("203.0.113.9:52000");
        // Exceed the per-window cap; excess Lookups must produce no replies.
        let mut replies = 0;
        for _ in 0..(MAX_MSGS_PER_WINDOW + 10) {
            replies += s
                .handle(src, Message::Lookup { node: a }, 0, now_secs(0))
                .len();
        }
        // Only up to the cap are serviced (each serviced Lookup -> 1 NotFound).
        assert!(
            replies <= MAX_MSGS_PER_WINDOW,
            "rate limit must drop excess"
        );
    }

    #[test]
    fn rates_map_grows_with_distinct_sources_but_stays_within_cap() {
        let mut s = RendezvousServer::new_unsigned(0);
        let a = node_id(&[1u8; 32]);
        // Comfortably below MAX_RATE_ENTRIES: exercises normal growth and
        // confirms the map only ever holds one entry per distinct source.
        for i in 0..2_000u32 {
            s.handle(synth_addr(i), Message::Lookup { node: a }, 0, now_secs(0));
        }
        assert_eq!(s.rates.len(), 2_000);
        assert!(s.rates.len() <= MAX_RATE_ENTRIES);
    }

    #[test]
    fn the_local_address_comes_only_from_an_accepted_registration() {
        let near: IpAddr = "198.51.100.1".parse().unwrap();
        let far: IpAddr = "203.0.113.1".parse().unwrap();
        let mut s = RendezvousServer::new_unsigned(0);
        let a = addr("192.0.2.1:4000");
        let node = node_id(&[1u8; 32]);
        let reg = |counter| Message::Register { node, counter };
        assert_eq!(s.local_addr_for(a, 0), None, "never registered");
        s.handle_on(a, Some(far), reg(1), 0, now_secs(0));
        assert_eq!(s.local_addr_for(a, 0), Some(far));
        // A spoofed Lookup from the client's address, to the other local
        // address, does not move it.
        s.handle_on(a, Some(near), Message::Lookup { node }, 1, now_secs(1));
        assert_eq!(s.local_addr_for(a, 1), Some(far));
        // Nor does a replayed (stale) registration.
        s.handle_on(a, Some(near), reg(1), 2, now_secs(2));
        assert_eq!(s.local_addr_for(a, 2), Some(far));
        // Nor does a fresh unsigned one: its source can be forged, so a
        // refresh keeps the live registration's local address.
        s.handle_on(a, Some(near), reg(2), 3, now_secs(3));
        assert_eq!(s.local_addr_for(a, 3), Some(far));
        // It lapses with the registration, and other addresses have none.
        assert_eq!(s.local_addr_for(a, 3 + REG_TTL_MS), None);
        assert_eq!(s.local_addr_for(addr("192.0.2.2:4000"), 3), None);
        // A registration after the lapse takes its own.
        let later = 3 + REG_TTL_MS;
        s.handle_on(a, Some(near), reg(3), later, now_secs(later));
        assert_eq!(s.local_addr_for(a, later), Some(near));
        assert_eq!(s.local_addr_for(addr("192.0.2.2:4000"), 3), None);
    }

    #[test]
    fn register_rejects_stale_or_equal_counter() {
        let mut s = RendezvousServer::new_unsigned(0);
        let n = node_id(&[1u8; 32]);
        let a = addr("10.0.0.1:41000");
        // First registration at counter 5 is accepted.
        s.handle(
            a,
            Message::Register {
                node: n,
                counter: 5,
            },
            0,
            now_secs(0),
        );
        assert!(s.is_registered(&n, 0), "counter 5 accepted");
        // Replay at counter 5 is rejected: a Lookup still resolves to the
        // ORIGINAL addr, proving the stale Register did not overwrite it.
        let a2 = addr("10.0.0.2:41000");
        s.handle(
            a2,
            Message::Register {
                node: n,
                counter: 5,
            },
            1,
            now_secs(1),
        );
        let out = s.handle(a, Message::Lookup { node: n }, 2, now_secs(2));
        match &out[0].1 {
            Message::PeerInfo { reflexive, .. } => assert_eq!(*reflexive, a),
            other => panic!("expected PeerInfo, got {other:?}"),
        }
        // Unauthenticated different source with a greater counter is rejected (GHSA-6h6h-828v-rr2w).
        s.handle(
            a2,
            Message::Register {
                node: n,
                counter: 6,
            },
            3,
            now_secs(3),
        );
        let out = s.handle(a, Message::Lookup { node: n }, 4, now_secs(4));
        match &out[0].1 {
            Message::PeerInfo { reflexive, .. } => assert_eq!(*reflexive, a),
            other => panic!("expected PeerInfo, got {other:?}"),
        }

        // Legitimate source advancing counter is accepted.
        s.handle(
            a,
            Message::Register {
                node: n,
                counter: 6,
            },
            5,
            now_secs(5),
        );
        let out = s.handle(a, Message::Lookup { node: n }, 6, now_secs(6));
        match &out[0].1 {
            Message::PeerInfo { reflexive, .. } => assert_eq!(*reflexive, a),
            other => panic!("expected PeerInfo, got {other:?}"),
        }
    }

    #[test]
    fn register_if_fresh_rejects_stale_and_same_counter() {
        let mut s = RendezvousServer::new_unsigned(0);
        let n = node_id(&[1u8; 32]);
        let a = addr("10.0.0.1:41000");
        // First-seen node: always accepted.
        assert!(s.register_if_fresh(n, 5, a, 0), "first-seen node accepted");
        // Equal counter: rejected as a replay, even at the SAME now_ms.
        assert!(
            !s.register_if_fresh(n, 5, a, 0),
            "equal counter at same now_ms is a replay"
        );
        // Lower counter: rejected as stale.
        assert!(!s.register_if_fresh(n, 4, a, 1), "lower counter is stale");
        // Strictly higher counter: accepted as a fresh refresh.
        assert!(
            s.register_if_fresh(n, 6, a, 2),
            "higher counter advances the registration"
        );
    }

    #[test]
    fn register_if_fresh_refuses_new_node_at_capacity() {
        let mut s = RendezvousServer::new_unsigned(0);
        for i in 0..MAX_REGISTRATIONS {
            let idx = u32::try_from(i).expect("index fits u32");
            let mut id = [0u8; 32];
            id[..4].copy_from_slice(&idx.to_be_bytes());
            let node = node_id(&id);
            assert!(
                s.register_if_fresh(node, 1, synth_addr(idx), 0),
                "filling to capacity must accept each distinct node"
            );
        }
        assert_eq!(s.regs.len(), MAX_REGISTRATIONS);

        // A brand-new node arriving while at capacity must be refused.
        let new_node = node_id(&[0xffu8; 32]);
        assert!(
            !s.register_if_fresh(new_node, 1, addr("198.51.100.50:9000"), 0),
            "new node over capacity must be refused"
        );
        assert_eq!(
            s.regs.len(),
            MAX_REGISTRATIONS,
            "map must not grow past the cap"
        );

        // An already-registered node's counter-advancing refresh must still
        // succeed while the table is at capacity.
        let mut existing_id = [0u8; 32];
        existing_id[..4].copy_from_slice(&0u32.to_be_bytes());
        let existing_node = node_id(&existing_id);
        assert!(
            s.register_if_fresh(existing_node, 2, synth_addr(0), 0),
            "existing node's refresh must still succeed at capacity"
        );
    }

    /// The TLS-front discriminator (`register_if_fresh_tls`) must never make a
    /// node visible on the UDP-servable `regs` map — a TLS-connected peer has
    /// no meaningful UDP reflexive addr, so leaking it in would hand out the
    /// synthetic `0.0.0.0:0` to a UDP `Lookup` (I4).
    #[test]
    fn register_if_fresh_tls_does_not_populate_regs() {
        let mut s = RendezvousServer::new_unsigned(0);
        let node = node_id(&[1u8; 32]);

        assert!(
            s.register_if_fresh_tls(node, 1, 0),
            "first-seen node on the TLS path is accepted"
        );

        // The UDP path must have no idea this node exists.
        let out = s.handle(
            addr("203.0.113.9:52000"),
            Message::Lookup { node },
            0,
            now_secs(0),
        );
        assert_eq!(
            out,
            vec![(addr("203.0.113.9:52000"), Message::NotFound { node })],
            "a TLS-only registration must not be visible to UDP Lookup"
        );
        assert!(
            !s.is_registered(&node, 0),
            "TLS registration must not count as a UDP-servable registration"
        );
    }

    /// The TLS freshness gate rejects a stale/equal counter and accepts a
    /// strictly-greater one (mirrors the UDP-path freshness, on `tls_seen`).
    #[test]
    fn register_if_fresh_tls_rejects_stale_and_accepts_advance() {
        let mut s = RendezvousServer::new_unsigned(0);
        let n = node_id(&[2u8; 32]);
        assert!(s.register_if_fresh_tls(n, 5, 0), "first-seen accepted");
        assert!(
            !s.register_if_fresh_tls(n, 5, 1),
            "equal counter rejected (replay)"
        );
        assert!(!s.register_if_fresh_tls(n, 3, 1), "lower counter rejected");
        assert!(
            s.register_if_fresh_tls(n, 6, 1),
            "strictly-greater counter accepted"
        );
    }

    /// `handle` returns nothing for messages the server only ever *sends*
    /// (client-bound), never receives.
    #[test]
    fn handle_ignores_server_bound_only_messages() {
        let mut s = RendezvousServer::new_unsigned(0);
        let n = node_id(&[3u8; 32]);
        let a = addr("10.0.0.9:40000");
        assert!(
            s.handle(
                a,
                Message::RelayDeliver {
                    src: n,
                    payload: vec![1, 2, 3]
                },
                0,
                now_secs(0),
            )
            .is_empty(),
            "RelayDeliver is server->client only"
        );
        assert!(
            s.handle(a, Message::NotFound { node: n }, 0, now_secs(0))
                .is_empty(),
            "NotFound is server->client only"
        );
    }

    /// A source's per-window message budget resets once `RATE_WINDOW_MS` has
    /// elapsed: a `Lookup` dropped while the window is full flows again after.
    #[test]
    fn rate_window_resets_after_interval() {
        let mut s = RendezvousServer::new_unsigned(0);
        let a = addr("10.0.0.5:40000");
        let n = node_id(&[4u8; 32]);
        // Exhaust the window at t=0 (Lookups return NotFound but still count).
        for _ in 0..MAX_MSGS_PER_WINDOW {
            s.handle(a, Message::Lookup { node: n }, 0, now_secs(0));
        }
        assert!(
            s.handle(a, Message::Lookup { node: n }, 0, now_secs(0))
                .is_empty(),
            "over budget within the window ⇒ dropped"
        );
        assert!(
            !s.handle(
                a,
                Message::Lookup { node: n },
                RATE_WINDOW_MS,
                now_secs(RATE_WINDOW_MS)
            )
            .is_empty(),
            "window reset after RATE_WINDOW_MS ⇒ reply flows again"
        );
    }

    #[test]
    fn rate_capacity_guard_blocks_new_source_but_services_existing() {
        let mut s = RendezvousServer::new_unsigned(0);
        // Pre-fill the rates map to capacity with dummy tracked sources via
        // direct field access (same module) -- a 131_072-iteration `handle`
        // loop would be needlessly slow; this exercises the same guard.
        for i in 0..MAX_RATE_ENTRIES {
            let idx = u32::try_from(i).expect("index fits u32");
            s.rates.insert(
                synth_addr(idx),
                Rate {
                    window_start_ms: 0,
                    count: 0,
                },
            );
        }
        assert_eq!(s.rates.len(), MAX_RATE_ENTRIES);

        let a = node_id(&[1u8; 32]);

        // A brand-new source arriving while at capacity must be treated as
        // rate-limited (dropped) rather than growing the map further. Without
        // the capacity guard this Lookup would be serviced (regs is empty,
        // so it would return a NotFound reply) and the map would grow past
        // the cap.
        let new_src = addr("198.51.100.50:9000");
        let out = s.handle(new_src, Message::Lookup { node: a }, 0, now_secs(0));
        assert!(out.is_empty(), "new source over capacity must be dropped");
        assert_eq!(
            s.rates.len(),
            MAX_RATE_ENTRIES,
            "map must not grow past the cap"
        );

        // An already-tracked source must still be serviced normally even
        // while the map is at capacity.
        let existing_src = synth_addr(0);
        let out = s.handle(existing_src, Message::Lookup { node: a }, 0, now_secs(0));
        assert!(
            !out.is_empty(),
            "already-tracked source must still be serviced"
        );
    }

    // ── #37 task 2: RegisterSigned verification + rooted/rootless mode ──

    /// A fixed, deterministic CA signing key shared by every helper below.
    /// `valid_registration` and `registration_for_other_member` each need to
    /// mint an INDEPENDENTLY-signed cert under the SAME trusted CA (so a
    /// squatting attempt has a genuinely valid cert chain, just a mismatched
    /// `node_id`), and threading a real private key through the brief's
    /// `registration_for_other_member(ca_pub, ..)` signature (public key
    /// only) isn't possible — a deterministic shared key sidesteps that
    /// without changing the helper signatures.
    fn ca_signing_key() -> SigningKey {
        SigningKey::from_bytes(&[0x42u8; 32])
    }

    /// Mint a CA-signed `Cert` for `member_pubkey`/`member_sign_pub`, wide
    /// open (`not_before: 0, not_after: u64::MAX`) so it validates under any
    /// `now_secs` these tests use (mirrors `bin/yipd/src/peer_manager.rs`'s
    /// `mk_cert` test helper).
    fn mk_cert(
        ca: &SigningKey,
        member_pubkey: [u8; 32],
        member_sign_pub: [u8; 32],
        network_id: [u8; 16],
    ) -> Cert {
        let mut c = Cert {
            version: 1,
            member_pubkey,
            member_sign_pubkey: member_sign_pub,
            network_id,
            not_before: 0,
            not_after: u64::MAX,
            tags: vec![],
            ca_sig: [0u8; 64],
        };
        c.ca_sig = ca
            .sign(&yip_membership::cert::cert_signing_body(&c))
            .to_bytes();
        c
    }

    /// Build and sign a `Record` whose `node_id` correctly derives from
    /// `cert.member_pubkey` (mirrors `bin/yipd/src/membership.rs`'s
    /// `build_signed_record` test helper).
    fn build_signed_record(
        cert: Cert,
        endpoints: Vec<SocketAddr>,
        seq: u64,
        member_sign_priv: &[u8; 32],
    ) -> Record {
        let mut r = Record {
            node_id: node_id(&cert.member_pubkey),
            cert,
            endpoints,
            seq,
            tags: Vec::new(),
            sig: [0u8; 64],
        };
        let body = yip_membership::record::record_signing_body(&r);
        r.sig = yip_membership::record::sign(&body, member_sign_priv);
        r
    }

    /// Mint a fresh, validly-signed `Record` under a fresh member key,
    /// plus the CA pubkey/network_id needed to verify it and the reflexive
    /// `SocketAddr` the registration arrives from.
    fn valid_registration() -> ([u8; 32], [u8; 16], Record, SocketAddr) {
        let ca = ca_signing_key();
        let ca_pub = ca.verifying_key().to_bytes();
        let network_id = [7u8; 16];
        let member_pub = [1u8; 32];
        let member_sign_key = SigningKey::generate(&mut UnwrapErr(SysRng));
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();
        let cert = mk_cert(&ca, member_pub, member_sign_pub, network_id);
        let member_sign_priv: [u8; 32] = member_sign_key.to_bytes();
        let rec = build_signed_record(cert, vec![addr("192.0.2.1:9")], 1, &member_sign_priv);
        (ca_pub, network_id, rec, addr("198.51.100.42:41000"))
    }

    /// Mint a Record signed by a DIFFERENT (but still validly CA-issued)
    /// member key that CLAIMS `claim_node_id` — the target's node_id —
    /// rather than the one that actually derives from its own
    /// `cert.member_pubkey`. A genuinely valid cert chain and a genuinely
    /// valid signature, but `record.node_id != node_id(cert.member_pubkey)`:
    /// exactly the squatting case `Record::verify` closes. `seq` is set
    /// STRICTLY GREATER than the victim's so `register_if_fresh`'s
    /// freshness gate alone would have accepted this record — isolating
    /// that it's the node_id-binding check in `verify`, not staleness, that
    /// saves the victim.
    fn registration_for_other_member(
        ca_pub: [u8; 32],
        network_id: [u8; 16],
        claim_node_id: NodeId,
    ) -> Record {
        let ca = ca_signing_key();
        assert_eq!(
            ca.verifying_key().to_bytes(),
            ca_pub,
            "test helper CA must match the CA `valid_registration` used"
        );
        let attacker_pub = [2u8; 32]; // distinct from valid_registration's member
        let attacker_sign_key = SigningKey::generate(&mut UnwrapErr(SysRng));
        let attacker_sign_pub = attacker_sign_key.verifying_key().to_bytes();
        let cert = mk_cert(&ca, attacker_pub, attacker_sign_pub, network_id);
        let mut r = Record {
            node_id: claim_node_id, // squatting: claims someone else's node_id
            cert,
            endpoints: vec![addr("203.0.113.66:9")],
            seq: 2, // > victim's seq (1)
            tags: Vec::new(),
            sig: [0u8; 64],
        };
        let body = yip_membership::record::record_signing_body(&r);
        let attacker_sign_priv: [u8; 32] = attacker_sign_key.to_bytes();
        r.sig = yip_membership::record::sign(&body, &attacker_sign_priv);
        r
    }

    #[test]
    fn rooted_server_accepts_valid_signed_register_and_serves_it() {
        let (ca_pub, network_id, rec, member_src) = valid_registration();
        let mut s = RendezvousServer::new_with_roots(0, vec![ca_pub], network_id);
        let _ = s.handle(
            member_src,
            Message::RegisterSigned {
                record: rec.clone(),
            },
            0,
            now_secs(0),
        );
        let out = s.handle(
            addr("203.0.113.9:5"),
            Message::Lookup { node: rec.node_id },
            10,
            now_secs(10),
        );
        assert!(out.iter().any(|(_, m)| matches!(m,
            Message::PeerInfo { reflexive, record: Some(r), .. }
                if *reflexive == member_src && r.node_id == rec.node_id)));
    }

    #[test]
    fn rooted_server_rejects_forged_signature() {
        let (ca_pub, network_id, mut rec, member_src) = valid_registration();
        rec.sig[0] ^= 0xFF; // corrupt the signature
        let mut s = RendezvousServer::new_with_roots(0, vec![ca_pub], network_id);
        let _ = s.handle(
            member_src,
            Message::RegisterSigned {
                record: rec.clone(),
            },
            0,
            now_secs(0),
        );
        // Not stored → lookup yields NotFound.
        let out = s.handle(
            addr("203.0.113.9:5"),
            Message::Lookup { node: rec.node_id },
            10,
            now_secs(10),
        );
        assert!(out
            .iter()
            .all(|(_, m)| !matches!(m, Message::PeerInfo { .. })));
    }

    #[test]
    fn rooted_server_rejects_overwrite_by_non_holder() {
        // Victim registers; attacker sends RegisterSigned for the victim's
        // node_id signed by a DIFFERENT (valid-CA) member key → node_id !=
        // node_id(attacker cert) → rejected.
        let (ca_pub, network_id, victim, victim_src) = valid_registration();
        let attacker = registration_for_other_member(ca_pub, network_id, victim.node_id);
        let mut s = RendezvousServer::new_with_roots(0, vec![ca_pub], network_id);
        let _ = s.handle(
            victim_src,
            Message::RegisterSigned {
                record: victim.clone(),
            },
            0,
            now_secs(0),
        );
        let _ = s.handle(
            addr("203.0.113.66:9"),
            Message::RegisterSigned { record: attacker },
            1,
            now_secs(1),
        );
        let out = s.handle(
            addr("203.0.113.9:5"),
            Message::Lookup {
                node: victim.node_id,
            },
            2,
            now_secs(2),
        );
        assert!(
            out.iter()
                .any(|(_, m)| matches!(m, Message::PeerInfo { reflexive, .. } if *reflexive == victim_src)),
            "victim's real registration must survive the overwrite attempt"
        );
    }

    #[test]
    fn rooted_server_drops_legacy_unsigned_register() {
        let (ca_pub, network_id, _rec, _src) = valid_registration();
        let mut s = RendezvousServer::new_with_roots(0, vec![ca_pub], network_id);
        let _ = s.handle(
            addr("203.0.113.66:9"),
            Message::Register {
                node: [1u8; 16],
                counter: 9,
            },
            0,
            now_secs(0),
        );
        let out = s.handle(
            addr("203.0.113.9:5"),
            Message::Lookup { node: [1u8; 16] },
            1,
            now_secs(1),
        );
        assert!(
            out.iter()
                .all(|(_, m)| !matches!(m, Message::PeerInfo { .. })),
            "a rooted (mesh) server must not accept unsigned registrations"
        );
    }

    /// GHSA-6h6h-828v-rr2w: anyone could claim a new or expired node id.
    #[test]
    fn a_rootless_server_refuses_unsigned_registrations_by_default() {
        let mut s = RendezvousServer::new(0);
        let node = [1u8; 16];
        let from = addr("198.51.100.7:41000");
        let register = Message::Register { node, counter: 1 };
        assert!(s.handle(from, register, 0, now_secs(0)).is_empty());
        assert!(!s.is_registered(&node, 1));
        let out = s.handle(
            addr("203.0.113.9:5"),
            Message::Lookup { node },
            1,
            now_secs(1),
        );
        assert!(!out
            .iter()
            .any(|(_, m)| matches!(m, Message::PeerInfo { .. })));
    }

    #[test]
    fn a_rootless_server_accepts_unsigned_registrations_if_told_to() {
        let mut s = RendezvousServer::new_unsigned(0); // no roots
        let a = [1u8; 16];
        let _ = s.handle(
            addr("198.51.100.7:41000"),
            Message::Register {
                node: a,
                counter: 1,
            },
            0,
            now_secs(0),
        );
        let out = s.handle(
            addr("203.0.113.9:5"),
            Message::Lookup { node: a },
            1,
            now_secs(1),
        );
        assert!(out
            .iter()
            .any(|(_, m)| matches!(m, Message::PeerInfo { .. })));
    }

    #[test]
    fn test_rootless_register_prevents_unauthenticated_takeover_and_relay_spoofing() {
        let mut s = RendezvousServer::new_unsigned(0);
        let victim = [0x55u8; 16];
        let legitimate_addr = addr("198.51.100.10:41000");
        let attacker_addr = addr("203.0.113.99:55555");
        let dest_addr = addr("192.0.2.20:50000");
        let dest_node = [0x77u8; 16];

        // 1. Legitimate node registers identity `victim`
        let _ = s.handle(
            legitimate_addr,
            Message::Register {
                node: victim,
                counter: 1,
            },
            0,
            now_secs(0),
        );
        // Destination node registers
        let _ = s.handle(
            dest_addr,
            Message::Register {
                node: dest_node,
                counter: 1,
            },
            0,
            now_secs(0),
        );

        // Lookup confirms legitimate address
        let lookup_orig = s.handle(
            attacker_addr,
            Message::Lookup { node: victim },
            1,
            now_secs(1),
        );
        assert!(lookup_orig.iter().any(|(_, m)| matches!(
            m,
            Message::PeerInfo {
                node,
                reflexive,
                ..
            } if *node == victim && *reflexive == legitimate_addr
        )));

        // 2. Attacker attempts to overwrite `victim` registration with higher counter (GHSA-6h6h-828v-rr2w)
        let hijack_resp = s.handle(
            attacker_addr,
            Message::Register {
                node: victim,
                counter: 999999,
            },
            2,
            now_secs(2),
        );
        assert!(hijack_resp.is_empty());

        // Lookup still returns the legitimate node address, NOT the attacker address
        let lookup_after = s.handle(dest_addr, Message::Lookup { node: victim }, 3, now_secs(3));
        assert!(lookup_after.iter().any(|(_, m)| matches!(
            m,
            Message::PeerInfo {
                node,
                reflexive,
                ..
            } if *node == victim && *reflexive == legitimate_addr
        )));

        // 3. Attacker attempts to spoof RelaySend claiming src=victim from attacker_addr
        let spoofed_relay = s.handle(
            attacker_addr,
            Message::RelaySend {
                src: victim,
                dst: dest_node,
                payload: b"forged payload".to_vec(),
            },
            4,
            now_secs(4),
        );
        assert!(
            spoofed_relay.is_empty(),
            "spoofed RelaySend from unverified endpoint must be dropped"
        );

        // Legitimate relay from legitimate_addr succeeds
        let legit_relay = s.handle(
            legitimate_addr,
            Message::RelaySend {
                src: victim,
                dst: dest_node,
                payload: b"legitimate payload".to_vec(),
            },
            5,
            now_secs(5),
        );
        assert_eq!(legit_relay.len(), 1);
        assert_eq!(legit_relay[0].0, dest_addr);
        assert_eq!(
            legit_relay[0].1,
            Message::RelayDeliver {
                src: victim,
                payload: b"legitimate payload".to_vec()
            }
        );
    }

    #[test]
    fn register_signed_rejects_historical_stale_record() {
        let (ca_pub, network_id, _rec, member_src) = valid_registration();
        let mut s = RendezvousServer::new_with_roots(0, vec![ca_pub], network_id);
        let now_s: u64 = 1_700_000_000;
        let now_wall_ms = now_s.saturating_mul(1000);
        let stale_seq = now_wall_ms.saturating_sub(600_000);

        // Mint a record with stale_seq
        let ca = ca_signing_key();
        let member_pub = [1u8; 32];
        let member_sign_key = SigningKey::generate(&mut UnwrapErr(SysRng));
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();
        let cert = mk_cert(&ca, member_pub, member_sign_pub, network_id);
        let member_sign_priv: [u8; 32] = member_sign_key.to_bytes();
        let stale_rec = build_signed_record(
            cert,
            vec![addr("192.0.2.1:9")],
            stale_seq,
            &member_sign_priv,
        );

        let out = s.handle(
            member_src,
            Message::RegisterSigned {
                record: stale_rec.clone(),
            },
            1_000,
            now_s,
        );
        assert!(out.is_empty(), "stale register produces no reply");

        let lookup = s.handle(
            addr("203.0.113.9:5"),
            Message::Lookup {
                node: stale_rec.node_id,
            },
            1_010,
            now_s,
        );
        assert_eq!(
            lookup,
            vec![(
                addr("203.0.113.9:5"),
                Message::NotFound {
                    node: stale_rec.node_id
                }
            )],
            "stale registration must yield NotFound"
        );
    }

    #[test]
    fn register_signed_rejects_post_ttl_replay_after_sweep() {
        let (ca_pub, network_id, _, _) = valid_registration();
        let mut s = RendezvousServer::new_with_roots(0, vec![ca_pub], network_id);
        let now_s: u64 = 1_700_000_000;
        let now_wall_ms = now_s.saturating_mul(1000);

        // 1. Initial valid registration at seq = now_wall_ms
        let ca = ca_signing_key();
        let member_pub = [1u8; 32];
        let member_sign_key = SigningKey::generate(&mut UnwrapErr(SysRng));
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();
        let cert = mk_cert(&ca, member_pub, member_sign_pub, network_id);
        let member_sign_priv: [u8; 32] = member_sign_key.to_bytes();
        let rec = build_signed_record(
            cert,
            vec![addr("192.0.2.1:9")],
            now_wall_ms,
            &member_sign_priv,
        );

        let member_src = addr("198.51.100.42:41000");
        let _ = s.handle(
            member_src,
            Message::RegisterSigned {
                record: rec.clone(),
            },
            0,
            now_s,
        );

        let lookup1 = s.handle(
            addr("203.0.113.9:5"),
            Message::Lookup { node: rec.node_id },
            10,
            now_s,
        );
        assert!(lookup1.iter().any(|(_, m)| matches!(m,
            Message::PeerInfo { reflexive, record: Some(r), .. }
                if *reflexive == member_src && r.node_id == rec.node_id)));

        // 2. Advance time by 600s, sweep
        s.sweep(600_000);
        let lookup_swept = s.handle(
            addr("203.0.113.9:5"),
            Message::Lookup { node: rec.node_id },
            600_001,
            now_s + 600,
        );
        assert_eq!(
            lookup_swept,
            vec![(
                addr("203.0.113.9:5"),
                Message::NotFound { node: rec.node_id }
            )]
        );

        // 3. Attacker replays original record from a different address
        let attacker_src = addr("203.0.113.66:9");
        let out = s.handle(
            attacker_src,
            Message::RegisterSigned {
                record: rec.clone(),
            },
            600_002,
            now_s + 600,
        );
        assert!(out.is_empty());

        let lookup2 = s.handle(
            addr("203.0.113.9:5"),
            Message::Lookup { node: rec.node_id },
            600_003,
            now_s + 600,
        );
        assert_eq!(
            lookup2,
            vec![(
                addr("203.0.113.9:5"),
                Message::NotFound { node: rec.node_id }
            )],
            "replayed registration after sweep must yield NotFound"
        );
    }

    #[test]
    fn register_signed_rejects_future_seq_record() {
        let (ca_pub, network_id, _rec, member_src) = valid_registration();
        let mut s = RendezvousServer::new_with_roots(0, vec![ca_pub], network_id);
        let now_s: u64 = 1_700_000_000;
        let now_wall_ms = now_s.saturating_mul(1000);
        // Mint a record with sequence 10 minutes in the future (beyond 300s skew)
        let future_seq = now_wall_ms + 600_000;

        let ca = ca_signing_key();
        let member_pub = [1u8; 32];
        let member_sign_key = SigningKey::generate(&mut UnwrapErr(SysRng));
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();
        let cert = mk_cert(&ca, member_pub, member_sign_pub, network_id);
        let member_sign_priv: [u8; 32] = member_sign_key.to_bytes();
        let future_rec = build_signed_record(
            cert,
            vec![addr("192.0.2.1:9")],
            future_seq,
            &member_sign_priv,
        );

        let out = s.handle(
            member_src,
            Message::RegisterSigned {
                record: future_rec.clone(),
            },
            1_000,
            now_s,
        );
        assert!(out.is_empty(), "future seq register produces no reply");

        let lookup = s.handle(
            addr("203.0.113.9:5"),
            Message::Lookup {
                node: future_rec.node_id,
            },
            1_010,
            now_s,
        );
        assert_eq!(
            lookup,
            vec![(
                addr("203.0.113.9:5"),
                Message::NotFound {
                    node: future_rec.node_id
                }
            )],
            "future seq record must not be registered"
        );
    }

    #[test]
    fn test_server_handle_register_auth() {
        let mut s = RendezvousServer::new_unsigned(0);
        let src = addr("198.51.100.7:41000");
        let node = [42u8; 16];
        let counter = 1234u64;
        let mac = [0x99u8; 16];
        let msg = Message::RegisterAuth { node, counter, mac };
        let out = s.handle(src, msg, 100, 10);
        assert!(
            out.is_empty(),
            "RegisterAuth over UDP must be silently dropped"
        );

        // Verify that the node is NOT registered and lookup returns NotFound
        assert!(!s.is_registered(&node, 100));
        let lookup_src = addr("203.0.113.9:52000");
        let lookup_out = s.handle(lookup_src, Message::Lookup { node }, 200, 10);
        assert_eq!(lookup_out, vec![(lookup_src, Message::NotFound { node })]);
    }

    #[test]
    fn test_server_forwarded_handle() {
        let s = RendezvousServer::new_unsigned(0);
        assert_eq!(s.forwarded_count(), 0);
        let handle = s.forwarded_handle();
        handle.fetch_add(5, Ordering::Relaxed);
        assert_eq!(s.forwarded_count(), 5);
        s.record_relay_forward();
        assert_eq!(s.forwarded_count(), 6);
    }

    #[test]
    #[expect(deprecated)]
    fn test_server_roots_cfg_getter() {
        let s_rootless = RendezvousServer::new_unsigned(0);
        assert!(s_rootless.roots_cfg().is_none());
        assert!(!s_rootless.is_rooted());

        let ca_pubs = vec![[7u8; 32]];
        let net_id = [9u8; 16];
        let s_rooted = RendezvousServer::new_with_roots(0, ca_pubs.clone(), net_id);
        let roots = s_rooted.roots_cfg().expect("roots_cfg should be Some");
        assert_eq!(roots.0, ca_pubs);
        assert_eq!(roots.1, net_id);
        assert!(s_rooted.is_rooted());
        assert_eq!(s_rooted.network_ids(), vec![net_id]);
        assert_eq!(s_rooted.network_roots(&net_id), Some(ca_pubs.as_slice()));

        let multi = RendezvousServer::new_multi_network(0, HashMap::new(), false);
        assert!(multi.is_rooted(), "rooted is a mode, not 'has roots'");
        assert!(multi.roots_cfg().is_none());
    }

    // ── #382: many networks on one relay ──

    /// A member of `network_id` whose cert is signed by the CA `ca_seed`.
    /// Returns the CA pubkey and a fresh signed record (seq = `seq`).
    fn member_of(
        ca_seed: u8,
        network_id: [u8; 16],
        member_seed: u8,
        seq: u64,
    ) -> ([u8; 32], Record) {
        let ca = SigningKey::from_bytes(&[ca_seed; 32]);
        let member_sign_key = SigningKey::from_bytes(&[member_seed; 32]);
        let cert = mk_cert(
            &ca,
            [member_seed; 32],
            member_sign_key.verifying_key().to_bytes(),
            network_id,
        );
        let rec = build_signed_record(cert, vec![], seq, &member_sign_key.to_bytes());
        (ca.verifying_key().to_bytes(), rec)
    }

    const NET_A: [u8; 16] = [0xaa; 16];
    const NET_B: [u8; 16] = [0xbb; 16];

    /// A two-network relay with one member registered in each.
    fn two_network_relay() -> (RendezvousServer, Record, SocketAddr, Record, SocketAddr) {
        let (ca_a, rec_a) = member_of(1, NET_A, 11, 1);
        let (ca_b, rec_b) = member_of(2, NET_B, 22, 1);
        let mut roots = HashMap::new();
        roots.insert(NET_A, vec![ca_a]);
        roots.insert(NET_B, vec![ca_b]);
        let mut s = RendezvousServer::new_multi_network(0, roots, false);
        let (src_a, src_b) = (addr("198.51.100.1:1000"), addr("198.51.100.2:2000"));
        s.handle(
            src_a,
            Message::RegisterSigned {
                record: rec_a.clone(),
            },
            0,
            0,
        );
        s.handle(
            src_b,
            Message::RegisterSigned {
                record: rec_b.clone(),
            },
            0,
            0,
        );
        (s, rec_a, src_a, rec_b, src_b)
    }

    #[test]
    fn multi_network_relay_accepts_members_of_every_configured_network() {
        let (s, rec_a, _, rec_b, _) = two_network_relay();
        assert!(s.is_registered(&rec_a.node_id, 1));
        assert!(s.is_registered(&rec_b.node_id, 1));
    }

    #[test]
    fn record_for_an_unconfigured_network_or_forged_network_claim_is_rejected() {
        let (mut s, ..) = two_network_relay();
        // A real CA for a network the relay does not serve.
        let (_, rec_c) = member_of(3, [0xcc; 16], 33, 1);
        s.handle(
            addr("198.51.100.3:3000"),
            Message::RegisterSigned {
                record: rec_c.clone(),
            },
            0,
            0,
        );
        assert!(!s.is_registered(&rec_c.node_id, 1));
        // A cert signed by A's CA that claims network B.
        let (_, forged) = member_of(1, NET_B, 44, 1);
        s.handle(
            addr("198.51.100.4:4000"),
            Message::RegisterSigned {
                record: forged.clone(),
            },
            0,
            0,
        );
        assert!(
            !s.is_registered(&forged.node_id, 1),
            "B's roots must not accept A's CA"
        );
    }

    #[test]
    fn lookup_and_relay_never_cross_networks() {
        let (mut s, rec_a, src_a, rec_b, src_b) = two_network_relay();
        let a2_src = addr("198.51.100.5:5000");
        let (_, rec_a2) = member_of(1, NET_A, 55, 1);
        s.handle(
            a2_src,
            Message::RegisterSigned {
                record: rec_a2.clone(),
            },
            0,
            0,
        );

        // Same network: served, with a punch hint to the target.
        let out = s.handle(
            a2_src,
            Message::Lookup {
                node: rec_a.node_id,
            },
            1,
            0,
        );
        assert!(out.iter().any(|(d, m)| *d == a2_src
            && matches!(m, Message::PeerInfo { reflexive, .. } if *reflexive == src_a)));
        // Other network: indistinguishable from an unknown node, no hint sent.
        let out = s.handle(
            a2_src,
            Message::Lookup {
                node: rec_b.node_id,
            },
            1,
            0,
        );
        assert_eq!(
            out,
            vec![(
                a2_src,
                Message::NotFound {
                    node: rec_b.node_id
                }
            )]
        );

        let relay = |s: &mut RendezvousServer, from, src, dst| {
            s.handle(
                from,
                Message::RelaySend {
                    src,
                    dst,
                    payload: vec![1, 2, 3],
                },
                2,
                0,
            )
        };
        assert_eq!(
            relay(&mut s, a2_src, rec_a2.node_id, rec_a.node_id).len(),
            1
        );
        assert!(relay(&mut s, a2_src, rec_a2.node_id, rec_b.node_id).is_empty());
        assert!(relay(&mut s, src_b, rec_b.node_id, rec_a.node_id).is_empty());
        assert_eq!(s.forwarded_count(), 1);
    }

    #[test]
    fn register_if_fresh_signed_accepts_fresh_and_rejects_replays_unscoped() {
        let mut s = RendezvousServer::new_unsigned(0);
        let node = node_id(&[5u8; 32]);
        assert!(s.register_if_fresh_signed(node, 5, addr("192.0.2.5:5"), 0));
        assert!(!s.register_if_fresh_signed(node, 5, addr("192.0.2.5:5"), 1));
        // Signed refreshes may roam to a new address.
        assert!(s.register_if_fresh_signed(node, 6, addr("192.0.2.6:6"), 2));
        assert!(s.is_registered(&node, 3));
    }

    #[test]
    fn roaming_drops_the_old_address_from_the_index() {
        let (mut s, rec_a, src_a, ..) = two_network_relay();
        let (_, moved) = member_of(1, NET_A, 11, 2);
        let new_src = addr("198.51.100.99:9999");
        s.handle(new_src, Message::RegisterSigned { record: moved }, 1, 0);
        assert!(
            !s.addr_index.contains_key(&src_a),
            "old address must not linger"
        );
        assert_eq!(
            s.addr_index.get(&new_src),
            Some(&(Some(NET_A), rec_a.node_id))
        );
        // A refresh from the same address keeps its entry.
        let (_, again) = member_of(1, NET_A, 11, 3);
        s.handle(new_src, Message::RegisterSigned { record: again }, 2, 0);
        assert_eq!(
            s.addr_index.get(&new_src),
            Some(&(Some(NET_A), rec_a.node_id))
        );
    }

    #[test]
    fn sweep_and_remove_network_keep_live_index_entries() {
        let (mut s, _, src_a, rec_b, src_b) = two_network_relay();
        s.sweep(1);
        assert_eq!(s.addr_index.len(), 2, "nothing expired, nothing dropped");
        assert_eq!(
            s.addr_index.get(&src_b),
            Some(&(Some(NET_B), rec_b.node_id))
        );
        s.remove_network(&NET_A);
        assert!(!s.addr_index.contains_key(&src_a));
        assert_eq!(
            s.addr_index.get(&src_b),
            Some(&(Some(NET_B), rec_b.node_id))
        );
        s.sweep(REG_TTL_MS + 1);
        assert!(
            s.addr_index.is_empty(),
            "expired registrations leave the index"
        );
    }

    #[test]
    fn an_expired_requester_is_unregistered_even_before_sweep() {
        let (ca_a, rec_a) = member_of(1, NET_A, 11, 1);
        let (_, rec_a2) = member_of(1, NET_A, 12, 1);
        let mut roots = HashMap::new();
        roots.insert(NET_A, vec![ca_a]);
        let mut s = RendezvousServer::new_multi_network(0, roots, false);
        let (src_a, src_a2) = (addr("198.51.100.1:1000"), addr("198.51.100.2:2000"));
        // The requester registered at 0 (expires at REG_TTL_MS); the target
        // registered later, so it is still live at the boundary.
        s.handle(src_a, Message::RegisterSigned { record: rec_a }, 0, 0);
        s.handle(
            src_a2,
            Message::RegisterSigned {
                record: rec_a2.clone(),
            },
            1_000,
            0,
        );
        let live = s.handle(
            src_a,
            Message::Lookup {
                node: rec_a2.node_id,
            },
            REG_TTL_MS - 1,
            0,
        );
        assert!(live
            .iter()
            .any(|(_, m)| matches!(m, Message::PeerInfo { .. })));
        let expired = s.handle(
            src_a,
            Message::Lookup {
                node: rec_a2.node_id,
            },
            REG_TTL_MS,
            0,
        );
        assert_eq!(
            expired,
            vec![(
                src_a,
                Message::NotFound {
                    node: rec_a2.node_id
                }
            )]
        );
    }

    // ── #385: limits ──

    fn small_limits() -> Limits {
        Limits {
            max_registrations: 6,
            max_per_network: 2,
            max_unsigned: 2,
            max_networks: 2,
        }
    }

    fn register_signed(
        s: &mut RendezvousServer,
        ca: u8,
        net: [u8; 16],
        member: u8,
        seq: u64,
        now: u64,
    ) -> NodeId {
        let (_, rec) = member_of(ca, net, member, seq);
        let node = rec.node_id;
        let src = SocketAddr::from(([198, 51, 100, member], 1000));
        s.handle(src, Message::RegisterSigned { record: rec }, now, 0);
        node
    }

    #[test]
    fn a_full_network_cannot_lock_out_other_networks() {
        let (ca_a, _) = member_of(1, NET_A, 1, 1);
        let (ca_b, _) = member_of(2, NET_B, 1, 1);
        let roots = HashMap::from([(NET_A, vec![ca_a]), (NET_B, vec![ca_b])]);
        let mut s =
            RendezvousServer::new_multi_network(0, roots, false).with_limits(small_limits());
        let a1 = register_signed(&mut s, 1, NET_A, 11, 1, 0);
        register_signed(&mut s, 1, NET_A, 12, 1, 0);
        let a3 = register_signed(&mut s, 1, NET_A, 13, 1, 0);
        assert_eq!(s.registrations_in(Some(NET_A)), 2, "quota caps network A");
        assert!(!s.is_registered(&a3, 1));
        let b1 = register_signed(&mut s, 2, NET_B, 21, 1, 0);
        assert!(s.is_registered(&b1, 1), "network B still registers");
        // A refresh of an existing member at quota always passes.
        register_signed(&mut s, 1, NET_A, 11, 2, 30_000);
        assert!(
            s.is_registered(&a1, REG_TTL_MS + 1),
            "refresh extended the registration"
        );
    }

    #[test]
    fn total_and_unsigned_caps_refuse_new_ids_only() {
        let mut s = RendezvousServer::new_unsigned(0).with_limits(Limits {
            max_registrations: 3,
            max_unsigned: 2,
            ..Limits::default()
        });
        let ids: Vec<NodeId> = (1..=3u8).map(|i| node_id(&[i; 32])).collect();
        for (i, id) in ids.iter().enumerate() {
            let src = SocketAddr::from(([192, 0, 2, u8::try_from(i).unwrap()], 1));
            s.handle(
                src,
                Message::Register {
                    node: *id,
                    counter: 1,
                },
                0,
                0,
            );
        }
        assert_eq!(s.registrations_in(None), 2);
        assert!(
            !s.is_registered(&ids[2], 1),
            "unsigned quota refuses the third"
        );
        // Existing ids still refresh.
        let src0 = SocketAddr::from(([192, 0, 2, 0], 1));
        assert!(s.register_if_fresh(ids[0], 2, src0, 1));

        let mut t = RendezvousServer::new_unsigned(0).with_limits(Limits {
            max_registrations: 1,
            ..Limits::default()
        });
        assert!(t.register_if_fresh(ids[0], 1, src0, 0));
        assert!(!t.register_if_fresh(ids[1], 1, SocketAddr::from(([192, 0, 2, 9], 1)), 0));
        assert_eq!(t.limits().max_registrations, 1);
    }

    #[test]
    fn expiry_and_network_removal_free_quota() {
        let (ca_a, _) = member_of(1, NET_A, 1, 1);
        let roots = HashMap::from([(NET_A, vec![ca_a])]);
        let mut s =
            RendezvousServer::new_multi_network(0, roots, false).with_limits(small_limits());
        register_signed(&mut s, 1, NET_A, 11, 1, 0);
        register_signed(&mut s, 1, NET_A, 12, 1, 0);
        // Still counted until swept.
        let late = register_signed(&mut s, 1, NET_A, 13, 1, REG_TTL_MS + 1);
        assert!(!s.is_registered(&late, REG_TTL_MS + 2));
        s.sweep(REG_TTL_MS + 1);
        assert_eq!(s.registrations_in(Some(NET_A)), 0);
        let late = register_signed(&mut s, 1, NET_A, 13, 2, REG_TTL_MS + 2);
        assert!(s.is_registered(&late, REG_TTL_MS + 3));
        assert_eq!(s.registrations_in(Some(NET_A)), 1);
        // A partial sweep only uncounts what expired.
        register_signed(&mut s, 1, NET_A, 14, 2, REG_TTL_MS + 50);
        s.sweep(2 * REG_TTL_MS + 3);
        assert_eq!(s.registrations_in(Some(NET_A)), 1);
        s.remove_network(&NET_A);
        assert_eq!(s.registrations_in(Some(NET_A)), 0);
    }

    #[test]
    fn max_networks_refuses_new_networks_but_allows_key_rotation() {
        let mut s = RendezvousServer::new_multi_network(0, HashMap::new(), false)
            .with_limits(small_limits());
        assert!(s.set_network_roots([1; 16], vec![[1; 32]]));
        assert!(s.set_network_roots([2; 16], vec![[2; 32]]));
        assert!(
            !s.set_network_roots([3; 16], vec![[3; 32]]),
            "third network refused"
        );
        assert_eq!(s.network_ids(), vec![[1; 16], [2; 16]]);
        assert!(
            s.set_network_roots([2; 16], vec![[9; 32]]),
            "rotating keys always works"
        );
        assert_eq!(s.network_roots(&[2; 16]), Some(&[[9u8; 32]][..]));
        s.remove_network(&[1; 16]);
        assert!(
            s.set_network_roots([3; 16], vec![[3; 32]]),
            "room after a removal"
        );
    }

    #[test]
    fn sweep_gives_back_memory_after_a_burst() {
        let mut s = RendezvousServer::new_unsigned(0);
        for i in 0..20_000u32 {
            s.handle(synth_addr(i), Message::Lookup { node: [0; 16] }, 0, 0);
        }
        let burst = s.rates.capacity();
        assert!(burst >= 20_000);
        s.sweep(RATE_WINDOW_MS + 1);
        assert!(s.rates.is_empty());
        assert!(
            s.rates.capacity() < burst / 4,
            "capacity {} after sweep",
            s.rates.capacity()
        );
        assert_eq!(
            sparse_shrink_target(0, 1024),
            None,
            "at the minimum: left alone"
        );
        assert_eq!(sparse_shrink_target(0, 1025), Some(512));
        assert_eq!(sparse_shrink_target(256, 1025), Some(512));
        assert_eq!(
            sparse_shrink_target(257, 1028),
            None,
            "exactly a quarter is not sparse"
        );
        assert_eq!(sparse_shrink_target(256, 1028), Some(512));
        assert_eq!(sparse_shrink_target(300, 2000), Some(600));
        assert_eq!(sparse_shrink_target(1000, 4000), None);
        assert_eq!(sparse_shrink_target(999, 4000), Some(1998));
        // A small table is left alone.
        let mut small = HashMap::with_capacity(500);
        small.insert(1u8, ());
        let cap = small.capacity();
        shrink_if_sparse(&mut small);
        assert_eq!(small.capacity(), cap);
        // A busy table is left alone.
        let mut busy: HashMap<u32, ()> = (0..3000).map(|i| (i, ())).collect();
        let cap = busy.capacity();
        shrink_if_sparse(&mut busy);
        assert_eq!(busy.capacity(), cap);
    }

    /// Where a lookup from a fellow member of `net` sends you for `node`.
    fn reflexive_of(
        s: &mut RendezvousServer,
        asker: SocketAddr,
        node: NodeId,
        now: u64,
    ) -> Option<SocketAddr> {
        s.handle(asker, Message::Lookup { node }, now, 0)
            .into_iter()
            .find_map(|(_, m)| match m {
                Message::PeerInfo { reflexive, .. } => Some(reflexive),
                _ => None,
            })
    }

    fn cache_relay() -> (RendezvousServer, Record, SocketAddr, SocketAddr) {
        let (ca_a, rec) = member_of(1, NET_A, 11, 1);
        let roots = HashMap::from([(NET_A, vec![ca_a])]);
        let mut s = RendezvousServer::new_multi_network(0, roots, false);
        let src = addr("198.51.100.1:1000");
        s.handle(
            src,
            Message::RegisterSigned {
                record: rec.clone(),
            },
            0,
            0,
        );
        let asker = addr("198.51.100.2:2000");
        let (_, peer) = member_of(1, NET_A, 12, 1);
        s.handle(asker, Message::RegisterSigned { record: peer }, 0, 0);
        (s, rec, src, asker)
    }

    #[test]
    fn refresh_with_the_same_cert_roams_on_the_fast_path() {
        let (mut s, rec, _, asker) = cache_relay();
        let (_, again) = member_of(1, NET_A, 11, 2);
        assert_eq!(again.cert, rec.cert);
        let moved = addr("198.51.100.9:9000");
        s.handle(moved, Message::RegisterSigned { record: again }, 1, 0);
        assert_eq!(reflexive_of(&mut s, asker, rec.node_id, 2), Some(moved));
    }

    #[test]
    fn rotated_roots_force_a_full_reverify_of_a_cached_cert() {
        let (mut s, rec, src, asker) = cache_relay();
        let (ca_new, _) = member_of(9, NET_A, 1, 1);
        assert!(s.set_network_roots(NET_A, vec![ca_new]));
        // Same cert as before, now signed by a CA the network no longer trusts.
        let (_, again) = member_of(1, NET_A, 11, 2);
        s.handle(
            addr("198.51.100.9:9000"),
            Message::RegisterSigned { record: again },
            1,
            0,
        );
        assert_eq!(
            reflexive_of(&mut s, asker, rec.node_id, 2),
            Some(src),
            "rejected, not moved"
        );
    }

    #[test]
    fn a_different_cert_is_always_fully_verified() {
        let (mut s, rec, src, asker) = cache_relay();
        // Same member keys, but a cert the CA never signed.
        let member_sign = SigningKey::from_bytes(&[11; 32]);
        let mut forged = rec.cert.clone();
        forged.not_after = u64::MAX - 1;
        forged.ca_sig = [7u8; 64];
        let rec2 = build_signed_record(forged, vec![], 2, &member_sign.to_bytes());
        assert_eq!(rec2.node_id, rec.node_id);
        s.handle(
            addr("198.51.100.9:9000"),
            Message::RegisterSigned { record: rec2 },
            1,
            0,
        );
        assert_eq!(
            reflexive_of(&mut s, asker, rec.node_id, 2),
            Some(src),
            "forged cert rejected"
        );
    }

    #[test]
    fn roots_generation_changes_only_when_keys_change() {
        let mut s = RendezvousServer::new_with_roots(0, vec![[1; 32]], NET_A);
        let g0 = s.roots_gen[&NET_A];
        assert!(s.set_network_roots(NET_A, vec![[1; 32]]));
        assert_eq!(s.roots_gen[&NET_A], g0, "same keys keep the generation");
        assert!(s.set_network_roots(NET_A, vec![[2; 32]]));
        let g1 = s.roots_gen[&NET_A];
        assert_ne!(g1, g0);
        assert!(s.set_network_roots(NET_B, vec![[1; 32]]));
        assert_ne!(
            s.roots_gen[&NET_B], g1,
            "every network gets its own generation"
        );
        s.remove_network(&NET_A);
        assert!(!s.roots_gen.contains_key(&NET_A));
    }

    #[test]
    fn rate_tracking_scales_with_the_registration_limit() {
        let mut s = RendezvousServer::new_unsigned(0).with_limits(Limits {
            max_registrations: 2,
            ..Limits::default()
        });
        for i in 0..5u8 {
            let src = SocketAddr::from(([203, 0, 113, i], 1));
            s.handle(src, Message::Lookup { node: [0; 16] }, 0, 0);
        }
        assert_eq!(s.rates.len(), 4, "2 x max_registrations sources tracked");
    }

    #[test]
    fn strict_scope_hides_signed_members_from_unregistered_sources() {
        let (mut s, rec_a, ..) = two_network_relay();
        let stranger = addr("203.0.113.50:5");
        let out = s.handle(
            stranger,
            Message::Lookup {
                node: rec_a.node_id,
            },
            1,
            0,
        );
        assert_eq!(
            out,
            vec![(
                stranger,
                Message::NotFound {
                    node: rec_a.node_id
                }
            )]
        );
        let out = s.handle(
            stranger,
            Message::RelaySend {
                src: [9; 16],
                dst: rec_a.node_id,
                payload: vec![0],
            },
            1,
            0,
        );
        assert!(out.is_empty());
    }

    #[test]
    fn single_network_relay_still_serves_unregistered_lookups() {
        let (ca_a, rec_a) = member_of(1, NET_A, 11, 1);
        let mut s = RendezvousServer::new_with_roots(0, vec![ca_a], NET_A);
        let src = addr("198.51.100.1:1000");
        s.handle(
            src,
            Message::RegisterSigned {
                record: rec_a.clone(),
            },
            0,
            0,
        );
        let out = s.handle(
            addr("203.0.113.50:5"),
            Message::Lookup {
                node: rec_a.node_id,
            },
            1,
            0,
        );
        assert!(out
            .iter()
            .any(|(_, m)| matches!(m, Message::PeerInfo { .. })));
    }

    #[test]
    fn removing_a_network_evicts_its_members_and_rejects_new_ones() {
        let (mut s, rec_a, src_a, rec_b, _) = two_network_relay();
        assert_eq!(s.remove_network(&NET_A), 1);
        assert!(!s.is_registered(&rec_a.node_id, 1));
        assert!(s.is_registered(&rec_b.node_id, 1));
        assert_eq!(s.network_ids(), vec![NET_B]);
        let (_, again) = member_of(1, NET_A, 11, 2);
        s.handle(src_a, Message::RegisterSigned { record: again }, 2, 0);
        assert!(!s.is_registered(&rec_a.node_id, 3));
        // Adding it back at runtime works without a restart.
        let (ca_a, again) = member_of(1, NET_A, 11, 3);
        s.set_network_roots(NET_A, vec![ca_a]);
        s.handle(src_a, Message::RegisterSigned { record: again }, 4, 0);
        assert!(s.is_registered(&rec_a.node_id, 5));
        assert!(s.is_rooted());
    }

    #[test]
    fn unsigned_and_signed_registrations_never_see_each_other() {
        let (ca_a, rec_a) = member_of(1, NET_A, 11, 1);
        let mut roots = HashMap::new();
        roots.insert(NET_A, vec![ca_a]);
        let mut s = RendezvousServer::new_multi_network(0, roots, true);
        let signed_src = addr("198.51.100.1:1000");
        s.handle(
            signed_src,
            Message::RegisterSigned {
                record: rec_a.clone(),
            },
            0,
            0,
        );

        let legacy = node_id(&[77u8; 32]);
        let legacy_src = addr("198.51.100.7:7000");
        s.handle(
            legacy_src,
            Message::Register {
                node: legacy,
                counter: 1,
            },
            0,
            0,
        );
        assert!(
            s.is_registered(&legacy, 1),
            "--allow-unsigned still works alongside roots"
        );

        // Unsigned peers find each other, but not mesh members, and vice versa.
        let other_legacy_src = addr("198.51.100.8:8000");
        let other = node_id(&[78u8; 32]);
        s.handle(
            other_legacy_src,
            Message::Register {
                node: other,
                counter: 1,
            },
            0,
            0,
        );
        let out = s.handle(other_legacy_src, Message::Lookup { node: legacy }, 1, 0);
        assert!(out
            .iter()
            .any(|(_, m)| matches!(m, Message::PeerInfo { .. })));
        let out = s.handle(
            other_legacy_src,
            Message::Lookup {
                node: rec_a.node_id,
            },
            1,
            0,
        );
        assert!(matches!(out.as_slice(), [(_, Message::NotFound { .. })]));
        let out = s.handle(signed_src, Message::Lookup { node: legacy }, 1, 0);
        assert!(matches!(out.as_slice(), [(_, Message::NotFound { .. })]));
    }

    #[test]
    fn another_networks_ca_certifying_the_same_node_id_cannot_displace_a_member() {
        let (mut s, rec_a, src_a, _, src_b) = two_network_relay();
        // Network B's CA certifies A's member public key (seed 11, which is
        // public), so its record carries the same node id, with a higher seq.
        let (_, impostor) = member_of(2, NET_B, 11, 99);
        assert_eq!(impostor.node_id, rec_a.node_id);
        let impostor_src = addr("203.0.113.77:7777");
        s.handle(
            impostor_src,
            Message::RegisterSigned { record: impostor },
            1,
            0,
        );

        // A member of A still resolves the real member.
        let a2_src = addr("198.51.100.5:5000");
        let (_, rec_a2) = member_of(1, NET_A, 55, 1);
        s.handle(a2_src, Message::RegisterSigned { record: rec_a2 }, 1, 0);
        let out = s.handle(
            a2_src,
            Message::Lookup {
                node: rec_a.node_id,
            },
            2,
            0,
        );
        assert!(out.iter().any(|(d, m)| *d == a2_src
            && matches!(m, Message::PeerInfo { reflexive, .. } if *reflexive == src_a)));
        assert!(!out.iter().any(|(d, _)| *d == impostor_src));
        // A relay to that node id from A goes to the real member.
        let out = s.handle(
            a2_src,
            Message::RelaySend {
                src: member_of(1, NET_A, 55, 1).1.node_id,
                dst: rec_a.node_id,
                payload: vec![1],
            },
            3,
            0,
        );
        assert_eq!(out.first().map(|(d, _)| *d), Some(src_a));
        // B's members see B's registration for that id, never A's address.
        let out = s.handle(
            src_b,
            Message::Lookup {
                node: rec_a.node_id,
            },
            3,
            0,
        );
        assert!(out.iter().any(
            |(_, m)| matches!(m, Message::PeerInfo { reflexive, .. } if *reflexive == impostor_src)
        ));
        assert!(!out.iter().any(|(d, _)| *d == src_a));
    }

    #[test]
    fn unsigned_register_cannot_squat_or_downgrade_a_signed_member() {
        let (ca_a, rec_a) = member_of(1, NET_A, 11, 1);
        let mut roots = HashMap::new();
        roots.insert(NET_A, vec![ca_a]);
        let mut s = RendezvousServer::new_multi_network(0, roots, true);
        let peer_src = addr("198.51.100.9:9000");
        let (_, rec_peer) = member_of(1, NET_A, 12, 1);
        s.handle(peer_src, Message::RegisterSigned { record: rec_peer }, 0, 0);

        // Squat: an unsigned Register claims A's node id before A registers.
        let squatter = addr("203.0.113.66:6666");
        s.handle(
            squatter,
            Message::Register {
                node: rec_a.node_id,
                counter: 1,
            },
            0,
            0,
        );
        // A mesh member looking A up must not be sent to the squatter.
        let out = s.handle(
            peer_src,
            Message::Lookup {
                node: rec_a.node_id,
            },
            1,
            0,
        );
        assert!(!out.iter().any(|(d, _)| *d == squatter));
        assert!(matches!(out.as_slice(), [(_, Message::NotFound { .. })]));

        // A's signed registration takes the id over; an unsigned Register from
        // A's own address cannot then downgrade it.
        let a_src = addr("198.51.100.1:1000");
        s.handle(
            a_src,
            Message::RegisterSigned {
                record: rec_a.clone(),
            },
            2,
            0,
        );
        s.handle(
            a_src,
            Message::Register {
                node: rec_a.node_id,
                counter: u64::MAX,
            },
            3,
            0,
        );
        let out = s.handle(
            peer_src,
            Message::Lookup {
                node: rec_a.node_id,
            },
            4,
            0,
        );
        assert!(out.iter().any(|(_, m)| matches!(m, Message::PeerInfo { record: Some(_), reflexive, .. } if *reflexive == a_src)));
    }

    #[test]
    fn test_server_is_registered_boundary() {
        let mut s = RendezvousServer::new_unsigned(0);
        let node = [1u8; 16];
        let now = 1_000;
        s.register_if_fresh(node, 1, addr("192.0.2.1:1234"), now);
        // Expiry is now + 60_000 = 61_000
        assert!(s.is_registered(&node, 60_999));
        assert!(!s.is_registered(&node, 61_000));
        assert!(!s.is_registered(&node, 61_001));
    }

    #[test]
    fn test_server_sweep() {
        let mut s = RendezvousServer::new_unsigned(0);
        let node1 = [1u8; 16];
        let node2 = [2u8; 16];
        let src = addr("192.0.2.1:1234");
        s.register_if_fresh(node1, 1, src, 1_000);
        s.register_if_fresh_tls(node2, 1, 1_000);
        // Populate rates map
        s.handle(src, Message::Lookup { node: node1 }, 1_000, 1);
        assert_eq!(s.rates.len(), 1);
        assert_eq!(s.tls_seen.len(), 1);
        assert!(s.is_registered(&node1, 1_000));

        // Sweep before rate window expiry (1_000 + 1_000 = 2_000)
        s.sweep(1_999);
        assert_eq!(s.rates.len(), 1); // 999 < 1000 -> retained
        assert_eq!(s.tls_seen.len(), 1);

        // Sweep at rate window expiry: 2000 - 1000 = 1000, not < 1000 -> evicted
        s.sweep(2_000);
        assert_eq!(s.rates.len(), 0);
        assert_eq!(s.tls_seen.len(), 1);

        // Sweep before tls_seen expiry (61_000)
        s.sweep(60_999);
        assert_eq!(s.tls_seen.len(), 1);
        assert_eq!(s.regs.len(), 1);

        // Sweep at exact expiry (61_000): 61000 > 61000 is false -> evicted
        s.sweep(61_000);
        assert_eq!(s.tls_seen.len(), 0);
        assert_eq!(s.regs.len(), 0);
        assert!(!s.is_registered(&node1, 1_000));
    }

    #[test]
    fn test_register_if_fresh_expiry_boundaries() {
        let mut s = RendezvousServer::new_unsigned(0);
        let node = [1u8; 16];
        let src = addr("192.0.2.1:1234");
        assert!(s.register_if_fresh(node, 10, src, 1_000));
        // Expiry is 61_000.
        // If now is 60_999, same counter 10 is rejected as replay:
        assert!(!s.register_if_fresh(node, 10, src, 60_999));
        // If now is 61_000 (expired), counter 10 is accepted because it has expired:
        assert!(s.register_if_fresh(node, 10, src, 61_000));

        // Test TLS variant:
        let node_tls = [2u8; 16];
        assert!(s.register_if_fresh_tls(node_tls, 10, 1_000));
        assert!(!s.register_if_fresh_tls(node_tls, 10, 60_999));
        assert!(s.register_if_fresh_tls(node_tls, 10, 61_000));
    }

    #[test]
    fn test_verify_signed_record_boundaries() {
        let network_id = [9u8; 16];
        let ca = ca_signing_key();
        let ca_pub = ca.verifying_key().to_bytes();
        let ca_pubs = vec![ca_pub];
        let s = RendezvousServer::new_with_roots(0, ca_pubs, network_id);

        let member_pub = [1u8; 32];
        let member_sign_key = SigningKey::generate(&mut UnwrapErr(SysRng));
        let member_sign_pub = member_sign_key.verifying_key().to_bytes();
        let cert = mk_cert(&ca, member_pub, member_sign_pub, network_id);
        let member_sign_priv: [u8; 32] = member_sign_key.to_bytes();

        let now_s = 100_000;
        let now_ms = now_s * 1000;
        let skew_ms = REGISTRATION_SKEW_SECS * 1000;
        let min_seq = now_ms - (REG_TTL_MS + skew_ms);
        let max_seq = now_ms + skew_ms;

        // Exactly at min_seq
        let rec_min = build_signed_record(
            cert.clone(),
            vec![addr("192.0.2.1:9")],
            min_seq,
            &member_sign_priv,
        );
        assert!(s.verify_signed_record(&rec_min, now_s));

        // Just below min_seq
        let rec_below = build_signed_record(
            cert.clone(),
            vec![addr("192.0.2.1:9")],
            min_seq - 1,
            &member_sign_priv,
        );
        assert!(!s.verify_signed_record(&rec_below, now_s));

        // Exactly at max_seq
        let rec_max = build_signed_record(
            cert.clone(),
            vec![addr("192.0.2.1:9")],
            max_seq,
            &member_sign_priv,
        );
        assert!(s.verify_signed_record(&rec_max, now_s));

        // Just above max_seq
        let rec_above = build_signed_record(
            cert,
            vec![addr("192.0.2.1:9")],
            max_seq + 1,
            &member_sign_priv,
        );
        assert!(!s.verify_signed_record(&rec_above, now_s));
    }

    #[test]
    fn test_handle_lookup_and_relay_expiry_boundary() {
        let mut s = RendezvousServer::new_unsigned(0);
        let node = [1u8; 16];
        let src = addr("192.0.2.1:1234");
        s.register_if_fresh(node, 1, src, 1_000);
        // Expiry is 61_000

        // At 60_999 (unexpired):
        let lookup_ok = s.handle(addr("192.0.2.2:5000"), Message::Lookup { node }, 60_999, 60);
        assert!(matches!(
            lookup_ok.first(),
            Some((_, Message::PeerInfo { .. }))
        ));

        let relay_ok = s.handle(
            addr("192.0.2.2:5000"),
            Message::RelaySend {
                src: [2u8; 16],
                dst: node,
                payload: vec![1, 2],
            },
            60_999,
            60,
        );
        assert_eq!(relay_ok.len(), 1);

        // At 61_000 (expired):
        let lookup_exp = s.handle(addr("192.0.2.2:5000"), Message::Lookup { node }, 61_000, 61);
        assert_eq!(
            lookup_exp,
            vec![(addr("192.0.2.2:5000"), Message::NotFound { node })]
        );

        let relay_exp = s.handle(
            addr("192.0.2.2:5000"),
            Message::RelaySend {
                src: [2u8; 16],
                dst: node,
                payload: vec![1, 2],
            },
            61_000,
            61,
        );
        assert!(relay_exp.is_empty());

        // Test exact expiry boundary for claimed sender address validation:
        let sender_node = [7u8; 16];
        let target_node = [8u8; 16];
        // Register sender expiring at 61_000 at address A
        s.handle(
            addr("192.0.2.10:5000"),
            Message::Register {
                node: sender_node,
                counter: 1,
            },
            1_000,
            1,
        );
        // Register target expiring at 70_000 at address B
        s.handle(
            addr("192.0.2.20:5000"),
            Message::Register {
                node: target_node,
                counter: 1,
            },
            10_000,
            10,
        );
        // At 61_000, sender_reg has expiry_ms == 61_000. It is expired (> 61_000 is false).
        // A packet claiming sender_node from a different IP (192.0.2.30:5000) must not be dropped by the anti-hijack check,
        // and should be successfully forwarded to target_node.
        let fwd = s.handle(
            addr("192.0.2.30:5000"),
            Message::RelaySend {
                src: sender_node,
                dst: target_node,
                payload: vec![9, 9],
            },
            61_000,
            61,
        );
        assert_eq!(fwd.len(), 1);
        assert_eq!(fwd[0].0, addr("192.0.2.20:5000"));
    }

    /// #568: signed NAT observations for member 11 of `cache_relay`, at `seq`.
    fn obs_of_11(seq: u64, addrs: &[SocketAddr]) -> NatObservations {
        let (_, rec) = member_of(1, NET_A, 11, 1);
        NatObservations::sign(rec.cert, seq, addrs, &[11; 32])
    }

    fn nat_obs_sent(
        out: &[(SocketAddr, Message)],
    ) -> Vec<(SocketAddr, SocketAddr, Vec<SocketAddr>)> {
        out.iter()
            .filter_map(|(d, m)| match m {
                Message::NatObs {
                    seen: Some(seen),
                    obs,
                } => Some((*d, *seen, obs.addrs.clone())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn nat_observations_reach_the_looker_and_the_looked_up() {
        let (mut s, rec, src, asker) = cache_relay();
        let mapped = vec![addr("198.51.100.1:20002"), addr("198.51.100.1:20003")];
        s.handle(
            src,
            Message::NatObs {
                seen: None,
                obs: Box::new(obs_of_11(2, &mapped)),
            },
            1,
            0,
        );
        let out = s.handle(asker, Message::Lookup { node: rec.node_id }, 2, 0);
        assert_eq!(
            nat_obs_sent(&out),
            vec![(asker, src, mapped.clone())],
            "the looker gets the target's observations, with where it is seen"
        );

        // The asker publishes an (empty) list: the target learns who looked.
        let (_, peer) = member_of(1, NET_A, 12, 1);
        let empty = NatObservations::sign(peer.cert, 2, &[], &[12; 32]);
        s.handle(
            asker,
            Message::NatObs {
                seen: None,
                obs: Box::new(empty),
            },
            3,
            0,
        );
        let out = s.handle(asker, Message::Lookup { node: rec.node_id }, 4, 0);
        let sent = nat_obs_sent(&out);
        assert!(sent.contains(&(src, asker, vec![])), "{sent:?}");
        assert!(sent.contains(&(asker, src, mapped)), "{sent:?}");
    }

    #[test]
    fn nat_observations_are_refused_unless_they_belong_to_the_sender() {
        let (mut s, rec, src, asker) = cache_relay();
        let mapped = vec![addr("198.51.100.1:20002")];
        let lookup = |s: &mut RendezvousServer, now| {
            nat_obs_sent(&s.handle(asker, Message::Lookup { node: rec.node_id }, now, 0))
        };
        // From another address than the registration's.
        s.handle(
            addr("198.51.100.66:1000"),
            Message::NatObs {
                seen: None,
                obs: Box::new(obs_of_11(2, &mapped)),
            },
            1,
            0,
        );
        // A bad signature.
        let mut forged = obs_of_11(3, &mapped);
        forged.addrs[0] = addr("203.0.113.9:1");
        s.handle(
            src,
            Message::NatObs {
                seen: None,
                obs: Box::new(forged),
            },
            1,
            0,
        );
        // Another member's (valid) observations sent from this address.
        let (_, other) = member_of(1, NET_A, 12, 1);
        s.handle(
            src,
            Message::NatObs {
                seen: None,
                obs: Box::new(NatObservations::sign(other.cert, 5, &mapped, &[12; 32])),
            },
            1,
            0,
        );
        // Claimed by a client as server-sent.
        s.handle(
            src,
            Message::NatObs {
                seen: Some(src),
                obs: Box::new(obs_of_11(6, &mapped)),
            },
            1,
            0,
        );
        assert!(lookup(&mut s, 2).is_empty());

        // The real one, then an older one: the older does not replace it.
        let send = |s: &mut RendezvousServer, seq, a: &[SocketAddr]| {
            s.handle(
                src,
                Message::NatObs {
                    seen: None,
                    obs: Box::new(obs_of_11(seq, a)),
                },
                3,
                0,
            );
        };
        send(&mut s, 10, &mapped);
        send(&mut s, 9, &[addr("198.51.100.1:29999")]);
        assert_eq!(lookup(&mut s, 4), vec![(asker, src, mapped.clone())]);
        // An empty list withdraws them.
        send(&mut s, 11, &[]);
        assert!(lookup(&mut s, 5).is_empty());
        send(&mut s, 12, &mapped);

        // A registration refresh from the same address keeps them; one
        // from another address drops them.
        let (_, again) = member_of(1, NET_A, 11, 2);
        s.handle(src, Message::RegisterSigned { record: again }, 6, 0);
        assert_eq!(lookup(&mut s, 7).len(), 1);
        let (_, moved) = member_of(1, NET_A, 11, 3);
        s.handle(
            addr("198.51.100.9:9000"),
            Message::RegisterSigned { record: moved },
            8,
            0,
        );
        assert!(lookup(&mut s, 9).is_empty());
    }

    #[test]
    fn an_unregistered_looker_gets_no_nat_observations() {
        let (mut s, rec, src, _) = cache_relay();
        s.handle(
            src,
            Message::NatObs {
                seen: None,
                obs: Box::new(obs_of_11(2, &[addr("198.51.100.1:20002")])),
            },
            1,
            0,
        );
        let out = s.handle(
            addr("192.0.2.200:5000"),
            Message::Lookup { node: rec.node_id },
            2,
            0,
        );
        assert!(nat_obs_sent(&out).is_empty());
    }

    /// A registration with a new certificate for the same member, from the
    /// same address, drops what it published under the old one.
    #[test]
    fn nat_observations_are_dropped_when_the_certificate_changes() {
        let (mut s, rec, src, asker) = cache_relay();
        s.handle(
            src,
            Message::NatObs {
                seen: None,
                obs: Box::new(obs_of_11(2, &[addr("198.51.100.1:20002")])),
            },
            1,
            0,
        );
        let lookup = |s: &mut RendezvousServer, now| {
            nat_obs_sent(&s.handle(asker, Message::Lookup { node: rec.node_id }, now, 0))
        };
        assert_eq!(lookup(&mut s, 2).len(), 1);
        let ca = SigningKey::from_bytes(&[1; 32]);
        let new_sign = SigningKey::from_bytes(&[111; 32]);
        let cert = mk_cert(&ca, [11; 32], new_sign.verifying_key().to_bytes(), NET_A);
        assert_ne!(cert, rec.cert);
        let renewed = build_signed_record(cert, vec![], 5, &new_sign.to_bytes());
        assert_eq!(renewed.node_id, rec.node_id);
        s.handle(src, Message::RegisterSigned { record: renewed }, 3, 0);
        assert!(lookup(&mut s, 4).is_empty());
    }

    #[test]
    fn nat_obs_expiry_seq_caps_and_remove_network_boundaries() {
        let (mut s, rec, src, asker) = cache_relay();
        // nat_caps getter round-trips
        let caps = NatCaps {
            alt_port: Some(51822),
            alt_ip: Some("198.51.100.2".parse().unwrap()),
        };
        s.set_nat_caps(caps);
        assert_eq!(s.nat_caps(), caps);

        // Store seq=2, then duplicate seq=2 must not overwrite it.
        let a1 = addr("198.51.100.1:20002");
        let a2 = addr("198.51.100.1:20099");
        s.handle(
            src,
            Message::NatObs {
                seen: None,
                obs: Box::new(obs_of_11(2, &[a1])),
            },
            1,
            0,
        );
        s.handle(
            src,
            Message::NatObs {
                seen: None,
                obs: Box::new(obs_of_11(2, &[a2])),
            },
            2,
            0,
        );
        let out = s.handle(asker, Message::Lookup { node: rec.node_id }, 3, 0);
        let got = nat_obs_sent(&out);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].2, vec![a1], "equal seq must not overwrite");

        // Exact expiry boundary (now_ms == expiry_ms = REG_TTL_MS):
        // store_nat_obs rejects, and same-addr re-register drops prior nat_obs.
        let expiry = REG_TTL_MS;
        s.handle(
            src,
            Message::NatObs {
                seen: None,
                obs: Box::new(obs_of_11(3, &[a2])),
            },
            expiry,
            0,
        );
        let reg_key = (Some(NET_A), rec.node_id);
        assert_eq!(
            s.nat_obs.get(&reg_key).map(|o| o.seq),
            Some(2),
            "store_nat_obs at exact expiry must be rejected"
        );
        let ca = SigningKey::from_bytes(&[1; 32]);
        let sign11 = SigningKey::from_bytes(&[11; 32]);
        let rec2 = build_signed_record(rec.cert.clone(), vec![], 5, &sign11.to_bytes());
        s.handle(src, Message::RegisterSigned { record: rec2 }, expiry, 0);
        assert!(
            !s.nat_obs.contains_key(&reg_key),
            "re-registering at exact expiry must drop prior nat_obs"
        );

        // remove_network drops only the removed network's nat_obs (keeps NET_B).
        s.handle(
            src,
            Message::NatObs {
                seen: None,
                obs: Box::new(obs_of_11(4, &[a1])),
            },
            expiry + 1,
            0,
        );
        let ca_b = SigningKey::from_bytes(&[2; 32]);
        let sign_b = SigningKey::from_bytes(&[22; 32]);
        let cert_b = mk_cert(&ca_b, [22; 32], sign_b.verifying_key().to_bytes(), NET_B);
        let rec_b = build_signed_record(cert_b.clone(), vec![], 1, &sign_b.to_bytes());
        let src_b = addr("192.0.2.99:5000");
        s.set_network_roots(NET_B, vec![ca_b.verifying_key().to_bytes()]);
        s.handle(
            src_b,
            Message::RegisterSigned {
                record: rec_b.clone(),
            },
            expiry + 1,
            0,
        );
        let obs_b = NatObservations::sign(cert_b, 1, &[a2], &sign_b.to_bytes());
        s.handle(
            src_b,
            Message::NatObs {
                seen: None,
                obs: Box::new(obs_b),
            },
            expiry + 2,
            0,
        );
        let key_b = (Some(NET_B), rec_b.node_id);
        assert!(s.nat_obs.contains_key(&reg_key));
        assert!(s.nat_obs.contains_key(&key_b));
        s.remove_network(&NET_A);
        assert!(!s.nat_obs.contains_key(&reg_key));
        assert!(s.nat_obs.contains_key(&key_b));
        // sweep evicts expired nat_obs too
        s.sweep(expiry + 1 + REG_TTL_MS);
        assert!(s.nat_obs.is_empty());
        let _ = ca;
    }
}
