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
use std::time::Instant;

use yip_membership::names::{
    fallback_device_name, validate_label, NameClaim, NameError, NameSource,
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
fn clock_skew_secs() -> u64 {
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

/// The `seq` a node's own record starts at. Zero is fine: `ingest_record`'s
/// seq-supersession means any received record for our own `node_id` with a
/// higher seq would be a stale/duplicate broadcast of ourselves, which is
/// harmless to skip; only *we* are the source of truth for our own record.
const INITIAL_SEQ: u64 = 0;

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

/// The gossiped member directory + anti-entropy state for one node.
///
/// Two indices are kept over the same `Record`s: `directory` (keyed by
/// `node_id`, the authoritative store) and `by_addr` (keyed by the derived
/// `node_addr`, purely a `resolve()` accelerator) — both are derived from
/// each record's `cert.member_pubkey` and kept in sync on every insert/evict.
#[derive(Debug)]
pub struct Membership {
    directory: HashMap<NodeId, Record>,
    by_addr: HashMap<Ipv6Addr, NodeId>,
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
    /// This node's record-signing private key, kept so `sign_registration`
    /// (#37 Task 4) can mint fresh, freshly-`seq`'d registration `Record`s
    /// on demand without re-deriving/re-plumbing the key from the caller.
    sign_priv: [u8; 32],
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

/// Group `recs`, in order, into `Records` messages of at most
/// [`MAX_GOSSIP_RECORDS_LEN`] encoded bytes, at least one record each.
fn split_records(recs: impl Iterator<Item = Record>) -> Vec<GossipMsg> {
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
        if !batch.is_empty() && len + rec_len > MAX_GOSSIP_RECORDS_LEN {
            out.push(GossipMsg::Records(std::mem::take(&mut batch)));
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
    /// starting at `INITIAL_SEQ`).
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
                .and_then(|n| validate_label(n).ok())
        };
        let own_record = build_signed_record_with_name(
            own_cert,
            own_endpoints,
            INITIAL_SEQ,
            resolved_name.as_deref(),
            &own_sign_priv,
        );

        let mut m = Membership {
            directory: HashMap::new(),
            by_addr: HashMap::new(),
            ca_pubkeys,
            network_id,
            roots,
            own_node_id,
            own_cert: own_cert_stored,
            own_endpoints: own_endpoints_stored,
            sign_priv: own_sign_priv,
            own_device_name: resolved_name,
            last_rename_ms: None,
            peer_seq_buckets: HashMap::new(),
            created_at: Instant::now(),
            last_digest_ms: None,
            digest_ms: GOSSIP_INTERVAL_MS,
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
        self.own_cert = new_cert.clone();
        let next_seq = self
            .directory
            .get(&self.own_node_id)
            .map(|r| r.seq.saturating_add(1))
            .unwrap_or(INITIAL_SEQ);
        let rec = build_signed_record_with_name(
            new_cert,
            self.own_endpoints.clone(),
            next_seq,
            self.own_device_name.as_deref(),
            &self.sign_priv,
        );
        self.insert_record(rec.clone());
        rec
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
        let validated = validate_label(new_name).map_err(RenameError::InvalidName)?;
        if let Some(last) = self.last_rename_ms {
            let elapsed = now_ms.saturating_sub(last);
            if elapsed < RENAME_COOLDOWN_MS {
                return Err(RenameError::RateLimited {
                    retry_after_ms: RENAME_COOLDOWN_MS - elapsed,
                });
            }
        }
        let next_seq = self
            .directory
            .get(&self.own_node_id)
            .map(|r| r.seq.saturating_add(1))
            .unwrap_or(INITIAL_SEQ.saturating_add(1));
        let own_record = build_signed_record_with_name(
            self.own_cert.clone(),
            self.own_endpoints.clone(),
            next_seq,
            Some(&validated),
            &self.sign_priv,
        );
        self.own_device_name = Some(validated.clone());
        self.last_rename_ms = Some(now_ms);
        self.insert_record(own_record.clone());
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
                    None => (
                        fallback_device_name(&rec.node_id),
                        false,
                        NameSource::Fallback,
                    ),
                };
                NameClaim {
                    node_id: rec.node_id,
                    base_name,
                    is_ca_pinned,
                    first_issued_at: rec.cert.first_issued().unwrap_or(rec.cert.not_before),
                    source,
                    ipv6: node_addr(&rec.cert.member_pubkey),
                    ipv4: rec.cert.node_ipv4().map(|(ip, _)| ip),
                }
            })
            .collect()
    }

    /// Mint a fresh, self-signed registration `Record` at `seq` (the
    /// rendezvous freshness counter). Reuses the gossip record machinery —
    /// same cert, same endpoints, monotonic `seq` — so the registration and
    /// the gossip directory entry are the same signed object (#37).
    pub fn sign_registration(&self, seq: u64) -> Record {
        build_signed_record_with_name(
            self.own_cert.clone(),
            self.own_endpoints.clone(),
            seq,
            self.own_device_name.as_deref(),
            &self.sign_priv,
        )
    }

    /// Return a lightweight, thread-safe handle for signing registration records
    /// (used by the TLS relay client thread without borrowing Membership).
    pub fn registration_signer(&self) -> RegistrationSigner {
        RegistrationSigner {
            own_cert: self.own_cert.clone(),
            own_endpoints: self.own_endpoints.clone(),
            own_device_name: self.own_device_name.clone(),
            sign_priv: self.sign_priv,
        }
    }
}

/// Standalone registration signer that can be moved across threads.
#[derive(Clone, Debug)]
pub struct RegistrationSigner {
    own_cert: Cert,
    own_endpoints: Vec<SocketAddr>,
    own_device_name: Option<String>,
    sign_priv: [u8; 32],
}

impl RegistrationSigner {
    pub fn sign(&self, seq: u64) -> Record {
        build_signed_record_with_name(
            self.own_cert.clone(),
            self.own_endpoints.clone(),
            seq,
            self.own_device_name.as_deref(),
            &self.sign_priv,
        )
    }
}

impl Membership {
    /// Verify a registration/directory `Record` against our configured CA
    /// trust anchors (`self.ca_pubkeys` and any CA keys in `self.roots`) +
    /// network, at wall-clock `now_secs`. True iff the cert chains to a
    /// trusted CA, the record signature is valid, and the `node_id` binds the
    /// cert (squatting closed).
    pub fn verify_record(&self, r: &Record, now_secs: u64) -> bool {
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

    /// Wraps `yip_membership::verify_cert` with this node's configured
    /// `ca_pubkeys`/`network_id`/`CLOCK_SKEW_SECS`. `now` is WALL-CLOCK
    /// seconds.
    pub fn verify_cert(&self, cert: &Cert, static_key: &[u8; 32], now: u64) -> bool {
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
        let mut changed = self.sweep_expired(now);

        if self.verify_record(&rec, now) {
            changed |= self.insert_if_newer(rec);
        }

        changed
    }

    /// Like [`ingest_record`](Self::ingest_record), but applies a per-peer
    /// token bucket (burst 3, refill 1 per 2s monotonic `now_ms`) to `seq`
    /// bumps on already-known remote peers so rapid rename-spam loops are
    /// dropped while initial discovery and short bursts succeed.
    pub fn ingest_record_rate_limited(&mut self, rec: Record, now: u64, now_ms: u64) -> bool {
        let mut changed = self.sweep_expired(now);

        if self.verify_record(&rec, now) {
            let is_remote_bump = rec.node_id != self.own_node_id
                && self
                    .directory
                    .get(&rec.node_id)
                    .is_some_and(|existing| rec.seq > existing.seq);
            if is_remote_bump && !self.allow_peer_seq_bump(rec.node_id, now_ms) {
                return changed;
            }
            changed |= self.insert_if_newer(rec);
        }

        changed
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
        self.on_gossip_at(msg, now, now_ms)
    }

    /// Deterministic-clock variant of [`on_gossip`](Self::on_gossip) taking an
    /// explicit monotonic `now_ms` for the per-peer `seq`-bump rate limiter.
    pub fn on_gossip_at(&mut self, msg: GossipMsg, now: u64, now_ms: u64) -> Vec<GossipMsg> {
        match msg {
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
                if want.is_empty() {
                    Vec::new()
                } else {
                    vec![GossipMsg::PullRequest(want)]
                }
            }
            GossipMsg::PullRequest(ids) => {
                let recs = ids.iter().filter_map(|nid| self.directory.get(nid));
                split_records(recs.cloned())
            }
            GossipMsg::Records(recs) => {
                for r in recs {
                    let _ = self.ingest_record_rate_limited(r, now, now_ms);
                }
                Vec::new()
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

    // ── internal helpers ───────────────────────────────────────────────

    fn monotonic_ms(&self) -> u64 {
        u64::try_from(self.created_at.elapsed().as_millis()).unwrap_or(u64::MAX)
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
        if refill > 0 {
            bucket.tokens = bucket.tokens.saturating_add(refill).min(PEER_SEQ_BURST);
            if bucket.tokens == PEER_SEQ_BURST {
                bucket.last_refill_ms = now_ms;
            } else {
                bucket.last_refill_ms = bucket
                    .last_refill_ms
                    .saturating_add(u64::from(refill) * PEER_SEQ_REFILL_MS);
            }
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
        self.directory.insert(rec.node_id, rec);
    }

    /// Insert `rec` iff its `node_id` is new or its `seq` strictly exceeds
    /// the one we hold. Returns whether the directory changed.
    fn insert_if_newer(&mut self, rec: Record) -> bool {
        if let Some(existing) = self.directory.get(&rec.node_id) {
            if rec.seq <= existing.seq {
                return false;
            }
        }
        self.insert_record(rec);
        true
    }

    /// Remove the directory entry for `nid` (both indices), if present.
    fn evict(&mut self, nid: &NodeId) -> bool {
        if let Some(rec) = self.directory.remove(nid) {
            let addr = node_addr(&rec.cert.member_pubkey);
            self.by_addr.remove(&addr);
            self.peer_seq_buckets.remove(nid);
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
            (unknown_nid, 1),       // we lack this entirely
            (known_nid, 9),         // we only have seq 5, digest claims 9 (stale)
            (own_nid, INITIAL_SEQ), // we're already at least this fresh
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

        // First rename succeeds: seq 0 -> 1, v2 record with REC_TAG_DEVICE_NAME.
        let (name, msg) = m.rename("Laptop", 1_000).expect("first rename succeeds");
        assert_eq!(name, "laptop");
        assert_eq!(m.own_device_name(), Some("laptop"));

        let GossipMsg::Records(recs) = msg else {
            panic!("expected GossipMsg::Records");
        };
        assert_eq!(recs.len(), 1);
        let rec = &recs[0];
        assert_eq!(rec.seq, INITIAL_SEQ + 1);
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

        // After 10s cooldown, rename succeeds and bumps seq -> 2.
        let (name2, msg2) = m
            .rename("desktop", 1_000 + RENAME_COOLDOWN_MS)
            .expect("rename after cooldown succeeds");
        assert_eq!(name2, "desktop");
        assert_eq!(m.own_device_name(), Some("desktop"));
        let GossipMsg::Records(recs2) = msg2 else {
            panic!("expected GossipMsg::Records");
        };
        assert_eq!(recs2[0].seq, INITIAL_SEQ + 2);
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

        // Peer B: unpinned, self-asserted GossipHint, no TAG_FIRST_ISSUED (uses not_before).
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
        assert_eq!(own_claim.first_issued_at, 0);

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
        assert_eq!(claim_b.first_issued_at, 450);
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
        let r6 = build_signed_record_with_name(cert, vec![], 6, Some("n6"), &sk.to_bytes());
        assert!(!m.ingest_record_rate_limited(r6, 500, 3_500));
        assert_eq!(m.record_for(&pk).unwrap().seq, 5);
    }
}
