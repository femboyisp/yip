//! Pure mDNS reflector transport framing, interest table, dedupe cache, and
//! per-peer rate limiting.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::{Duration, Instant};

use yip_dns::mdns::MDNS_MAX_MESH_PAYLOAD;
use yip_rendezvous::NodeId;

/// `EncryptedControl` inner sub-tag for opt-in mDNS / DNS-SD reflection frames (#383).
///
/// Verified against all existing `control_codec::INNER_TYPE_*` constants
/// (`INNER_TYPE_GOSSIP = 0x01`); `0x02` is the next unused sub-tag.
pub const CTRL_SUBTAG_MDNS: u8 = crate::control_codec::INNER_TYPE_MDNS;

/// Interest Table TTL for a remote peer's service query (10 seconds).
pub const MDNS_INTEREST_TTL: Duration = Duration::from_secs(10);

/// Reflection loop-prevention dedupe cache TTL (2 seconds).
pub const MDNS_DEDUPE_TTL: Duration = Duration::from_secs(2);

/// Maximum entries retained in [`MdnsInterestTable`] to bound memory.
pub const MDNS_MAX_INTEREST_ENTRIES: usize = 4096;

/// Maximum entries retained in [`MdnsDedupeCache`] to bound memory.
pub const MDNS_MAX_DEDUPE_ENTRIES: usize = 2048;

/// Wildcard DNS-SD service enumeration type (RFC 6763 §9).
pub const SERVICES_ENUM_TYPE: &str = "_services._dns-sd._udp";

/// Millitoken scale factor for exact fractional token-bucket refills.
const MILLITOKENS_PER_TOKEN: u64 = 1_000;

/// Kind of reflected mDNS control frame carried inside `CTRL_SUBTAG_MDNS`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MdnsCtrlKind {
    Query = 1,
    Response = 2,
    Goodbye = 3,
}

impl MdnsCtrlKind {
    /// Decode a wire `kind` byte into [`MdnsCtrlKind`].
    #[must_use]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Query),
            2 => Some(Self::Response),
            3 => Some(Self::Goodbye),
            _ => None,
        }
    }
}

/// Encode an mDNS wire payload into a `CTRL_SUBTAG_MDNS` control payload:
/// `[CTRL_SUBTAG_MDNS(1) | kind(1) | dns_wire(1..=1232)]`.
///
/// Returns `None` if `dns_wire` is empty or exceeds [`MDNS_MAX_MESH_PAYLOAD`].
#[must_use]
pub fn encode_mdns_ctrl(kind: MdnsCtrlKind, dns_wire: &[u8]) -> Option<Vec<u8>> {
    if dns_wire.is_empty() || dns_wire.len() > MDNS_MAX_MESH_PAYLOAD {
        return None;
    }
    let mut out = Vec::with_capacity(2 + dns_wire.len());
    out.push(CTRL_SUBTAG_MDNS);
    out.push(kind as u8);
    out.extend_from_slice(dns_wire);
    Some(out)
}

/// Decode a `CTRL_SUBTAG_MDNS` control payload into `(kind, dns_wire)`.
///
/// Rejects payloads with wrong sub-tag, invalid kind, empty `dns_wire`, or
/// `dns_wire.len() > MDNS_MAX_MESH_PAYLOAD`.
#[must_use]
pub fn decode_mdns_ctrl(payload: &[u8]) -> Option<(MdnsCtrlKind, &[u8])> {
    if payload.len() < 3 {
        return None;
    }
    if payload[0] != CTRL_SUBTAG_MDNS {
        return None;
    }
    let kind = MdnsCtrlKind::from_u8(payload[1])?;
    let dns_wire = &payload[2..];
    if dns_wire.is_empty() || dns_wire.len() > MDNS_MAX_MESH_PAYLOAD {
        return None;
    }
    Some((kind, dns_wire))
}

/// Normalize a DNS-SD service type key for interest matching:
/// trim whitespace, strip trailing `.` and `.local`, fold to ASCII lowercase.
fn normalize_service_key(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    trimmed
        .strip_suffix(".local")
        .unwrap_or(&trimmed)
        .to_owned()
}

/// Interest-driven routing table mapping `(service_type, peer)` to an expiry
/// timestamp (`now + 10s`).
///
/// Prevents $O(N^2)$ full-mesh reflection storms by tracking which remote peers
/// recently queried a given service type (or `_services._dns-sd._udp`).
#[derive(Debug, Clone)]
pub struct MdnsInterestTable {
    entries: BTreeMap<(String, NodeId), Instant>,
    max_entries: usize,
    ttl: Duration,
}

impl Default for MdnsInterestTable {
    fn default() -> Self {
        Self::new()
    }
}

impl MdnsInterestTable {
    /// Create an empty interest table with the default 10s TTL and bounded capacity.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity_limit(MDNS_MAX_INTEREST_ENTRIES)
    }

    /// Create an empty interest table with an explicit maximum entry count.
    #[must_use]
    pub fn with_capacity_limit(max_entries: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            max_entries: max_entries.max(1),
            ttl: MDNS_INTEREST_TTL,
        }
    }

    /// Record or refresh `peer`'s interest in `service_type` until `now + 10s`.
    pub fn record_interest(&mut self, service_type: &str, peer: NodeId, now: Instant) {
        let key = normalize_service_key(service_type);
        if key.is_empty() {
            return;
        }
        let map_key = (key, peer);
        let expires_at = now + self.ttl;

        if let Some(slot) = self.entries.get_mut(&map_key) {
            *slot = expires_at;
            return;
        }

        if self.entries.len() >= self.max_entries {
            self.prune(now);
            if self.entries.len() >= self.max_entries {
                if let Some(oldest_key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, exp)| **exp)
                    .map(|(k, _)| k.clone())
                {
                    self.entries.remove(&oldest_key);
                }
            }
        }

        self.entries.insert(map_key, expires_at);
    }

    /// Return all peers with a live interest in `service_type` or in the
    /// `_services._dns-sd._udp` service-enumeration wildcard at `now`.
    #[must_use]
    pub fn interested_peers(&self, service_type: &str, now: Instant) -> Vec<NodeId> {
        let target = normalize_service_key(service_type);
        if target.is_empty() {
            return Vec::new();
        }
        let mut peers = BTreeSet::new();
        for ((svc, peer), &expires_at) in &self.entries {
            if expires_at > now && (svc == &target || svc == SERVICES_ENUM_TYPE) {
                peers.insert(*peer);
            }
        }
        peers.into_iter().collect()
    }

    /// Remove all interest entries belonging to `peer`.
    pub fn remove_peer(&mut self, peer: &NodeId) {
        self.entries.retain(|(_, p), _| p != peer);
    }

    /// Drop all entries whose expiry is `<= now`.
    pub fn prune(&mut self, now: Instant) {
        self.entries.retain(|_, expires_at| *expires_at > now);
    }

    /// Number of currently stored entries (including not-yet-pruned expired entries).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the table has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Bounded 2-second RRset fingerprint cache used to break same-host
/// (`IP_MULTICAST_LOOP=1`) and cross-mesh reflection loops.
#[derive(Debug, Clone)]
pub struct MdnsDedupeCache {
    entries: HashMap<[u8; 32], Instant>,
    max_entries: usize,
    ttl: Duration,
}

impl Default for MdnsDedupeCache {
    fn default() -> Self {
        Self::new()
    }
}

impl MdnsDedupeCache {
    /// Create an empty dedupe cache with the default 2s TTL and 2048-entry cap.
    #[must_use]
    pub fn new() -> Self {
        Self::with_capacity_limit(MDNS_MAX_DEDUPE_ENTRIES)
    }

    /// Create an empty dedupe cache with an explicit maximum entry count.
    #[must_use]
    pub fn with_capacity_limit(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
            ttl: MDNS_DEDUPE_TTL,
        }
    }

    /// Check whether `fp` is already live in the cache at `now`.
    ///
    /// Returns `true` if `fp` is a duplicate (seen within the last 2s).
    /// Otherwise inserts/refreshes `fp` with expiry `now + 2s` and returns `false`.
    pub fn check_and_insert(&mut self, fp: [u8; 32], now: Instant) -> bool {
        if let Some(&expires_at) = self.entries.get(&fp) {
            if expires_at > now {
                return true;
            }
        }

        if !self.entries.contains_key(&fp) && self.entries.len() >= self.max_entries {
            self.prune(now);
            if self.entries.len() >= self.max_entries {
                if let Some(oldest_fp) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, exp)| **exp)
                    .map(|(k, _)| *k)
                {
                    self.entries.remove(&oldest_fp);
                }
            }
        }

        self.entries.insert(fp, now + self.ttl);
        false
    }

    /// Drop all fingerprints whose expiry is `<= now`.
    pub fn prune(&mut self, now: Instant) {
        self.entries.retain(|_, expires_at| *expires_at > now);
    }

    /// Number of currently stored entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the cache has no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[derive(Debug, Clone, Copy)]
struct PeerBucket {
    /// Available tokens scaled by [`MILLITOKENS_PER_TOKEN`].
    millitokens: u64,
    last_ms: u64,
}

/// Per-peer token-bucket rate limiter for inbound `CTRL_SUBTAG_MDNS` frames.
///
/// Uses exact integer millitokens so fractional sub-second refills never lose
/// precision (`rate_per_sec` tokens/sec = `rate_per_sec` millitokens/ms) and
/// burst capacity is `rate_per_sec.saturating_mul(2)`.
#[derive(Debug, Clone)]
pub struct MdnsPeerRateLimiter {
    rate_per_sec: u32,
    burst: u32,
    buckets: HashMap<NodeId, PeerBucket>,
}

impl MdnsPeerRateLimiter {
    /// Create a rate limiter with `rate_per_sec` messages/sec per peer and
    /// `burst = rate_per_sec.saturating_mul(2)`.
    #[must_use]
    pub fn new(rate_per_sec: u32) -> Self {
        let rate = rate_per_sec.max(1);
        let burst = rate.saturating_mul(2);
        Self {
            rate_per_sec: rate,
            burst,
            buckets: HashMap::new(),
        }
    }

    /// Configured steady-state rate in messages/sec.
    #[must_use]
    pub const fn rate_per_sec(&self) -> u32 {
        self.rate_per_sec
    }

    /// Configured burst capacity (`2 × rate_per_sec`).
    #[must_use]
    pub const fn burst(&self) -> u32 {
        self.burst
    }

    /// Attempt to consume 1 token for `peer` at monotonic timestamp `now_ms`.
    ///
    /// Returns `true` if allowed, `false` if throttled.
    pub fn allow(&mut self, peer: NodeId, now_ms: u64) -> bool {
        let max_millitokens = u64::from(self.burst).saturating_mul(MILLITOKENS_PER_TOKEN);
        let bucket = self.buckets.entry(peer).or_insert(PeerBucket {
            millitokens: max_millitokens,
            last_ms: now_ms,
        });

        let elapsed_ms = now_ms.saturating_sub(bucket.last_ms);
        if elapsed_ms > 0 {
            let refill = elapsed_ms.saturating_mul(u64::from(self.rate_per_sec));
            bucket.millitokens = bucket
                .millitokens
                .saturating_add(refill)
                .min(max_millitokens);
            bucket.last_ms = now_ms;
        }

        if bucket.millitokens >= MILLITOKENS_PER_TOKEN {
            bucket.millitokens -= MILLITOKENS_PER_TOKEN;
            true
        } else {
            false
        }
    }

    /// Remove rate-limit state for `peer` (e.g. on peer disconnect/eviction).
    pub fn remove_peer(&mut self, peer: &NodeId) {
        self.buckets.remove(peer);
    }

    /// Number of tracked peers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    /// Returns `true` if no peers are currently tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mdns_ctrl_encode_decode_roundtrip_and_rejections() {
        assert_eq!(CTRL_SUBTAG_MDNS, 0x02);
        assert_ne!(CTRL_SUBTAG_MDNS, crate::control_codec::INNER_TYPE_GOSSIP);

        let dns_wire = vec![0xAB; 64];
        for kind in [
            MdnsCtrlKind::Query,
            MdnsCtrlKind::Response,
            MdnsCtrlKind::Goodbye,
        ] {
            let encoded = encode_mdns_ctrl(kind, &dns_wire).expect("valid payload must encode");
            assert_eq!(encoded[0], CTRL_SUBTAG_MDNS);
            assert_eq!(encoded[1], kind as u8);
            assert_eq!(&encoded[2..], dns_wire.as_slice());

            let (dec_kind, dec_wire) =
                decode_mdns_ctrl(&encoded).expect("valid payload must decode");
            assert_eq!(dec_kind, kind);
            assert_eq!(dec_wire, dns_wire.as_slice());
        }

        // Exact max boundary (1232 B) succeeds.
        let max_wire = vec![0x42; MDNS_MAX_MESH_PAYLOAD];
        let max_enc = encode_mdns_ctrl(MdnsCtrlKind::Response, &max_wire).unwrap();
        let (k, w) = decode_mdns_ctrl(&max_enc).unwrap();
        assert_eq!(k, MdnsCtrlKind::Response);
        assert_eq!(w.len(), MDNS_MAX_MESH_PAYLOAD);

        // Empty and > 1232 B rejected on encode.
        assert!(encode_mdns_ctrl(MdnsCtrlKind::Query, &[]).is_none());
        let oversized = vec![0x42; MDNS_MAX_MESH_PAYLOAD + 1];
        assert!(encode_mdns_ctrl(MdnsCtrlKind::Response, &oversized).is_none());

        // Exact minimum 3-byte control payload (1-byte dns_wire) decodes cleanly.
        assert_eq!(
            decode_mdns_ctrl(&[CTRL_SUBTAG_MDNS, MdnsCtrlKind::Query as u8, 0xAA]),
            Some((MdnsCtrlKind::Query, &[0xAAu8][..]))
        );

        // Decode rejections: short, wrong subtag, invalid kind, oversized.
        assert!(decode_mdns_ctrl(&[]).is_none());
        assert!(decode_mdns_ctrl(&[CTRL_SUBTAG_MDNS, 1]).is_none());
        assert!(decode_mdns_ctrl(&[0x01, 1, 0xAA]).is_none()); // wrong subtag (gossip)
        assert!(decode_mdns_ctrl(&[CTRL_SUBTAG_MDNS, 0, 0xAA]).is_none()); // invalid kind 0
        assert!(decode_mdns_ctrl(&[CTRL_SUBTAG_MDNS, 4, 0xAA]).is_none()); // invalid kind 4

        let mut oversized_wire = vec![CTRL_SUBTAG_MDNS, MdnsCtrlKind::Response as u8];
        oversized_wire.resize(2 + MDNS_MAX_MESH_PAYLOAD + 1, 0x55);
        assert!(decode_mdns_ctrl(&oversized_wire).is_none());
    }

    #[test]
    fn interest_table_ttl_wildcard_remove_and_cap() {
        let mut table = MdnsInterestTable::with_capacity_limit(3);
        let t0 = Instant::now();
        let peer_a = [0x11u8; 16];
        let peer_b = [0x22u8; 16];
        let peer_c = [0x33u8; 16];
        let peer_d = [0x44u8; 16];

        table.record_interest("_SSH._TCP.local.", peer_a, t0);
        table.record_interest(
            "_services._dns-sd._udp.local",
            peer_b,
            t0 + Duration::from_secs(2),
        );

        // At t0 + 5s: both peer_a (exact) and peer_b (wildcard) match _ssh._tcp.
        let interested = table.interested_peers("_ssh._tcp", t0 + Duration::from_secs(5));
        assert_eq!(interested, vec![peer_a, peer_b]);

        // Unrelated service matches only wildcard peer_b.
        let http_peers = table.interested_peers("_http._tcp.local", t0 + Duration::from_secs(5));
        assert_eq!(http_peers, vec![peer_b]);

        // At t0 + 10s: peer_a has expired (recorded at t0), peer_b still live (expires at t0 + 12s).
        assert_eq!(
            table.interested_peers("_ssh._tcp", t0 + Duration::from_secs(10)),
            vec![peer_b]
        );
        // At t0 + 12s: both expired.
        assert!(table
            .interested_peers("_ssh._tcp", t0 + Duration::from_secs(12))
            .is_empty());

        // remove_peer drops entries immediately.
        table.record_interest("_ssh._tcp", peer_a, t0);
        table.remove_peer(&peer_a);
        assert!(!table
            .interested_peers("_ssh._tcp", t0 + Duration::from_secs(1))
            .contains(&peer_a));

        // Capacity bound evicts oldest entry when full.
        let mut bounded = MdnsInterestTable::with_capacity_limit(2);
        bounded.record_interest("_ssh._tcp", peer_a, t0);
        bounded.record_interest("_http._tcp", peer_c, t0 + Duration::from_secs(1));
        bounded.record_interest("_ipp._tcp", peer_d, t0 + Duration::from_secs(2));
        assert_eq!(bounded.len(), 2);
        assert!(bounded
            .interested_peers("_ssh._tcp", t0 + Duration::from_secs(2))
            .is_empty());
        assert_eq!(
            bounded.interested_peers("_ipp._tcp", t0 + Duration::from_secs(2)),
            vec![peer_d]
        );
    }

    #[test]
    fn dedupe_cache_2s_ttl_and_cap_eviction() {
        let mut cache = MdnsDedupeCache::with_capacity_limit(2);
        let t0 = Instant::now();
        let fp1 = [0x01u8; 32];
        let fp2 = [0x02u8; 32];
        let fp3 = [0x03u8; 32];

        // First insert is fresh (false), repeat within 2s is duplicate (true).
        assert!(!cache.check_and_insert(fp1, t0));
        assert!(cache.check_and_insert(fp1, t0 + Duration::from_millis(1999)));

        // At exactly 2s, fp1 has expired and is treated as fresh again.
        assert!(!cache.check_and_insert(fp1, t0 + Duration::from_secs(2)));

        // Cap eviction: insert fp2, then fp3; oldest (fp1) is evicted.
        assert!(!cache.check_and_insert(fp2, t0 + Duration::from_millis(2100)));
        assert!(!cache.check_and_insert(fp3, t0 + Duration::from_millis(2200)));
        assert_eq!(cache.len(), 2);
        // fp1 was evicted, so inserting it again returns false (fresh).
        assert!(!cache.check_and_insert(fp1, t0 + Duration::from_millis(2300)));
    }

    #[test]
    fn peer_rate_limiter_burst_throttle_fractional_refill_and_remove() {
        let mut rl = MdnsPeerRateLimiter::new(20);
        assert_eq!(rl.rate_per_sec(), 20);
        assert_eq!(rl.burst(), 40);

        let peer_a = [0xAAu8; 16];
        let peer_b = [0xBBu8; 16];

        // Burst of 40 messages at t=1000ms succeeds; 41st is throttled.
        for _ in 0..40 {
            assert!(rl.allow(peer_a, 1_000));
        }
        assert!(!rl.allow(peer_a, 1_000));

        // Independent peer still has full burst.
        assert!(rl.allow(peer_b, 1_000));

        // Fractional refill: at 20/sec, 1 token requires 50ms.
        // After 25ms (0.5 token), still throttled.
        assert!(!rl.allow(peer_a, 1_025));
        // After another 25ms (50ms total -> 1.0 token), allowed once then throttled.
        assert!(rl.allow(peer_a, 1_050));
        assert!(!rl.allow(peer_a, 1_050));

        // remove_peer resets state so peer gets a fresh bucket on reconnect.
        rl.remove_peer(&peer_a);
        assert!(rl.allow(peer_a, 1_050));
    }

    #[test]
    fn state_prune_len_is_empty_and_dedupe_cap_boundaries() {
        let t0 = Instant::now();
        let peer_a = [0x11u8; 16];
        let peer_b = [0x22u8; 16];

        // MdnsInterestTable::prune & is_empty boundaries.
        let mut table = MdnsInterestTable::new();
        assert!(table.is_empty());
        table.record_interest("_ssh._tcp", peer_a, t0);
        assert!(!table.is_empty());
        table.prune(t0 + Duration::from_secs(9));
        assert_eq!(table.len(), 1);
        // At exact expiry (t0 + 10s), prune removes it.
        table.prune(t0 + MDNS_INTEREST_TTL);
        assert!(table.is_empty());
        assert_eq!(table.len(), 0);

        // MdnsDedupeCache::prune, is_empty, and && guard in check_and_insert.
        let mut cache = MdnsDedupeCache::with_capacity_limit(2);
        assert!(cache.is_empty());
        let fp1 = [0x01u8; 32];
        let fp2 = [0x02u8; 32];
        assert!(!cache.check_and_insert(fp1, t0));
        assert!(!cache.is_empty());
        // With len=1 < max_entries=2 and fp1 already expired, inserting new fp2 must NOT
        // trigger the capacity-full prune branch, so len becomes 2 until prune() is called.
        assert!(!cache.check_and_insert(fp2, t0 + Duration::from_secs(3)));
        assert_eq!(cache.len(), 2);
        // Pruning at exact expiry of fp2 (t0 + 5s) empties the cache.
        cache.prune(t0 + Duration::from_secs(5));
        assert!(cache.is_empty());
        assert_eq!(cache.len(), 0);

        // MdnsPeerRateLimiter::len & is_empty.
        let mut rl = MdnsPeerRateLimiter::new(10);
        assert!(rl.is_empty());
        assert_eq!(rl.len(), 0);
        assert!(rl.allow(peer_a, 100));
        assert!(!rl.is_empty());
        assert_eq!(rl.len(), 1);
        assert!(rl.allow(peer_b, 100));
        assert_eq!(rl.len(), 2);
    }
}
