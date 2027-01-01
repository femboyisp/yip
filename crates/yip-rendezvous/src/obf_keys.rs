//! Per-network obfuscation key ring for multi-network rendezvous relays (#628).
//!
//! Each network in `--roots-dir` may carry a `<network-id-hex32>.obf-psk` file
//! next to `<network-id-hex32>.roots` holding 1 or 2 hex-encoded 32-byte PSKs
//! (line 1 = primary key, optional line 2 = grace key during rotation).
//!
//! Because obfuscated rendezvous packets carry no cleartext network ID, the
//! relay identifies the key in O(1) for known UDP sources via a bounded
//! source-address cache and rate-limits full key-ring trial scans for unknown
//! sources (per IPv4 `/32` or IPv6 `/64`) so junk floods stay cheap.

use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

use zeroize::Zeroize;

/// File suffix for per-network obfuscation PSK files in `--roots-dir`.
pub const OBF_PSK_SUFFIX: &str = ".obf-psk";

/// Maximum PSKs per network (primary + 1 grace key for zero-downtime rotation).
pub const MAX_KEYS_PER_NETWORK: usize = 2;

/// Maximum cached `(SocketAddr -> key)` entries.
const MAX_SRC_CACHE: usize = 65_536;

/// Source-address key cache TTL (5 minutes).
const SRC_CACHE_TTL_MS: u64 = 300_000;

/// Hash-table slots for the unknown-source trial-scan rate limiter.
const UNKNOWN_RATE_SLOTS: usize = 4_096;

/// Burst of full-ring trial scans allowed per unknown source IP/64.
const UNKNOWN_SCAN_BURST: u32 = 4;

/// Milliseconds per replenished unknown-source scan token (2 scans/sec).
const UNKNOWN_SCAN_REFILL_MS: u64 = 500;

/// Maximum bytes read from a `.obf-psk` file (2 × 64 hex + comments/whitespace).
const MAX_OBF_PSK_FILE_BYTES: u64 = 512;

/// Parse `<hex32>.obf-psk` into a 16-byte network ID.
pub fn obf_network_id_from_file_name(file_name: &str) -> Option<[u8; 16]> {
    if file_name.starts_with('.') {
        return None;
    }
    let stem = file_name.strip_suffix(OBF_PSK_SUFFIX)?;
    let bytes = decode_hex(stem)?;
    bytes.try_into().ok()
}

/// Parse 1 or 2 64-char hex 32-byte PSKs from text (ignoring blank lines and
/// `#` comments) and derive their 16-byte `yip_obf` keys. Raw PSK bytes are
/// zeroized immediately after derivation.
pub fn parse_obf_psk_file(contents: &str) -> Result<Vec<[u8; 16]>, String> {
    let mut derived = Vec::with_capacity(MAX_KEYS_PER_NETWORK);
    for (line_no, raw_line) in contents.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if derived.len() >= MAX_KEYS_PER_NETWORK {
            return Err(format!(
                "at most {MAX_KEYS_PER_NETWORK} obfuscation keys are allowed per network"
            ));
        }
        let mut psk = decode_hex_32(line).ok_or_else(|| {
            format!(
                "line {}: expected 64 hex characters (32-byte PSK)",
                line_no + 1
            )
        })?;
        let key = yip_obf::derive_key(&psk);
        psk.zeroize();
        if derived.contains(&key) {
            return Err(format!("line {}: duplicate obfuscation key", line_no + 1));
        }
        derived.push(key);
    }
    if derived.is_empty() {
        return Err("obfuscation key file contains no keys".to_string());
    }
    Ok(derived)
}

/// Derive 16-byte `yip_obf` keys from 1–2 hex-encoded 32-byte PSKs (e.g. from
/// a controller manifest).
pub fn derive_obf_psks_hex(psks_hex: &[String]) -> Result<Vec<[u8; 16]>, String> {
    if psks_hex.len() > MAX_KEYS_PER_NETWORK {
        return Err(format!(
            "at most {MAX_KEYS_PER_NETWORK} obfuscation keys are allowed per network"
        ));
    }
    let mut out = Vec::with_capacity(psks_hex.len());
    for (i, hex) in psks_hex.iter().enumerate() {
        let mut psk = decode_hex_32(hex.trim())
            .ok_or_else(|| format!("obf_psks_hex[{i}]: expected 64 hex characters"))?;
        let key = yip_obf::derive_key(&psk);
        psk.zeroize();
        if out.contains(&key) {
            return Err(format!("obf_psks_hex[{i}]: duplicate obfuscation key"));
        }
        out.push(key);
    }
    Ok(out)
}

/// Read and validate a `<network_id>.obf-psk` file from disk.
///
/// Refuses non-regular files and (on Unix) files that are group-writable or
/// world-accessible (`mode & 0o027 != 0`, allowing `0600` or `0640`).
const MAX_OBF_PSK_READ_BYTES: u64 = 513;

pub fn read_obf_psk_file(path: &Path) -> Result<Vec<[u8; 16]>, String> {
    let pre = std::fs::metadata(path).map_err(|e| format!("stat: {e}"))?;
    if !pre.is_file() {
        return Err("not a regular file".to_string());
    }
    let mut f = std::fs::File::open(path).map_err(|e| format!("open: {e}"))?;
    let meta = f.metadata().map_err(|e| format!("stat: {e}"))?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o027 != 0 {
            return Err(format!(
                "has mode {mode:03o}; must not be group-writable or world-accessible (chmod 600)"
            ));
        }
    }
    if meta.len() > MAX_OBF_PSK_FILE_BYTES {
        return Err(format!(
            "exceeds {MAX_OBF_PSK_FILE_BYTES} bytes (refusing oversized key file)"
        ));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(128));
    (&mut f)
        .take(MAX_OBF_PSK_READ_BYTES)
        .read_to_end(&mut buf)
        .map_err(|e| format!("read: {e}"))?;
    if buf.len() as u64 > MAX_OBF_PSK_FILE_BYTES {
        buf.zeroize();
        return Err(format!(
            "exceeds {MAX_OBF_PSK_FILE_BYTES} bytes (refusing oversized key file)"
        ));
    }
    let res = match std::str::from_utf8(&buf) {
        Ok(s) => parse_obf_psk_file(s),
        Err(_) => Err("not valid UTF-8".to_string()),
    };
    buf.zeroize();
    res
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    decode_hex(s)?.try_into().ok()
}

fn decode_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    s.as_bytes()
        .chunks(2)
        .map(|pair| {
            let hi = char::from(pair[0]).to_digit(16)?;
            let lo = char::from(pair[1]).to_digit(16)?;
            u8::try_from(hi * 16 + lo).ok()
        })
        .collect()
}

/// Global unknown-source trial-scan token bucket (#628). Caps aggregate
/// `O(N)` key-scan work across spoofed UDP sources and unauthenticated TLS
/// probes so an attacker cannot stall the relay by rotating source IPs.
const GLOBAL_UNKNOWN_SCAN_BURST: u32 = 64;
const GLOBAL_UNKNOWN_SCAN_REFILL_MS: u64 = 8;

/// Decoded TLS first-frame tuple: `(msg, matched_key, matched_network)`.
pub type DecodedTlsFrame = (crate::Message, [u8; 16], Option<[u8; 16]>);

/// Outcome of deobfuscating and decoding an inbound rendezvous datagram.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedInbound {
    /// Decoded rendezvous message.
    pub msg: crate::Message,
    /// Derived key that opened this datagram (`None` only when it arrived in plaintext).
    pub used_key: Option<[u8; 16]>,
    /// Network that owns `used_key`, or `None` when opened by the global `--obf-psk`
    /// or plaintext.
    pub matched_network: Option<[u8; 16]>,
}

#[derive(Clone, Copy, Default)]
struct RateSlot {
    tag: u64,
    tokens: u32,
    last_ms: u64,
}

#[derive(Clone, Copy)]
struct CachedSrc {
    key: [u8; 16],
    network: Option<[u8; 16]>,
    last_ms: u64,
}

/// Multi-network obfuscation key ring with O(1) UDP source-address caching and
/// bounded unknown-source trial scanning.
pub struct ObfKeyRing {
    global: Option<[u8; 16]>,
    per_network: HashMap<[u8; 16], Vec<[u8; 16]>>,
    /// Flat lookup table of `(key, network_id)` for trial scans.
    entries: Vec<([u8; 16], [u8; 16])>,
    src_cache: HashMap<SocketAddr, CachedSrc>,
    rate_key: [u8; 32],
    rate_slots: Box<[RateSlot]>,
    global_scan_tokens: u32,
    global_scan_last_ms: u64,
}

impl ObfKeyRing {
    /// Build a key ring with an optional global `--obf-psk` derived key.
    pub fn new(global: Option<[u8; 16]>) -> Self {
        let mut rate_key = [0u8; 32];
        let _ = getrandom::fill(&mut rate_key);
        Self {
            global,
            per_network: HashMap::new(),
            entries: Vec::new(),
            src_cache: HashMap::new(),
            rate_key,
            rate_slots: vec![RateSlot::default(); UNKNOWN_RATE_SLOTS].into_boxed_slice(),
            global_scan_tokens: GLOBAL_UNKNOWN_SCAN_BURST,
            global_scan_last_ms: 0,
        }
    }

    /// Whether any obfuscation key (global or per-network) is configured.
    pub fn is_active(&self) -> bool {
        self.global.is_some() || !self.per_network.is_empty()
    }

    /// Global `--obf-psk` derived key, if configured.
    pub fn global_key(&self) -> Option<[u8; 16]> {
        self.global
    }

    /// Number of networks with per-network obfuscation keys loaded.
    pub fn network_count(&self) -> usize {
        self.per_network.len()
    }

    /// Keys configured specifically for `network_id`, if any.
    pub fn network_keys(&self, network_id: &[u8; 16]) -> Option<&[[u8; 16]]> {
        self.per_network.get(network_id).map(Vec::as_slice)
    }

    /// Whether `used_key` is permitted for a packet claiming `network_id`.
    ///
    /// - If `network_id` has its own per-network keys, `used_key` MUST be one
    ///   of them (never another network's key, global key, or plaintext).
    /// - Otherwise, `used_key` must match `self.global` (or `None` when
    ///   neither per-network nor global key is set).
    pub fn key_allowed_for_network(
        &self,
        network_id: &[u8; 16],
        used_key: Option<&[u8; 16]>,
    ) -> bool {
        if let Some(keys) = self.per_network.get(network_id) {
            used_key.is_some_and(|k| keys.contains(k))
        } else {
            used_key == self.global.as_ref()
        }
    }

    /// Set (or update) the 1–2 derived obfuscation keys for `network_id`.
    pub fn set_network_keys(&mut self, network_id: [u8; 16], keys: Vec<[u8; 16]>) {
        if keys.is_empty() {
            self.remove_network_keys(&network_id);
            return;
        }
        if self.per_network.get(&network_id) == Some(&keys) {
            return;
        }
        self.per_network.insert(network_id, keys);
        self.rebuild_index();
        // Drop any cached source entries for this network whose key was rotated out.
        self.src_cache.retain(|_, c| {
            c.network != Some(network_id)
                || self
                    .per_network
                    .get(&network_id)
                    .is_some_and(|ks| ks.contains(&c.key))
        });
    }

    /// Remove per-network obfuscation keys for `network_id`.
    pub fn remove_network_keys(&mut self, network_id: &[u8; 16]) {
        if self.per_network.remove(network_id).is_some() {
            self.rebuild_index();
            self.src_cache.retain(|_, c| c.network != Some(*network_id));
        }
    }

    fn rebuild_index(&mut self) {
        self.entries.clear();
        for (net, keys) in &self.per_network {
            for k in keys {
                self.entries.push((*k, *net));
            }
        }
    }

    /// Primary outbound key for `network_id`: its first per-network key, or
    /// the global `--obf-psk` key if it has none.
    pub fn primary_key_for_network(&self, network_id: Option<&[u8; 16]>) -> Option<[u8; 16]> {
        if let Some(net) = network_id {
            if let Some(keys) = self.per_network.get(net) {
                if let Some(&first) = keys.first() {
                    return Some(first);
                }
            }
        }
        self.global
    }

    /// Outbound key for sending a message to `dst` (e.g. `RelayDeliver` or
    /// `PunchHint`). Prefers the exact key `dst` last used (supporting grace
    /// keys during rotation), falling back to `network_id`'s primary key or
    /// the global key.
    pub fn outbound_key_for(
        &self,
        dst: SocketAddr,
        network_id: Option<&[u8; 16]>,
    ) -> Option<[u8; 16]> {
        if let Some(cached) = self.src_cache.get(&dst) {
            let valid = match network_id {
                Some(net) => self.key_allowed_for_network(net, Some(&cached.key)),
                None => self.global == Some(cached.key),
            };
            if valid {
                return Some(cached.key);
            }
        }
        self.primary_key_for_network(network_id)
    }

    /// Deobfuscate and decode one inbound UDP datagram from `src`.
    ///
    /// - When `known_network` is `Some(net)` (already registered at `src`),
    ///   only that network's 1–2 keys (or `self.global`, or plaintext if
    ///   neither is set) are tried in O(1), enforcing strict per-network
    ///   isolation without touching the unknown-source scan budget.
    /// - When `known_network` is `None`:
    ///   - If obfuscation is inactive (`!self.is_active()`), decodes raw bytes
    ///     as plaintext.
    ///   - Tries `src`'s cached key first (O(1)).
    ///   - On cache miss, tries `self.global` directly when no per-network
    ///     keys exist, or runs a per-IP + globally rate-limited scan across
    ///     all keys (`peek_header` + `deobfuscate` + `crate::decode`).
    ///   - When `self.global.is_none()` and no per-network key matched, falls
    ///     back to plaintext so networks without `.obf-psk` on a shared relay
    ///     keep working; callers still enforce `key_allowed_for_network`.
    ///
    /// Unknown-source matches are NOT cached here; callers must call
    /// [`remember_src`](Self::remember_src) only after authorizing the message
    /// for `src`'s network.
    pub fn deobfuscate_udp(
        &mut self,
        src: SocketAddr,
        known_network: Option<[u8; 16]>,
        datagram: &[u8],
        now_ms: u64,
    ) -> Option<DecodedInbound> {
        if let Some(net) = known_network {
            if let Some(keys) = self.per_network.get(&net) {
                for &k in keys {
                    if let Some(msg) = Self::try_key(&k, datagram) {
                        if let Some(cached) = self.src_cache.get_mut(&src) {
                            cached.key = k;
                            cached.network = Some(net);
                            cached.last_ms = now_ms;
                        }
                        return Some(DecodedInbound {
                            msg,
                            used_key: Some(k),
                            matched_network: Some(net),
                        });
                    }
                }
                return None;
            }
            if let Some(gk) = self.global {
                let msg = Self::try_key(&gk, datagram)?;
                return Some(DecodedInbound {
                    msg,
                    used_key: Some(gk),
                    matched_network: None,
                });
            }
            let msg = crate::decode(datagram)?;
            return Some(DecodedInbound {
                msg,
                used_key: None,
                matched_network: None,
            });
        }

        if !self.is_active() {
            let msg = crate::decode(datagram)?;
            return Some(DecodedInbound {
                msg,
                used_key: None,
                matched_network: None,
            });
        }
        // Fast path: O(1) cached key for known source address.
        if let Some(cached) = self.src_cache.get_mut(&src) {
            if let Some(msg) = Self::try_key(&cached.key, datagram) {
                cached.last_ms = now_ms;
                return Some(DecodedInbound {
                    msg,
                    used_key: Some(cached.key),
                    matched_network: cached.network,
                });
            }
        }
        // Single global key only: O(1), no trial scan needed.
        if self.per_network.is_empty() {
            let gk = self.global?;
            let msg = Self::try_key(&gk, datagram)?;
            return Some(DecodedInbound {
                msg,
                used_key: Some(gk),
                matched_network: None,
            });
        }
        // Slow path: unknown source or rotated key — rate-limit trial scans.
        if self.allow_unknown_scan(src.ip(), now_ms) {
            if let Some((msg, key, net)) = self.try_all_keys(datagram) {
                return Some(DecodedInbound {
                    msg,
                    used_key: Some(key),
                    matched_network: net,
                });
            }
        }
        // Mixed relay (no global --obf-psk): allow plaintext fallback for
        // networks that do not have a per-network .obf-psk.
        if self.global.is_none() {
            if let Some(msg) = crate::decode(datagram) {
                return Some(DecodedInbound {
                    msg,
                    used_key: None,
                    matched_network: None,
                });
            }
        }
        None
    }

    /// Record `src`'s verified obfuscation key in the O(1) source cache.
    pub fn remember_src(
        &mut self,
        src: SocketAddr,
        key: [u8; 16],
        network: Option<[u8; 16]>,
        now_ms: u64,
    ) {
        self.record_src(src, key, network, now_ms);
    }

    /// Deobfuscate and decode the first TLS frame off a newly accepted
    /// connection. Applies the global unknown-scan rate limit when scanning
    /// multiple per-network keys.
    pub fn deobfuscate_tls_frame(&mut self, env: &[u8], now_ms: u64) -> Option<DecodedTlsFrame> {
        if self.per_network.is_empty() {
            let gk = self.global?;
            let msg = Self::try_key(&gk, env)?;
            return Some((msg, gk, None));
        }
        if !self.allow_global_unknown_scan(now_ms) {
            return None;
        }
        self.try_all_keys(env)
    }

    /// Check one key with zero allocations on header mismatch (`peek_header`),
    /// verify zero trailing padding (`peek_strict`), then deobfuscate and
    /// validate that the body decodes as a rendezvous [`crate::Message`].
    fn try_key(key: &[u8; 16], env: &[u8]) -> Option<crate::Message> {
        let (ptype, _body_len) = yip_obf::peek_header(key, env)?;
        if ptype != yip_obf::RDV_TYPE {
            return None;
        }
        yip_obf::peek_strict(key, env)?;
        let (_ptype2, body) = yip_obf::deobfuscate(key, env)?;
        crate::decode(&body)
    }

    fn try_all_keys(&self, env: &[u8]) -> Option<DecodedTlsFrame> {
        if let Some(gk) = self.global {
            if let Some(msg) = Self::try_key(&gk, env) {
                return Some((msg, gk, None));
            }
        }
        for &(key, net) in &self.entries {
            if let Some(msg) = Self::try_key(&key, env) {
                return Some((msg, key, Some(net)));
            }
        }
        None
    }

    fn record_src(
        &mut self,
        src: SocketAddr,
        key: [u8; 16],
        network: Option<[u8; 16]>,
        now_ms: u64,
    ) {
        if self.src_cache.len() >= MAX_SRC_CACHE && !self.src_cache.contains_key(&src) {
            self.sweep(now_ms);
            if self.src_cache.len() >= MAX_SRC_CACHE {
                return;
            }
        }
        self.src_cache.insert(
            src,
            CachedSrc {
                key,
                network,
                last_ms: now_ms,
            },
        );
    }

    /// Drop expired source-address cache entries.
    pub fn sweep(&mut self, now_ms: u64) {
        self.src_cache
            .retain(|_, c| now_ms.saturating_sub(c.last_ms) <= SRC_CACHE_TTL_MS);
    }

    fn allow_global_unknown_scan(&mut self, now_ms: u64) -> bool {
        let earned =
            now_ms.saturating_sub(self.global_scan_last_ms) / GLOBAL_UNKNOWN_SCAN_REFILL_MS;
        if earned > 0 {
            let earned = u32::try_from(earned).unwrap_or(u32::MAX);
            self.global_scan_tokens = self
                .global_scan_tokens
                .saturating_add(earned)
                .min(GLOBAL_UNKNOWN_SCAN_BURST);
            self.global_scan_last_ms = now_ms;
        }
        if self.global_scan_tokens == 0 {
            return false;
        }
        self.global_scan_tokens -= 1;
        true
    }

    fn allow_unknown_scan(&mut self, ip: IpAddr, now_ms: u64) -> bool {
        let mut id = [0u8; 9];
        match ip {
            IpAddr::V4(v4) => {
                id[0] = 4;
                id[1..5].copy_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                id[0] = 6;
                id[1..9].copy_from_slice(&v6.octets()[..8]);
            }
        }
        let hash = blake3::keyed_hash(&self.rate_key, &id);
        let b = hash.as_bytes();
        let idx = (u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]) as usize)
            % UNKNOWN_RATE_SLOTS;
        let tag = u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]).max(1);
        if self.rate_slots[idx].tag != tag {
            if !self.allow_global_unknown_scan(now_ms) {
                return false;
            }
            self.rate_slots[idx] = RateSlot {
                tag,
                tokens: UNKNOWN_SCAN_BURST - 1,
                last_ms: now_ms,
            };
            return true;
        }
        let earned = now_ms.saturating_sub(self.rate_slots[idx].last_ms) / UNKNOWN_SCAN_REFILL_MS;
        if earned > 0 {
            let earned = u32::try_from(earned).unwrap_or(u32::MAX);
            self.rate_slots[idx].tokens = self.rate_slots[idx]
                .tokens
                .saturating_add(earned)
                .min(UNKNOWN_SCAN_BURST);
            self.rate_slots[idx].last_ms = now_ms;
        }
        if self.rate_slots[idx].tokens == 0 {
            return false;
        }
        if !self.allow_global_unknown_scan(now_ms) {
            return false;
        }
        self.rate_slots[idx].tokens -= 1;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NET_A: [u8; 16] = [0xaa; 16];
    const NET_B: [u8; 16] = [0xbb; 16];

    fn obf_msg(psk: &[u8; 32], msg: &crate::Message) -> Vec<u8> {
        let key = yip_obf::derive_key(psk);
        let mut body = Vec::new();
        crate::encode(msg, &mut body);
        yip_obf::obfuscate(&key, yip_obf::RDV_TYPE, &body, 0).unwrap()
    }

    #[test]
    fn parse_obf_psk_file_supports_one_or_two_keys_and_rejects_bad() {
        let k1 = "11".repeat(32);
        let k2 = "22".repeat(32);
        let k3 = "33".repeat(32);
        let keys = parse_obf_psk_file(&format!("# comment\n{k1}\n\n{k2}\n")).unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0], yip_obf::derive_key(&[0x11; 32]));
        assert_eq!(keys[1], yip_obf::derive_key(&[0x22; 32]));

        assert!(parse_obf_psk_file("").is_err());
        assert!(parse_obf_psk_file("# only comment\n").is_err());
        assert!(parse_obf_psk_file(&format!("{k1}\n{k1}\n")).is_err());
        assert!(parse_obf_psk_file(&format!("{k1}\n{k2}\n{k3}\n")).is_err());
        assert!(parse_obf_psk_file("not-hex").is_err());

        // Single-key derive_obf_psks_hex succeeds (kills `> 2` -> `< 2`).
        assert_eq!(
            derive_obf_psks_hex(std::slice::from_ref(&k1))
                .unwrap()
                .len(),
            1
        );
        assert!(derive_obf_psks_hex(&[k1, k2, k3]).is_err());
    }

    #[test]
    fn obf_file_name_matching() {
        let hex = "aa".repeat(16);
        assert_eq!(
            obf_network_id_from_file_name(&format!("{hex}.obf-psk")),
            Some(NET_A)
        );
        assert_eq!(
            obf_network_id_from_file_name(&format!(".{hex}.obf-psk")),
            None
        );
        assert_eq!(obf_network_id_from_file_name(&format!("{hex}.roots")), None);
        assert_eq!(obf_network_id_from_file_name("short.obf-psk"), None);
    }

    #[test]
    fn per_network_keys_isolate_networks_and_support_grace_rotation() {
        let psk_a1 = [0x11; 32];
        let psk_a2 = [0x12; 32];
        let psk_b = [0x22; 32];
        let k_a1 = yip_obf::derive_key(&psk_a1);
        let k_a2 = yip_obf::derive_key(&psk_a2);
        let k_b = yip_obf::derive_key(&psk_b);

        let mut ring = ObfKeyRing::new(None);
        ring.set_network_keys(NET_A, vec![k_a2, k_a1]); // primary=a2, grace=a1
        ring.set_network_keys(NET_B, vec![k_b]);

        let src_a: SocketAddr = "198.51.100.1:40000".parse().unwrap();
        let src_b: SocketAddr = "198.51.100.2:40001".parse().unwrap();

        // A node still on grace key a1 decodes and after caching its outbound key is a1.
        let msg_a1 = crate::Message::Lookup { node: [1u8; 16] };
        let env_a1 = obf_msg(&psk_a1, &msg_a1);
        let dec = ring.deobfuscate_udp(src_a, None, &env_a1, 1000).unwrap();
        assert_eq!(dec.msg, msg_a1);
        assert_eq!(dec.used_key, Some(k_a1));
        assert_eq!(dec.matched_network, Some(NET_A));
        ring.remember_src(src_a, k_a1, Some(NET_A), 1000);
        assert_eq!(ring.outbound_key_for(src_a, Some(&NET_A)), Some(k_a1));

        // Key isolation: B's key is rejected for NET_A, A's key is rejected for NET_B.
        assert!(ring.key_allowed_for_network(&NET_A, Some(&k_a1)));
        assert!(ring.key_allowed_for_network(&NET_A, Some(&k_a2)));
        assert!(!ring.key_allowed_for_network(&NET_A, Some(&k_b)));
        assert!(!ring.key_allowed_for_network(&NET_A, None));

        // When known_network is Some(NET_A), a packet under B's key is rejected immediately.
        let msg_b = crate::Message::Lookup { node: [2u8; 16] };
        let env_b = obf_msg(&psk_b, &msg_b);
        assert!(ring
            .deobfuscate_udp(src_a, Some(NET_A), &env_b, 1000)
            .is_none());

        // B decodes with its own key.
        let dec_b = ring.deobfuscate_udp(src_b, None, &env_b, 1000).unwrap();
        assert_eq!(dec_b.matched_network, Some(NET_B));
        ring.remember_src(src_b, k_b, Some(NET_B), 1000);
        assert_eq!(ring.outbound_key_for(src_b, Some(&NET_B)), Some(k_b));

        // Rotating a1 out evicts src_a's cached grace key and falls back to primary a2.
        ring.set_network_keys(NET_A, vec![k_a2]);
        assert_eq!(ring.outbound_key_for(src_a, Some(&NET_A)), Some(k_a2));
        assert!(ring
            .deobfuscate_udp(src_a, Some(NET_A), &env_a1, 2000)
            .is_none());
    }

    #[test]
    fn mixed_relay_without_global_psk_still_accepts_plaintext_networks() {
        let psk_a = [0x11; 32];
        let mut ring = ObfKeyRing::new(None);
        ring.set_network_keys(NET_A, vec![yip_obf::derive_key(&psk_a)]);

        let src_plain: SocketAddr = "198.51.100.3:5000".parse().unwrap();
        let msg = crate::Message::RegChallengeReq;
        let mut plain = Vec::new();
        crate::encode(&msg, &mut plain);

        // Plaintext packet for a network without .obf-psk still decodes.
        let dec = ring
            .deobfuscate_udp(src_plain, None, &plain, 1000)
            .expect("plaintext network must not be black-holed on mixed relay");
        assert_eq!(dec.msg, msg);
        assert_eq!(dec.used_key, None);
        assert!(ring.key_allowed_for_network(&NET_B, None));
        assert!(!ring.key_allowed_for_network(&NET_A, None));

        // Known plaintext network decodes in O(1) without scanning.
        let dec2 = ring
            .deobfuscate_udp(src_plain, Some(NET_B), &plain, 1000)
            .unwrap();
        assert_eq!(dec2.used_key, None);
    }

    #[test]
    fn large_ring_trial_scan_validates_message_and_avoids_false_positives() {
        let mut ring = ObfKeyRing::new(None);
        for i in 0u32..1_000 {
            let mut net = [0u8; 16];
            net[..4].copy_from_slice(&i.to_le_bytes());
            let mut psk = [0u8; 32];
            psk[..4].copy_from_slice(&i.to_le_bytes());
            ring.set_network_keys(net, vec![yip_obf::derive_key(&psk)]);
        }
        let target_psk = [0xfe; 32];
        let target_net = [0xfe; 16];
        let target_key = yip_obf::derive_key(&target_psk);
        ring.set_network_keys(target_net, vec![target_key]);

        // 1,200-byte RelaySend payload where unvalidated peek would false-positive.
        let msg = crate::Message::RelaySend {
            src: [6u8; 16],
            dst: [7u8; 16],
            payload: vec![0x42; 1_180],
        };
        let env = obf_msg(&target_psk, &msg);
        let src: SocketAddr = "198.51.100.77:5000".parse().unwrap();
        let dec = ring
            .deobfuscate_udp(src, None, &env, 1000)
            .expect("must find true key across 1,001 keys");
        assert_eq!(dec.msg, msg);
        assert_eq!(dec.used_key, Some(target_key));
        assert_eq!(dec.matched_network, Some(target_net));

        // Non-zero trailing padding must be rejected by `peek_strict`.
        let mut body = Vec::new();
        crate::encode(&msg, &mut body);
        let mut padded = yip_obf::obfuscate(&target_key, yip_obf::RDV_TYPE, &body, 16).unwrap();
        assert!(ring
            .deobfuscate_udp(src, Some(target_net), &padded, 1001)
            .is_some());
        *padded.last_mut().unwrap() ^= 0xff;
        assert!(ring
            .deobfuscate_udp(src, Some(target_net), &padded, 1002)
            .is_none());
    }

    #[test]
    fn unknown_source_junk_is_rate_limited_while_known_source_stays_fast() {
        let psk_a = [0x11; 32];
        let k_a = yip_obf::derive_key(&psk_a);
        let mut ring = ObfKeyRing::new(None);
        ring.set_network_keys(NET_A, vec![k_a]);

        let known: SocketAddr = "198.51.100.10:5000".parse().unwrap();
        let junk_src: SocketAddr = "198.51.100.99:5000".parse().unwrap();
        let env = obf_msg(&psk_a, &crate::Message::RegChallengeReq);

        // Prime known source cache.
        assert!(ring.deobfuscate_udp(known, None, &env, 100).is_some());
        ring.remember_src(known, k_a, Some(NET_A), 100);

        // Burn junk_src's unknown-source burst at t=100.
        for _ in 0..UNKNOWN_SCAN_BURST {
            assert!(ring
                .deobfuscate_udp(junk_src, None, b"not-a-valid-packet-at-all", 100)
                .is_none());
        }
        // Even a valid packet from junk_src must not run a trial scan at t=100
        // (or right before refill at UNKNOWN_SCAN_REFILL_MS - 1).
        assert!(ring
            .deobfuscate_udp(junk_src, None, &env, 100)
            .and_then(|d| d.used_key)
            .is_none());
        assert!(ring
            .deobfuscate_udp(junk_src, None, &env, 100 + UNKNOWN_SCAN_REFILL_MS - 1)
            .and_then(|d| d.used_key)
            .is_none());
        // After UNKNOWN_SCAN_REFILL_MS, junk_src gets a token again and decodes.
        assert_eq!(
            ring.deobfuscate_udp(junk_src, None, &env, 100 + UNKNOWN_SCAN_REFILL_MS)
                .and_then(|d| d.used_key),
            Some(k_a)
        );
        // Known source never touches the unknown-source limiter.
        for _ in 0..20 {
            assert!(ring.deobfuscate_udp(known, None, &env, 100).is_some());
        }
    }

    #[test]
    fn ring_accessors_cache_eviction_sweep_and_tls_global_rate_limit() {
        let psk_g = [0x01; 32];
        let psk_a1 = [0x11; 32];
        let psk_a2 = [0x12; 32];
        let psk_b = [0x22; 32];
        let k_g = yip_obf::derive_key(&psk_g);
        let k_a1 = yip_obf::derive_key(&psk_a1);
        let k_a2 = yip_obf::derive_key(&psk_a2);
        let k_b = yip_obf::derive_key(&psk_b);

        // Empty ring accessors.
        let mut ring = ObfKeyRing::new(None);
        assert!(!ring.is_active());
        assert_eq!(ring.global_key(), None);
        assert_eq!(ring.network_count(), 0);
        assert_eq!(ring.network_keys(&NET_A), None);

        // Global-only ring accessors & outbound_key_for(_, None).
        let mut global_ring = ObfKeyRing::new(Some(k_g));
        assert!(global_ring.is_active());
        assert_eq!(global_ring.global_key(), Some(k_g));
        let src_g: SocketAddr = "198.51.100.5:5000".parse().unwrap();
        global_ring.remember_src(src_g, k_a1, None, 100);
        // Wrong cached key for None network must fall back to global key.
        assert_eq!(global_ring.outbound_key_for(src_g, None), Some(k_g));
        global_ring.remember_src(src_g, k_g, None, 100);
        assert_eq!(global_ring.outbound_key_for(src_g, None), Some(k_g));
        // TLS global-only fast path.
        let tls_env_g = obf_msg(&psk_g, &crate::Message::RegChallengeReq);
        assert_eq!(
            global_ring
                .deobfuscate_tls_frame(&tls_env_g, 100)
                .map(|(_, k, _)| k),
            Some(k_g)
        );

        // Multi-network ring: set/rotate/remove preserves other networks' src_cache.
        ring.set_network_keys(NET_A, vec![k_a1]);
        ring.set_network_keys(NET_B, vec![k_b]);
        assert!(ring.is_active());
        assert_eq!(ring.network_count(), 2);
        assert_eq!(ring.network_keys(&NET_A), Some(&[k_a1][..]));
        let src_a: SocketAddr = "198.51.100.11:5000".parse().unwrap();
        let src_b: SocketAddr = "198.51.100.12:5000".parse().unwrap();
        ring.remember_src(src_a, k_a1, Some(NET_A), 1_000);
        ring.remember_src(src_b, k_b, Some(NET_B), 1_000);

        // Rotating NET_A to [k_a2] evicts src_a but keeps src_b cached.
        ring.set_network_keys(NET_A, vec![k_a2]);
        assert!(!ring.src_cache.contains_key(&src_a));
        assert!(ring.src_cache.contains_key(&src_b));

        // Removing NET_A keeps NET_B and src_b intact, and clears NET_A.
        ring.remember_src(src_a, k_a2, Some(NET_A), 1_000);
        ring.remove_network_keys(&NET_A);
        assert_eq!(ring.network_count(), 1);
        assert_eq!(ring.network_keys(&NET_A), None);
        assert!(!ring.src_cache.contains_key(&src_a));
        assert!(ring.src_cache.contains_key(&src_b));

        // sweep() keeps entries at exact SRC_CACHE_TTL_MS and evicts at +1 ms.
        ring.sweep(1_000 + SRC_CACHE_TTL_MS);
        assert!(ring.src_cache.contains_key(&src_b));
        ring.sweep(1_000 + SRC_CACHE_TTL_MS + 1);
        assert!(!ring.src_cache.contains_key(&src_b));

        // TLS multi-network trial scan + global unknown-scan burst & refill.
        let tls_env_b = obf_msg(&psk_b, &crate::Message::RegChallengeReq);
        for _ in 0..GLOBAL_UNKNOWN_SCAN_BURST {
            assert_eq!(
                ring.deobfuscate_tls_frame(&tls_env_b, 100)
                    .map(|(_, k, n)| (k, n)),
                Some((k_b, Some(NET_B)))
            );
        }
        // Exhausted at t=100 and right before refill.
        assert!(ring.deobfuscate_tls_frame(&tls_env_b, 100).is_none());
        assert!(ring
            .deobfuscate_tls_frame(&tls_env_b, 100 + GLOBAL_UNKNOWN_SCAN_REFILL_MS - 1)
            .is_none());
        // Refills at GLOBAL_UNKNOWN_SCAN_REFILL_MS.
        assert!(ring
            .deobfuscate_tls_frame(&tls_env_b, 100 + GLOBAL_UNKNOWN_SCAN_REFILL_MS)
            .is_some());
    }

    #[test]
    fn record_src_respects_max_src_cache_and_sweeps_expired_entries() {
        let k = yip_obf::derive_key(&[0x33; 32]);
        let mut ring = ObfKeyRing::new(None);
        for i in 0..MAX_SRC_CACHE {
            let a = (i >> 16) as u8;
            let b = ((i >> 8) & 0xff) as u8;
            let c = (i & 0xff) as u8;
            let addr = SocketAddr::from(([10, a, b, c], 5000));
            ring.remember_src(addr, k, Some(NET_A), 10);
        }
        assert_eq!(ring.src_cache.len(), MAX_SRC_CACHE);

        // Updating an existing key still succeeds at capacity.
        let existing = SocketAddr::from(([10, 0, 0, 0], 5000));
        ring.remember_src(existing, k, Some(NET_A), 20);
        assert_eq!(ring.src_cache.get(&existing).unwrap().last_ms, 20);

        // Inserting a brand-new key while all entries are fresh is refused.
        let extra = SocketAddr::from(([198, 51, 100, 1], 5000));
        ring.remember_src(extra, k, Some(NET_A), 20);
        assert!(!ring.src_cache.contains_key(&extra));

        // Once old entries expire, record_src sweeps and admits the new entry.
        ring.remember_src(extra, k, Some(NET_A), 20 + SRC_CACHE_TTL_MS + 1);
        assert!(ring.src_cache.contains_key(&extra));
    }

    #[cfg(unix)]
    #[test]
    fn read_obf_psk_file_refuses_world_or_group_writable_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("yip-obf-perm-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("test.obf-psk");
        std::fs::write(&p, format!("{}\n", "aa".repeat(32))).unwrap();

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_obf_psk_file(&p).is_err());

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o660)).unwrap();
        assert!(read_obf_psk_file(&p).is_err());

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(read_obf_psk_file(&p).is_ok());

        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_obf_psk_file(&p).is_ok());

        // Exact 512-byte file ending with the final hex digit (no trailing
        // newline) is accepted; 513-byte file is rejected.
        let key_hex = "aa".repeat(32);
        let pad_512 = format!("#{}\n{key_hex}", "x".repeat(512 - key_hex.len() - 2));
        assert_eq!(pad_512.len(), 512);
        std::fs::write(&p, &pad_512).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_obf_psk_file(&p).is_ok());

        let pad_513 = format!("{pad_512}\n");
        assert_eq!(pad_513.len(), 513);
        std::fs::write(&p, &pad_513).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_obf_psk_file(&p).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
