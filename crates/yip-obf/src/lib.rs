//! `yip-obf`: the anti-DPI obfuscation envelope. Wraps a datagram body with a
//! keyed, per-packet-randomized mask so an observer without the key sees only
//! uniform-random bytes — no fixed value, no fixed type byte, no fixed size.
//! A keystream XOR (SipHash-CTR), NOT an AEAD: it hides the fingerprint only;
//! content secrecy/integrity remain the inner layer's job (Noise / AEAD /
//! yip-wire tag), which fail-closed on a wrong key.
#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use siphasher::sip::SipHasher24;
use std::hash::Hasher;

pub const NONCE_LEN: usize = 8;
/// nonce(8) + type(1) + body_len(2) minimum.
pub const MIN_ENVELOPE: usize = NONCE_LEN + 3;

/// The obfuscation `ptype` for a rendezvous-protocol message (`yip_rendezvous::Message`
/// bytes), distinct from `yipd`'s tunnel `PacketType` values (0..=6). Shared by the
/// `yipd` rendezvous client and the `yip-rendezvous` server so both sides mask/unmask
/// the rendezvous-message layer under the same type tag.
pub const RDV_TYPE: u8 = 7;

/// Decoy/junk datagram type (3b). A datagram wrapped under this ptype carries
/// no real data; the receiver drops it silently. Distinct from the tunnel
/// `PacketType` values (0..=6) and `RDV_TYPE` (7).
pub const JUNK_TYPE: u8 = 8;

/// A fast, non-cryptographic xorshift64* PRNG for junk bodies/lengths/counts.
/// Seeded once from the OS RNG; thereafter pure userspace (no syscall per
/// draw). NOT for any security decision — junk bytes are keystream-masked by
/// `obfuscate`, so their content is irrelevant to indistinguishability.
#[derive(Debug, Clone)]
pub struct XorShift64 {
    state: u64,
}

impl XorShift64 {
    /// Nonzero seed guarantee: bitwise OR with 1 ensures state is never 0.
    #[inline]
    pub const fn ensure_nonzero(seed: u64) -> u64 {
        seed | 1
    }

    /// Construct a PRNG from a known seed.
    pub const fn from_seed(seed: u64) -> Self {
        Self {
            state: Self::ensure_nonzero(seed),
        }
    }

    #[expect(
        clippy::expect_used,
        reason = "OS RNG failure is unrecoverable when seeding PRNG"
    )]
    pub fn from_getrandom() -> Self {
        let mut seed = [0u8; 8];
        getrandom::fill(&mut seed).expect("OS RNG");
        Self::from_seed(u64::from_le_bytes(seed))
    }

    pub fn next_u64(&mut self) -> u64 {
        // xorshift64* (Marsaglia / Vigna).
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    /// Uniform-ish value in `lo..=hi_inclusive`; returns `lo` if the range is
    /// empty/degenerate. Modulo bias is irrelevant for junk sizing.
    pub fn gen_range(&mut self, lo: u64, hi_inclusive: u64) -> u64 {
        if lo >= hi_inclusive {
            return lo;
        }
        let span = hi_inclusive - lo + 1;
        lo + (self.next_u64() % span)
    }

    pub fn fill(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

impl rand_core::RngCore for XorShift64 {
    fn next_u32(&mut self) -> u32 {
        self.next_u64() as u32
    }

    fn next_u64(&mut self) -> u64 {
        self.next_u64()
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.fill(dest);
    }
}

pub mod daita;
pub use daita::{DaitaAction, DaitaEngine, DaitaError, DaitaProfile};

pub const OBF_KEY_CONTEXT_V2: &str = "yip-obf-v1";

/// Derive the 16-byte SipHash key from the network `obf_psk` (or any keying
/// material — the caller also uses this to derive a per-session key from hp_key).
pub fn derive_key(psk: &[u8]) -> [u8; 16] {
    let digest = blake3::derive_key(OBF_KEY_CONTEXT_V2, psk);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[0..16]);
    out
}

/// SipHash-CTR keystream of `n` bytes: SipHash24(key, nonce ‖ counter_be) per
/// 8-byte block. Same construction as `yip-wire`'s header mask.
#[cfg(test)]
fn keystream(key: &[u8; 16], nonce: &[u8; NONCE_LEN], n: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(n);
    let mut counter: u64 = 0;
    while out.len() < n {
        let mut h = SipHasher24::new_with_key(key);
        h.write(nonce);
        h.write(&counter.to_be_bytes());
        out.extend_from_slice(&h.finish().to_be_bytes());
        counter = counter.wrapping_add(1);
    }
    out.truncate(n);
    out
}

#[expect(
    clippy::expect_used,
    reason = "OS RNG failure is unrecoverable when drawing an obfuscation nonce"
)]
fn random_nonce() -> [u8; NONCE_LEN] {
    let mut n = [0u8; NONCE_LEN];
    getrandom::fill(&mut n).expect("OS RNG");
    n
}

/// Wrap `(ptype, body)` with `pad_len` trailing padding bytes into the provided
/// buffer `out`, reusing its allocated capacity without fresh heap allocations.
///
/// The padding is zeros before masking, so it looks random on the wire and
/// unmasks to zeros under the right key. [`peek_strict`] relies on
/// this to tell the right key from a wrong one: keep it zeros.
///
/// Returns `false` — instead of panicking — when `body.len()` exceeds `u16::MAX`
/// and so cannot fit the envelope's `body_len` field (#44 fail-soft).
pub fn obfuscate_into(
    key: &[u8; 16],
    ptype: u8,
    body: &[u8],
    pad_len: usize,
    out: &mut Vec<u8>,
) -> bool {
    out.clear();
    let body_len = match u16::try_from(body.len()).ok() {
        Some(l) => l,
        None => return false,
    };
    out.reserve(NONCE_LEN + 3 + body.len() + pad_len);
    let nonce = random_nonce();
    out.extend_from_slice(&nonce);
    let plaintext_start = out.len();
    out.push(ptype);
    out.extend_from_slice(&body_len.to_be_bytes());
    out.extend_from_slice(body);
    out.resize(out.len() + pad_len, 0);

    let mut counter: u64 = 0;
    for chunk in out[plaintext_start..].chunks_mut(8) {
        let mut h = SipHasher24::new_with_key(key);
        h.write(&nonce);
        h.write(&counter.to_be_bytes());
        let ks = h.finish().to_be_bytes();
        counter = counter.wrapping_add(1);
        for (byte, k) in chunk.iter_mut().zip(ks) {
            *byte ^= k;
        }
    }
    true
}

/// Wrap `(ptype, body)` with `pad_len` trailing padding bytes (zeros before
/// masking, see [`obfuscate_into`]).
///
/// Returns `None` — instead of panicking — when `body.len()` exceeds
/// `u16::MAX` and so cannot fit the envelope's `body_len` field (#44: a
/// wire-facing daemon function must never panic on an oversized body, e.g.
/// an unbounded gossip digest; the caller is expected to bound/chunk its
/// input, but this is the fail-soft backstop).
pub fn obfuscate(key: &[u8; 16], ptype: u8, body: &[u8], pad_len: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(NONCE_LEN + 3 + body.len() + pad_len);
    if obfuscate_into(key, ptype, body, pad_len, &mut out) {
        Some(out)
    } else {
        None
    }
}

/// The `(ptype, body_len)` that [`deobfuscate`] would return under `key`, or
/// `None` exactly when it would return `None`, computing only the first
/// keystream block (one SipHash) instead of the whole datagram. A cheap
/// pre-filter when trying many candidate keys.
pub fn peek_header(key: &[u8; 16], dg: &[u8]) -> Option<(u8, usize)> {
    if dg.len() < MIN_ENVELOPE {
        return None;
    }
    let nonce: [u8; NONCE_LEN] = dg[..NONCE_LEN].try_into().ok()?;
    let mut h = SipHasher24::new_with_key(key);
    h.write(&nonce);
    h.write(&0u64.to_be_bytes());
    let ks = h.finish().to_be_bytes();
    let masked = &dg[NONCE_LEN..];
    let ptype = masked[0] ^ ks[0];
    let body_len = usize::from(u16::from_be_bytes([masked[1] ^ ks[1], masked[2] ^ ks[2]]));
    (3 + body_len <= masked.len()).then_some((ptype, body_len))
}

/// Recover `(ptype, body)`, or `None` if too short / length-inconsistent.
///
/// Streams SipHash-CTR keystream in-place for only the 3-byte header and
/// `body_len` payload bytes, skipping trailing padding and avoiding a second
/// keystream allocation (#481).
pub fn deobfuscate(key: &[u8; 16], dg: &[u8]) -> Option<(u8, Vec<u8>)> {
    if dg.len() < MIN_ENVELOPE {
        return None;
    }
    let nonce: [u8; NONCE_LEN] = dg[..NONCE_LEN].try_into().ok()?;
    let masked = &dg[NONCE_LEN..];

    let mut h0 = SipHasher24::new_with_key(key);
    h0.write(&nonce);
    h0.write(&0u64.to_be_bytes());
    let ks0 = h0.finish().to_be_bytes();

    let ptype = masked[0] ^ ks0[0];
    let body_len = usize::from(u16::from_be_bytes([masked[1] ^ ks0[1], masked[2] ^ ks0[2]]));
    let end = 3 + body_len;
    if end > masked.len() {
        return None;
    }

    let mut body = masked[3..end].to_vec();
    // First up-to-5 body bytes share keystream block 0 (bytes 3..8).
    let head = body.len().min(5);
    for (b, k) in body[..head].iter_mut().zip(&ks0[3..3 + head]) {
        *b ^= *k;
    }
    // Remaining body bytes align on 8-byte keystream blocks starting at counter 1.
    let mut counter: u64 = 1;
    for chunk in body[head..].chunks_mut(8) {
        let mut h = SipHasher24::new_with_key(key);
        h.write(&nonce);
        h.write(&counter.to_be_bytes());
        let ks = h.finish().to_be_bytes();
        counter = counter.wrapping_add(1);
        for (b, k) in chunk.iter_mut().zip(ks) {
            *b ^= k;
        }
    }
    Some((ptype, body))
}

/// [`peek_header`], but also `None` unless every byte after the body (the
/// padding) unmasks to zero, and with the padding length as the third value.
/// Only the header's and the padding's keystream is computed.
///
/// The envelope has no integrity check, so a wrong key yields a plausible type
/// and length now and then. Its implied padding, though, is random bytes, and
/// all-zero only by chance: one in 256 per byte. A padding length of 0 is
/// therefore no evidence for the key.
pub fn peek_strict(key: &[u8; 16], dg: &[u8]) -> Option<(u8, usize, usize)> {
    let (ptype, body_len) = peek_header(key, dg)?;
    let (nonce, region) = dg.split_first_chunk::<NONCE_LEN>()?;
    let end = 3 + body_len;
    // The block the padding starts in, and where in it.
    let (first, skip) = (end / 8, end % 8);
    let clear = (first as u64..)
        .zip(region[first * 8..].chunks(8))
        .flat_map(|(counter, chunk)| {
            let mut h = SipHasher24::new_with_key(key);
            h.write(nonce);
            h.write(&counter.to_be_bytes());
            chunk.iter().copied().zip(h.finish().to_be_bytes())
        })
        .skip(skip)
        .all(|(b, k)| b == k);
    clear.then_some((ptype, body_len, region.len() - end))
}

/// Presets configuring packet length quantization (DAITA) and cover traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TrafficDefensePreset {
    #[default]
    Off,
    Balanced,
    Paranoid,
}

impl TrafficDefensePreset {
    pub const fn default_buckets(&self) -> &'static [usize] {
        match self {
            Self::Off => &[],
            Self::Balanced => &[256, 512, 1024, 1420],
            Self::Paranoid => &[512, 1420],
        }
    }

    pub const fn default_cover_interval_ms(&self) -> Option<u64> {
        match self {
            Self::Off => None,
            Self::Balanced => Some(500),
            Self::Paranoid => Some(150),
        }
    }

    pub const fn default_cover_burst_max(&self) -> u64 {
        match self {
            Self::Off => 1,
            Self::Balanced => 2,
            Self::Paranoid => 4,
        }
    }

    pub const fn default_jitter_max_ms(&self) -> u64 {
        match self {
            Self::Off => 0,
            Self::Balanced => 2,
            Self::Paranoid => 4,
        }
    }
}

/// Round a raw datagram wire length up to the nearest configured bucket size,
/// bounded by `max_budget`.
///
/// - If `buckets.is_empty()`, returns `raw_wire_len`.
/// - Scans ascending `buckets`: for the first `b >= raw_wire_len`, if `b <= max_budget` returns `b`;
///   if `b > max_budget`, returns `max_budget.max(raw_wire_len)`.
/// - If `raw_wire_len > max(buckets)`, if `raw_wire_len < max_budget` returns `max_budget`;
///   else returns `raw_wire_len`.
pub fn round_to_bucket(raw_wire_len: usize, buckets: &[usize], max_budget: usize) -> usize {
    if buckets.is_empty() {
        return raw_wire_len;
    }
    for &b in buckets {
        if b >= raw_wire_len {
            if b <= max_budget {
                return b;
            } else {
                return max_budget.max(raw_wire_len);
            }
        }
    }
    max_budget.max(raw_wire_len)
}

#[cfg(test)]
mod tests {

    #[test]
    fn peek_header_agrees_with_deobfuscate() {
        let key = derive_key(&[5u8; 32]);
        let wrong = derive_key(&[6u8; 32]);
        for body_len in [0usize, 1, 7, 8, 100, 1300] {
            let body = vec![0xabu8; body_len];
            let dg = obfuscate(&key, 4, &body, 17).unwrap();
            assert_eq!(peek_header(&key, &dg), Some((4, body_len)));
            for k in [&key, &wrong] {
                assert_eq!(
                    peek_header(k, &dg),
                    deobfuscate(k, &dg).map(|(t, b)| (t, b.len())),
                    "body_len {body_len}"
                );
            }
        }
        assert_eq!(peek_header(&key, &[0u8; MIN_ENVELOPE - 1]), None);
        // The smallest envelope (empty body, no padding) is accepted.
        let dg = obfuscate(&key, 4, &[], 0).unwrap();
        assert_eq!(dg.len(), MIN_ENVELOPE);
        assert_eq!(peek_header(&key, &dg), Some((4, 0)));
        // A length field that overruns the datagram is rejected, like deobfuscate.
        let dg = obfuscate(&key, 4, &[1, 2, 3], 0).unwrap();
        assert_eq!(peek_header(&key, &dg[..dg.len() - 1]), None);
        assert_eq!(deobfuscate(&key, &dg[..dg.len() - 1]), None);
    }

    use super::*;

    #[test]
    fn strict_peek_needs_zero_padding() {
        let key = derive_key(&[5u8; 32]);
        // Body lengths that start the padding at every offset in a block.
        for body_len in 37..46usize {
            for pad in [0usize, 1, 9, 300] {
                let dg = obfuscate(&key, 4, &vec![0xab; body_len], pad).unwrap();
                let want = Some((4, body_len, pad));
                assert_eq!(peek_strict(&key, &dg), want);
                // Any padding byte that does not unmask to zero is refused.
                for i in dg.len() - pad..dg.len() {
                    let mut bad = dg.clone();
                    bad[i] ^= 0x01;
                    assert_eq!(peek_strict(&key, &bad), None, "{body_len}+{pad}, byte {i}");
                    assert!(deobfuscate(&key, &bad).is_some());
                }
                // The last body byte is not padding.
                let mut flipped = dg.clone();
                flipped[dg.len() - pad - 1] ^= 0x01;
                assert_eq!(peek_strict(&key, &flipped), want);
            }
        }
        // Short or length-inconsistent: refused, like `deobfuscate`.
        assert_eq!(peek_strict(&key, &[0u8; MIN_ENVELOPE - 1]), None);
        let dg = obfuscate(&key, 4, &[], 0).unwrap();
        assert_eq!(peek_strict(&key, &dg), Some((4, 0, 0)));
        let dg = obfuscate(&key, 4, &[1, 2, 3], 0).unwrap();
        assert_eq!(peek_strict(&key, &dg[..dg.len() - 1]), None);
    }

    /// A wrong key's implied padding is almost never all zeros.
    #[test]
    fn strict_peek_refuses_most_wrong_key_readings() {
        let key = derive_key(&[5u8; 32]);
        let wrong = derive_key(&[6u8; 32]);
        let (mut plausible, mut strict) = (0, 0);
        for _ in 0..20_000 {
            let dg = obfuscate(&key, 4, &[0u8; 600], 20).unwrap();
            plausible += usize::from(peek_header(&wrong, &dg).is_some());
            strict += usize::from(peek_strict(&wrong, &dg).is_some());
        }
        assert!(plausible > 50, "{plausible}");
        assert!(strict * 20 < plausible, "{strict} of {plausible}");
    }

    #[test]
    fn round_trips_type_and_body() {
        let key = derive_key(b"network-secret");
        let dg = obfuscate(&key, 2, b"hello world payload", 17).expect("small test body fits u16");
        let (ptype, body) = deobfuscate(&key, &dg).expect("round-trips");
        assert_eq!(ptype, 2);
        assert_eq!(body, b"hello world payload");
    }

    #[test]
    fn wrong_key_does_not_recover_body() {
        let k1 = derive_key(b"secret-a");
        let k2 = derive_key(b"secret-b");
        let dg = obfuscate(&k1, 2, b"the real body", 8).expect("small test body fits u16");
        // Wrong key yields either None (inconsistent length) or a garbage body,
        // but MUST NOT recover the real (ptype=2, "the real body").
        match deobfuscate(&k2, &dg) {
            None => {}
            Some((pt, body)) => assert!(pt != 2 || body != b"the real body"),
        }
    }

    #[test]
    fn no_byte_position_is_constant_across_packets() {
        // The core anti-DPI property: obfuscate many datagrams of the SAME
        // (type, body) and assert no byte offset holds a constant value across
        // them (random nonce + keystream => every position varies). This is the
        // whole-datagram generalization of yip-wire's no-constant-header test.
        let key = derive_key(b"k");
        let n = 512usize;
        let dgs: Vec<Vec<u8>> = (0..n)
            .map(|_| {
                obfuscate(&key, 2, b"same body every time", 4).expect("small test body fits u16")
            })
            .collect();
        let len = dgs[0].len();
        for pos in 0..len {
            let first = dgs[0][pos];
            let all_same = dgs.iter().all(|d| d.len() == len && d[pos] == first);
            assert!(
                !all_same,
                "byte position {pos} is constant across packets — a DPI signature"
            );
        }
    }

    #[test]
    fn deobfuscate_rejects_truncation_and_garbage() {
        let key = derive_key(b"k");
        assert_eq!(deobfuscate(&key, &[]), None);
        assert_eq!(deobfuscate(&key, &[0u8; 3]), None); // < MIN_ENVELOPE
        let mut dg = obfuscate(&key, 1, b"abc", 5).expect("small test body fits u16");
        dg.truncate(dg.len() - 1); // corrupt length consistency
                                   // Must not panic; returns None or a shorter/garbage body, never OOB.
        let _ = deobfuscate(&key, &dg);
    }

    #[test]
    fn pad_len_changes_size_but_not_recovered_body() {
        let key = derive_key(b"k");
        let a = obfuscate(&key, 0, b"x", 0).expect("small test body fits u16");
        let b = obfuscate(&key, 0, b"x", 200).expect("small test body fits u16");
        assert!(b.len() > a.len());
        assert_eq!(deobfuscate(&key, &a).unwrap().1, b"x");
        assert_eq!(deobfuscate(&key, &b).unwrap().1, b"x");
    }

    #[test]
    fn junk_type_is_distinct_from_other_ptypes() {
        // 0..=6 are yipd PacketType, 7 is RDV_TYPE.
        assert_eq!(JUNK_TYPE, 8);
        assert_eq!(RDV_TYPE, 7);
        assert_ne!(JUNK_TYPE, RDV_TYPE);
    }

    #[test]
    fn test_encrypted_control_type_recognized() {
        let key = derive_key(b"test-obf-key");
        let payload = b"encrypted control test payload";
        let wrapped = obfuscate(&key, 6, payload, 0).expect("valid obf");
        let nonce: [u8; 8] = wrapped[0..8].try_into().unwrap();
        let ks = keystream(&key, &nonce, 1);
        assert_eq!(wrapped[8] ^ ks[0], 6);
        let (ptype, body) = deobfuscate(&key, &wrapped).expect("valid deobf");
        assert_eq!(ptype, 6);
        assert_eq!(body, payload);
        // Verify 6 is within tunnel range and does not collide with RDV_TYPE or JUNK_TYPE
        assert!(
            ptype < RDV_TYPE,
            "tunnel ptype 6 must be strictly below RDV_TYPE {RDV_TYPE}"
        );
        assert!(
            ptype < JUNK_TYPE,
            "tunnel ptype 6 must be strictly below JUNK_TYPE {JUNK_TYPE}"
        );
    }

    #[test]
    fn xorshift_gen_range_stays_in_bounds_and_varies() {
        let mut r = XorShift64::from_getrandom();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..1000 {
            let v = r.gen_range(3, 12);
            assert!((3..=12).contains(&v), "in range");
            seen.insert(v);
        }
        assert!(seen.len() > 3, "gen_range must actually vary, got {seen:?}");
        // degenerate range returns lo
        assert_eq!(r.gen_range(7, 7), 7);
        assert_eq!(r.gen_range(9, 4), 9);
    }

    #[test]
    fn xorshift_fill_produces_varied_bytes() {
        let mut r = XorShift64::from_getrandom();
        let mut a = [0u8; 64];
        let mut b = [0u8; 64];
        r.fill(&mut a);
        r.fill(&mut b);
        assert_ne!(a, b, "consecutive fills differ");
        assert!(a.iter().any(|&x| x != 0), "not all-zero");
    }

    #[test]
    fn obfuscate_is_fail_soft_on_oversized_body() {
        // Bug #44: `obfuscate` used to `.expect("body fits u16")` on the
        // length cast, so a body > u16::MAX (e.g. an unbounded full-directory
        // gossip digest) panicked the daemon. It must instead fail soft.
        let key = derive_key(b"k");
        let oversized = vec![0u8; 65536]; // 65536 > u16::MAX (65535)
        assert_eq!(
            obfuscate(&key, 2, &oversized, 0),
            None,
            "a body that cannot fit the u16 length field must yield None, not panic"
        );
        // A normal small body still round-trips as Some(..).
        assert!(obfuscate(&key, 2, b"small body", 0).is_some());
    }

    #[test]
    fn junk_datagram_deobfuscates_to_junk_type() {
        let key = derive_key(b"net");
        let mut r = XorShift64::from_getrandom();
        let mut body = [0u8; 128];
        r.fill(&mut body);
        let dg = obfuscate(&key, JUNK_TYPE, &body, 7).expect("small test body fits u16");
        let (pt, _b) = deobfuscate(&key, &dg).expect("round-trips");
        assert_eq!(pt, JUNK_TYPE);
    }

    #[test]
    fn min_envelope_constant() {
        assert_eq!(NONCE_LEN, 8);
        assert_eq!(MIN_ENVELOPE, 11);
    }

    #[test]
    fn deobfuscate_boundary_lengths() {
        let key = derive_key(b"test-boundary");
        let dg = obfuscate(&key, 3, b"", 0).expect("empty fits");
        assert_eq!(dg.len(), MIN_ENVELOPE);
        // exact MIN_ENVELOPE succeeds
        let (pt, body) = deobfuscate(&key, &dg).expect("exact MIN_ENVELOPE succeeds");
        assert_eq!(pt, 3);
        assert!(body.is_empty());
        // MIN_ENVELOPE - 1 returns None
        assert_eq!(deobfuscate(&key, &dg[..MIN_ENVELOPE - 1]), None);
    }

    #[test]
    fn xorshift_ensure_nonzero_seed() {
        assert_eq!(XorShift64::ensure_nonzero(0), 1);
        assert_eq!(XorShift64::ensure_nonzero(1), 1);
        assert_eq!(XorShift64::ensure_nonzero(2), 3);
        assert_eq!(XorShift64::ensure_nonzero(u64::MAX), u64::MAX);
        assert_eq!(XorShift64::ensure_nonzero(u64::MAX - 1), u64::MAX);
    }

    #[test]
    fn xorshift_next_u64_known_sequence() {
        let mut r = XorShift64::from_seed(1);
        let v1 = r.next_u64();
        let v2 = r.next_u64();
        let v3 = r.next_u64();
        assert_eq!(v1, 5180492295206395165);
        assert_eq!(v2, 12380297144915551517);
        assert_eq!(v3, 13389498078930870103);
    }

    #[test]
    fn xorshift_gen_range_exact_math() {
        let mut r = XorShift64::from_seed(1);
        // next_u64 is 11849767220556743933
        // span = 110 - 100 + 1 = 11
        // 11849767220556743933 % 11 = 9
        // lo + 9 = 109
        let val = r.gen_range(100, 110);
        assert_eq!(val, 109);
    }

    #[test]
    fn xorshift_fill_exact_bytes_and_unaligned_slices() {
        let mut r = XorShift64::from_seed(42);
        let v1 = r.next_u64();
        let v2 = r.next_u64();
        let mut r2 = XorShift64::from_seed(42);
        let mut buf = [0u8; 11];
        r2.fill(&mut buf);
        assert_eq!(&buf[..8], &v1.to_le_bytes());
        assert_eq!(&buf[8..11], &v2.to_le_bytes()[..3]);

        let mut empty = [];
        r2.fill(&mut empty);

        let mut single = [0u8; 1];
        let v3 = r.next_u64();
        r2.fill(&mut single);
        assert_eq!(single[0], v3.to_le_bytes()[0]);
    }

    #[test]
    fn xorshift_rngcore_trait_methods() {
        use rand_core::RngCore;
        let mut r = XorShift64::from_seed(42);
        let u32_val = r.next_u32();
        assert_ne!(u32_val, 0);
        assert_ne!(u32_val, 1);

        let u64_val = r.next_u64();
        assert_ne!(u64_val, 0);
        assert_ne!(u64_val, 1);

        let mut buf = [0u8; 32];
        r.fill_bytes(&mut buf);
        assert!(
            buf.iter().any(|&b| b != 0),
            "fill_bytes fills non-zero bytes"
        );
    }

    #[test]
    fn obfuscate_into_roundtrips_with_deobfuscate() {
        let key = derive_key(b"test-secret-key");
        let mut buf = Vec::new();
        let ok = obfuscate_into(&key, 3, b"zero-allocation payload", 25, &mut buf);
        assert!(ok);
        let (ptype, body) = deobfuscate(&key, &buf).expect("deobfuscates correctly");
        assert_eq!(ptype, 3);
        assert_eq!(body, b"zero-allocation payload");
    }

    #[test]
    fn obfuscate_into_retains_capacity_across_repeated_invocations() {
        let key = derive_key(b"test-secret-key");
        let mut buf = Vec::with_capacity(1024);
        let initial_cap = buf.capacity();
        assert!(initial_cap >= 1024);

        for i in 0..50 {
            let payload = format!("datagram number {i}");
            let ok = obfuscate_into(&key, 1, payload.as_bytes(), 16, &mut buf);
            assert!(ok);
            assert_eq!(
                buf.capacity(),
                initial_cap,
                "buffer capacity must not drop or reallocate across repeated calls"
            );
            let (ptype, body) = deobfuscate(&key, &buf).expect("valid envelope");
            assert_eq!(ptype, 1);
            assert_eq!(body, payload.as_bytes());
        }
    }

    #[test]
    fn test_traffic_defense_preset_defaults() {
        assert_eq!(TrafficDefensePreset::default(), TrafficDefensePreset::Off);

        let off = TrafficDefensePreset::Off;
        assert_eq!(off.default_buckets(), &[] as &[usize]);
        assert_eq!(off.default_cover_interval_ms(), None);
        assert_eq!(off.default_cover_burst_max(), 1);
        assert_eq!(off.default_jitter_max_ms(), 0);

        let balanced = TrafficDefensePreset::Balanced;
        assert_eq!(balanced.default_buckets(), &[256, 512, 1024, 1420]);
        assert_eq!(balanced.default_cover_interval_ms(), Some(500));
        assert_eq!(balanced.default_cover_burst_max(), 2);
        assert_eq!(balanced.default_jitter_max_ms(), 2);

        let paranoid = TrafficDefensePreset::Paranoid;
        assert_eq!(paranoid.default_buckets(), &[512, 1420]);
        assert_eq!(paranoid.default_cover_interval_ms(), Some(150));
        assert_eq!(paranoid.default_cover_burst_max(), 4);
        assert_eq!(paranoid.default_jitter_max_ms(), 4);
    }

    #[test]
    fn test_round_to_bucket_empty_buckets() {
        assert_eq!(round_to_bucket(100, &[], 1420), 100);
        assert_eq!(round_to_bucket(0, &[], 1420), 0);
        assert_eq!(round_to_bucket(2000, &[], 1420), 2000);
    }

    #[test]
    fn test_round_to_bucket_exact_and_intermediate() {
        let buckets = [256, 512, 1024, 1420];
        assert_eq!(round_to_bucket(100, &buckets, 1420), 256);
        assert_eq!(round_to_bucket(256, &buckets, 1420), 256);
        assert_eq!(round_to_bucket(257, &buckets, 1420), 512);
        assert_eq!(round_to_bucket(512, &buckets, 1420), 512);
        assert_eq!(round_to_bucket(700, &buckets, 1420), 1024);
        assert_eq!(round_to_bucket(1024, &buckets, 1420), 1024);
        assert_eq!(round_to_bucket(1400, &buckets, 1420), 1420);
        assert_eq!(round_to_bucket(1420, &buckets, 1420), 1420);
    }

    #[test]
    fn test_round_to_bucket_budget_clamping() {
        let buckets = [256, 512, 1024, 1420];
        // b = 512 > max_budget (500), raw_wire_len (300) <= max_budget -> returns max_budget (500)
        assert_eq!(round_to_bucket(300, &buckets, 500), 500);
        // b = 1024 > max_budget (500), raw_wire_len (600) > max_budget -> returns raw_wire_len (600)
        assert_eq!(round_to_bucket(600, &buckets, 500), 600);
    }

    #[test]
    fn test_round_to_bucket_exceeding_max_bucket() {
        let buckets = [256, 512];
        // raw_wire_len (600) > max bucket (512), raw_wire_len < max_budget (1000) -> returns max_budget (1000)
        assert_eq!(round_to_bucket(600, &buckets, 1000), 1000);
        // raw_wire_len (1200) > max bucket (512), raw_wire_len >= max_budget (1000) -> returns raw_wire_len (1200)
        assert_eq!(round_to_bucket(1200, &buckets, 1000), 1200);
    }
}
