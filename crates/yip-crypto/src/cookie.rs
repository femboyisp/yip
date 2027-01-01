//! Stateless handshake cookies (#566).
//!
//! A responder under load, or one that refuses an Init's timestamp, answers
//! the Init with a cookie instead of doing the handshake, and keeps nothing
//! about it. The cookie is a MAC, under a secret that rotates every
//! [`COOKIE_ROTATE_MS`], over the time it was issued, the address the Init
//! came from and the initiator's ephemeral key. The initiator echoes it,
//! which proves it receives at that address.
//!
//! The [`CookieJar`] holds the current and the previous secret and nothing
//! else: issuing and checking a cookie allocates nothing and records nothing
//! per initiator. Its clock is the caller's monotonic milliseconds, sent
//! shifted by a random offset drawn with the jar, so a cookie does not tell
//! how long the responder has been up.
//!
//! [`Mac1Key`] is the other half: every Init ends in a MAC keyed from the
//! responder's public key, checked before anything is sent back. Only
//! someone who knows that key can make a responder answer at all.

use std::net::SocketAddr;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// A cookie: issue time (big-endian `u64` ms on the responder's clock plus
/// the jar's offset), then a 16-byte MAC.
pub const COOKIE_LEN: usize = 24;
/// The tag that binds a cookie reply to the Init it answers.
pub const COOKIE_TAG_LEN: usize = 16;
/// How often the cookie secret is replaced. The previous one is kept, so a
/// cookie stays checkable across one rotation.
pub const COOKIE_ROTATE_MS: u64 = 120_000;
/// How long after it was issued a cookie is accepted.
pub const COOKIE_LIFETIME_MS: u64 = 120_000;

const COOKIE_MAC_DOMAIN: &[u8] = b"yip-v2 handshake cookie";
const COOKIE_REPLY_CONTEXT: &str = "yip-v2 cookie reply";
const MAC1_CONTEXT: &str = "yip-v2 handshake mac1";

/// The MAC that ends every Init (`mac1`), keyed from the responder's public
/// key.
pub const MAC1_LEN: usize = 16;

/// A cookie, as issued and echoed.
pub type Cookie = [u8; COOKIE_LEN];

/// The responder's rotating cookie secrets.
pub struct CookieJar {
    current: Zeroizing<[u8; 32]>,
    previous: Zeroizing<[u8; 32]>,
    /// The rotation epoch (`ms / COOKIE_ROTATE_MS`) `current` belongs to.
    epoch: Option<u64>,
    /// Added to issue times on the wire, so they do not show uptime.
    offset: u64,
    rng: fn(&mut [u8; 32]),
}

#[expect(clippy::expect_used, reason = "OS CSPRNG failure is unrecoverable")]
fn os_random(out: &mut [u8; 32]) {
    use ring::rand::SecureRandom;
    ring::rand::SystemRandom::new()
        .fill(out)
        .expect("OS RNG for the handshake cookie secret");
}

impl Default for CookieJar {
    fn default() -> Self {
        Self::new()
    }
}

impl CookieJar {
    /// A jar whose secrets are drawn from the OS RNG when first needed.
    pub fn new() -> Self {
        Self::with_rng(os_random)
    }

    fn with_rng(rng: fn(&mut [u8; 32])) -> Self {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng(&mut seed);
        let mut offset_bytes = [0u8; 8];
        offset_bytes.copy_from_slice(&seed[..8]);
        let offset = u64::from_le_bytes(offset_bytes);
        Self {
            current: Zeroizing::new([0u8; 32]),
            previous: Zeroizing::new([0u8; 32]),
            epoch: None,
            offset,
            rng,
        }
    }

    fn fresh(&self) -> Zeroizing<[u8; 32]> {
        let mut s = Zeroizing::new([0u8; 32]);
        (self.rng)(&mut s);
        s
    }

    /// Moves the secrets on to the epoch of `now_ms`. One epoch on, the
    /// current secret becomes the previous one; further than that (the jar
    /// sat idle), both are drawn afresh, so a secret never outlives the
    /// epoch after its own.
    fn rotate_to(&mut self, now_ms: u64) -> u64 {
        let e = now_ms / COOKIE_ROTATE_MS;
        match self.epoch {
            Some(cur) if cur == e => {}
            Some(cur) if cur.checked_add(1) == Some(e) => {
                let next = self.fresh();
                self.previous = std::mem::replace(&mut self.current, next);
                self.epoch = Some(e);
            }
            // Never set, idle for more than one epoch, or a clock that went
            // back: no earlier secret may stay valid.
            _ => {
                self.current = self.fresh();
                self.previous = self.fresh();
                self.epoch = Some(e);
            }
        }
        e
    }

    /// A cookie for an Init from `src` carrying ephemeral key `eph`.
    pub fn issue(&mut self, now_ms: u64, src: SocketAddr, eph: &[u8; 32]) -> Cookie {
        self.rotate_to(now_ms);
        let wire_ms = now_ms.wrapping_add(self.offset);
        let mac = cookie_mac(&self.current, wire_ms, src, eph);
        let mut out = [0u8; COOKIE_LEN];
        out[..8].copy_from_slice(&wire_ms.to_be_bytes());
        out[8..].copy_from_slice(&mac);
        out
    }

    /// Whether `cookie` was issued by this jar for `src` and `eph`, no more
    /// than [`COOKIE_LIFETIME_MS`] ago. Returns its issue time if so.
    pub fn verify(
        &mut self,
        now_ms: u64,
        src: SocketAddr,
        eph: &[u8; 32],
        cookie: &Cookie,
    ) -> Option<u64> {
        let epoch = self.rotate_to(now_ms);
        let wire_ms = u64::from_be_bytes(cookie[..8].try_into().ok()?);
        let issued = wire_ms.wrapping_sub(self.offset);
        if issued > now_ms || now_ms - issued > COOKIE_LIFETIME_MS {
            return None;
        }
        let issued_epoch = issued / COOKIE_ROTATE_MS;
        let secret = if issued_epoch == epoch {
            &self.current
        } else if issued_epoch.checked_add(1) == Some(epoch) {
            &self.previous
        } else {
            return None;
        };
        let expected = cookie_mac(secret, wire_ms, src, eph);
        bool::from(expected[..].ct_eq(&cookie[8..])).then_some(issued)
    }
}

/// The address an Init came from, as the cookie binds it: the IP in its
/// 16-byte IPv6 form (an IPv4-mapped address and its IPv4 form are the same
/// source), then the port.
fn addr_bytes(src: SocketAddr) -> [u8; 18] {
    let ip = match src.ip().to_canonical() {
        std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        std::net::IpAddr::V6(v6) => v6,
    };
    let mut out = [0u8; 18];
    out[..16].copy_from_slice(&ip.octets());
    out[16..].copy_from_slice(&src.port().to_be_bytes());
    out
}

fn cookie_mac(secret: &[u8; 32], wire_ms: u64, src: SocketAddr, eph: &[u8; 32]) -> [u8; 16] {
    let mut h = blake3::Hasher::new_keyed(secret);
    h.update(COOKIE_MAC_DOMAIN);
    h.update(&wire_ms.to_be_bytes());
    h.update(&addr_bytes(src));
    h.update(eph);
    let mut out = [0u8; 16];
    out.copy_from_slice(&h.finalize().as_bytes()[..16]);
    out
}

/// The tag a responder with static key `responder_static` puts on a cookie
/// reply to an Init with ephemeral key `init_eph`. The initiator recomputes
/// it for the Init it has in flight, so a reply from anyone who has not seen
/// that Init is ignored. It is not secret: anyone who saw the Init and
/// knows the responder's public key can make one.
pub fn reply_tag(
    responder_static: &[u8; 32],
    init_eph: &[u8; 32],
    cookie: &Cookie,
) -> [u8; COOKIE_TAG_LEN] {
    let key = blake3::derive_key(COOKIE_REPLY_CONTEXT, responder_static);
    let mut h = blake3::Hasher::new_keyed(&key);
    h.update(init_eph);
    h.update(cookie);
    let mut out = [0u8; COOKIE_TAG_LEN];
    out.copy_from_slice(&h.finalize().as_bytes()[..COOKIE_TAG_LEN]);
    out
}

/// Whether `tag` is [`reply_tag`] for these inputs (constant time).
pub fn reply_tag_ok(
    responder_static: &[u8; 32],
    init_eph: &[u8; 32],
    cookie: &Cookie,
    tag: &[u8; COOKIE_TAG_LEN],
) -> bool {
    bool::from(reply_tag(responder_static, init_eph, cookie)[..].ct_eq(&tag[..]))
}

/// The `mac1` key of one responder: derived from its public key, so any
/// initiator that knows whom it is talking to can make the MAC, and a
/// scanner that does not cannot. It is not secret and authenticates
/// nothing; it only keeps a responder from answering those who do not know
/// its key.
#[derive(Clone)]
pub struct Mac1Key([u8; 32]);

impl Mac1Key {
    /// The key for the responder whose static public key is `responder_pub`.
    pub fn new(responder_pub: &[u8; 32]) -> Self {
        Self(blake3::derive_key(MAC1_CONTEXT, responder_pub))
    }

    /// The `mac1` of `msg` (everything before the MAC).
    pub fn tag(&self, msg: &[u8]) -> [u8; MAC1_LEN] {
        let mut out = [0u8; MAC1_LEN];
        out.copy_from_slice(&blake3::keyed_hash(&self.0, msg).as_bytes()[..MAC1_LEN]);
        out
    }

    /// Whether `pkt` ends in the `mac1` of the rest (constant time).
    pub fn check(&self, pkt: &[u8]) -> bool {
        let Some(split) = pkt.len().checked_sub(MAC1_LEN) else {
            return false;
        };
        let (msg, tag) = pkt.split_at(split);
        bool::from(self.tag(msg)[..].ct_eq(tag))
    }
}

/// Whether two cookies are equal (constant time).
pub fn cookies_equal(a: &Cookie, b: &Cookie) -> bool {
    bool::from(a[..].ct_eq(&b[..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counter_rng(out: &mut [u8; 32]) {
        use std::sync::atomic::{AtomicU8, Ordering};
        static N: AtomicU8 = AtomicU8::new(1);
        *out = [N.fetch_add(1, Ordering::Relaxed); 32];
    }

    fn src() -> SocketAddr {
        "192.0.2.7:51820".parse().unwrap()
    }

    #[test]
    fn a_cookie_verifies_for_its_source_and_ephemeral_only() {
        let mut jar = CookieJar::new();
        let eph = [4u8; 32];
        let c = jar.issue(1_000, src(), &eph);
        assert_eq!(jar.verify(1_500, src(), &eph, &c), Some(1_000));
        // Another port, another address, another ephemeral.
        assert_eq!(
            jar.verify(1_500, "192.0.2.7:51821".parse().unwrap(), &eph, &c),
            None
        );
        assert_eq!(
            jar.verify(1_500, "192.0.2.8:51820".parse().unwrap(), &eph, &c),
            None
        );
        assert_eq!(jar.verify(1_500, src(), &[5u8; 32], &c), None);
        // A flipped MAC bit, or a changed issue time.
        let mut bad = c;
        bad[COOKIE_LEN - 1] ^= 1;
        assert_eq!(jar.verify(1_500, src(), &eph, &bad), None);
        let mut moved = c;
        let wire = u64::from_be_bytes(c[..8].try_into().unwrap());
        moved[..8].copy_from_slice(&(wire - 100).to_be_bytes());
        assert_eq!(jar.verify(1_500, src(), &eph, &moved), None);
    }

    #[test]
    fn a_mapped_ipv4_source_is_the_same_source() {
        let mut jar = CookieJar::new();
        let eph = [1u8; 32];
        let c = jar.issue(10, src(), &eph);
        let mapped: SocketAddr = "[::ffff:192.0.2.7]:51820".parse().unwrap();
        assert_eq!(jar.verify(20, mapped, &eph, &c), Some(10));
    }

    #[test]
    fn a_cookie_expires_after_its_lifetime_and_survives_one_rotation() {
        let mut jar = CookieJar::new();
        let eph = [2u8; 32];
        // Issued late in an epoch, checked in the next one: the previous
        // secret still holds it.
        let t = COOKIE_ROTATE_MS - 10;
        let c = jar.issue(t, src(), &eph);
        assert_eq!(jar.verify(t + 20, src(), &eph, &c), Some(t));
        assert_eq!(
            jar.verify(t + COOKIE_LIFETIME_MS, src(), &eph, &c),
            Some(t),
            "valid up to its lifetime"
        );
        assert_eq!(
            jar.verify(t + COOKIE_LIFETIME_MS + 1, src(), &eph, &c),
            None,
            "expired past its lifetime"
        );
        // A cookie from the future is refused.
        let mut jar = CookieJar::new();
        let c = jar.issue(5_000, src(), &eph);
        assert_eq!(jar.verify(4_999, src(), &eph, &c), None);
        assert_eq!(
            jar.verify(5_000, src(), &eph, &c),
            Some(5_000),
            "valid from the millisecond it was issued"
        );
    }

    #[test]
    fn an_idle_jar_draws_both_secrets_afresh() {
        let eph = [3u8; 32];
        // One epoch on: the secret moves to previous, a fresh one is current.
        let mut jar = CookieJar::with_rng(counter_rng);
        jar.rotate_to(0);
        let first = *jar.current;
        jar.rotate_to(COOKIE_ROTATE_MS);
        assert_eq!(*jar.previous, first);
        assert_ne!(*jar.current, first);

        // Idle from epoch 0 to epoch 2: the epoch-0 secret must not become
        // "previous", or a cookie MACed under it with an epoch-1 time would
        // still verify.
        let mut jar = CookieJar::with_rng(counter_rng);
        jar.rotate_to(0);
        let old = *jar.current;
        let now = 2 * COOKIE_ROTATE_MS + 10;
        let issued = 2 * COOKIE_ROTATE_MS - 10;
        let wire = issued.wrapping_add(jar.offset);
        let mut forged = [0u8; COOKIE_LEN];
        forged[..8].copy_from_slice(&wire.to_be_bytes());
        forged[8..].copy_from_slice(&cookie_mac(&old, wire, src(), &eph));
        assert_eq!(jar.verify(now, src(), &eph, &forged), None);
        assert_ne!(*jar.previous, old);
        assert_ne!(*jar.current, old);
    }

    #[test]
    fn a_cookie_does_not_carry_the_responders_uptime() {
        let eph = [6u8; 32];
        let a = CookieJar::new().issue(1_000, src(), &eph);
        let b = CookieJar::new().issue(1_000, src(), &eph);
        let t = |c: &Cookie| u64::from_be_bytes(c[..8].try_into().unwrap());
        assert_ne!(t(&a), 1_000);
        assert_ne!(t(&a), t(&b), "each jar shifts by its own offset");
    }

    #[test]
    fn mac1_is_keyed_by_the_responder_and_covers_every_byte() {
        let k = Mac1Key::new(&[9u8; 32]);
        let mut pkt = b"an init".to_vec();
        let tag = k.tag(&pkt);
        pkt.extend_from_slice(&tag);
        assert!(k.check(&pkt));
        assert!(!Mac1Key::new(&[8u8; 32]).check(&pkt), "another responder");
        for i in 0..pkt.len() {
            let mut bad = pkt.clone();
            bad[i] ^= 1;
            assert!(!k.check(&bad), "byte {i}");
        }
        assert!(!k.check(&pkt[..MAC1_LEN - 1]));
    }

    #[test]
    fn reply_tag_binds_responder_ephemeral_and_cookie() {
        let r = [9u8; 32];
        let e = [8u8; 32];
        let c = [7u8; COOKIE_LEN];
        let t = reply_tag(&r, &e, &c);
        assert!(reply_tag_ok(&r, &e, &c, &t));
        assert!(!reply_tag_ok(&[1u8; 32], &e, &c, &t));
        assert!(!reply_tag_ok(&r, &[1u8; 32], &c, &t));
        assert!(!reply_tag_ok(&r, &e, &[1u8; COOKIE_LEN], &t));
        assert!(cookies_equal(&c, &c));
        assert!(!cookies_equal(&c, &[0u8; COOKIE_LEN]));
    }
}
