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
//! per initiator. Its clock is the caller's monotonic milliseconds.

use std::net::SocketAddr;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// A cookie: issue time (big-endian `u64` ms on the responder's clock), then
/// a 16-byte MAC.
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

/// A cookie, as issued and echoed.
pub type Cookie = [u8; COOKIE_LEN];

/// The responder's rotating cookie secrets.
pub struct CookieJar {
    current: Zeroizing<[u8; 32]>,
    previous: Zeroizing<[u8; 32]>,
    /// The rotation epoch (`ms / COOKIE_ROTATE_MS`) `current` belongs to.
    epoch: Option<u64>,
    rng: fn(&mut [u8; 32]),
}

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
        Self {
            current: Zeroizing::new([0u8; 32]),
            previous: Zeroizing::new([0u8; 32]),
            epoch: None,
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
        let mac = cookie_mac(&self.current, now_ms, src, eph);
        let mut out = [0u8; COOKIE_LEN];
        out[..8].copy_from_slice(&now_ms.to_be_bytes());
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
        let issued = u64::from_be_bytes(cookie[..8].try_into().ok()?);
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
        let expected = cookie_mac(secret, issued, src, eph);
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

fn cookie_mac(secret: &[u8; 32], issued_ms: u64, src: SocketAddr, eph: &[u8; 32]) -> [u8; 16] {
    let mut h = blake3::Hasher::new_keyed(secret);
    h.update(COOKIE_MAC_DOMAIN);
    h.update(&issued_ms.to_be_bytes());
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
        moved[..8].copy_from_slice(&900u64.to_be_bytes());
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
        let mut forged = [0u8; COOKIE_LEN];
        forged[..8].copy_from_slice(&issued.to_be_bytes());
        forged[8..].copy_from_slice(&cookie_mac(&old, issued, src(), &eph));
        assert_eq!(jar.verify(now, src(), &eph, &forged), None);
        assert_ne!(*jar.previous, old);
        assert_ne!(*jar.current, old);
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
