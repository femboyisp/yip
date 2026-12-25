//! Wire layout of the stateless handshake cookie (#566).
//!
//! A responder under load, or one that refuses an Init's timestamp, answers
//! with a [`PACKET_TYPE_HANDSHAKE_COOKIE`] datagram instead of doing the
//! handshake. The initiator retries with a
//! [`PACKET_TYPE_HANDSHAKE_INIT_COOKIE`] datagram: the cookie in the clear,
//! then its Noise msg1, whose encrypted payload carries the cookie again.
//!
//! Every Init, plain (type 0) or with a cookie (type 11), ends in a
//! [`MAC1_LEN`]-byte `mac1` over all the bytes before it, keyed from the
//! responder's public key. The responder checks it before it answers in any
//! way. [`split_mac1`] takes it off; the parsers here take an Init without
//! it.
//!
//! This module only frames and parses; the MACs live in
//! `yip_crypto::cookie`.

/// Packet type of a cookie reply (responder to initiator).
pub const PACKET_TYPE_HANDSHAKE_COOKIE: u8 = 10;
/// Packet type of an Init that echoes a cookie (initiator to responder).
pub const PACKET_TYPE_HANDSHAKE_INIT_COOKIE: u8 = 11;

/// A cookie: the responder's issue time (big-endian `u64` ms) and a 16-byte MAC.
pub const COOKIE_LEN: usize = 24;
/// The tag that binds a cookie reply to the Init it answers.
pub const COOKIE_REPLY_TAG_LEN: usize = 16;
/// Length of a cookie reply: type, cookie, tag.
pub const COOKIE_REPLY_LEN: usize = 1 + COOKIE_LEN + COOKIE_REPLY_TAG_LEN;
/// The shortest msg1 an Init with a cookie may carry: its leading ephemeral key.
pub const MIN_COOKIE_MSG1_LEN: usize = 32;

/// The `mac1` that ends every Init.
pub const MAC1_LEN: usize = 16;

/// An Init without its trailing `mac1`, or `None` if it is too short to
/// carry one. The MAC itself is checked by `yip_crypto::cookie::Mac1Key`.
pub fn split_mac1(pkt: &[u8]) -> Option<&[u8]> {
    pkt.len().checked_sub(MAC1_LEN).map(|n| &pkt[..n])
}

/// A parsed cookie reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CookieReply {
    /// The cookie to echo.
    pub cookie: [u8; COOKIE_LEN],
    /// The tag over the initiator's ephemeral key and the cookie.
    pub tag: [u8; COOKIE_REPLY_TAG_LEN],
}

impl CookieReply {
    /// Frame this reply as a datagram.
    pub fn encode(&self) -> [u8; COOKIE_REPLY_LEN] {
        let mut out = [0u8; COOKIE_REPLY_LEN];
        out[0] = PACKET_TYPE_HANDSHAKE_COOKIE;
        out[1..1 + COOKIE_LEN].copy_from_slice(&self.cookie);
        out[1 + COOKIE_LEN..].copy_from_slice(&self.tag);
        out
    }

    /// Parse a cookie reply. `None` unless `dg` is exactly one.
    pub fn decode(dg: &[u8]) -> Option<Self> {
        if dg.len() != COOKIE_REPLY_LEN || dg[0] != PACKET_TYPE_HANDSHAKE_COOKIE {
            return None;
        }
        Some(Self {
            cookie: dg[1..1 + COOKIE_LEN].try_into().ok()?,
            tag: dg[1 + COOKIE_LEN..].try_into().ok()?,
        })
    }
}

/// Frame an Init that echoes `cookie`: `[11] ‖ cookie ‖ msg1` (its `mac1`
/// goes on after).
pub fn encode_init_with_cookie(cookie: &[u8; COOKIE_LEN], msg1: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + COOKIE_LEN + msg1.len());
    out.push(PACKET_TYPE_HANDSHAKE_INIT_COOKIE);
    out.extend_from_slice(cookie);
    out.extend_from_slice(msg1);
    out
}

/// Parse an Init that echoes a cookie, its `mac1` already taken off, into
/// `(cookie, msg1)`. `None` if it is not one or its msg1 is too short to
/// hold the initiator's ephemeral key.
pub fn decode_init_with_cookie(dg: &[u8]) -> Option<([u8; COOKIE_LEN], &[u8])> {
    if dg.first() != Some(&PACKET_TYPE_HANDSHAKE_INIT_COOKIE) {
        return None;
    }
    let cookie: [u8; COOKIE_LEN] = dg.get(1..1 + COOKIE_LEN)?.try_into().ok()?;
    let msg1 = &dg[1 + COOKIE_LEN..];
    if msg1.len() < MIN_COOKIE_MSG1_LEN {
        return None;
    }
    Some((cookie, msg1))
}

/// The initiator's ephemeral key: the first 32 bytes of a msg1.
pub fn msg1_ephemeral(msg1: &[u8]) -> Option<[u8; 32]> {
    msg1.get(..32)?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reply_round_trips_and_rejects_other_lengths_and_types() {
        let r = CookieReply {
            cookie: [7; COOKIE_LEN],
            tag: [9; COOKIE_REPLY_TAG_LEN],
        };
        let dg = r.encode();
        assert_eq!(dg.len(), COOKIE_REPLY_LEN);
        assert_eq!(CookieReply::decode(&dg), Some(r));
        assert_eq!(CookieReply::decode(&dg[..COOKIE_REPLY_LEN - 1]), None);
        let mut long = dg.to_vec();
        long.push(0);
        assert_eq!(CookieReply::decode(&long), None);
        let mut wrong = dg;
        wrong[0] = PACKET_TYPE_HANDSHAKE_INIT_COOKIE;
        assert_eq!(CookieReply::decode(&wrong), None);
        assert_eq!(CookieReply::decode(&[]), None);
    }

    #[test]
    fn init_with_cookie_round_trips_and_needs_an_ephemeral() {
        let msg1 = [3u8; 40];
        let dg = encode_init_with_cookie(&[5; COOKIE_LEN], &msg1);
        let (cookie, m) = decode_init_with_cookie(&dg).unwrap();
        assert_eq!(cookie, [5; COOKIE_LEN]);
        assert_eq!(m, &msg1);
        assert_eq!(msg1_ephemeral(m), Some([3; 32]));

        let short = encode_init_with_cookie(&[5; COOKIE_LEN], &[1; 31]);
        assert_eq!(decode_init_with_cookie(&short), None);
        // Exactly the ephemeral is enough.
        let exact = encode_init_with_cookie(&[5; COOKIE_LEN], &[1; MIN_COOKIE_MSG1_LEN]);
        let (_, m) = decode_init_with_cookie(&exact).unwrap();
        assert_eq!(m.len(), MIN_COOKIE_MSG1_LEN);
        assert_eq!(decode_init_with_cookie(&dg[..10]), None);
        assert_eq!(decode_init_with_cookie(&[]), None);
        let mut other = dg.clone();
        other[0] = 0;
        assert_eq!(decode_init_with_cookie(&other), None);
    }

    #[test]
    fn split_mac1_takes_the_last_sixteen_bytes() {
        assert_eq!(split_mac1(&[1; 20]), Some(&[1u8; 4][..]));
        assert_eq!(split_mac1(&[1; MAC1_LEN]), Some(&[][..]));
        assert_eq!(split_mac1(&[1; MAC1_LEN - 1]), None);
    }
}
