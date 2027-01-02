//! Noise-IK handshake over UDP for the yip daemon.
//!
//! Each datagram is prefixed with a 1-byte [`PacketType`] discriminant.
//! **Pre-obfuscation note:** these fixed prefixes are detectable by DPI;
//! sub-project #3 replaces them with randomised header protection so the
//! wire carries no fixed magic bytes.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use yip_crypto::{CryptoError, Handshake, ReplayWindow, Session};

use crate::control_codec::{derive_control_keys, ControlCodec};
use crate::wire_glue::derive_wire_keys;

// ── packet type prefix ────────────────────────────────────────────────────────

/// 1-byte datagram prefix that identifies the role of each UDP packet.
///
/// **Pre-obfuscation:** these are fixed magic values; sub-project #3 will
/// replace them with randomised header protection so no fixed prefix appears
/// on the wire.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketType {
    /// First Noise message (initiator → responder).
    HandshakeInit = 0,
    /// Second Noise message (responder → initiator).
    HandshakeResp = 1,
    /// Data-plane packet (used by later tunnel tasks).
    Data = 2,
    /// Loss-feedback control packet (receiver → sender).
    Control = 3,
    /// Membership anti-entropy gossip (2c). Carries a self-verifying
    /// [`yip_membership::GossipMsg`] as a plain datagram: every `Record` is
    /// CA→cert→record-sig chained and re-verified on ingest, so a forged or
    /// injected record is rejected by `Membership::ingest_record`. In-session
    /// ENCRYPTION of gossip (metadata privacy) is an explicit 2c non-goal,
    /// deferred to the anonymity milestone.
    Gossip = 4,
    /// Handshake message fragment (for flights exceeding MTU).
    HandshakeFrag = 5,
    /// In-session encrypted control/anti-entropy gossip packet (#207).
    EncryptedControl = 6,
    /// Like `Data`, sent to a peer with the same number of shards, whose sockets
    /// hand each packet to the shard its counter belongs to. Never used with
    /// obfuscation, whose own types start at 7.
    SteeredData = 9,
    /// A responder's stateless cookie reply to an Init (#566): sent instead
    /// of a `HandshakeResp` under load or on a timestamp miss. See
    /// [`yip_wire::cookie`].
    HandshakeCookie = 10,
    /// An Init that echoes a cookie: the cookie in the clear, then msg1,
    /// whose payload carries it again (#566).
    HandshakeInitCookie = 11,
}

impl From<PacketType> for u8 {
    fn from(kind: PacketType) -> Self {
        // The repr(u8) discriminant is the wire prefix.
        kind as u8
    }
}

const _: () =
    assert!(PacketType::HandshakeCookie as u8 == yip_wire::cookie::PACKET_TYPE_HANDSHAKE_COOKIE);
const _: () = assert!(
    PacketType::HandshakeInitCookie as u8 == yip_wire::cookie::PACKET_TYPE_HANDSHAKE_INIT_COOKIE
);
const _: () = assert!(yip_wire::cookie::COOKIE_LEN == yip_crypto::cookie::COOKIE_LEN);
const _: () = assert!(yip_wire::cookie::COOKIE_REPLY_TAG_LEN == yip_crypto::cookie::COOKIE_TAG_LEN);

// ── established session ───────────────────────────────────────────────────────

/// An established session after a successful Noise-IK handshake.
pub struct Established {
    /// The AEAD session for sealing/opening data packets.
    pub session: Session,
    /// 16-byte authentication key derived from the channel binding (for the wire codec).
    pub auth_key: [u8; 16],
    /// 16-byte header-protection key derived from the channel binding (for the wire codec).
    pub hp_key: [u8; 16],
    /// 32-byte raw Noise send key.
    pub raw_send_key: [u8; 32],
    /// 32-byte raw Noise receive key.
    pub raw_recv_key: [u8; 32],
    /// In-session encrypted control codec (#207).
    pub ctrl_codec: ControlCodec,
    /// Outbound control frame sequence nonce.
    pub ctrl_send_nonce: u64,
    /// Anti-replay sliding window for inbound control frames.
    pub ctrl_replay: ReplayWindow,
}

impl Established {
    /// Clone session parameters into an independent worker shard session with
    /// non-overlapping stride nonces ($shard\_id, shard\_id + num\_shards, \dots$)
    /// and an independent anti-replay sliding window.
    #[expect(
        dead_code,
        reason = "clones session for worker shards; called by tests and future sharding harnesses"
    )]
    pub fn clone_for_shard(&self, shard_id: usize, num_shards: usize) -> Result<Self, io::Error> {
        let shard_session = Session::from_raw_keys(
            &self.raw_send_key,
            &self.raw_recv_key,
            shard_id as u64,
            num_shards as u64,
        )
        .map_err(crypto_err)?;
        Ok(Self {
            session: shard_session,
            auth_key: self.auth_key,
            hp_key: self.hp_key,
            raw_send_key: self.raw_send_key,
            raw_recv_key: self.raw_recv_key,
            ctrl_codec: self.ctrl_codec.clone(),
            ctrl_send_nonce: self.ctrl_send_nonce,
            ctrl_replay: self.ctrl_replay.clone(),
        })
    }
}

// ── helpers ───────────────────────────────────────────────────────────────────

fn crypto_err(e: CryptoError) -> io::Error {
    io::Error::other(e)
}

// Maximum datagram size we ever allocate for recv.
const MAX_DATAGRAM: usize = 2048;

// How long the initiator waits for the responder's reply before retrying.
const RETRY_TIMEOUT: Duration = Duration::from_secs(1);

// How many times the initiator resends the init before giving up.
const MAX_RETRIES: u32 = 5;

// ── public API ────────────────────────────────────────────────────────────────

/// Run the Noise-IK initiator role over `sock`.
///
/// Sends `[HandshakeInit] ++ msg1` to `peer`, waits for `[HandshakeResp] ++ msg2`,
/// then derives an [`Established`] session. Retries up to `MAX_RETRIES` times
/// (each with a `RETRY_TIMEOUT` read timeout) so the companion test is not
/// flaky even when the responder thread has not started yet.
///
/// Superseded in production by [`HandshakeState`]'s step-functions (Task 5):
/// `tunnel.rs` no longer does a pre-loop blocking handshake, so this blocking,
/// socket-owning variant is unreachable outside its own tests. Kept (per the
/// Task 5 addendum) rather than deleted, since it is still the simplest way to
/// exercise a full initiator/responder round-trip in a unit test.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "superseded by HandshakeState's step-functions; kept for its own unit tests"
    )
)]
pub fn run_initiator(
    sock: &UdpSocket,
    peer: SocketAddr,
    local_priv: &[u8; 32],
    peer_pub: &[u8; 32],
) -> io::Result<Established> {
    run_initiator_with_kem(
        sock,
        peer,
        local_priv,
        peer_pub,
        yip_crypto::PqKemAlgorithm::MlKem768,
    )
}

/// Run the Noise-IK initiator role over `sock` with a specific post-quantum KEM algorithm.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "superseded by HandshakeState's step-functions; kept for its own unit tests"
    )
)]
pub fn run_initiator_with_kem(
    sock: &UdpSocket,
    peer: SocketAddr,
    local_priv: &[u8; 32],
    peer_pub: &[u8; 32],
    kem: yip_crypto::PqKemAlgorithm,
) -> io::Result<Established> {
    let mut handshake =
        Handshake::initiator_with_kem(local_priv, peer_pub, kem).map_err(crypto_err)?;

    // Build the outgoing init message once; we may send it multiple times.
    let msg1 = handshake.write_message(&[]).map_err(crypto_err)?;
    let mut init_pkt = Vec::with_capacity(1 + msg1.len() + yip_wire::cookie::MAC1_LEN);
    init_pkt.push(PacketType::HandshakeInit as u8);
    init_pkt.extend_from_slice(&msg1);
    seal_init(&mut init_pkt, peer_pub);

    sock.set_read_timeout(Some(RETRY_TIMEOUT))?;

    let mut buf = [0u8; MAX_DATAGRAM];
    let mut last_err: io::Error = io::Error::other("no attempts made");
    let mut reassembler = yip_wire::fragment::HandshakeReassembler::new();

    let packets_to_send = if init_pkt.len() > 1400 {
        yip_wire::fragment::chunk_handshake_datagram(&init_pkt, 1400, 1)
    } else {
        vec![init_pkt]
    };

    for _ in 0..MAX_RETRIES {
        for pkt in &packets_to_send {
            sock.send_to(pkt, peer)?;
        }

        loop {
            let (n, from) = match sock.recv_from(&mut buf) {
                Ok(v) => v,
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::TimedOut =>
                {
                    last_err = e;
                    break;
                }
                Err(e) => return Err(e),
            };

            let pkt = &buf[..n];
            if from != peer || pkt.is_empty() {
                continue;
            }

            let full_pkt = if pkt[0] == PacketType::HandshakeFrag as u8 {
                match reassembler.process_datagram_from(Some(peer), pkt) {
                    Ok(Some(assembled)) => assembled,
                    Ok(None) => continue,
                    Err(_) => continue,
                }
            } else {
                pkt.to_vec()
            };

            if full_pkt[0] != PacketType::HandshakeResp as u8 {
                continue;
            }

            let _ = handshake.read_message(&full_pkt[1..]).map_err(crypto_err)?;

            // Capture channel binding and raw split keys BEFORE consuming the handshake.
            let cb = handshake.channel_binding();
            let (raw_send_key, raw_recv_key) = handshake.raw_split_keys();
            let session = handshake.into_session().map_err(crypto_err)?;
            let (auth_key, hp_key) = derive_wire_keys(&cb);
            let (init_key, resp_key) = derive_control_keys(&auth_key);

            // Restore blocking mode so the socket is left in a sensible state.
            sock.set_read_timeout(None)?;

            return Ok(Established {
                session,
                auth_key,
                hp_key,
                raw_send_key,
                raw_recv_key,
                ctrl_codec: ControlCodec::new(init_key, resp_key),
                ctrl_send_nonce: 0,
                ctrl_replay: ReplayWindow::new(),
            });
        }
    }

    Err(last_err)
}

/// Run the Noise-IK responder role over `sock`.
///
/// Blocks until a `[HandshakeInit]` datagram arrives, sends the
/// `[HandshakeResp]` reply, then returns an [`Established`] session together
/// with the initiator's [`SocketAddr`].
///
/// Superseded in production by [`HandshakeState`]'s step-functions; see
/// [`run_initiator`]'s doc comment.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "superseded by HandshakeState's step-functions; kept for its own unit tests"
    )
)]
pub fn run_responder(
    sock: &UdpSocket,
    local_priv: &[u8; 32],
) -> io::Result<(Established, SocketAddr)> {
    let mut buf = [0u8; MAX_DATAGRAM];
    let mut reassembler = yip_wire::fragment::HandshakeReassembler::new();

    let (full_pkt, peer_addr) = loop {
        let (n, peer_addr) = sock.recv_from(&mut buf)?;
        let pkt = &buf[..n];
        if pkt.is_empty() {
            continue;
        }
        if pkt[0] == PacketType::HandshakeFrag as u8 {
            match reassembler.process_datagram_from(Some(peer_addr), pkt) {
                Ok(Some(assembled))
                    if assembled.first() == Some(&u8::from(PacketType::HandshakeInit)) =>
                {
                    break (assembled, peer_addr)
                }
                _ => continue,
            }
        } else if pkt[0] == PacketType::HandshakeInit as u8 {
            break (pkt.to_vec(), peer_addr);
        } else {
            return Err(io::Error::other("expected HandshakeInit packet"));
        }
    };

    let (est, resp_pkt, _static_key, _payload) =
        HandshakeState::start_responder(local_priv, &full_pkt, &[])?;

    let packets_to_send = if resp_pkt.len() > 1400 {
        yip_wire::fragment::chunk_handshake_datagram(&resp_pkt, 1400, 2)
    } else {
        vec![resp_pkt]
    };
    for pkt in &packets_to_send {
        sock.send_to(pkt, peer_addr)?;
    }

    Ok((est, peer_addr))
}

/// The initiator's Noise ephemeral public key: the raw, unencrypted first 32
/// bytes of msg1 (Noise-IK's leading `e` token) — i.e. `init_pkt[1..33]`
/// after the 1-byte [`PacketType::HandshakeInit`] prefix. `None` if
/// `init_pkt` is too short to contain it.
///
/// A fresh ephemeral is drawn once per handshake ATTEMPT, in
/// [`HandshakeState::start_initiator`]'s `write_message` call — a
/// retransmit of the same attempt resends the identical `init_pkt` bytes
/// (and therefore the identical `e`), while a genuinely new attempt (a new
/// cold-start handshake, or a new rekey round) draws a new one. This makes
/// it a stable, cheap per-round identifier: `PeerManager::handle_rekey_init`
/// uses it to recognize a retransmitted rekey `Init` (same ephemeral as the
/// round already answered) and reply idempotently instead of minting a
/// second session.
/// LOCKSTEP INVARIANT: `1..33` = skip the 1-byte `PacketType::HandshakeInit`
/// prefix, then the 32-byte Noise-IK `e` token that leads msg1 in the clear.
/// This offset MUST move in lockstep with `start_initiator`'s framing — if a
/// future anti-DPI change reshapes the `HandshakeInit` header, this must be
/// updated too, or it would return wrong-but-well-typed bytes and silently
/// reintroduce the rekey-convergence bug it exists to prevent.
pub fn init_ephemeral(init_pkt: &[u8]) -> Option<[u8; 32]> {
    init_pkt.get(1..33)?.try_into().ok()
}

/// The responder's Noise ephemeral public key: the raw, unencrypted 32 bytes
/// that lead Flight 2, immediately after the [`PacketType::HandshakeResp`]
/// prefix and before the ephemeral ML-KEM ciphertext.
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "exported for wire witnesses and tests")
)]
pub const RESP_EPHEMERAL_OFFSET: usize = 1;

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "exported for wire witnesses and tests")
)]
pub fn resp_ephemeral(resp_pkt: &[u8]) -> Option<[u8; 32]> {
    resp_pkt
        .get(RESP_EPHEMERAL_OFFSET..RESP_EPHEMERAL_OFFSET + 32)?
        .try_into()
        .ok()
}

/// TAI64N label length: 8-byte seconds + 4-byte nanoseconds.
pub const TAI64N_LEN: usize = 12;

/// The current wall clock as a TAI64N label: big-endian `2^62 + unix_secs`
/// (8 bytes) followed by big-endian nanoseconds (4 bytes). Big-endian so that
/// a lexicographic byte comparison of two labels is chronological. Wall-clock
/// based, so it survives a peer restart (a fresh Init is always newer in real
/// time) with no persisted state. A clock that jumps backwards yields a label
/// that a peer with a higher last-accepted label will reject — the WireGuard
/// behavior, accepted.
pub fn now_tai64n() -> [u8; TAI64N_LEN] {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs().wrapping_add(1u64 << 62);
    let nanos = now.subsec_nanos();
    let mut out = [0u8; TAI64N_LEN];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..].copy_from_slice(&nanos.to_be_bytes());
    out
}

/// Subtract `duration` from a big-endian TAI64N timestamp, clamping at the
/// UNIX epoch baseline `(1u64 << 62)` seconds.
pub fn tai64n_sub_duration(
    ts: [u8; TAI64N_LEN],
    duration: std::time::Duration,
) -> [u8; TAI64N_LEN] {
    let mut secs = u64::from_be_bytes([ts[0], ts[1], ts[2], ts[3], ts[4], ts[5], ts[6], ts[7]]);
    let mut nanos = u32::from_be_bytes([ts[8], ts[9], ts[10], ts[11]]);

    let sub_secs = duration.as_secs();
    let sub_nanos = duration.subsec_nanos();

    if nanos < sub_nanos {
        secs = secs.saturating_sub(1);
        nanos = nanos + 1_000_000_000 - sub_nanos;
    } else {
        nanos -= sub_nanos;
    }

    let min_secs = 1u64 << 62;
    if secs < min_secs || secs.saturating_sub(sub_secs) < min_secs {
        secs = min_secs;
        nanos = 0;
    } else {
        secs -= sub_secs;
    }

    let mut out = [0u8; TAI64N_LEN];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..].copy_from_slice(&nanos.to_be_bytes());
    out
}

/// Maximum length of an initiator's cert payload (2048 bytes).
/// Accommodates post-quantum membership certificates carrying `TAG_PQ_ENCAPS_KEY`
/// (e.g. ML-KEM-768 at 1184 B or ML-KEM-1024 at 1568 B). Flights exceeding MTU
/// are fragmented via `HandshakeFrag` (wire fragmentation) and reassembled by
/// the responder prior to decapsulation.
pub const MAX_INIT_CERT_LEN: usize = 2048;

/// Length of the form byte that leads every msg1 payload (#566).
pub const INIT_FORM_LEN: usize = 1;

/// Form byte of a plain Init's msg1 payload: `form ‖ ts ‖ cert`.
pub const INIT_FORM_PLAIN: u8 = 0;

/// Form byte of the msg1 payload of an Init that echoes a cookie:
/// `form ‖ ts ‖ cookie ‖ cert`.
pub const INIT_FORM_COOKIE: u8 = 1;

/// Membership Init with an authenticated length and zero padding.
pub const INIT_FORM_PADDED: u8 = 2;
/// Membership Init with a cookie before the length and zero padding.
pub const INIT_FORM_PADDED_COOKIE: u8 = 3;

/// Budget for a full certificate, observed IPv6 address and fragmented
/// response envelopes, less the KEM-specific head start of Flight 1.
fn min_padded_cert_len(kem: yip_crypto::PqKemAlgorithm) -> usize {
    2368 + kem.flight_2_base_len() - kem.flight_1_base_len()
}

/// Start compact when neither peer is known to have a certificate.
/// Membership traffic reserves enough room for the responder's certificate.
pub fn frame_member_init_payload(
    kem: yip_crypto::PqKemAlgorithm,
    cert: &[u8],
    cookie: Option<&yip_crypto::cookie::Cookie>,
) -> Vec<u8> {
    if cert.is_empty() {
        return match cookie {
            None => frame_init_payload(cert),
            Some(c) => frame_init_payload_with_cookie(c, cert),
        };
    }
    frame_padded_init_payload(kem, cert, cookie)
}

/// A certificate-free root can also request a full membership reply.
/// In that case the authenticated length is zero and the entire field
/// is padding. Admission still depends on the responder's root set.
pub fn frame_padded_init_payload(
    kem: yip_crypto::PqKemAlgorithm,
    cert: &[u8],
    cookie: Option<&yip_crypto::cookie::Cookie>,
) -> Vec<u8> {
    assert!(
        cert.len() <= MAX_INIT_CERT_LEN,
        "initiator cert payload exceeds MAX_INIT_CERT_LEN"
    );
    let len = cert.len().max(min_padded_cert_len(kem));
    let mut out =
        Vec::with_capacity(INIT_FORM_LEN + TAI64N_LEN + cookie.map_or(0, |c| c.len()) + 2 + len);
    out.push(if cookie.is_some() {
        INIT_FORM_PADDED_COOKIE
    } else {
        INIT_FORM_PADDED
    });
    out.extend_from_slice(&now_tai64n());
    if let Some(c) = cookie {
        out.extend_from_slice(c);
    }
    const _: () = assert!(MAX_INIT_CERT_LEN <= u16::MAX as usize);
    #[expect(
        clippy::expect_used,
        reason = "asserted cert.len() <= MAX_INIT_CERT_LEN <= u16::MAX"
    )]
    let cert_len = u16::try_from(cert.len()).expect("bounded certificate length");
    out.extend_from_slice(&cert_len.to_be_bytes());
    out.extend_from_slice(cert);
    out.resize(out.len() + len - cert.len(), 0);
    out
}

/// The standalone parser can accept the canonical encoding of any
/// supported KEM. On the wire, bind it to the configured flight size.
pub(crate) fn init_padding_matches_kem(payload: &[u8], kem: yip_crypto::PqKemAlgorithm) -> bool {
    let offset = INIT_FORM_LEN
        + TAI64N_LEN
        + match payload.first().copied() {
            Some(INIT_FORM_PADDED) => 0,
            Some(INIT_FORM_PADDED_COOKIE) => yip_crypto::cookie::COOKIE_LEN,
            _ => return true,
        };
    let Some([hi, lo, cert @ ..]) = payload.get(offset..) else {
        return false;
    };
    let len = usize::from(u16::from_be_bytes([*hi, *lo]));
    cert.len() == len.max(min_padded_cert_len(kem))
}

/// Refuse a locally provisioned oversized certificate before framing.
pub(crate) fn member_payload(
    kem: yip_crypto::PqKemAlgorithm,
    cert: &[u8],
    cookie: Option<&yip_crypto::cookie::Cookie>,
    expect_member: bool,
) -> io::Result<Vec<u8>> {
    if cert.len() > MAX_INIT_CERT_LEN {
        return Err(io::Error::other(
            "membership certificate exceeds handshake limit",
        ));
    }
    Ok(if expect_member {
        frame_padded_init_payload(kem, cert, cookie)
    } else {
        frame_member_init_payload(kem, cert, cookie)
    })
}

fn parse_init_cert(form: u8, rest: &[u8]) -> Option<&[u8]> {
    if matches!(form, INIT_FORM_PLAIN | INIT_FORM_COOKIE) {
        return (rest.len() <= MAX_INIT_CERT_LEN).then_some(rest);
    }
    let len = usize::from(u16::from_be_bytes(rest.get(..2)?.try_into().ok()?));
    let padded = &rest[2..];
    use yip_crypto::PqKemAlgorithm::{MlKem1024, MlKem512, MlKem768};
    if len > MAX_INIT_CERT_LEN
        || ![MlKem512, MlKem768, MlKem1024]
            .into_iter()
            .any(|kem| padded.len() == len.max(min_padded_cert_len(kem)))
        || padded[len..].iter().any(|&b| b != 0)
    {
        return None;
    }
    Some(&padded[..len])
}

/// Build the msg1 Noise payload: the form byte ([`INIT_FORM_PLAIN`]), the
/// anti-replay TAI64N label, then the (optional) membership cert. Empty
/// `cert` (2a/2b) yields a 13-byte payload.
///
/// The outer packet type is not authenticated (anyone holding the
/// responder's public key can recompute `mac1`), so the encrypted payload
/// says which form it has, and a responder drops an Init whose payload
/// form does not match its outer type (#566).
pub fn frame_init_payload(cert: &[u8]) -> Vec<u8> {
    assert!(
        cert.len() <= MAX_INIT_CERT_LEN,
        "initiator cert payload exceeds MAX_INIT_CERT_LEN ({} > {})",
        cert.len(),
        MAX_INIT_CERT_LEN
    );
    let mut out = Vec::with_capacity(INIT_FORM_LEN + TAI64N_LEN + cert.len());
    out.push(INIT_FORM_PLAIN);
    out.extend_from_slice(&now_tai64n());
    out.extend_from_slice(cert);
    out
}

/// Split a plain Init's msg1 payload into `(ts_label, cert_remainder)`.
/// Accepts [`INIT_FORM_PLAIN`] and [`INIT_FORM_PADDED`].
pub fn parse_init_payload(payload: &[u8]) -> Option<([u8; TAI64N_LEN], &[u8])> {
    let (&form, rest) = payload.split_first()?;
    if !matches!(form, INIT_FORM_PLAIN | INIT_FORM_PADDED) {
        return None;
    }
    let ts: [u8; TAI64N_LEN] = rest.get(..TAI64N_LEN)?.try_into().ok()?;
    Some((ts, parse_init_cert(form, &rest[TAI64N_LEN..])?))
}

/// The msg1 payload of an Init that echoes a cookie (#566): the form byte
/// ([`INIT_FORM_COOKIE`]), the TAI64N label, the cookie, then the
/// (optional) membership cert. The cookie rides inside the encrypted
/// payload too, sealed under keys only the holder of the initiator's
/// static key can make, so echoing it proves more than owning the source
/// address.
pub fn frame_init_payload_with_cookie(cookie: &yip_crypto::cookie::Cookie, cert: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(INIT_FORM_LEN + TAI64N_LEN + cookie.len() + cert.len());
    out.push(INIT_FORM_COOKIE);
    out.extend_from_slice(&now_tai64n());
    out.extend_from_slice(cookie);
    out.extend_from_slice(cert);
    out
}

/// Split the msg1 payload of an Init that echoes a cookie into
/// `(ts_label, cookie, cert_remainder)`. Accepts [`INIT_FORM_COOKIE`] and
/// [`INIT_FORM_PADDED_COOKIE`].
pub fn parse_init_payload_with_cookie(
    payload: &[u8],
) -> Option<([u8; TAI64N_LEN], yip_crypto::cookie::Cookie, &[u8])> {
    let (&form, rest) = payload.split_first()?;
    if !matches!(form, INIT_FORM_COOKIE | INIT_FORM_PADDED_COOKIE) {
        return None;
    }
    let ts: [u8; TAI64N_LEN] = rest.get(..TAI64N_LEN)?.try_into().ok()?;
    let rest = &rest[TAI64N_LEN..];
    let cookie: yip_crypto::cookie::Cookie = rest
        .get(..yip_crypto::cookie::COOKIE_LEN)?
        .try_into()
        .ok()?;
    Some((
        ts,
        cookie,
        parse_init_cert(form, &rest[yip_crypto::cookie::COOKIE_LEN..])?,
    ))
}

/// End an Init (`[HandshakeInit] ‖ msg1` or `[HandshakeInitCookie] ‖
/// cookie ‖ msg1`) with its `mac1` for the responder `responder_pub` (#566).
pub fn seal_init(pkt: &mut Vec<u8>, responder_pub: &[u8; 32]) {
    let tag = yip_crypto::cookie::Mac1Key::new(responder_pub).tag(pkt);
    pkt.extend_from_slice(&tag);
}

/// Whether an Init ends in a `mac1` for the responder whose key is `key`.
/// A responder checks this first and answers nothing that fails it, so
/// only those who know its public key get any reply (#566).
pub fn init_mac1_ok(key: &yip_crypto::cookie::Mac1Key, pkt: &[u8]) -> bool {
    key.check(pkt)
}

/// Most times one handshake attempt rebuilds its Init for a cookie (#566).
/// Two cover the worst real case (a load cookie, then a timestamp-miss
/// cookie); the third allows for one that expired on the way.
pub const MAX_COOKIE_REBUILDS: usize = 3;

/// Most times one handshake attempt rebuilds its Init with a new timestamp
/// because it went unanswered (#568), counted apart from cookie rebuilds.
/// A responder that started after an Init was made refuses its timestamp
/// (the boot floor); the rebuilt Init passes. The caller rebuilds at
/// doubling ages (about 4, 12, 28 and 60 s into the attempt); a responder
/// that starts more than 5 s after the last one waits for the next
/// attempt. First handshakes and rekeys alike.
pub const MAX_INIT_REFRESHES: usize = 4;

/// Field tag in a msg2 payload: the source address the responder saw the
/// initiator's `HandshakeInit` come from (#527).
pub const RESP_FIELD_OBSERVED_ADDR: u8 = 1;

/// Build the msg2 Noise payload: the responder's membership cert, then,
/// when the Init came straight from the initiator, the address it came from
/// as a field (`tag || len || family || ip || port`, 9 or 21 bytes).
///
/// The field rides inside the encrypted, authenticated msg2, so nothing new
/// shows on the wire, and only msg2 changes: msg1, its `init_ephemeral`
/// offset and the KEM inference from its length stay as they were. Without
/// a cert (membership off) the payload stays empty, as in 2a/2b: only a mesh
/// member has a record to publish the address in.
pub fn frame_resp_payload(cert: &[u8], observed: Option<SocketAddr>) -> Vec<u8> {
    if cert.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(cert.len() + 21);
    out.extend_from_slice(cert);
    if let Some(ep) = observed {
        let ep = SocketAddr::new(ep.ip().to_canonical(), ep.port());
        let mut field = Vec::with_capacity(19);
        yip_membership::cert::put_addr(&mut field, &ep);
        out.push(RESP_FIELD_OBSERVED_ADDR);
        #[expect(clippy::expect_used, reason = "encoded SocketAddr is 7 or 19 bytes")]
        let field_len = u8::try_from(field.len()).expect("an address is 7 or 19 bytes");
        out.push(field_len);
        out.extend_from_slice(&field);
    }
    out
}

/// Length of the `HandshakeResp` packet that carries a msg2 payload of
/// `payload_len` bytes: the type byte, then Flight 2 (its fixed part, then
/// the payload).
pub fn resp_pkt_len(payload_len: usize, kem: yip_crypto::PqKemAlgorithm) -> usize {
    1 + kem.flight_2_base_len() + payload_len
}

/// Split a msg2 payload into `(cert, observed address)`. A payload that does
/// not start with a whole cert is returned whole as the cert, with no
/// address: an older responder's or an empty one, which the cert check then
/// judges as before. Fields after the cert are read in turn; an unknown tag
/// is skipped and a malformed field ends the reading.
pub fn parse_resp_payload(payload: &[u8]) -> (&[u8], Option<SocketAddr>) {
    let Some((_, used)) = yip_membership::Cert::decode_prefix(payload) else {
        return (payload, None);
    };
    let (cert, mut rest) = payload.split_at(used);
    let mut observed = None;
    while let [tag, len, tail @ ..] = rest {
        let Some(value) = tail.get(..usize::from(*len)) else {
            break;
        };
        if *tag == RESP_FIELD_OBSERVED_ADDR {
            observed = match yip_membership::cert::take_addr(value) {
                Some((ep, n)) if n == value.len() => Some(ep),
                _ => None,
            };
        }
        rest = &tail[value.len()..];
    }
    (cert, observed)
}

// ── step-functions (in-band handshakes) ────────────────────────────────────────

/// A handshake in progress, driven step-by-step instead of blocking on a
/// socket. This lets a caller (e.g. `PeerManager`'s event loop) multiplex
/// several concurrent handshakes without dedicating a thread to each.
///
/// Only the initiator side needs to carry state between steps (it must
/// remember the in-progress [`Handshake`] while awaiting the responder's
/// reply); the responder completes in a single step.
pub struct HandshakeState {
    handshake: Handshake,
    /// The responder's static key, which keys each Init's `mac1` (#566).
    peer_pub: [u8; 32],
    /// The handshakes this one was rebuilt from, for a cookie (#566) or by
    /// a timed refresh (#568), oldest first. A `HandshakeResp` to an
    /// earlier Init can still arrive (the responder answered it before it
    /// asked for a cookie, or its answer to an older version was late), so
    /// each is tried after `handshake` fails.
    priors: Vec<Handshake>,
    /// Keep counts independently of the retired handshake keys. After
    /// completion the caller still needs to exclude cookie retries from RTT.
    cookie_rebuilds: usize,
    refreshes: usize,
    /// A cookie challenge must not shrink a request for a member reply.
    expect_member: bool,
    /// When the current Init was last rebuilt, for a cookie or on the
    /// retransmit timer. Zero until the first rebuild.
    pub(crate) rebuilt_ms: u64,
    /// The last cookie a responder sent for this attempt: a refreshed Init
    /// carries it too, inside and outside, as the cookie rebuild did.
    cookie: Option<yip_crypto::cookie::Cookie>,
    /// Replies that did not open.
    refused: u32,
    /// When the current second of refused replies began, and how many it had
    /// (see [`MAX_REFUSALS_PER_SEC`]).
    refusals: (u64, u32),
}

/// Refused replies a handshake reads per second. Each is tried against every
/// version of the Init, with DH and KEM work per attempt. Past
/// that, replies are dropped unread until the second is over; the responder
/// answers again when the Init is repeated.
const MAX_REFUSALS_PER_SEC: u32 = 64;

/// Return type of [`HandshakeState::start_responder`]: `(established session,
/// framed [HandshakeResp] ++ msg2 bytes, initiator's recovered static public
/// key, initiator's msg1 app payload — the 2c cert seam)`.
type StartResponderResult = io::Result<(Established, Vec<u8>, [u8; 32], Vec<u8>)>;

impl HandshakeState {
    /// Start the initiator role: build `[HandshakeInit] ++ msg1` using the default ML-KEM-768 parameter set.
    ///
    /// Returns the in-progress state (to be resumed via [`Self::read_response`])
    /// together with the framed bytes to send to the peer.
    pub fn start_initiator(
        local_priv: &[u8; 32],
        peer_pub: &[u8; 32],
        payload: &[u8],
    ) -> io::Result<(Self, Vec<u8>)> {
        Self::start_initiator_with_kem(
            local_priv,
            peer_pub,
            payload,
            yip_crypto::PqKemAlgorithm::MlKem768,
        )
    }

    /// Start a peer-manager handshake. Reserve room for a full reply
    /// if either side has already presented a certificate.
    pub(crate) fn start_member_initiator(
        local_priv: &[u8; 32],
        peer_pub: &[u8; 32],
        cert: &[u8],
        kem: yip_crypto::PqKemAlgorithm,
        peer_pq_ek: Option<&[u8]>,
        expect_member: bool,
    ) -> io::Result<(Self, Vec<u8>)> {
        let payload = member_payload(kem, cert, None, expect_member)?;
        Self::start_initiator_with_kem_and_pq_ek(local_priv, peer_pub, &payload, kem, peer_pq_ek)
    }

    /// Start the initiator role with an explicit post-quantum KEM algorithm and optional remote encapsulation key.
    pub fn start_initiator_with_kem_and_pq_ek(
        local_priv: &[u8; 32],
        peer_pub: &[u8; 32],
        payload: &[u8],
        kem: yip_crypto::PqKemAlgorithm,
        peer_pq_ek: Option<&[u8]>,
    ) -> io::Result<(Self, Vec<u8>)> {
        let mut handshake =
            Handshake::initiator_with_kem_and_pq_ek(local_priv, peer_pub, kem, peer_pq_ek)
                .map_err(crypto_err)?;

        let msg1 = handshake.write_message(payload).map_err(crypto_err)?;
        let mut init_pkt = Vec::with_capacity(1 + msg1.len() + yip_wire::cookie::MAC1_LEN);
        init_pkt.push(PacketType::HandshakeInit as u8);
        init_pkt.extend_from_slice(&msg1);
        seal_init(&mut init_pkt, peer_pub);

        Ok((
            Self {
                handshake,
                peer_pub: *peer_pub,
                priors: Vec::new(),
                cookie_rebuilds: 0,
                refreshes: 0,
                expect_member: payload.first() == Some(&INIT_FORM_PADDED),
                rebuilt_ms: 0,
                cookie: None,
                refused: 0,
                refusals: (0, 0),
            },
            init_pkt,
        ))
    }

    /// Answer a responder's cookie (#566): rebuild the Init with the same
    /// ephemeral key and `cookie` in its payload (before `cert`), keep the
    /// current handshake as a prior, and return the new
    /// `[HandshakeInitCookie] ‖ cookie ‖ msg1 ‖ mac1` to send (and resend) in
    /// place of the old Init. Fails after [`MAX_COOKIE_REBUILDS`] rebuilds.
    pub fn rebuild_with_cookie(
        &mut self,
        cookie: &yip_crypto::cookie::Cookie,
        cert: &[u8],
    ) -> io::Result<Vec<u8>> {
        if self.cookie_rebuilds() >= MAX_COOKIE_REBUILDS {
            return Err(io::Error::other(
                "too many cookie rebuilds for one handshake",
            ));
        }
        let payload = member_payload(
            self.handshake.algorithm(),
            cert,
            Some(cookie),
            self.expect_member,
        )?;
        let (next, msg1) = self
            .handshake
            .rebuild_initiation(&payload)
            .map_err(crypto_err)?;
        let prior = std::mem::replace(&mut self.handshake, next);
        self.priors.push(prior);
        self.cookie_rebuilds += 1;
        self.cookie = Some(*cookie);
        let mut pkt = yip_wire::cookie::encode_init_with_cookie(cookie, &msg1);
        seal_init(&mut pkt, &self.peer_pub);
        Ok(pkt)
    }

    /// Rebuild an unanswered Init with a new timestamp (#568): same
    /// ephemeral key and prologue, new KEM randomness, the cookie last
    /// received (if any) inside and outside, `cert` as before. The current
    /// handshake is kept as a prior, so an answer to any earlier Init still
    /// completes. Returns the new datagram to send (and resend) in place of
    /// the old one. Fails after [`MAX_INIT_REFRESHES`] refreshes.
    pub fn refresh_init(&mut self, cert: &[u8]) -> io::Result<Vec<u8>> {
        if self.refreshes >= MAX_INIT_REFRESHES {
            return Err(io::Error::other(
                "too many Init refreshes for one handshake",
            ));
        }
        // A bare root cannot tell whether the receiver has a certificate
        // until a reply arrives. On the existing timed refresh give even
        // an unknown peer enough room to answer with one.
        let payload = member_payload(self.handshake.algorithm(), cert, self.cookie.as_ref(), true)?;
        let (next, msg1) = self
            .handshake
            .rebuild_initiation(&payload)
            .map_err(crypto_err)?;
        let prior = std::mem::replace(&mut self.handshake, next);
        self.priors.push(prior);
        self.refreshes += 1;
        self.expect_member = true;
        let mut pkt = match &self.cookie {
            Some(c) => yip_wire::cookie::encode_init_with_cookie(c, &msg1),
            None => {
                let mut p = Vec::with_capacity(1 + msg1.len() + yip_wire::cookie::MAC1_LEN);
                p.push(PacketType::HandshakeInit as u8);
                p.extend_from_slice(&msg1);
                p
            }
        };
        seal_init(&mut pkt, &self.peer_pub);
        Ok(pkt)
    }

    /// How many times this handshake has been rebuilt for a cookie.
    pub fn cookie_rebuilds(&self) -> usize {
        self.cookie_rebuilds
    }

    /// How many times this handshake's Init was refreshed (#568).
    pub fn init_refreshes(&self) -> usize {
        self.refreshes
    }

    /// Start the initiator role with an explicit post-quantum KEM algorithm.
    pub fn start_initiator_with_kem(
        local_priv: &[u8; 32],
        peer_pub: &[u8; 32],
        payload: &[u8],
        kem: yip_crypto::PqKemAlgorithm,
    ) -> io::Result<(Self, Vec<u8>)> {
        Self::start_initiator_with_kem_and_pq_ek(local_priv, peer_pub, payload, kem, None)
    }

    /// Run the responder role to completion in a single step: read
    /// `[HandshakeInit] ++ msg1 ++ mac1` from `init_pkt` (the `mac1` is
    /// taken off, not checked: see [`init_mac1_ok`]), automatically inferring the KEM parameter
    /// set from the Flight 1 length, and return the `[HandshakeResp] ++ msg2` reply bytes,
    /// the completed [`Established`] session, the initiator's recovered static public key,
    /// and the app payload the initiator carried in msg1.
    pub fn start_responder(
        local_priv: &[u8; 32],
        init_pkt: &[u8],
        resp_payload: &[u8],
    ) -> StartResponderResult {
        if init_pkt.is_empty() || init_pkt[0] != PacketType::HandshakeInit as u8 {
            return Err(io::Error::other("expected HandshakeInit packet"));
        }
        let msg_len = init_pkt
            .len()
            .saturating_sub(1 + yip_wire::cookie::MAC1_LEN);
        // Length inference is for compact payloads in the socket helper.
        // Membership payloads overlap KEM ranges. PeerManager pins the KEM
        // explicitly, and we never retry another KEM after a failure.
        use yip_crypto::PqKemAlgorithm::{MlKem1024, MlKem512, MlKem768};
        let kem = [MlKem1024, MlKem768, MlKem512]
            .into_iter()
            .find(|k| msg_len >= k.flight_1_base_len())
            .ok_or_else(|| io::Error::other("HandshakeInit too short"))?;
        Self::start_responder_with_kem(local_priv, init_pkt, resp_payload, kem)
    }

    /// Run the responder role with an explicit post-quantum KEM algorithm.
    /// `init_pkt` ends in its `mac1`, which is taken off here but NOT
    /// checked: a caller on the network checks it first ([`init_mac1_ok`]),
    /// before it spends anything on the Init.
    ///
    /// Legacy fallback without an independent `local_pq_seed` (derives the ML-KEM keypair from
    /// `local_priv`). Prefer [`Self::start_responder_with_kem_and_seed`].
    pub fn start_responder_with_kem(
        local_priv: &[u8; 32],
        init_pkt: &[u8],
        resp_payload: &[u8],
        kem: yip_crypto::PqKemAlgorithm,
    ) -> StartResponderResult {
        Self::start_responder_with_kem_and_seed(local_priv, None, init_pkt, resp_payload, kem)
    }

    /// Run the responder role with an explicit post-quantum KEM algorithm and an optional
    /// independent 64-byte ML-KEM static seed.
    ///
    /// When `local_pq_seed` is `Some(seed)`, derives the ML-KEM static keypair solely from `seed`
    /// via [`Handshake::responder_with_kem_and_seed`]; when `None`, falls back to legacy
    /// [`Handshake::responder_with_kem`].
    pub fn start_responder_with_kem_and_seed(
        local_priv: &[u8; 32],
        local_pq_seed: Option<&[u8; 64]>,
        init_pkt: &[u8],
        resp_payload: &[u8],
        kem: yip_crypto::PqKemAlgorithm,
    ) -> StartResponderResult {
        if init_pkt.is_empty() || init_pkt[0] != PacketType::HandshakeInit as u8 {
            return Err(io::Error::other("expected HandshakeInit packet"));
        }
        let body = yip_wire::cookie::split_mac1(init_pkt)
            .filter(|b| !b.is_empty())
            .ok_or_else(|| io::Error::other("HandshakeInit too short for its mac1"))?;
        let base = kem.flight_1_base_len();
        let max = base
            + INIT_FORM_LEN
            + TAI64N_LEN
            + yip_crypto::cookie::COOKIE_LEN
            + 2
            + MAX_INIT_CERT_LEN;
        if !(base..=max).contains(&(body.len() - 1)) || resp_payload.len() > MAX_INIT_CERT_LEN + 21
        {
            return Err(io::Error::other("invalid handshake message length"));
        }
        let mut handshake = match local_pq_seed {
            Some(seed) => Handshake::responder_with_kem_and_seed(local_priv, seed, kem),
            None => Handshake::responder_with_kem(local_priv, kem),
        }
        .map_err(crypto_err)?;

        let initiator_payload = handshake.read_message(&body[1..]).map_err(crypto_err)?;

        let msg2 = handshake.write_message(resp_payload).map_err(crypto_err)?;
        let mut resp_pkt = Vec::with_capacity(1 + msg2.len());
        resp_pkt.push(PacketType::HandshakeResp as u8);
        resp_pkt.extend_from_slice(&msg2);

        // Capture the initiator's static key, raw split keys, and the channel binding BEFORE
        // consuming the handshake into a session.
        let remote_static = handshake
            .remote_static()
            .ok_or_else(|| io::Error::other("responder handshake has no remote static key"))?;
        let cb = handshake.channel_binding();
        let (raw_send_key, raw_recv_key) = handshake.raw_split_keys();
        let session = handshake.into_session().map_err(crypto_err)?;
        let (auth_key, hp_key) = derive_wire_keys(&cb);
        let (init_key, resp_key) = derive_control_keys(&auth_key);

        Ok((
            Established {
                session,
                auth_key,
                hp_key,
                raw_send_key,
                raw_recv_key,
                ctrl_codec: ControlCodec::new(resp_key, init_key),
                ctrl_send_nonce: 0,
                ctrl_replay: ReplayWindow::new(),
            },
            resp_pkt,
            remote_static,
            initiator_payload,
        ))
    }

    /// Resume the initiator role: read `[HandshakeResp] ++ msg2` and
    /// finalize into an [`Established`] session, together with the app
    /// payload the responder carried in msg2 (the 2c cert seam).
    pub fn read_response(mut self, resp_pkt: &[u8]) -> io::Result<(Established, Vec<u8>)> {
        let responder_payload = self.read_reply(resp_pkt, 0)?;
        Ok((self.establish()?, responder_payload))
    }

    /// Read `[HandshakeResp] ++ msg2` and return the responder's app payload;
    /// [`Self::establish`] then gives the session. Anyone can send a reply,
    /// so one that does not open changes nothing: the state still waits for
    /// the responder's own.
    pub fn read_reply(&mut self, resp_pkt: &[u8], now_ms: u64) -> io::Result<Vec<u8>> {
        if now_ms.saturating_sub(self.refusals.0) >= 1_000 {
            self.refusals = (now_ms, 0);
        }
        if self.refusals.1 >= MAX_REFUSALS_PER_SEC {
            return Err(io::Error::other("too many replies that do not open"));
        }
        let read = match resp_pkt.split_first() {
            Some((&t, msg2)) if t == PacketType::HandshakeResp as u8 => {
                let base = self.handshake.algorithm().flight_2_base_len();
                if (base..=base + MAX_INIT_CERT_LEN + 21).contains(&msg2.len()) {
                    self.read_latest_or_prior(msg2).map_err(crypto_err)
                } else {
                    Err(io::Error::other("invalid HandshakeResp length"))
                }
            }
            _ => Err(io::Error::other("expected HandshakeResp packet")),
        };
        if read.is_err() {
            self.refused = self.refused.saturating_add(1);
            self.refusals.1 += 1;
        } else {
            // Drop unused ephemeral decapsulation keys on completion,
            // including when an earlier Init won the race.
            self.priors.clear();
        }
        read
    }

    /// The latest Init first, then the ones it was rebuilt from (#566, #568),
    /// newest first. The one that `msg2` answers becomes the handshake.
    fn read_latest_or_prior(&mut self, msg2: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let mut last = match self.handshake.read_message(msg2) {
            Ok(payload) => return Ok(payload),
            Err(e) => e,
        };
        for prior in self.priors.iter_mut().rev() {
            match prior.read_message(msg2) {
                Ok(payload) => {
                    std::mem::swap(&mut self.handshake, prior);
                    return Ok(payload);
                }
                Err(e) => last = e,
            }
        }
        Err(last)
    }

    /// Whether exactly one reply has been refused: the one to report, so
    /// that a stream of them costs one log line for each handshake.
    pub fn first_refusal(&self) -> bool {
        self.refused == 1
    }

    /// The session of a handshake whose reply was read.
    pub fn establish(self) -> io::Result<Established> {
        // Capture channel binding and raw split keys BEFORE consuming the handshake.
        let cb = self.handshake.channel_binding();
        let (raw_send_key, raw_recv_key) = self.handshake.raw_split_keys();
        let session = self.handshake.into_session().map_err(crypto_err)?;
        let (auth_key, hp_key) = derive_wire_keys(&cb);
        let (init_key, resp_key) = derive_control_keys(&auth_key);

        Ok(Established {
            session,
            auth_key,
            hp_key,
            raw_send_key,
            raw_recv_key,
            ctrl_codec: ControlCodec::new(init_key, resp_key),
            ctrl_send_nonce: 0,
            ctrl_replay: ReplayWindow::new(),
        })
    }
}

// ── tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;
    use yip_crypto::generate_keypair;

    #[test]
    fn handshake_over_udp_establishes_matching_keys() {
        let rkp = generate_keypair();
        let ikp = generate_keypair();
        let resp_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let resp_addr = resp_sock.local_addr().unwrap();
        let init_sock = UdpSocket::bind("127.0.0.1:0").unwrap();

        let r_priv = rkp.private;
        let resp = std::thread::spawn(move || run_responder(&resp_sock, &r_priv).unwrap());
        let est_i = run_initiator(&init_sock, resp_addr, &ikp.private, &rkp.public).unwrap();
        let (est_r, _peer) = resp.join().unwrap();

        // both derived the same wire keys
        assert_eq!(est_i.auth_key, est_r.auth_key);
        assert_eq!(est_i.hp_key, est_r.hp_key);

        // and the established sessions actually talk
        let mut si = est_i.session;
        let mut sr = est_r.session;
        let sealed = si.seal(b"after handshake").unwrap();
        assert_eq!(
            sr.open(sealed.counter, &sealed.ciphertext).unwrap(),
            b"after handshake"
        );
    }

    #[test]
    fn step_handshake_initiator_responder_agree() {
        let a = generate_keypair();
        let b = generate_keypair();

        let (ha, init_pkt) = HandshakeState::start_initiator(&a.private, &b.public, &[]).unwrap();
        let (b_est, resp_pkt, initiator_static, _initiator_payload) =
            HandshakeState::start_responder(&b.private, &init_pkt, &[]).unwrap();
        let (a_est, _responder_payload) = ha.read_response(&resp_pkt).unwrap();

        // Both derive the same channel binding (conn_tag inputs).
        assert_eq!(a_est.auth_key, b_est.auth_key);
        assert_eq!(a_est.hp_key, b_est.hp_key);
        // The responder recovers the initiator's static public key — this is
        // what `PeerManager` admission-checks against configured peers.
        assert_eq!(initiator_static, a.public);
    }

    /// #566: a rebuilt Init keeps the ephemeral key, carries the cookie in
    /// the clear and inside msg1, and a reply to either the rebuilt or the
    /// original Init completes the handshake.
    #[test]
    fn rebuild_with_cookie_keeps_the_ephemeral_and_accepts_either_reply() {
        let a = generate_keypair();
        let b = generate_keypair();
        let cookie = [0xC0u8; yip_crypto::cookie::COOKIE_LEN];

        let (mut ha, init_pkt) =
            HandshakeState::start_initiator(&a.private, &b.public, &frame_init_payload(&[]))
                .unwrap();
        let rebuilt = ha.rebuild_with_cookie(&cookie, b"cert").unwrap();
        assert_eq!(rebuilt[0], PacketType::HandshakeInitCookie as u8);
        // Both Inits end in a mac1 for the responder, and only for it.
        let mac1 = yip_crypto::cookie::Mac1Key::new(&b.public);
        assert!(init_mac1_ok(&mac1, &init_pkt));
        assert!(init_mac1_ok(&mac1, &rebuilt));
        assert!(!init_mac1_ok(
            &yip_crypto::cookie::Mac1Key::new(&a.public),
            &rebuilt
        ));
        let body = yip_wire::cookie::split_mac1(&rebuilt).unwrap();
        let (outer, msg1) = yip_wire::cookie::decode_init_with_cookie(body).unwrap();
        assert_eq!(outer, cookie);
        assert_eq!(msg1[..32], init_pkt[1..33], "same ephemeral key");

        // The responder reads the cookie back out of msg1's payload.
        let mut plain = vec![PacketType::HandshakeInit as u8];
        plain.extend_from_slice(msg1);
        seal_init(&mut plain, &b.public);
        let (b_est, resp, _, payload) = HandshakeState::start_responder_with_kem(
            &b.private,
            &plain,
            &[],
            yip_crypto::PqKemAlgorithm::MlKem768,
        )
        .unwrap();
        let (_, inner, cert) = parse_init_payload_with_cookie(&payload).unwrap();
        assert_eq!(inner, cookie);
        assert_eq!(cert, b"cert");
        let (a_est, _) = ha.read_response(&resp).unwrap();
        assert_eq!(a_est.auth_key, b_est.auth_key);

        // A reply to the ORIGINAL Init, arriving after the rebuild.
        let (mut ha, init_pkt) =
            HandshakeState::start_initiator(&a.private, &b.public, &frame_init_payload(&[]))
                .unwrap();
        let (b_est, resp, _, _) =
            HandshakeState::start_responder(&b.private, &init_pkt, &[]).unwrap();
        ha.rebuild_with_cookie(&cookie, &[]).unwrap();
        let (a_est, _) = ha.read_response(&resp).unwrap();
        assert_eq!(a_est.auth_key, b_est.auth_key);

        // Rebuilds are capped per attempt.
        let (mut ha, _) =
            HandshakeState::start_initiator(&a.private, &b.public, &frame_init_payload(&[]))
                .unwrap();
        for _ in 0..MAX_COOKIE_REBUILDS {
            ha.rebuild_with_cookie(&cookie, &[]).unwrap();
        }
        assert!(ha.rebuild_with_cookie(&cookie, &[]).is_err());
        assert_eq!(ha.cookie_rebuilds(), MAX_COOKIE_REBUILDS);
    }

    #[test]
    fn cookie_echo_preserves_a_bare_roots_request_for_a_member_reply() {
        let a = generate_keypair();
        let b = generate_keypair();
        let kem = yip_crypto::PqKemAlgorithm::MlKem768;
        let cookie = [0xc0; yip_crypto::cookie::COOKIE_LEN];
        for known in [false, true] {
            let (mut hs, first) = HandshakeState::start_member_initiator(
                &a.private,
                &b.public,
                &[],
                kem,
                None,
                known,
            )
            .unwrap();
            let padded = if known {
                first
            } else {
                hs.refresh_init(&[]).unwrap()
            };
            let echo = hs.rebuild_with_cookie(&cookie, &[]).unwrap();
            assert_eq!(echo.len(), padded.len() + 2 * cookie.len());
            let body = yip_wire::cookie::split_mac1(&echo).unwrap();
            let (_, msg) = yip_wire::cookie::decode_init_with_cookie(body).unwrap();
            let mut init = vec![u8::from(PacketType::HandshakeInit)];
            init.extend_from_slice(msg);
            seal_init(&mut init, &b.public);
            let (_, _, _, payload) =
                HandshakeState::start_responder_with_kem(&b.private, &init, &[], kem).unwrap();
            assert_eq!(payload[0], INIT_FORM_PADDED_COOKIE);
            let (_, echoed, cert) = parse_init_payload_with_cookie(&payload).unwrap();
            assert_eq!(echoed, cookie);
            assert!(cert.is_empty());
        }
    }

    /// #568: a refreshed Init keeps the ephemeral key, draws new KEM
    /// randomness and a new timestamp (so both the KEM ciphertext and the
    /// sealed payload differ), keeps every earlier version answerable, is
    /// counted apart from cookie rebuilds, and carries a received cookie.
    #[test]
    fn refresh_init_redraws_the_kem_and_keeps_every_earlier_init() {
        let a = generate_keypair();
        let b = generate_keypair();
        let kem = yip_crypto::PqKemAlgorithm::MlKem768;
        let ct_len = kem.ciphertext_len();
        // `[type] ‖ eph(32) ‖ s(48) ‖ KEM ct ‖ ephemeral KEM key ‖ sealed payload ‖ mac1`.
        let ct = |p: &[u8]| p[81..81 + ct_len].to_vec();
        let sealed = |p: &[u8]| {
            p[81 + ct_len + kem.encaps_key_len()..p.len() - yip_wire::cookie::MAC1_LEN].to_vec()
        };

        let (mut ha, v1) = HandshakeState::start_initiator(
            &a.private,
            &b.public,
            &frame_member_init_payload(kem, b"c", None),
        )
        .unwrap();
        let (b1, resp1, _, _) =
            HandshakeState::start_responder_with_kem(&b.private, &v1, &[], kem).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let v2 = ha.refresh_init(b"c").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let v3 = ha.refresh_init(b"c").unwrap();
        for (x, y) in [(&v1, &v2), (&v2, &v3)] {
            assert_eq!(x[0], PacketType::HandshakeInit as u8);
            assert_eq!(y[0], PacketType::HandshakeInit as u8);
            assert_eq!(x.len(), y.len(), "same size");
            assert_eq!(x[1..33], y[1..33], "same ephemeral key");
            assert_ne!(ct(x), ct(y), "new KEM randomness");
            assert_ne!(sealed(x), sealed(y), "new sealed payload");
        }
        let mac1 = yip_crypto::cookie::Mac1Key::new(&b.public);
        assert!(init_mac1_ok(&mac1, &v3));
        let (_, _, _, p3) =
            HandshakeState::start_responder_with_kem(&b.private, &v3, &[], kem).unwrap();
        let (ts3, cert3) = parse_init_payload(&p3).unwrap();
        let (_, _, _, p1) =
            HandshakeState::start_responder_with_kem(&b.private, &v1, &[], kem).unwrap();
        let (ts1, _) = parse_init_payload(&p1).unwrap();
        assert!(ts3 > ts1, "a newer timestamp");
        assert_eq!(cert3, b"c");
        assert_eq!((ha.init_refreshes(), ha.cookie_rebuilds()), (2, 0));

        // A cookie still has its full allowance, and the next refresh
        // carries it inside and outside.
        let cookie = [0xC5u8; yip_crypto::cookie::COOKIE_LEN];
        for _ in 0..MAX_COOKIE_REBUILDS {
            ha.rebuild_with_cookie(&cookie, b"c").unwrap();
        }
        assert!(ha.rebuild_with_cookie(&cookie, b"c").is_err());
        let v4 = ha.refresh_init(b"c").unwrap();
        assert_eq!(v4[0], PacketType::HandshakeInitCookie as u8);
        let body = yip_wire::cookie::split_mac1(&v4).unwrap();
        let (outer, msg1) = yip_wire::cookie::decode_init_with_cookie(body).unwrap();
        assert_eq!(outer, cookie);
        let mut plain = vec![PacketType::HandshakeInit as u8];
        plain.extend_from_slice(msg1);
        seal_init(&mut plain, &b.public);
        let (_, _, _, p4) =
            HandshakeState::start_responder_with_kem(&b.private, &plain, &[], kem).unwrap();
        let (_, inner, _) = parse_init_payload_with_cookie(&p4).unwrap();
        assert_eq!(inner, cookie);
        ha.refresh_init(b"c").unwrap();
        assert!(ha.refresh_init(b"c").is_err(), "refreshes are capped");
        assert_eq!(
            (ha.init_refreshes(), ha.cookie_rebuilds()),
            (MAX_INIT_REFRESHES, MAX_COOKIE_REBUILDS)
        );

        // An answer to the first Init, after all of that, still completes.
        ha.read_reply(&resp1, 0).unwrap();
        assert!(ha.priors.is_empty());
        assert_eq!(
            (ha.init_refreshes(), ha.cookie_rebuilds()),
            (MAX_INIT_REFRESHES, MAX_COOKIE_REBUILDS)
        );
        let a1 = ha.establish().unwrap();
        assert_eq!(a1.auth_key, b1.auth_key);
    }

    #[test]
    fn init_ephemeral_matches_across_identical_retransmits_and_differs_for_new_attempts() {
        let a = generate_keypair();
        let b = generate_keypair();

        let (_ha, init_pkt) = HandshakeState::start_initiator(&a.private, &b.public, &[]).unwrap();
        let eph1a = init_ephemeral(&init_pkt).expect("init_pkt carries a 32-byte ephemeral");
        // A retransmit resends the SAME bytes verbatim: same ephemeral.
        let eph1b = init_ephemeral(&init_pkt).expect("init_pkt carries a 32-byte ephemeral");
        assert_eq!(eph1a, eph1b);

        // A NEW handshake attempt draws a fresh ephemeral.
        let (_hb, init_pkt2) = HandshakeState::start_initiator(&a.private, &b.public, &[]).unwrap();
        let eph2 = init_ephemeral(&init_pkt2).expect("init_pkt carries a 32-byte ephemeral");
        assert_ne!(
            eph1a, eph2,
            "a new handshake attempt must draw a new ephemeral"
        );

        // Too-short input: no panic, just `None`.
        assert_eq!(init_ephemeral(&[0u8; 10]), None);
    }

    #[test]
    fn resp_ephemeral_matches_across_identical_retransmits_and_differs_for_new_attempts() {
        let local_kp = yip_crypto::generate_keypair();
        let peer_kp = yip_crypto::generate_keypair();

        let (_hs, init_pkt) =
            HandshakeState::start_initiator(&local_kp.private, &peer_kp.public, &[]).unwrap();
        let (_, resp_pkt1, _, _) =
            HandshakeState::start_responder(&peer_kp.private, &init_pkt, &[]).unwrap();
        let (_, resp_pkt2, _, _) =
            HandshakeState::start_responder(&peer_kp.private, &init_pkt, &[]).unwrap();

        let eph1 = resp_ephemeral(&resp_pkt1).expect("valid resp has ephemeral");
        let eph2 = resp_ephemeral(&resp_pkt2).expect("valid resp has ephemeral");
        assert_ne!(eph1, [0u8; 32]);
        assert_ne!(eph2, [0u8; 32]);
        assert_ne!(
            eph1, eph2,
            "distinct responder attempts draw distinct ephemerals"
        );
        assert_eq!(resp_ephemeral(&[0u8; 10]), None);
    }

    #[test]
    fn crypto_err_converts_to_io_error() {
        // Exercise the crypto_err helper: a CryptoError converts to io::Error.
        use yip_crypto::CryptoError;
        let io_e = super::crypto_err(CryptoError::Handshake);
        assert_eq!(io_e.kind(), std::io::ErrorKind::Other);
    }

    #[test]
    fn responder_rejects_wrong_packet_type() {
        // Send a datagram with type=Data (2) instead of HandshakeInit (0).
        // The responder must return an error immediately.
        let kp = generate_keypair();
        let resp_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let resp_addr = resp_sock.local_addr().unwrap();

        let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
        // Wrong type byte: Data=2, not HandshakeInit=0.
        sender
            .send_to(&[PacketType::Data as u8, 0, 0], resp_addr)
            .unwrap();

        match run_responder(&resp_sock, &kp.private) {
            Err(e) => {
                assert!(
                    e.to_string().contains("HandshakeInit"),
                    "unexpected error: {e}"
                )
            }
            Ok(_) => panic!("expected error but responder succeeded"),
        }
    }

    #[test]
    fn initiator_exhausts_retries_when_responder_sends_wrong_type() {
        // Bind a "fake responder" that always replies with the wrong packet type.
        // The initiator should exhaust its retries and return an error.
        use std::time::Duration;
        let kp_i = generate_keypair();
        let kp_r = generate_keypair();

        let fake_resp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let resp_addr = fake_resp.local_addr().unwrap();
        fake_resp
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();

        let init_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let i_priv = kp_i.private;
        let r_pub = kp_r.public;

        // Spawn a thread that drains incoming datagrams and always replies with
        // a Data packet so the initiator never sees a valid HandshakeResp.
        let faker = std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            for _ in 0..MAX_RETRIES {
                if let Ok((_, from)) = fake_resp.recv_from(&mut buf) {
                    let _ = fake_resp.send_to(&[PacketType::Data as u8], from);
                }
            }
        });

        match run_initiator(&init_sock, resp_addr, &i_priv, &r_pub) {
            Err(_) => {}
            Ok(_) => panic!("expected error but initiator succeeded"),
        }
        let _ = faker.join();
    }

    #[test]
    fn tai64n_is_big_endian_monotonic_and_roundtrips() {
        // frame/parse roundtrip: ts prefix split from the cert remainder.
        let cert = b"a-cert-blob";
        let framed = frame_init_payload(cert);
        assert_eq!(framed.len(), INIT_FORM_LEN + TAI64N_LEN + cert.len());
        let (ts, rest) = parse_init_payload(&framed).expect("parses");
        assert_eq!(rest, cert);
        assert_eq!(&framed[INIT_FORM_LEN..INIT_FORM_LEN + TAI64N_LEN], &ts);

        // empty cert (2a/2b): payload is the form byte and the 12-byte ts.
        let framed_empty = frame_init_payload(&[]);
        assert_eq!(framed_empty.len(), INIT_FORM_LEN + TAI64N_LEN);
        let (_ts, rest) = parse_init_payload(&framed_empty).expect("parses");
        assert!(rest.is_empty());

        // big-endian so lexicographic byte-compare is chronological: a later
        // wall-clock ts compares strictly greater than an earlier one.
        let earlier = now_tai64n();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let later = now_tai64n();
        assert!(
            later > earlier,
            "TAI64N must increase with wall-clock and byte-compare"
        );
    }

    #[test]
    fn member_init_padding_is_canonical_and_bound_to_cookie_form() {
        use yip_crypto::PqKemAlgorithm::{MlKem1024, MlKem512, MlKem768};
        let cookie = [0xc5; yip_crypto::cookie::COOKIE_LEN];
        for (kem, min) in [(MlKem512, 1520), (MlKem768, 1136), (MlKem1024, 752)] {
            let zero = member_payload(kem, &[], None, true).unwrap();
            assert_eq!(zero.len(), INIT_FORM_LEN + TAI64N_LEN + 2 + min);
            assert!(parse_init_payload(&zero).unwrap().1.is_empty());
            let mut echoed = member_payload(kem, &[], Some(&cookie), true).unwrap();
            let (_, inner, cert) = parse_init_payload_with_cookie(&echoed).unwrap();
            assert_eq!(inner, cookie);
            assert!(cert.is_empty());
            for other in [MlKem512, MlKem768, MlKem1024] {
                assert_eq!(init_padding_matches_kem(&zero, other), kem == other);
                assert_eq!(init_padding_matches_kem(&echoed, other), kem == other);
            }
            echoed.push(0);
            assert!(parse_init_payload_with_cookie(&echoed).is_none());
            let mut frame = frame_member_init_payload(kem, b"cert", None);
            let prefix = INIT_FORM_LEN + TAI64N_LEN;
            for other in [MlKem512, MlKem768, MlKem1024] {
                assert_eq!(init_padding_matches_kem(&frame, other), kem == other);
                let echoed = frame_member_init_payload(kem, b"cert", Some(&cookie));
                assert_eq!(init_padding_matches_kem(&echoed, other), kem == other);
            }
            assert!(member_payload(kem, &[0; MAX_INIT_CERT_LEN + 1], None, true).is_err());
            assert_eq!(frame.len(), prefix + 2 + min);
            assert_eq!(parse_init_payload(&frame).unwrap().1, b"cert");
            assert!(parse_init_payload_with_cookie(&frame).is_none());
            assert!(parse_init_payload(&frame[..frame.len() - 1]).is_none());
            *frame.last_mut().unwrap() = 1;
            assert!(parse_init_payload(&frame).is_none());
            *frame.last_mut().unwrap() = 0;
            frame[prefix..prefix + 2].fill(0);
            assert!(parse_init_payload(&frame).is_none());
            frame[prefix..prefix + 2].fill(0xff);
            assert!(parse_init_payload(&frame).is_none());
            let cert = vec![7; MAX_INIT_CERT_LEN];
            let frame = frame_member_init_payload(kem, &cert, Some(&cookie));
            assert!(parse_init_payload(&frame).is_none());
            let (_, echoed, decoded) = parse_init_payload_with_cookie(&frame).unwrap();
            assert_eq!(decoded, cert);
            assert_eq!(echoed, cookie);
            assert_eq!(frame.len(), prefix + cookie.len() + 2 + cert.len());
            assert_eq!(
                frame_member_init_payload(kem, &[], None)[0],
                INIT_FORM_PLAIN
            );
            assert_eq!(
                frame_member_init_payload(kem, &[], Some(&cookie))[0],
                INIT_FORM_COOKIE
            );
        }
    }

    #[test]
    #[should_panic(expected = "initiator cert payload exceeds MAX_INIT_CERT_LEN")]
    fn frame_init_payload_enforces_max_cert_len() {
        let oversized = vec![0x42; MAX_INIT_CERT_LEN + 1];
        let _ = frame_init_payload(&oversized);
    }

    fn sample_cert_bytes(pq: bool) -> Vec<u8> {
        let mut cert = yip_membership::Cert {
            version: 1,
            member_pubkey: [1u8; 32],
            member_sign_pubkey: [2u8; 32],
            network_id: [3u8; 16],
            not_before: 4,
            not_after: 5,
            tags: vec![],
            ca_sig: [6u8; 64],
        };
        if pq {
            cert.tags
                .push((yip_membership::TAG_PQ_ENCAPS_KEY, vec![7u8; 1184]));
        }
        cert.set_node_ipv4(std::net::Ipv4Addr::new(10, 99, 0, 1), 24);
        let mut out = Vec::new();
        cert.encode(&mut out);
        out
    }

    #[test]
    fn resp_payload_carries_the_observed_address_after_the_cert() {
        let cert = sample_cert_bytes(false);
        for (ep, field_len) in [("198.51.100.10:443", 9), ("[2001:db8::10]:4433", 21)] {
            let ep: SocketAddr = ep.parse().unwrap();
            let framed = frame_resp_payload(&cert, Some(ep));
            assert_eq!(framed.len(), cert.len() + field_len);
            assert_eq!(parse_resp_payload(&framed), (&cert[..], Some(ep)));
            assert!(
                yip_membership::Cert::decode(parse_resp_payload(&framed).0).is_some(),
                "the cert part still decodes on its own"
            );
        }
        // A v4-mapped source is reported as IPv4.
        let mapped: SocketAddr = "[::ffff:198.51.100.10]:443".parse().unwrap();
        let framed = frame_resp_payload(&cert, Some(mapped));
        assert_eq!(
            parse_resp_payload(&framed).1,
            Some("198.51.100.10:443".parse().unwrap())
        );
    }

    #[test]
    fn an_older_responders_payload_reports_nothing() {
        // #527: a responder without the field sends only its cert, and an
        // empty payload without membership: both contribute no address.
        let cert = sample_cert_bytes(false);
        assert_eq!(frame_resp_payload(&cert, None), cert);
        assert_eq!(parse_resp_payload(&cert), (&cert[..], None));
        assert_eq!(parse_resp_payload(&[]), (&[][..], None));
        let ep: SocketAddr = "198.51.100.10:443".parse().unwrap();
        assert!(
            frame_resp_payload(&[], Some(ep)).is_empty(),
            "no cert, no field"
        );
        // Not a cert: returned whole for the cert check to refuse.
        assert_eq!(parse_resp_payload(b"world"), (&b"world"[..], None));
    }

    #[test]
    fn resp_fields_skip_unknown_tags_and_stop_at_malformed_ones() {
        let cert = sample_cert_bytes(false);
        let ep: SocketAddr = "198.51.100.10:443".parse().unwrap();
        let field = frame_resp_payload(&cert, Some(ep))[cert.len()..].to_vec();
        // An unknown field before the address is skipped.
        let mut p = cert.clone();
        p.extend_from_slice(&[9, 3, 0xaa, 0xbb, 0xcc]);
        p.extend_from_slice(&field);
        assert_eq!(parse_resp_payload(&p), (&cert[..], Some(ep)));
        // A field running past the end ends the reading.
        let mut p = cert.clone();
        p.extend_from_slice(&[9, 30, 0xaa]);
        p.extend_from_slice(&field);
        assert_eq!(parse_resp_payload(&p), (&cert[..], None));
        // An address field whose length does not match its address.
        let mut p = cert.clone();
        p.extend_from_slice(&[RESP_FIELD_OBSERVED_ADDR, 8]);
        p.extend_from_slice(&field[2..]);
        p.push(0);
        assert_eq!(parse_resp_payload(&p), (&cert[..], None));
        // A lone trailing byte is ignored.
        let mut p = frame_resp_payload(&cert, Some(ep));
        p.push(RESP_FIELD_OBSERVED_ADDR);
        assert_eq!(parse_resp_payload(&p), (&cert[..], Some(ep)));
    }

    #[test]
    fn the_observed_address_rides_inside_msg2_and_msg1_is_unchanged() {
        // #527: only msg2 grows, by at most 21 bytes; msg1 (and with it the
        // `init_ephemeral` offset and the KEM inference) is untouched.
        let a = generate_keypair();
        let b = generate_keypair();
        let cert = sample_cert_bytes(true);
        let ep: SocketAddr = "[2001:db8::10]:4433".parse().unwrap();
        let init_payload = frame_init_payload(&cert);
        // The daemon names its KEM (`start_responder_with_kem`): a PQ cert in
        // msg1 is past what `start_responder`'s length inference allows for.
        let kem = yip_crypto::PqKemAlgorithm::MlKem768;
        let (ha, init_pkt) =
            HandshakeState::start_initiator_with_kem(&a.private, &b.public, &init_payload, kem)
                .unwrap();
        let eph = init_ephemeral(&init_pkt).unwrap();
        assert_eq!(eph, init_pkt[1..33]);
        let (_b_est, plain_resp, _, got_init) =
            HandshakeState::start_responder_with_kem(&b.private, &init_pkt, &cert, kem).unwrap();
        assert_eq!(got_init, init_payload);
        let (_b_est, resp_pkt, _, _) = HandshakeState::start_responder_with_kem(
            &b.private,
            &init_pkt,
            &frame_resp_payload(&cert, Some(ep)),
            kem,
        )
        .unwrap();
        assert_eq!(resp_pkt.len(), plain_resp.len() + 21);
        let (_a_est, payload) = ha.read_response(&resp_pkt).unwrap();
        assert_eq!(parse_resp_payload(&payload), (&cert[..], Some(ep)));
        // The address is not in the clear.
        let mut field = Vec::new();
        yip_membership::cert::put_addr(&mut field, &ep);
        assert!(!resp_pkt.windows(field.len()).any(|w| w == field.as_slice()));
    }

    #[test]
    fn parse_init_payload_rejects_short_payload() {
        assert!(parse_init_payload(&[0u8; INIT_FORM_LEN + TAI64N_LEN - 1]).is_none());
        assert!(parse_init_payload(&[]).is_none());
    }

    /// #566: each form's payload parses only as that form, so an Init whose
    /// outer type was changed in flight cannot be read as the other form.
    #[test]
    fn an_init_payload_parses_only_as_the_form_it_says_it_has() {
        let cookie = [7u8; yip_crypto::cookie::COOKIE_LEN];
        let plain = frame_init_payload(b"cert");
        let with_cookie = frame_init_payload_with_cookie(&cookie, b"cert");
        assert_eq!(plain[0], INIT_FORM_PLAIN);
        assert_eq!(with_cookie[0], INIT_FORM_COOKIE);
        assert!(parse_init_payload(&plain).is_some());
        assert!(parse_init_payload_with_cookie(&plain).is_none());
        assert!(parse_init_payload_with_cookie(&with_cookie).is_some());
        assert!(parse_init_payload(&with_cookie).is_none());
        // Any other form byte parses as neither.
        let mut other = plain.clone();
        other[0] = 2;
        assert!(parse_init_payload(&other).is_none());
        assert!(parse_init_payload_with_cookie(&other).is_none());
    }

    #[test]
    fn tai64n_sub_duration_handles_subtraction_and_nanosecond_borrow() {
        let now = now_tai64n();
        let subtracted_5s = tai64n_sub_duration(now, std::time::Duration::from_secs(5));
        assert!(subtracted_5s < now);

        let base = now_tai64n();
        let sub_1ns = tai64n_sub_duration(base, std::time::Duration::from_nanos(1));
        assert!(sub_1ns < base);

        // Clamping at UNIX epoch base
        let zero_dur = std::time::Duration::from_secs(0);
        assert_eq!(tai64n_sub_duration(base, zero_dur), base);
    }

    /// The responder tells the KEM from the Init's length, up to the
    /// shortest Init of the next set: an ML-KEM-512 Init one byte shorter
    /// than an ML-KEM-768 Init with no payload still completes.
    #[test]
    fn an_init_is_read_with_its_kem_up_to_the_next_sets_length() {
        let a = generate_keypair();
        let b = generate_keypair();
        let next = yip_crypto::PqKemAlgorithm::MlKem768.flight_1_base_len();
        let payload =
            vec![7u8; next - yip_crypto::PqKemAlgorithm::MlKem512.flight_1_base_len() - 1];
        let (ha, init_pkt) = HandshakeState::start_initiator_with_kem(
            &a.private,
            &b.public,
            &payload,
            yip_crypto::PqKemAlgorithm::MlKem512,
        )
        .unwrap();
        assert_eq!(init_pkt.len(), next + yip_wire::cookie::MAC1_LEN);
        let (b_est, resp_pkt, initiator_static, initiator_payload) =
            HandshakeState::start_responder(&b.private, &init_pkt, &[]).unwrap();
        let (a_est, _) = ha.read_response(&resp_pkt).unwrap();
        assert_eq!(a_est.auth_key, b_est.auth_key);
        assert_eq!(initiator_static, a.public);
        assert_eq!(initiator_payload, payload);
    }

    /// The explicit-KEM responder sees an Init after the outer cookie
    /// has been removed. Its inner cookie, length and certificate still
    /// count toward Flight 1. Flight 2 may include an observed IPv6 address.
    #[test]
    fn configured_responder_accepts_exact_frame_limits_and_rejects_one_byte_more() {
        use yip_crypto::PqKemAlgorithm::{MlKem1024, MlKem512, MlKem768};
        let a = generate_keypair();
        let b = generate_keypair();
        let cert = vec![7; MAX_INIT_CERT_LEN];
        let cookie = [8; yip_crypto::cookie::COOKIE_LEN];
        let observed = "[2001:db8::10]:4433".parse().unwrap();
        let reply = frame_resp_payload(&cert, Some(observed));
        assert_eq!(reply.len(), MAX_INIT_CERT_LEN + 21);

        for kem in [MlKem512, MlKem768, MlKem1024] {
            let initiate = |payload: &[u8]| {
                HandshakeState::start_initiator_with_kem(&a.private, &b.public, payload, kem)
                    .unwrap()
            };
            let respond = |init: &[u8], payload: &[u8]| {
                HandshakeState::start_responder_with_kem(&b.private, init, payload, kem)
            };
            let mut request = frame_padded_init_payload(kem, &cert, Some(&cookie));
            let (initiator, init) = initiate(&request);
            let (_, response, _, received) = respond(&init, &reply).unwrap();
            assert_eq!(received, request);
            assert_eq!(initiator.read_response(&response).unwrap().1, reply);

            // Use a complete larger flight so the framing limit alone
            // decides whether the extra byte is accepted.
            request.push(0);
            let (_, too_long) = initiate(&request);
            assert!(respond(&too_long, &reply).is_err());
            let mut too_long = reply.clone();
            too_long.push(0);
            assert!(respond(&init, &too_long).is_err());

            assert!(respond(&[], &reply).is_err());
            let mut wrong_type = init;
            wrong_type[0] = u8::from(PacketType::HandshakeResp);
            assert!(respond(&wrong_type, &reply).is_err());
        }
    }

    #[test]
    fn configured_kem_rejects_a_mismatched_peer_key_and_wrong_response_length() {
        use yip_crypto::PqKemAlgorithm::{MlKem512, MlKem768};
        let a = generate_keypair();
        let b = generate_keypair();
        let (ek, _) = yip_crypto::derive_pq_keypair(&b.private, MlKem512);
        assert!(HandshakeState::start_initiator_with_kem_and_pq_ek(
            &a.private,
            &b.public,
            &[],
            MlKem768,
            Some(ek.as_bytes())
        )
        .is_err());
        let (mut ha, init) =
            HandshakeState::start_initiator_with_kem(&a.private, &b.public, &[], MlKem768).unwrap();
        assert!(
            HandshakeState::start_responder_with_kem(&b.private, &init, &[], MlKem512).is_err()
        );
        let (b_est, reply, _, _) =
            HandshakeState::start_responder_with_kem(&b.private, &init, &[], MlKem768).unwrap();
        assert!(ha.read_reply(&reply[..reply.len() - 1], 0).is_err());
        let mut oversized = reply.clone();
        oversized.resize(reply.len() + MAX_INIT_CERT_LEN + 22, 0);
        assert!(ha.read_reply(&oversized, 0).is_err());
        assert_eq!(ha.read_response(&reply).unwrap().0.auth_key, b_est.auth_key);
    }

    #[test]
    fn test_step_handshake_all_kem_variants() {
        for kem in [
            yip_crypto::PqKemAlgorithm::MlKem512,
            yip_crypto::PqKemAlgorithm::MlKem768,
            yip_crypto::PqKemAlgorithm::MlKem1024,
        ] {
            let a = generate_keypair();
            let b = generate_keypair();

            let (ha, init_pkt) =
                HandshakeState::start_initiator_with_kem(&a.private, &b.public, b"hello", kem)
                    .unwrap();
            let (b_est, resp_pkt, initiator_static, initiator_payload) =
                HandshakeState::start_responder(&b.private, &init_pkt, b"world").unwrap();
            let (a_est, responder_payload) = ha.read_response(&resp_pkt).unwrap();

            assert_eq!(a_est.auth_key, b_est.auth_key);
            assert_eq!(a_est.hp_key, b_est.hp_key);
            assert_eq!(initiator_static, a.public);
            assert_eq!(initiator_payload, b"hello");
            assert_eq!(responder_payload, b"world");
        }
    }

    #[test]
    fn test_handshake_over_udp_all_kems_including_fragmentation() {
        for kem in [
            yip_crypto::PqKemAlgorithm::MlKem512,
            yip_crypto::PqKemAlgorithm::MlKem768,
            yip_crypto::PqKemAlgorithm::MlKem1024,
        ] {
            let rkp = generate_keypair();
            let ikp = generate_keypair();
            let resp_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            let resp_addr = resp_sock.local_addr().unwrap();
            let init_sock = UdpSocket::bind("127.0.0.1:0").unwrap();

            let r_priv = rkp.private;
            let resp = std::thread::spawn(move || run_responder(&resp_sock, &r_priv).unwrap());
            let est_i =
                run_initiator_with_kem(&init_sock, resp_addr, &ikp.private, &rkp.public, kem)
                    .unwrap();
            let (est_r, _peer) = resp.join().unwrap();

            assert_eq!(est_i.auth_key, est_r.auth_key);
            assert_eq!(est_i.hp_key, est_r.hp_key);

            let mut si = est_i.session;
            let mut sr = est_r.session;
            let sealed = si.seal(b"encrypted with pq session").unwrap();
            assert_eq!(
                sr.open(sealed.counter, &sealed.ciphertext).unwrap(),
                b"encrypted with pq session"
            );
        }
    }

    fn establish_pair() -> (Established, Established) {
        let a = generate_keypair();
        let b = generate_keypair();

        let (ha, init_pkt) = HandshakeState::start_initiator(&a.private, &b.public, &[]).unwrap();
        let (b_est, resp_pkt, _initiator_static, _initiator_payload) =
            HandshakeState::start_responder(&b.private, &init_pkt, &[]).unwrap();
        let (a_est, _responder_payload) = ha.read_response(&resp_pkt).unwrap();
        (a_est, b_est)
    }

    #[test]
    fn test_control_keys_on_established() {
        let (mut a, mut b) = establish_pair();

        assert_eq!(a.ctrl_send_nonce, 0);
        assert_eq!(b.ctrl_send_nonce, 0);

        // Initiator seals a control message to Responder
        let payload_a = b"initiator-control-payload";
        let frame_a = a.ctrl_codec.seal(
            a.ctrl_send_nonce,
            crate::control_codec::INNER_TYPE_GOSSIP,
            payload_a,
            128,
        );
        a.ctrl_send_nonce += 1;

        let (inner_type_b, opened_b) = b
            .ctrl_codec
            .open(&mut b.ctrl_replay, &frame_a, false)
            .expect("responder must open initiator control frame");
        assert_eq!(inner_type_b, crate::control_codec::INNER_TYPE_GOSSIP);
        assert_eq!(opened_b, payload_a);

        // Responder seals a control message to Initiator
        let payload_b = b"responder-control-payload";
        let frame_b = b.ctrl_codec.seal(
            b.ctrl_send_nonce,
            crate::control_codec::INNER_TYPE_GOSSIP,
            payload_b,
            128,
        );
        b.ctrl_send_nonce += 1;

        let (inner_type_a, opened_a) = a
            .ctrl_codec
            .open(&mut a.ctrl_replay, &frame_b, false)
            .expect("initiator must open responder control frame");
        assert_eq!(inner_type_a, crate::control_codec::INNER_TYPE_GOSSIP);
        assert_eq!(opened_a, payload_b);
    }

    #[test]
    fn member_payload_and_read_reply_length_boundaries() {
        let max_cert = vec![0u8; MAX_INIT_CERT_LEN];
        assert!(
            member_payload(yip_crypto::PqKemAlgorithm::MlKem768, &max_cert, None, false).is_ok()
        );
        let too_big = vec![0u8; MAX_INIT_CERT_LEN + 1];
        assert!(
            member_payload(yip_crypto::PqKemAlgorithm::MlKem768, &too_big, None, false).is_err()
        );

        let init_kp = yip_crypto::generate_keypair();
        let resp_kp = yip_crypto::generate_keypair();
        let (mut hs, _init) = HandshakeState::start_initiator_with_kem(
            &init_kp.private,
            &resp_kp.public,
            &[],
            yip_crypto::PqKemAlgorithm::MlKem768,
        )
        .unwrap();
        let base = yip_crypto::PqKemAlgorithm::MlKem768.flight_2_base_len();
        let mut oversized_resp = vec![0u8; 1 + base + MAX_INIT_CERT_LEN + 22];
        oversized_resp[0] = PacketType::HandshakeResp as u8;
        let err = hs.read_reply(&oversized_resp, 1_000).unwrap_err();
        assert!(
            err.to_string().contains("invalid HandshakeResp length"),
            "expected length error, got: {err}"
        );
    }
}
