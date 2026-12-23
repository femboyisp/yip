//! #566: the stateless responder cookie, end to end through `PeerManager`.
#![cfg(test)]

use super::*;
use crate::peer_manager::testutil::*;
use yip_crypto::generate_keypair;

const PSK: [u8; 32] = [0x56; 32];

struct Pair {
    pm_i: PeerManager,
    pm_r: PeerManager,
    ep_i: SocketAddr,
    ep_r: SocketAddr,
    kp_i: yip_crypto::Keypair,
    kp_r: yip_crypto::Keypair,
}

/// An initiator and a responder that know each other, no session yet.
fn pair(obf: bool) -> Pair {
    let kp_i = generate_keypair();
    let kp_r = generate_keypair();
    let ep_i: SocketAddr = "10.5.66.1:1000".parse().unwrap();
    let ep_r: SocketAddr = "10.5.66.2:2000".parse().unwrap();
    let ek = |kp: &yip_crypto::Keypair| {
        yip_crypto::derive_pq_keypair(&kp.private, yip_crypto::PqKemAlgorithm::MlKem768)
            .0
            .as_bytes()
            .to_vec()
    };
    let cfg_r = PeerConfig {
        public_key: kp_r.public,
        endpoint: Some(ep_r),
        alias: None,
        kem: None,
        pq_public_key: Some(ek(&kp_r)),
    };
    let cfg_i = PeerConfig {
        public_key: kp_i.public,
        endpoint: None,
        alias: None,
        kem: None,
        pq_public_key: Some(ek(&kp_i)),
    };
    let mut pm_i = PeerManager::new(
        kp_i.private,
        kp_i.public,
        &[cfg_r],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    let mut pm_r = PeerManager::new(
        kp_r.private,
        kp_r.public,
        &[cfg_i],
        TunnelMode::L3Tun,
        None,
        None,
        false,
    );
    pm_i.set_handshake_cookie_threshold(DEFAULT_COOKIE_THRESHOLD);
    pm_r.set_handshake_cookie_threshold(DEFAULT_COOKIE_THRESHOLD);
    if obf {
        pm_i.set_obf_psk(Some(PSK));
        pm_r.set_obf_psk(Some(PSK));
    }
    Pair {
        pm_i,
        pm_r,
        ep_i,
        ep_r,
        kp_i,
        kp_r,
    }
}

fn udp(out: DispatchOut<'_>) -> Vec<EgressDatagram> {
    match out {
        DispatchOut::Udp(e) | DispatchOut::Both(_, e) | DispatchOut::TunBatchThenUdp(_, e) => {
            e.to_vec()
        }
        _ => Vec::new(),
    }
}

/// The plaintext type of `dg` as `pm` would read it (unmasking it first
/// when obfuscation is on).
fn ptype_of(pm: &mut PeerManager, src: SocketAddr, dg: &[u8]) -> u8 {
    match pm.obf_key {
        None => dg[0],
        Some(_) => pm.deobf_ingress(src, dg).expect("unmasks")[0],
    }
}

/// The Init the initiator sends first (after any junk burst).
fn first_init(p: &mut Pair) -> Vec<u8> {
    p.pm_i
        .on_tun(&dummy_tun_pkt(), 0)
        .last()
        .expect("an Init")
        .bytes
        .clone()
}

fn assert_no_session_state(pm: &PeerManager, endpoint: Option<SocketAddr>) {
    assert_eq!(pm.peers.len(), 1, "no peer entry may be added");
    assert!(matches!(pm.peers[0].state, PeerSessionState::Idle));
    assert!(pm.by_tag.is_empty(), "no session may be keyed");
    assert_eq!(pm.peers[0].endpoint, endpoint, "no endpoint may be learned");
    assert!(pm.peers[0].cached_resp.is_none());
    assert!(pm.peers[0].cached_resp_init_eph.is_none());
}

/// A flood of Inits from spoofed sources while the responder is loaded: each
/// gets one cookie reply no larger than itself, and the responder keeps
/// nothing of any of them. Without the cookie, a legitimate Init replayed
/// from a spoofed source builds a session and moves the endpoint there.
#[test]
fn spoofed_source_flood_under_load_allocates_no_session_state() {
    for obf in [false, true] {
        let mut p = pair(obf);
        p.pm_r.set_handshake_cookie_threshold(0);
        let legit = first_init(&mut p);
        // An Init from a stranger the responder cannot decrypt (same
        // network key when obfuscated). Flipping bytes of `legit` would
        // break the obfuscation envelope, which is dropped before any of
        // this runs.
        let junk = first_init(&mut pair(obf));
        for n in 0..512u32 {
            let src = SocketAddr::from(([198, 18, (n >> 8) as u8, n as u8], 40_000 + n as u16));
            let dg = if n % 2 == 0 { &legit } else { &junk };
            let out = udp(p.pm_r.on_udp(src, dg, u64::from(n)));
            assert_eq!(out.len(), 1, "one reply per Init (obf {obf})");
            assert_eq!(out[0].dst, src, "the reply goes where the Init came from");
            assert!(
                out[0].bytes.len() <= dg.len(),
                "a cookie reply ({}) must not outgrow its Init ({})",
                out[0].bytes.len(),
                dg.len()
            );
            assert_eq!(
                ptype_of(&mut p.pm_r, p.ep_i, &out[0].bytes),
                PacketType::HandshakeCookie as u8
            );
        }
        assert_no_session_state(&p.pm_r, None);
        assert_eq!(p.pm_r.peers[0].last_accepted_init_ts, None);
    }
}

/// Under load, a legitimate initiator completes after exactly one extra
/// round trip (Init, Cookie, Init with cookie, Resp), with or without
/// obfuscation, and data then flows.
#[test]
fn legit_initiator_under_load_completes_after_one_extra_round_trip() {
    for obf in [false, true] {
        let mut p = pair(obf);
        p.pm_r.set_handshake_cookie_threshold(0);
        let init = first_init(&mut p);

        // Round trip 1: a cookie, and nothing kept.
        let reply = udp(p.pm_r.on_udp(p.ep_i, &init, 10));
        assert_eq!(reply.len(), 1);
        assert!(reply[0].bytes.len() <= init.len());
        assert_no_session_state(&p.pm_r, None);

        // The initiator answers with the cookie at once.
        let retry = udp(p.pm_i.on_udp(p.ep_r, &reply[0].bytes, 20));
        assert_eq!(retry.len(), 1, "one Init with the cookie (obf {obf})");
        assert_eq!(retry[0].dst, p.ep_r);
        assert_eq!(
            ptype_of(&mut p.pm_r, p.ep_i, &retry[0].bytes),
            PacketType::HandshakeInitCookie as u8
        );
        match &p.pm_i.peers[0].state {
            PeerSessionState::Handshaking(h) => {
                assert_eq!(h.init_pkt[0], PacketType::HandshakeInitCookie as u8);
                assert_eq!(h.hs.cookie_rebuilds(), 1);
            }
            _ => panic!("still handshaking"),
        }

        // Round trip 2: the handshake.
        let resp = udp(p.pm_r.on_udp(p.ep_i, &retry[0].bytes, 30));
        assert_eq!(resp.len(), 1);
        assert_eq!(
            ptype_of(&mut p.pm_i, p.ep_r, &resp[0].bytes),
            PacketType::HandshakeResp as u8
        );
        let _ = p.pm_i.on_udp(p.ep_r, &resp[0].bytes, 40);
        let tag_i = established_tag(&p.pm_i, 0).expect("initiator established");
        assert_eq!(Some(tag_i), established_tag(&p.pm_r, 0));
        assert_eq!(p.pm_r.peers[0].endpoint, Some(p.ep_i));

        // Data flows.
        let data = p.pm_i.on_tun(&dummy_tun_pkt(), 50).to_vec();
        let delivered = data.iter().any(|d| {
            matches!(
                p.pm_r.on_udp(p.ep_i, &d.bytes, 60),
                DispatchOut::Tun(_) | DispatchOut::Both(..) | DispatchOut::TunBatch(_)
            )
        });
        assert!(
            delivered,
            "data flows after the cookie round trip (obf {obf})"
        );
    }
}

/// #493: an initiator whose clock is behind the responder's boot floor (an
/// RTC-less router) is answered with a cookie instead of silence, gets in on
/// its retry, and the freshness watermark does not go down.
#[test]
fn clock_behind_the_boot_floor_gets_in_by_cookie_without_lowering_the_watermark() {
    let mut p = pair(false);
    // The responder's floor is an hour ahead of the initiator's clock.
    let floor = (0..3600).fold(crate::handshake::now_tai64n(), |t, _| newer_ts(t));
    p.pm_r.boot_floor_ts = floor;
    let init = first_init(&mut p);

    let reply = udp(p.pm_r.on_udp(p.ep_i, &init, 10));
    assert_eq!(reply.len(), 1, "a timestamp miss is answered with a cookie");
    assert_eq!(reply[0].bytes[0], PacketType::HandshakeCookie as u8);
    assert_no_session_state(&p.pm_r, None);

    let retry = udp(p.pm_i.on_udp(p.ep_r, &reply[0].bytes, 20));
    assert_eq!(retry.len(), 1);
    let resp = resp_bytes(&p.pm_r.on_udp(p.ep_i, &retry[0].bytes, 30));
    assert_eq!(
        resp.len(),
        1,
        "the cookie stands in for the stale timestamp"
    );
    let _ = p.pm_i.on_udp(p.ep_r, &resp[0], 40);
    assert!(established_tag(&p.pm_i, 0).is_some());
    assert_eq!(established_tag(&p.pm_i, 0), established_tag(&p.pm_r, 0));
    assert_eq!(
        p.pm_r.peers[0].last_accepted_init_ts,
        Some(floor),
        "the watermark stays at the floor, not the initiator's older label"
    );
    assert!(p.pm_r.peers[0].last_cookie_issued_ms.is_some());

    // The cookie-bearing Init replayed after the session is gone: its cookie
    // was spent, so it gets no second pass.
    p.pm_r.drop_session(0, 50);
    let replay = udp(p.pm_r.on_udp(p.ep_i, &retry[0].bytes, 60));
    assert!(
        replay
            .iter()
            .all(|d| d.bytes[0] == PacketType::HandshakeCookie as u8),
        "a replayed cookie gets no session, only a fresh cookie"
    );
    assert!(matches!(p.pm_r.peers[0].state, PeerSessionState::Idle));
    assert!(p.pm_r.by_tag.is_empty());
}

/// A rekey from a peer whose clock went back (behind the label it was last
/// accepted with) is answered with a cookie and completes on the retry.
#[test]
fn rekey_with_a_clock_that_went_back_completes_by_cookie() {
    let (mut pm_a, mut pm_b, ep_a, ep_b, kp_a, kp_b) = established_pm_pair(1_000_000);
    let old_tag = established_tag(&pm_a, 0).unwrap();
    // B last accepted a label an hour ahead of A's clock.
    let ahead = (0..3600).fold(crate::handshake::now_tai64n(), |t, _| newer_ts(t));
    pm_b.peers[0].last_accepted_init_ts = Some(ahead);

    let (hs, init_pkt) = HandshakeState::start_initiator(
        &kp_a.private,
        &kp_b.public,
        &crate::handshake::frame_init_payload(&[]),
    )
    .unwrap();
    {
        let PeerSessionState::Established(epochs) = &mut pm_a.peers[0].state else {
            panic!("pm_a must be Established");
        };
        epochs.rekey = Some(crate::epoch::RekeyInFlight {
            hs,
            init_pkt: init_pkt.clone(),
            started_ms: 100,
            last_sent_ms: 100,
            retry_ms: 1000,
            target: ep_b,
        });
    }
    let reply = udp(pm_b.on_udp(ep_a, &init_pkt, 100));
    assert_eq!(reply.len(), 1);
    assert_eq!(reply[0].bytes[0], PacketType::HandshakeCookie as u8);
    assert_eq!(established_tag(&pm_b, 0), Some(old_tag));

    let retry = udp(pm_a.on_udp(ep_b, &reply[0].bytes, 110));
    assert_eq!(retry.len(), 1);
    assert_eq!(retry[0].bytes[0], PacketType::HandshakeInitCookie as u8);
    let resp = resp_bytes(&pm_b.on_udp(ep_a, &retry[0].bytes, 120));
    assert_eq!(resp.len(), 1, "the rekey goes through on the retry");
    let _ = pm_a.on_udp(ep_b, &resp[0], 130);
    let new_tag = established_tag(&pm_a, 0).unwrap();
    assert_ne!(new_tag, old_tag, "A moved to the new epoch");
    assert_eq!(pm_b.peers[0].last_accepted_init_ts, Some(ahead));
}

/// A cookie is refused from another source or for another ephemeral key; the Init is then judged as one without a cookie (so,
/// under load, answered with a fresh cookie and nothing else).
#[test]
fn an_expired_or_misbound_cookie_is_refused() {
    let mut p = pair(false);
    p.pm_r.set_handshake_cookie_threshold(0);
    let init = first_init(&mut p);
    let reply = udp(p.pm_r.on_udp(p.ep_i, &init, 0));
    let retry = udp(p.pm_i.on_udp(p.ep_r, &reply[0].bytes, 1))
        .pop()
        .unwrap()
        .bytes;

    let other: SocketAddr = "10.5.66.9:1000".parse().unwrap();
    for (src, at) in [(other, 2), ("10.5.66.1:1001".parse().unwrap(), 2)] {
        let out = udp(p.pm_r.on_udp(src, &retry, at));
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].bytes[0],
            PacketType::HandshakeCookie as u8,
            "refused cookie from {src} at {at}"
        );
        assert_no_session_state(&p.pm_r, None);
    }

    // The same cookie on an Init with another ephemeral key.
    let (cookie, _) = yip_wire::cookie::decode_init_with_cookie(&retry).unwrap();
    let (_hs, fresh) = HandshakeState::start_initiator(
        &p.kp_i.private,
        &p.kp_r.public,
        &crate::handshake::frame_init_payload_with_cookie(&cookie, &[]),
    )
    .unwrap();
    let swapped = yip_wire::cookie::encode_init_with_cookie(&cookie, &fresh[1..]);
    let out = udp(p.pm_r.on_udp(p.ep_i, &swapped, 3));
    assert_eq!(out[0].bytes[0], PacketType::HandshakeCookie as u8);
    assert_no_session_state(&p.pm_r, None);

    // Inside its lifetime and from the right source, the same cookie works.
    let ok = resp_bytes(&p.pm_r.on_udp(p.ep_i, &retry, 4));
    assert_eq!(ok.len(), 1);
}

#[test]
fn an_expired_cookie_is_refused() {
    let mut p = pair(false);
    p.pm_r.set_handshake_cookie_threshold(0);
    let init = first_init(&mut p);
    let reply = udp(p.pm_r.on_udp(p.ep_i, &init, 0));
    let retry = udp(p.pm_i.on_udp(p.ep_r, &reply[0].bytes, 1))
        .pop()
        .unwrap()
        .bytes;
    let late = yip_crypto::cookie::COOKIE_LIFETIME_MS + 1;
    let out = udp(p.pm_r.on_udp(p.ep_i, &retry, late));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].bytes[0], PacketType::HandshakeCookie as u8);
    assert_no_session_state(&p.pm_r, None);
}

/// The hijack a source-address cookie alone would allow: a captured stale
/// Init replayed from the attacker's address, the attacker echoing the
/// cookie it is sent. Without the initiator's static key it cannot put the
/// cookie inside msg1, so it gets no session and moves no endpoint.
#[test]
fn a_replayed_stale_init_with_an_echoed_cookie_does_not_hijack() {
    let mut p = pair(false);
    let captured = first_init(&mut p);
    // The real session, then a drop: the captured Init is now stale.
    let resp = resp_bytes(&p.pm_r.on_udp(p.ep_i, &captured, 0));
    let _ = p.pm_i.on_udp(p.ep_r, &resp[0], 1);
    p.pm_r.drop_session(0, 2);
    let watermark = p.pm_r.peers[0].last_accepted_init_ts;

    let attacker: SocketAddr = "203.0.113.66:6666".parse().unwrap();
    let reply = udp(p.pm_r.on_udp(attacker, &captured, 10));
    assert_eq!(reply.len(), 1);
    let cookie = yip_wire::cookie::CookieReply::decode(&reply[0].bytes)
        .expect("a cookie for the attacker")
        .cookie;
    let echoed = yip_wire::cookie::encode_init_with_cookie(&cookie, &captured[1..]);
    let out = udp(p.pm_r.on_udp(attacker, &echoed, 20));
    assert!(
        out.iter()
            .all(|d| d.bytes[0] != PacketType::HandshakeResp as u8),
        "no handshake for the attacker"
    );
    assert!(matches!(p.pm_r.peers[0].state, PeerSessionState::Idle));
    assert_eq!(
        p.pm_r.peers[0].endpoint,
        Some(p.ep_i),
        "endpoint not hijacked"
    );
    assert_eq!(p.pm_r.peers[0].last_accepted_init_ts, watermark);
    assert!(p.pm_r.by_tag.is_empty());
}

/// Amplification, counted on the wire: with obfuscation and traffic-defense
/// buckets, over many padding draws, every cookie reply is no larger than
/// the Init it answers, and never over `COOKIE_REPLY_MAX_WIRE`.
#[test]
fn a_cookie_reply_never_outgrows_its_init_on_the_wire() {
    for buckets in [Vec::new(), vec![128, 512, 1024, 1420]] {
        let mut p = pair(true);
        p.pm_r.set_handshake_cookie_threshold(0);
        if !buckets.is_empty() {
            p.pm_r
                .set_traffic_defense(crate::config::TrafficDefenseConfig {
                    preset: yip_obf::TrafficDefensePreset::Balanced,
                    buckets: buckets.clone(),
                    ..Default::default()
                });
        }
        let init = first_init(&mut p);
        let mut largest = 0;
        for n in 0..400u64 {
            let src = SocketAddr::from(([198, 19, 0, (n % 250) as u8], 5000 + n as u16));
            let out = udp(p.pm_r.on_udp(src, &init, n));
            assert_eq!(out.len(), 1);
            let wire = out[0].bytes.len();
            largest = largest.max(wire);
            assert!(
                wire <= init.len(),
                "{wire} > {} (buckets {buckets:?})",
                init.len()
            );
            assert!(
                wire <= COOKIE_REPLY_MAX_WIRE,
                "{wire} (buckets {buckets:?})"
            );
        }
        assert!(
            largest > yip_obf::MIN_ENVELOPE + yip_wire::cookie::COOKIE_REPLY_LEN - 1,
            "padding was drawn"
        );
    }

    // Nothing shorter than a whole Flight 1 is answered at all.
    let mut p = pair(false);
    p.pm_r.set_handshake_cookie_threshold(0);
    let init = first_init(&mut p);
    let short = &init[..init.len() - 20];
    assert!(udp(p.pm_r.on_udp(p.ep_i, short, 0)).is_empty());
    let mut tiny = vec![PacketType::HandshakeInit as u8];
    tiny.extend_from_slice(&[7u8; 40]);
    assert!(udp(p.pm_r.on_udp(p.ep_i, &tiny, 0)).is_empty());
}

/// The initiator ignores a cookie reply that does not match the Init it
/// has in flight, and one from an address it is not handshaking with.
#[test]
fn the_initiator_ignores_a_forged_or_stray_cookie() {
    let mut p = pair(false);
    p.pm_r.set_handshake_cookie_threshold(0);
    let init = first_init(&mut p);
    let reply = udp(p.pm_r.on_udp(p.ep_i, &init, 0)).pop().unwrap().bytes;

    let mut forged = reply.clone();
    forged[5] ^= 1;
    assert!(udp(p.pm_i.on_udp(p.ep_r, &forged, 1)).is_empty());
    let stray: SocketAddr = "10.5.66.77:2000".parse().unwrap();
    assert!(udp(p.pm_i.on_udp(stray, &reply, 1)).is_empty());
    match &p.pm_i.peers[0].state {
        PeerSessionState::Handshaking(h) => {
            assert_eq!(h.init_pkt, init, "the Init in flight is unchanged");
            assert_eq!(h.hs.cookie_rebuilds(), 0);
        }
        _ => panic!("still handshaking"),
    }
    // The genuine one is taken, but only so many times per attempt.
    for n in 0..crate::handshake::MAX_COOKIE_REBUILDS {
        let r = udp(p.pm_r.on_udp(p.ep_i, &init, 2 + n as u64))
            .pop()
            .unwrap()
            .bytes;
        assert_eq!(udp(p.pm_i.on_udp(p.ep_r, &r, 2 + n as u64)).len(), 1);
    }
    let r = udp(p.pm_r.on_udp(p.ep_i, &init, 9)).pop().unwrap().bytes;
    assert!(udp(p.pm_i.on_udp(p.ep_r, &r, 9)).is_empty());
}

/// A reply to the Init sent before the cookie still completes the
/// handshake after the rebuild: the responder may have answered the first
/// Init (then come under load and answered a retransmit with a cookie).
#[test]
fn a_reply_to_the_init_before_the_cookie_still_completes() {
    let mut p = pair(false);
    let init = first_init(&mut p);
    let resp = resp_bytes(&p.pm_r.on_udp(p.ep_i, &init, 0));
    assert_eq!(resp.len(), 1);
    // The retransmit meets a loaded responder.
    p.pm_r.set_handshake_cookie_threshold(0);
    let reply = udp(p.pm_r.on_udp(p.ep_i, &init, 1)).pop().unwrap().bytes;
    assert_eq!(reply[0], PacketType::HandshakeCookie as u8);
    assert_eq!(udp(p.pm_i.on_udp(p.ep_r, &reply, 2)).len(), 1);
    // Now the first reply arrives.
    let _ = p.pm_i.on_udp(p.ep_r, &resp[0], 3);
    assert!(established_tag(&p.pm_i, 0).is_some());
    assert_eq!(established_tag(&p.pm_i, 0), established_tag(&p.pm_r, 0));
}

/// Below the threshold nothing changes: an Init is answered with a
/// handshake, as before.
#[test]
fn below_the_threshold_an_init_gets_a_handshake() {
    let mut p = pair(false);
    p.pm_r.set_handshake_cookie_threshold(2);
    let init = first_init(&mut p);
    assert_eq!(resp_bytes(&p.pm_r.on_udp(p.ep_i, &init, 0)).len(), 1);
    // A third Init within the second is over the threshold.
    let _ = p.pm_r.on_udp(p.ep_i, &init, 1);
    let out = udp(p.pm_r.on_udp(p.ep_i, &init, 2));
    assert_eq!(out[0].bytes[0], PacketType::HandshakeCookie as u8);
}

#[test]
fn handshake_load_counts_the_current_and_previous_second() {
    let mut l = HandshakeLoad::default();
    assert!(!l.note(0, 2));
    assert!(!l.note(10, 2));
    assert!(l.note(20, 2), "third in the window");
    assert!(l.note(1_000, 2), "the previous second was over");
    assert!(!l.note(2_000, 2), "two quiet-enough seconds on");
    assert!(!l.note(9_000, 2), "a gap forgets the old window");
    assert!(l.note(9_001, 0), "0 means always");
}
